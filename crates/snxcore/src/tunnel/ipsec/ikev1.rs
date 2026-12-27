use std::{
    net::{IpAddr, Ipv4Addr, ToSocketAddrs},
    sync::Arc,
    time::{Duration, SystemTime},
};

use anyhow::{Context, anyhow};
use async_trait::async_trait;
use byteorder::{BigEndian, ReadBytesExt};
use bytes::{Buf, Bytes};
use i18n::tr;
use ipnet::Ipv4Net;
use ipsec_ike::{
    ErrorKind,
    ikev1::{
        message::Ikev1Message,
        model::{ConfigAttributeType, EspAttributeType, ExchangeType, IdentityRequest, PayloadType},
        payload::AttributesPayload,
        service::Ikev1Service,
        session::Ikev1Session,
    },
    model::DataAttribute,
    session::{IsakmpSession, OfficeMode, SessionType},
    transport::{IsakmpTransport, TcptDataType, TcptTransport},
};
use jiff::Timestamp;
use tokio::{net::UdpSocket, sync::mpsc::Sender};
use tracing::{debug, info, trace, warn};

use crate::{
    model::{
        AuthenticatedSession, IPsecSession, MfaChallenge, MfaType, SessionState, TunnelSession, WrongPassword,
        params::{IkeVersion, TransportType, TunnelParams},
        proto::{GatewayInformation, MsgObj},
        wrappers::SessionId,
    },
    platform::{NetworkInterface, Platform, PlatformAccess},
    tunnel::{
        GatewayConnector, TunnelCommand, TunnelConnector, TunnelEvent, VpnTunnel,
        ipsec::{
            DEFAULT_ESP_LIFETIME, ESP_LIFETIME_LEEWAY, SessionStore, auth, ike_error_kind,
            imp::{native::NativeIPsecTunnel, tcpt::TcptIPsecTunnel, udp::UdpIPsecTunnel},
            natt::{IkeSocket, NattProber},
        },
    },
    util,
};

const ADDRESS_LIFETIME_LEEWAY: Duration = Duration::from_secs(300);
const PHYSICAL_ADDRESS_LIFETIME: Duration = Duration::from_secs(3600);

const REKEY_RECOVERY_FAILURES: u32 = 2;
const MAX_REKEY_RECOVERY_ATTEMPTS: u32 = 3;

// Sessions negotiated over TCPT keep the table every session had before IKE ran over UDP.
const TCPT_SESSION_TABLE: &str = "ike_session";
const UDP_SESSION_TABLE: &str = "ike_udp_session";

#[derive(Debug)]
struct IdentityTimeout;

impl std::fmt::Display for IdentityTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", tr!("error-identity-timeout"))
    }
}

impl std::error::Error for IdentityTimeout {}

fn get_challenge_attribute_type(payload: &AttributesPayload) -> ConfigAttributeType {
    payload
        .attributes
        .iter()
        .find_map(|a| {
            let attr: ConfigAttributeType = a.attribute_type.into();
            if attr != ConfigAttributeType::AuthType
                && attr != ConfigAttributeType::Challenge
                && attr != ConfigAttributeType::Status
            {
                Some(attr)
            } else {
                None
            }
        })
        .unwrap_or(ConfigAttributeType::Other(0))
}

fn get_long_attributes(payload: &AttributesPayload, attr: ConfigAttributeType) -> Vec<Bytes> {
    let attr: u16 = attr.into();
    payload
        .attributes
        .iter()
        .filter_map(|a| {
            if a.attribute_type == attr {
                a.as_long().cloned()
            } else {
                None
            }
        })
        .collect()
}

fn get_long_attribute(payload: &AttributesPayload, attr: ConfigAttributeType) -> Option<Bytes> {
    get_long_attributes(payload, attr).first().cloned()
}

fn get_short_attribute(payload: &AttributesPayload, attr: ConfigAttributeType) -> Option<u16> {
    let attr: u16 = attr.into();
    payload
        .attributes
        .iter()
        .find_map(|a| if a.attribute_type == attr { a.as_short() } else { None })
}

pub struct Ikev1TunnelConnector {
    params: Arc<TunnelParams>,
    service: Ikev1Service,
    gateway_address: Ipv4Addr,
    last_message_id: u32,
    last_identifier: u16,
    last_challenge_type: ConfigAttributeType,
    ccc_session: SessionId,
    username: String,
    ipsec_session: IPsecSession,
    last_rekey: Option<SystemTime>,
    unverified_sa: bool,
    keepalive_failures: u32,
    recovery_attempts: u32,
    last_ip_lease: Option<SystemTime>,
    command_sender: Option<Sender<TunnelCommand>>,
    esp_transport: TransportType,
    ike_socket: Option<IkeSocket>,
    gateway_connector: Arc<dyn GatewayConnector + Send + Sync>,
}

impl Ikev1TunnelConnector {
    pub async fn new(
        params: Arc<TunnelParams>,
        gateway_connector: Arc<dyn GatewayConnector + Send + Sync>,
    ) -> anyhow::Result<Self> {
        let info = gateway_connector.get_gateway_information().await?;

        let socket = UdpSocket::bind("0.0.0.0:0").await?;

        let host = util::server_host(&params.server_name);

        socket
            .connect(&format!("{host}:{}", info.connectivity_info.natt_port))
            .await?;

        let IpAddr::V4(gateway_address) = socket.peer_addr()?.ip() else {
            anyhow::bail!(tr!("error-no-ipv4", server = params.server_name));
        };

        let esp_transport = if params.transport_type == TransportType::AutoDetect {
            let prober = NattProber::new(socket.peer_addr()?, params.port_knock);

            if prober.probe().await.is_ok() {
                if Platform::get().get_features().await.ipsec_native {
                    TransportType::Kernel
                } else {
                    TransportType::Udp
                }
            } else {
                TransportType::Tcpt
            }
        } else {
            params.transport_type
        };

        debug!("ESP transport: {}", esp_transport);

        let (service, ike_socket) = Self::new_service(&params, &info, esp_transport, None).await?;

        Ok(Self {
            params: params.clone(),
            service,
            gateway_address,
            last_message_id: 0,
            last_identifier: 0,
            last_challenge_type: ConfigAttributeType::Other(0),
            ccc_session: SessionId::default(),
            username: String::new(),
            ipsec_session: IPsecSession {
                version: IkeVersion::V1,
                ..Default::default()
            },
            last_rekey: None,
            unverified_sa: false,
            keepalive_failures: 0,
            recovery_attempts: 0,
            last_ip_lease: None,
            command_sender: None,
            esp_transport,
            ike_socket,
            gateway_connector,
        })
    }

    fn do_challenge_attr(&mut self, attr: &Bytes) -> anyhow::Result<Arc<TunnelSession>> {
        let parts = attr
            .split(|c| *c == b'\0')
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .collect::<Vec<_>>();

        // Bail instead of indexing so a malformed challenge without a NUL separator cannot panic us.
        if parts.len() < 2 {
            anyhow::bail!("Invalid challenge reply!");
        }

        debug!("Challenge msg: {}", parts[0]);
        trace!("msg_obj: {}", parts[1]);

        let challenge = auth::challenge_from_msg_obj(&parts[1].parse::<MsgObj>()?)?;

        Ok(Arc::new(TunnelSession {
            session_id: self.ccc_session.clone(),
            state: SessionState::PendingChallenge(challenge),
            username: None,
        }))
    }

    async fn do_session_exchange(&mut self, username: String) -> anyhow::Result<Arc<TunnelSession>> {
        let mac = Bytes::copy_from_slice(&util::get_device_id().as_bytes()[0..6]);
        debug!("Using dummy MAC address: {}", hex::encode(&mac));

        // A physical address is not an Office Mode lease to renew.
        let requested_address = Ipv4Net::with_netmask(self.ipsec_session.address, self.ipsec_session.netmask)
            .ok()
            .filter(|_| !self.ipsec_session.physical_address);

        let om_reply = self.service.send_om_request(requested_address, Some(mac)).await?;

        self.ccc_session = get_long_attribute(&om_reply, ConfigAttributeType::CccSessionId)
            .map(|v| String::from_utf8_lossy(&v).trim_matches('\0').to_string())
            .context(tr!("error-no-om-session"))?
            .into();

        if let Some(address) = get_long_attribute(&om_reply, ConfigAttributeType::Ipv4Address) {
            self.ipsec_session.physical_address = false;

            self.ipsec_session.address = address.reader().read_u32::<BigEndian>()?.into();

            self.ipsec_session.netmask = get_long_attribute(&om_reply, ConfigAttributeType::Ipv4Netmask)
                .context("No netmask in reply!")?
                .reader()
                .read_u32::<BigEndian>()?
                .into();

            self.ipsec_session.address_lifetime = if let Some(lease) = self.params.ip_lease_time {
                lease
            } else {
                Duration::from_secs(
                    get_long_attribute(&om_reply, ConfigAttributeType::AddressExpiry)
                        .context("No address expiry in reply!")?
                        .reader()
                        .read_u32::<BigEndian>()?
                        .into(),
                )
            };
        } else {
            // Only the userspace data path can translate the tunnel interface address.
            if self.esp_transport == TransportType::Kernel {
                if self.params.transport_type != TransportType::AutoDetect || self.command_sender.is_some() {
                    anyhow::bail!(tr!("error-no-office-mode-kernel-transport"));
                }
                self.esp_transport = TransportType::Udp;
                debug!("ESP transport: {}", self.esp_transport);
            }

            // The tunnel translates to the first address for its whole life, so later SAs keep it.
            if !self.ipsec_session.physical_address {
                self.ipsec_session.physical_address = true;
                self.ipsec_session.address = Platform::get().new_network_interface().get_default_ipv4().await?;
            }
            self.ipsec_session.netmask = Ipv4Addr::BROADCAST;
            self.ipsec_session.address_lifetime = self.params.ip_lease_time.unwrap_or(PHYSICAL_ADDRESS_LIFETIME);

            info!("No Office Mode address assigned, using the physical address");
        }
        self.last_ip_lease = Some(SystemTime::now());

        self.ipsec_session.dns = get_long_attributes(&om_reply, ConfigAttributeType::Ipv4Dns)
            .into_iter()
            .flat_map(|b| b.reader().read_u32::<BigEndian>().ok())
            .map(Into::into)
            .collect();

        self.ipsec_session.domains = get_long_attribute(&om_reply, ConfigAttributeType::InternalDomainName)
            .map(|v| String::from_utf8_lossy(&v).into_owned())
            .unwrap_or_default()
            .split([',', ';'])
            .map(ToOwned::to_owned)
            .collect();

        self.ipsec_session.transport_type = self.esp_transport;
        self.username = username;

        debug!("OM IP address: {}", self.ipsec_session.address);
        debug!("OM IP netmask: {}", self.ipsec_session.netmask);
        debug!(
            "OM IP lifetime: {} seconds",
            self.ipsec_session.address_lifetime.as_secs()
        );
        debug!("OM DNS servers: {:?}", self.ipsec_session.dns);
        debug!("OM search domains: {:?}", self.ipsec_session.domains);

        self.do_esp_proposal().await?;

        if self.params.ike_persist
            && let Err(e) = self.save_ike_session()
        {
            warn!("Cannot save IKE session: {}", e);
        }

        Ok(self.new_session())
    }

    async fn process_auth_attributes(&mut self, id_reply: AttributesPayload) -> anyhow::Result<Arc<TunnelSession>> {
        self.last_identifier = id_reply.identifier;
        let status = get_short_attribute(&id_reply, ConfigAttributeType::Status);
        match status {
            Some(1) => {
                debug!("IPsec authentication succeeded");
                self.service
                    .send_ack_response(id_reply.identifier, self.last_message_id)
                    .await?;

                let username = get_long_attribute(&id_reply, ConfigAttributeType::Message)
                    .and_then(|m| String::from_utf8_lossy(&m).split_once('\0').map(|(_, m)| m.to_owned()))
                    .and_then(|m| m.parse::<MsgObj>().ok())
                    .and_then(|msg| msg.authenticated_user().map(ToOwned::to_owned))
                    .unwrap_or_else(|| self.params.user_name.clone());
                debug!("Authenticated username: {}", username);

                self.do_session_exchange(username).await
            }
            Some(status) => {
                let message = get_long_attribute(&id_reply, ConfigAttributeType::Message).unwrap_or_default();
                let error = WrongPassword::try_from(message.as_ref()).map_or_else(|e| e, Into::into);
                warn!("IPsec authentication failed, status: {}, reason: {}", status, error);
                Err(error)
            }
            None => {
                let attr = get_challenge_attribute_type(&id_reply);
                debug!("No status in reply, requested challenge for: {:?}", attr);

                let session = if let Some(challenge) = get_long_attribute(&id_reply, ConfigAttributeType::Challenge) {
                    self.do_challenge_attr(&challenge)?
                } else if attr == ConfigAttributeType::UserName {
                    Arc::new(TunnelSession {
                        session_id: self.ccc_session.clone(),
                        state: SessionState::PendingChallenge(MfaChallenge {
                            mfa_type: MfaType::PasswordInput,
                            prompt: tr!("label-password"),
                            user_name_required: true,
                        }),
                        username: None,
                    })
                } else {
                    anyhow::bail!(tr!("error-no-challenge"));
                };

                match attr {
                    ConfigAttributeType::UserName => {
                        if self.last_challenge_type == ConfigAttributeType::UserName {
                            anyhow::bail!(tr!("error-endless-challenges"));
                        }

                        self.last_challenge_type = attr;

                        if self.params.user_name.is_empty() {
                            Ok(session)
                        } else {
                            let user_name = self.params.user_name.clone();
                            Box::pin(self.send_challenge_input(&user_name)).await
                        }
                    }
                    other => {
                        self.last_challenge_type = other;
                        Ok(session)
                    }
                }
            }
        }
    }

    async fn send_challenge_input(&mut self, user_input: &str) -> anyhow::Result<Arc<TunnelSession>> {
        let id_reply = self
            .service
            .send_attribute(
                self.last_identifier,
                self.last_message_id,
                self.last_challenge_type,
                Bytes::copy_from_slice(user_input.trim().as_bytes()),
                Some(Duration::from_secs(120)),
            )
            .await?
            .0;
        self.process_auth_attributes(id_reply).await
    }

    async fn do_esp_proposal(&mut self) -> anyhow::Result<()> {
        let attributes = self
            .service
            .propose_esp(self.ipsec_session.address, DEFAULT_ESP_LIFETIME)
            .await?;

        self.apply_esp_attributes(&attributes)
    }

    fn apply_esp_attributes(&mut self, attributes: &[DataAttribute]) -> anyhow::Result<()> {
        let lifetime = attributes
            .iter()
            .find_map(|a| match EspAttributeType::from(a.attribute_type) {
                EspAttributeType::LifeDuration => a.as_long().and_then(|v| {
                    let data: Option<[u8; 4]> = v.as_ref().try_into().ok();
                    data.map(u32::from_be_bytes)
                }),
                _ => None,
            })
            .context("No lifetime in reply!")?;

        debug!("ESP lifetime: {} seconds", lifetime);

        let session = self.service.session();
        self.ipsec_session.lifetime = Duration::from_secs(lifetime as u64);
        self.ipsec_session.esp_in = session.esp_in();
        self.ipsec_session.esp_out = session.esp_out();

        self.last_rekey = Some(SystemTime::now());

        Ok(())
    }

    /// A request that reached the ESP socket, beside the IKE transport, so it cannot be answered.
    async fn parse_isakmp(&mut self, data: Bytes) -> anyhow::Result<()> {
        let mut codec = self.service.session().new_codec();

        if let Some(msg) = codec.decode(&data)? {
            self.handle_peer_message(msg, false).await?;
        }
        Ok(())
    }

    async fn handle_peer_messages(&mut self) -> anyhow::Result<()> {
        while self.command_sender.is_some() {
            match self.service.poll_request(Duration::ZERO).await {
                Ok(Some(msg)) => self.handle_peer_message(msg, true).await?,
                Ok(None) => break,
                Err(e) => {
                    warn!("Cannot receive a peer message: {:#}", e);
                    break;
                }
            }
        }
        Ok(())
    }

    async fn handle_peer_message(&mut self, msg: Ikev1Message, can_respond: bool) -> anyhow::Result<()> {
        let payload_types = msg.payloads.iter().map(|p| p.as_payload_type()).collect::<Vec<_>>();
        debug!(
            "Received unsolicited ISAKMP message, exchange type: {:?}, message id: {:08x}, payloads: {:?}",
            msg.exchange_type, msg.message_id, payload_types,
        );

        if payload_types.contains(&PayloadType::SecurityAssociation) {
            if can_respond && msg.exchange_type == ExchangeType::Quick {
                self.respond_to_rekey(msg).await?;
            } else {
                self.rekey_tunnel(true).await?;
            }
        } else if payload_types.contains(&PayloadType::Delete) {
            self.terminate_tunnel(true).await?;
            self.delete_session().await?;
        }
        Ok(())
    }

    async fn respond_to_rekey(&mut self, msg: Ikev1Message) -> anyhow::Result<()> {
        debug!("Gateway is rekeying IPsec tunnel");

        let result = self
            .service
            .accept_esp(msg)
            .await
            .map_err(Into::into)
            .and_then(|attributes| self.apply_esp_attributes(&attributes));

        match result {
            Ok(()) => self.on_rekeyed().await,
            Err(e) => {
                // the gateway gives up on an unanswered quick mode, so a fresh one of ours replaces it
                warn!("Cannot answer the gateway's quick mode, starting a new one: {:#}", e);
                self.rekey_tunnel(true).await
            }
        }
    }

    async fn on_rekeyed(&mut self) -> anyhow::Result<()> {
        self.unverified_sa = true;
        self.keepalive_failures = 0;
        debug!(
            "New ESP SPI: {:04x}, {:04x}",
            self.ipsec_session.esp_in.spi, self.ipsec_session.esp_out.spi
        );

        if let Some(ref mut sender) = self.command_sender {
            Ok(sender.send(TunnelCommand::ReKey(self.ipsec_session.clone())).await?)
        } else {
            Err(anyhow!(tr!("error-no-sender")))
        }
    }

    async fn rekey_tunnel(&mut self, force: bool) -> anyhow::Result<()> {
        if !Platform::get().new_network_interface().is_online() {
            return Ok(());
        }

        // check for IKE SA expiration and disconnect if needed
        if self.ipsec_session.ike_timestamp + self.ipsec_session.ike_lifetime <= Timestamp::now() {
            info!("IKE SA expired, disconnecting tunnel");
            let _ = self.delete_session().await;
            let _ = self.terminate_tunnel(true).await;
            return Ok(());
        }

        let lifetime = if self.ipsec_session.lifetime < ESP_LIFETIME_LEEWAY {
            self.ipsec_session.lifetime
        } else {
            self.ipsec_session.lifetime - ESP_LIFETIME_LEEWAY
        };

        let address_lifetime = if self.ipsec_session.address_lifetime < ADDRESS_LIFETIME_LEEWAY {
            self.ipsec_session.address_lifetime
        } else {
            self.ipsec_session.address_lifetime - ADDRESS_LIFETIME_LEEWAY
        };

        let now = SystemTime::now();
        let mut rekeyed = false;

        if self.last_ip_lease.is_some_and(|last_ip_lease| {
            now.duration_since(last_ip_lease).unwrap_or(address_lifetime) >= address_lifetime
        }) {
            debug!("Start refreshing IPsec session");
            self.do_session_exchange(self.username.clone()).await?;
            rekeyed = true;
        } else if force
            || self
                .last_rekey
                .is_some_and(|last_rekey| now.duration_since(last_rekey).unwrap_or(lifetime) >= lifetime)
        {
            debug!("Start rekeying IPsec tunnel");
            self.do_esp_proposal().await?;
            rekeyed = true;
        }

        if rekeyed { self.on_rekeyed().await } else { Ok(()) }
    }

    async fn on_keepalive_failed(&mut self) -> anyhow::Result<()> {
        self.keepalive_failures += 1;

        if !self.unverified_sa
            || self.keepalive_failures < REKEY_RECOVERY_FAILURES
            || self.recovery_attempts >= MAX_REKEY_RECOVERY_ATTEMPTS
        {
            return Ok(());
        }

        self.recovery_attempts += 1;
        warn!(
            "Keepalive failed on a new ESP SA, repeating the quick mode exchange (attempt {} of {})",
            self.recovery_attempts, MAX_REKEY_RECOVERY_ATTEMPTS
        );
        self.rekey_tunnel(true).await
    }

    async fn delete_sa(&mut self) -> anyhow::Result<()> {
        Ok(self.service.delete_sa().await?)
    }

    fn save_ike_session(&mut self) -> anyhow::Result<()> {
        let office_mode = OfficeMode {
            ccc_session: self.ccc_session.clone().into(),
            username: self.username.clone(),
            ip_address: self.ipsec_session.address,
            netmask: self.ipsec_session.netmask,
            dns: self.ipsec_session.dns.clone(),
            domains: self.ipsec_session.domains.clone(),
        };

        let data = self.service.session().save(Some(&office_mode))?;

        let _ = self.store(self.ike_socket.is_none()).delete();
        self.store(self.ike_socket.is_some()).save(&data)
    }

    /// A session is restored over the transport it was negotiated on, so each has its own table.
    fn store(&self, udp: bool) -> SessionStore {
        let table = if udp { UDP_SESSION_TABLE } else { TCPT_SESSION_TABLE };
        SessionStore::new(table, self.params.profile_id, self.params.server_name.clone())
    }

    async fn load_ike_session(&mut self) -> anyhow::Result<OfficeMode> {
        let data = match self.store(self.ike_socket.is_some()).load() {
            Ok(data) => data,
            Err(e) if self.ike_socket.is_some() => match self.store(false).load() {
                Ok(data) => {
                    debug!("Restoring an IKE session negotiated over TCPT");
                    self.use_tcpt_ike().await?;
                    data
                }
                Err(_) => return Err(e),
            },
            Err(e) => return Err(e),
        };

        let office_mode = self
            .service
            .session()
            .load(&data)?
            .filter(|office_mode| !office_mode.ccc_session.is_empty())
            .context("Empty CCC session!")?;

        debug!(
            "Loaded IKE session of {}, address {}",
            office_mode.username, office_mode.ip_address
        );

        Ok(office_mode)
    }

    async fn do_restore_session(&mut self) -> anyhow::Result<Arc<TunnelSession>> {
        let office_mode = self.load_ike_session().await?;

        self.ipsec_session.ike_lifetime = self.service.session().lifetime();
        self.ipsec_session.ike_timestamp =
            Timestamp::from_second(self.service.session().timestamp() as i64).unwrap_or_else(|_| Timestamp::now());
        self.ipsec_session.initiator_spi = self.service.session().initiator_spi();
        self.ipsec_session.responder_spi = self.service.session().responder_spi();

        match self.do_session_exchange(office_mode.username.clone()).await {
            Ok(session) => Ok(session),
            Err(e) => {
                warn!("OM session exchange failed: {}, reusing previous settings", e);

                self.ccc_session = office_mode.ccc_session.into();
                self.username = office_mode.username;
                self.ipsec_session.address = office_mode.ip_address;
                self.ipsec_session.netmask = office_mode.netmask;
                self.ipsec_session.dns = office_mode.dns;
                self.ipsec_session.domains = office_mode.domains;

                self.do_esp_proposal().await?;

                Ok(self.new_session())
            }
        }
    }

    fn new_session(&self) -> Arc<TunnelSession> {
        Arc::new(TunnelSession {
            session_id: self.ccc_session.clone(),
            state: SessionState::Authenticated(AuthenticatedSession::IPsecSession(self.ipsec_session.clone())),
            username: Some(self.username.clone()),
        })
    }

    /// IKE shares the NAT-T socket with ESP (RFC 3948) unless ESP itself runs over TCPT.
    async fn new_service(
        params: &TunnelParams,
        info: &GatewayInformation,
        ike_transport: TransportType,
        current_socket: Option<&IkeSocket>,
    ) -> anyhow::Result<(Ikev1Service, Option<IkeSocket>)> {
        let identity = auth::new_identity(params, info)?;

        let ikev1_session = Ikev1Session::new(identity, SessionType::Initiator)?;

        let (transport, ike_socket): (Box<dyn IsakmpTransport<Ikev1Message> + Send + Sync>, _) =
            match (ike_transport, current_socket) {
                (TransportType::Tcpt, _) => {
                    let address = util::server_name_with_port(&params.server_name, info.connectivity_info.tcpt_port);
                    let tcpt_address = address.to_socket_addrs()?.next().context("No address!")?;

                    (
                        Box::new(TcptTransport::new(
                            TcptDataType::Ike,
                            tcpt_address,
                            ikev1_session.new_codec(),
                        )),
                        None,
                    )
                }
                (_, Some(current)) => {
                    let (ike_socket, transport) = current.reuse(ikev1_session.new_codec());
                    (Box::new(transport), Some(ike_socket))
                }
                (_, None) => {
                    let address = util::server_name_with_port(&params.server_name, info.connectivity_info.natt_port);
                    let natt_address = address.to_socket_addrs()?.next().context("No address!")?;

                    let (ike_socket, transport) =
                        IkeSocket::connect(natt_address, ike_transport, ikev1_session.new_codec()).await?;

                    (Box::new(transport), Some(ike_socket))
                }
            };

        Ok((Ikev1Service::new(transport, ikev1_session)?, ike_socket))
    }

    /// A fresh service for a new login, back on the transport ESP was probed for.
    async fn reset_service(&mut self) -> anyhow::Result<()> {
        self.rebuild_service(self.esp_transport).await
    }

    /// Moves IKE to TCPT, leaving ESP on the transport it was probed for.
    async fn use_tcpt_ike(&mut self) -> anyhow::Result<()> {
        self.rebuild_service(TransportType::Tcpt).await
    }

    async fn rebuild_service(&mut self, ike_transport: TransportType) -> anyhow::Result<()> {
        let info = self.gateway_connector.get_gateway_information().await?;
        let (service, ike_socket) =
            Self::new_service(&self.params, &info, ike_transport, self.ike_socket.as_ref()).await?;

        self.service = service;
        self.ike_socket = ike_socket;

        Ok(())
    }

    /// Main mode up to the gateway's first authentication step.
    async fn do_phase1(&mut self) -> anyhow::Result<(Option<AttributesPayload>, u32)> {
        let my_address = Platform::get().new_network_interface().get_default_ipv4().await?;
        self.service.propose_sa(self.params.ike_lifetime).await?;
        self.service.exchange_keys(my_address, self.gateway_address).await?;

        self.ipsec_session.ike_lifetime = self.service.session().lifetime();
        self.ipsec_session.ike_timestamp =
            Timestamp::from_second(self.service.session().timestamp() as i64).unwrap_or_else(|_| Timestamp::now());
        self.ipsec_session.initiator_spi = self.service.session().initiator_spi();
        self.ipsec_session.responder_spi = self.service.session().responder_spi();

        let info = self.gateway_connector.get_gateway_information().await?;

        let machine_name = if self.service.session().hybrid_auth()
            && let Some(cert) = self.service.session().client_certificate()
        {
            auth::machine_name(&*cert)
        } else {
            None
        };

        debug!("Machine name: {:?}", machine_name);

        let realm_expr = auth::auth_blob(&self.params, &info, machine_name)?;

        trace!("Authentication blob: {}", realm_expr);

        let certificate_validation = auth::certificate_validation(&self.params, &info).await?;
        let server_ip = auth::certificate_server_ip(&certificate_validation, &info);

        let identity_request = IdentityRequest {
            auth_blob: realm_expr.to_string(),
            certificate_validation,
            server_name: Some(util::server_host(&self.params.server_name).to_owned()),
            server_ip,
            with_mfa: info
                .is_multi_factor_login_type(&self.params.login_type, self.params.user_defined_factor.as_deref()),
        };

        self.service
            .exchange_identities(identity_request)
            .await
            .map_err(|e| match e.kind() {
                ErrorKind::Timeout => IdentityTimeout.into(),
                _ => e.into(),
            })
    }

    /// Phase 1 over UDP, which the NAT-T probe found open, times out on a path that drops IP fragments:
    /// the SA proposal and the certificate round both exceed the MTU. TCPT gets past it.
    async fn do_phase1_with_fallback(&mut self) -> anyhow::Result<(Option<AttributesPayload>, u32)> {
        match self.do_phase1().await {
            Err(e)
                if (ike_error_kind(&e) == Some(ErrorKind::Timeout) || e.is::<IdentityTimeout>())
                    && self.ike_socket.is_some()
                    && self.params.transport_type == TransportType::AutoDetect =>
            {
                warn!("IKE phase 1 over UDP timed out: {}, retrying over TCPT", e);
                self.use_tcpt_ike().await?;
                self.do_phase1().await
            }
            result => result,
        }
    }
}

#[async_trait]
impl TunnelConnector for Ikev1TunnelConnector {
    async fn authenticate(&mut self) -> anyhow::Result<Arc<TunnelSession>> {
        if let (Some(attrs_reply), message_id) = self.do_phase1_with_fallback().await? {
            self.last_message_id = message_id;

            self.process_auth_attributes(attrs_reply).await
        } else {
            let result = self.do_session_exchange(self.params.user_name.clone()).await?;

            Ok(result)
        }
    }

    async fn delete_session(&mut self) -> anyhow::Result<()> {
        let udp = self.store(true).delete();
        self.store(false).delete().and(udp)
    }

    async fn restore_session(&mut self) -> anyhow::Result<Arc<TunnelSession>> {
        match self.do_restore_session().await {
            Ok(result) => Ok(result),
            Err(e) => {
                let _ = self.delete_session().await;
                self.reset_service().await?;
                Err(e)
            }
        }
    }

    async fn challenge_code(
        &mut self,
        session: Arc<TunnelSession>,
        user_name: &str,
        user_input: &str,
    ) -> anyhow::Result<Arc<TunnelSession>> {
        if session.requires_user_name() {
            let session = self.send_challenge_input(user_name).await?;
            if !session.is_pending_password() {
                return Ok(session);
            }
        }
        self.send_challenge_input(user_input).await
    }

    async fn create_tunnel(
        &mut self,
        session: Arc<TunnelSession>,
        command_sender: Sender<TunnelCommand>,
    ) -> anyhow::Result<Box<dyn VpnTunnel + Send>> {
        self.command_sender = Some(command_sender);
        self.unverified_sa = true;
        self.keepalive_failures = 0;
        self.recovery_attempts = 0;
        let result: anyhow::Result<Box<dyn VpnTunnel + Send>> = match self.esp_transport {
            TransportType::Kernel => Ok(Box::new(
                NativeIPsecTunnel::create(
                    self.params.clone(),
                    session,
                    self.gateway_connector.clone(),
                    self.ike_socket.clone(),
                )
                .await?,
            )),
            TransportType::Tcpt => Ok(Box::new(
                TcptIPsecTunnel::create(self.params.clone(), session, self.gateway_connector.clone()).await?,
            )),
            TransportType::Udp => Ok(Box::new(
                UdpIPsecTunnel::create(
                    self.params.clone(),
                    session,
                    self.gateway_connector.clone(),
                    self.ike_socket.clone(),
                )
                .await?,
            )),
            _ => Err(anyhow!(tr!("error-invalid-transport-type"))),
        };

        if let Err(ref e) = result {
            warn!("Create tunnel failed: {}", e);
            let _ = self.delete_session().await;
        }

        result
    }

    async fn terminate_tunnel(&mut self, signout: bool) -> anyhow::Result<()> {
        if let Some(sender) = self.command_sender.take() {
            let _ = sender.send(TunnelCommand::Terminate(signout)).await;
        }
        Ok(())
    }

    async fn handle_tunnel_event(&mut self, event: TunnelEvent) -> anyhow::Result<()> {
        match event {
            TunnelEvent::Connected(_) => {
                debug!("Tunnel connected");
            }
            TunnelEvent::Disconnected => {
                debug!("Tunnel disconnected");
                let _ = self.delete_sa().await;
            }
            // a tunnel's events may still be in flight after it is gone
            TunnelEvent::RekeyCheck | TunnelEvent::IkeMessagePending if self.command_sender.is_none() => {}
            TunnelEvent::RekeyCheck => {
                if self.ike_socket.is_some() {
                    self.handle_peer_messages().await?;
                }
                if self.command_sender.is_some() {
                    self.rekey_tunnel(false).await?;
                }
            }
            TunnelEvent::RemoteControlData(data) => {
                self.parse_isakmp(data).await?;
            }
            TunnelEvent::IkeMessagePending => {
                self.handle_peer_messages().await?;
            }
            TunnelEvent::Rekeyed(_) => {
                debug!("Tunnel rekeyed");
            }
            TunnelEvent::Rtt(_) => {
                self.unverified_sa = false;
                self.keepalive_failures = 0;
                self.recovery_attempts = 0;
            }
            TunnelEvent::KeepaliveFailed => {
                self.on_keepalive_failed().await?;
            }
        }
        Ok(())
    }

    async fn rekey(&mut self) -> anyhow::Result<()> {
        self.rekey_tunnel(true).await
    }
}

impl Drop for Ikev1TunnelConnector {
    fn drop(&mut self) {
        std::thread::scope(|s| {
            s.spawn(|| {
                util::block_on(async {
                    self.delete_sa().await?;
                    self.terminate_tunnel(false).await
                })
            });
        });
    }
}
