use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs},
    sync::Arc,
    time::{Duration, SystemTime},
};

use anyhow::{Context, anyhow};
use async_trait::async_trait;
use bytes::Bytes;
use i18n::tr;
use ipsec_ike::{
    ErrorKind,
    ikev2::{
        config::Ikev2Config,
        message::Ikev2Message,
        model::{EapType, NotifyType},
        payload::TrafficSelector,
        service::{AuthPrompt, AuthResult, Ikev2AuthRequest, Ikev2Service, Ikev2Step, PeerRequest},
        session::Ikev2Session,
    },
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

// How long a rekey check waits for a request the gateway may have opened. Over UDP a request
// wakes the connector as it arrives; over TCPT nothing reads the connection in between.
const PEER_REQUEST_POLL: Duration = Duration::from_millis(200);

fn is_transport_failure(error: &anyhow::Error) -> bool {
    matches!(ike_error_kind(error), Some(ErrorKind::Timeout | ErrorKind::Io))
}

fn identity_timeout(error: anyhow::Error) -> anyhow::Error {
    match ike_error_kind(&error) {
        Some(ErrorKind::Timeout) => anyhow!(tr!("error-identity-timeout")),
        _ => error,
    }
}

pub struct Ikev2TunnelConnector {
    params: Arc<TunnelParams>,
    service: Ikev2Service,
    session: Ikev2Session,
    gateway_address: SocketAddrV4,
    ccc_session: SessionId,
    username: String,
    ipsec_session: IPsecSession,
    awaiting_username: bool,
    last_rekey: Option<SystemTime>,
    last_address_renewal: Option<SystemTime>,
    command_sender: Option<Sender<TunnelCommand>>,
    esp_transport: TransportType,
    ike_socket: Option<IkeSocket>,
    gateway_connector: Arc<dyn GatewayConnector + Send + Sync>,
}

impl Ikev2TunnelConnector {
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

        let SocketAddr::V4(gateway_address) = socket.peer_addr()? else {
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

        let (service, session, ike_socket) = Self::new_service(&params, &info, esp_transport, None).await?;

        Ok(Self {
            params,
            service,
            session,
            gateway_address,
            ccc_session: SessionId::default(),
            username: String::new(),
            ipsec_session: IPsecSession {
                version: IkeVersion::V2,
                ..Default::default()
            },
            awaiting_username: false,
            last_rekey: None,
            last_address_renewal: None,
            command_sender: None,
            esp_transport,
            ike_socket,
            gateway_connector,
        })
    }

    async fn new_service(
        params: &TunnelParams,
        info: &GatewayInformation,
        esp_transport: TransportType,
        current_socket: Option<&IkeSocket>,
    ) -> anyhow::Result<(Ikev2Service, Ikev2Session, Option<IkeSocket>)> {
        let identity = auth::new_identity(params, info)?;

        let session = Ikev2Session::new(identity, SessionType::Initiator)?;

        let (transport, ike_socket): (Box<dyn IsakmpTransport<Ikev2Message> + Send + Sync>, _) =
            match (esp_transport, current_socket) {
                (TransportType::Tcpt, _) => {
                    let address = util::server_name_with_port(&params.server_name, info.connectivity_info.tcpt_port);
                    let tcpt_address = address.to_socket_addrs()?.next().context("No address!")?;

                    (
                        Box::new(TcptTransport::new(TcptDataType::Ike, tcpt_address, session.new_codec())),
                        None,
                    )
                }
                (_, Some(current)) => {
                    let (ike_socket, transport) = current.reuse(session.new_codec());
                    (Box::new(transport), Some(ike_socket))
                }
                (_, None) => {
                    let address = util::server_name_with_port(&params.server_name, info.connectivity_info.natt_port);
                    let natt_address = address.to_socket_addrs()?.next().context("No address!")?;

                    let (ike_socket, transport) =
                        IkeSocket::connect(natt_address, esp_transport, session.new_codec()).await?;

                    (Box::new(transport), Some(ike_socket))
                }
            };

        let service = Ikev2Service::new(transport, session.clone(), Ikev2Config::check_point())?;

        Ok((service, session, ike_socket))
    }

    async fn do_authenticate(&mut self, username: String) -> anyhow::Result<Arc<TunnelSession>> {
        let result = self.try_authenticate(username.clone()).await;

        let Err(error) = result else {
            return result;
        };

        if self.params.transport_type == TransportType::AutoDetect
            && self.esp_transport != TransportType::Tcpt
            && is_transport_failure(&error)
        {
            warn!("IKE exchange over UDP failed: {}, retrying over TCPT", error);

            let info = self.gateway_connector.get_gateway_information().await?;
            let (service, session, ike_socket) =
                Self::new_service(&self.params, &info, TransportType::Tcpt, None).await?;

            self.service = service;
            self.session = session;
            self.ike_socket = ike_socket;
            self.esp_transport = TransportType::Tcpt;

            return self.try_authenticate(username).await.map_err(identity_timeout);
        }

        Err(identity_timeout(error))
    }

    async fn try_authenticate(&mut self, username: String) -> anyhow::Result<Arc<TunnelSession>> {
        let my_address = Platform::get().new_network_interface().get_default_ipv4().await?;

        let sa_init = self
            .service
            .init_ike_sa(SocketAddrV4::new(my_address, 0), self.gateway_address)
            .await?;

        debug!(
            "IKE SA established, local NAT: {}, remote NAT: {}",
            sa_init.local_nat, sa_init.remote_nat
        );

        self.ipsec_session.initiator_spi = self.session.initiator_spi();
        self.ipsec_session.responder_spi = self.session.responder_spi();

        let info = self.gateway_connector.get_gateway_information().await?;

        let machine_name = if self.session.hybrid_auth()
            && let Some(cert) = self.session.client_certificate()
        {
            auth::machine_name(&*cert)
        } else {
            None
        };

        debug!("Machine name: {:?}", machine_name);

        let auth_blob = auth::auth_blob(&self.params, &info, machine_name.clone())?;

        trace!("Authentication blob: {}", auth_blob);

        self.username = username.clone();

        let certificate_validation = auth::certificate_validation(&self.params, &info).await?;
        let server_ip = auth::certificate_server_ip(&certificate_validation, &info);

        let step = self
            .service
            .authenticate(Ikev2AuthRequest {
                username,
                auth_blob: auth_blob.to_string(),
                machine_name,
                certificate_validation,
                server_name: Some(util::server_host(&self.params.server_name).to_owned()),
                server_ip,
            })
            .await?;

        self.process_step(step).await
    }

    async fn process_step(&mut self, mut step: Ikev2Step) -> anyhow::Result<Arc<TunnelSession>> {
        loop {
            match step {
                // RFC 3748 §5.1: the identity is ours to state, not something to ask the user for.
                Ikev2Step::NeedsChallenge(ref prompt) if prompt.eap_type() == Some(EapType::Identity) => {
                    debug!("Answering the EAP identity request");
                    step = self
                        .service
                        .answer_challenge(Bytes::from(self.username.clone().into_bytes()))
                        .await?;
                }
                Ikev2Step::NeedsChallenge(prompt) => break self.new_challenge(&prompt),
                Ikev2Step::Done(result) => break self.finish_auth(*result),
            }
        }
    }

    fn new_challenge(&mut self, prompt: &AuthPrompt) -> anyhow::Result<Arc<TunnelSession>> {
        debug!("Challenge requested, EAP type: {:?}", prompt.eap_type());

        let parts = prompt
            .data()
            .split(|c| *c == b'\0')
            .map(|p| String::from_utf8_lossy(p).trim().to_owned())
            .collect::<Vec<_>>();

        let text = parts.first().cloned().unwrap_or_default();

        debug!("Challenge msg: {}", text);

        let challenge = match parts.get(1).filter(|msg_obj| !msg_obj.is_empty()) {
            Some(msg_obj) => {
                trace!("msg_obj: {}", msg_obj);
                auth::challenge_from_msg_obj(&msg_obj.parse::<MsgObj>()?)?
            }
            None if text.starts_with("https://") => MfaChallenge {
                mfa_type: MfaType::IdentityProvider,
                prompt: text,
                user_name_required: false,
            },
            None => MfaChallenge {
                mfa_type: MfaType::PasswordInput,
                prompt: if text.is_empty() { tr!("label-password") } else { text },
                user_name_required: false,
            },
        };

        Ok(Arc::new(TunnelSession {
            session_id: self.ccc_session.clone(),
            state: SessionState::PendingChallenge(challenge),
            username: None,
        }))
    }

    fn finish_auth(&mut self, result: AuthResult) -> anyhow::Result<Arc<TunnelSession>> {
        let username = result
            .auth_log
            .and_then(|m| String::from_utf8_lossy(&m).split_once('\0').map(|(_, m)| m.to_owned()))
            .and_then(|m| m.parse::<MsgObj>().ok())
            .and_then(|msg| msg.authenticated_user().map(ToOwned::to_owned))
            .unwrap_or_else(|| self.params.user_name.clone());
        debug!("Authenticated username: {}", username);

        let office_mode = result
            .office_mode
            .filter(|office_mode| !office_mode.ccc_session.is_empty())
            .with_context(|| tr!("error-no-om-session"))?;

        self.ccc_session = office_mode.ccc_session.into();
        self.username = username;
        self.ipsec_session.address = office_mode.ip_address;
        self.ipsec_session.netmask = if office_mode.netmask.is_unspecified() {
            Ipv4Addr::BROADCAST
        } else {
            office_mode.netmask
        };
        self.ipsec_session.dns = office_mode.dns;
        self.ipsec_session.domains = office_mode.domains;

        let ike_lifetime = self.ike_lifetime();

        self.ipsec_session.lifetime = DEFAULT_ESP_LIFETIME;
        self.last_address_renewal = Some(SystemTime::now());
        self.ipsec_session.ike_lifetime = ike_lifetime;
        self.last_rekey = Some(SystemTime::now());
        self.ipsec_session.ike_timestamp =
            Timestamp::from_second(self.session.timestamp() as i64).unwrap_or_else(|_| Timestamp::now());
        // The gateway's own lease, far shorter than the IKE SA: the captured
        // one is 15 minutes against 8 hours, and it is renewed on its own
        // schedule in `renew_address_lease`.
        self.ipsec_session.address_lifetime = self
            .params
            .ip_lease_time
            .or(result.address_expiry)
            .unwrap_or(ike_lifetime);
        self.ipsec_session.esp_in = self.session.esp_in();
        self.ipsec_session.esp_out = self.session.esp_out();
        self.ipsec_session.transport_type = self.esp_transport;

        debug!("OM IP address: {}", self.ipsec_session.address);
        debug!("OM IP netmask: {}", self.ipsec_session.netmask);
        debug!("OM DNS servers: {:?}", self.ipsec_session.dns);
        debug!("OM search domains: {:?}", self.ipsec_session.domains);
        debug!("IKE SA lifetime: {} seconds", ike_lifetime.as_secs());
        debug!(
            "Office mode address lifetime: {} seconds",
            self.ipsec_session.address_lifetime.as_secs()
        );
        debug!(
            "ESP SPI: {:08x}, {:08x}",
            self.ipsec_session.esp_in.spi, self.ipsec_session.esp_out.spi
        );

        self.persist_session();

        self.set_traffic_selectors(result.ts_r);

        Ok(self.new_session())
    }

    /// Without a selector to route, the tunnel falls back to the CCC client settings.
    fn set_traffic_selectors(&mut self, selectors: Vec<TrafficSelector>) {
        let selector_address = |data: &Bytes| {
            <[u8; 4]>::try_from(data.as_ref())
                .map(|octets| Ipv4Addr::from(octets).to_string())
                .unwrap_or_else(|_| hex::encode(data))
        };

        for selector in &selectors {
            debug!(
                "Remote traffic selector: {} - {}",
                selector_address(&selector.start_address),
                selector_address(&selector.end_address)
            );
        }

        self.ipsec_session.traffic_selectors =
            Some(selectors).filter(|selectors| util::traffic_selectors_to_subnets(selectors).next().is_some());
    }

    fn new_session(&self) -> Arc<TunnelSession> {
        Arc::new(TunnelSession {
            session_id: self.ccc_session.clone(),
            state: SessionState::Authenticated(AuthenticatedSession::IPsecSession(self.ipsec_session.clone())),
            username: Some(self.username.clone()),
        })
    }

    async fn on_rekey_check(&mut self) -> anyhow::Result<()> {
        if !Platform::get().new_network_interface().is_online() {
            return Ok(());
        }

        if self.ipsec_session.ike_timestamp + self.ipsec_session.ike_lifetime <= Timestamp::now() {
            info!("IKE SA expired, disconnecting tunnel");
            let _ = self.terminate_tunnel(false).await;
            return Ok(());
        }

        self.handle_peer_requests(PEER_REQUEST_POLL).await?;

        self.renew_address_lease().await?;

        let lifetime = self
            .ipsec_session
            .lifetime
            .saturating_sub(ESP_LIFETIME_LEEWAY)
            .max(ESP_LIFETIME_LEEWAY);

        let due = self
            .last_rekey
            .is_some_and(|last| SystemTime::now().duration_since(last).unwrap_or(lifetime) >= lifetime);

        if due {
            self.rekey_tunnel().await?;
        }

        Ok(())
    }

    async fn handle_peer_requests(&mut self, timeout: Duration) -> anyhow::Result<()> {
        loop {
            let request = match self.service.poll_request(timeout).await {
                Ok(Some(request)) => request,
                Ok(None) => break,
                Err(e) => {
                    warn!("Cannot receive a peer request: {:#}", e);
                    break;
                }
            };

            let peer_request = self.service.handle_request(&request).await?;
            debug!("Peer request received: {:?}", peer_request);
            match peer_request {
                PeerRequest::ChildSaRekeyed => {
                    self.apply_new_child_sa().await?;
                    self.persist_session();
                }
                PeerRequest::IkeSaRekeyed => self.apply_new_ike_sa(),
                PeerRequest::Deleted => {
                    info!("Gateway deleted the SA, disconnecting tunnel");
                    return self.terminate_tunnel(false).await;
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn apply_new_ike_sa(&mut self) {
        self.ipsec_session.initiator_spi = self.session.initiator_spi();
        self.ipsec_session.responder_spi = self.session.responder_spi();
        self.ipsec_session.ike_timestamp =
            Timestamp::from_second(self.session.timestamp() as i64).unwrap_or_else(|_| Timestamp::now());

        debug!(
            "New IKE SPI: {:016x}, {:016x}",
            self.ipsec_session.initiator_spi, self.ipsec_session.responder_spi
        );

        self.persist_session();
    }

    async fn renew_address_lease(&mut self) -> anyhow::Result<()> {
        let lifetime = self.ipsec_session.address_lifetime;

        if lifetime.is_zero() {
            return Ok(());
        }

        let due = self
            .last_address_renewal
            .is_some_and(|last| SystemTime::now().duration_since(last).unwrap_or(lifetime) >= lifetime / 2);

        if !due {
            return Ok(());
        }

        let lease = self.service.renew_office_mode(self.ipsec_session.address).await?;

        self.last_address_renewal = Some(SystemTime::now());
        self.persist_session();

        if let Some(expiry) = lease.expiry {
            self.ipsec_session.address_lifetime = self.params.ip_lease_time.unwrap_or(expiry);
        }

        let address_changed = lease.address != self.ipsec_session.address;

        self.ipsec_session.address = lease.address;
        if let Some(netmask) = lease.netmask {
            self.ipsec_session.netmask = netmask;
        }

        // The data path only needs telling when the address moved — it replaces
        // the interface's address on a rekey command, and a renewal that keeps
        // the same one would otherwise stall the tunnel for nothing.
        match address_changed {
            true => {
                info!("Office mode address changed to {}", lease.address);
                self.apply_new_child_sa().await
            }
            false => Ok(()),
        }
    }

    fn ike_lifetime(&self) -> Duration {
        // N(AUTH_LIFETIME) is the *IKE* SA's; the child SA has no negotiated
        // lifetime of its own and is rekeyed on our own schedule.
        match self.session.lifetime() {
            lifetime if lifetime.is_zero() => self.params.ike_lifetime,
            lifetime => lifetime,
        }
    }

    fn store(&self) -> SessionStore {
        // its own table: the blob is IKEv2's format, and a profile that switches
        // version must not be handed the other's bytes
        SessionStore::new("ikev2_session", self.params.profile_id, self.params.server_name.clone())
    }

    fn persist_session(&mut self) {
        if !self.params.ike_persist {
            return;
        }

        if let Err(e) = self.save_ike_session() {
            warn!("Cannot save IKE session: {}", e);
        }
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

        let data = self.service.save_session(Some(&office_mode))?;

        self.store().save(&data)
    }

    async fn do_restore_session(&mut self, data: &[u8]) -> anyhow::Result<Arc<TunnelSession>> {
        let office_mode = self
            .service
            .load_session(data)?
            .filter(|office_mode| !office_mode.ccc_session.is_empty())
            .context("Empty CCC session!")?;

        debug!(
            "Loaded IKE session of {}, address {}",
            office_mode.username, office_mode.ip_address
        );

        self.ccc_session = office_mode.ccc_session.into();
        self.username = office_mode.username;

        self.ipsec_session.initiator_spi = self.session.initiator_spi();
        self.ipsec_session.responder_spi = self.session.responder_spi();
        self.ipsec_session.ike_lifetime = self.ike_lifetime();
        self.ipsec_session.ike_timestamp =
            Timestamp::from_second(self.session.timestamp() as i64).unwrap_or_else(|_| Timestamp::now());

        anyhow::ensure!(
            self.ipsec_session.ike_timestamp + self.ipsec_session.ike_lifetime > Timestamp::now(),
            "Saved IKE session has expired"
        );

        self.ipsec_session.address = office_mode.ip_address;
        self.ipsec_session.netmask = office_mode.netmask;
        self.ipsec_session.dns = office_mode.dns;
        self.ipsec_session.domains = office_mode.domains;
        self.ipsec_session.lifetime = DEFAULT_ESP_LIFETIME;
        self.ipsec_session.transport_type = self.esp_transport;

        // replaces the child SA the saved session left on the gateway, or creates
        // one when the gateway has dropped it
        let mut child_sa = self.service.rekey_child_sa().await?;

        // The gateway leaves a CFG_REQUEST unanswered while the IKE SA carries
        // no child SA, so the lease can only be renewed once one exists.
        let lease = self.service.renew_office_mode(self.ipsec_session.address).await?;

        if lease.address != self.ipsec_session.address {
            info!("Office mode address changed to {}", lease.address);
            child_sa = self.service.rekey_child_sa().await?;
        }

        self.ipsec_session.address = lease.address;
        if let Some(netmask) = lease.netmask {
            self.ipsec_session.netmask = netmask;
        }
        self.ipsec_session.address_lifetime = self
            .params
            .ip_lease_time
            .or(lease.expiry)
            .unwrap_or(self.ipsec_session.ike_lifetime);

        self.set_traffic_selectors(child_sa.ts_r);

        self.ipsec_session.esp_in = self.session.esp_in();
        self.ipsec_session.esp_out = self.session.esp_out();

        let now = SystemTime::now();
        self.last_rekey = Some(now);
        self.last_address_renewal = Some(now);

        self.persist_session();

        Ok(self.new_session())
    }

    async fn rekey_tunnel(&mut self) -> anyhow::Result<()> {
        debug!("Rekeying the child SA");

        self.service.rekey_child_sa().await?;
        self.apply_new_child_sa().await?;
        self.persist_session();

        Ok(())
    }

    async fn apply_new_child_sa(&mut self) -> anyhow::Result<()> {
        self.ipsec_session.esp_in = self.session.esp_in();
        self.ipsec_session.esp_out = self.session.esp_out();
        self.last_rekey = Some(SystemTime::now());

        debug!(
            "New ESP SPI: {:08x}, {:08x}",
            self.ipsec_session.esp_in.spi, self.ipsec_session.esp_out.spi
        );

        match self.command_sender {
            Some(ref sender) => Ok(sender.send(TunnelCommand::ReKey(self.ipsec_session.clone())).await?),
            None => Err(anyhow!(tr!("error-no-sender"))),
        }
    }
}

#[async_trait]
impl TunnelConnector for Ikev2TunnelConnector {
    async fn authenticate(&mut self) -> anyhow::Result<Arc<TunnelSession>> {
        // IDi travels in the first IKE_AUTH request, so unlike IKEv1 the gateway never gets a chance to ask for the username later.
        let info = self.gateway_connector.get_gateway_information().await?;

        let username = if info.is_identity_provider_login_type(&self.params.login_type)
            || info.is_certificate_login_type(&self.params.login_type, self.params.user_defined_factor.as_deref())
        {
            // identity_provider or certificate login does not need a username
            String::new()
        } else if self.params.user_name.is_empty() {
            self.awaiting_username = true;

            return Ok(Arc::new(TunnelSession {
                session_id: SessionId::default(),
                state: SessionState::PendingChallenge(MfaChallenge {
                    mfa_type: MfaType::PasswordInput,
                    prompt: tr!("label-password"),
                    user_name_required: true,
                }),
                username: None,
            }));
        } else {
            self.params.user_name.clone()
        };

        self.do_authenticate(username).await
    }

    async fn delete_session(&mut self) -> anyhow::Result<()> {
        self.store().delete()
    }

    async fn restore_session(&mut self) -> anyhow::Result<Arc<TunnelSession>> {
        let data = self.store().load()?;

        match self.do_restore_session(&data).await {
            Ok(session) => Ok(session),
            Err(e) => {
                // whatever went wrong, the saved SA is no longer usable, and the
                // service is carrying its keys — both have to go before a login
                let _ = self.delete_session().await;

                let info = self.gateway_connector.get_gateway_information().await?;
                let (service, session, ike_socket) =
                    Self::new_service(&self.params, &info, self.esp_transport, self.ike_socket.as_ref()).await?;

                self.service = service;
                self.session = session;
                self.ike_socket = ike_socket;

                Err(e)
            }
        }
    }

    async fn challenge_code(
        &mut self,
        _session: Arc<TunnelSession>,
        user_name: &str,
        user_input: &str,
    ) -> anyhow::Result<Arc<TunnelSession>> {
        if self.awaiting_username {
            self.awaiting_username = false;
            let session = self.do_authenticate(user_name.trim().to_owned()).await?;
            if !session.is_pending_password() {
                return Ok(session);
            }
        }

        let step = self
            .service
            .answer_challenge(Bytes::copy_from_slice(user_input.trim().as_bytes()))
            .await
            .map_err(|e| {
                // A refused password comes as an EAP failure, or as AUTHENTICATION_FAILED. The same error kind
                // also marks a bad gateway certificate, which says nothing about the password.
                let wrong_password = e
                    .rejection()
                    .is_some_and(|r| r.notify_type == NotifyType::AuthenticationFailed)
                    || (e.kind() == ErrorKind::Authentication
                        && e.to_string().starts_with("EAP authentication failed"));
                if wrong_password {
                    WrongPassword(e.to_string()).into()
                } else {
                    anyhow::Error::from(e)
                }
            })?;

        self.process_step(step).await
    }

    async fn create_tunnel(
        &mut self,
        session: Arc<TunnelSession>,
        command_sender: Sender<TunnelCommand>,
    ) -> anyhow::Result<Box<dyn VpnTunnel + Send>> {
        self.command_sender = Some(command_sender);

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
            // the command server forgets the connector before the tunnel reports
            // that it is down, so the IKE SA cannot wait for the Disconnected event
            if signout {
                let _ = self.service.delete_ike_sa().await;
            }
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

                if self.command_sender.take().is_some() && !self.params.ike_persist {
                    let _ = self.service.delete_ike_sa().await;
                }
            }
            // a tunnel's events may still be in flight after it is gone
            TunnelEvent::RekeyCheck | TunnelEvent::IkeMessagePending if self.command_sender.is_none() => {}
            TunnelEvent::RekeyCheck => {
                self.on_rekey_check().await?;
            }
            TunnelEvent::IkeMessagePending => {
                self.handle_peer_requests(Duration::ZERO).await?;
            }
            TunnelEvent::RemoteControlData(_) => {}
            TunnelEvent::Rekeyed(_) => {}
            TunnelEvent::Rtt(_) | TunnelEvent::KeepaliveFailed => {}
        }
        Ok(())
    }

    async fn rekey(&mut self) -> anyhow::Result<()> {
        self.rekey_tunnel().await
    }
}

impl Drop for Ikev2TunnelConnector {
    fn drop(&mut self) {
        std::thread::scope(|s| {
            s.spawn(|| util::block_on(self.terminate_tunnel(false)));
        });
    }
}

#[cfg(test)]
mod tests {
    use std::{future, io, time::Duration};

    use super::*;

    async fn elapsed() -> anyhow::Error {
        let error = tokio::time::timeout(Duration::ZERO, future::pending::<()>())
            .await
            .unwrap_err();
        ipsec_ike::Error::from(error).into()
    }

    #[tokio::test]
    async fn transport_failures_are_told_apart_from_refusals() {
        assert!(is_transport_failure(&elapsed().await));
        assert!(is_transport_failure(&elapsed().await.context("IKE_SA_INIT")));
        assert!(is_transport_failure(
            &ipsec_ike::Error::from(io::Error::from(io::ErrorKind::ConnectionRefused)).into()
        ));

        // a gateway that answered and refused is not a transport problem:
        // retrying over TCPT would only be refused again
        assert!(!is_transport_failure(
            &ipsec_ike::Error::new(ErrorKind::Authentication, "IKE_AUTH rejected: AuthenticationFailed").into()
        ));
    }

    #[tokio::test]
    async fn only_a_timeout_becomes_the_login_type_hint() {
        assert_eq!(
            identity_timeout(elapsed().await).to_string(),
            tr!("error-identity-timeout")
        );
        assert_eq!(
            identity_timeout(ipsec_ike::Error::new(ErrorKind::Rejected, "INVALID_SYNTAX").into()).to_string(),
            "INVALID_SYNTAX"
        );
    }
}
