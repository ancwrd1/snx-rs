//! The exchanges of IKEv1.

use std::{collections::VecDeque, net::Ipv4Addr, time::Duration};

use byteorder::{BigEndian, ReadBytesExt};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use ipnet::Ipv4Net;
use itertools::iproduct;
use rand::random;
use tokio::time::Instant;
use tracing::{debug, trace, warn};

use crate::{
    certs::validate_peer_certificates,
    crypto::{CipherType, SignatureScheme},
    error::{Context, ErrorKind, Result},
    ikev1::{message::Ikev1Message, model::*, payload::*, session::Ikev1Session},
    message::IKEV1_VERSION,
    model::DataAttribute,
    payload::{BasicPayload, PayloadLike},
    session::IsakmpSession,
    transport::IsakmpTransport,
};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
// Over UDP a lost datagram would otherwise fail the whole exchange. The backoff matches IKEv2's: starting at
// one second, a request is sent four times in its 10 seconds before giving up.
const RETRANSMIT_INITIAL: Duration = Duration::from_secs(1);
const RETRANSMIT_MAX: Duration = Duration::from_secs(16);
// Peer requests waiting for `poll_request`, held while an exchange of ours is outstanding.
const MAX_PENDING_REQUESTS: usize = 16;

fn get_attributes_payload(response: Ikev1Message) -> Result<AttributesPayload> {
    response
        .payloads
        .into_iter()
        .find_map(|p| match p {
            Payload::Attributes(p) => Some(p),
            _ => None,
        })
        .context("No config payload in response!")
}

/// The ESP authentication algorithm and encryption key length of a quick mode transform.
fn esp_transform_keys(transform_id: TransformId, attributes: &[DataAttribute]) -> Result<(EspAuthAlgorithm, usize)> {
    let short_attribute = |attribute_type: EspAttributeType| {
        attributes.iter().find_map(|a| {
            (a.attribute_type == attribute_type.into())
                .then(|| a.as_short())
                .flatten()
        })
    };

    let auth_alg: EspAuthAlgorithm = short_attribute(EspAttributeType::AuthenticationAlgorithm)
        .context("No ESP auth algorithm in transform!")?
        .into();

    let key_len = if transform_id == TransformId::EspAesCbc {
        short_attribute(EspAttributeType::KeyLength).map_or(128, |k| k as usize) / 8
    } else {
        // 3DES key length
        24
    };

    Ok((auth_alg, key_len))
}

/// Whether a transform the peer proposed is one we can run ESP with.
fn is_supported_esp_transform(transform: &TransformPayload) -> bool {
    let encap_supported = transform
        .attributes
        .iter()
        .find(|a| a.attribute_type == EspAttributeType::EncapsulationMode.into())
        .and_then(|a| a.as_short())
        .is_none_or(|mode| {
            matches!(
                EspEncapMode::from(mode),
                EspEncapMode::UdpTunnel | EspEncapMode::CheckpointEspInUdp
            )
        });

    encap_supported
        && esp_transform_keys(transform.transform_id, &transform.attributes).is_ok_and(|(auth_alg, key_len)| {
            auth_alg.to_authentication().is_ok() && CipherType::new_for_esp(transform.transform_id, key_len).is_ok()
        })
}

/// Which message answers an outstanding request. IKEv1 has no response flag, so a peer request arriving
/// meanwhile is told apart by its exchange type and Message ID.
#[derive(Debug, Clone, Copy)]
enum Expected {
    /// RFC 2408 §3.1: the responder answers with the request's own Message ID.
    Reply(ExchangeType, u32),
    /// Check Point drives the authentication transaction from the gateway side, so each of its steps
    /// arrives as a Transaction of the gateway's choosing.
    Transaction,
}

impl Expected {
    fn matches(self, message: &Ikev1Message) -> bool {
        match self {
            Self::Reply(exchange_type, message_id) => {
                message.exchange_type == exchange_type && message.message_id == message_id
            }
            Self::Transaction => message.exchange_type == ExchangeType::Transaction,
        }
    }
}

/// Runs the exchanges of an [`Ikev1Session`] with a Check Point gateway, one phase at a time and in this order:
/// [`propose_sa`](Self::propose_sa), [`exchange_keys`](Self::exchange_keys),
/// [`exchange_identities`](Self::exchange_identities), [`send_attribute`](Self::send_attribute) for each factor
/// the gateway asks for, [`send_om_request`](Self::send_om_request) and [`propose_esp`](Self::propose_esp).
///
/// Then the ESP keys are in the session, and what the gateway sends on its own comes from
/// [`poll_request`](Self::poll_request).
pub struct Ikev1Service {
    socket_timeout: Duration,
    transport: Box<dyn IsakmpTransport<Ikev1Message> + Send + Sync>,
    session: Ikev1Session,
    pending: VecDeque<Ikev1Message>,
}

impl Ikev1Service {
    /// A service for a new session, or for one restored with [`IsakmpSession::load`].
    pub fn new(transport: Box<dyn IsakmpTransport<Ikev1Message> + Send + Sync>, session: Ikev1Session) -> Result<Self> {
        Ok(Self {
            socket_timeout: DEFAULT_TIMEOUT,
            transport,
            session,
            pending: VecDeque::new(),
        })
    }

    /// The session, which shares its state with all of its clones.
    pub fn session(&mut self) -> &mut Ikev1Session {
        &mut self.session
    }

    /// Sends a request and waits for its reply, sending it again whenever a backoff interval passes
    /// without one on an unreliable transport.
    async fn request(&mut self, message: &Ikev1Message, expected: Expected) -> Result<Ikev1Message> {
        self.exchange(message, expected, self.socket_timeout, true).await
    }

    async fn exchange(
        &mut self,
        message: &Ikev1Message,
        expected: Expected,
        timeout: Duration,
        retransmit: bool,
    ) -> Result<Ikev1Message> {
        if self.transport.is_reliable() {
            // keeps TCPT's resend over a new connection when a stale one turns out to be reset
            let reply = self.transport.send_receive(message, timeout).await?;
            if expected.matches(&reply) {
                return Ok(reply);
            }
            self.set_aside(reply);
        } else if retransmit {
            self.transport.send_request(message).await?;
        } else {
            self.transport.send(message).await?;
        }

        self.receive_expected(expected, timeout, retransmit).await
    }

    /// Receives the message `expected` within `timeout`, setting aside the peer requests that arrive first
    /// for `poll_request`.
    async fn receive_expected(
        &mut self,
        expected: Expected,
        timeout: Duration,
        retransmit: bool,
    ) -> Result<Ikev1Message> {
        if let Some(index) = self.pending.iter().position(|m| expected.matches(m))
            && let Some(message) = self.pending.remove(index)
        {
            return Ok(message);
        }

        let retransmit = retransmit && !self.transport.is_reliable();
        let deadline = Instant::now() + timeout;
        let mut interval = RETRANSMIT_INITIAL;
        let mut next_retransmit = Instant::now() + interval;
        let mut retransmissions = 0;

        loop {
            let wait = if retransmit {
                deadline.min(next_retransmit)
            } else {
                deadline
            };

            match self
                .transport
                .receive(wait.saturating_duration_since(Instant::now()))
                .await
            {
                Ok(message) if expected.matches(&message) => return Ok(message),
                Ok(message) => self.set_aside(message),
                Err(e) if retransmit && e.kind() == ErrorKind::Timeout && Instant::now() < deadline => {
                    retransmissions += 1;
                    debug!("No response in {:?}, retransmission {}", interval, retransmissions);
                    self.transport.retransmit().await?;
                    interval = (interval * 2).min(RETRANSMIT_MAX);
                    next_retransmit = Instant::now() + interval;
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn set_aside(&mut self, message: Ikev1Message) {
        debug!(
            "Setting aside a peer {:?} message {:08x}",
            message.exchange_type, message.message_id
        );

        if self.pending.len() >= MAX_PENDING_REQUESTS
            && let Some(dropped) = self.pending.pop_front()
        {
            warn!(
                "Too many pending peer messages, dropping {:?} message {:08x}",
                dropped.exchange_type, dropped.message_id
            );
        }
        self.pending.push_back(message);
    }

    /// Returns a message the peer sent on its own, such as a Delete or a quick mode of its own, or `None`
    /// when none arrives in `timeout`. Over UDP these share the socket with the replies to our requests.
    pub async fn poll_request(&mut self, timeout: Duration) -> Result<Option<Ikev1Message>> {
        if let Some(message) = self.pending.pop_front() {
            return Ok(Some(message));
        }

        match self.transport.receive(timeout).await {
            Ok(message) => Ok(Some(message)),
            // nothing to read is the normal case, not a failure
            Err(e) if e.kind() == ErrorKind::Timeout => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn build_ike_sa(&self, lifetime: Duration) -> Result<Ikev1Message> {
        let mut transforms = Vec::new();

        for (alg, key_lengths) in [
            (IkeEncryptionAlgorithm::AesCbc, vec![256, 192, 128]),
            (IkeEncryptionAlgorithm::DesEde3Cbc, vec![0]),
        ] {
            let proposals = iproduct!(
                [
                    IkeHashAlgorithm::Sha512,
                    IkeHashAlgorithm::Sha384,
                    IkeHashAlgorithm::Sha256,
                    IkeHashAlgorithm::Sha,
                    IkeHashAlgorithm::Md5
                ],
                key_lengths,
                [IkeGroupDescription::Oakley14, IkeGroupDescription::Oakley2]
            );

            for (auth, key_len, group) in proposals {
                trace!(
                    "Adding SA transform: auth={:?} key_len={} group={:?}",
                    auth, key_len, group
                );

                let mut attributes = vec![
                    DataAttribute::short(IkeAttributeType::EncryptionAlgorithm.into(), alg.into()),
                    DataAttribute::short(IkeAttributeType::HashAlgorithm.into(), auth.into()),
                    DataAttribute::short(IkeAttributeType::GroupDescription.into(), group.into()),
                    DataAttribute::short(
                        IkeAttributeType::AuthenticationMethod.into(),
                        if self.session.client_certificate().is_some() && !self.session.hybrid_auth() {
                            IkeAuthMethod::RsaSignature.into()
                        } else {
                            IkeAuthMethod::HybridInitRsa.into()
                        },
                    ),
                    DataAttribute::short(IkeAttributeType::LifeType.into(), LifeType::Seconds.into()),
                    DataAttribute::long(
                        IkeAttributeType::LifeDuration.into(),
                        Bytes::copy_from_slice(&(lifetime.as_secs() as u32).to_be_bytes()),
                    ),
                ];

                if key_len != 0 {
                    attributes.push(DataAttribute::short(IkeAttributeType::KeyLength.into(), key_len));
                }

                transforms.push(TransformPayload {
                    transform_num: (transforms.len() + 1) as _,
                    transform_id: TransformId::KeyIke,
                    attributes,
                });
            }
        }

        let proposal = Payload::Proposal(ProposalPayload {
            proposal_num: 1,
            protocol_id: ProtocolId::Isakmp,
            spi: Bytes::default(),
            transforms,
        });

        let sa = Payload::SecurityAssociation(SecurityAssociationPayload {
            doi: 1,
            situation: None,
            payloads: vec![proposal],
        });

        let payloads = vec![
            sa,
            Payload::VendorId(VID_CHECKPOINT.into()),
            Payload::VendorId(VID_NATT.into()),
            Payload::VendorId(VID_EXT_WITH_FLAGS.into()),
            //Payload::VendorId(VID_INITIAL_CONTACT.into()),
            //Payload::VendorId(VID_IPSEC_NAT_T.into()),
            //Payload::VendorId(VID_MS_NT5.into()),
            //Payload::VendorId(VID_FRAGMENTATION.into()),
        ];

        Ok(Ikev1Message {
            initiator_spi: self.session.initiator_spi(),
            responder_spi: 0,
            version: IKEV1_VERSION,
            exchange_type: ExchangeType::IdentityProtection,
            flags: IsakmpFlags::empty(),
            message_id: 0,
            payloads,
        })
    }

    fn build_esp_sa(&self, spi: u32, nonce: &[u8], ipaddr: Ipv4Addr, lifetime: Duration) -> Result<Ikev1Message> {
        let mut transforms = Vec::new();

        for (transform_id, key_lengths) in [
            (TransformId::EspAesCbc, vec![256, 192, 128]),
            (TransformId::Esp3Des, vec![0]),
        ] {
            let proposals = iproduct!(
                [
                    EspAuthAlgorithm::HmacSha256v2,
                    EspAuthAlgorithm::HmacSha256,
                    EspAuthAlgorithm::HmacSha384,
                    EspAuthAlgorithm::HmacSha160,
                    EspAuthAlgorithm::HmacSha96,
                    EspAuthAlgorithm::HmacMd5,
                ],
                [EspEncapMode::UdpTunnel, EspEncapMode::CheckpointEspInUdp],
                key_lengths,
            );
            for (auth, encap, key_len) in proposals {
                trace!(
                    "Adding ESP transform: id={:?} auth={:?} encap={:?} key_len={}",
                    transform_id, auth, encap, key_len
                );

                let mut attributes = vec![
                    DataAttribute::short(EspAttributeType::LifeType.into(), LifeType::Seconds.into()),
                    DataAttribute::long(
                        EspAttributeType::LifeDuration.into(),
                        Bytes::copy_from_slice(&(lifetime.as_secs() as u32).to_be_bytes()),
                    ),
                    DataAttribute::short(EspAttributeType::AuthenticationAlgorithm.into(), auth.into()),
                    DataAttribute::short(EspAttributeType::EncapsulationMode.into(), encap.into()),
                ];
                if key_len != 0 {
                    attributes.push(DataAttribute::short(EspAttributeType::KeyLength.into(), key_len));
                }
                transforms.push(TransformPayload {
                    transform_num: (transforms.len() + 1) as _,
                    transform_id,
                    attributes,
                });
            }
        }

        let proposal = Payload::Proposal(ProposalPayload {
            proposal_num: 1,
            protocol_id: ProtocolId::IpsecEsp,
            spi: Bytes::copy_from_slice(&spi.to_be_bytes()),
            transforms,
        });

        let sa_payload = Payload::SecurityAssociation(SecurityAssociationPayload {
            doi: 0,
            situation: None,
            payloads: vec![proposal],
        });

        let nonce_payload = Payload::Nonce(nonce.into());

        let ip_payload = Payload::Identification(IdentificationPayload {
            id_type: IdentityType::Ipv4Address.into(),
            protocol_id: 0,
            port: 0,
            data: Bytes::copy_from_slice(&u32::from(ipaddr).to_be_bytes()),
        });

        let netmask_payload = Payload::Identification(IdentificationPayload {
            id_type: IdentityType::Ipv4Subnet.into(),
            protocol_id: 0,
            port: 0,
            data: Bytes::copy_from_slice(&0u64.to_be_bytes()),
        });

        let message_id: u32 = random();

        let hash_payload = self.make_hash_from_payloads(
            message_id,
            &[&sa_payload, &nonce_payload, &ip_payload, &netmask_payload],
        )?;

        let message = Ikev1Message {
            initiator_spi: self.session.initiator_spi(),
            responder_spi: self.session.responder_spi(),
            version: IKEV1_VERSION,
            exchange_type: ExchangeType::Quick,
            flags: IsakmpFlags::ENCRYPTION,
            message_id,
            payloads: vec![hash_payload, sa_payload, nonce_payload, ip_payload, netmask_payload],
        };

        Ok(message)
    }

    fn build_delete_sa(&mut self) -> Result<Ikev1Message> {
        let message_id = random();

        let delete_payload = Payload::Delete(DeletePayload {
            doi: 0,
            protocol_id: ProtocolId::Isakmp,
            spi_size: 16,
            spi: vec![
                Bytes::copy_from_slice(self.session.initiator_spi().to_be_bytes().as_slice()),
                Bytes::copy_from_slice(self.session.responder_spi().to_be_bytes().as_slice()),
            ],
        });

        let hash_payload = self.make_hash_from_payloads(message_id, &[&delete_payload])?;

        Ok(Ikev1Message {
            initiator_spi: self.session.initiator_spi(),
            responder_spi: self.session.responder_spi(),
            version: IKEV1_VERSION,
            exchange_type: ExchangeType::Informational,
            flags: IsakmpFlags::empty(),
            message_id,
            payloads: vec![delete_payload, hash_payload],
        })
    }

    fn build_ke(&self, local_ip: Ipv4Addr, gateway_ip: Ipv4Addr) -> Result<Ikev1Message> {
        let ke = Payload::KeyExchange(self.session.initiator().public_key.as_ref().into());
        let nonce = Payload::Nonce(self.session.initiator().nonce.as_ref().into());

        let remote_ip: u32 = gateway_ip.into();

        let hash_r = self.session.hash(&[
            self.session.initiator_spi().to_be_bytes().as_slice(),
            self.session.responder_spi().to_be_bytes().as_slice(),
            remote_ip.to_be_bytes().as_slice(),
            4500u16.to_be_bytes().as_slice(),
        ])?;

        let natd_r_payload = Payload::Natd(BasicPayload::new(hash_r));

        let local_ip: u32 = local_ip.into();

        let hash_i = self.session.hash(&[
            self.session.initiator_spi().to_be_bytes().as_slice(),
            self.session.responder_spi().to_be_bytes().as_slice(),
            local_ip.to_be_bytes().as_slice(),
            &[0, 0],
        ])?;

        let natd_i_payload = Payload::Natd(BasicPayload::new(hash_i));

        let mut payloads = vec![ke, nonce, natd_r_payload, natd_i_payload];

        if let Some(client_cert) = self.session.client_certificate() {
            trace!(
                "Adding client certificate request, issuer: {}",
                client_cert.issuer_name()
            );
            payloads.push(Payload::CertificateRequest(CertificatePayload {
                certificate_type: CertificateType::X509ForSignature,
                data: client_cert.issuer(),
            }));
            payloads.push(Payload::CertificateRequest(CertificatePayload {
                certificate_type: CertificateType::X509ForSignature,
                data: Bytes::default(),
            }));
        }

        Ok(Ikev1Message {
            initiator_spi: self.session.initiator_spi(),
            responder_spi: self.session.responder_spi(),
            version: IKEV1_VERSION,
            exchange_type: ExchangeType::IdentityProtection,
            flags: IsakmpFlags::empty(),
            message_id: 0,
            payloads,
        })
    }

    fn build_id_protection(&self, identity_request: &IdentityRequest) -> Result<Ikev1Message> {
        let id_payload = if !self.session.hybrid_auth()
            && let Some(client_cert) = self.session.client_certificate()
        {
            Payload::Identification(IdentificationPayload {
                id_type: IdentityType::DerAsn1Dn.into(),
                data: client_cert.subject(),
                ..Default::default()
            })
        } else {
            Payload::Identification(IdentificationPayload {
                id_type: IdentityType::UserFqdn.into(),
                ..Default::default()
            })
        };

        let notify_payload = Payload::Notification(NotificationPayload {
            doi: 0,
            protocol_id: ProtocolId::Isakmp,
            message_type: NotifyMessageType::CccAuth,
            spi: self
                .session
                .initiator_spi()
                .to_be_bytes()
                .into_iter()
                .chain(self.session.responder().spi.to_be_bytes())
                .collect(),
            data: Bytes::copy_from_slice(identity_request.auth_blob.as_bytes()),
        });

        let hash_i = self.session.hash_id_i(id_payload.to_bytes().as_ref())?;

        let payloads = if let Some(client_cert) = self.session.client_certificate() {
            let mut payloads = vec![id_payload];

            if self.session.hybrid_auth() {
                debug!("Using hybrid authentication with machine certificate");

                payloads.push(Payload::Hash(BasicPayload::new(hash_i.clone())));

                payloads.extend(client_cert.certs().into_iter().take(1).map(|cert| {
                    Payload::MachineCertificate(CertificatePayload {
                        certificate_type: CertificateType::X509ForSignature,
                        data: cert,
                    })
                }));

                let sig_payload = Payload::MachineSignature(BasicPayload::new(
                    client_cert.sign(SignatureScheme::RsaPkcs1Raw, &hash_i)?,
                ));

                payloads.push(sig_payload);
            } else {
                debug!("Using certificate authentication with user certificate");
                payloads.extend(client_cert.certs().into_iter().map(|cert| {
                    Payload::Certificate(CertificatePayload {
                        certificate_type: CertificateType::X509ForSignature,
                        data: cert,
                    })
                }));

                let sig_payload = Payload::Signature(BasicPayload::new(
                    client_cert.sign(SignatureScheme::RsaPkcs1Raw, &hash_i)?,
                ));

                payloads.push(sig_payload);
            }
            payloads.push(notify_payload);

            payloads
        } else {
            let hash_payload = Payload::Hash(BasicPayload::new(hash_i));
            vec![hash_payload, id_payload, notify_payload]
        };

        Ok(Ikev1Message {
            initiator_spi: self.session.initiator_spi(),
            responder_spi: self.session.responder_spi(),
            version: IKEV1_VERSION,
            exchange_type: ExchangeType::IdentityProtection,
            flags: IsakmpFlags::ENCRYPTION,
            message_id: 0,
            payloads,
        })
    }

    fn build_attribute_request(
        &self,
        identifier: u16,
        message_id: u32,
        attribute_type: ConfigAttributeType,
        data: Bytes,
    ) -> Result<Ikev1Message> {
        let attrs_payload = Payload::Attributes(AttributesPayload {
            attributes_payload_type: AttributesPayloadType::Reply,
            identifier,
            attributes: vec![
                DataAttribute::short(ConfigAttributeType::AuthType.into(), UserAuthType::Generic.into()),
                DataAttribute::long(attribute_type.into(), data),
            ],
        });

        let hash_payload = self.make_hash_from_payloads(message_id, &[&attrs_payload])?;

        Ok(Ikev1Message {
            initiator_spi: self.session.initiator_spi(),
            responder_spi: self.session.responder_spi(),
            version: IKEV1_VERSION,
            exchange_type: ExchangeType::Transaction,
            flags: IsakmpFlags::ENCRYPTION,
            message_id,
            payloads: vec![hash_payload, attrs_payload],
        })
    }

    fn build_ack_cfg(&self, identifier: u16, message_id: u32) -> Result<Ikev1Message> {
        let attrs_payload = Payload::Attributes(AttributesPayload {
            attributes_payload_type: AttributesPayloadType::Ack,
            identifier,
            attributes: vec![DataAttribute::short(ConfigAttributeType::Status.into(), 1)],
        });

        let hash_payload = self.make_hash_from_payloads(message_id, &[&attrs_payload])?;

        Ok(Ikev1Message {
            initiator_spi: self.session.initiator_spi(),
            responder_spi: self.session.responder_spi(),
            version: IKEV1_VERSION,
            exchange_type: ExchangeType::Transaction,
            flags: IsakmpFlags::ENCRYPTION,
            message_id,
            payloads: vec![hash_payload, attrs_payload],
        })
    }

    fn build_om_cfg(&self, address: Option<Ipv4Net>, mac: Option<Bytes>) -> Result<Ikev1Message> {
        let empty_attrs = [
            ConfigAttributeType::Ipv4Dns,
            ConfigAttributeType::AddressExpiry,
            ConfigAttributeType::InternalDomainName,
            ConfigAttributeType::CccSessionId,
            ConfigAttributeType::CccVariableLeaseTime,
            ConfigAttributeType::CccOfficeModeAllowed,
            ConfigAttributeType::CccConnectAllowed,
        ];

        let (address, netmask) = if let Some(address) = address {
            (address.addr(), address.netmask())
        } else {
            (Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED)
        };

        let attributes = empty_attrs
            .into_iter()
            .map(|a| DataAttribute::long(a.into(), Bytes::copy_from_slice(&[0, 0, 0, 0])))
            .chain(Some(DataAttribute::long(
                ConfigAttributeType::MacAddress.into(),
                mac.unwrap_or_else(|| Bytes::copy_from_slice(&random::<[u8; 6]>())),
            )))
            .chain(Some(DataAttribute::long(
                ConfigAttributeType::Ipv4Address.into(),
                Bytes::copy_from_slice(&address.octets()),
            )))
            .chain(Some(DataAttribute::long(
                ConfigAttributeType::Ipv4Netmask.into(),
                Bytes::copy_from_slice(&netmask.octets()),
            )))
            .collect();

        let attrs_payload = Payload::Attributes(AttributesPayload {
            attributes_payload_type: AttributesPayloadType::Request,
            identifier: random(),
            attributes,
        });

        let message_id: u32 = random();

        let hash_payload = self.make_hash_from_payloads(message_id, &[&attrs_payload])?;

        Ok(Ikev1Message {
            initiator_spi: self.session.initiator_spi(),
            responder_spi: self.session.responder_spi(),
            version: IKEV1_VERSION,
            exchange_type: ExchangeType::Transaction,
            flags: IsakmpFlags::ENCRYPTION,
            message_id,
            payloads: vec![hash_payload, attrs_payload],
        })
    }

    /// The HASH payload that authenticates `payloads` in a phase 2 message.
    pub fn make_hash_from_payloads(&self, message_id: u32, payloads: &[&Payload]) -> Result<Payload> {
        Ok(Payload::Hash(BasicPayload::new(self.quick_hash(
            message_id,
            &[],
            payloads,
        )?)))
    }

    /// RFC 2409 §5.5: prf(SKEYID_a, M-ID | prefix | payloads), each payload with its generic header.
    fn quick_hash(&self, message_id: u32, prefix: &[u8], payloads: &[&Payload]) -> Result<Bytes> {
        let mut buf = BytesMut::new();
        for (i, payload) in payloads.iter().enumerate() {
            let data = payload.to_bytes();
            let next_payload = payloads.get(i + 1).map_or(PayloadType::None, |p| p.as_payload_type());
            buf.put_u8(next_payload.into());
            buf.put_u8(0);
            buf.put_u16(4 + data.len() as u16);
            buf.put_slice(&data);
        }
        let data = buf.freeze();

        self.session.prf(
            &self.session.session_keys().skeyid_a,
            &[message_id.to_be_bytes().as_slice(), prefix, &data],
        )
    }

    /// The first exchange of main mode: agrees on the algorithms of the IKE SA, which is to last for `lifetime`.
    pub async fn propose_sa(&mut self, lifetime: Duration) -> Result<SaProposal> {
        debug!("Begin SA proposal");

        let request = self.build_ike_sa(lifetime)?;
        let (proposal, _) = self.send_sa_proposal(request).await?;

        self.session.init_from_sa(proposal.clone())?;

        debug!("End SA proposal");

        Ok(proposal)
    }

    /// Sends an SA payload of the caller's own making, such as to find out what a gateway supports. Returns what the
    /// gateway chose along with its whole answer. The session is not changed.
    pub async fn send_sa_proposal(&mut self, message: Ikev1Message) -> Result<(SaProposal, Ikev1Message)> {
        let sa_bytes = message.payloads[0].to_bytes();

        let response = self
            .request(&message, Expected::Reply(message.exchange_type, message.message_id))
            .await?;

        let attributes = response
            .payloads
            .iter()
            .find_map(|p| match p {
                Payload::SecurityAssociation(payload) => payload.payloads.iter().find_map(|p| match p {
                    Payload::Proposal(proposal) => proposal.transforms.first().map(|t| t.attributes.clone()),
                    _ => None,
                }),
                _ => None,
            })
            .context("No attributes in response!")?;

        let hash_alg: IkeHashAlgorithm = attributes
            .iter()
            .find_map(|a| {
                if a.attribute_type == IkeAttributeType::HashAlgorithm.into() {
                    a.as_short().map(Into::into)
                } else {
                    None
                }
            })
            .context("No hash algorithm in response!")?;

        debug!("Negotiated SA hash algorithm: {:?}", hash_alg);

        let enc_alg: IkeEncryptionAlgorithm = attributes
            .iter()
            .find_map(|a| {
                if a.attribute_type == IkeAttributeType::EncryptionAlgorithm.into() {
                    a.as_short().map(Into::into)
                } else {
                    None
                }
            })
            .context("No hash algorithm in response!")?;

        debug!("Negotiated SA encryption algorithm: {:?}", enc_alg);

        let key_len = if enc_alg == IkeEncryptionAlgorithm::DesEde3Cbc {
            24
        } else {
            attributes
                .iter()
                .find_map(|a| {
                    if a.attribute_type == IkeAttributeType::KeyLength.into() {
                        a.as_short().map(|k| k as usize / 8)
                    } else {
                        None
                    }
                })
                .context("No key length in response!")?
        };

        debug!("Negotiated SA key length: {}", key_len);

        let group: IkeGroupDescription = attributes
            .iter()
            .find_map(|a| {
                if a.attribute_type == IkeAttributeType::GroupDescription.into() {
                    a.as_short().map(Into::into)
                } else {
                    None
                }
            })
            .context("No DH group in response!")?;

        debug!("Negotiated SA group: {:?}", group);

        let lifetime = attributes
            .iter()
            .find_map(|a| match IkeAttributeType::from(a.attribute_type) {
                IkeAttributeType::LifeDuration => a.as_long().and_then(|v| {
                    let data: Option<[u8; 4]> = v.as_ref().try_into().ok();
                    data.map(u32::from_be_bytes)
                }),
                _ => None,
            })
            .context("No lifetime in reply!")?;

        debug!("Negotiated SA lifetime: {}", lifetime);

        let proposal = SaProposal {
            initiator_spi: response.initiator_spi,
            responder_spi: response.responder_spi,
            sa_bytes,
            hash_alg,
            enc_alg,
            key_len,
            group,
            lifetime: Duration::from_secs(lifetime as u64),
        };

        Ok((proposal, response))
    }

    /// The second exchange of main mode: Diffie-Hellman, after which the session has its keys. The addresses go in
    /// the NAT detection payloads.
    pub async fn exchange_keys(&mut self, local_ip: Ipv4Addr, gateway_ip: Ipv4Addr) -> Result<()> {
        debug!("Begin key exchange");

        let request = self.build_ke(local_ip, gateway_ip)?;

        let response = self
            .request(&request, Expected::Reply(request.exchange_type, request.message_id))
            .await?;

        let public_key_r = response
            .payloads
            .iter()
            .find_map(|p| match p {
                Payload::KeyExchange(ke) => Some(ke.data.clone()),
                _ => None,
            })
            .context("No KE in response!")?;

        trace!("Responder's public key length: {}", public_key_r.len());

        let nonce_r = response
            .payloads
            .iter()
            .find_map(|p| match p {
                Payload::Nonce(ke) => Some(ke.data.clone()),
                _ => None,
            })
            .context("No nonce in response!")?;

        trace!("Responder's nonce length: {}", nonce_r.len());

        self.session.init_from_ke(public_key_r, nonce_r)?;

        trace!("SPI_i: {:016x}", self.session.initiator_spi());

        debug!("End key exchange");

        Ok(())
    }

    async fn get_auth_attributes(&mut self) -> Result<(AttributesPayload, u32)> {
        let attr_response = self
            .receive_expected(Expected::Transaction, self.socket_timeout, false)
            .await?;

        let message_id = attr_response.message_id;

        debug!("Attributes message ID: {:08x}", message_id);

        Ok((get_attributes_payload(attr_response)?, message_id))
    }

    /// The last exchange of main mode: identifies both sides and verifies the gateway's signature and certificate.
    ///
    /// Returns the Message ID and, if the request has `with_mfa`, the gateway's first question.
    pub async fn exchange_identities(
        &mut self,
        identity_request: IdentityRequest,
    ) -> Result<(Option<AttributesPayload>, u32)> {
        debug!("Begin identity protection");

        let request = self.build_id_protection(&identity_request)?;

        let response = self
            .request(&request, Expected::Reply(request.exchange_type, request.message_id))
            .await?;

        let signature = response.payloads.iter().find_map(|payload| match payload {
            Payload::Signature(data) => Some(data.data.clone()),
            _ => None,
        });

        let id = response.payloads.iter().find_map(|payload| match payload {
            Payload::Identification(data) => Some(data),
            _ => None,
        });

        let certs = response
            .payloads
            .iter()
            .filter_map(|payload| match payload {
                Payload::Certificate(cert) => Some(cert.data.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();

        let (Some(signature), Some(id), [cert, ..]) = (signature, id, &certs[..]) else {
            bail!("Incomplete ID payload received!");
        };

        validate_peer_certificates(
            &certs,
            &identity_request.certificate_validation,
            identity_request.server_name.as_deref(),
            identity_request.server_ip,
        )
        .await?;

        let id_type = IdentityType::from(id.id_type);
        if id_type == IdentityType::Ipv4Address {
            let id_addr: Ipv4Addr = id.data.clone().reader().read_u32::<BigEndian>()?.into();
            debug!("IP address from ID payload: {}", id_addr);
        }

        let data = id.to_bytes();
        let hash = self.session.hash_id_r(&data)?;
        self.session()
            .verify_signature(&hash, &signature, cert)
            .map_err(|e| e.with_kind(ErrorKind::Authentication))?;

        debug!("ID payload signature verification succeeded!");

        let result = if identity_request.with_mfa {
            debug!("Awaiting authentication factors");
            let (attrs, id) = self.get_auth_attributes().await?;
            Ok((Some(attrs), id))
        } else {
            Ok((None, response.message_id))
        };

        debug!("End identity protection");

        result
    }

    /// Answers a question of the gateway, such as with a password, and returns the next one or the outcome with its
    /// Message ID. `identifier` and `message_id` are those of the question. `timeout` allows for a user who has to
    /// approve the login elsewhere.
    pub async fn send_attribute(
        &mut self,
        identifier: u16,
        message_id: u32,
        attribute_type: ConfigAttributeType,
        data: Bytes,
        timeout: Option<Duration>,
    ) -> Result<(AttributesPayload, u32)> {
        debug!(
            "Sending auth attribute: {:?}, timeout: {:?} seconds",
            attribute_type,
            timeout.map(|t| t.as_secs())
        );

        let request = self.build_attribute_request(identifier, message_id, attribute_type, data)?;

        self.send_attribute_message(request, timeout).await
    }

    /// As [`Ikev1Service::send_attribute`], with a message of the caller's own making.
    pub async fn send_attribute_message(
        &mut self,
        message: Ikev1Message,
        timeout: Option<Duration>,
    ) -> Result<(AttributesPayload, u32)> {
        // Not retransmitted: how the gateway treats a repeated factor, e.g. an OTP already spent, while it
        // waits for the user to approve the login has not been observed.
        let response = self
            .exchange(
                &message,
                Expected::Transaction,
                timeout.unwrap_or(self.socket_timeout),
                false,
            )
            .await?;
        let message_id = response.message_id;
        debug!("Message ID: {:08x}", message_id);

        let config = get_attributes_payload(response)?;

        debug!("Response message ID: {:08x}", message_id);

        Ok((config, message_id))
    }

    /// Acknowledges the outcome of the authentication, whose `identifier` and `message_id` these are.
    pub async fn send_ack_response(&mut self, identifier: u16, message_id: u32) -> Result<()> {
        debug!("Sending ACK response");
        self.send_ack_message(self.build_ack_cfg(identifier, message_id)?).await
    }

    /// As [`Ikev1Service::send_ack_response`], with a message of the caller's own making.
    pub async fn send_ack_message(&mut self, msg: Ikev1Message) -> Result<()> {
        self.transport.send(&msg).await
    }

    /// Asks for an address and the configuration that goes with it. With `address` it asks for that one, as to keep
    /// it in a new session. `mac` is a hardware address to identify the client by, random if not given.
    pub async fn send_om_request(&mut self, address: Option<Ipv4Net>, mac: Option<Bytes>) -> Result<AttributesPayload> {
        debug!("Begin sending OM request");

        let request = self.build_om_cfg(address, mac)?;
        // matched by exchange type only, as over TCPT: the reply's Message ID has not been checked
        let response = self.request(&request, Expected::Transaction).await?;

        debug!("End sending OM request");

        get_attributes_payload(response)
    }

    /// Quick mode: agrees on a child SA for `ipaddr`, our address in the tunnel, and installs its keys in the
    /// session. Run it again to replace the child SA. Returns the attributes the gateway chose.
    pub async fn propose_esp(&mut self, ipaddr: Ipv4Addr, lifetime: Duration) -> Result<Vec<DataAttribute>> {
        let spi_i: u32 = random();
        let nonce_i = Bytes::copy_from_slice(&random::<[u8; 32]>());

        debug!("Begin ESP SA proposal");

        let request = self.build_esp_sa(spi_i, &nonce_i, ipaddr, lifetime)?;

        let response = self
            .request(&request, Expected::Reply(ExchangeType::Quick, request.message_id))
            .await?;

        let nonce_r = response
            .payloads
            .iter()
            .find_map(|p| match p {
                Payload::Nonce(payload) => Some(payload.data.clone()),
                _ => None,
            })
            .context("No nonce payload in response!")?;

        let spi_r = response
            .payloads
            .iter()
            .find_map(|p| match p {
                Payload::SecurityAssociation(payload) => payload.payloads.iter().find_map(|p| match p {
                    Payload::Proposal(proposal) => proposal.spi.clone().reader().read_u32::<BigEndian>().ok(),
                    _ => None,
                }),
                _ => None,
            })
            .context("No proposal payload in response!")?;

        let (transform_id, attributes) = response
            .payloads
            .into_iter()
            .find_map(|p| match p {
                Payload::SecurityAssociation(payload) => payload.payloads.into_iter().find_map(|p| match p {
                    Payload::Proposal(proposal) => proposal
                        .transforms
                        .into_iter()
                        .next()
                        .map(|t| (t.transform_id, t.attributes)),
                    _ => None,
                }),
                _ => None,
            })
            .context("No attributes in response!")?;

        debug!("Negotiated transform id: {:?}", transform_id);

        let prf = self.session.prf(
            self.session.session_keys().skeyid_a.as_ref(),
            &[&[0], response.message_id.to_be_bytes().as_slice(), &nonce_i, &nonce_r],
        )?;

        let (auth_alg, key_len) = esp_transform_keys(transform_id, &attributes)?;

        debug!("Negotiated ESP auth algorithm: {:?}", auth_alg);
        debug!("Negotiated ESP key length: {}", key_len);

        let hash_msg = Ikev1Message {
            initiator_spi: self.session.initiator_spi(),
            responder_spi: self.session.responder_spi(),
            version: IKEV1_VERSION,
            exchange_type: ExchangeType::Quick,
            flags: IsakmpFlags::ENCRYPTION,
            message_id: response.message_id,
            payloads: vec![Payload::Hash(BasicPayload::new(prf))],
        };

        self.transport.send(&hash_msg).await?;

        // TCPT carries one exchange per connection; over UDP the peer's own requests arrive on the
        // socket at any time, so its NAT mapping is kept open instead.
        if self.transport.is_reliable() {
            self.transport.disconnect();
        } else {
            self.transport.enable_keepalive();
        }

        let proposal = EspProposal {
            spi_i,
            nonce_i,
            spi_r,
            nonce_r,
            transform_id,
            auth_alg,
            key_len,
            peer_initiated: false,
        };

        self.session.init_from_qm(proposal)?;

        let esp_in = self.session.esp_in();
        let esp_out = self.session.esp_out();

        trace!("IN  SPI : {:08x}", esp_in.spi);
        trace!("IN  KEYL: {}", esp_in.sk_e.len());
        trace!("IN  EALG: {:?}", esp_in.cipher);
        trace!("IN  AALG: {:?}", esp_in.auth);
        trace!("OUT SPI : {:08x}", esp_out.spi);
        trace!("OUT KEYL: {}", esp_out.sk_e.len());
        trace!("OUT EALG: {:?}", esp_out.cipher);
        trace!("OUT AALG: {:?}", esp_out.auth);

        debug!("End ESP SA proposal");

        Ok(attributes)
    }

    /// Answers a quick mode the peer started to replace the child SA (RFC 2409 §5.5), returning the
    /// attributes of the transform taken from its proposal.
    pub async fn accept_esp(&mut self, request: Ikev1Message) -> Result<Vec<DataAttribute>> {
        ensure!(
            request.exchange_type == ExchangeType::Quick,
            "Not a quick mode request: {:?}",
            request.exchange_type
        );

        debug!("Begin responding to peer ESP SA proposal");

        let message_id = request.message_id;
        let mut payloads = request.payloads.into_iter();

        let Some(Payload::Hash(hash_i)) = payloads.next() else {
            bail!("No hash payload in quick mode request!");
        };

        let payloads = payloads.collect::<Vec<_>>();
        let expected_hash = self.quick_hash(message_id, &[], &payloads.iter().collect::<Vec<_>>())?;
        ensure!(expected_hash == hash_i.data, "Invalid hash in quick mode request!");

        let mut sa = None;
        let mut nonce_i = None;
        let mut ids = Vec::new();

        for payload in payloads {
            match payload {
                Payload::SecurityAssociation(payload) => sa = Some(payload),
                Payload::Nonce(payload) => nonce_i = Some(payload.data),
                Payload::Identification(payload) => ids.push(Payload::Identification(payload)),
                Payload::KeyExchange(_) => bail!("PFS in quick mode is not supported!"),
                _ => {}
            }
        }

        let sa = sa.context("No SA payload in quick mode request!")?;
        let nonce_i = nonce_i.context("No nonce payload in quick mode request!")?;

        let (proposal, transform) = sa
            .payloads
            .iter()
            .filter_map(|p| match p {
                Payload::Proposal(proposal) if proposal.protocol_id == ProtocolId::IpsecEsp => Some(proposal),
                _ => None,
            })
            .find_map(|proposal| {
                proposal
                    .transforms
                    .iter()
                    .find(|t| is_supported_esp_transform(t))
                    .map(|t| (proposal, t.clone()))
            })
            .context("No supported ESP transform in quick mode request!")?;

        let spi_i = proposal.spi.clone().reader().read_u32::<BigEndian>()?;
        let (auth_alg, key_len) = esp_transform_keys(transform.transform_id, &transform.attributes)?;

        debug!(
            "Peer quick mode: transform id: {:?}, auth algorithm: {:?}, key length: {}",
            transform.transform_id, auth_alg, key_len
        );

        let spi_r: u32 = random();
        let nonce_r = Bytes::copy_from_slice(&random::<[u8; 32]>());

        let sa_payload = Payload::SecurityAssociation(SecurityAssociationPayload {
            doi: sa.doi,
            situation: sa.situation.clone(),
            payloads: vec![Payload::Proposal(ProposalPayload {
                proposal_num: proposal.proposal_num,
                protocol_id: ProtocolId::IpsecEsp,
                spi: Bytes::copy_from_slice(&spi_r.to_be_bytes()),
                transforms: vec![transform.clone()],
            })],
        });

        let mut reply_payloads = vec![sa_payload, Payload::Nonce(BasicPayload::new(nonce_r.clone()))];
        reply_payloads.extend(ids);

        let hash_r = self.quick_hash(message_id, &nonce_i, &reply_payloads.iter().collect::<Vec<_>>())?;
        reply_payloads.insert(0, Payload::Hash(BasicPayload::new(hash_r)));

        let reply = Ikev1Message {
            initiator_spi: self.session.initiator_spi(),
            responder_spi: self.session.responder_spi(),
            version: IKEV1_VERSION,
            exchange_type: ExchangeType::Quick,
            flags: IsakmpFlags::ENCRYPTION,
            message_id,
            payloads: reply_payloads,
        };

        // our reply is resent until the peer's HASH(3) arrives, as the peer's retransmitted
        // requests are discarded as duplicates
        let confirmation = self
            .request(&reply, Expected::Reply(ExchangeType::Quick, message_id))
            .await?;

        let hash_3 = confirmation
            .payloads
            .iter()
            .find_map(|p| match p {
                Payload::Hash(payload) => Some(payload.data.clone()),
                _ => None,
            })
            .context("No hash payload in quick mode confirmation!")?;

        let expected_hash = self.session.prf(
            self.session.session_keys().skeyid_a.as_ref(),
            &[&[0], message_id.to_be_bytes().as_slice(), &nonce_i, &nonce_r],
        )?;
        ensure!(expected_hash == hash_3, "Invalid hash in quick mode confirmation!");

        self.session.init_from_qm(EspProposal {
            spi_i,
            nonce_i,
            spi_r,
            nonce_r,
            transform_id: transform.transform_id,
            auth_alg,
            key_len,
            peer_initiated: true,
        })?;

        debug!("End responding to peer ESP SA proposal");

        Ok(transform.attributes)
    }

    /// Tells the gateway that the IKE SA is gone, without waiting for an answer, and disconnects.
    pub async fn delete_sa(&mut self) -> Result<()> {
        let request = self.build_delete_sa()?;

        self.transport.send(&request).await?;
        self.transport.disconnect();

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;

    use super::*;
    use crate::{
        crypto::{Crypto, DigestType, GroupType},
        model::Identity,
        session::SessionType,
    };

    type PeerFn = Box<dyn Fn(&Ikev1Message) -> Option<Ikev1Message> + Send + Sync>;

    #[derive(Clone, Default)]
    struct Script {
        // `None` is a datagram lost on the way, found missing once the full wait has passed
        arrivals: Arc<Mutex<VecDeque<Option<Ikev1Message>>>>,
        sent: Arc<Mutex<Vec<Ikev1Message>>>,
        retransmissions: Arc<Mutex<usize>>,
        // answers a sent message, for replies that depend on what we sent
        peer: Arc<Mutex<Option<PeerFn>>>,
    }

    impl Script {
        fn new(arrivals: impl IntoIterator<Item = Option<Ikev1Message>>) -> Self {
            let script = Self::default();
            script.arrivals.lock().unwrap().extend(arrivals);
            script
        }

        fn retransmissions(&self) -> usize {
            *self.retransmissions.lock().unwrap()
        }
    }

    struct ScriptedTransport {
        script: Script,
        reliable: bool,
    }

    #[async_trait]
    impl IsakmpTransport<Ikev1Message> for ScriptedTransport {
        async fn send(&mut self, message: &Ikev1Message) -> Result<()> {
            self.script.sent.lock().unwrap().push(message.clone());
            let reply = self.script.peer.lock().unwrap().as_ref().and_then(|peer| peer(message));
            if let Some(reply) = reply {
                self.script.arrivals.lock().unwrap().push_back(Some(reply));
            }
            Ok(())
        }

        async fn receive(&mut self, timeout: Duration) -> Result<Ikev1Message> {
            let arrival = self.script.arrivals.lock().unwrap().pop_front();
            match arrival {
                Some(Some(message)) => Ok(message),
                _ => Ok(tokio::time::timeout(timeout, std::future::pending()).await?),
            }
        }

        async fn retransmit(&mut self) -> Result<()> {
            *self.script.retransmissions.lock().unwrap() += 1;
            Ok(())
        }

        fn is_reliable(&self) -> bool {
            self.reliable
        }

        fn disconnect(&mut self) {}
    }

    fn service(script: &Script, reliable: bool) -> Ikev1Service {
        let session = Ikev1Session::new(Identity::None, SessionType::Initiator).unwrap();
        let transport = ScriptedTransport {
            script: script.clone(),
            reliable,
        };
        Ikev1Service::new(Box::new(transport), session).unwrap()
    }

    fn message(exchange_type: ExchangeType, message_id: u32) -> Ikev1Message {
        Ikev1Message {
            initiator_spi: 1,
            responder_spi: 2,
            version: IKEV1_VERSION,
            exchange_type,
            flags: IsakmpFlags::empty(),
            message_id,
            payloads: Vec::new(),
        }
    }

    const QM: Expected = Expected::Reply(ExchangeType::Quick, 7);

    #[tokio::test(start_paused = true)]
    async fn test_request_retransmits_until_answered() {
        let script = Script::new([None, None, Some(message(ExchangeType::Quick, 7))]);
        let mut service = service(&script, false);
        let started = Instant::now();

        let reply = service.request(&message(ExchangeType::Quick, 7), QM).await.unwrap();

        assert_eq!(reply.message_id, 7);
        assert_eq!(script.sent.lock().unwrap().len(), 1);
        assert_eq!(script.retransmissions(), 2);
        // the backoff doubles from one second: 1 + 2
        assert_eq!(started.elapsed(), Duration::from_secs(3));
    }

    #[tokio::test(start_paused = true)]
    async fn test_request_times_out_when_nothing_comes_back() {
        let script = Script::default();
        let mut service = service(&script, false);
        let started = Instant::now();

        let error = service.request(&message(ExchangeType::Quick, 7), QM).await.unwrap_err();

        assert!(error.kind() == ErrorKind::Timeout);
        assert_eq!(script.retransmissions(), 3);
        assert_eq!(started.elapsed(), DEFAULT_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn test_reliable_transport_is_not_retransmitted() {
        let script = Script::default();
        let mut service = service(&script, true);

        let error = service.request(&message(ExchangeType::Quick, 7), QM).await.unwrap_err();

        assert!(error.kind() == ErrorKind::Timeout);
        assert_eq!(script.retransmissions(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn test_factor_reply_is_not_retransmitted() {
        let script = Script::new([None, None, Some(message(ExchangeType::Transaction, 9))]);
        let mut service = service(&script, false);

        let error = service
            .receive_expected(Expected::Transaction, DEFAULT_TIMEOUT, false)
            .await
            .unwrap_err();

        assert!(error.kind() == ErrorKind::Timeout);
        assert_eq!(script.retransmissions(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn test_peer_requests_are_set_aside_for_poll() {
        let script = Script::new([
            Some(message(ExchangeType::Informational, 3)),
            Some(message(ExchangeType::Quick, 5)),
            Some(message(ExchangeType::Quick, 7)),
        ]);
        let mut service = service(&script, false);

        let reply = service.request(&message(ExchangeType::Quick, 7), QM).await.unwrap();
        assert_eq!(reply.message_id, 7);

        for (exchange_type, message_id) in [(ExchangeType::Informational, 3), (ExchangeType::Quick, 5)] {
            let request = service.poll_request(Duration::ZERO).await.unwrap().unwrap();
            assert_eq!((request.exchange_type, request.message_id), (exchange_type, message_id));
        }
        assert!(service.poll_request(Duration::from_secs(1)).await.unwrap().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn test_set_aside_message_answers_a_later_wait() {
        let script = Script::new([
            Some(message(ExchangeType::Transaction, 9)),
            Some(message(ExchangeType::IdentityProtection, 0)),
        ]);
        let mut service = service(&script, false);

        let reply = service
            .request(
                &message(ExchangeType::IdentityProtection, 0),
                Expected::Reply(ExchangeType::IdentityProtection, 0),
            )
            .await
            .unwrap();
        assert_eq!(reply.exchange_type, ExchangeType::IdentityProtection);

        let attributes = service
            .receive_expected(Expected::Transaction, DEFAULT_TIMEOUT, false)
            .await
            .unwrap();
        assert_eq!(attributes.message_id, 9);
        assert!(service.pending.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn test_reliable_transport_sets_aside_peer_requests() {
        let script = Script::new([
            Some(message(ExchangeType::Informational, 3)),
            Some(message(ExchangeType::Quick, 7)),
        ]);
        let mut service = service(&script, true);

        let reply = service.request(&message(ExchangeType::Quick, 7), QM).await.unwrap();

        assert_eq!(reply.message_id, 7);
        assert_eq!(service.pending.front().map(|m| m.message_id), Some(3));
    }

    #[test]
    fn test_pending_messages_are_bounded() {
        let mut service = service(&Script::default(), false);

        for message_id in 0..MAX_PENDING_REQUESTS as u32 + 2 {
            service.set_aside(message(ExchangeType::Informational, message_id));
        }

        assert_eq!(service.pending.len(), MAX_PENDING_REQUESTS);
        assert_eq!(service.pending.front().map(|m| m.message_id), Some(2));
    }

    const PEER_ESP_SPI: u32 = 0xaabbccdd;
    const PEER_NONCE: [u8; 32] = [0x11; 32];

    fn keyed_service(script: &Script) -> Ikev1Service {
        let service = service(script, false);

        service
            .session
            .init_from_sa(SaProposal {
                initiator_spi: service.session.initiator_spi(),
                responder_spi: 0x1122334455667788,
                sa_bytes: Bytes::from_static(b"sa bytes"),
                hash_alg: IkeHashAlgorithm::Sha256,
                enc_alg: IkeEncryptionAlgorithm::AesCbc,
                key_len: 32,
                group: IkeGroupDescription::Oakley2,
                ..Default::default()
            })
            .unwrap();

        let peer = Crypto::with_parameters(DigestType::Sha256, CipherType::Aes256Cbc, GroupType::Oakley2).unwrap();
        service
            .session
            .init_from_ke(peer.public_key().unwrap(), Bytes::from_static(&[0x42; 32]))
            .unwrap();

        service
    }

    fn esp_transform(transform_num: u8, auth: EspAuthAlgorithm) -> TransformPayload {
        TransformPayload {
            transform_num,
            transform_id: TransformId::EspAesCbc,
            attributes: vec![
                DataAttribute::short(EspAttributeType::LifeType.into(), LifeType::Seconds.into()),
                DataAttribute::long(
                    EspAttributeType::LifeDuration.into(),
                    Bytes::copy_from_slice(&3600u32.to_be_bytes()),
                ),
                DataAttribute::short(EspAttributeType::AuthenticationAlgorithm.into(), auth.into()),
                DataAttribute::short(
                    EspAttributeType::EncapsulationMode.into(),
                    EspEncapMode::UdpTunnel.into(),
                ),
                DataAttribute::short(EspAttributeType::KeyLength.into(), 256),
            ],
        }
    }

    fn peer_quick_mode(service: &Ikev1Service, message_id: u32) -> Ikev1Message {
        let payloads = vec![
            Payload::SecurityAssociation(SecurityAssociationPayload {
                doi: 1,
                situation: None,
                payloads: vec![Payload::Proposal(ProposalPayload {
                    proposal_num: 1,
                    protocol_id: ProtocolId::IpsecEsp,
                    spi: Bytes::copy_from_slice(&PEER_ESP_SPI.to_be_bytes()),
                    transforms: vec![
                        esp_transform(1, EspAuthAlgorithm::Other(250)),
                        esp_transform(2, EspAuthAlgorithm::HmacSha256v2),
                    ],
                })],
            }),
            Payload::Nonce(BasicPayload::new(Bytes::from_static(&PEER_NONCE))),
            Payload::Identification(IdentificationPayload {
                id_type: IdentityType::Ipv4Subnet.into(),
                protocol_id: 0,
                port: 0,
                data: Bytes::copy_from_slice(&0u64.to_be_bytes()),
            }),
            Payload::Identification(IdentificationPayload {
                id_type: IdentityType::Ipv4Address.into(),
                protocol_id: 0,
                port: 0,
                data: Bytes::from_static(&[10, 0, 0, 2]),
            }),
        ];

        let hash = service
            .make_hash_from_payloads(message_id, &payloads.iter().collect::<Vec<_>>())
            .unwrap();

        Ikev1Message {
            exchange_type: ExchangeType::Quick,
            flags: IsakmpFlags::ENCRYPTION,
            payloads: [vec![hash], payloads].concat(),
            ..message(ExchangeType::Quick, message_id)
        }
    }

    fn reply_nonce(reply: &Ikev1Message) -> Bytes {
        reply
            .payloads
            .iter()
            .find_map(|p| match p {
                Payload::Nonce(nonce) => Some(nonce.data.clone()),
                _ => None,
            })
            .unwrap()
    }

    fn reply_spi(reply: &Ikev1Message) -> u32 {
        reply
            .payloads
            .iter()
            .find_map(|p| match p {
                Payload::SecurityAssociation(sa) => sa.payloads.iter().find_map(|p| match p {
                    Payload::Proposal(proposal) => proposal.spi.clone().reader().read_u32::<BigEndian>().ok(),
                    _ => None,
                }),
                _ => None,
            })
            .unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn test_respond_to_peer_quick_mode() {
        let script = Script::default();
        let mut service = keyed_service(&script);
        let session = service.session.clone();

        // the peer's HASH(3) covers our nonce, so it is computed from our reply
        *script.peer.lock().unwrap() = Some(Box::new(move |reply: &Ikev1Message| {
            let hash = session
                .prf(
                    &session.session_keys().skeyid_a,
                    &[&[0], &reply.message_id.to_be_bytes(), &PEER_NONCE, &reply_nonce(reply)],
                )
                .unwrap();
            Some(Ikev1Message {
                payloads: vec![Payload::Hash(BasicPayload::new(hash))],
                ..reply.clone()
            })
        }));

        let request = peer_quick_mode(&service, 0x3c3c62df);
        let attributes = service.accept_esp(request).await.unwrap();

        assert_eq!(attributes, esp_transform(2, EspAuthAlgorithm::HmacSha256v2).attributes);

        let reply = script.sent.lock().unwrap()[0].clone();
        assert_eq!(reply.message_id, 0x3c3c62df);

        let Payload::Hash(ref hash_2) = reply.payloads[0] else {
            panic!("No HASH(2) in reply");
        };
        let expected = service
            .quick_hash(0x3c3c62df, &PEER_NONCE, &reply.payloads[1..].iter().collect::<Vec<_>>())
            .unwrap();
        assert_eq!(hash_2.data, expected);
        // the identities are echoed
        assert_eq!(reply.payloads.len(), 5);

        let spi_r = reply_spi(&reply);
        let nonce_r = reply_nonce(&reply);
        let esp_in = service.session.esp_in();
        let esp_out = service.session.esp_out();
        assert_eq!(esp_in.spi, spi_r);
        assert_eq!(esp_out.spi, PEER_ESP_SPI);

        // KEYMAT takes the nonces in quick mode order: the peer's first
        let keymat = service
            .session
            .prf(
                &service.session.session_keys().skeyid_d,
                &[&[], &[3], &spi_r.to_be_bytes(), &PEER_NONCE, &nonce_r],
            )
            .unwrap();
        assert_eq!(esp_in.sk_e, keymat[..32]);
    }

    #[tokio::test(start_paused = true)]
    async fn test_peer_quick_mode_with_bad_hash_is_rejected() {
        let script = Script::default();
        let mut service = keyed_service(&script);

        let mut request = peer_quick_mode(&service, 5);
        request.payloads[0] = Payload::Hash(BasicPayload::new(Bytes::from_static(&[0; 32])));

        assert!(service.accept_esp(request).await.is_err());
        assert!(script.sent.lock().unwrap().is_empty());
    }
}
