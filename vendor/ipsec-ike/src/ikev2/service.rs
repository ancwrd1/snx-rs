//! IKEv2 exchange state machine.

use std::{
    net::{Ipv4Addr, SocketAddrV4},
    sync::Arc,
    time::Duration,
};

use bytes::{BufMut, Bytes, BytesMut};
use openssl::sha::sha1;
use rand::random;
use secrecy::SecretSlice;
use tokio::time::Instant;
use tracing::{debug, trace, warn};

use crate::{
    certs::{
        ClientCertificate, certificate_authority_hashes, find_by_key_hash, from_der_or_pem, validate_peer_certificates,
    },
    crypto::GroupType,
    error::{Context, Error, ErrorKind, Result},
    ikev2::{
        config::{IkeProposal, Ikev2Config},
        eap::EapMessage,
        message::Ikev2Message,
        model::{
            CertificateEncoding, ConfigurationAttributeType, ConfigurationType, DhGroup, EapCode, EapType,
            EncryptionAlgorithm, ExchangeType, ExtendedSequenceNumbers, Flags, Ikev2EspProposal, Ikev2SaProposal,
            IntegrityAlgorithm, NotifyType, ProtocolId, SignatureHashAlgorithm, TransformType,
        },
        mschapv2,
        payload::{
            CertificatePayload, ConfigurationAttribute, DeletePayload, IdentificationPayload, KeyExchangePayload,
            NotifyPayload, Payload, Proposal, SecurityAssociationPayload, TrafficSelector, TrafficSelectorPayload,
            Transform,
        },
        session::{Ikev2Session, KeyExchange, ResponderAuth},
        signature::SignaturePolicy,
    },
    message::IKEV2_VERSION,
    model::{IkeCertificateValidation, VID_CHECKPOINT},
    payload::{BasicPayload, PayloadLike},
    session::{IsakmpSession, OfficeMode},
    transport::IsakmpTransport,
};

/// Length of each CA key hash in a CERTREQ payload, a SHA-1 digest (RFC 7296 §3.7).
const CERTREQ_HASH_LEN: usize = 20;

/// The peer answered one of our requests with an error notify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExchangeRejected {
    /// The exchange that failed.
    pub exchange_type: ExchangeType,
    /// The peer's reason.
    pub notify_type: NotifyType,
    /// The group an INVALID_KE_PAYLOAD asks for.
    pub dh_group: Option<DhGroup>,
}

impl std::fmt::Display for ExchangeRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?} rejected: {:?}", self.exchange_type, self.notify_type)
    }
}

impl std::error::Error for ExchangeRejected {}

impl ExchangeRejected {
    pub(crate) fn new(message: &Ikev2Message, notify_type: NotifyType) -> Self {
        Self {
            exchange_type: message.exchange_type,
            notify_type,
            dh_group: Ikev2Service::wanted_group(message),
        }
    }
}

// RFC 7296 §2.1: the initiator retransmits with an exponential backoff until the exchange times out. Starting
// at one second, a request is sent four times in the default 10 seconds before giving up. Every request
// retransmits but an EAP answer: how the gateway treats a retransmitted IKE_AUTH while it holds the response for
// an MFA approval has not been observed, and a spent one-time password must not be offered twice.
const RETRANSMIT_INITIAL: Duration = Duration::from_secs(1);
const RETRANSMIT_MAX: Duration = Duration::from_secs(16);

const MAX_SA_INIT_ATTEMPTS: usize = 6;

// A login takes a handful of EAP requests that need no answer from the user. This many in a row lead nowhere.
const MAX_AUTOMATIC_EAP_ANSWERS: usize = 10;

// RFC 7296 §2.10 wants at least 16 octets, and no less than half the PRF's key size.
const CHILD_SA_NONCE_SIZE: usize = 32;

// RFC 7296 §2.23: `SHA1(SPIi | SPIr | IP | port)`, with SHA-1 fixed by the specification rather than negotiated.
fn nat_detection_hash(initiator_spi: u64, responder_spi: u64, endpoint: SocketAddrV4) -> Bytes {
    let mut buf = BytesMut::with_capacity(22);
    buf.put_u64(initiator_spi);
    buf.put_u64(responder_spi);
    buf.put_slice(&endpoint.ip().octets());
    buf.put_u16(endpoint.port());

    Bytes::copy_from_slice(&sha1(&buf))
}

/// What IKE_SA_INIT settled, beyond the key schedule the session now holds.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct SaInitResult {
    /// Whether there is a NAT in front of us.
    pub local_nat: bool,
    /// Whether there is a NAT in front of the gateway.
    pub remote_nat: bool,
    /// Whether ESP goes in UDP: there is a NAT, or [`Ikev2Config::force_udp_encapsulation`] claims one.
    pub udp_encapsulation: bool,
    /// The notifications in the response.
    pub notifies: Vec<NotifyPayload>,
}

/// Runs the exchanges of an [`Ikev2Session`]: [`init_ike_sa`](Self::init_ike_sa), then
/// [`authenticate`](Self::authenticate) and [`answer_challenge`](Self::answer_challenge) for as long as the gateway has
/// questions. After that the keys of the child SA are in the session.
///
/// While the tunnel is up, the caller passes what [`poll_request`](Self::poll_request) returns to
/// [`handle_request`](Self::handle_request), and replaces the SAs before they expire.
pub struct Ikev2Service {
    config: Ikev2Config,
    transport: Box<dyn IsakmpTransport<Ikev2Message> + Send + Sync>,
    session: Ikev2Session,
    message_id: u32,
    auth: Option<AuthContext>,
    local_address: Option<Ipv4Addr>,
    /// The outbound and inbound SPIs of the child SA the peer's last rekey replaced, for answering its Delete.
    retired_child_sa: Option<(u32, u32)>,
}

impl Ikev2Service {
    /// Fails if the config offers something that cannot be keyed, see [`Ikev2Config::validate`].
    pub fn new(
        transport: Box<dyn IsakmpTransport<Ikev2Message> + Send + Sync>,
        session: Ikev2Session,
        config: Ikev2Config,
    ) -> Result<Self> {
        config.validate()?;

        Ok(Self {
            config,
            transport,
            session,
            message_id: 0,
            auth: None,
            local_address: None,
            retired_child_sa: None,
        })
    }

    /// The session, which shares its state with all of its clones.
    pub fn session(&mut self) -> &mut Ikev2Session {
        &mut self.session
    }

    /// What the service offers and accepts.
    pub fn config(&self) -> &Ikev2Config {
        &self.config
    }

    fn client_auth(&self) -> ClientAuth {
        if self.session.has_pre_shared_key() {
            return ClientAuth::PreSharedKey;
        }

        match (self.session.client_certificate(), self.session.hybrid_auth()) {
            (Some(certificate), true) => ClientAuth::Machine(certificate),
            (Some(certificate), false) => ClientAuth::User(certificate),
            (None, _) => ClientAuth::Password,
        }
    }

    /// The Message ID of our next request.
    pub fn message_id(&self) -> u32 {
        self.message_id
    }

    fn build_sa_init(&self, local: SocketAddrV4, gateway: SocketAddrV4, cookie: Option<&Bytes>) -> Ikev2Message {
        let initiator = self.session.initiator();
        let initiator_spi = self.session.initiator_spi();

        let our_group = DhGroup::from(self.session.dh_group());

        let sa = Payload::SecurityAssociation(SecurityAssociationPayload {
            proposals: self.config.build_ike_proposals(our_group, Bytes::default()),
        });

        // RFC 7296 §2.23: a responder that does not find its peer's address in the hash takes it to be behind a
        // NAT, and no peer has this one
        let source = if self.config.force_udp_encapsulation {
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)
        } else {
            local
        };

        let mut payloads = Vec::new();

        // RFC 7296 §2.6: the COOKIE notify must be the first payload of the retried request.
        if let Some(cookie) = cookie {
            payloads.push(Payload::Notify(NotifyPayload::new(NotifyType::Cookie, cookie.clone())));
        }

        payloads.extend([
            sa,
            Payload::KeyExchange(KeyExchangePayload {
                dh_group: our_group,
                data: initiator.public_key.clone(),
            }),
            Payload::Nonce(BasicPayload::new(initiator.nonce.clone())),
            Payload::Notify(NotifyPayload::new(
                NotifyType::NatDetectionSourceIp,
                nat_detection_hash(initiator_spi, 0, source),
            )),
            Payload::Notify(NotifyPayload::new(
                NotifyType::NatDetectionDestinationIp,
                nat_detection_hash(initiator_spi, 0, gateway),
            )),
        ]);

        // RFC 7383 §2.3: the offer is an empty notify, which a supporting responder echoes
        if self.config.fragmentation {
            payloads.push(Payload::Notify(NotifyPayload::new(
                NotifyType::Ikev2FragmentationSupported,
                Bytes::default(),
            )));
        }

        if !self.config.signature_hashes.is_empty() {
            let hashes = self.config.signature_hashes.iter();
            payloads.push(Payload::Notify(NotifyPayload::new(
                NotifyType::SignatureHashAlgorithms,
                hashes.flat_map(|hash| u16::from(*hash).to_be_bytes()).collect(),
            )));
        }

        if let Some(check_point) = &self.config.check_point {
            payloads.push(Payload::VendorId(BasicPayload::new(Bytes::from_static(VID_CHECKPOINT))));

            if let Some(notify_type) = check_point.machine_auth_notify {
                payloads.push(Payload::Notify(NotifyPayload::new(notify_type, Bytes::default())));
            }
        }

        Ikev2Message {
            initiator_spi,
            responder_spi: 0,
            version: IKEV2_VERSION,
            exchange_type: ExchangeType::IkeSaInit,
            flags: Flags::INITIATOR,
            message_id: 0,
            payloads,
        }
    }

    /// Negotiates the IKE SA (RFC 7296 §1.2). `local` and `gateway` are the ends of the transport's socket, for NAT
    /// detection.
    ///
    /// If the result calls for UDP encapsulation and the gateway was reached on port 500, it expects us on port 4500
    /// from here on (RFC 7296 §2.23).
    pub async fn init_ike_sa(&mut self, local: SocketAddrV4, gateway: SocketAddrV4) -> Result<SaInitResult> {
        debug!("Begin IKE_SA_INIT");

        self.local_address = Some(*local.ip());

        if !self.config.dh_groups.contains(&self.session.dh_group().into()) {
            let group = self
                .config
                .dh_groups
                .first()
                .ok_or_else(|| err!(InvalidInput, "No D-H groups"))?;
            self.session.set_dh_group(group.to_group_type()?)?;
        }

        let mut cookie: Option<Bytes> = None;
        let mut attempt = 0;

        let response = loop {
            attempt += 1;
            ensure!(
                attempt <= MAX_SA_INIT_ATTEMPTS,
                "IKE_SA_INIT did not settle in {MAX_SA_INIT_ATTEMPTS} attempts"
            );

            let request = self.build_sa_init(local, gateway, cookie.as_ref());
            self.transport.send_request(&request).await?;
            let mut retransmission = Retransmission::new(self.config.exchange_timeout, !self.transport.is_reliable());
            let response = self.receive_response(&mut retransmission).await?;

            // A responder under load answers with a cookie instead of an SA and expects the same request back with the cookie attached.
            if cookie.is_none()
                && let Some(notify) = response.find_notify(NotifyType::Cookie)
            {
                debug!("Responder demanded a cookie, retrying IKE_SA_INIT");
                cookie = Some(notify.data.clone());
                continue;
            }

            match response.error_notify() {
                Some(NotifyType::InvalidKePayload) => {
                    let group = Self::wanted_group(&response)
                        .map(u16::from)
                        .context("INVALID_KE_PAYLOAD without a group")?;

                    let group_type = GroupType::from_group_id(group)?;
                    ensure!(
                        group_type != self.session.dh_group(),
                        NoProposal,
                        "IKE_SA_INIT rejected: responder wants D-H group {group}, which it was just offered"
                    );
                    // the notify is not authenticated, so it must not talk us into a group we would not offer
                    ensure!(
                        self.config.dh_groups.contains(&group.into()),
                        NoProposal,
                        "IKE_SA_INIT rejected: responder wants D-H group {group}, which is not offered"
                    );

                    debug!("Responder wants D-H group {group}, retrying IKE_SA_INIT");
                    self.session.set_dh_group(group_type)?;

                    // A clustered or load-balanced gateway can answer the retry from state it kept for the
                    // rejected request and flip back to the group it just refused; a fresh SPI starts clean.
                    // The cookie was bound to the old SPI, so it goes too.
                    self.session.renew_initiator_spi();
                    cookie = None;
                    continue;
                }
                Some(notify) => {
                    return Err(ExchangeRejected::new(&response, notify))
                        .with_context(|| format!("IKE_SA_INIT rejected: {notify:?}"));
                }
                None => break response,
            }
        };

        let (proposal, public_key, nonce) = self.parse_sa_init(&response)?;

        self.session.init_from_sa(proposal)?;
        self.session.init_from_ke(public_key, nonce)?;

        self.message_id = 1;

        let fragmentation = response.find_notify(NotifyType::Ikev2FragmentationSupported).is_some();
        if fragmentation {
            debug!("Gateway supports IKEv2 fragmentation");
        } else {
            debug!("Gateway does not support IKEv2 fragmentation");
        }
        self.session
            .set_fragmentation(self.config.fragmentation && fragmentation);
        self.session.set_signature_policy(self.signature_policy(&response));

        self.log_certificate_requests(&response);

        trace!(
            "SPI_i: {:016x}, SPI_r: {:016x}",
            self.session.initiator_spi(),
            self.session.responder_spi()
        );

        let notifies = response.notifies().cloned().collect::<Vec<_>>();
        let local_nat = self.nat_detected(&response, NotifyType::NatDetectionDestinationIp, local);
        let remote_nat = self.nat_detected(&response, NotifyType::NatDetectionSourceIp, gateway);
        let result = SaInitResult {
            local_nat,
            remote_nat,
            udp_encapsulation: local_nat || remote_nat || self.config.force_udp_encapsulation,
            notifies,
        };

        debug!(
            "End IKE_SA_INIT, local NAT: {}, remote NAT: {}",
            result.local_nat, result.remote_nat
        );

        Ok(result)
    }

    /// RFC 7427 §4: AUTH method 14 takes a hash that both sides have announced.
    fn signature_policy(&self, response: &Ikev2Message) -> SignaturePolicy {
        let announced = response
            .find_notify(NotifyType::SignatureHashAlgorithms)
            .map(|notify| {
                notify
                    .data
                    .as_chunks()
                    .0
                    .iter()
                    .map(|hash| u16::from_be_bytes(*hash).into())
                    .collect::<Vec<SignatureHashAlgorithm>>()
            })
            .unwrap_or_default();
        debug!("Gateway's signature hashes: {announced:?}");

        let accepted = self.config.signature_hashes.clone();
        SignaturePolicy {
            common: accepted
                .iter()
                .copied()
                .filter(|hash| announced.contains(hash))
                .collect(),
            accepted,
            rsa_pss: self.config.rsa_pss,
        }
    }

    /// Logs the CAs the gateway accepts client certificates from: a list of SHA-1 key hashes, RFC 7296 §3.7.
    /// A live Check Point gateway sends one, that of its internal CA root.
    ///
    /// Diagnostic only. The identity is chosen by the caller, so there is nothing to select, and a CA that is
    /// not in the local chain proves nothing: the chain may hold just the entity certificate.
    fn log_certificate_requests(&self, response: &Ikev2Message) {
        let certs = self.session.client_certificate().map(|certificate| certificate.certs());

        for payload in &response.payloads {
            let Payload::CertificateRequest(request) = payload else {
                continue;
            };

            if request.encoding != CertificateEncoding::X509CertificateSignature {
                debug!("Gateway requests a certificate with encoding {:?}", request.encoding);
                continue;
            }

            for hash in request.data.chunks(CERTREQ_HASH_LEN) {
                let ca = hex::encode(hash);
                match certs.as_deref().map(|certs| find_by_key_hash(certs, hash)) {
                    None => debug!("Gateway accepts client certificates from CA {ca}"),
                    Some(Some(name)) => {
                        debug!("Gateway accepts client certificates from CA {ca}, in our chain as '{name}'")
                    }
                    Some(None) => debug!("Gateway accepts client certificates from CA {ca}, not in our chain"),
                }
            }
        }
    }

    fn wanted_group(response: &Ikev2Message) -> Option<DhGroup> {
        let data = &response.find_notify(NotifyType::InvalidKePayload)?.data;
        data.first_chunk().map(|group| u16::from_be_bytes(*group).into())
    }

    fn parse_sa_init(&self, response: &Ikev2Message) -> Result<(Ikev2SaProposal, Bytes, Bytes)> {
        let proposal = response
            .payloads
            .iter()
            .find_map(|p| match p {
                Payload::SecurityAssociation(sa) => sa.proposals.first(),
                _ => None,
            })
            .context("No SA payload in the IKE_SA_INIT response")?;

        let chosen = self.negotiated_ike_proposal(proposal)?;

        let key_exchange = response
            .payloads
            .iter()
            .find_map(|p| match p {
                Payload::KeyExchange(ke) => Some(ke),
                _ => None,
            })
            .context("No KE payload in the IKE_SA_INIT response")?;

        match proposal
            .find(TransformType::DiffieHellmanGroup)
            .and_then(Transform::as_dh_group)
        {
            Some(chosen) if chosen != key_exchange.dh_group => warn!(
                "Responder's proposal chose {:?} but its KE payload is for {:?}; keying from the KE payload",
                chosen, key_exchange.dh_group
            ),
            None => debug!("Responder's proposal carries no D-H transform; taking the group from the KE payload"),
            _ => {}
        }

        let sa_proposal = Ikev2SaProposal {
            initiator_spi: response.initiator_spi,
            responder_spi: response.responder_spi,
            dh_group: key_exchange.dh_group,
            ..chosen
        };

        let nonce = response
            .payloads
            .iter()
            .find_map(|p| match p {
                Payload::Nonce(nonce) => Some(nonce.data.clone()),
                _ => None,
            })
            .context("No nonce payload in the IKE_SA_INIT response")?;

        Ok((sa_proposal, key_exchange.data.clone(), nonce))
    }

    /// The algorithms a responder chose from our offer. The SPIs are left at zero.
    fn negotiated_ike_proposal(&self, proposal: &Proposal) -> Result<Ikev2SaProposal> {
        let offered = self
            .config
            .offered_ike_proposal(proposal.proposal_num)
            .with_context(|| {
                format!(
                    "Responder chose proposal {}, which we did not offer",
                    proposal.proposal_num
                )
            })?;

        let encryption_transform = self
            .choose(proposal, TransformType::EncryptionAlgorithm, &|transform| {
                offered.offers_encryption(transform)
            })
            .context("Responder returned no encryption transform we offered")?;

        let encryption = encryption_transform
            .as_encryption()
            .context("No encryption transform in the chosen proposal")?;

        let prf = self
            .choose(proposal, TransformType::PseudoRandomFunction, &|transform| {
                offered.offers_prf(transform)
            })
            .and_then(Transform::as_prf)
            .context("Responder returned no PRF transform we offered")?;

        let integrity = self
            .choose(proposal, TransformType::IntegrityAlgorithm, &|transform| {
                offered.offers_integrity(transform)
            })
            .and_then(Transform::as_integrity)
            .unwrap_or(IntegrityAlgorithm::None);

        Ok(Ikev2SaProposal {
            initiator_spi: 0,
            responder_spi: 0,
            encryption,
            key_len: Self::key_len_of(encryption_transform, encryption),
            prf,
            integrity,
            dh_group: proposal
                .find(TransformType::DiffieHellmanGroup)
                .and_then(Transform::as_dh_group)
                .unwrap_or(DhGroup::None),
        })
    }

    /// 3DES has a fixed key length and so carries no attribute for it.
    fn key_len_of(transform: &Transform, encryption: EncryptionAlgorithm) -> usize {
        transform.key_len().unwrap_or(match encryption {
            EncryptionAlgorithm::DesEde3Cbc => 24,
            _ => 0,
        })
    }

    fn choose<'a>(
        &self,
        proposal: &'a Proposal,
        transform_type: TransformType,
        offered: &dyn Fn(&Transform) -> bool,
    ) -> Option<&'a Transform> {
        let candidates = proposal
            .transforms
            .iter()
            .filter(|transform| transform.transform_type == transform_type && offered(transform))
            .collect::<Vec<_>>();

        if candidates.len() > 1 {
            warn!(
                "Responder returned {} {:?} transforms we offered ({:?}) instead of one; taking the first",
                candidates.len(),
                transform_type,
                candidates.iter().map(|t| t.transform_id).collect::<Vec<_>>()
            );
        }

        candidates.first().copied()
    }

    fn nat_detected(&self, response: &Ikev2Message, notify_type: NotifyType, endpoint: SocketAddrV4) -> bool {
        let expected = nat_detection_hash(response.initiator_spi, response.responder_spi, endpoint);

        let mut received = response.notifies().filter(|n| n.notify_type == notify_type).peekable();

        if received.peek().is_none() {
            // nothing to compare against: the responder does not support NAT
            // detection, so assume no NAT rather than claim one
            warn!("No {:?} notify in the IKE_SA_INIT response", notify_type);
            return false;
        }

        !received.any(|n| n.data == expected)
    }
}

/// Who logs in, and how to recognise the gateway. See [`Ikev2AuthRequest::new`].
#[derive(Debug, Clone)]
pub struct Ikev2AuthRequest {
    /// The user name, for a login with a password. May be empty for the others.
    pub username: String,
    /// The CCC auth blob, sent only with the Check Point extensions
    pub auth_blob: String,
    /// The machine's name, which a login with a machine certificate needs.
    pub machine_name: Option<String>,
    /// How to validate the gateway's certificate. A pre-shared key login has none.
    pub certificate_validation: IkeCertificateValidation,
    /// Gateway host name the certificate must be valid for, under trusted-anchor validation
    pub server_name: Option<String>,
    /// Gateway address the certificate must be valid for, under trusted-anchor validation
    pub server_ip: Option<Ipv4Addr>,
}

impl Ikev2AuthRequest {
    /// A request with nothing but the choice of how to validate the gateway's certificate, which every login has
    /// to make. [`IkeCertificateValidation::TrustedIssuers`] needs a server name or address as well.
    pub fn new(certificate_validation: IkeCertificateValidation) -> Self {
        Self {
            username: String::new(),
            auth_blob: String::new(),
            machine_name: None,
            certificate_validation,
            server_name: None,
            server_ip: None,
        }
    }
}

/// A question of the gateway for the user.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct AuthPrompt {
    /// The EAP request.
    pub eap: EapMessage,
}

impl AuthPrompt {
    /// The method, which says what kind of answer is wanted.
    pub fn eap_type(&self) -> Option<EapType> {
        self.eap.eap_type
    }

    /// The method's data. EAP-GTC defines it as text to display. For EAP-MSCHAPv2 it is binary, and the answer to
    /// give [`Ikev2Service::answer_challenge`] is the password.
    pub fn data(&self) -> &Bytes {
        &self.eap.data
    }
}

/// Where a login has got to.
#[derive(Debug)]
pub enum Ikev2Step {
    /// The user has to answer. With the Check Point profile every EAP request comes here; otherwise those for the
    /// identity, for a method we lack and for the end of EAP-MSCHAPv2 are answered without.
    NeedsChallenge(AuthPrompt),
    /// The login succeeded, and the tunnel is up.
    Done(Box<AuthResult>),
}

/// The address the gateway renewed.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct OfficeModeLease {
    /// The address.
    pub address: Ipv4Addr,
    /// Its netmask, if stated.
    pub netmask: Option<Ipv4Addr>,
    /// For how long the address is ours, if stated.
    pub expiry: Option<Duration>,
}

/// What the peer asked for in a request of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PeerRequest {
    /// The peer rekeyed the child SA. `esp_in`/`esp_out` now hold new keys and SPIs
    ChildSaRekeyed,
    /// The peer rekeyed the IKE SA: its SPIs and keys are new, and our Message IDs start over.
    IkeSaRekeyed,
    /// The peer deleted an SA. The tunnel is over.
    Deleted,
    /// Answered, with nothing for the caller to do.
    Other,
}

/// The outcome of a login.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct AuthResult {
    /// The address the gateway assigned and what came with it. Always present with the Check Point extensions;
    /// otherwise `None` when the gateway assigned no address.
    pub office_mode: Option<OfficeMode>,
    /// Every attribute of the CFG_REPLY; empty when there was none.
    pub config_reply: Vec<ConfigurationAttribute>,
    /// What the tunnel carries on our side: the source addresses we may use.
    pub ts_i: Vec<TrafficSelector>,
    /// What the tunnel carries on the gateway's side: the destinations behind it.
    pub ts_r: Vec<TrafficSelector>,
    /// The notifications in the last response.
    pub notifies: Vec<NotifyPayload>,
    /// For how long the address is ours, if stated. [`Ikev2Service::renew_office_mode`] extends it.
    pub address_expiry: Option<Duration>,
    /// The status Check Point gateways send with it.
    pub auth_log: Option<Bytes>,
}

/// The traffic selectors the peer narrowed a CREATE_CHILD_SA to; empty when it sent none.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct ChildSaResult {
    /// What the child SA carries on our side.
    pub ts_i: Vec<TrafficSelector>,
    /// What the child SA carries on the gateway's side.
    pub ts_r: Vec<TrafficSelector>,
}

struct ChosenIkeProposal {
    proposal_num: u8,
    proposal: Ikev2SaProposal,
}

/// What an IKE_AUTH response leads to.
enum AuthProgress {
    Step(Ikev2Step),
    /// An EAP response to send without asking the user.
    Answer(EapMessage),
}

impl AuthProgress {
    fn done(result: AuthResult) -> Self {
        Self::Step(Ikev2Step::Done(Box::new(result)))
    }
}

struct AuthContext {
    id_i: IdentificationPayload,
    id_r: IdentificationPayload,
    certificates: Vec<Bytes>,
    esp_spi: u32,
    username: String,
    pending: Option<EapMessage>,
    mschapv2: MsChapV2,
    authenticated: bool,
    final_auth: ResponderAuth,
}

/// How far an EAP-MSCHAPv2 login has got.
enum MsChapV2 {
    NotStarted,
    /// The challenge is answered. The server has yet to prove that it knows the password.
    Answered(mschapv2::Answered),
    Verified(SecretSlice<u8>),
    /// The server refused the answer, for this reason. An EAP Failure is to follow.
    Failed(String),
}

enum ClientAuth {
    /// No certificate
    Password,
    /// A key shared with the gateway
    PreSharedKey,
    /// A machine certificate
    Machine(Arc<dyn ClientCertificate + Send + Sync>),
    /// The user's own certificate
    User(Arc<dyn ClientCertificate + Send + Sync>),
}

/// The backoff of one outstanding request: when it is given up, and when it is next sent again, if at all.
struct Retransmission {
    deadline: Instant,
    interval: Duration,
    next: Option<Instant>,
    count: usize,
}

impl Retransmission {
    fn new(timeout: Duration, enabled: bool) -> Self {
        let now = Instant::now();
        Self {
            deadline: now + timeout,
            interval: RETRANSMIT_INITIAL,
            next: enabled.then(|| now + RETRANSMIT_INITIAL),
            count: 0,
        }
    }
}

impl Ikev2Service {
    /// Logs in (RFC 7296 §1.2), with whatever the session's [`Identity`](crate::model::Identity) is, and sets up the
    /// first child SA. Call it after [`init_ike_sa`](Self::init_ike_sa).
    ///
    /// A login with a password, or with a machine certificate, goes on with questions to be answered with
    /// [`answer_challenge`](Self::answer_challenge).
    pub async fn authenticate(&mut self, request: Ikev2AuthRequest) -> Result<Ikev2Step> {
        debug!("Begin IKE_AUTH");

        ensure!(self.session.is_keyed(), InvalidInput, "IKE_AUTH before IKE_SA_INIT");

        self.session.set_eap_msk(None);

        let client_auth = self.client_auth();

        let user_id = self.user_identity(&request.username);

        let id_i = match &client_auth {
            ClientAuth::User(certificate) => self
                .config
                .id_i
                .clone()
                .unwrap_or_else(|| IdentificationPayload::dn(certificate.subject())),
            ClientAuth::Machine(_) => {
                let machine_name = request
                    .machine_name
                    .as_deref()
                    .ok_or_else(|| err!(InvalidInput, "A machine certificate needs the machine name for IDi"))?;

                IdentificationPayload::key_id(format!("{machine_name}$"))
            }
            ClientAuth::Password | ClientAuth::PreSharedKey => user_id.clone(),
        };

        let esp_spi: u32 = random();

        let certificate_request = self.build_certificate_request(&client_auth, &request.certificate_validation)?;

        let payloads = self.build_ike_auth(
            &client_auth,
            &id_i,
            certificate_request,
            esp_spi,
            Bytes::from(request.auth_blob.into_bytes()),
        )?;

        let response = self.exchange(ExchangeType::IkeAuth, payloads, None, true).await?;

        // A gateway that refuses the user outright answers with EAP Failure alone, without IDr or AUTH.
        if Self::is_eap_failure(&response) {
            return Err(Self::eap_failure(&response));
        }

        let (first_auth, final_auth) = match client_auth {
            ClientAuth::PreSharedKey => (ResponderAuth::PreSharedKey, ResponderAuth::PreSharedKey),
            _ => (ResponderAuth::Initial, ResponderAuth::Final),
        };

        let (id_r, certificates) = self.authenticate_responder(&response, first_auth)?;

        if first_auth != ResponderAuth::PreSharedKey {
            validate_peer_certificates(
                &certificates,
                &request.certificate_validation,
                request.server_name.as_deref(),
                request.server_ip,
            )
            .await?;
        }
        self.check_responder_identity(&id_r, &certificates, &request.certificate_validation)?;

        self.auth = Some(AuthContext {
            id_i,
            id_r,
            certificates,
            esp_spi,
            username: request.username,
            pending: None,
            mschapv2: MsChapV2::NotStarted,
            authenticated: matches!(client_auth, ClientAuth::User(_) | ClientAuth::PreSharedKey),
            final_auth,
        });

        if matches!(client_auth, ClientAuth::Machine(_)) {
            return self.do_second_auth(user_id).await;
        }

        self.continue_auth(response).await
    }

    /// The identity of a user who authenticates with credentials.
    ///
    /// RFC 7296 §3.5: KEY_ID data is opaque, and Check Point puts a NUL-terminated user name in it.
    /// Without a user name, as in identity provider login, the Check Point client identifies itself
    /// by its address instead: an empty KEY_ID fails the login once the browser step is done.
    fn user_identity(&self, username: &str) -> IdentificationPayload {
        if let Some(id_i) = &self.config.id_i {
            return id_i.clone();
        }

        match self.local_address {
            Some(address) if username.is_empty() => IdentificationPayload::ipv4(address),
            _ => {
                let terminator = if self.config.check_point.is_some() { "\0" } else { "" };
                IdentificationPayload::key_id(format!("{username}{terminator}"))
            }
        }
    }

    async fn do_second_auth(&mut self, user_id: IdentificationPayload) -> Result<Ikev2Step> {
        debug!("Machine authenticated, beginning the user's authentication round");

        self.auth
            .as_mut()
            .ok_or_else(|| err!(InvalidInput, "IKE_AUTH is not running"))?
            .id_i = user_id.clone();

        let response = self
            .exchange(
                ExchangeType::IkeAuth,
                vec![Payload::IdentificationInitiator(user_id)],
                None,
                true,
            )
            .await?;

        self.continue_auth(response).await
    }

    /// The CERTREQ for the gateway's certificate, naming the CAs we accept when they are our own choice. One
    /// that names none asks for any certificate: strongSwan by default sends its own only when asked.
    ///
    /// Check Point gateways send theirs regardless, and their client asks in the machine round alone, naming no CA.
    fn build_certificate_request(
        &self,
        client_auth: &ClientAuth,
        validation: &IkeCertificateValidation,
    ) -> Result<Option<Payload>> {
        let data = match (validation, client_auth) {
            // the gateway authenticates with the key as well
            (_, ClientAuth::PreSharedKey) => return Ok(None),
            (_, ClientAuth::Machine(_)) if self.config.check_point.is_some() => Bytes::default(),
            _ if self.config.check_point.is_some() => return Ok(None),
            (IkeCertificateValidation::TrustedIssuers(roots), _) => certificate_authority_hashes(roots)?,
            _ => Bytes::default(),
        };

        Ok(Some(Payload::CertificateRequest(CertificatePayload {
            encoding: CertificateEncoding::X509CertificateSignature,
            data,
        })))
    }

    fn build_ike_auth(
        &self,
        client_auth: &ClientAuth,
        id_i: &IdentificationPayload,
        certificate_request: Option<Payload>,
        esp_spi: u32,
        auth_blob: Bytes,
    ) -> Result<Vec<Payload>> {
        let mut payloads = vec![Payload::IdentificationInitiator(id_i.clone())];
        // RFC 7296 §1.2: CERTREQ and IDr go between our certificates and AUTH
        let responder_payloads = certificate_request
            .into_iter()
            .chain(self.config.id_r.clone().map(Payload::IdentificationResponder));

        match client_auth {
            ClientAuth::Password => payloads.extend(responder_payloads),
            ClientAuth::PreSharedKey => {
                debug!("Authenticating with a pre-shared key");

                payloads.extend(responder_payloads);
                payloads.push(Payload::Authentication(
                    self.session.auth_i_pre_shared_key(&id_i.to_bytes())?,
                ));
            }
            ClientAuth::Machine(certificate) => {
                debug!("Authenticating the machine as '{}'", certificate.subject_name());

                payloads.extend(Self::certificate_payloads(certificate.certs().into_iter().take(1)));

                payloads.extend(responder_payloads);
                payloads.push(Payload::Authentication(
                    self.session.auth_i_signature(&id_i.to_bytes())?,
                ));
            }
            ClientAuth::User(certificate) => {
                debug!("Authenticating the user as '{}'", certificate.subject_name());

                payloads.extend(Self::certificate_payloads(certificate.certs()));
                payloads.extend(responder_payloads);
                payloads.push(Payload::Authentication(
                    self.session.auth_i_signature(&id_i.to_bytes())?,
                ));
            }
        }

        payloads.extend(self.config.build_config_request().map(Payload::Configuration));

        payloads.extend([
            Payload::SecurityAssociation(SecurityAssociationPayload {
                proposals: self.config.build_esp_proposals(esp_spi, None),
            }),
            Payload::TrafficSelectorInitiator(TrafficSelectorPayload {
                selectors: self.config.ts_i.clone(),
            }),
            Payload::TrafficSelectorResponder(TrafficSelectorPayload {
                selectors: self.config.ts_r.clone(),
            }),
            Payload::Notify(NotifyPayload::new(NotifyType::InitialContact, Bytes::default())),
            Payload::Notify(NotifyPayload::new(
                NotifyType::EspTfcPaddingNotSupported,
                Bytes::default(),
            )),
            Payload::Notify(NotifyPayload::new(NotifyType::NonFirstFragmentsAlso, Bytes::default())),
        ]);

        if let Some(check_point) = &self.config.check_point {
            debug!("Sending the CCC auth blob as {:?}", check_point.ccc_auth_notify);

            payloads.extend(
                check_point
                    .ccc_auth_notify
                    .iter()
                    .map(|notify_type| Payload::Notify(NotifyPayload::new(*notify_type, auth_blob.clone()))),
            );
        }

        payloads.push(Payload::Notify(NotifyPayload::new(
            NotifyType::MultipleAuthSupported,
            Bytes::default(),
        )));

        if matches!(client_auth, ClientAuth::Machine(_)) {
            if let Some(notify_type) = self
                .config
                .check_point
                .as_ref()
                .and_then(|check_point| check_point.machine_auth_notify)
            {
                payloads.push(Payload::Notify(NotifyPayload::new(notify_type, Bytes::default())));
            }

            payloads.push(Payload::Notify(NotifyPayload::new(
                NotifyType::AnotherAuthFollows,
                Bytes::default(),
            )));
        }

        Ok(payloads)
    }

    fn certificate_payloads(certificates: impl IntoIterator<Item = Bytes>) -> impl Iterator<Item = Payload> {
        certificates.into_iter().map(|data| {
            Payload::Certificate(CertificatePayload {
                encoding: CertificateEncoding::X509CertificateSignature,
                data,
            })
        })
    }

    fn authenticate_responder(
        &self,
        response: &Ikev2Message,
        round: ResponderAuth,
    ) -> Result<(IdentificationPayload, Vec<Bytes>)> {
        let (id_r, certificates) = Self::responder_identity(response)?;

        let auth = response
            .payloads
            .iter()
            .find_map(|p| match p {
                Payload::Authentication(auth) => Some(auth),
                _ => None,
            })
            .context("No AUTH payload in the IKE_AUTH response")?;

        self.session
            .verify_auth_r(&id_r.to_bytes(), auth, &certificates, round)
            .map_err(|e| e.with_kind(ErrorKind::Authentication))?;
        debug!("Responder authenticated with {:?}", auth.auth_method);

        Ok((id_r, certificates))
    }

    /// Holds the identity the responder claims to the one we expect, or else to its certificate: any other
    /// certificate by the same issuer would authenticate as well. An unvalidated certificate proves nothing, one
    /// pinned by its fingerprint needs no name, and a pre-shared key login has none.
    fn check_responder_identity(
        &self,
        id_r: &IdentificationPayload,
        certificates: &[Bytes],
        validation: &IkeCertificateValidation,
    ) -> Result<()> {
        if let Some(expected) = &self.config.id_r {
            ensure!(
                expected.matches(id_r),
                Authentication,
                "Responder identifies itself as {id_r:?}, expected {expected:?}"
            );
            return Ok(());
        }

        if !matches!(validation, IkeCertificateValidation::TrustedIssuers(_)) || self.session.has_pre_shared_key() {
            return Ok(());
        }

        let certificate = certificates.first().context("No certificate to hold IDr to")?;
        if id_r.is_in_certificate(&from_der_or_pem(certificate)?)? {
            return Ok(());
        }

        // what Check Point gateways put in IDr has not been observed to follow the certificate
        ensure!(
            self.config.check_point.is_some(),
            Authentication,
            "Responder identifies itself as {id_r:?}, which is not in its certificate"
        );
        warn!("Responder identifies itself as {id_r:?}, which is not in its certificate");
        Ok(())
    }

    /// Answers the question that [`authenticate`](Self::authenticate) or the last `answer_challenge` returned.
    pub async fn answer_challenge(&mut self, answer: Bytes) -> Result<Ikev2Step> {
        let (auth, pending) = self
            .auth
            .as_mut()
            .and_then(|auth| auth.pending.take().map(|pending| (auth, pending)))
            .ok_or_else(|| err!(InvalidInput, "No outstanding challenge to answer"))?;

        let answer = if self.config.check_point.is_none() && pending.eap_type == Some(EapType::MsChapV2) {
            let mschapv2::Request::Challenge { id, challenge } = mschapv2::Request::parse(&pending.data)? else {
                bail!(InvalidInput, "No EAP-MSCHAPv2 challenge to answer");
            };
            let (response, answered) = mschapv2::respond(id, &challenge, &auth.username, &answer)?;
            auth.mschapv2 = MsChapV2::Answered(answered);
            response
        } else {
            answer
        };

        let response = self.answer_eap(EapMessage::response(&pending, answer), false).await?;

        self.continue_auth(response).await
    }

    async fn answer_eap(&mut self, answer: EapMessage, retransmit: bool) -> Result<Ikev2Message> {
        self.exchange(
            ExchangeType::IkeAuth,
            vec![Payload::Eap(BasicPayload::new_sensitive(answer.to_bytes()))],
            Some(self.config.auth_timeout),
            retransmit,
        )
        .await
    }

    /// The answer to an EAP request that needs nothing from the user, `None` when it does.
    fn automatic_eap_answer(&mut self, request: &EapMessage) -> Result<Option<EapMessage>> {
        ensure!(request.code == EapCode::Request, "Unexpected EAP {:?}", request.code);
        let auth = self
            .auth
            .as_mut()
            .ok_or_else(|| err!(InvalidInput, "IKE_AUTH is not running"))?;

        let data = match request.eap_type {
            Some(EapType::Identity) => {
                ensure!(
                    !auth.username.is_empty(),
                    "The gateway asks for a user name, and there is none"
                );
                Bytes::copy_from_slice(auth.username.as_bytes())
            }
            // RFC 3748 §5.2: a message for the user, acknowledged with an empty response
            Some(EapType::Notification) => {
                debug!("EAP notification: {}", request.data.escape_ascii());
                Bytes::new()
            }
            Some(EapType::MsChapV2) => {
                let state = std::mem::replace(&mut auth.mschapv2, MsChapV2::NotStarted);
                match (mschapv2::Request::parse(&request.data)?, state) {
                    (mschapv2::Request::Challenge { .. }, MsChapV2::NotStarted) => {
                        ensure!(
                            !auth.username.is_empty(),
                            InvalidInput,
                            "EAP-MSCHAPv2 needs a user name"
                        );
                        return Ok(None);
                    }
                    (mschapv2::Request::Success { message }, MsChapV2::Answered(answered)) => {
                        auth.mschapv2 = MsChapV2::Verified(answered.verify(&message)?);
                        Bytes::from_static(mschapv2::SUCCESS_RESPONSE)
                    }
                    (mschapv2::Request::Failure { message }, MsChapV2::Answered(_)) => {
                        // also when it allows another try: the caller starts over
                        auth.mschapv2 = MsChapV2::Failed(mschapv2::failure_reason(&message));
                        Bytes::from_static(mschapv2::FAILURE_RESPONSE)
                    }
                    _ => bail!("EAP-MSCHAPv2 request out of order"),
                }
            }
            // RFC 3748 §2.1: once a method has begun there is no other
            _ if !matches!(auth.mschapv2, MsChapV2::NotStarted) => {
                bail!("The gateway changed the EAP method to {:?}", request.eap_type)
            }
            Some(EapType::GenericTokenCard | EapType::OneTimePassword) => return Ok(None),
            // RFC 3748 §5.3.1: the methods we would rather have
            _ => {
                debug!("Refusing EAP method {:?}", request.eap_type);
                let methods = [EapType::MsChapV2, EapType::GenericTokenCard];
                return Ok(Some(EapMessage {
                    eap_type: Some(EapType::LegacyNak),
                    ..EapMessage::response(request, methods.into_iter().map(u8::from).collect())
                }));
            }
        };

        Ok(Some(EapMessage::response(request, data)))
    }

    async fn continue_auth(&mut self, mut response: Ikev2Message) -> Result<Ikev2Step> {
        for _ in 0..MAX_AUTOMATIC_EAP_ANSWERS {
            match self.process_auth(response).await? {
                AuthProgress::Step(step) => return Ok(step),
                AuthProgress::Answer(answer) => response = self.answer_eap(answer, true).await?,
            }
        }

        bail!("The gateway keeps sending EAP requests")
    }

    async fn process_auth(&mut self, response: Ikev2Message) -> Result<AuthProgress> {
        let eap = response
            .payloads
            .iter()
            .find_map(|p| match p {
                Payload::Eap(eap) => Some(EapMessage::parse(&eap.data)),
                _ => None,
            })
            .transpose()?;

        let auth_log = response.payloads.iter().find_map(|p| match p {
            Payload::Notify(payload) if payload.notify_type == NotifyType::CpRaAuthLog => Some(payload.data.clone()),
            _ => None,
        });

        let Some(eap) = eap else {
            ensure!(
                self.auth.as_ref().is_some_and(|auth| auth.authenticated),
                Authentication,
                "Responder did not request EAP, and the user has not authenticated"
            );

            debug!("Authentication accepted, no EAP requested");

            return self.finish(response, auth_log).map(AuthProgress::done);
        };

        // whoever else has the key could be asking for the password
        ensure!(
            !self.session.has_pre_shared_key(),
            Authentication,
            "Responder requested EAP in a pre-shared key login"
        );

        match eap.code {
            EapCode::Failure => {
                return Err(match self.auth.as_mut().map(|auth| &auth.mschapv2) {
                    Some(MsChapV2::Failed(reason)) => err!(Authentication, "{reason}"),
                    _ => Self::eap_failure(&response),
                });
            }
            EapCode::Success => {
                let auth = self
                    .auth
                    .as_mut()
                    .ok_or_else(|| err!(InvalidInput, "IKE_AUTH is not running"))?;
                match std::mem::replace(&mut auth.mschapv2, MsChapV2::NotStarted) {
                    MsChapV2::NotStarted => {}
                    MsChapV2::Answered(_) | MsChapV2::Failed(_) => {
                        bail!(
                            Authentication,
                            "The EAP server did not prove that it knows the password"
                        )
                    }
                    MsChapV2::Verified(msk) => self.session.set_eap_msk(Some(msk)),
                }

                debug!("EAP succeeded, sending AUTH");
            }
            _ => {
                trace!("EAP challenge: {:?} id {}", eap.eap_type, eap.identifier);

                // the Check Point client's caller answers everything, the identity included
                if self.config.check_point.is_none()
                    && let Some(answer) = self.automatic_eap_answer(&eap)?
                {
                    return Ok(AuthProgress::Answer(answer));
                }

                let auth = self
                    .auth
                    .as_mut()
                    .ok_or_else(|| err!(InvalidInput, "IKE_AUTH is not running"))?;
                auth.pending = Some(eap.clone());

                return Ok(AuthProgress::Step(Ikev2Step::NeedsChallenge(AuthPrompt { eap })));
            }
        }

        let id_i = self
            .auth
            .as_ref()
            .ok_or_else(|| err!(InvalidInput, "IKE_AUTH is not running"))?
            .id_i
            .clone();
        let auth = self.session.auth_i(&id_i.to_bytes())?;

        let response = self
            .exchange(ExchangeType::IkeAuth, vec![Payload::Authentication(auth)], None, true)
            .await?;

        self.finish(response, auth_log).map(AuthProgress::done)
    }

    fn finish(&mut self, response: Ikev2Message, auth_log: Option<Bytes>) -> Result<AuthResult> {
        let context = self
            .auth
            .take()
            .ok_or_else(|| err!(InvalidInput, "IKE_AUTH is not running"))?;

        let auth = response
            .payloads
            .iter()
            .find_map(|p| match p {
                Payload::Authentication(auth) => Some(auth),
                _ => None,
            })
            .context("No AUTH payload in the final IKE_AUTH response")?;

        self.session
            .verify_auth_r(
                &context.id_r.to_bytes(),
                auth,
                &context.certificates,
                context.final_auth,
            )
            .map_err(|e| e.with_kind(ErrorKind::Authentication))?;

        // the first child SA has the key exchange of IKE_SA_INIT (RFC 7296 §1.2)
        let (proposal, _) = self.parse_esp_proposal(&response, context.esp_spi)?;
        let ts_i = self
            .negotiated_selectors(&response, true)?
            .context("No TSi payload in the final IKE_AUTH response")?;
        let ts_r = self
            .negotiated_selectors(&response, false)?
            .context("No TSr payload in the final IKE_AUTH response")?;
        let config_reply = Self::parse_config_reply(&response)?;
        let office_mode = Self::office_mode_from(config_reply.as_deref().unwrap_or_default(), context.username)?;

        if self.config.check_point.is_some() {
            ensure!(
                config_reply.is_some(),
                "No CFG_REPLY payload in the final IKE_AUTH response"
            );
            ensure!(office_mode.is_some(), "No address in the CFG_REPLY");
        }

        self.session.init_from_child_sa(proposal)?;

        if let Some(lifetime) = response
            .find_notify(NotifyType::AuthLifetime)
            .filter(|n| n.data.len() >= 4)
            .map(|n| u32::from_be_bytes(n.data[..4].try_into().unwrap_or_default()))
        {
            debug!("Authentication lifetime: {lifetime} seconds");
            self.session.set_lifetime(Duration::from_secs(lifetime as u64));
        }

        let address_expiry = Self::parse_address_expiry(&response);

        match address_expiry {
            Some(expiry) => debug!("Office mode address expires in {} seconds", expiry.as_secs()),
            None => debug!("Gateway stated no office mode address expiry"),
        }

        let result = AuthResult {
            office_mode,
            config_reply: config_reply.unwrap_or_default(),
            ts_i,
            ts_r,
            notifies: response.notifies().cloned().collect(),
            address_expiry,
            auth_log,
        };

        let (esp_in, esp_out) = (self.session.esp_in(), self.session.esp_out());
        trace!("IN  SPI : {:08x}, key len {}", esp_in.spi, esp_in.sk_e.len());
        trace!("OUT SPI : {:08x}, key len {}", esp_out.spi, esp_out.sk_e.len());

        match &result.office_mode {
            Some(office_mode) => debug!("End IKE_AUTH, address: {}", office_mode.ip_address),
            None => debug!("End IKE_AUTH, no address assigned"),
        }

        self.transport.enable_keepalive();

        Ok(result)
    }

    /// Sends a request and waits for its response, sending it again on a backoff when `retransmit` is set
    /// and the transport can lose it (RFC 7296 §2.1). The responder answers a retransmission from the
    /// response it keeps for the Message ID, so a late duplicate is ignored like any stale response.
    async fn exchange(
        &mut self,
        exchange_type: ExchangeType,
        payloads: Vec<Payload>,
        timeout: Option<Duration>,
        retransmit: bool,
    ) -> Result<Ikev2Message> {
        let sa = (self.session.initiator_spi(), self.session.responder_spi());
        let message_id = self.message_id;

        let response = self
            .exchange_on(sa, message_id, exchange_type, payloads, timeout, retransmit)
            .await?;

        // a rejection is still the response, so the Message ID is spent: reusing it
        // would only fetch the peer's cached answer to the rejected request
        self.message_id += 1;

        if let Some(notify_type) = response.error_notify() {
            return Err(ExchangeRejected::new(&response, notify_type).into());
        }

        Ok(response)
    }

    /// An exchange on the IKE SA with the given SPIs. Returns the response whether or not it is a rejection.
    async fn exchange_on(
        &mut self,
        (initiator_spi, responder_spi): (u64, u64),
        message_id: u32,
        exchange_type: ExchangeType,
        payloads: Vec<Payload>,
        timeout: Option<Duration>,
        retransmit: bool,
    ) -> Result<Ikev2Message> {
        let request = Ikev2Message {
            initiator_spi,
            responder_spi,
            version: IKEV2_VERSION,
            exchange_type,
            flags: self.initiator_flag(initiator_spi, responder_spi),
            message_id,
            payloads,
        };

        self.transport.send_request(&request).await?;

        let mut retransmission = Retransmission::new(
            timeout.unwrap_or(self.config.exchange_timeout),
            retransmit && !self.transport.is_reliable(),
        );

        loop {
            let response = self.receive_response(&mut retransmission).await?;

            if response.exchange_type == ExchangeType::Informational && !response.is_response() {
                debug!("Acknowledging a responder-initiated INFORMATIONAL");
                self.acknowledge(&response).await?;

                if let Some(notify_type) = response.error_notify() {
                    return Err(ExchangeRejected::new(&response, notify_type))
                        .with_context(|| format!("IKEv2 notify error {notify_type:?}"));
                }
                continue;
            }

            // Whatever its Message ID, which counts the peer's requests and not ours. RFC 7296 §2.25: one that
            // crosses ours is to be tried again. A Check Point gateway has not been seen to be told so; without
            // an answer it sends the request again, for `poll_request` to find.
            if !response.is_response() {
                debug!("Peer sent a {:?} request during our exchange", response.exchange_type);
                if response.exchange_type == ExchangeType::CreateChildSa && self.config.check_point.is_none() {
                    self.reject(&response, NotifyType::TemporaryFailure, Bytes::default())
                        .await?;
                }
                continue;
            }

            if response.message_id != message_id
                || (response.initiator_spi, response.responder_spi) != (initiator_spi, responder_spi)
            {
                warn!(
                    "Ignoring a response for message {} while waiting for {}",
                    response.message_id, message_id
                );
                continue;
            }

            return Ok(response);
        }
    }

    /// Receives the next message before the request's deadline, sending the outstanding request again
    /// whenever a backoff interval passes without one: a single lost datagram would otherwise fail the
    /// whole exchange. The schedule carries over between calls, so a message set aside does not restart it.
    async fn receive_response(&mut self, retransmission: &mut Retransmission) -> Result<Ikev2Message> {
        loop {
            let wait = match retransmission.next {
                Some(next) => retransmission.deadline.min(next),
                None => retransmission.deadline,
            };

            match self
                .transport
                .receive(wait.saturating_duration_since(Instant::now()))
                .await
            {
                Err(e)
                    if retransmission.next.is_some()
                        && e.kind() == ErrorKind::Timeout
                        && Instant::now() < retransmission.deadline =>
                {
                    retransmission.count += 1;
                    debug!(
                        "No response in {:?}, retransmission {}",
                        retransmission.interval, retransmission.count
                    );
                    self.transport.retransmit().await?;
                    retransmission.interval = (retransmission.interval * 2).min(RETRANSMIT_MAX);
                    retransmission.next = Some(Instant::now() + retransmission.interval);
                }
                result => return result,
            }
        }
    }

    /// Replaces the child SA with one that has new keys and SPIs (RFC 7296 §1.3.3), and deletes the old one. If the
    /// peer no longer has it, a new one is set up all the same.
    pub async fn rekey_child_sa(&mut self) -> Result<ChildSaResult> {
        debug!("Rekeying the child SA");

        let replacing = self.session.esp_in().spi;

        if replacing == 0 {
            return self.establish_child_sa(None).await;
        }

        match self.establish_child_sa(Some(replacing)).await {
            Err(e)
                if e.rejection()
                    .is_some_and(|r| r.notify_type == NotifyType::ChildSaNotFound) =>
            {
                // The peer dropped the SA while nobody was answering, e.g. across a
                // suspend; the IKE SA it just answered on can still carry a new one.
                warn!("Peer no longer has child SA {:08x}, creating a new one", replacing);
                self.establish_child_sa(None).await
            }
            other => other,
        }
    }

    /// Sets up a child SA (RFC 7296 §1.3.1), whose keys replace those in the session. The one before is not deleted.
    pub async fn create_child_sa(&mut self) -> Result<ChildSaResult> {
        debug!("Creating a child SA");

        self.establish_child_sa(None).await
    }

    /// Runs `exchange` with a KE payload for `group`, and once more for every other group of `offered` the peer
    /// asks for instead (RFC 7296 §1.3).
    async fn create_child_sa_exchange(
        &mut self,
        mut group: DhGroup,
        offered: &[DhGroup],
        payloads: impl Fn(&Self, &KeyExchange, DhGroup) -> Result<Vec<Payload>>,
    ) -> Result<(Ikev2Message, KeyExchange, DhGroup)> {
        let mut tried = Vec::new();

        loop {
            let ours = KeyExchange::new(group)?;
            let request = payloads(self, &ours, group)?;
            tried.push(group);

            match self.exchange(ExchangeType::CreateChildSa, request, None, true).await {
                Ok(response) => return Ok((response, ours, group)),
                Err(e) => {
                    let wanted = e
                        .rejection()
                        .filter(|rejected| rejected.notify_type == NotifyType::InvalidKePayload)
                        .and_then(|rejected| rejected.dh_group)
                        .filter(|wanted| offered.contains(wanted) && !tried.contains(wanted));
                    match wanted {
                        Some(wanted) if wanted != DhGroup::None => {
                            debug!("Peer wants D-H group {wanted:?}, trying again");
                            group = wanted;
                        }
                        _ => return Err(e),
                    }
                }
            }
        }
    }

    async fn establish_child_sa(&mut self, replacing: Option<u32>) -> Result<ChildSaResult> {
        let spi: u32 = random();

        let (response, nonce, key_exchange) = match self.config.pfs_group(self.session.dh_group().into()) {
            None => {
                let nonce = Bytes::copy_from_slice(&random::<[u8; CHILD_SA_NONCE_SIZE]>());
                let payloads = self.child_sa_request(replacing, spi, &nonce, None);
                let response = self.exchange(ExchangeType::CreateChildSa, payloads, None, true).await?;
                (response, nonce, None)
            }
            Some(group) => {
                let offered = self.config.pfs_groups.clone();
                let (response, ours, group) = self
                    .create_child_sa_exchange(group, &offered, |service, ours, group| {
                        let key_exchange = KeyExchangePayload {
                            dh_group: group,
                            data: ours.public_key()?,
                        };
                        Ok(service.child_sa_request(replacing, spi, &ours.nonce(), Some(key_exchange)))
                    })
                    .await?;
                (response, ours.nonce(), Some((ours, group)))
            }
        };

        let (proposal, chosen_group) = self.parse_esp_proposal(&response, spi)?;
        let shared_secret = match (chosen_group, &key_exchange) {
            (DhGroup::None, None) => Bytes::new(),
            (DhGroup::None, Some(_)) if self.config.pfs_is_optional() => {
                debug!("Peer does without a key exchange for the child SA");
                Bytes::new()
            }
            (DhGroup::None, Some(_)) => bail!("Responder left out the key exchange of the child SA"),
            (chosen, Some((ours, group))) if chosen == *group => {
                let theirs = Self::key_exchange_of(&response).context("No KE payload in the child SA response")?;
                ensure!(
                    theirs.dh_group == chosen,
                    "Responder's KE payload is for {:?}",
                    theirs.dh_group
                );
                ours.shared_secret(&theirs.data)?
            }
            (chosen, _) => {
                bail!("Responder chose {chosen:?} for the child SA, which our KE payload is not for")
            }
        };

        let peer_nonce = Self::nonce_of(&response)?;
        let result = ChildSaResult {
            ts_i: self.negotiated_selectors(&response, true)?.unwrap_or_default(),
            ts_r: self.negotiated_selectors(&response, false)?.unwrap_or_default(),
        };

        self.session
            .rekey_child_sa(proposal, &shared_secret, &nonce, &peer_nonce, true)?;

        debug!(
            "Child SA established, IN SPI {:08x}, OUT SPI {:08x}, group {:?}",
            self.session.esp_in().spi,
            self.session.esp_out().spi,
            chosen_group
        );

        if let Some(old_spi) = replacing {
            self.delete_child_sa(old_spi).await?;
        }

        Ok(result)
    }

    fn child_sa_request(
        &self,
        replacing: Option<u32>,
        spi: u32,
        nonce: &Bytes,
        key_exchange: Option<KeyExchangePayload>,
    ) -> Vec<Payload> {
        let mut payloads = Vec::new();

        // RFC 7296 §3.10: the notify names the SA being replaced by the SPI its
        // sender expects inbound, which is ours.
        if let Some(old_spi) = replacing {
            payloads.push(Payload::Notify(NotifyPayload {
                protocol_id: ProtocolId::Esp,
                spi: Bytes::copy_from_slice(&old_spi.to_be_bytes()),
                notify_type: NotifyType::RekeySa,
                data: Bytes::default(),
            }));
        }

        payloads.extend([
            Payload::SecurityAssociation(SecurityAssociationPayload {
                proposals: self
                    .config
                    .build_esp_proposals(spi, key_exchange.as_ref().map(|ke| ke.dh_group)),
            }),
            Payload::Nonce(BasicPayload::new(nonce.clone())),
        ]);
        payloads.extend(key_exchange.map(Payload::KeyExchange));
        payloads.extend([
            Payload::TrafficSelectorInitiator(TrafficSelectorPayload {
                selectors: self.config.ts_i.clone(),
            }),
            Payload::TrafficSelectorResponder(TrafficSelectorPayload {
                selectors: self.config.ts_r.clone(),
            }),
        ]);

        payloads
    }

    fn key_exchange_of(message: &Ikev2Message) -> Option<&KeyExchangePayload> {
        message.payloads.iter().find_map(|p| match p {
            Payload::KeyExchange(ke) => Some(ke),
            _ => None,
        })
    }

    /// Replaces the IKE SA with one that has new keys, SPIs and Message IDs (RFC 7296 §1.3.2). The child SA moves
    /// over as it is. When this fails, the old IKE SA is still the one in use.
    ///
    /// Not tried against a Check Point gateway, which starts these rekeys itself.
    pub async fn rekey_ike_sa(&mut self) -> Result<()> {
        debug!("Rekeying the IKE SA");

        let old_sa = (self.session.initiator_spi(), self.session.responder_spi());
        let spi: u64 = random();
        let offered = self.config.dh_groups.clone();
        let session_group = DhGroup::from(self.session.dh_group());
        let group = if offered.contains(&session_group) {
            session_group
        } else {
            *offered.first().ok_or_else(|| err!(InvalidInput, "No D-H groups"))?
        };

        let (response, ours, group) = self
            .create_child_sa_exchange(group, &offered, |service, ours, group| {
                Ok(vec![
                    Payload::SecurityAssociation(SecurityAssociationPayload {
                        proposals: service
                            .config
                            .build_ike_proposals(group, Bytes::copy_from_slice(&spi.to_be_bytes())),
                    }),
                    Payload::Nonce(BasicPayload::new(ours.nonce())),
                    Payload::KeyExchange(KeyExchangePayload {
                        dh_group: group,
                        data: ours.public_key()?,
                    }),
                ])
            })
            .await?;

        let proposal = response
            .payloads
            .iter()
            .find_map(|p| match p {
                Payload::SecurityAssociation(sa) => sa.proposals.first(),
                _ => None,
            })
            .context("No SA payload in the response")?;
        ensure!(
            proposal.protocol_id == ProtocolId::Ike,
            "Responder answered an IKE SA rekey with an {:?} proposal",
            proposal.protocol_id
        );
        let chosen = self.negotiated_ike_proposal(proposal)?;
        let key_exchange = Self::key_exchange_of(&response).context("No KE payload in the IKE SA rekey response")?;
        ensure!(
            key_exchange.dh_group == group && chosen.dh_group == group,
            "Responder chose {:?} with a KE payload for {:?}, ours was for {group:?}",
            chosen.dh_group,
            key_exchange.dh_group
        );

        let proposal = Ikev2SaProposal {
            initiator_spi: spi,
            responder_spi: Self::ike_spi_of(proposal)?,
            ..chosen
        };
        let nonce = Self::nonce_of(&response)?;
        let rekeyed = self
            .session
            .finish_ike_sa_rekey(ours, proposal, key_exchange.data.clone(), nonce)?;

        self.session.install_ike_sa(rekeyed);
        let message_id = std::mem::take(&mut self.message_id);

        debug!(
            "IKE SA rekeyed, SPIs {:016x} {:016x}",
            self.session.initiator_spi(),
            self.session.responder_spi()
        );

        // RFC 7296 §2.8: whoever started the rekey deletes the old SA, on that SA. The new one is in use already,
        // so a peer that does not answer has only its own copy left over.
        let delete = vec![Payload::Delete(DeletePayload {
            protocol_id: ProtocolId::Ike,
            spi_size: 0,
            spis: Vec::new(),
        })];
        if let Err(e) = self
            .exchange_on(old_sa, message_id, ExchangeType::Informational, delete, None, true)
            .await
        {
            warn!("Cannot delete the replaced IKE SA: {e:#}");
        }
        self.session.forget_previous_sa();

        Ok(())
    }

    /// The 8-octet SPI of an IKE proposal in a rekey.
    fn ike_spi_of(proposal: &Proposal) -> Result<u64> {
        let spi = <[u8; 8]>::try_from(proposal.spi.as_ref())
            .map_err(|_| err!("{}-octet SPI, expected 8", proposal.spi.len()))?;
        Ok(u64::from_be_bytes(spi))
    }

    /// Checks that the gateway still has the IKE SA, with an empty INFORMATIONAL exchange (RFC 7296 §2.4). An
    /// error after [`Ikev2Config::exchange_timeout`] means that it does not, or cannot be reached.
    pub async fn check_liveness(&mut self) -> Result<()> {
        self.exchange(ExchangeType::Informational, Vec::new(), None, true)
            .await
            .context("The gateway does not answer")?;

        Ok(())
    }

    /// Tells the peer that a child SA is gone. `spi` is the one we received on.
    pub async fn delete_child_sa(&mut self, spi: u32) -> Result<()> {
        debug!("Deleting child SA {:08x}", spi);

        let payloads = vec![Payload::Delete(DeletePayload {
            protocol_id: ProtocolId::Esp,
            spi_size: 4,
            spis: vec![Bytes::copy_from_slice(&spi.to_be_bytes())],
        })];

        self.exchange(ExchangeType::Informational, payloads, None, true).await?;

        Ok(())
    }

    /// Tells the peer that the IKE SA is gone, and its child SA with it, and waits for the answer.
    pub async fn delete_ike_sa(&mut self) -> Result<()> {
        debug!("Deleting the IKE SA");

        let payloads = vec![Payload::Delete(DeletePayload {
            protocol_id: ProtocolId::Ike,
            spi_size: 0,
            spis: Vec::new(),
        })];

        self.exchange(ExchangeType::Informational, payloads, None, true).await?;

        Ok(())
    }

    /// Serializes the session so that [`load_session`](Self::load_session) can continue it, in another process too.
    /// The result contains the keys of the IKE SA. `office_mode` is stored with it.
    pub fn save_session(&mut self, office_mode: Option<&OfficeMode>) -> Result<Vec<u8>> {
        self.session.set_message_id(self.message_id);
        self.session.save(office_mode)
    }

    /// Continues a saved session, and returns the address that was stored with it. The keys of the child SA are not
    /// saved: call [`rekey_child_sa`](Self::rekey_child_sa) next.
    pub fn load_session(&mut self, data: &[u8]) -> Result<Option<OfficeMode>> {
        let office_mode = self.session.load(data)?;
        self.message_id = self.session.message_id();

        debug!("Restored IKE session, next message id {}", self.message_id);

        self.transport.enable_keepalive();

        Ok(office_mode)
    }

    /// Extends the lease of the address the gateway assigned.
    pub async fn renew_office_mode(&mut self, address: Ipv4Addr) -> Result<OfficeModeLease> {
        debug!("Renewing the office mode lease on {}", address);

        let payloads = vec![Payload::Configuration(self.config.build_renewal_request(address))];

        let response = self.exchange(ExchangeType::Informational, payloads, None, true).await?;

        let lease = OfficeModeLease {
            address: Self::config_address(&response, ConfigurationAttributeType::InternalIp4Address)
                .context("No address in the CFG_REPLY")?,
            netmask: Self::config_address(&response, ConfigurationAttributeType::InternalIp4Netmask),
            expiry: Self::parse_address_expiry(&response),
        };

        match lease.expiry {
            Some(expiry) => debug!(
                "Office mode lease renewed: {} for {} seconds",
                lease.address,
                expiry.as_secs()
            ),
            None => debug!("Office mode lease renewed: {}, no expiry stated", lease.address),
        }

        Ok(lease)
    }

    fn config_address(response: &Ikev2Message, attribute_type: ConfigurationAttributeType) -> Option<Ipv4Addr> {
        response
            .payloads
            .iter()
            .find_map(|p| match p {
                Payload::Configuration(config) => Some(config),
                _ => None,
            })?
            .attributes
            .iter()
            .find(|a| a.attribute_type == attribute_type)
            .and_then(|a| <[u8; 4]>::try_from(a.data.as_ref()).ok())
            .map(Ipv4Addr::from)
    }

    /// Waits briefly for a request the peer may have opened, returning `None` when none arrives in `timeout`.
    pub async fn poll_request(&mut self, timeout: Duration) -> Result<Option<Ikev2Message>> {
        match self.transport.receive(timeout).await {
            Ok(message) if !message.is_response() => Ok(Some(message)),
            Ok(message) => {
                warn!("Discarding a stray response for message {}", message.message_id);
                Ok(None)
            }
            // nothing to read is the normal case, not a failure
            Err(e) if e.kind() == ErrorKind::Timeout => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Answers a request the peer opened, and reports what it asked for.
    pub async fn handle_request(&mut self, request: &Ikev2Message) -> Result<PeerRequest> {
        ensure!(!request.is_response(), InvalidInput, "Not a peer request");

        match request.exchange_type {
            ExchangeType::CreateChildSa if Self::rekeys_ike_sa(request) => self.answer_ike_sa_rekey(request).await,
            ExchangeType::CreateChildSa => self.answer_child_sa_rekey(request).await,
            ExchangeType::Informational => self.answer_informational(request).await,
            other => {
                debug!("Ignoring a peer-initiated {:?}", other);
                Ok(PeerRequest::Other)
            }
        }
    }

    /// RFC 7296 §1.3.2: a CREATE_CHILD_SA whose SA payload proposes the IKE protocol rekeys the IKE SA.
    fn rekeys_ike_sa(request: &Ikev2Message) -> bool {
        request.payloads.iter().any(|p| match p {
            Payload::SecurityAssociation(sa) => sa.proposals.first().is_some_and(|p| p.protocol_id == ProtocolId::Ike),
            _ => false,
        })
    }

    async fn answer_informational(&mut self, request: &Ikev2Message) -> Result<PeerRequest> {
        for notify in request.notifies().filter(|n| n.notify_type.is_error()) {
            warn!(
                "Peer reports {:?}, SPI: {}",
                notify.notify_type,
                hex::encode(&notify.spi)
            );
        }

        let previous_sa = self
            .session
            .is_previous_sa(request.initiator_spi, request.responder_spi);
        let mut ike_sa_deleted = false;
        let mut outcome = PeerRequest::Other;
        let mut payloads = Vec::new();

        for delete in request.payloads.iter().filter_map(|p| match p {
            Payload::Delete(delete) => Some(delete),
            _ => None,
        }) {
            match delete.protocol_id {
                ProtocolId::Ike if previous_sa => {
                    debug!("Peer deleted the IKE SA it rekeyed");
                    ike_sa_deleted = true;
                }
                ProtocolId::Ike => outcome = PeerRequest::Deleted,
                ProtocolId::Esp => {
                    // RFC 7296 §1.4.1: the peer names each SA by the SPI it receives on, and the answer
                    // deletes the other half of the pair
                    for spi in delete
                        .spis
                        .iter()
                        .filter_map(|spi| <[u8; 4]>::try_from(spi.as_ref()).ok())
                    {
                        let spi = u32::from_be_bytes(spi);

                        if spi == self.session.esp_out().spi {
                            outcome = PeerRequest::Deleted;
                            payloads.push(Self::esp_delete(self.session.esp_in().spi));
                        } else if let Some((out_spi, in_spi)) = self.retired_child_sa.filter(|(out, _)| *out == spi) {
                            debug!("Peer deleted child SA {:08x}, which its rekey replaced", out_spi);
                            payloads.push(Self::esp_delete(in_spi));
                            self.retired_child_sa = None;
                        } else {
                            debug!("Peer deleted child SA {:08x}, which is no longer in use", spi);
                        }
                    }
                }
                other => debug!("Ignoring a Delete for {:?}", other),
            }
        }

        // RFC 7296 §2.4 wants a response even when there is nothing to say
        self.respond(request, payloads).await?;

        if ike_sa_deleted {
            self.session.forget_previous_sa();
        }

        Ok(outcome)
    }

    fn esp_delete(spi: u32) -> Payload {
        Payload::Delete(DeletePayload {
            protocol_id: ProtocolId::Esp,
            spi_size: 4,
            spis: vec![Bytes::copy_from_slice(&spi.to_be_bytes())],
        })
    }

    async fn reject(&mut self, request: &Ikev2Message, notify_type: NotifyType, data: Bytes) -> Result<()> {
        self.respond(request, vec![Payload::Notify(NotifyPayload::new(notify_type, data))])
            .await
    }

    async fn answer_ike_sa_rekey(&mut self, request: &Ikev2Message) -> Result<PeerRequest> {
        debug!("Peer is rekeying the IKE SA");

        let peer_nonce = Self::nonce_of(request)?;
        let key_exchange = request
            .payloads
            .iter()
            .find_map(|p| match p {
                Payload::KeyExchange(ke) => Some(ke),
                _ => None,
            })
            .context("No KE payload in the IKE SA rekey request")?;

        let (chosen, transforms) = match self.select_ike_proposal(request, key_exchange.dh_group) {
            Ok(chosen) => chosen,
            Err(e) => {
                warn!("Rejecting the IKE SA rekey: {e:#}");
                self.reject(request, NotifyType::NoProposalChosen, Bytes::default())
                    .await?;
                return Ok(PeerRequest::Other);
            }
        };

        // RFC 7296 §1.3.2: the KE payload is for the group the initiator guessed; one we would choose
        // over it from the same proposal sends it back to try again
        if chosen.proposal.dh_group != key_exchange.dh_group {
            debug!(
                "Peer's KE payload is for {:?}, asking for {:?}",
                key_exchange.dh_group, chosen.proposal.dh_group
            );
            let group = u16::from(chosen.proposal.dh_group);
            self.reject(
                request,
                NotifyType::InvalidKePayload,
                Bytes::copy_from_slice(&group.to_be_bytes()),
            )
            .await?;
            return Ok(PeerRequest::Other);
        }

        let proposal = Ikev2SaProposal {
            responder_spi: random(),
            ..chosen.proposal
        };

        let rekeyed = self
            .session
            .prepare_ike_sa_rekey(proposal, key_exchange.data.clone(), peer_nonce)?;

        let payloads = vec![
            Payload::SecurityAssociation(SecurityAssociationPayload {
                proposals: vec![Proposal {
                    proposal_num: chosen.proposal_num,
                    protocol_id: ProtocolId::Ike,
                    spi: Bytes::copy_from_slice(&proposal.responder_spi.to_be_bytes()),
                    transforms,
                }],
            }),
            Payload::Nonce(BasicPayload::new(rekeyed.nonce())),
            Payload::KeyExchange(KeyExchangePayload {
                dh_group: rekeyed.dh_group().into(),
                data: rekeyed.public_key(),
            }),
        ];

        // the rekeying exchange belongs to the old SA, so its answer goes out under the old keys
        self.respond(request, payloads).await?;

        self.session.install_ike_sa(rekeyed);
        self.message_id = 0;

        debug!(
            "IKE SA rekeyed by the peer, SPIs {:016x} {:016x}",
            self.session.initiator_spi(),
            self.session.responder_spi()
        );

        Ok(PeerRequest::IkeSaRekeyed)
    }

    /// The first IKE proposal we would offer ourselves, with one transform of each type for the answer.
    fn select_ike_proposal(
        &self,
        request: &Ikev2Message,
        ke_group: DhGroup,
    ) -> Result<(ChosenIkeProposal, Vec<Transform>)> {
        let mut reasons = Vec::new();

        for proposal in Self::proposals_of(request)? {
            for offer in &self.config.ike_proposals {
                match self.match_ike_proposal(proposal, offer, ke_group) {
                    Ok(chosen) => return Ok(chosen),
                    Err(e) => reasons.push(format!("proposal {}: {e:#}", proposal.proposal_num)),
                }
            }
        }

        bail!(NoProposal, "No IKE proposal we accept: {}", reasons.join("; "))
    }

    fn proposals_of(request: &Ikev2Message) -> Result<&[Proposal]> {
        request
            .payloads
            .iter()
            .find_map(|p| match p {
                Payload::SecurityAssociation(sa) => Some(sa.proposals.as_slice()),
                _ => None,
            })
            .context("No SA payload in the CREATE_CHILD_SA request")
    }

    fn match_ike_proposal(
        &self,
        proposal: &Proposal,
        offer: &IkeProposal,
        ke_group: DhGroup,
    ) -> Result<(ChosenIkeProposal, Vec<Transform>)> {
        ensure!(
            proposal.protocol_id == ProtocolId::Ike,
            "{:?} proposal",
            proposal.protocol_id
        );
        let initiator_spi = Self::ike_spi_of(proposal)?;

        let of_type = |transform_type| {
            proposal
                .transforms
                .iter()
                .filter(move |t: &&Transform| t.transform_type == transform_type)
        };

        let encryption_transform = of_type(TransformType::EncryptionAlgorithm)
            .find(|t| offer.offers_encryption(t))
            .context("No encryption transform we offer")?;
        let encryption = encryption_transform.as_encryption().context("No encryption")?;

        let prf_transform = of_type(TransformType::PseudoRandomFunction)
            .find(|t| offer.offers_prf(t))
            .context("No PRF transform we offer")?;

        let integrity_transform = if encryption.is_aead() {
            None
        } else {
            Some(
                of_type(TransformType::IntegrityAlgorithm)
                    .find(|t| offer.offers_integrity(t))
                    .context("No integrity transform we offer")?,
            )
        };

        let groups = of_type(TransformType::DiffieHellmanGroup)
            .filter(|t| t.as_dh_group().is_some_and(|g| self.config.dh_groups.contains(&g)))
            .collect::<Vec<_>>();
        let group_transform = groups
            .iter()
            .find(|t| t.as_dh_group() == Some(ke_group))
            .or(groups.first())
            .copied()
            .context("No D-H group we offer")?;

        let chosen = ChosenIkeProposal {
            proposal_num: proposal.proposal_num,
            proposal: Ikev2SaProposal {
                initiator_spi,
                responder_spi: 0,
                encryption,
                key_len: Self::key_len_of(encryption_transform, encryption),
                prf: prf_transform.as_prf().context("No PRF")?,
                integrity: integrity_transform
                    .and_then(Transform::as_integrity)
                    .unwrap_or(IntegrityAlgorithm::None),
                dh_group: group_transform.as_dh_group().context("No D-H group")?,
            },
        };

        let transforms = [
            Some(encryption_transform),
            Some(prf_transform),
            integrity_transform,
            Some(group_transform),
        ]
        .into_iter()
        .flatten()
        .cloned()
        .collect();

        Ok((chosen, transforms))
    }

    async fn answer_child_sa_rekey(&mut self, request: &Ikev2Message) -> Result<PeerRequest> {
        debug!("Peer is rekeying the child SA");

        let peer_nonce = Self::nonce_of(request)?;
        let key_exchange = Self::key_exchange_of(request);
        let ke_group = key_exchange.map_or(DhGroup::None, |ke| ke.dh_group);
        let (proposal_num, chosen, group) = match self.select_esp_proposal(request, ke_group) {
            Ok(chosen) => chosen,
            Err(e) => {
                warn!("Rejecting the child SA rekey: {e:#}");
                self.reject(request, NotifyType::NoProposalChosen, Bytes::default())
                    .await?;
                return Ok(PeerRequest::Other);
            }
        };

        // as for the IKE SA, the KE payload is for a group the peer guessed
        if group != DhGroup::None && group != ke_group {
            debug!("Peer's KE payload is for {ke_group:?}, asking for {group:?}");
            self.reject(
                request,
                NotifyType::InvalidKePayload,
                Bytes::copy_from_slice(&u16::from(group).to_be_bytes()),
            )
            .await?;
            return Ok(PeerRequest::Other);
        }

        let Some((ts_i, ts_r)) = self.answer_selectors(request) else {
            warn!("Rejecting the child SA rekey: its traffic selectors have nothing in common with ours");
            self.reject(request, NotifyType::TsUnacceptable, Bytes::default())
                .await?;
            return Ok(PeerRequest::Other);
        };

        let spi: u32 = random();
        let (nonce, our_public_key, shared_secret) = match key_exchange.filter(|_| group != DhGroup::None) {
            Some(theirs) => {
                let ours = KeyExchange::new(group)?;
                (
                    ours.nonce(),
                    Some(ours.public_key()?),
                    ours.shared_secret(&theirs.data)?,
                )
            }
            None => {
                let nonce = Bytes::copy_from_slice(&random::<[u8; CHILD_SA_NONCE_SIZE]>());
                (nonce, None, Bytes::new())
            }
        };

        let proposal = Ikev2EspProposal {
            spi_i: chosen.spi_r,
            spi_r: spi,
            ..chosen
        };

        let mut payloads = vec![
            Payload::SecurityAssociation(SecurityAssociationPayload {
                proposals: vec![Self::echo_esp_proposal(proposal_num, spi, &proposal, group)],
            }),
            Payload::Nonce(BasicPayload::new(nonce.clone())),
        ];
        payloads.extend(our_public_key.map(|data| Payload::KeyExchange(KeyExchangePayload { dh_group: group, data })));
        payloads.extend([
            Payload::TrafficSelectorInitiator(TrafficSelectorPayload { selectors: ts_i }),
            Payload::TrafficSelectorResponder(TrafficSelectorPayload { selectors: ts_r }),
        ]);

        self.respond(request, payloads).await?;

        let retired = (self.session.esp_out().spi, self.session.esp_in().spi);

        self.session
            .rekey_child_sa(proposal, &shared_secret, &peer_nonce, &nonce, false)?;
        self.retired_child_sa = Some(retired);

        debug!(
            "Child SA rekeyed by the peer, IN SPI {:08x}, OUT SPI {:08x}",
            self.session.esp_in().spi,
            self.session.esp_out().spi
        );

        Ok(PeerRequest::ChildSaRekeyed)
    }

    /// TSi and TSr for the answer to a peer's child SA request: the part of what it asks for that is within our
    /// configuration (RFC 7296 §2.9), or `None` when that leaves one side empty. The peer is the initiator of
    /// this exchange, so its side of the tunnel is TSi.
    ///
    /// Check Point gateways have only been seen to take our whole offer back, so they keep getting that.
    fn answer_selectors(&self, request: &Ikev2Message) -> Option<(Vec<TrafficSelector>, Vec<TrafficSelector>)> {
        if self.config.check_point.is_some() {
            return Some((self.config.ts_r.clone(), self.config.ts_i.clone()));
        }

        let narrow = |initiator, ours: &[TrafficSelector]| {
            let mut narrowed = Vec::new();
            for theirs in Self::traffic_selectors_of(request, initiator)? {
                for common in ours.iter().filter_map(|selector| selector.intersection(&theirs)) {
                    if !narrowed.contains(&common) {
                        narrowed.push(common);
                    }
                }
            }
            // the payload counts its selectors in one octet
            narrowed.truncate(usize::from(u8::MAX));
            (!narrowed.is_empty()).then_some(narrowed)
        };

        Some((narrow(true, &self.config.ts_r)?, narrow(false, &self.config.ts_i)?))
    }

    /// RFC 7296 §3.1: the Initiator flag is set by the original initiator of the IKE SA a message belongs to.
    fn initiator_flag(&self, initiator_spi: u64, responder_spi: u64) -> Flags {
        if self.session.is_original_initiator(initiator_spi, responder_spi) {
            Flags::INITIATOR
        } else {
            Flags::empty()
        }
    }

    async fn respond(&mut self, request: &Ikev2Message, payloads: Vec<Payload>) -> Result<()> {
        let response = Ikev2Message {
            initiator_spi: request.initiator_spi,
            responder_spi: request.responder_spi,
            version: IKEV2_VERSION,
            exchange_type: request.exchange_type,
            flags: Flags::RESPONSE | self.initiator_flag(request.initiator_spi, request.responder_spi),
            message_id: request.message_id,
            payloads,
        };

        self.transport.send(&response).await
    }

    fn traffic_selectors_of(message: &Ikev2Message, initiator: bool) -> Option<Vec<TrafficSelector>> {
        message.payloads.iter().find_map(|payload| match payload {
            Payload::TrafficSelectorInitiator(ts) if initiator => Some(ts.selectors.clone()),
            Payload::TrafficSelectorResponder(ts) if !initiator => Some(ts.selectors.clone()),
            _ => None,
        })
    }

    /// The selectors a responder narrowed our offer to, `None` when it sent none.
    ///
    /// The Check Point profile offers all of IPv4, so only a selector its caller cannot use falls outside, and
    /// that has never failed a login.
    fn negotiated_selectors(&self, response: &Ikev2Message, initiator: bool) -> Result<Option<Vec<TrafficSelector>>> {
        let selectors = Self::traffic_selectors_of(response, initiator);

        if let Some(selectors) = &selectors
            && !self.config.offers_selectors(initiator, selectors)
        {
            let side = if initiator { "TSi" } else { "TSr" };
            ensure!(
                self.config.check_point.is_some(),
                "Responder's {side} goes beyond what we offered: {selectors:?}"
            );
            warn!("Responder's {side} goes beyond what we offered: {selectors:?}");
        }

        Ok(selectors)
    }

    fn nonce_of(message: &Ikev2Message) -> Result<Bytes> {
        message
            .payloads
            .iter()
            .find_map(|p| match p {
                Payload::Nonce(nonce) => Some(nonce.data.clone()),
                _ => None,
            })
            .context("No nonce payload")
    }

    /// The number and algorithms of the first ESP proposal we would offer ourselves, and the group for a key
    /// exchange of its own.
    fn select_esp_proposal(
        &self,
        request: &Ikev2Message,
        ke_group: DhGroup,
    ) -> Result<(u8, Ikev2EspProposal, DhGroup)> {
        let mut reasons = Vec::new();

        for proposal in Self::proposals_of(request)? {
            let chosen = self
                .choose_esp_proposal(proposal)
                .and_then(|chosen| Ok((chosen, self.choose_pfs_group(proposal, ke_group)?)));
            match chosen {
                Ok((chosen, group)) => return Ok((proposal.proposal_num, chosen, group)),
                Err(e) => reasons.push(format!("proposal {}: {e:#}", proposal.proposal_num)),
            }
        }

        bail!(NoProposal, "No ESP proposal we accept: {}", reasons.join("; "))
    }

    /// The group for a child SA the peer proposes: that of its KE payload if we accept it, or another that it
    /// has to try again with.
    fn choose_pfs_group(&self, proposal: &Proposal, ke_group: DhGroup) -> Result<DhGroup> {
        let accepted = match self.config.pfs_groups.as_slice() {
            [] => &self.config.dh_groups,
            groups => groups,
        };
        let proposed = proposal
            .transforms
            .iter()
            .filter_map(Transform::as_dh_group)
            .collect::<Vec<_>>();

        let mut common = proposed
            .iter()
            .copied()
            .filter(|group| *group != DhGroup::None && accepted.contains(group));
        let group = common.clone().find(|group| *group == ke_group).or(common.next());
        if let Some(group) = group {
            return Ok(group);
        }

        ensure!(
            proposed.is_empty() || proposed.contains(&DhGroup::None),
            "No D-H group we accept in {proposed:?}"
        );
        ensure!(self.config.pfs_is_optional(), "No key exchange for the child SA");
        Ok(DhGroup::None)
    }

    fn echo_esp_proposal(proposal_num: u8, spi: u32, proposal: &Ikev2EspProposal, group: DhGroup) -> Proposal {
        let mut transforms = vec![Transform::encryption(
            proposal.encryption,
            (proposal.key_len > 0).then_some(proposal.key_len as u16),
        )];

        if proposal.integrity != IntegrityAlgorithm::None {
            transforms.push(Transform::integrity(proposal.integrity));
        }

        if group != DhGroup::None {
            transforms.push(Transform::dh_group(group));
        }

        transforms.push(Transform::esn(ExtendedSequenceNumbers::None));

        Proposal {
            proposal_num,
            protocol_id: ProtocolId::Esp,
            spi: Bytes::copy_from_slice(&spi.to_be_bytes()),
            transforms,
        }
    }

    async fn acknowledge(&mut self, request: &Ikev2Message) -> Result<()> {
        let response = Ikev2Message {
            initiator_spi: request.initiator_spi,
            responder_spi: request.responder_spi,
            version: IKEV2_VERSION,
            exchange_type: ExchangeType::Informational,
            flags: Flags::RESPONSE | self.initiator_flag(request.initiator_spi, request.responder_spi),
            message_id: request.message_id,
            payloads: Vec::new(),
        };

        self.transport.send(&response).await
    }

    fn is_eap_failure(response: &Ikev2Message) -> bool {
        response.payloads.iter().any(|p| match p {
            Payload::Eap(eap) => EapMessage::parse(&eap.data).is_ok_and(|eap| eap.code == EapCode::Failure),
            _ => false,
        })
    }

    // Check Point states the reason in the text part of CP_RA_AUTH_LOG, ahead of its msg_obj.
    fn eap_failure(response: &Ikev2Message) -> Error {
        let reason = response.payloads.iter().find_map(|p| match p {
            Payload::Notify(payload) if payload.notify_type == NotifyType::CpRaAuthLog => payload
                .data
                .split(|c| *c == 0)
                .next()
                .map(|text| String::from_utf8_lossy(text).trim().to_owned())
                .filter(|text| !text.is_empty()),
            _ => None,
        });

        match reason {
            Some(reason) => err!(Authentication, "EAP authentication failed: {reason}"),
            None => err!(Authentication, "EAP authentication failed"),
        }
    }

    fn responder_identity(response: &Ikev2Message) -> Result<(IdentificationPayload, Vec<Bytes>)> {
        let id_r = response
            .payloads
            .iter()
            .find_map(|p| match p {
                Payload::IdentificationResponder(id) => Some(id.clone()),
                _ => None,
            })
            .context("No IDr payload in the IKE_AUTH response")?;

        let certificates = response
            .payloads
            .iter()
            .filter_map(|p| match p {
                Payload::Certificate(cert) => Some(cert.data.clone()),
                _ => None,
            })
            .collect();

        Ok((id_r, certificates))
    }

    /// The algorithms the responder chose for the child SA, and the group if it chose one.
    fn parse_esp_proposal(&self, response: &Ikev2Message, spi_i: u32) -> Result<(Ikev2EspProposal, DhGroup)> {
        let proposal = response
            .payloads
            .iter()
            .find_map(|p| match p {
                Payload::SecurityAssociation(sa) => sa.proposals.first(),
                _ => None,
            })
            .context("No SA payload in the response")?;

        let chosen = self.choose_esp_proposal(proposal)?;
        let group = proposal
            .find(TransformType::DiffieHellmanGroup)
            .and_then(Transform::as_dh_group)
            .unwrap_or(DhGroup::None);

        Ok((Ikev2EspProposal { spi_i, ..chosen }, group))
    }

    /// The first combination of algorithms in a proposal that is also in our offer. Its SPI is the peer's.
    fn choose_esp_proposal(&self, proposal: &Proposal) -> Result<Ikev2EspProposal> {
        ensure!(
            proposal.protocol_id == ProtocolId::Esp,
            "{:?} proposal",
            proposal.protocol_id
        );

        let spi = <[u8; 4]>::try_from(proposal.spi.as_ref()).map_err(|_| {
            err!(
                "Child SA proposal carries a {}-octet SPI, expected 4",
                proposal.spi.len()
            )
        })?;

        let mut esn = proposal.transforms.iter().filter_map(Transform::as_esn).peekable();
        ensure!(
            esn.peek().is_none() || esn.any(|esn| esn == ExtendedSequenceNumbers::None),
            "Extended sequence numbers, which we did not offer"
        );

        let mut integrity = proposal
            .transforms
            .iter()
            .filter_map(Transform::as_integrity)
            .collect::<Vec<_>>();
        if integrity.is_empty() {
            integrity.push(IntegrityAlgorithm::None);
        }

        for transform in &proposal.transforms {
            let Some(encryption) = transform.as_encryption() else {
                continue;
            };
            for integrity in &integrity {
                let candidate = Ikev2EspProposal {
                    spi_i: 0,
                    spi_r: u32::from_be_bytes(spi),
                    encryption,
                    key_len: Self::key_len_of(transform, encryption),
                    integrity: *integrity,
                };
                if self.config.offers_esp(&candidate) {
                    return Ok(candidate);
                }
            }
        }

        bail!(
            "No child SA algorithms but ones we did not offer: {:?}",
            proposal.transforms
        )
    }

    /// `INTERNAL_ADDRESS_EXPIRY` from the CFG_REPLY: four octets of seconds.
    fn parse_address_expiry(response: &Ikev2Message) -> Option<Duration> {
        response
            .payloads
            .iter()
            .find_map(|p| match p {
                Payload::Configuration(config) => Some(config),
                _ => None,
            })?
            .attributes
            .iter()
            .find(|a| a.attribute_type == ConfigurationAttributeType::InternalAddressExpiry)
            .and_then(|a| <[u8; 4]>::try_from(a.data.as_ref()).ok())
            .map(|seconds| Duration::from_secs(u32::from_be_bytes(seconds) as u64))
    }

    /// The attributes of the CFG_REPLY, `None` when the gateway sent none.
    fn parse_config_reply(response: &Ikev2Message) -> Result<Option<Vec<ConfigurationAttribute>>> {
        let Some(config) = response.payloads.iter().find_map(|p| match p {
            Payload::Configuration(config) => Some(config),
            _ => None,
        }) else {
            return Ok(None);
        };

        ensure!(
            config.cfg_type == ConfigurationType::Reply,
            "Expected a CFG_REPLY, got {:?}",
            config.cfg_type
        );

        Ok(Some(config.attributes.clone()))
    }

    /// `None` when the attributes assign no address.
    fn office_mode_from(attributes: &[ConfigurationAttribute], username: String) -> Result<Option<OfficeMode>> {
        let address =
            |data: &Bytes| -> Option<Ipv4Addr> { <[u8; 4]>::try_from(data.as_ref()).ok().map(Ipv4Addr::from) };

        let find = |attribute_type| {
            attributes
                .iter()
                .find(|a| a.attribute_type == attribute_type)
                .map(|a| a.data.clone())
        };

        let all = |attribute_type| {
            attributes
                .iter()
                .filter(move |a| a.attribute_type == attribute_type)
                .map(|a| a.data.clone())
        };

        let Some(ip_address) = find(ConfigurationAttributeType::InternalIp4Address) else {
            return Ok(None);
        };

        Ok(Some(OfficeMode {
            username,
            // the cookie arrives as 32 ASCII hex characters, not 16 octets,
            // exactly as the IKEv1 `CccSessionId` attribute does
            ccc_session: find(ConfigurationAttributeType::CccSessionCookie)
                .map(|data| String::from_utf8_lossy(&data).trim_matches('\0').to_owned())
                .unwrap_or_default(),
            ip_address: address(&ip_address).context("Malformed address in the CFG_REPLY")?,
            netmask: find(ConfigurationAttributeType::InternalIp4Netmask)
                .and_then(|data| address(&data))
                .unwrap_or(Ipv4Addr::UNSPECIFIED),
            dns: all(ConfigurationAttributeType::InternalIp4Dns)
                .filter_map(|data| address(&data))
                .collect(),
            domains: all(ConfigurationAttributeType::CccDomainName)
                .filter_map(|data| String::from_utf8(data.to_vec()).ok())
                .flat_map(|domains| {
                    domains
                        .split([',', ';'])
                        .map(|domain| domain.trim().to_owned())
                        .filter(|domain| !domain.is_empty())
                        .collect::<Vec<_>>()
                })
                .collect(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        sync::{Arc, LazyLock, Mutex},
    };

    use async_trait::async_trait;
    use openssl::{
        asn1::Asn1Time,
        hash::MessageDigest,
        pkcs12::Pkcs12,
        pkey::{PKey, Private},
        rsa::Rsa,
        sign::{Signer, Verifier},
        x509::{X509, X509NameBuilder},
    };
    use secrecy::SecretString;

    use super::*;
    use crate::{
        crypto::{CipherType, Crypto, DigestType, IcvLength},
        ikev2::{
            codec::{DirectionalKeys, Ikev2Codec, Ikev2Crypt},
            config::{AUTH_TIMEOUT, DEFAULT_TIMEOUT},
            model::{AuthMethod, ConfigurationType, IdentificationType, PayloadType, PseudoRandomFunction},
            payload::{AuthenticationPayload, ConfigurationPayload, KeyExchangePayload},
        },
        message::IsakmpMessageCodec,
        model::Identity,
        session::SessionType,
        transport::CheckInformational,
    };

    const LOCAL: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 39123);
    const GATEWAY: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(172, 24, 1, 5), 4500);
    const RESPONDER_SPI: u64 = 0x38886c6561301a09;

    /// Queued responses and the requests they drew, shared with the transport
    /// so a test can keep scripting as the exchange proceeds — the later
    /// responses depend on keys that only exist once IKE_SA_INIT has run.
    #[derive(Clone, Default)]
    struct Script {
        requests: Arc<Mutex<Vec<Ikev2Message>>>,
        responses: Arc<Mutex<VecDeque<Ikev2Message>>>,
    }

    impl Script {
        fn push(&self, message: Ikev2Message) {
            self.responses.lock().unwrap().push_back(message);
        }

        fn requests(&self) -> Vec<Ikev2Message> {
            self.requests.lock().unwrap().clone()
        }
    }

    /// Replies from a [`Script`] and keeps every request, so an exchange can be
    /// driven and inspected without a gateway.
    struct ScriptedTransport(Script);

    #[async_trait]
    impl IsakmpTransport<Ikev2Message> for ScriptedTransport {
        async fn send(&mut self, message: &Ikev2Message) -> Result<()> {
            self.0.requests.lock().unwrap().push(message.clone());
            Ok(())
        }

        async fn receive(&mut self, _timeout: Duration) -> Result<Ikev2Message> {
            self.0
                .responses
                .lock()
                .unwrap()
                .pop_front()
                .context("The script ran out of responses")
        }

        fn disconnect(&mut self) {}
    }

    /// A [`ScriptedTransport`] over UDP that delivers the first `delivered` responses, then loses the next
    /// `losses`, each found missing once the full wait has passed.
    struct LossyTransport {
        script: ScriptedTransport,
        delivered: usize,
        losses: usize,
        retransmissions: Arc<Mutex<usize>>,
    }

    #[async_trait]
    impl IsakmpTransport<Ikev2Message> for LossyTransport {
        async fn send(&mut self, message: &Ikev2Message) -> Result<()> {
            self.script.send(message).await
        }

        async fn receive(&mut self, timeout: Duration) -> Result<Ikev2Message> {
            if self.delivered > 0 || self.losses == 0 {
                self.delivered = self.delivered.saturating_sub(1);
                return self.script.receive(timeout).await;
            }
            self.losses -= 1;
            Ok(tokio::time::timeout(timeout, std::future::pending()).await?)
        }

        async fn retransmit(&mut self) -> Result<()> {
            *self.retransmissions.lock().unwrap() += 1;
            Ok(())
        }

        fn is_reliable(&self) -> bool {
            false
        }

        fn disconnect(&mut self) {}
    }

    fn new_lossy_service(losses: usize) -> (Ikev2Service, Script, Arc<Mutex<usize>>) {
        let (service, script) = new_service(|spi| vec![sa_init_response(spi, DhGroup::Modp1024, false)]);
        let retransmissions = Arc::new(Mutex::new(0));
        let transport = LossyTransport {
            script: ScriptedTransport(script.clone()),
            delivered: 0,
            losses,
            retransmissions: retransmissions.clone(),
        };
        let service = Ikev2Service::new(Box::new(transport), service.session, Ikev2Config::check_point()).unwrap();
        (service, script, retransmissions)
    }

    #[tokio::test(start_paused = true)]
    async fn test_sa_init_retransmits_until_answered() {
        let (mut service, script, retransmissions) = new_lossy_service(3);
        let started = Instant::now();

        service.init_ike_sa(LOCAL, GATEWAY).await.unwrap();

        assert!(service.session.is_keyed());
        assert_eq!(script.requests().len(), 1);
        assert_eq!(*retransmissions.lock().unwrap(), 3);
        // the backoff doubles from one second: 1 + 2 + 4
        assert_eq!(started.elapsed(), Duration::from_secs(7));
    }

    #[tokio::test(start_paused = true)]
    async fn test_sa_init_times_out_when_nothing_comes_back() {
        let (mut service, _, retransmissions) = new_lossy_service(usize::MAX);
        let started = Instant::now();

        let error = service.init_ike_sa(LOCAL, GATEWAY).await.unwrap_err();

        assert!(error.kind() == ErrorKind::Timeout);
        assert_eq!(*retransmissions.lock().unwrap(), 3);
        assert_eq!(started.elapsed(), DEFAULT_TIMEOUT);
    }

    /// An [`authenticated_service`] over a [`LossyTransport`] that, after IKE_SA_INIT's response, delivers
    /// `delivered` more and then loses `losses`.
    async fn lossy_authenticated_service(delivered: usize, losses: usize) -> (Ikev2Service, Script, Arc<Mutex<usize>>) {
        let (service, script) = new_service(|spi| vec![sa_init_response(spi, DhGroup::Modp1024, false)]);
        let retransmissions = Arc::new(Mutex::new(0));
        let transport = LossyTransport {
            script: ScriptedTransport(script.clone()),
            delivered: 1 + delivered,
            losses,
            retransmissions: retransmissions.clone(),
        };
        let mut service = Ikev2Service::new(Box::new(transport), service.session, Ikev2Config::check_point()).unwrap();

        service.init_ike_sa(LOCAL, GATEWAY).await.unwrap();
        service
            .session
            .set_sa_init_octets(false, Bytes::from_static(b"IKE_SA_INIT request octets"));
        service
            .session
            .set_sa_init_octets(true, Bytes::from_static(b"IKE_SA_INIT response octets"));

        (service, script, retransmissions)
    }

    #[tokio::test(start_paused = true)]
    async fn test_ike_auth_retransmits_until_answered() {
        let (mut service, script, retransmissions) = lossy_authenticated_service(0, 2).await;
        let started = Instant::now();

        script.push(ike_auth_response(
            &service,
            1,
            vec![
                Payload::IdentificationResponder(responder_id()),
                gateway_certificate(),
                Payload::Authentication(responder_signature(&service.session)),
                eap(EapCode::Request, Some(EapType::GenericTokenCard), b"Password:"),
            ],
        ));

        let step = service.authenticate(auth_request()).await.unwrap();

        assert!(matches!(step, Ikev2Step::NeedsChallenge(_)));
        // IKE_SA_INIT and IKE_AUTH, each sent once by the service; the rest went through retransmit
        assert_eq!(script.requests().len(), 2);
        assert_eq!(*retransmissions.lock().unwrap(), 2);
        // the backoff doubles from one second: 1 + 2
        assert_eq!(started.elapsed(), Duration::from_secs(3));
    }

    #[tokio::test(start_paused = true)]
    async fn test_ike_auth_times_out_when_nothing_comes_back() {
        let (mut service, _, retransmissions) = lossy_authenticated_service(0, usize::MAX).await;
        let started = Instant::now();

        let error = service.authenticate(auth_request()).await.unwrap_err();

        assert!(error.kind() == ErrorKind::Timeout);
        assert_eq!(*retransmissions.lock().unwrap(), 3);
        assert_eq!(started.elapsed(), DEFAULT_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn test_eap_answer_is_not_retransmitted() {
        let (mut service, script, retransmissions) = lossy_authenticated_service(1, usize::MAX).await;

        script.push(ike_auth_response(
            &service,
            1,
            vec![
                Payload::IdentificationResponder(responder_id()),
                gateway_certificate(),
                Payload::Authentication(responder_signature(&service.session)),
                eap(EapCode::Request, Some(EapType::GenericTokenCard), b"Password:"),
            ],
        ));
        service.authenticate(auth_request()).await.unwrap();

        let started = Instant::now();
        let error = service
            .answer_challenge(Bytes::from_static(b"secret"))
            .await
            .unwrap_err();

        assert!(error.kind() == ErrorKind::Timeout);
        assert_eq!(*retransmissions.lock().unwrap(), 0);
        assert_eq!(started.elapsed(), AUTH_TIMEOUT);
    }

    /// A service whose script is built around the SPI the session just picked.
    fn new_service(responses: impl FnOnce(u64) -> Vec<Ikev2Message>) -> (Ikev2Service, Script) {
        new_service_for(Identity::None, responses)
    }

    fn new_service_for(identity: Identity, responses: impl FnOnce(u64) -> Vec<Ikev2Message>) -> (Ikev2Service, Script) {
        // pinned rather than left to `DEFAULT_GROUP`: these tests are about the
        // exchange, not about which group the default happens to be
        let session = Ikev2Session::with_dh_group(identity, SessionType::Initiator, GroupType::Oakley2).unwrap();

        let script = Script::default();
        for response in responses(session.initiator_spi()) {
            script.push(response);
        }

        let transport = ScriptedTransport(script.clone());

        (
            Ikev2Service::new(Box::new(transport), session, Ikev2Config::check_point()).unwrap(),
            script,
        )
    }

    fn response(initiator_spi: u64, payloads: Vec<Payload>) -> Ikev2Message {
        Ikev2Message {
            initiator_spi,
            responder_spi: RESPONDER_SPI,
            version: IKEV2_VERSION,
            exchange_type: ExchangeType::IkeSaInit,
            flags: Flags::RESPONSE,
            message_id: 0,
            payloads,
        }
    }

    /// An IKE_SA_INIT response in the shape the Check Point gateway sends:
    /// AES-256, PRF-SHA1, HMAC-SHA1-96, MODP-1024, with NAT detection and two
    /// vendor notifies that must survive as `Other`.
    fn sa_init_response(initiator_spi: u64, group: DhGroup, nat: bool) -> Ikev2Message {
        let peer =
            Crypto::with_parameters(DigestType::Sha1, CipherType::Aes256Cbc, group.to_group_type().unwrap()).unwrap();

        let source = if nat {
            SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 4500)
        } else {
            GATEWAY
        };

        response(
            initiator_spi,
            vec![
                Payload::SecurityAssociation(SecurityAssociationPayload {
                    proposals: vec![Proposal {
                        proposal_num: 1,
                        protocol_id: ProtocolId::Ike,
                        spi: Bytes::copy_from_slice(&RESPONDER_SPI.to_be_bytes()),
                        transforms: vec![
                            Transform::encryption(EncryptionAlgorithm::AesCbc, Some(32)),
                            Transform::prf(PseudoRandomFunction::HmacSha1),
                            Transform::integrity(IntegrityAlgorithm::HmacSha1_96),
                            Transform::dh_group(group),
                        ],
                    }],
                }),
                Payload::KeyExchange(KeyExchangePayload {
                    dh_group: group,
                    data: peer.public_key().unwrap(),
                }),
                Payload::Nonce(BasicPayload::new(Bytes::from_static(&[0x42; 32]))),
                Payload::Notify(NotifyPayload::new(
                    NotifyType::NatDetectionSourceIp,
                    nat_detection_hash(initiator_spi, RESPONDER_SPI, source),
                )),
                Payload::Notify(NotifyPayload::new(
                    NotifyType::NatDetectionDestinationIp,
                    nat_detection_hash(initiator_spi, RESPONDER_SPI, LOCAL),
                )),
                // CCC Policy ID / CCC Realm: numbers pending, names known
                Payload::Notify(NotifyPayload::new(
                    NotifyType::Other(40001),
                    Bytes::from_static(&[0x7d, 0xb3, 0xaa, 0x6a]),
                )),
                Payload::Notify(NotifyPayload::new(
                    NotifyType::Other(40002),
                    Bytes::from_static(&[0x6a; 16]),
                )),
            ],
        )
    }

    fn sent_payload(request: &Ikev2Message, payload_type: PayloadType) -> Option<&Payload> {
        request.payloads.iter().find(|p| p.as_payload_type() == payload_type)
    }

    #[tokio::test]
    async fn test_sa_init_keys_the_session() {
        let (mut service, script) = new_service(|spi| vec![sa_init_response(spi, DhGroup::Modp1024, false)]);

        let result = service.init_ike_sa(LOCAL, GATEWAY).await.unwrap();

        assert!(service.session.is_keyed());
        assert_eq!(service.session.responder_spi(), RESPONDER_SPI);
        assert_eq!(service.message_id(), 1);
        assert!(!result.local_nat);
        assert!(!result.remote_nat);

        // the vendor notifies are kept for IKE_AUTH rather than dropped
        assert_eq!(result.notifies.len(), 4);
        assert!(
            result
                .notifies
                .iter()
                .any(|n| n.notify_type == NotifyType::Other(40001))
        );

        // the key schedule ran with the negotiated transforms
        let keys = service.session.session_keys();
        assert_eq!(keys.sk_d.len(), 20, "PRF-SHA1");
        assert_eq!(keys.sk_ai.len(), 20, "HMAC-SHA1");
        assert_eq!(keys.sk_ei.len(), 32, "AES-256");

        let requests = script.requests();
        assert_eq!(requests.len(), 1);

        let request = &requests[0];
        assert_eq!(request.exchange_type, ExchangeType::IkeSaInit);
        assert_eq!(request.message_id, 0);
        assert_eq!(request.flags, Flags::INITIATOR);
        assert_eq!(request.responder_spi, 0);

        // the KE payload matches the group we offered first
        let Some(Payload::KeyExchange(ke)) = sent_payload(request, PayloadType::KeyExchange) else {
            panic!("no KE payload")
        };
        assert_eq!(ke.dh_group, DhGroup::Modp1024);
        assert_eq!(ke.data.len(), 128);

        assert!(sent_payload(request, PayloadType::VendorId).is_some());
        assert_eq!(request.notifies().filter(|n| n.notify_type.is_error()).count(), 0);
    }

    #[tokio::test]
    async fn test_sa_init_answers_a_cookie_challenge() {
        let cookie = Bytes::from_static(b"a cookie from the responder");

        let (mut service, script) = new_service(|spi| {
            vec![
                response(
                    spi,
                    vec![Payload::Notify(NotifyPayload::new(NotifyType::Cookie, cookie.clone()))],
                ),
                sa_init_response(spi, DhGroup::Modp1024, false),
            ]
        });

        service.init_ike_sa(LOCAL, GATEWAY).await.unwrap();
        assert!(service.session.is_keyed());

        let requests = script.requests();
        assert_eq!(requests.len(), 2);

        // RFC 7296 §2.6: the cookie leads the retried request
        match &requests[1].payloads[0] {
            Payload::Notify(notify) => {
                assert_eq!(notify.notify_type, NotifyType::Cookie);
                assert_eq!(notify.data, cookie);
            }
            other => panic!("expected the cookie first, got {other:?}"),
        }

        // and nothing else about the request changed
        assert_eq!(requests[0].initiator_spi, requests[1].initiator_spi);
        assert_eq!(requests[0].payloads.len() + 1, requests[1].payloads.len());
    }

    #[tokio::test]
    async fn test_sa_init_retries_with_the_group_the_responder_wants() {
        let (mut service, script) = new_service(|spi| {
            vec![
                response(
                    spi,
                    vec![Payload::Notify(NotifyPayload::new(
                        NotifyType::InvalidKePayload,
                        Bytes::copy_from_slice(&14u16.to_be_bytes()),
                    ))],
                ),
                sa_init_response(spi, DhGroup::Modp2048, false),
            ]
        });

        service.init_ike_sa(LOCAL, GATEWAY).await.unwrap();

        assert!(service.session.is_keyed());
        assert_eq!(service.session.dh_group(), GroupType::Oakley14);

        let requests = script.requests();
        assert_eq!(requests.len(), 2);

        let ke = |request: &Ikev2Message| match sent_payload(request, PayloadType::KeyExchange) {
            Some(Payload::KeyExchange(ke)) => (ke.dh_group, ke.data.len()),
            _ => panic!("no KE payload"),
        };

        assert_eq!(ke(&requests[0]), (DhGroup::Modp1024, 128));
        assert_eq!(ke(&requests[1]), (DhGroup::Modp2048, 256));

        assert_ne!(requests[0].initiator_spi, requests[1].initiator_spi);
    }

    fn invalid_ke(spi: u64, group: u16) -> Ikev2Message {
        response(
            spi,
            vec![Payload::Notify(NotifyPayload::new(
                NotifyType::InvalidKePayload,
                Bytes::copy_from_slice(&group.to_be_bytes()),
            ))],
        )
    }

    #[tokio::test]
    async fn test_sa_init_follows_a_responder_that_changes_its_mind() {
        let (mut service, script) = new_service(|spi| {
            vec![
                invalid_ke(spi, 21),
                invalid_ke(spi, 2),
                sa_init_response(spi, DhGroup::Modp1024, false),
            ]
        });

        service.init_ike_sa(LOCAL, GATEWAY).await.unwrap();

        assert!(service.session.is_keyed());
        assert_eq!(service.session.dh_group(), GroupType::Oakley2);

        let requests = script.requests();
        let groups = requests
            .iter()
            .map(|request| match sent_payload(request, PayloadType::KeyExchange) {
                Some(Payload::KeyExchange(ke)) => ke.dh_group,
                _ => panic!("no KE payload"),
            })
            .collect::<Vec<_>>();

        assert_eq!(groups, [DhGroup::Modp1024, DhGroup::Ecp521, DhGroup::Modp1024]);
        assert_ne!(requests[0].initiator_spi, requests[1].initiator_spi);
        assert_ne!(requests[1].initiator_spi, requests[2].initiator_spi);
    }

    #[tokio::test]
    async fn test_sa_init_rejects_a_responder_that_wants_the_offered_group() {
        let (mut service, script) = new_service(|spi| vec![invalid_ke(spi, 2)]);

        let err = service.init_ike_sa(LOCAL, GATEWAY).await.unwrap_err().to_string();

        assert!(err.contains("D-H group 2"), "{err}");
        assert_eq!(script.requests().len(), 1);
    }

    #[tokio::test]
    async fn test_sa_init_gives_up_on_a_responder_that_never_settles() {
        let (mut service, script) = new_service(|spi| {
            (0..MAX_SA_INIT_ATTEMPTS)
                .map(|i| invalid_ke(spi, if i % 2 == 0 { 21 } else { 2 }))
                .collect()
        });

        let err = service.init_ike_sa(LOCAL, GATEWAY).await.unwrap_err().to_string();

        assert!(err.contains("did not settle"), "{err}");
        assert_eq!(script.requests().len(), MAX_SA_INIT_ATTEMPTS);
    }

    #[tokio::test]
    async fn test_sa_init_detects_nat() {
        // the responder hashed a different source address than the one we sent
        // to, and our own address matched
        let (mut service, _script) = new_service(|spi| vec![sa_init_response(spi, DhGroup::Modp1024, true)]);

        let result = service.init_ike_sa(LOCAL, GATEWAY).await.unwrap();
        assert!(result.remote_nat);
        assert!(!result.local_nat);

        // a gateway answering on several addresses sends one source notify per
        // address: any match means no NAT
        let (mut service, _script) = new_service(|spi| {
            let mut scripted = sa_init_response(spi, DhGroup::Modp1024, true);
            scripted.payloads.push(Payload::Notify(NotifyPayload::new(
                NotifyType::NatDetectionSourceIp,
                nat_detection_hash(spi, RESPONDER_SPI, GATEWAY),
            )));
            vec![scripted]
        });

        let result = service.init_ike_sa(LOCAL, GATEWAY).await.unwrap();
        assert!(!result.remote_nat);
    }

    #[tokio::test]
    async fn test_sa_init_negotiates_fragmentation() {
        let offered = |request: &Ikev2Message| {
            request
                .find_notify(NotifyType::Ikev2FragmentationSupported)
                .is_some_and(|n| n.data.is_empty())
        };

        // offered, but a gateway that does not echo it leaves fragmentation off
        let (mut service, script) = new_service(|spi| vec![sa_init_response(spi, DhGroup::Modp1024, false)]);
        service.init_ike_sa(LOCAL, GATEWAY).await.unwrap();
        assert!(offered(&script.requests()[0]));
        assert!(!service.session.fragmentation());

        let echoing = |spi| {
            let mut scripted = sa_init_response(spi, DhGroup::Modp1024, false);
            scripted.payloads.push(Payload::Notify(NotifyPayload::new(
                NotifyType::Ikev2FragmentationSupported,
                Bytes::default(),
            )));
            vec![scripted]
        };

        let (mut service, _script) = new_service(echoing);
        service.init_ike_sa(LOCAL, GATEWAY).await.unwrap();
        assert!(service.session.fragmentation());

        // switched off, it is neither offered nor taken up
        let (mut service, script) = new_service(echoing);
        service.config.fragmentation = false;
        service.init_ike_sa(LOCAL, GATEWAY).await.unwrap();
        assert!(!offered(&script.requests()[0]));
        assert!(!service.session.fragmentation());
    }

    #[tokio::test]
    async fn test_sa_init_reports_a_rejection() {
        let (mut service, _script) = new_service(|spi| {
            vec![response(
                spi,
                vec![Payload::Notify(NotifyPayload::new(
                    NotifyType::NoProposalChosen,
                    Bytes::default(),
                ))],
            )]
        });

        let err = service.init_ike_sa(LOCAL, GATEWAY).await.unwrap_err().to_string();
        assert!(err.contains("NoProposalChosen"), "{err}");
        assert!(!service.session.is_keyed());
    }

    #[tokio::test]
    async fn test_sa_init_gives_up_on_a_looping_responder() {
        let (mut service, _script) = new_service(|spi| {
            let cookie = |n: u8| {
                response(
                    spi,
                    vec![Payload::Notify(NotifyPayload::new(
                        NotifyType::Cookie,
                        Bytes::copy_from_slice(&[n; 8]),
                    ))],
                )
            };
            vec![cookie(1), cookie(2), cookie(3), cookie(4)]
        });

        // the second cookie is not answered again: it is not an error notify,
        // so it falls through to the proposal parse and fails there
        assert!(service.init_ike_sa(LOCAL, GATEWAY).await.is_err());
        assert!(!service.session.is_keyed());
    }

    /// The child SA offer is two proposals, AEAD first, because a responder
    /// chooses one transform of each type within a single proposal: AES-GCM
    /// and an HMAC in the same one could be answered with both.
    #[test]
    fn test_esp_proposals_keep_aead_separate() {
        let proposals = Ikev2Config::check_point().build_esp_proposals(ESP_SPI_I, None);

        assert_eq!(proposals.len(), 2);

        for (proposal, num) in proposals.iter().zip(1..) {
            assert_eq!(proposal.proposal_num, num);
            assert_eq!(proposal.protocol_id, ProtocolId::Esp);
            assert_eq!(proposal.spi, Bytes::copy_from_slice(&ESP_SPI_I.to_be_bytes()));
            assert!(proposal.find(TransformType::ExtendedSequenceNumbers).is_some());

            // every encryption transform in a proposal agrees with every
            // integrity transform in it about whether the cipher is AEAD
            let aead = proposal
                .transforms
                .iter()
                .filter_map(Transform::as_encryption)
                .map(|encryption| encryption.is_aead())
                .collect::<Vec<_>>();
            let integ_none = proposal
                .transforms
                .iter()
                .filter_map(Transform::as_integrity)
                .map(|integrity| integrity == IntegrityAlgorithm::None)
                .collect::<Vec<_>>();

            assert!(!aead.is_empty() && !integ_none.is_empty());
            assert!(aead.iter().chain(&integ_none).all(|is_aead| *is_aead == aead[0]));
        }

        assert!(
            proposals[0]
                .transforms
                .iter()
                .filter_map(Transform::as_encryption)
                .all(|encryption| encryption.is_aead()),
            "the AEAD proposal is the preferred one"
        );
    }

    /// A gateway that picks AES-GCM answers with no integrity transform at
    /// all, which is INTEG_NONE rather than a missing one.
    #[test]
    fn test_esp_response_without_integrity_is_aead() {
        let response = Ikev2Message {
            initiator_spi: 1,
            responder_spi: 2,
            version: IKEV2_VERSION,
            exchange_type: ExchangeType::IkeAuth,
            flags: Flags::RESPONSE,
            message_id: 1,
            payloads: vec![Payload::SecurityAssociation(SecurityAssociationPayload {
                proposals: vec![Proposal {
                    proposal_num: 1,
                    protocol_id: ProtocolId::Esp,
                    spi: Bytes::copy_from_slice(&ESP_SPI_R.to_be_bytes()),
                    transforms: vec![
                        Transform::encryption(EncryptionAlgorithm::AesGcm16, Some(32)),
                        Transform::esn(ExtendedSequenceNumbers::None),
                    ],
                }],
            })],
        };

        let proposal = new_service(|_| vec![])
            .0
            .parse_esp_proposal(&response, ESP_SPI_I)
            .unwrap()
            .0;

        assert_eq!(proposal.encryption, EncryptionAlgorithm::AesGcm16);
        assert_eq!(proposal.key_len, 32);
        assert_eq!(proposal.integrity, IntegrityAlgorithm::None);
        assert_eq!(
            proposal.encryption.to_cipher_type(proposal.key_len).unwrap(),
            CipherType::Aes256Gcm(IcvLength::Sixteen)
        );
    }

    /// A gateway that returns its whole policy instead of a choice: only the
    /// transforms we actually offered are candidates, and the first of those
    /// wins. Taking the responder's first outright would key the SA from a
    /// transform we never proposed.
    #[tokio::test]
    async fn test_ambiguous_response_is_narrowed_to_what_we_offered() {
        let (mut service, _script) = new_service(|spi| {
            let mut scripted = sa_init_response(spi, DhGroup::Modp1024, false);
            if let Some(Payload::SecurityAssociation(sa)) = scripted
                .payloads
                .iter_mut()
                .find(|p| p.as_payload_type() == PayloadType::SecurityAssociation)
            {
                sa.proposals[0].transforms = vec![
                    // AES-192 and AES-XCBC are not in our offer and must be skipped
                    Transform::encryption(EncryptionAlgorithm::AesCbc, Some(24)),
                    Transform::encryption(EncryptionAlgorithm::AesCbc, Some(32)),
                    Transform::prf(PseudoRandomFunction::AesXCbc),
                    Transform::prf(PseudoRandomFunction::HmacSha256),
                    Transform::prf(PseudoRandomFunction::HmacSha1),
                    Transform::integrity(IntegrityAlgorithm::AesXCbc96),
                    Transform::integrity(IntegrityAlgorithm::HmacSha256_128),
                    Transform::dh_group(DhGroup::Modp1024),
                ];
            }
            vec![scripted]
        });

        service.init_ike_sa(LOCAL, GATEWAY).await.unwrap();

        let keys = service.session.session_keys();
        assert_eq!(keys.sk_ei.len(), 32, "AES-256, not the AES-192 listed first");
        assert_eq!(keys.sk_d.len(), 32, "PRF-SHA256, not the AES-XCBC listed first");
        assert_eq!(keys.sk_ai.len(), 32, "HMAC-SHA2-256");
    }

    /// A responder that answers with a transform we never proposed is not
    /// negotiating, and keying from it would fail invisibly.
    #[tokio::test]
    async fn test_sa_init_rejects_a_transform_we_did_not_offer() {
        let (mut service, _script) = new_service(|spi| {
            let mut scripted = sa_init_response(spi, DhGroup::Modp1024, false);
            if let Some(Payload::SecurityAssociation(sa)) = scripted
                .payloads
                .iter_mut()
                .find(|p| p.as_payload_type() == PayloadType::SecurityAssociation)
            {
                sa.proposals[0].transforms = vec![
                    Transform::encryption(EncryptionAlgorithm::AesCbc, Some(32)),
                    Transform::prf(PseudoRandomFunction::AesCmac),
                    Transform::integrity(IntegrityAlgorithm::HmacSha1_96),
                    Transform::dh_group(DhGroup::Modp1024),
                ];
            }
            vec![scripted]
        });

        let err = service.init_ike_sa(LOCAL, GATEWAY).await.unwrap_err().to_string();
        assert!(err.contains("no PRF transform we offered"), "{err}");
    }

    /// RFC 7296 §3.4 makes the KE payload the statement of which group the
    /// data is in, and real gateways need that: one Check Point build answers
    /// with a proposal of ENCR/PRF/INTEG and no D-H transform, another names a
    /// group its own KE payload contradicts. Neither may stop the exchange.
    #[tokio::test]
    async fn test_sa_init_keys_from_the_ke_payload_not_the_proposal() {
        // a proposal naming a group the KE payload disagrees with
        let (mut service, _script) = new_service(|spi| {
            let mut scripted = sa_init_response(spi, DhGroup::Modp1024, false);
            if let Some(Payload::SecurityAssociation(sa)) = scripted
                .payloads
                .iter_mut()
                .find(|p| p.as_payload_type() == PayloadType::SecurityAssociation)
            {
                sa.proposals[0].transforms = sa.proposals[0]
                    .transforms
                    .iter()
                    .map(|t| match t.transform_type {
                        TransformType::DiffieHellmanGroup => Transform::dh_group(DhGroup::Ecp521),
                        _ => t.clone(),
                    })
                    .collect();
            }
            vec![scripted]
        });

        service.init_ike_sa(LOCAL, GATEWAY).await.unwrap();
        assert!(service.session.is_keyed());
        assert_eq!(service.session.dh_group(), GroupType::Oakley2);

        // and a proposal with no D-H transform at all
        let (mut service, _script) = new_service(|spi| {
            let mut scripted = sa_init_response(spi, DhGroup::Modp1024, false);
            if let Some(Payload::SecurityAssociation(sa)) = scripted
                .payloads
                .iter_mut()
                .find(|p| p.as_payload_type() == PayloadType::SecurityAssociation)
            {
                sa.proposals[0]
                    .transforms
                    .retain(|t| t.transform_type != TransformType::DiffieHellmanGroup);
            }
            vec![scripted]
        });

        service.init_ike_sa(LOCAL, GATEWAY).await.unwrap();
        assert!(service.session.is_keyed());
        assert_eq!(service.session.session_keys().sk_ei.len(), 32);
    }

    /// A public key of the wrong width would otherwise surface much later, as
    /// an opaque integrity failure on the first SK-framed message.
    #[tokio::test]
    async fn test_sa_init_rejects_a_short_public_key() {
        let (mut service, _script) = new_service(|spi| {
            let mut scripted = sa_init_response(spi, DhGroup::Modp1024, false);
            if let Some(Payload::KeyExchange(ke)) = scripted
                .payloads
                .iter_mut()
                .find(|p| p.as_payload_type() == PayloadType::KeyExchange)
            {
                ke.data = ke.data.slice(..64);
            }
            vec![scripted]
        });

        let err = service.init_ike_sa(LOCAL, GATEWAY).await.unwrap_err().to_string();
        assert!(err.contains("64 bytes"), "{err}");
        assert!(!service.session.is_keyed());
    }

    /// A KE payload for a group we hold no private key for is still fatal: the
    /// responder has to ask for another group with INVALID_KE_PAYLOAD first.
    #[tokio::test]
    async fn test_sa_init_rejects_a_ke_payload_for_another_group() {
        let (mut service, _script) = new_service(|spi| {
            let mut scripted = sa_init_response(spi, DhGroup::Modp1024, false);
            if let Some(Payload::KeyExchange(ke)) = scripted
                .payloads
                .iter_mut()
                .find(|p| p.as_payload_type() == PayloadType::KeyExchange)
            {
                ke.dh_group = DhGroup::Modp2048;
            }
            vec![scripted]
        });

        let err = service.init_ike_sa(LOCAL, GATEWAY).await.unwrap_err().to_string();
        assert!(err.contains("KE payload is for"), "{err}");
    }
    const OFFICE_IP: Ipv4Addr = Ipv4Addr::new(172, 16, 10, 2);
    const ESP_SPI_I: u32 = 0x74940b66;
    const ESP_SPI_R: u32 = 0x6d7636f8;
    const EAP_ID: u8 = 80;

    /// A service that has completed IKE_SA_INIT.
    ///
    /// The scripted transport carries messages rather than octets, so the
    /// IKE_SA_INIT octets the AUTH payload signs have to be put in by hand —
    /// the codec records them on the real path, which
    /// `session::tests::test_sa_init_octets_are_recorded` covers.
    async fn authenticated_service() -> (Ikev2Service, Script) {
        let (mut service, script) = new_service(|spi| vec![sa_init_response(spi, DhGroup::Modp1024, false)]);

        service.init_ike_sa(LOCAL, GATEWAY).await.unwrap();

        service
            .session
            .set_sa_init_octets(false, Bytes::from_static(b"IKE_SA_INIT request octets"));
        service
            .session
            .set_sa_init_octets(true, Bytes::from_static(b"IKE_SA_INIT response octets"));

        (service, script)
    }

    fn auth_request() -> Ikev2AuthRequest {
        Ikev2AuthRequest {
            username: "testuser".to_owned(),
            auth_blob: "(\n\t:clientType (TRAC)\n)".to_owned(),
            machine_name: None,
            certificate_validation: IkeCertificateValidation::None,
            server_name: None,
            server_ip: None,
        }
    }

    fn machine_auth_request() -> Ikev2AuthRequest {
        Ikev2AuthRequest {
            machine_name: Some("WORKSTATION".to_owned()),
            ..auth_request()
        }
    }

    fn responder_id() -> IdentificationPayload {
        IdentificationPayload {
            id_type: IdentificationType::Ipv4Address,
            data: Bytes::copy_from_slice(&GATEWAY.ip().octets()),
        }
    }

    /// `ResponderSignedOctets` (RFC 7296 §2.15), computed from first principles
    /// rather than through the session, so the test does not vouch for itself.
    fn responder_octets(session: &Ikev2Session) -> Vec<u8> {
        let crypto = session.crypto();
        let keys = session.session_keys();
        let id_r = responder_id().to_bytes();

        [
            session.sa_init_response().as_ref(),
            session.initiator().nonce.as_ref(),
            crypto.prf(&keys.sk_pr, [id_r.as_ref()]).unwrap().as_ref(),
        ]
        .concat()
    }

    /// The gateway's key and certificate, generated once for the whole suite.
    static GATEWAY_CERTIFICATE: LazyLock<(PKey<Private>, Bytes)> = LazyLock::new(|| {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();

        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "gw VPN Certificate").unwrap();
        let name = name.build();

        let mut builder = X509::builder().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
        builder.set_not_after(&Asn1Time::days_from_now(1).unwrap()).unwrap();
        builder.sign(&key, MessageDigest::sha256()).unwrap();

        (key, Bytes::from(builder.build().to_der().unwrap()))
    });

    fn gateway_certificate() -> Payload {
        Payload::Certificate(CertificatePayload {
            encoding: CertificateEncoding::X509CertificateSignature,
            data: GATEWAY_CERTIFICATE.1.clone(),
        })
    }

    /// The first responder AUTH: an RSA signature by the gateway certificate,
    /// SHA-1 as the captured gateway makes it.
    fn responder_signature(session: &Ikev2Session) -> AuthenticationPayload {
        let mut signer = Signer::new(MessageDigest::sha1(), &GATEWAY_CERTIFICATE.0).unwrap();
        signer.update(&responder_octets(session)).unwrap();

        AuthenticationPayload {
            auth_method: AuthMethod::RsaDigitalSignature,
            data: signer.sign_to_vec().unwrap().into(),
        }
    }

    /// The final responder AUTH after EAP: a MIC keyed by SK_pr, as the
    /// captured gateway sends it (RFC 7296 §2.16, EAP without an MSK).
    fn responder_auth(session: &Ikev2Session) -> AuthenticationPayload {
        let crypto = session.crypto();
        let keys = session.session_keys();
        let octets = responder_octets(session);

        let key = crypto.prf(&keys.sk_pr, [b"Key Pad for IKEv2".as_slice()]).unwrap();

        AuthenticationPayload {
            auth_method: crate::ikev2::model::AuthMethod::SharedKeyMic,
            data: crypto.prf(&key, [octets.as_slice()]).unwrap(),
        }
    }

    fn ike_auth_response(service: &Ikev2Service, message_id: u32, payloads: Vec<Payload>) -> Ikev2Message {
        Ikev2Message {
            initiator_spi: service.session.initiator_spi(),
            responder_spi: service.session.responder_spi(),
            version: IKEV2_VERSION,
            exchange_type: ExchangeType::IkeAuth,
            flags: Flags::RESPONSE,
            message_id,
            payloads,
        }
    }

    fn eap(code: EapCode, eap_type: Option<EapType>, data: &'static [u8]) -> Payload {
        Payload::Eap(BasicPayload::new(
            EapMessage {
                code,
                identifier: EAP_ID,
                eap_type,
                data: Bytes::from_static(data),
            }
            .to_bytes(),
        ))
    }

    /// The final response: AUTH, the child SA, the narrowed selectors and the
    /// office-mode reply, laid out as the captured gateway sends them.
    fn final_payloads(service: &Ikev2Service) -> Vec<Payload> {
        vec![
            Payload::Authentication(responder_auth(&service.session)),
            Payload::Configuration(ConfigurationPayload {
                cfg_type: ConfigurationType::Reply,
                attributes: vec![
                    ConfigurationAttribute {
                        attribute_type: ConfigurationAttributeType::InternalIp4Address,
                        data: Bytes::copy_from_slice(&OFFICE_IP.octets()),
                    },
                    ConfigurationAttribute {
                        attribute_type: ConfigurationAttributeType::InternalIp4Netmask,
                        data: Bytes::from_static(&[255, 255, 255, 0]),
                    },
                    ConfigurationAttribute {
                        attribute_type: ConfigurationAttributeType::InternalIp4Dns,
                        data: Bytes::from_static(&[10, 0, 0, 1]),
                    },
                    ConfigurationAttribute {
                        attribute_type: ConfigurationAttributeType::InternalIp4Dns,
                        data: Bytes::from_static(&[10, 0, 0, 2]),
                    },
                    ConfigurationAttribute {
                        attribute_type: ConfigurationAttributeType::CccDomainName,
                        data: Bytes::from_static(b"example.com, vpn.example.com"),
                    },
                    // 32 ASCII hex characters, as the gateway sends it
                    ConfigurationAttribute {
                        attribute_type: ConfigurationAttributeType::CccSessionCookie,
                        data: Bytes::from_static(b"f42285023f780c51e8280c78b2fe34a6"),
                    },
                ],
            }),
            Payload::SecurityAssociation(SecurityAssociationPayload {
                proposals: vec![Proposal {
                    proposal_num: 1,
                    protocol_id: ProtocolId::Esp,
                    spi: Bytes::copy_from_slice(&ESP_SPI_R.to_be_bytes()),
                    transforms: vec![
                        Transform::encryption(EncryptionAlgorithm::AesCbc, Some(32)),
                        Transform::integrity(IntegrityAlgorithm::HmacSha256_128),
                        Transform::esn(ExtendedSequenceNumbers::None),
                    ],
                }],
            }),
            Payload::TrafficSelectorInitiator(TrafficSelectorPayload {
                selectors: vec![TrafficSelector {
                    start_address: Bytes::copy_from_slice(&OFFICE_IP.octets()),
                    end_address: Bytes::copy_from_slice(&OFFICE_IP.octets()),
                    ..TrafficSelector::any_ipv4()
                }],
            }),
            // the gateway narrows to a set, not a single range
            Payload::TrafficSelectorResponder(TrafficSelectorPayload {
                selectors: vec![
                    TrafficSelector {
                        start_address: Bytes::from_static(&[172, 24, 1, 0]),
                        end_address: Bytes::from_static(&[172, 24, 1, 255]),
                        ..TrafficSelector::any_ipv4()
                    },
                    TrafficSelector {
                        start_address: Bytes::from_static(&[192, 168, 100, 5]),
                        end_address: Bytes::from_static(&[192, 168, 100, 5]),
                        ..TrafficSelector::any_ipv4()
                    },
                ],
            }),
            Payload::Notify(NotifyPayload::new(
                NotifyType::AuthLifetime,
                Bytes::copy_from_slice(&28800u32.to_be_bytes()),
            )),
        ]
    }

    /// The whole IKE_AUTH run, in the shape of the phase-1 capture: one
    /// exchange without AUTH, one EAP-GTC round, then AUTH both ways.
    #[tokio::test]
    async fn test_ike_auth_runs_the_eap_loop() {
        let (mut service, script) = authenticated_service().await;

        script.push(ike_auth_response(
            &service,
            1,
            vec![
                Payload::IdentificationResponder(responder_id()),
                gateway_certificate(),
                Payload::Authentication(responder_signature(&service.session)),
                eap(
                    EapCode::Request,
                    Some(EapType::GenericTokenCard),
                    b"Enter your password",
                ),
            ],
        ));
        script.push(ike_auth_response(&service, 2, vec![eap(EapCode::Success, None, b"")]));
        script.push(ike_auth_response(&service, 3, final_payloads(&service)));

        let step = service.authenticate(auth_request()).await.unwrap();

        let Ikev2Step::NeedsChallenge(prompt) = step else {
            panic!("expected a challenge, got {step:?}");
        };
        assert_eq!(prompt.eap_type(), Some(EapType::GenericTokenCard));
        assert_eq!(prompt.data(), &Bytes::from_static(b"Enter your password"));

        let step = service.answer_challenge(Bytes::from_static(b"s3cret!!")).await.unwrap();

        let Ikev2Step::Done(result) = step else {
            panic!("expected the exchange to finish, got {step:?}");
        };

        // office mode carries the same data as the IKEv1 path, from CFG_REPLY
        let office_mode = result.office_mode.unwrap();
        assert_eq!(office_mode.ip_address, OFFICE_IP);
        assert_eq!(office_mode.netmask, Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(
            office_mode.dns,
            vec![Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)]
        );
        assert_eq!(office_mode.domains, vec!["example.com", "vpn.example.com"]);
        assert_eq!(office_mode.ccc_session, "f42285023f780c51e8280c78b2fe34a6");
        assert_eq!(office_mode.username, "testuser");

        // the gateway narrows the selectors and we keep every one
        assert_eq!(result.ts_i.len(), 1);
        assert_eq!(result.ts_r.len(), 2);

        assert_eq!(service.session.lifetime(), Duration::from_secs(28800));

        // and the child SA is keyed, addressed to the gateway's SPI outbound
        let (esp_in, esp_out) = (service.session.esp_in(), service.session.esp_out());
        assert_eq!(esp_out.spi, ESP_SPI_R);
        assert_eq!(esp_in.sk_e.len(), 32);
        assert_eq!(esp_in.sk_a.len(), 32);
        assert_ne!(esp_in.sk_e, esp_out.sk_e);
        assert_eq!(esp_in.auth.unwrap().icv_len, 16);

        let requests = script.requests();
        assert_eq!(requests.len(), 4, "IKE_SA_INIT plus three IKE_AUTH exchanges");

        // Message IDs run consecutively from 0, with the initiator counting
        assert_eq!(
            requests.iter().map(|r| r.message_id).collect::<Vec<_>>(),
            vec![0, 1, 2, 3]
        );
        assert_eq!(service.message_id(), 4);

        let first = &requests[1];
        assert_eq!(first.exchange_type, ExchangeType::IkeAuth);
        assert_eq!(first.responder_spi, service.session.responder_spi());

        // no AUTH payload: that is what asks for EAP
        assert!(sent_payload(first, PayloadType::Authentication).is_none());

        let Some(Payload::IdentificationInitiator(id_i)) = sent_payload(first, PayloadType::IdentificationInitiator)
        else {
            panic!("no IDi")
        };
        assert_eq!(id_i.id_type, IdentificationType::KeyId);
        assert_eq!(id_i.data, Bytes::from_static(b"testuser\0"));

        let Some(Payload::Configuration(config)) = sent_payload(first, PayloadType::Configuration) else {
            panic!("no CP payload")
        };
        assert_eq!(config.cfg_type, ConfigurationType::Request);
        assert!(
            config
                .attributes
                .iter()
                .any(|a| a.attribute_type == ConfigurationAttributeType::CccSessionCookie)
        );
        assert!(config.attributes.iter().all(|a| a.data.is_empty()));

        let Some(Payload::SecurityAssociation(sa)) = sent_payload(first, PayloadType::SecurityAssociation) else {
            panic!("no SAi2")
        };
        assert_eq!(sa.proposals[0].protocol_id, ProtocolId::Esp);
        assert_eq!(sa.proposals[0].spi.len(), 4, "an ESP SPI, not the IKE SA's");
        assert!(sa.proposals[0].find(TransformType::DiffieHellmanGroup).is_none());

        let notifies = first.notifies().map(|n| n.notify_type).collect::<Vec<_>>();
        assert!(notifies.contains(&NotifyType::InitialContact));
        assert!(notifies.contains(&NotifyType::MultipleAuthSupported));
        assert!(notifies.contains(&NotifyType::CccAuth));

        let blob = first.find_notify(NotifyType::CccAuth).unwrap();
        assert!(blob.data.starts_with(b"(\n\t:clientType"));

        // the EAP response echoes the request's identifier and method
        let Some(Payload::Eap(answer)) = sent_payload(&requests[2], PayloadType::ExtensibleAuthentication) else {
            panic!("no EAP response")
        };
        let answer = EapMessage::parse(&answer.data).unwrap();
        assert_eq!(answer.code, EapCode::Response);
        assert_eq!(answer.identifier, EAP_ID);
        assert_eq!(answer.eap_type, Some(EapType::GenericTokenCard));
        assert_eq!(answer.data, Bytes::from_static(b"s3cret!!"));

        // our AUTH goes last, keyed by SK_pi
        let Some(Payload::Authentication(auth)) = sent_payload(&requests[3], PayloadType::Authentication) else {
            panic!("no AUTH")
        };
        assert_eq!(auth.auth_method, crate::ikev2::model::AuthMethod::SharedKeyMic);
        assert_eq!(requests[3].payloads.len(), 1);

        let keys = service.session.session_keys();
        let crypto = service.session.crypto();
        let octets = [
            service.session.sa_init_request().as_ref(),
            service.session.responder().nonce.as_ref(),
            crypto.prf(&keys.sk_pi, [id_i.to_bytes().as_ref()]).unwrap().as_ref(),
        ]
        .concat();
        let key = crypto.prf(&keys.sk_pi, [b"Key Pad for IKEv2".as_slice()]).unwrap();
        assert_eq!(auth.data, crypto.prf(&key, [octets.as_slice()]).unwrap());
    }

    /// Several challenges in a row, which is what an MFA login looks like.
    #[tokio::test]
    async fn test_ike_auth_carries_more_than_one_challenge() {
        let (mut service, script) = authenticated_service().await;

        script.push(ike_auth_response(
            &service,
            1,
            vec![
                Payload::IdentificationResponder(responder_id()),
                gateway_certificate(),
                Payload::Authentication(responder_signature(&service.session)),
                eap(EapCode::Request, Some(EapType::GenericTokenCard), b"Password:"),
            ],
        ));
        script.push(ike_auth_response(
            &service,
            2,
            vec![eap(
                EapCode::Request,
                Some(EapType::GenericTokenCard),
                b"One-time code:",
            )],
        ));
        script.push(ike_auth_response(&service, 3, vec![eap(EapCode::Success, None, b"")]));
        script.push(ike_auth_response(&service, 4, final_payloads(&service)));

        let step = service.authenticate(auth_request()).await.unwrap();
        assert!(matches!(step, Ikev2Step::NeedsChallenge(_)));

        let step = service.answer_challenge(Bytes::from_static(b"password")).await.unwrap();
        let Ikev2Step::NeedsChallenge(prompt) = step else {
            panic!("expected a second challenge, got {step:?}");
        };
        assert_eq!(prompt.data(), &Bytes::from_static(b"One-time code:"));

        let step = service.answer_challenge(Bytes::from_static(b"123456")).await.unwrap();
        assert!(matches!(step, Ikev2Step::Done(_)));

        assert_eq!(script.requests().len(), 5);
        assert_eq!(service.message_id(), 5);
    }

    /// RFC 7296 §2.4: the responder may open an INFORMATIONAL of its own once
    /// the initial exchanges are done — the captured gateway does, to evict an
    /// earlier session. It must not be mistaken for our own response.
    #[tokio::test]
    async fn test_ike_auth_acknowledges_a_responder_informational() {
        let (mut service, script) = authenticated_service().await;

        script.push(Ikev2Message {
            initiator_spi: service.session.initiator_spi(),
            responder_spi: service.session.responder_spi(),
            version: IKEV2_VERSION,
            exchange_type: ExchangeType::Informational,
            flags: Flags::empty(),
            message_id: 0,
            payloads: vec![Payload::Notify(NotifyPayload::new(
                NotifyType::Other(40007),
                Bytes::default(),
            ))],
        });
        script.push(ike_auth_response(
            &service,
            1,
            vec![
                Payload::IdentificationResponder(responder_id()),
                gateway_certificate(),
                Payload::Authentication(responder_signature(&service.session)),
                eap(EapCode::Request, Some(EapType::GenericTokenCard), b"Password:"),
            ],
        ));

        let step = service.authenticate(auth_request()).await.unwrap();
        assert!(matches!(step, Ikev2Step::NeedsChallenge(_)));

        let requests = script.requests();
        assert_eq!(requests.len(), 3);

        let acknowledgement = &requests[2];
        assert_eq!(acknowledgement.exchange_type, ExchangeType::Informational);
        assert!(acknowledgement.flags.contains(Flags::RESPONSE));
        assert_eq!(acknowledgement.message_id, 0, "the responder's own counter");
        assert!(acknowledgement.payloads.is_empty());

        // and our own exchange carried on undisturbed
        assert_eq!(service.message_id(), 2);
    }

    #[tokio::test]
    async fn test_ike_auth_identifies_by_address_without_a_user_name() {
        let (mut service, script) = authenticated_service().await;

        script.push(ike_auth_response(
            &service,
            1,
            vec![
                Payload::IdentificationResponder(responder_id()),
                gateway_certificate(),
                Payload::Authentication(responder_signature(&service.session)),
                eap(
                    EapCode::Request,
                    Some(EapType::GenericTokenCard),
                    b"https://idp.example.com/login",
                ),
            ],
        ));

        service
            .authenticate(Ikev2AuthRequest {
                username: String::new(),
                ..auth_request()
            })
            .await
            .unwrap();

        let requests = script.requests();
        let Some(Payload::IdentificationInitiator(id_i)) =
            sent_payload(&requests[1], PayloadType::IdentificationInitiator)
        else {
            panic!("no IDi")
        };
        assert_eq!(id_i.id_type, IdentificationType::Ipv4Address);
        assert_eq!(id_i.data, Bytes::copy_from_slice(&LOCAL.ip().octets()));
    }

    #[tokio::test]
    async fn test_ike_auth_reports_eap_failure() {
        let (mut service, script) = authenticated_service().await;

        script.push(ike_auth_response(
            &service,
            1,
            vec![
                Payload::IdentificationResponder(responder_id()),
                gateway_certificate(),
                Payload::Authentication(responder_signature(&service.session)),
                eap(EapCode::Request, Some(EapType::GenericTokenCard), b"Password:"),
            ],
        ));
        script.push(ike_auth_response(&service, 2, vec![eap(EapCode::Failure, None, b"")]));

        service.authenticate(auth_request()).await.unwrap();

        let err = service
            .answer_challenge(Bytes::from_static(b"wrong"))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("EAP authentication failed"), "{err}");
    }

    #[tokio::test]
    async fn test_ike_auth_reports_an_outright_eap_failure_with_its_reason() {
        let (mut service, script) = authenticated_service().await;

        script.push(ike_auth_response(
            &service,
            1,
            vec![
                eap(EapCode::Failure, None, b""),
                Payload::Notify(NotifyPayload::new(
                    NotifyType::CpRaAuthLog,
                    Bytes::from_static(b"Unable to activate SecurID authentication\n\0(msg_obj)\n\0"),
                )),
            ],
        ));

        let err = service.authenticate(auth_request()).await.unwrap_err().to_string();
        assert_eq!(
            err,
            "EAP authentication failed: Unable to activate SecurID authentication"
        );
    }

    #[tokio::test]
    async fn test_ike_auth_rejects_a_responder_that_does_not_authenticate() {
        let (mut service, script) = authenticated_service().await;

        let mut auth = responder_signature(&service.session);
        auth.data = Bytes::from(vec![0; auth.data.len()]);

        script.push(ike_auth_response(
            &service,
            1,
            vec![
                Payload::IdentificationResponder(responder_id()),
                gateway_certificate(),
                Payload::Authentication(auth),
                eap(EapCode::Request, Some(EapType::GenericTokenCard), b"Password:"),
            ],
        ));

        let err = service.authenticate(auth_request()).await.unwrap_err();
        assert!(err.to_string().contains("RSA AUTH signature does not verify"), "{err}");
        assert_eq!(err.kind(), ErrorKind::Authentication);
    }

    /// Anyone who ran IKE_SA_INIT with us knows SK_pr, so a MIC keyed by it in the first
    /// response proves nothing, even next to the real gateway's certificate, which is public.
    /// It must stop the exchange before the EAP loop sends the password (GHSA-ph24-8wq6-g3pf).
    #[tokio::test]
    async fn test_ike_auth_rejects_a_shared_key_mic_in_the_first_response() {
        let (mut service, script) = authenticated_service().await;

        script.push(ike_auth_response(
            &service,
            1,
            vec![
                Payload::IdentificationResponder(responder_id()),
                gateway_certificate(),
                Payload::Authentication(responder_auth(&service.session)),
                eap(EapCode::Request, Some(EapType::GenericTokenCard), b"Password:"),
            ],
        ));

        let cert_list = crate::certs::CertList::from_ipsec(&[&GATEWAY_CERTIFICATE.1]).unwrap();
        let fingerprint = crate::rfc1751::key_to_english(cert_list.fingerprint()[0..16].try_into().unwrap()).join(" ");

        let err = service
            .authenticate(Ikev2AuthRequest {
                certificate_validation: IkeCertificateValidation::Fingerprints(vec![fingerprint]),
                ..auth_request()
            })
            .await
            .unwrap_err()
            .to_string();

        assert!(
            err.contains("shared-key MIC instead of a certificate signature"),
            "{err}"
        );
        assert_eq!(script.requests().len(), 2, "IKE_SA_INIT and IKE_AUTH, no EAP response");
    }

    /// The responder's AUTH verifies against the certificate it sent, but that certificate does
    /// not have the fingerprint the caller trusts: the exchange stops before the EAP loop starts.
    #[tokio::test]
    async fn test_ike_auth_validates_the_responder_certificate() {
        let (mut service, script) = authenticated_service().await;

        script.push(ike_auth_response(
            &service,
            1,
            vec![
                Payload::IdentificationResponder(responder_id()),
                gateway_certificate(),
                Payload::Authentication(responder_signature(&service.session)),
                eap(EapCode::Request, Some(EapType::GenericTokenCard), b"Password:"),
            ],
        ));

        let err = service
            .authenticate(Ikev2AuthRequest {
                certificate_validation: IkeCertificateValidation::Fingerprints(vec!["ABE HAT".to_owned()]),
                ..auth_request()
            })
            .await
            .unwrap_err()
            .to_string();

        assert!(err.contains("fingerprint validation failed"), "{err}");
        assert_eq!(script.requests().len(), 2);
    }

    #[tokio::test]
    async fn test_ike_auth_reports_a_rejection() {
        let (mut service, script) = authenticated_service().await;

        script.push(ike_auth_response(
            &service,
            1,
            vec![Payload::Notify(NotifyPayload::new(
                NotifyType::AuthenticationFailed,
                Bytes::default(),
            ))],
        ));

        let err = service.authenticate(auth_request()).await.unwrap_err().to_string();
        assert!(err.contains("AuthenticationFailed"), "{err}");
    }

    /// A throwaway machine identity: an RSA key, a self-signed certificate for
    /// it, and the PKCS12 the session loads it from.
    fn machine_identity() -> (Identity, PKey<Private>, Bytes) {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();

        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "workstation.example.com").unwrap();
        let name = name.build();

        let mut builder = X509::builder().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
        builder.set_not_after(&Asn1Time::days_from_now(1).unwrap()).unwrap();
        builder.sign(&key, MessageDigest::sha256()).unwrap();
        let certificate = builder.build();

        let pkcs12 = Pkcs12::builder()
            .name("machine")
            .pkey(&key)
            .cert(&certificate)
            .build2("secret")
            .unwrap()
            .to_der()
            .unwrap();

        let identity = Identity::Pkcs12 {
            data: pkcs12,
            password: SecretString::from("secret"),
            hybrid_auth: true,
        };

        (identity, key, Bytes::from(certificate.to_der().unwrap()))
    }

    #[test]
    fn test_certificate_request_hash_covers_the_whole_public_key_info() {
        let (_, key, certificate) = machine_identity();
        let hash = sha1(&key.public_key_to_der().unwrap());

        let name = find_by_key_hash(std::slice::from_ref(&certificate), &hash).unwrap();
        assert!(name.contains("workstation.example.com"), "{name}");

        assert!(find_by_key_hash(&[certificate], &[0; CERTREQ_HASH_LEN]).is_none());
    }

    /// The CA hashes are a hint: one that is not in our chain, or a malformed list, must not stop the exchange.
    #[tokio::test]
    async fn test_sa_init_tolerates_any_certificate_request() {
        for data in [&[0x04; 20][..], &[0x04; 27], &[]] {
            let (identity, ..) = machine_identity();
            let (mut service, _) = new_service_for(identity, |spi| {
                let mut response = sa_init_response(spi, DhGroup::Modp1024, false);
                response.payloads.push(Payload::CertificateRequest(CertificatePayload {
                    encoding: CertificateEncoding::X509CertificateSignature,
                    data: Bytes::copy_from_slice(data),
                }));
                vec![response]
            });

            service.init_ike_sa(LOCAL, GATEWAY).await.unwrap();
            assert!(service.session.is_keyed());
        }
    }

    /// A service carrying a machine certificate, with IKE_SA_INIT behind it.
    async fn machine_auth_service() -> (Ikev2Service, Script, PKey<Private>, Bytes) {
        let (identity, key, certificate) = machine_identity();

        let (mut service, script) =
            new_service_for(identity, |spi| vec![sa_init_response(spi, DhGroup::Modp1024, false)]);

        service.init_ike_sa(LOCAL, GATEWAY).await.unwrap();

        service
            .session
            .set_sa_init_octets(false, Bytes::from_static(b"IKE_SA_INIT request octets"));
        service
            .session
            .set_sa_init_octets(true, Bytes::from_static(b"IKE_SA_INIT response octets"));

        (service, script, key, certificate)
    }

    /// Machine authentication is RFC 4739's two-round exchange, as the gateway
    /// trace shows: a complete IKE_AUTH for the machine, ended by
    /// `N(ANOTHER_AUTH_FOLLOWS)`, then a bare `IDi` for the user, then EAP.
    #[tokio::test]
    async fn test_machine_certificate_authenticates_in_a_round_of_its_own() {
        let (mut service, script, key, certificate) = machine_auth_service().await;

        // the machine round: the gateway authenticates and asks nothing
        script.push(ike_auth_response(
            &service,
            1,
            vec![
                Payload::IdentificationResponder(responder_id()),
                gateway_certificate(),
                Payload::Authentication(responder_signature(&service.session)),
            ],
        ));
        // the user round, where EAP begins
        script.push(ike_auth_response(
            &service,
            2,
            vec![eap(EapCode::Request, Some(EapType::GenericTokenCard), b"Password:")],
        ));
        script.push(ike_auth_response(&service, 3, vec![eap(EapCode::Success, None, b"")]));
        script.push(ike_auth_response(&service, 4, final_payloads(&service)));

        let step = service.authenticate(machine_auth_request()).await.unwrap();
        let Ikev2Step::NeedsChallenge(prompt) = step else {
            panic!("expected a challenge, got {step:?}");
        };
        assert_eq!(prompt.data(), &Bytes::from_static(b"Password:"));

        let step = service.answer_challenge(Bytes::from_static(b"s3cret!!")).await.unwrap();
        assert!(matches!(step, Ikev2Step::Done(_)), "{step:?}");

        let requests = script.requests();
        assert_eq!(
            requests.len(),
            5,
            "IKE_SA_INIT, the machine round, then the user's three"
        );

        let machine = &requests[1];

        // the first round speaks for the machine: the name the caller gave,
        // with the Windows machine-account marker and no NUL terminator
        let Some(Payload::IdentificationInitiator(machine_id)) =
            sent_payload(machine, PayloadType::IdentificationInitiator)
        else {
            panic!("no IDi")
        };
        assert_eq!(machine_id.id_type, IdentificationType::KeyId);
        assert_eq!(machine_id.data, Bytes::from_static(b"WORKSTATION$"));

        // the entity certificate alone, in the standard slot
        let certs = machine
            .payloads
            .iter()
            .filter(|p| p.as_payload_type() == PayloadType::Certificate)
            .count();
        assert_eq!(certs, 1);

        let Some(Payload::Certificate(cert)) = sent_payload(machine, PayloadType::Certificate) else {
            panic!("no CERT")
        };
        assert_eq!(cert.encoding, CertificateEncoding::X509CertificateSignature);
        assert_eq!(cert.data, certificate);

        let Some(Payload::CertificateRequest(cert_req)) = sent_payload(machine, PayloadType::CertificateRequest) else {
            panic!("no CERTREQ")
        };
        assert!(cert_req.data.is_empty());

        // AUTH signs the machine's identity, which only an outside verifier
        // can show
        let Some(Payload::Authentication(auth)) = sent_payload(machine, PayloadType::Authentication) else {
            panic!("no AUTH")
        };
        assert_eq!(auth.auth_method, AuthMethod::RsaDigitalSignature);

        let octets = service.session.signed_octets_i(&machine_id.to_bytes()).unwrap();
        let mut verifier = Verifier::new(MessageDigest::sha1(), &key).unwrap();
        verifier.update(&octets).unwrap();
        assert!(verifier.verify(&auth.data).unwrap());

        // everything the password path sends is in this round, not the user's
        assert!(sent_payload(machine, PayloadType::SecurityAssociation).is_some());
        assert!(sent_payload(machine, PayloadType::Configuration).is_some());
        assert!(sent_payload(machine, PayloadType::TrafficSelectorInitiator).is_some());

        let notifies = machine.notifies().map(|n| n.notify_type).collect::<Vec<_>>();
        assert!(notifies.contains(&NotifyType::CccAuth));
        assert!(notifies.contains(&NotifyType::MultipleAuthSupported));
        assert!(notifies.contains(&NotifyType::CpRaUsingMachineAuth));
        assert_eq!(
            notifies.last(),
            Some(&NotifyType::AnotherAuthFollows),
            "the machine round ends by announcing the user's"
        );

        // the user's round carries the identity and nothing else: an AUTH here
        // would claim they are already authenticated and suppress EAP
        let user = &requests[2];
        assert_eq!(user.payloads.len(), 1);

        let Some(Payload::IdentificationInitiator(user_id)) = sent_payload(user, PayloadType::IdentificationInitiator)
        else {
            panic!("no IDi")
        };
        assert_eq!(user_id.id_type, IdentificationType::KeyId);
        assert_eq!(user_id.data, Bytes::from_static(b"testuser\0"));

        // and the final MIC signs the user's identity, not the machine's
        let Some(Payload::Authentication(auth)) = sent_payload(&requests[4], PayloadType::Authentication) else {
            panic!("no final AUTH")
        };
        assert_eq!(auth.auth_method, AuthMethod::SharedKeyMic);
        assert_eq!(auth.data, service.session.auth_i(&user_id.to_bytes()).unwrap().data);
    }

    #[tokio::test]
    async fn test_machine_certificate_still_needs_the_user_to_authenticate() {
        let (mut service, script, _key, _certificate) = machine_auth_service().await;

        script.push(ike_auth_response(
            &service,
            1,
            vec![
                Payload::IdentificationResponder(responder_id()),
                gateway_certificate(),
                Payload::Authentication(responder_signature(&service.session)),
            ],
        ));

        // the user's round answered as if the login were finished, with no EAP
        script.push(ike_auth_response(&service, 2, final_payloads(&service)));

        let err = service
            .authenticate(machine_auth_request())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("user has not authenticated"), "{err}");
    }

    /// A certificate without `hybrid_auth` is the *user's*, and replaces the
    /// credentials: IDi is its subject, AUTH is signed by it, and the gateway
    /// has nothing to ask — one IKE_AUTH exchange and the SA is up.
    #[tokio::test]
    async fn test_user_certificate_replaces_the_eap_loop() {
        let (identity, key, certificate) = machine_identity();
        let Identity::Pkcs12 { data, password, .. } = identity else {
            unreachable!()
        };

        let (mut service, script) = new_service_for(
            Identity::Pkcs12 {
                data,
                password,
                hybrid_auth: false,
            },
            |spi| vec![sa_init_response(spi, DhGroup::Modp1024, false)],
        );

        service.init_ike_sa(LOCAL, GATEWAY).await.unwrap();
        service
            .session
            .set_sa_init_octets(false, Bytes::from_static(b"IKE_SA_INIT request octets"));
        service
            .session
            .set_sa_init_octets(true, Bytes::from_static(b"IKE_SA_INIT response octets"));

        // with no EAP, the first response is also the final one, so its AUTH is the signature
        let mut payloads = vec![
            Payload::IdentificationResponder(responder_id()),
            gateway_certificate(),
            Payload::Authentication(responder_signature(&service.session)),
        ];
        payloads.extend(
            final_payloads(&service)
                .into_iter()
                .filter(|p| !matches!(p, Payload::Authentication(_))),
        );

        script.push(ike_auth_response(&service, 1, payloads));

        let step = service.authenticate(auth_request()).await.unwrap();
        let Ikev2Step::Done(result) = step else {
            panic!("expected the exchange to finish, got {step:?}");
        };
        assert_eq!(result.office_mode.unwrap().ip_address, OFFICE_IP);
        assert_eq!(service.session.esp_out().spi, ESP_SPI_R);

        let requests = script.requests();
        assert_eq!(requests.len(), 2, "IKE_SA_INIT and one IKE_AUTH");

        let first = &requests[1];

        // the certificate is the identity here, unlike the machine case
        let Some(Payload::IdentificationInitiator(id_i)) = sent_payload(first, PayloadType::IdentificationInitiator)
        else {
            panic!("no IDi")
        };
        assert_eq!(id_i.id_type, IdentificationType::DerAsn1Dn);
        assert_eq!(
            id_i.data,
            X509::from_der(&certificate).unwrap().subject_name().to_der().unwrap()
        );

        let Some(Payload::Authentication(auth)) = sent_payload(first, PayloadType::Authentication) else {
            panic!("no AUTH")
        };
        assert_eq!(auth.auth_method, AuthMethod::RsaDigitalSignature);

        let octets = service.session.signed_octets_i(&id_i.to_bytes()).unwrap();
        let mut verifier = Verifier::new(MessageDigest::sha1(), &key).unwrap();
        verifier.update(&octets).unwrap();
        assert!(verifier.verify(&auth.data).unwrap());
    }

    /// Without a certificate the request is unchanged, and a gateway that
    /// still skips EAP is an error rather than a silent success.
    #[tokio::test]
    async fn test_a_password_login_without_eap_is_rejected() {
        let (mut service, script) = authenticated_service().await;

        script.push(ike_auth_response(
            &service,
            1,
            vec![
                Payload::IdentificationResponder(responder_id()),
                gateway_certificate(),
                Payload::Authentication(responder_signature(&service.session)),
            ],
        ));

        let err = service.authenticate(auth_request()).await.unwrap_err().to_string();
        assert!(err.contains("user has not authenticated"), "{err}");
    }

    #[tokio::test]
    async fn test_auth_needs_the_sa_to_be_keyed_and_a_pending_challenge() {
        let (mut service, _script) = new_service(|_| vec![]);

        let err = service.authenticate(auth_request()).await.unwrap_err().to_string();
        assert!(err.contains("IKE_AUTH before IKE_SA_INIT"), "{err}");

        let (mut service, _script) = authenticated_service().await;
        let err = service
            .answer_challenge(Bytes::from_static(b"answer"))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("No outstanding challenge"), "{err}");
    }
    /// Drives a full password login so the child SA is keyed and the service is
    /// sitting where a rekey would find it.
    async fn service_with_child_sa() -> (Ikev2Service, Script) {
        let (mut service, script) = authenticated_service().await;
        establish_child_sa(&mut service, &script).await;
        (service, script)
    }

    /// A [`service_with_child_sa`] over a [`LossyTransport`] that loses the `losses` responses following
    /// the last IKE_AUTH's.
    async fn lossy_service_with_child_sa(losses: usize) -> (Ikev2Service, Script, Arc<Mutex<usize>>) {
        let (mut service, script, retransmissions) = lossy_authenticated_service(3, losses).await;
        establish_child_sa(&mut service, &script).await;
        (service, script, retransmissions)
    }

    /// Runs IKE_AUTH to completion with one EAP-GTC round.
    async fn establish_child_sa(service: &mut Ikev2Service, script: &Script) {
        script.push(ike_auth_response(
            service,
            1,
            vec![
                Payload::IdentificationResponder(responder_id()),
                gateway_certificate(),
                Payload::Authentication(responder_signature(&service.session)),
                eap(
                    EapCode::Request,
                    Some(EapType::GenericTokenCard),
                    b"Enter your password",
                ),
            ],
        ));
        script.push(ike_auth_response(service, 2, vec![eap(EapCode::Success, None, b"")]));
        script.push(ike_auth_response(service, 3, final_payloads(service)));

        service.authenticate(auth_request()).await.unwrap();
        service.answer_challenge(Bytes::from_static(b"secret")).await.unwrap();
    }

    fn child_sa_payloads() -> Vec<Payload> {
        vec![
            esp_proposal(0x1234_5678),
            Payload::Nonce(BasicPayload::new(Bytes::from_static(&[0x5a; 32]))),
            Payload::TrafficSelectorInitiator(TrafficSelectorPayload {
                selectors: vec![TrafficSelector::any_ipv4()],
            }),
            Payload::TrafficSelectorResponder(TrafficSelectorPayload {
                selectors: vec![TrafficSelector::any_ipv4()],
            }),
        ]
    }

    #[tokio::test(start_paused = true)]
    async fn test_create_child_sa_retransmits_until_answered() {
        let (mut service, script, retransmissions) = lossy_service_with_child_sa(2).await;
        let requests = script.requests().len();
        let started = Instant::now();

        script.push(child_sa_response(
            &service,
            ExchangeType::CreateChildSa,
            4,
            child_sa_payloads(),
        ));

        service.create_child_sa().await.unwrap();

        assert_eq!(script.requests().len(), requests + 1);
        assert_eq!(*retransmissions.lock().unwrap(), 2);
        assert_eq!(started.elapsed(), Duration::from_secs(3));
    }

    #[tokio::test(start_paused = true)]
    async fn test_create_child_sa_times_out_when_nothing_comes_back() {
        let (mut service, _, retransmissions) = lossy_service_with_child_sa(usize::MAX).await;
        let started = Instant::now();

        let error = service.create_child_sa().await.unwrap_err();

        assert!(error.kind() == ErrorKind::Timeout);
        assert_eq!(*retransmissions.lock().unwrap(), 3);
        assert_eq!(started.elapsed(), DEFAULT_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn test_informational_retransmits_until_answered() {
        let (mut service, script, retransmissions) = lossy_service_with_child_sa(1).await;
        let started = Instant::now();

        script.push(child_sa_response(&service, ExchangeType::Informational, 4, Vec::new()));

        service.delete_ike_sa().await.unwrap();

        assert_eq!(
            script.requests().last().unwrap().exchange_type,
            ExchangeType::Informational
        );
        assert_eq!(*retransmissions.lock().unwrap(), 1);
        assert_eq!(started.elapsed(), Duration::from_secs(1));
    }

    fn child_sa_response(
        service: &Ikev2Service,
        exchange_type: ExchangeType,
        message_id: u32,
        payloads: Vec<Payload>,
    ) -> Ikev2Message {
        Ikev2Message {
            initiator_spi: service.session.initiator_spi(),
            responder_spi: service.session.responder_spi(),
            version: IKEV2_VERSION,
            exchange_type,
            flags: Flags::RESPONSE,
            message_id,
            payloads,
        }
    }

    fn esp_proposal(spi: u32) -> Payload {
        Payload::SecurityAssociation(SecurityAssociationPayload {
            proposals: vec![Proposal {
                proposal_num: 1,
                protocol_id: ProtocolId::Esp,
                spi: Bytes::copy_from_slice(&spi.to_be_bytes()),
                transforms: vec![
                    Transform::encryption(EncryptionAlgorithm::AesCbc, Some(32)),
                    Transform::integrity(IntegrityAlgorithm::HmacSha256_128),
                    Transform::esn(ExtendedSequenceNumbers::None),
                ],
            }],
        })
    }

    fn selectors() -> Vec<Payload> {
        vec![
            Payload::TrafficSelectorInitiator(TrafficSelectorPayload {
                selectors: vec![TrafficSelector::any_ipv4()],
            }),
            Payload::TrafficSelectorResponder(TrafficSelectorPayload {
                selectors: vec![TrafficSelector::any_ipv4()],
            }),
        ]
    }

    /// Rekeying replaces both directions' keys and SPIs, names the SA it is
    /// replacing, and deletes it afterwards.
    #[tokio::test]
    async fn test_rekey_child_sa_replaces_the_keys_and_deletes_the_old_sa() {
        let (mut service, script) = service_with_child_sa().await;

        let before = (service.session.esp_in(), service.session.esp_out());

        let peer_spi: u32 = 0x1234_5678;
        let mut payloads = vec![
            esp_proposal(peer_spi),
            Payload::Nonce(BasicPayload::new(Bytes::from_static(&[0x5a; 32]))),
        ];
        payloads.extend(selectors());

        script.push(child_sa_response(&service, ExchangeType::CreateChildSa, 4, payloads));
        // the DELETE that follows is answered with an empty INFORMATIONAL
        script.push(child_sa_response(&service, ExchangeType::Informational, 5, Vec::new()));

        service.rekey_child_sa().await.unwrap();

        let after = (service.session.esp_in(), service.session.esp_out());

        assert_ne!(before.0.sk_e, after.0.sk_e, "inbound key");
        assert_ne!(before.1.sk_e, after.1.sk_e, "outbound key");
        assert_ne!(before.0.spi, after.0.spi, "inbound SPI");
        assert_eq!(after.1.spi, peer_spi, "we send to the SPI the peer chose");
        // the two directions must not share material
        assert_ne!(after.0.sk_e, after.1.sk_e);

        let requests = script.requests();
        let rekey = &requests[requests.len() - 2];
        assert_eq!(rekey.exchange_type, ExchangeType::CreateChildSa);

        let notify = rekey.find_notify(NotifyType::RekeySa).expect("no REKEY_SA");
        assert_eq!(notify.protocol_id, ProtocolId::Esp);
        assert_eq!(notify.spi, Bytes::copy_from_slice(&before.0.spi.to_be_bytes()));

        let delete = requests.last().unwrap();
        assert_eq!(delete.exchange_type, ExchangeType::Informational);
        let Some(Payload::Delete(delete)) = delete.payloads.first() else {
            panic!("no DELETE")
        };
        assert_eq!(delete.protocol_id, ProtocolId::Esp);
        assert_eq!(delete.spis, vec![Bytes::copy_from_slice(&before.0.spi.to_be_bytes())]);
    }

    /// A gateway that dropped the child SA while we were asleep answers the rekey
    /// with CHILD_SA_NOT_FOUND; a fresh child SA on the next Message ID replaces it.
    #[tokio::test]
    async fn test_rekey_of_a_forgotten_child_sa_creates_a_new_one() {
        let (mut service, script) = service_with_child_sa().await;

        let before = service.session.esp_in();

        script.push(child_sa_response(
            &service,
            ExchangeType::CreateChildSa,
            4,
            vec![Payload::Notify(NotifyPayload {
                protocol_id: ProtocolId::None,
                spi: Bytes::new(),
                notify_type: NotifyType::ChildSaNotFound,
                data: Bytes::new(),
            })],
        ));

        let peer_spi: u32 = 0x1234_5678;
        let mut payloads = vec![
            esp_proposal(peer_spi),
            Payload::Nonce(BasicPayload::new(Bytes::from_static(&[0x5a; 32]))),
        ];
        payloads.extend(selectors());
        script.push(child_sa_response(&service, ExchangeType::CreateChildSa, 5, payloads));

        service.rekey_child_sa().await.unwrap();

        assert_ne!(service.session.esp_in().spi, before.spi);
        assert_eq!(service.session.esp_out().spi, peer_spi);

        let requests = script.requests();
        let [.., rekey, create] = requests.as_slice() else {
            panic!("expected two requests")
        };
        assert_eq!(rekey.message_id, 4);
        assert!(rekey.find_notify(NotifyType::RekeySa).is_some());
        assert_eq!(create.exchange_type, ExchangeType::CreateChildSa);
        assert_eq!(create.message_id, 5);
        assert!(
            create.find_notify(NotifyType::RekeySa).is_none(),
            "nothing left to replace"
        );
    }

    /// A resumed IKE SA replaces the child SA the saved session left on the gateway, rather than adding one
    /// beside it.
    #[tokio::test]
    async fn test_rekey_after_resume_replaces_the_saved_child_sa() {
        let (mut service, _script) = service_with_child_sa().await;
        let saved_spi = Bytes::copy_from_slice(&service.session.esp_in().spi.to_be_bytes());
        let office_mode = OfficeMode {
            ccc_session: "937f6864e385550cb8c53b4fcb95e551".to_owned(),
            username: String::new(),
            ip_address: Ipv4Addr::new(172, 16, 10, 5),
            netmask: Ipv4Addr::new(255, 255, 255, 0),
            dns: Vec::new(),
            domains: Vec::new(),
        };
        let data = service.save_session(Some(&office_mode)).unwrap();

        let (mut restored, script) = new_service(|_| Vec::new());
        restored.load_session(&data).unwrap();
        let message_id = restored.message_id();

        let mut payloads = vec![
            esp_proposal(0x1234_5678),
            Payload::Nonce(BasicPayload::new(Bytes::from_static(&[0x5a; 32]))),
        ];
        payloads.extend(selectors());
        script.push(child_sa_response(
            &restored,
            ExchangeType::CreateChildSa,
            message_id,
            payloads,
        ));
        script.push(child_sa_response(
            &restored,
            ExchangeType::Informational,
            message_id + 1,
            Vec::new(),
        ));

        restored.rekey_child_sa().await.unwrap();

        assert_eq!(restored.session.esp_out().spi, 0x1234_5678);
        assert!(!restored.session.esp_in().sk_e.is_empty());

        let requests = script.requests();
        let [.., rekey, delete] = requests.as_slice() else {
            panic!("expected two requests")
        };
        assert_eq!(rekey.find_notify(NotifyType::RekeySa).unwrap().spi, saved_spi);
        let Some(Payload::Delete(delete)) = delete.payloads.first() else {
            panic!("no DELETE")
        };
        assert_eq!(delete.spis, vec![saved_spi]);
    }

    /// The selectors the gateway narrows a new child SA to reach the caller, as
    /// IKE_AUTH's do: a restored IKE SA has no other way to learn them.
    #[tokio::test]
    async fn test_create_child_sa_returns_the_narrowed_selectors() {
        let (mut service, script) = service_with_child_sa().await;

        let narrowed = TrafficSelector {
            start_address: Bytes::from_static(&[10, 0, 0, 0]),
            end_address: Bytes::from_static(&[10, 0, 255, 255]),
            ..TrafficSelector::any_ipv4()
        };

        script.push(child_sa_response(
            &service,
            ExchangeType::CreateChildSa,
            4,
            vec![
                esp_proposal(0x1234_5678),
                Payload::Nonce(BasicPayload::new(Bytes::from_static(&[0x5a; 32]))),
                Payload::TrafficSelectorInitiator(TrafficSelectorPayload {
                    selectors: vec![TrafficSelector::any_ipv4()],
                }),
                Payload::TrafficSelectorResponder(TrafficSelectorPayload {
                    selectors: vec![narrowed.clone()],
                }),
            ],
        ));

        let result = service.create_child_sa().await.unwrap();

        assert_eq!(result.ts_i, vec![TrafficSelector::any_ipv4()]);
        assert_eq!(result.ts_r, vec![narrowed]);
    }

    /// The gateway rekeys on its own schedule, and an unanswered request ends
    /// with it deleting the SA — so the responder half has to work too.
    #[tokio::test]
    async fn test_peer_initiated_rekey_is_answered_and_keyed() {
        let (mut service, script) = service_with_child_sa().await;

        let before = (service.session.esp_in(), service.session.esp_out());

        let peer_spi: u32 = 0x0bad_c0de;
        let mut payloads = vec![
            Payload::Notify(NotifyPayload {
                protocol_id: ProtocolId::Esp,
                spi: Bytes::copy_from_slice(&before.1.spi.to_be_bytes()),
                notify_type: NotifyType::RekeySa,
                data: Bytes::default(),
            }),
            esp_proposal(peer_spi),
            Payload::Nonce(BasicPayload::new(Bytes::from_static(&[0xa5; 32]))),
        ];
        payloads.extend(selectors());

        let request = Ikev2Message {
            initiator_spi: service.session.initiator_spi(),
            responder_spi: service.session.responder_spi(),
            version: IKEV2_VERSION,
            exchange_type: ExchangeType::CreateChildSa,
            flags: Flags::INITIATOR,
            message_id: 0,
            payloads,
        };

        let outcome = service.handle_request(&request).await.unwrap();
        assert_eq!(outcome, PeerRequest::ChildSaRekeyed);

        let after = (service.session.esp_in(), service.session.esp_out());
        assert_ne!(before.0.sk_e, after.0.sk_e);
        assert_ne!(after.0.sk_e, after.1.sk_e);
        assert_eq!(after.1.spi, peer_spi, "we send to the SPI the peer chose");

        let response = script.requests().last().unwrap().clone();
        assert_eq!(response.exchange_type, ExchangeType::CreateChildSa);
        assert!(response.is_response());
        assert_eq!(response.message_id, 0, "the peer's window, not ours");

        // the answer names our new inbound SPI
        let Some(Payload::SecurityAssociation(sa)) = response
            .payloads
            .iter()
            .find(|p| matches!(p, Payload::SecurityAssociation(_)))
        else {
            panic!("no SA in the response")
        };
        assert_eq!(sa.proposals[0].spi, Bytes::copy_from_slice(&after.0.spi.to_be_bytes()));
    }

    /// Our own Message ID counter belongs to our exchanges only.
    #[tokio::test]
    async fn test_answering_a_peer_request_leaves_our_message_id_alone() {
        let (mut service, _script) = service_with_child_sa().await;

        let before = service.message_id();

        let request = Ikev2Message {
            initiator_spi: service.session.initiator_spi(),
            responder_spi: service.session.responder_spi(),
            version: IKEV2_VERSION,
            exchange_type: ExchangeType::Informational,
            flags: Flags::INITIATOR,
            message_id: 0,
            payloads: vec![Ikev2Service::esp_delete(service.session.esp_out().spi)],
        };

        assert_eq!(service.handle_request(&request).await.unwrap(), PeerRequest::Deleted);
        assert_eq!(service.message_id(), before);
    }

    fn peer_request(
        initiator_spi: u64,
        responder_spi: u64,
        exchange_type: ExchangeType,
        message_id: u32,
        payloads: Vec<Payload>,
    ) -> Ikev2Message {
        Ikev2Message {
            initiator_spi,
            responder_spi,
            version: IKEV2_VERSION,
            exchange_type,
            flags: Flags::empty(),
            message_id,
            payloads,
        }
    }

    fn ike_rekey_request(
        service: &Ikev2Service,
        spi: u64,
        groups: &[DhGroup],
        key_exchange: KeyExchangePayload,
        nonce: Bytes,
    ) -> Ikev2Message {
        let mut transforms = vec![
            Transform::encryption(EncryptionAlgorithm::AesCbc, Some(32)),
            Transform::prf(PseudoRandomFunction::HmacSha256),
            Transform::integrity(IntegrityAlgorithm::HmacSha256_128),
        ];
        transforms.extend(groups.iter().copied().map(Transform::dh_group));

        peer_request(
            service.session.initiator_spi(),
            service.session.responder_spi(),
            ExchangeType::CreateChildSa,
            0,
            vec![
                Payload::SecurityAssociation(SecurityAssociationPayload {
                    proposals: vec![Proposal {
                        proposal_num: 1,
                        protocol_id: ProtocolId::Ike,
                        spi: Bytes::copy_from_slice(&spi.to_be_bytes()),
                        transforms,
                    }],
                }),
                Payload::Nonce(BasicPayload::new(nonce)),
                Payload::KeyExchange(key_exchange),
            ],
        )
    }

    fn gateway_crypto() -> Crypto {
        Crypto::with_parameters(DigestType::Sha256, CipherType::Aes256Cbc, GroupType::EcP256)
            .unwrap()
            .with_prf(DigestType::Sha256)
    }

    /// The gateway rekeys the IKE SA before it expires; answering it as a child SA rekey failed the tunnel
    /// with "No ESP proposal we can key".
    #[tokio::test]
    async fn test_peer_initiated_ike_sa_rekey_keys_a_new_sa() {
        let (mut service, script) = service_with_child_sa().await;

        let old_keys = service.session.session_keys();
        let old_crypto = service.session.crypto();
        let old_integrity = service.session.integrity();
        let (old_i, old_r) = (service.session.initiator_spi(), service.session.responder_spi());
        let esp_in = service.session.esp_in();

        let gateway = gateway_crypto();
        let peer_spi = 0x1122_3344_5566_7788u64;
        let nonce_i = Bytes::from_static(&[0x3c; 32]);

        let request = ike_rekey_request(
            &service,
            peer_spi,
            &[DhGroup::Ecp256],
            KeyExchangePayload {
                dh_group: DhGroup::Ecp256,
                data: gateway.public_key().unwrap(),
            },
            nonce_i.clone(),
        );

        assert_eq!(
            service.handle_request(&request).await.unwrap(),
            PeerRequest::IkeSaRekeyed
        );

        let response = script.requests().last().unwrap().clone();
        assert_eq!(response.exchange_type, ExchangeType::CreateChildSa);
        assert_eq!(
            response.flags,
            Flags::RESPONSE | Flags::INITIATOR,
            "we were the original initiator of the SA the exchange ran on"
        );
        assert_eq!((response.initiator_spi, response.responder_spi), (old_i, old_r));

        let Some(Payload::SecurityAssociation(sa)) = sent_payload(&response, PayloadType::SecurityAssociation) else {
            panic!("no SA in the response")
        };
        assert_eq!(sa.proposals.len(), 1);
        assert_eq!(sa.proposals[0].protocol_id, ProtocolId::Ike);
        assert_eq!(sa.proposals[0].transforms.len(), 4);

        let our_spi = u64::from_be_bytes(sa.proposals[0].spi.as_ref().try_into().unwrap());
        assert_eq!(service.session.initiator_spi(), peer_spi);
        assert_eq!(service.session.responder_spi(), our_spi);

        let Some(Payload::KeyExchange(ke)) = sent_payload(&response, PayloadType::KeyExchange) else {
            panic!("no KE in the response")
        };
        let Some(Payload::Nonce(nonce_r)) = sent_payload(&response, PayloadType::Nonce) else {
            panic!("no nonce in the response")
        };

        // the gateway's side of RFC 7296 §2.18
        let shared_secret = gateway.shared_secret(&ke.data).unwrap();
        let skeyseed = old_crypto
            .prf(
                &old_keys.sk_d,
                [shared_secret.as_ref(), nonce_i.as_ref(), nonce_r.data.as_ref()],
            )
            .unwrap();

        let mut seed = BytesMut::new();
        seed.put_slice(&nonce_i);
        seed.put_slice(&nonce_r.data);
        seed.put_u64(peer_spi);
        seed.put_u64(our_spi);

        let keymat = gateway.prf_plus(&skeyseed, &seed, 32 * 7).unwrap();
        let keys = service.session.session_keys();
        assert_eq!(keys.sk_d, keymat.slice(0..32));
        assert_eq!(keys.sk_ai, keymat.slice(32..64));
        assert_eq!(keys.sk_ar, keymat.slice(64..96));
        assert_eq!(keys.sk_ei, keymat.slice(96..128));
        assert_eq!(keys.sk_er, keymat.slice(128..160));

        assert_eq!(
            service.session.esp_in().spi,
            esp_in.spi,
            "the child SA moves over as it is"
        );
        assert_eq!(service.message_id(), 0);

        // the new SA's requests carry its SPIs, and no Initiator flag: the gateway started it
        script.push(child_sa_response(
            &service,
            ExchangeType::CreateChildSa,
            0,
            vec![
                esp_proposal(0x1234_5678),
                Payload::Nonce(BasicPayload::new(Bytes::from_static(&[0x5a; 32]))),
            ],
        ));
        service.create_child_sa().await.unwrap();

        let create = script.requests().last().unwrap().clone();
        assert_eq!((create.initiator_spi, create.responder_spi), (peer_spi, our_spi));
        assert_eq!(create.flags, Flags::empty());
        assert_eq!(create.message_id, 0);

        // the old SA's Delete still decodes, under the old keys
        let old_gateway_crypt = Ikev2Crypt::new(
            old_crypto,
            old_integrity,
            DirectionalKeys {
                sk_e: old_keys.sk_er.clone(),
                sk_a: old_keys.sk_ar.clone(),
            },
            DirectionalKeys {
                sk_e: old_keys.sk_ei.clone(),
                sk_a: old_keys.sk_ai.clone(),
            },
        )
        .unwrap();

        let delete = peer_request(
            old_i,
            old_r,
            ExchangeType::Informational,
            1,
            vec![Payload::Delete(DeletePayload {
                protocol_id: ProtocolId::Ike,
                spi_size: 0,
                spis: Vec::new(),
            })],
        );
        let encoded = Ikev2Codec::with_crypt(old_gateway_crypt).encode(&delete).unwrap();
        let decoded = service.session.new_codec().decode(&encoded).unwrap().unwrap();
        assert_eq!(decoded.payloads, delete.payloads);

        assert_eq!(service.handle_request(&decoded).await.unwrap(), PeerRequest::Other);

        let response = script.requests().last().unwrap().clone();
        assert_eq!((response.initiator_spi, response.responder_spi), (old_i, old_r));
        assert_eq!(response.flags, Flags::RESPONSE | Flags::INITIATOR);
        assert!(!service.session.is_previous_sa(old_i, old_r));
    }

    /// A KE payload for a group the proposal offers but we would not choose is sent back for another try.
    #[tokio::test]
    async fn test_ike_sa_rekey_asks_for_the_group_we_choose() {
        let (mut service, script) = service_with_child_sa().await;

        let spi = service.session.initiator_spi();
        let request = ike_rekey_request(
            &service,
            0x55aa,
            &[DhGroup::Modp2048],
            KeyExchangePayload {
                dh_group: DhGroup::Ecp256,
                data: gateway_crypto().public_key().unwrap(),
            },
            Bytes::from_static(&[0x3c; 32]),
        );

        assert_eq!(service.handle_request(&request).await.unwrap(), PeerRequest::Other);
        assert_eq!(service.session.initiator_spi(), spi);

        let response = script.requests().last().unwrap().clone();
        let notify = response
            .find_notify(NotifyType::InvalidKePayload)
            .expect("no INVALID_KE_PAYLOAD");
        assert_eq!(notify.data.as_ref(), &u16::from(DhGroup::Modp2048).to_be_bytes());
    }

    /// A child SA proposal we cannot key is refused, and the tunnel goes on.
    #[tokio::test]
    async fn test_unkeyable_child_sa_rekey_is_refused() {
        let (mut service, script) = service_with_child_sa().await;

        let esp_in = service.session.esp_in();

        let request = peer_request(
            service.session.initiator_spi(),
            service.session.responder_spi(),
            ExchangeType::CreateChildSa,
            0,
            vec![
                Payload::SecurityAssociation(SecurityAssociationPayload {
                    proposals: vec![Proposal {
                        proposal_num: 1,
                        protocol_id: ProtocolId::Esp,
                        spi: Bytes::from_static(&[1, 2, 3, 4, 5, 6, 7, 8]),
                        transforms: vec![Transform::encryption(EncryptionAlgorithm::AesCbc, Some(32))],
                    }],
                }),
                Payload::Nonce(BasicPayload::new(Bytes::from_static(&[0xa5; 32]))),
            ],
        );

        assert_eq!(service.handle_request(&request).await.unwrap(), PeerRequest::Other);
        assert_eq!(service.session.esp_in().spi, esp_in.spi);

        let response = script.requests().last().unwrap().clone();
        assert!(response.find_notify(NotifyType::NoProposalChosen).is_some());
    }

    /// An INFORMATIONAL request with an error notify is answered like any other, or the peer retransmits
    /// it until it gives up on the SA.
    #[tokio::test]
    async fn test_error_notify_request_is_answered() {
        let (mut service, script) = service_with_child_sa().await;

        let request = peer_request(
            service.session.initiator_spi(),
            service.session.responder_spi(),
            ExchangeType::Informational,
            0,
            vec![Payload::Notify(NotifyPayload {
                protocol_id: ProtocolId::Esp,
                spi: Bytes::from_static(&[1, 2, 3, 4]),
                notify_type: NotifyType::InvalidSpi,
                data: Bytes::default(),
            })],
        );

        assert!(request.check_informational().is_ok());
        assert_eq!(service.handle_request(&request).await.unwrap(), PeerRequest::Other);

        let response = script.requests().last().unwrap().clone();
        assert!(response.is_response());
        assert_eq!(response.message_id, 0);
        assert!(response.payloads.is_empty());
    }

    /// After the peer rekeys the child SA it deletes the old one; that is not the end of the tunnel.
    #[tokio::test]
    async fn test_delete_of_a_replaced_child_sa_keeps_the_tunnel() {
        let (mut service, script) = service_with_child_sa().await;

        let old_out = service.session.esp_out().spi;
        let old_in = service.session.esp_in().spi;

        let mut payloads = vec![
            Payload::Notify(NotifyPayload {
                protocol_id: ProtocolId::Esp,
                spi: Bytes::copy_from_slice(&old_out.to_be_bytes()),
                notify_type: NotifyType::RekeySa,
                data: Bytes::default(),
            }),
            esp_proposal(0x0bad_c0de),
            Payload::Nonce(BasicPayload::new(Bytes::from_static(&[0xa5; 32]))),
        ];
        payloads.extend(selectors());

        let (spi_i, spi_r) = (service.session.initiator_spi(), service.session.responder_spi());

        let rekey = peer_request(spi_i, spi_r, ExchangeType::CreateChildSa, 0, payloads);
        assert_eq!(
            service.handle_request(&rekey).await.unwrap(),
            PeerRequest::ChildSaRekeyed
        );

        let delete = peer_request(
            spi_i,
            spi_r,
            ExchangeType::Informational,
            1,
            vec![Ikev2Service::esp_delete(old_out)],
        );
        assert_eq!(service.handle_request(&delete).await.unwrap(), PeerRequest::Other);

        let response = script.requests().last().unwrap().clone();
        assert_eq!(response.payloads, vec![Ikev2Service::esp_delete(old_in)]);

        let stale = peer_request(
            spi_i,
            spi_r,
            ExchangeType::Informational,
            2,
            vec![Ikev2Service::esp_delete(0x0102_0304)],
        );
        assert_eq!(service.handle_request(&stale).await.unwrap(), PeerRequest::Other);
    }

    /// The lease is requested in IKE_AUTH and answered in the CFG_REPLY; the
    /// gateway's own trace shows 15 minutes, far short of the IKE SA's 8 hours.
    #[tokio::test]
    async fn test_address_expiry_is_read_from_the_config_reply() {
        let (mut service, script) = authenticated_service().await;

        let mut payloads = final_payloads(&service);
        let Some(Payload::Configuration(config)) = payloads.iter_mut().find(|p| matches!(p, Payload::Configuration(_)))
        else {
            panic!("no CFG_REPLY in the fixture")
        };
        config.attributes.push(ConfigurationAttribute {
            attribute_type: ConfigurationAttributeType::InternalAddressExpiry,
            data: Bytes::copy_from_slice(&900u32.to_be_bytes()),
        });

        script.push(ike_auth_response(
            &service,
            1,
            vec![
                Payload::IdentificationResponder(responder_id()),
                gateway_certificate(),
                Payload::Authentication(responder_signature(&service.session)),
                eap(EapCode::Request, Some(EapType::GenericTokenCard), b"Password:"),
            ],
        ));
        script.push(ike_auth_response(&service, 2, vec![eap(EapCode::Success, None, b"")]));
        script.push(ike_auth_response(&service, 3, payloads));

        service.authenticate(auth_request()).await.unwrap();
        let Ikev2Step::Done(result) = service.answer_challenge(Bytes::from_static(b"secret")).await.unwrap() else {
            panic!("expected the login to finish")
        };

        assert_eq!(result.address_expiry, Some(Duration::from_secs(900)));
    }

    /// The gateway trace shows renewal as a CFG_REQUEST naming the address we
    /// already hold, carried in an INFORMATIONAL, answered with the same
    /// address and a fresh expiry — and without the session cookie the login
    /// request asks for.
    #[tokio::test]
    async fn test_office_mode_lease_is_renewed_in_an_informational() {
        let (mut service, script) = service_with_child_sa().await;

        let address = Ipv4Addr::new(172, 16, 10, 5);

        script.push(child_sa_response(
            &service,
            ExchangeType::Informational,
            4,
            vec![Payload::Configuration(ConfigurationPayload {
                cfg_type: ConfigurationType::Reply,
                attributes: vec![
                    ConfigurationAttribute {
                        attribute_type: ConfigurationAttributeType::InternalIp4Address,
                        data: Bytes::copy_from_slice(&address.octets()),
                    },
                    ConfigurationAttribute {
                        attribute_type: ConfigurationAttributeType::InternalIp4Netmask,
                        data: Bytes::from_static(&[255, 255, 255, 0]),
                    },
                    ConfigurationAttribute {
                        attribute_type: ConfigurationAttributeType::InternalAddressExpiry,
                        data: Bytes::copy_from_slice(&900u32.to_be_bytes()),
                    },
                ],
            })],
        ));

        let lease = service.renew_office_mode(address).await.unwrap();

        assert_eq!(lease.address, address);
        assert_eq!(lease.netmask, Some(Ipv4Addr::new(255, 255, 255, 0)));
        assert_eq!(lease.expiry, Some(Duration::from_secs(900)));

        let request = script.requests().last().unwrap().clone();
        assert_eq!(request.exchange_type, ExchangeType::Informational);

        let Some(Payload::Configuration(config)) = request.payloads.first() else {
            panic!("no CFG_REQUEST")
        };
        assert_eq!(config.cfg_type, ConfigurationType::Request);
        assert_eq!(request.payloads.len(), 1, "the renewal carries nothing else");

        // the address is named, the rest asked for, and the session cookie left
        // out — exactly the attribute list the captured client sends
        assert_eq!(
            config.attributes.iter().map(|a| a.attribute_type).collect::<Vec<_>>(),
            vec![
                ConfigurationAttributeType::InternalIp4Address,
                ConfigurationAttributeType::InternalIp4Netmask,
                ConfigurationAttributeType::InternalIp4Dns,
                ConfigurationAttributeType::InternalIp4Nbns,
                ConfigurationAttributeType::InternalAddressExpiry,
                ConfigurationAttributeType::CccDomainName,
            ]
        );
        assert_eq!(config.attributes[0].data, Bytes::copy_from_slice(&address.octets()));
    }

    /// A saved session has to carry the Message ID as well as the keys: a
    /// restored SA continues the peer's window rather than replaying it.
    #[tokio::test]
    async fn test_session_round_trips_through_save_and_load() {
        let (mut service, _script) = service_with_child_sa().await;

        let office_mode = OfficeMode {
            ccc_session: "937f6864e385550cb8c53b4fcb95e551".to_owned(),
            username: "testuser".to_owned(),
            ip_address: Ipv4Addr::new(172, 16, 10, 5),
            netmask: Ipv4Addr::new(255, 255, 255, 0),
            dns: vec![Ipv4Addr::new(10, 0, 0, 1)],
            domains: vec!["example.com".to_owned()],
        };

        let message_id = service.message_id();
        assert!(message_id > 0, "the login used some");

        let data = service.save_session(Some(&office_mode)).unwrap();

        // a fresh service, as a reconnect would build
        let (mut restored, _script) = new_service(|_| Vec::new());
        let loaded = restored.load_session(&data).unwrap().unwrap();

        assert_eq!(restored.message_id(), message_id);
        assert_eq!(loaded.ccc_session, office_mode.ccc_session);
        assert_eq!(loaded.username, office_mode.username);
        assert_eq!(loaded.ip_address, office_mode.ip_address);
        assert_eq!(loaded.dns, office_mode.dns);
        assert_eq!(loaded.domains, office_mode.domains);

        // the IKE SA is usable again, and names the child SA to rekey, without its keys
        assert!(restored.session.is_keyed());
        assert_eq!(restored.session.esp_in().spi, service.session.esp_in().spi);
        assert!(restored.session.esp_in().sk_e.is_empty());
    }

    #[tokio::test]
    async fn test_a_peer_response_is_not_a_request() {
        let (mut service, _script) = service_with_child_sa().await;

        let response = child_sa_response(&service, ExchangeType::Informational, 0, Vec::new());
        let err = service.handle_request(&response).await.unwrap_err().to_string();
        assert!(err.contains("Not a peer request"), "{err}");
    }

    /// The payloads of a request as `type: body` in hex, with what differs from run to run blanked: SPIs are
    /// zeroed; keys, nonces, address hashes, certificates and signatures are emptied.
    fn pinned(message: &Ikev2Message) -> Vec<String> {
        message
            .payloads
            .iter()
            .cloned()
            .map(|mut payload| {
                match &mut payload {
                    Payload::SecurityAssociation(sa) => {
                        for proposal in &mut sa.proposals {
                            proposal.spi = Bytes::from(vec![0; proposal.spi.len()]);
                        }
                    }
                    Payload::KeyExchange(ke) => ke.data.clear(),
                    Payload::Nonce(nonce) => nonce.data.clear(),
                    Payload::Certificate(certificate) => certificate.data.clear(),
                    Payload::Authentication(auth) => auth.data.clear(),
                    Payload::Notify(notify) => {
                        notify.spi = Bytes::from(vec![0; notify.spi.len()]);
                        if matches!(
                            notify.notify_type,
                            NotifyType::NatDetectionSourceIp | NotifyType::NatDetectionDestinationIp
                        ) {
                            notify.data.clear();
                        }
                    }
                    _ => {}
                }
                format!("{:?}: {}", payload.as_payload_type(), hex::encode(payload.to_bytes()))
            })
            .collect()
    }

    const PINNED_IKE_SA: &str = "SecurityAssociation: \
         00000090010100100300000c0100000c800e01000300000c0100000c800e0080030000080100000303000008\
         02000007030000080200000603000008020000050300000802000002030000080300000e030000080300000d\
         030000080300000c030000080300000203000008040000020300000804000015030000080400001403000008\
         04000013000000080400000e";
    const PINNED_IKE_SA_GROUP_14: &str = "SecurityAssociation: \
         00000090010100100300000c0100000c800e01000300000c0100000c800e0080030000080100000303000008\
         02000007030000080200000603000008020000050300000802000002030000080300000e030000080300000d\
         030000080300000c0300000803000002030000080400000e0300000804000015030000080400001403000008\
         040000130000000804000002";
    const PINNED_ESP_SA: &str = "SecurityAssociation: \
         0200004c01030406000000000300000c01000014800e01000300000c01000014800e00800300000c01000013\
         800e01000300000c01000013800e0080030000080300000000000008050000000000005c0203040900000000\
         0300000c0100000c800e01000300000c0100000c800e00800300000801000003030000080300000e03000008\
         0300000d030000080300000c030000080300000203000008030000010000000805000000";
    const PINNED_TS_I: &str = "TrafficSelectorInitiator: 01000000070000100000ffff00000000ffffffff";
    const PINNED_TS_R: &str = "TrafficSelectorResponder: 01000000070000100000ffff00000000ffffffff";

    /// What every first IKE_AUTH request carries after the identity and its proof.
    const PINNED_AUTH_TAIL: [&str; 9] = [
        "Configuration: 0100000000010000000200000003000000040000000500004003000040450000",
        PINNED_ESP_SA,
        PINNED_TS_I,
        PINNED_TS_R,
        "Notify: 00004000",
        "Notify: 0000400a",
        "Notify: 0000400b",
        "Notify: 0000a714280a093a636c69656e7454797065202854524143290a29",
        "Notify: 00004014",
    ];

    fn pinned_auth(head: &[&'static str], extra: &[&'static str]) -> Vec<&'static str> {
        [head, &PINNED_AUTH_TAIL, extra].concat()
    }

    // The `test_check_point_*` tests hold the bytes Check Point gateways are known to accept, recorded before
    // the offer became configurable: a failure here is a wire change, not a stale expectation.

    #[tokio::test]
    async fn test_check_point_sa_init_is_pinned() {
        let session = Ikev2Session::new(Identity::None, SessionType::Initiator).unwrap();
        assert_eq!(session.dh_group(), GroupType::Oakley2);

        let (mut service, script) =
            new_service(|spi| vec![invalid_ke(spi, 14), sa_init_response(spi, DhGroup::Modp2048, false)]);
        service.init_ike_sa(LOCAL, GATEWAY).await.unwrap();

        let expected = |sa, ke| {
            [
                sa,
                ke,
                "Nonce: ",
                "Notify: 00004004",
                "Notify: 00004005",
                "Notify: 0000402e",
                "VendorId: defb99e69a9f1f6e06f15006b1f166ae",
                "Notify: 0000a71d",
            ]
        };

        let requests = script.requests();
        assert_eq!(pinned(&requests[0]), expected(PINNED_IKE_SA, "KeyExchange: 00020000"));
        assert_eq!(
            pinned(&requests[1]),
            expected(PINNED_IKE_SA_GROUP_14, "KeyExchange: 000e0000")
        );
    }

    #[tokio::test]
    async fn test_check_point_password_auth_is_pinned() {
        let (mut service, script) = authenticated_service().await;
        service.authenticate(auth_request()).await.unwrap_err();
        assert_eq!(
            pinned(&script.requests()[1]),
            pinned_auth(&["IdentificationInitiator: 0b000000746573747573657200"], &[])
        );

        // without a user name, the client identifies itself by its address
        let (mut service, script) = authenticated_service().await;
        let request = Ikev2AuthRequest {
            username: String::new(),
            ..auth_request()
        };
        service.authenticate(request).await.unwrap_err();
        assert_eq!(
            pinned(&script.requests()[1]),
            pinned_auth(&["IdentificationInitiator: 010000000a000002"], &[])
        );
    }

    #[tokio::test]
    async fn test_check_point_machine_auth_is_pinned() {
        let (mut service, script, _key, _certificate) = machine_auth_service().await;
        service.authenticate(machine_auth_request()).await.unwrap_err();
        assert_eq!(
            pinned(&script.requests()[1]),
            pinned_auth(
                &[
                    "IdentificationInitiator: 0b000000574f524b53544154494f4e24",
                    "Certificate: 04",
                    "CertificateRequest: 04",
                    "Authentication: 01000000",
                ],
                &["Notify: 0000a71d", "Notify: 00004015"],
            )
        );
    }

    /// A service keyed for IKE_AUTH with the user's own certificate.
    async fn user_certificate_service() -> (Ikev2Service, Script) {
        let (Identity::Pkcs12 { data, password, .. }, _, _) = machine_identity() else {
            unreachable!()
        };
        let identity = Identity::Pkcs12 {
            data,
            password,
            hybrid_auth: false,
        };

        let (mut service, script) =
            new_service_for(identity, |spi| vec![sa_init_response(spi, DhGroup::Modp1024, false)]);
        service.init_ike_sa(LOCAL, GATEWAY).await.unwrap();
        service
            .session
            .set_sa_init_octets(false, Bytes::from_static(b"IKE_SA_INIT request octets"));
        service
            .session
            .set_sa_init_octets(true, Bytes::from_static(b"IKE_SA_INIT response octets"));

        (service, script)
    }

    #[tokio::test]
    async fn test_check_point_user_certificate_auth_is_pinned() {
        let (mut service, script) = user_certificate_service().await;
        service.authenticate(auth_request()).await.unwrap_err();
        assert_eq!(
            pinned(&script.requests()[1]),
            pinned_auth(
                &[
                    "IdentificationInitiator: \
                     0900000030223120301e06035504030c17776f726b73746174696f6e2e6578616d706c652e636f6d",
                    "Certificate: 04",
                    "Authentication: 01000000",
                ],
                &[],
            )
        );
    }

    #[tokio::test]
    async fn test_check_point_established_exchanges_are_pinned() {
        let (mut service, script) = service_with_child_sa().await;

        script.push(child_sa_response(
            &service,
            ExchangeType::CreateChildSa,
            4,
            child_sa_payloads(),
        ));
        script.push(child_sa_response(&service, ExchangeType::Informational, 5, vec![]));
        service.rekey_child_sa().await.unwrap();
        assert_eq!(
            pinned(&script.requests()[4]),
            [
                "Notify: 0304400900000000",
                PINNED_ESP_SA,
                "Nonce: ",
                PINNED_TS_I,
                PINNED_TS_R
            ]
        );

        service.renew_office_mode(OFFICE_IP).await.unwrap_err();
        assert_eq!(
            pinned(script.requests().last().unwrap()),
            ["Configuration: 0100000000010004ac100a020002000000030000000400000005000040030000"]
        );

        let mut payloads = vec![Payload::Notify(NotifyPayload {
            protocol_id: ProtocolId::Esp,
            spi: Bytes::copy_from_slice(&service.session.esp_out().spi.to_be_bytes()),
            notify_type: NotifyType::RekeySa,
            data: Bytes::default(),
        })];
        payloads.extend(child_sa_payloads());
        let request = peer_request(
            service.session.initiator_spi(),
            service.session.responder_spi(),
            ExchangeType::CreateChildSa,
            0,
            payloads,
        );
        service.handle_request(&request).await.unwrap();
        assert_eq!(
            pinned(script.requests().last().unwrap()),
            [
                "SecurityAssociation: \
                 0000002801030403000000000300000c0100000c800e0100030000080300000c0000000805000000",
                "Nonce: ",
                PINNED_TS_I,
                PINNED_TS_R,
            ]
        );
    }

    /// A config with nothing of Check Point in it, and nothing left at a value the profile shares.
    fn standard_config() -> Ikev2Config {
        let subnet = |net| TrafficSelector::ipv4_range(Ipv4Addr::new(10, net, 0, 0), Ipv4Addr::new(10, net, 255, 255));

        Ikev2Config {
            dh_groups: vec![DhGroup::Ecp256, DhGroup::Modp2048],
            id_i: Some(IdentificationPayload::fqdn("client.example.com")),
            id_r: Some(IdentificationPayload::fqdn("gw.example.com")),
            ts_i: vec![subnet(1)],
            ts_r: vec![subnet(2)],
            ..Ikev2Config::default()
        }
    }

    /// Takes a Modp1024 session through IKE_SA_INIT with [`standard_config`].
    async fn standard_service(identity: Identity) -> (Ikev2Service, Script) {
        let (mut service, script) =
            new_service_for(identity, |spi| vec![sa_init_response(spi, DhGroup::Ecp256, false)]);
        service.config = standard_config();
        service.init_ike_sa(LOCAL, GATEWAY).await.unwrap();
        service
            .session
            .set_sa_init_octets(false, Bytes::from_static(b"request"));
        service
            .session
            .set_sa_init_octets(true, Bytes::from_static(b"response"));
        (service, script)
    }

    #[tokio::test]
    async fn test_standard_config_sends_no_check_point_payloads() {
        let (mut service, script) = standard_service(Identity::None).await;
        service.authenticate(auth_request()).await.unwrap_err();

        let requests = script.requests();

        let (init, auth) = (&requests[0], &requests[1]);
        assert!(sent_payload(init, PayloadType::VendorId).is_none());
        for request in [init, auth] {
            assert!(
                request
                    .notifies()
                    .all(|n| !matches!(n.notify_type, NotifyType::CpRaUsingMachineAuth | NotifyType::CccAuth))
            );
        }

        // the session was created for Modp1024, which this config does not allow
        let Some(Payload::KeyExchange(ke)) = sent_payload(init, PayloadType::KeyExchange) else {
            panic!("no KE payload")
        };
        assert_eq!(ke.dh_group, DhGroup::Ecp256);
        let Some(Payload::SecurityAssociation(sa)) = sent_payload(init, PayloadType::SecurityAssociation) else {
            panic!("no SA payload")
        };
        let groups = sa.proposals[0].transforms.iter().filter_map(Transform::as_dh_group);
        assert_eq!(groups.collect::<Vec<_>>(), [DhGroup::Ecp256, DhGroup::Modp2048]);

        let config = standard_config();
        assert_eq!(
            auth.payloads[0],
            Payload::IdentificationInitiator(config.id_i.clone().unwrap())
        );
        assert_eq!(auth.payloads[1].as_payload_type(), PayloadType::CertificateRequest);
        assert_eq!(
            auth.payloads[2],
            Payload::IdentificationResponder(config.id_r.clone().unwrap())
        );
        assert_eq!(Ikev2Service::traffic_selectors_of(auth, true), Some(config.ts_i));
        assert_eq!(Ikev2Service::traffic_selectors_of(auth, false), Some(config.ts_r));
    }

    #[tokio::test]
    async fn test_responder_identity_goes_before_the_signature() {
        let (identity, _, _) = machine_identity();
        let (mut service, script) = standard_service(identity).await;
        service.authenticate(machine_auth_request()).await.unwrap_err();

        let types = script.requests()[1]
            .payloads
            .iter()
            .map(Payload::as_payload_type)
            .take(5)
            .collect::<Vec<_>>();
        assert_eq!(
            types,
            [
                PayloadType::IdentificationInitiator,
                PayloadType::Certificate,
                PayloadType::CertificateRequest,
                PayloadType::IdentificationResponder,
                PayloadType::Authentication,
            ]
        );
    }

    #[test]
    fn test_user_name_is_nul_terminated_for_check_point_only() {
        let (mut service, _) = new_service(|_| vec![]);
        assert_eq!(service.user_identity("user").data, Bytes::from_static(b"user\0"));

        service.config = Ikev2Config::default();
        assert_eq!(service.user_identity("user").data, Bytes::from_static(b"user"));
    }

    /// INVALID_KE_PAYLOAD is not authenticated: whoever sends it must not pick a group we left out.
    #[tokio::test]
    async fn test_sa_init_refuses_a_group_that_is_not_offered() {
        let (mut service, script) = new_service(|spi| vec![invalid_ke(spi, 2)]);
        service.config = standard_config();

        let err = service.init_ike_sa(LOCAL, GATEWAY).await.unwrap_err().to_string();

        assert!(err.contains("not offered"), "{err}");
        assert_eq!(script.requests().len(), 1);
    }

    #[tokio::test]
    async fn test_child_sa_refuses_an_algorithm_that_is_not_offered() {
        let (mut service, script) = service_with_child_sa().await;
        let before = service.session.esp_in();

        // the gateway answers with AES-CBC, supported but not in this offer
        service.config.esp_proposals.truncate(1);
        script.push(child_sa_response(
            &service,
            ExchangeType::CreateChildSa,
            4,
            child_sa_payloads(),
        ));

        let err = service.create_child_sa().await.unwrap_err().to_string();
        assert!(err.contains("did not offer"), "{err}");
        assert_eq!(service.session.esp_in(), before);
    }

    #[tokio::test]
    async fn test_peer_rekey_is_answered_with_the_selectors_swapped() {
        let (mut service, script) = service_with_child_sa().await;
        let config = standard_config();
        service.config = config.clone();

        let request = peer_request(
            service.session.initiator_spi(),
            service.session.responder_spi(),
            ExchangeType::CreateChildSa,
            0,
            child_sa_payloads(),
        );
        service.answer_child_sa_rekey(&request).await.unwrap();

        let answer = script.requests().last().unwrap().clone();
        assert_eq!(Ikev2Service::traffic_selectors_of(&answer, true), Some(config.ts_r));
        assert_eq!(Ikev2Service::traffic_selectors_of(&answer, false), Some(config.ts_i));
    }

    fn certificate_request_of(request: &Ikev2Message) -> Option<&Bytes> {
        match sent_payload(request, PayloadType::CertificateRequest)? {
            Payload::CertificateRequest(certificate_request) => Some(&certificate_request.data),
            _ => None,
        }
    }

    #[tokio::test]
    async fn test_certificate_request_names_the_custom_roots() {
        let (gateway_key, root) = (&GATEWAY_CERTIFICATE.0, GATEWAY_CERTIFICATE.1.clone());
        let (_, other_key, other_root) = machine_identity();
        let hashes = [gateway_key, &other_key].map(|key| sha1(&key.public_key_to_der().unwrap()));

        let cases = [
            (IkeCertificateValidation::None, Vec::new()),
            // the system roots are too many to name
            (IkeCertificateValidation::TrustedIssuers(Vec::new()), Vec::new()),
            (
                IkeCertificateValidation::TrustedIssuers(vec![root, other_root]),
                hashes.concat(),
            ),
        ];

        for (certificate_validation, expected) in cases {
            let request = Ikev2AuthRequest {
                certificate_validation,
                ..auth_request()
            };

            let (mut service, script) = standard_service(Identity::None).await;
            service.authenticate(request.clone()).await.unwrap_err();
            assert_eq!(certificate_request_of(&script.requests()[1]).unwrap(), &expected);

            // a Check Point gateway is not asked at all
            let (mut service, script) = authenticated_service().await;
            service.authenticate(request).await.unwrap_err();
            assert!(certificate_request_of(&script.requests()[1]).is_none());
        }
    }

    #[tokio::test]
    async fn test_user_certificate_login_asks_for_the_gateway_certificate() {
        let (mut service, script) = user_certificate_service().await;
        service.config = Ikev2Config::default();
        service.authenticate(auth_request()).await.unwrap_err();
        assert!(certificate_request_of(&script.requests()[1]).is_some());
    }

    #[tokio::test]
    async fn test_an_invalid_root_fails_before_anything_is_sent() {
        let (mut service, script) = standard_service(Identity::None).await;
        let request = Ikev2AuthRequest {
            certificate_validation: IkeCertificateValidation::TrustedIssuers(vec![Bytes::from_static(b"junk")]),
            ..auth_request()
        };

        service.authenticate(request).await.unwrap_err();
        assert_eq!(script.requests().len(), 1, "IKE_SA_INIT alone");
    }

    /// Runs a user certificate login whose response has `change` applied to its payloads.
    async fn login_with(
        config: Ikev2Config,
        change: impl FnOnce(&mut Vec<Payload>),
    ) -> (Ikev2Service, Result<Ikev2Step>) {
        let (mut service, script) = user_certificate_service().await;
        service.config = config;

        let mut payloads = final_payloads(&service);
        payloads[0] = Payload::Authentication(responder_signature(&service.session));
        payloads.extend([Payload::IdentificationResponder(responder_id()), gateway_certificate()]);
        change(&mut payloads);
        script.push(ike_auth_response(&service, 1, payloads));

        let result = service.authenticate(auth_request()).await;
        (service, result)
    }

    fn remove_config_reply(payloads: &mut Vec<Payload>) {
        payloads.retain(|p| !matches!(p, Payload::Configuration(_)));
    }

    fn remove_address(payloads: &mut Vec<Payload>) {
        for payload in payloads {
            if let Payload::Configuration(config) = payload {
                config
                    .attributes
                    .retain(|a| a.attribute_type != ConfigurationAttributeType::InternalIp4Address);
            }
        }
    }

    #[tokio::test]
    async fn test_an_address_is_optional() {
        let (service, step) = login_with(Ikev2Config::default(), remove_config_reply).await;
        let Ikev2Step::Done(result) = step.unwrap() else {
            panic!("expected the exchange to finish")
        };
        assert!(result.office_mode.is_none());
        assert!(result.config_reply.is_empty());
        assert_eq!(service.session.esp_out().spi, ESP_SPI_R);

        // a gateway may hand out name servers and no address
        let (_, step) = login_with(Ikev2Config::default(), remove_address).await;
        let Ikev2Step::Done(result) = step.unwrap() else {
            panic!("expected the exchange to finish")
        };
        assert!(result.office_mode.is_none());
        assert!(
            result
                .config_reply
                .iter()
                .any(|a| a.attribute_type == ConfigurationAttributeType::InternalIp4Dns)
        );
    }

    #[tokio::test]
    async fn test_check_point_login_needs_an_address() {
        for change in [remove_config_reply, remove_address] {
            let (service, result) = login_with(Ikev2Config::check_point(), change).await;
            assert!(result.unwrap_err().to_string().contains("CFG_REPLY"));
            assert_eq!(service.session.esp_out().spi, 0, "no child SA is installed");
        }
    }

    #[tokio::test]
    async fn test_malformed_address_is_an_error() {
        let (_, result) = login_with(Ikev2Config::default(), |payloads| {
            for payload in payloads {
                if let Payload::Configuration(config) = payload {
                    config.attributes[0].data = Bytes::from_static(&[10, 0]);
                }
            }
        })
        .await;
        assert!(result.unwrap_err().to_string().contains("Malformed address"));
    }

    #[tokio::test]
    async fn test_selectors_beyond_the_offer_are_refused() {
        // the response's TSr reaches outside this offer
        let narrow = |check_point| Ikev2Config {
            ts_r: vec![TrafficSelector::ipv4_range(
                Ipv4Addr::new(172, 24, 0, 0),
                Ipv4Addr::new(172, 24, 255, 255),
            )],
            check_point,
            ..Ikev2Config::default()
        };

        let (service, result) = login_with(narrow(None), |_| {}).await;
        assert!(result.unwrap_err().to_string().contains("TSr goes beyond"));
        assert_eq!(service.session.esp_out().spi, 0, "no child SA is installed");

        // with a Check Point gateway it is only logged
        let (_, result) = login_with(narrow(Ikev2Config::check_point().check_point), |_| {}).await;
        assert!(matches!(result.unwrap(), Ikev2Step::Done(_)));
    }

    #[tokio::test]
    async fn test_child_sa_refuses_selectors_beyond_the_offer() {
        let (mut service, script) = service_with_child_sa().await;
        let before = service.session.esp_in();
        service.config = standard_config();

        // child_sa_payloads answers with all of IPv4
        script.push(child_sa_response(
            &service,
            ExchangeType::CreateChildSa,
            4,
            child_sa_payloads(),
        ));

        let err = service.create_child_sa().await.unwrap_err().to_string();
        assert!(err.contains("TSi goes beyond"), "{err}");
        assert_eq!(service.session.esp_in(), before);
    }

    /// A peer's child SA rekey asking for these selectors, its own side first.
    fn child_rekey_request(service: &Ikev2Service, ts_i: TrafficSelector, ts_r: TrafficSelector) -> Ikev2Message {
        let mut payloads = child_sa_payloads();
        for payload in &mut payloads {
            match payload {
                Payload::TrafficSelectorInitiator(ts) => ts.selectors = vec![ts_i.clone()],
                Payload::TrafficSelectorResponder(ts) => ts.selectors = vec![ts_r.clone()],
                _ => {}
            }
        }
        peer_request(
            service.session.initiator_spi(),
            service.session.responder_spi(),
            ExchangeType::CreateChildSa,
            0,
            payloads,
        )
    }

    #[tokio::test]
    async fn test_peer_rekey_is_narrowed_to_what_it_asks_for() {
        let (mut service, script) = service_with_child_sa().await;
        let host = TrafficSelector::ipv4_range(Ipv4Addr::new(10, 1, 0, 7), Ipv4Addr::new(10, 1, 0, 7));
        // half inside our 10.2.0.0/16
        let request = child_rekey_request(
            &service,
            TrafficSelector::ipv4_range(Ipv4Addr::new(10, 2, 128, 0), Ipv4Addr::new(10, 3, 255, 255)),
            host.clone(),
        );

        // Check Point gets the whole offer, as ever
        let answer = |script: &Script| script.requests().last().unwrap().clone();
        service.answer_child_sa_rekey(&request).await.unwrap();
        let any = Some(vec![TrafficSelector::any_ipv4()]);
        assert_eq!(Ikev2Service::traffic_selectors_of(&answer(&script), true), any);
        assert_eq!(Ikev2Service::traffic_selectors_of(&answer(&script), false), any);

        service.config = standard_config();
        service.answer_child_sa_rekey(&request).await.unwrap();
        assert_eq!(
            Ikev2Service::traffic_selectors_of(&answer(&script), true),
            Some(vec![TrafficSelector::ipv4_range(
                Ipv4Addr::new(10, 2, 128, 0),
                Ipv4Addr::new(10, 2, 255, 255)
            )])
        );
        assert_eq!(
            Ikev2Service::traffic_selectors_of(&answer(&script), false),
            Some(vec![host])
        );
    }

    #[tokio::test]
    async fn test_peer_rekey_without_common_selectors_is_refused() {
        let (mut service, script) = service_with_child_sa().await;
        service.config = standard_config();
        let before = service.session.esp_in();

        let elsewhere = TrafficSelector::ipv4_range(Ipv4Addr::new(192, 0, 2, 0), Ipv4Addr::new(192, 0, 2, 255));
        let request = child_rekey_request(&service, elsewhere, TrafficSelector::any_ipv4());

        assert_eq!(
            service.answer_child_sa_rekey(&request).await.unwrap(),
            PeerRequest::Other
        );
        let answer = script.requests().last().unwrap().clone();
        assert!(answer.find_notify(NotifyType::TsUnacceptable).is_some());
        assert_eq!(service.session.esp_in(), before);
    }

    const PRE_SHARED_KEY: &[u8] = b"a shared key";

    fn pre_shared_key_identity() -> Identity {
        Identity::PreSharedKey {
            key: PRE_SHARED_KEY.to_vec().into(),
        }
    }

    /// The responder's AUTH as a MIC keyed by `secret`.
    fn responder_mic(session: &Ikev2Session, secret: &[u8]) -> Payload {
        let crypto = session.crypto();
        let key = crypto.prf(secret, [b"Key Pad for IKEv2".as_slice()]).unwrap();
        Payload::Authentication(AuthenticationPayload {
            auth_method: AuthMethod::SharedKeyMic,
            data: crypto.prf(&key, [responder_octets(session).as_slice()]).unwrap(),
        })
    }

    /// A pre-shared key login answered with `auth` and, on top of the usual payloads, `extra`.
    async fn pre_shared_key_login(
        auth: impl FnOnce(&Ikev2Session) -> Payload,
        extra: Vec<Payload>,
    ) -> (Ikev2Service, Script, Result<Ikev2Step>) {
        let (mut service, script) = standard_service(pre_shared_key_identity()).await;
        service.config.id_r = Some(responder_id());
        service.config.ts_i = vec![TrafficSelector::any_ipv4()];
        service.config.ts_r = vec![TrafficSelector::any_ipv4()];

        let mut payloads = final_payloads(&service);
        payloads[0] = auth(&service.session);
        payloads.push(Payload::IdentificationResponder(responder_id()));
        payloads.extend(extra);
        script.push(ike_auth_response(&service, 1, payloads));

        let request = Ikev2AuthRequest {
            // there is no certificate to hold against these
            certificate_validation: IkeCertificateValidation::TrustedIssuers(Vec::new()),
            ..auth_request()
        };
        let result = service.authenticate(request).await;
        (service, script, result)
    }

    #[tokio::test]
    async fn test_pre_shared_key_login() {
        let (service, script, result) =
            pre_shared_key_login(|session| responder_mic(session, PRE_SHARED_KEY), vec![]).await;

        assert!(matches!(result.unwrap(), Ikev2Step::Done(_)));
        assert_eq!(service.session.esp_out().spi, ESP_SPI_R);

        let requests = script.requests();
        assert_eq!(requests.len(), 2, "one round of IKE_AUTH");

        // no CERTREQ: there is no certificate to ask for
        let types = requests[1].payloads.iter().map(Payload::as_payload_type);
        assert_eq!(
            types.take(4).collect::<Vec<_>>(),
            [
                PayloadType::IdentificationInitiator,
                PayloadType::IdentificationResponder,
                PayloadType::Authentication,
                PayloadType::Configuration,
            ]
        );
    }

    /// GHSA-ph24-8wq6-g3pf for the pre-shared key login: neither the key everybody on the path can derive nor a
    /// certificate is a substitute for the one we share.
    #[tokio::test]
    async fn test_pre_shared_key_login_rejects_other_proof() {
        let (service, _, result) =
            pre_shared_key_login(|session| responder_mic(session, &session.session_keys().sk_pr), vec![]).await;
        let err = result.unwrap_err();
        assert!(err.to_string().contains("does not match"));
        assert_eq!(err.kind(), ErrorKind::Authentication);
        assert_eq!(service.session.esp_out().spi, 0);

        let (service, _, result) = pre_shared_key_login(
            |session| Payload::Authentication(responder_signature(session)),
            vec![gateway_certificate()],
        )
        .await;
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("instead of the pre-shared key")
        );
        assert_eq!(service.session.esp_out().spi, 0);
    }

    #[tokio::test]
    async fn test_pre_shared_key_login_refuses_eap() {
        let (_, _, result) = pre_shared_key_login(
            |session| responder_mic(session, PRE_SHARED_KEY),
            vec![eap(EapCode::Request, Some(EapType::GenericTokenCard), b"Password:")],
        )
        .await;
        assert!(result.unwrap_err().to_string().contains("requested EAP"));
    }

    #[tokio::test]
    async fn test_forced_udp_encapsulation_claims_a_nat() {
        let source_hash = |request: &Ikev2Message| request.find_notify(NotifyType::NatDetectionSourceIp).cloned();

        for force_udp_encapsulation in [false, true] {
            let (mut service, script) = new_service(|spi| vec![sa_init_response(spi, DhGroup::Modp1024, false)]);
            service.config.force_udp_encapsulation = force_udp_encapsulation;
            let result = service.init_ike_sa(LOCAL, GATEWAY).await.unwrap();

            // what we detect ourselves stays true to the path
            assert!(!result.local_nat && !result.remote_nat);
            assert_eq!(result.udp_encapsulation, force_udp_encapsulation);

            let request = &script.requests()[0];
            let truthful = nat_detection_hash(request.initiator_spi, 0, LOCAL);
            assert_eq!(source_hash(request).unwrap().data != truthful, force_udp_encapsulation);
        }
    }

    fn mschapv2_request(op: u8, body: &[u8]) -> Payload {
        let mut data = vec![op, 7];
        data.extend((4 + body.len() as u16).to_be_bytes());
        data.extend(body);
        Payload::Eap(BasicPayload::new(
            EapMessage {
                code: EapCode::Request,
                identifier: 80,
                eap_type: Some(EapType::MsChapV2),
                data: data.into(),
            }
            .to_bytes(),
        ))
    }

    fn mschapv2_challenge() -> Payload {
        mschapv2_request(1, &[&[16][..], &[0x5a; 16], b"server"].concat())
    }

    fn sent_eap(script: &Script, index: usize) -> EapMessage {
        match sent_payload(&script.requests()[index], PayloadType::ExtensibleAuthentication) {
            Some(Payload::Eap(eap)) => EapMessage::parse(&eap.data).unwrap(),
            other => panic!("no EAP in request {index}: {other:?}"),
        }
    }

    /// A password login whose first response carries `request`.
    async fn eap_service(request: Payload) -> (Ikev2Service, Script) {
        let (mut service, script) = standard_service(Identity::None).await;
        service.config.id_r = Some(responder_id());
        service.config.ts_i = vec![TrafficSelector::any_ipv4()];
        service.config.ts_r = vec![TrafficSelector::any_ipv4()];
        script.push(ike_auth_response(
            &service,
            1,
            vec![
                Payload::IdentificationResponder(responder_id()),
                gateway_certificate(),
                Payload::Authentication(responder_signature(&service.session)),
                request,
            ],
        ));
        (service, script)
    }

    /// The server's side of EAP-MSCHAPv2 for the response the client sent: its proof, and the MSK. The arithmetic
    /// is pinned to the RFC's vectors in the method's own tests.
    fn mschapv2_server(response: &EapMessage, password: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let peer_challenge = response.data[5..21].try_into().unwrap();
        mschapv2::server_side(&[0x5a; 16], peer_challenge, "testuser", password)
    }

    #[tokio::test]
    async fn test_eap_mschapv2_login_is_keyed_by_the_msk() {
        for keyed_by_msk in [true, false] {
            let (mut service, script) = eap_service(eap(EapCode::Request, Some(EapType::Identity), b"")).await;

            // after the identity, a method we lack
            script.push(ike_auth_response(
                &service,
                2,
                vec![eap(EapCode::Request, Some(EapType::Md5Challenge), b"\x01x")],
            ));
            script.push(ike_auth_response(&service, 3, vec![mschapv2_challenge()]));

            let step = service.authenticate(auth_request()).await.unwrap();
            let Ikev2Step::NeedsChallenge(prompt) = step else {
                panic!("expected a challenge, got {step:?}")
            };
            assert_eq!(prompt.eap_type(), Some(EapType::MsChapV2));

            let identity = sent_eap(&script, 2);
            assert_eq!(
                (identity.eap_type, identity.data.as_ref()),
                (Some(EapType::Identity), &b"testuser"[..])
            );
            let nak = sent_eap(&script, 3);
            assert_eq!(
                (nak.eap_type, nak.data.as_ref()),
                (Some(EapType::LegacyNak), &[26, 6][..])
            );

            // the peer challenge is random, so the server's half is made up as the response comes in
            let (session, requests) = (service.session.clone(), script.clone());
            let responses = script.responses.clone();
            let template = ike_auth_response(&service, 0, vec![]);
            let last = final_payloads(&service);
            let server = tokio::spawn(async move {
                while requests.requests().len() < 5 {
                    tokio::task::yield_now().await;
                }
                let (proof, msk) = mschapv2_server(&sent_eap(&requests, 4), b"password");

                let mut last = last;
                let keys = session.session_keys();
                last[0] = responder_mic(&session, if keyed_by_msk { &msk } else { &keys.sk_pr });
                let mut queue = responses.lock().unwrap();
                for (message_id, payloads) in [
                    (4, vec![mschapv2_request(3, &proof)]),
                    (5, vec![eap(EapCode::Success, None, b"")]),
                    (6, last),
                ] {
                    queue.push_back(Ikev2Message {
                        message_id,
                        payloads,
                        ..template.clone()
                    });
                }
                msk
            });
            service.transport = Box::new(WaitingTransport(script.clone()));

            let result = service.answer_challenge(Bytes::from_static(b"password")).await;
            let msk = server.await.unwrap();

            assert_eq!(sent_eap(&script, 5).data.as_ref(), [3]);
            let request = &script.requests()[6];
            let Some(Payload::Authentication(auth)) = sent_payload(request, PayloadType::Authentication) else {
                panic!("no AUTH")
            };
            assert_eq!(auth.auth_method, AuthMethod::SharedKeyMic);
            let crypto = service.session.crypto();
            let id_i = service.config.id_i.clone().unwrap().to_bytes();
            let octets = service.session.signed_octets_i(&id_i).unwrap();
            let key = crypto.prf(&msk, [b"Key Pad for IKEv2".as_slice()]).unwrap();
            assert_eq!(auth.data, crypto.prf(&key, [octets.as_ref()]).unwrap());

            if keyed_by_msk {
                assert!(matches!(result.unwrap(), Ikev2Step::Done(_)));
            } else {
                let err = result.unwrap_err().to_string();
                assert!(err.contains("not keyed by the EAP MSK"), "{err}");
            }
        }
    }

    /// Like [`ScriptedTransport`], but waits for a response to be scripted.
    struct WaitingTransport(Script);

    #[async_trait]
    impl IsakmpTransport<Ikev2Message> for WaitingTransport {
        async fn send(&mut self, message: &Ikev2Message) -> Result<()> {
            ScriptedTransport(self.0.clone()).send(message).await
        }

        async fn receive(&mut self, _timeout: Duration) -> Result<Ikev2Message> {
            loop {
                if let Some(message) = self.0.responses.lock().unwrap().pop_front() {
                    return Ok(message);
                }
                tokio::task::yield_now().await;
            }
        }

        fn disconnect(&mut self) {}
    }

    /// Answers an EAP-MSCHAPv2 challenge, to which the server says `replies`.
    async fn answered_mschapv2(replies: Vec<Payload>) -> (Script, Error) {
        let (mut service, script) = eap_service(mschapv2_challenge()).await;
        for (message_id, reply) in (2..).zip(replies) {
            script.push(ike_auth_response(&service, message_id, vec![reply]));
        }
        service.authenticate(auth_request()).await.unwrap();
        let err = service
            .answer_challenge(Bytes::from_static(b"password"))
            .await
            .unwrap_err();
        (script, err)
    }

    #[tokio::test]
    async fn test_eap_mschapv2_server_has_to_prove_itself() {
        // a wrong proof is not acknowledged, and none at all is no better
        let wrong = mschapv2_request(3, format!("S={} M=ok", "00".repeat(20)).as_bytes());
        for reply in [wrong, eap(EapCode::Success, None, b"")] {
            let (script, err) = answered_mschapv2(vec![reply]).await;
            assert!(err.to_string().contains("did not prove"), "{err}");
            assert_eq!(err.kind(), ErrorKind::Authentication);
            assert_eq!(script.requests().len(), 3);
        }

        // nor is a second challenge, or asking for the password itself instead
        for reply in [
            mschapv2_challenge(),
            eap(EapCode::Request, Some(EapType::GenericTokenCard), b"Password"),
        ] {
            let (script, _) = answered_mschapv2(vec![reply]).await;
            assert_eq!(script.requests().len(), 3);
        }
    }

    #[tokio::test]
    async fn test_eap_mschapv2_failure_is_acknowledged_and_explained() {
        let failure = mschapv2_request(4, b"E=691 R=1 C=00000000000000000000000000000000 V=3 M=no");
        let (script, err) = answered_mschapv2(vec![failure, eap(EapCode::Failure, None, b"")]).await;
        assert_eq!(sent_eap(&script, 3).data.as_ref(), [4]);
        assert_eq!(
            err.to_string(),
            "EAP authentication failed: wrong user name or password"
        );
        assert_eq!(err.kind(), ErrorKind::Authentication);
    }

    #[tokio::test]
    async fn test_automatic_eap_answers_are_limited() {
        let notification = || eap(EapCode::Request, Some(EapType::Notification), b"hello");
        let (mut service, script) = eap_service(notification()).await;
        for message_id in 2..40 {
            script.push(ike_auth_response(&service, message_id, vec![notification()]));
        }
        let err = service.authenticate(auth_request()).await.unwrap_err().to_string();
        assert!(err.contains("keeps sending"), "{err}");
        assert_eq!(script.requests().len(), 2 + MAX_AUTOMATIC_EAP_ANSWERS);
    }

    #[tokio::test]
    async fn test_eap_identity_needs_a_user_name() {
        let (mut service, _) = eap_service(eap(EapCode::Request, Some(EapType::Identity), b"")).await;
        let request = Ikev2AuthRequest {
            username: String::new(),
            ..auth_request()
        };
        assert!(service.authenticate(request).await.is_err());
    }

    /// snx-rs answers the identity request itself.
    #[tokio::test]
    async fn test_check_point_caller_answers_every_eap_request() {
        for (eap_type, data) in [
            (EapType::Identity, &b""[..]),
            (EapType::MsChapV2, b"\x01"),
            (EapType::Tls, b" "),
        ] {
            let (mut service, script) = eap_service(eap(EapCode::Request, Some(eap_type), data)).await;
            service.config = Ikev2Config::check_point();
            let step = service.authenticate(auth_request()).await.unwrap();
            let Ikev2Step::NeedsChallenge(prompt) = step else {
                panic!("expected a challenge, got {step:?}")
            };
            assert_eq!(prompt.eap_type(), Some(eap_type));

            service
                .answer_challenge(Bytes::from_static(b"answer"))
                .await
                .unwrap_err();
            assert_eq!(sent_eap(&script, 2).data.as_ref(), b"answer");
        }
    }

    /// The hashes are announced, and what the gateway announces decides how AUTH is signed.
    #[tokio::test]
    async fn test_signature_hashes_are_negotiated() {
        let (identity, _, _) = machine_identity();
        let Identity::Pkcs12 { data, password, .. } = identity else {
            unreachable!()
        };

        for (announced, auth_method) in [
            (Some(&[0, 1, 0, 3, 0x12, 0x34, 9][..]), AuthMethod::DigitalSignature),
            (Some(&[0, 1]), AuthMethod::RsaDigitalSignature),
            (None, AuthMethod::RsaDigitalSignature),
        ] {
            let identity = Identity::Pkcs12 {
                data: data.clone(),
                password: password.clone(),
                hybrid_auth: false,
            };
            let (mut service, script) = new_service_for(identity, |spi| {
                let mut response = sa_init_response(spi, DhGroup::Ecp256, false);
                response.payloads.extend(announced.map(|hashes| {
                    Payload::Notify(NotifyPayload::new(
                        NotifyType::SignatureHashAlgorithms,
                        Bytes::from_static(hashes),
                    ))
                }));
                vec![response]
            });
            service.config = standard_config();
            service.init_ike_sa(LOCAL, GATEWAY).await.unwrap();
            for response in [false, true] {
                service
                    .session
                    .set_sa_init_octets(response, Bytes::from_static(b"octets"));
            }
            service.authenticate(auth_request()).await.unwrap_err();

            let requests = script.requests();
            let offer = requests[0].find_notify(NotifyType::SignatureHashAlgorithms).unwrap();
            assert_eq!(offer.data.as_ref(), [0, 2, 0, 3, 0, 4, 0, 5]);

            let Some(Payload::Authentication(auth)) = sent_payload(&requests[1], PayloadType::Authentication) else {
                panic!("no AUTH")
            };
            assert_eq!(auth.auth_method, auth_method);
        }
    }

    type Answers = Box<dyn FnMut(&Ikev2Message) -> Vec<(ExchangeType, Flags, u32, Vec<Payload>)> + Send + Sync>;

    /// Makes up the answers as the requests come, on the SA they came on.
    struct ReactiveTransport {
        script: Script,
        answers: Answers,
    }

    #[async_trait]
    impl IsakmpTransport<Ikev2Message> for ReactiveTransport {
        async fn send(&mut self, message: &Ikev2Message) -> Result<()> {
            self.script.requests.lock().unwrap().push(message.clone());
            if !message.is_response() {
                for (exchange_type, flags, message_id, payloads) in (self.answers)(message) {
                    self.script.push(Ikev2Message {
                        exchange_type,
                        flags,
                        message_id,
                        payloads,
                        ..message.clone()
                    });
                }
            }
            Ok(())
        }

        async fn receive(&mut self, timeout: Duration) -> Result<Ikev2Message> {
            ScriptedTransport(self.script.clone()).receive(timeout).await
        }

        fn disconnect(&mut self) {}
    }

    /// An established SA with the standard profile, whose peer answers a request with the payloads of `answer`.
    async fn reactive_service(
        mut answer: impl FnMut(&Ikev2Message) -> Vec<Payload> + Send + Sync + 'static,
    ) -> (Ikev2Service, Script) {
        let (mut service, script) = service_with_child_sa().await;
        service.config = Ikev2Config::default();
        service.transport = Box::new(ReactiveTransport {
            script: script.clone(),
            answers: Box::new(move |request| {
                vec![(
                    request.exchange_type,
                    Flags::RESPONSE,
                    request.message_id,
                    answer(request),
                )]
            }),
        });
        (service, script)
    }

    fn sa_with(protocol_id: ProtocolId, spi: &[u8], transforms: Vec<Transform>) -> Payload {
        Payload::SecurityAssociation(SecurityAssociationPayload {
            proposals: vec![Proposal {
                proposal_num: 1,
                protocol_id,
                spi: Bytes::copy_from_slice(spi),
                transforms,
            }],
        })
    }

    const PEER_NONCE: Bytes = Bytes::from_static(&[0x77; 32]);
    const PEER_ESP_SPI: [u8; 4] = [1, 2, 3, 4];

    /// AES-CBC-256 with HMAC-SHA2-256-128 for a child SA, with the given groups.
    fn child_sa_with(groups: &[DhGroup]) -> Vec<Payload> {
        let mut transforms = vec![
            Transform::encryption(EncryptionAlgorithm::AesCbc, Some(32)),
            Transform::integrity(IntegrityAlgorithm::HmacSha256_128),
        ];
        transforms.extend(groups.iter().copied().map(Transform::dh_group));
        let mut payloads = vec![
            sa_with(ProtocolId::Esp, &PEER_ESP_SPI, transforms),
            Payload::Nonce(BasicPayload::new(PEER_NONCE)),
        ];
        payloads.extend(selectors());
        payloads
    }

    fn peer_crypto(group: DhGroup) -> Crypto {
        Crypto::with_parameters(
            DigestType::Sha256,
            CipherType::Aes256Cbc,
            group.to_group_type().unwrap(),
        )
        .unwrap()
    }

    fn key_exchange(group: DhGroup, crypto: &Crypto) -> Payload {
        Payload::KeyExchange(KeyExchangePayload {
            dh_group: group,
            data: crypto.public_key().unwrap(),
        })
    }

    fn invalid_ke_payload(group: DhGroup) -> Payload {
        Payload::Notify(NotifyPayload::new(
            NotifyType::InvalidKePayload,
            Bytes::copy_from_slice(&u16::from(group).to_be_bytes()),
        ))
    }

    fn nonce_in(message: &Ikev2Message) -> Bytes {
        Ikev2Service::nonce_of(message).unwrap()
    }

    /// The encryption keys of RFC 7296 §2.17 for a child SA, the exchange's initiator's first.
    fn child_keys(session: &Ikev2Session, seed: &[&[u8]]) -> (Bytes, Bytes) {
        let keymat = session
            .crypto()
            .prf_plus(&session.session_keys().sk_d, &seed.concat(), 128)
            .unwrap();
        (keymat.slice(0..32), keymat.slice(64..96))
    }

    #[tokio::test]
    async fn test_child_sa_rekey_with_a_key_exchange() {
        let secret = Arc::new(Mutex::new(Bytes::new()));
        let peer_secret = secret.clone();
        // the first guess is refused for another group
        let (mut service, script) = reactive_service(move |request| match Ikev2Service::key_exchange_of(request) {
            None => vec![],
            Some(ke) if ke.dh_group != DhGroup::Ecp384 => vec![invalid_ke_payload(DhGroup::Ecp384)],
            Some(ke) => {
                let crypto = peer_crypto(DhGroup::Ecp384);
                *peer_secret.lock().unwrap() = crypto.shared_secret(&ke.data).unwrap();
                let mut payloads = child_sa_with(&[DhGroup::Ecp384]);
                payloads.push(key_exchange(DhGroup::Ecp384, &crypto));
                payloads
            }
        })
        .await;

        let sent = script.requests().len();
        service.rekey_child_sa().await.unwrap();

        let requests = script.requests()[sent..].to_vec();
        assert_eq!(requests.len(), 3, "two tries and the Delete");
        assert_eq!(requests[1].message_id, requests[0].message_id + 1);

        let Some(Payload::SecurityAssociation(sa)) = sent_payload(&requests[1], PayloadType::SecurityAssociation)
        else {
            panic!("no SA")
        };
        for proposal in &sa.proposals {
            let groups = proposal.transforms.iter().filter_map(Transform::as_dh_group);
            assert_eq!(
                groups.collect::<Vec<_>>(),
                [
                    DhGroup::Ecp384,
                    DhGroup::Curve25519,
                    DhGroup::Ecp521,
                    DhGroup::Ecp256,
                    DhGroup::Modp2048,
                    DhGroup::None
                ]
            );
        }

        let secret = secret.lock().unwrap().clone();
        let (ours, theirs) = child_keys(&service.session, &[&secret, &nonce_in(&requests[1]), &PEER_NONCE]);
        assert_eq!(service.session.esp_out().sk_e, ours);
        assert_eq!(service.session.esp_in().sk_e, theirs);
        assert_eq!(service.session.esp_out().spi, u32::from_be_bytes(PEER_ESP_SPI));
    }

    #[tokio::test]
    async fn test_child_sa_key_exchange_the_peer_leaves_out() {
        // NONE stands for the same as no group at all
        for answer in [&[][..], &[DhGroup::None]] {
            let (mut service, script) = reactive_service(move |_| child_sa_with(answer)).await;
            service.create_child_sa().await.unwrap();

            let nonce = nonce_in(script.requests().last().unwrap());
            let (ours, _) = child_keys(&service.session, &[&nonce, &PEER_NONCE]);
            assert_eq!(service.session.esp_out().sk_e, ours);

            // unless we insist
            let before = service.session.esp_in();
            service.config.pfs_groups = vec![DhGroup::Curve25519];
            let err = service.create_child_sa().await.unwrap_err().to_string();
            assert!(err.contains("left out the key exchange"), "{err}");
            assert_eq!(service.session.esp_in(), before);
        }
    }

    #[tokio::test]
    async fn test_child_sa_refuses_a_wrong_key_exchange() {
        let guess = DhGroup::Curve25519;
        let cases: [fn(DhGroup) -> Vec<Payload>; 5] = [
            // a group without a KE payload, and with one for another
            |guess| child_sa_with(&[guess]),
            |guess| {
                let mut payloads = child_sa_with(&[guess]);
                payloads.push(key_exchange(DhGroup::Ecp256, &peer_crypto(DhGroup::Ecp256)));
                payloads
            },
            // a group ours was not for
            |_| {
                let mut payloads = child_sa_with(&[DhGroup::Ecp256]);
                payloads.push(key_exchange(DhGroup::Ecp256, &peer_crypto(DhGroup::Ecp256)));
                payloads
            },
            // sent back for the same group, and for one not offered
            |guess| vec![invalid_ke_payload(guess)],
            |_| vec![invalid_ke_payload(DhGroup::Modp1024)],
        ];
        for (index, case) in cases.into_iter().enumerate() {
            let (mut service, script) = reactive_service(move |_| case(guess)).await;
            let (before, sent) = (service.session.esp_in(), script.requests().len());
            assert!(service.create_child_sa().await.is_err(), "case {index}");
            assert_eq!(service.session.esp_in(), before);
            assert_eq!(script.requests().len(), sent + 1, "case {index}");
        }
    }

    fn peer_child_request(service: &Ikev2Service, payloads: Vec<Payload>) -> Ikev2Message {
        let session = &service.session;
        let (initiator_spi, responder_spi) = (session.initiator_spi(), session.responder_spi());
        peer_request(initiator_spi, responder_spi, ExchangeType::CreateChildSa, 0, payloads)
    }

    #[tokio::test]
    async fn test_peer_child_sa_rekey_with_a_key_exchange() {
        // with the Check Point profile too, though it asks for none itself
        for config in [Ikev2Config::default(), Ikev2Config::check_point()] {
            let (mut service, script) = service_with_child_sa().await;
            service.config = config;

            // for a group we do not have, then for the one we ask for
            let crypto = peer_crypto(DhGroup::Ecp256);
            let mut payloads = child_sa_with(&[DhGroup::Modp4096, DhGroup::Ecp256]);
            payloads.push(Payload::KeyExchange(KeyExchangePayload {
                dh_group: DhGroup::Modp4096,
                data: Bytes::from_static(&[1; 512]),
            }));
            let request = peer_child_request(&service, payloads.clone());
            assert_eq!(service.handle_request(&request).await.unwrap(), PeerRequest::Other);
            let response = script.requests().last().unwrap().clone();
            assert_eq!(Ikev2Service::wanted_group(&response), Some(DhGroup::Ecp256));

            *payloads.last_mut().unwrap() = key_exchange(DhGroup::Ecp256, &crypto);
            let request = peer_child_request(&service, payloads);
            assert_eq!(
                service.handle_request(&request).await.unwrap(),
                PeerRequest::ChildSaRekeyed
            );

            let response = script.requests().last().unwrap().clone();
            let Some(Payload::SecurityAssociation(sa)) = sent_payload(&response, PayloadType::SecurityAssociation)
            else {
                panic!("no SA")
            };
            let group = sa.proposals[0].find(TransformType::DiffieHellmanGroup);
            assert_eq!(group.and_then(Transform::as_dh_group), Some(DhGroup::Ecp256));

            let ke = Ikev2Service::key_exchange_of(&response).unwrap();
            let secret = crypto.shared_secret(&ke.data).unwrap();
            let (theirs, ours) = child_keys(&service.session, &[&secret, &PEER_NONCE, &nonce_in(&response)]);
            assert_eq!(service.session.esp_in().sk_e, theirs);
            assert_eq!(service.session.esp_out().sk_e, ours);
        }
    }

    /// The algorithms are the ones of the configuration, whichever side starts.
    #[tokio::test]
    async fn test_peer_child_sa_rekey_is_held_to_the_configuration() {
        let esp = |transforms| {
            let mut payloads = child_sa_with(&[]);
            payloads[0] = sa_with(ProtocolId::Esp, &PEER_ESP_SPI, transforms);
            payloads
        };
        let sha256 = Transform::integrity(IntegrityAlgorithm::HmacSha256_128);
        let aes = Transform::encryption(EncryptionAlgorithm::AesCbc, Some(32));

        for refused in [
            // what the crate can key, and the profile leaves out
            esp(vec![
                Transform::encryption(EncryptionAlgorithm::DesEde3Cbc, None),
                sha256.clone(),
            ]),
            esp(vec![aes.clone(), Transform::integrity(IntegrityAlgorithm::HmacMd5_96)]),
            esp(vec![
                aes.clone(),
                sha256.clone(),
                Transform::esn(ExtendedSequenceNumbers::Enabled),
            ]),
            child_sa_with(&[DhGroup::Modp1024]),
        ] {
            let (mut service, script) = service_with_child_sa().await;
            service.config = Ikev2Config::default();
            let before = service.session.esp_in();
            let request = peer_child_request(&service, refused);
            assert_eq!(service.handle_request(&request).await.unwrap(), PeerRequest::Other);
            assert_eq!(service.session.esp_in(), before);
            let response = script.requests().last().unwrap().clone();
            assert!(response.find_notify(NotifyType::NoProposalChosen).is_some());
        }

        // PFS that we insist on
        let (mut service, script) = service_with_child_sa().await;
        service.config = Ikev2Config {
            pfs_groups: vec![DhGroup::Curve25519],
            ..Ikev2Config::default()
        };
        let request = peer_child_request(&service, child_sa_with(&[]));
        assert_eq!(service.handle_request(&request).await.unwrap(), PeerRequest::Other);
        let response = script.requests().last().unwrap().clone();
        assert!(response.find_notify(NotifyType::NoProposalChosen).is_some());

        // the acceptable one of two proposals, and of the transforms in it, under its own number
        service.config = Ikev2Config::default();
        let mut payloads = child_sa_with(&[]);
        let proposal = |proposal_num, transforms| Proposal {
            proposal_num,
            protocol_id: ProtocolId::Esp,
            spi: Bytes::from_static(&PEER_ESP_SPI),
            transforms,
        };
        let triple_des = Transform::encryption(EncryptionAlgorithm::DesEde3Cbc, None);
        payloads[0] = Payload::SecurityAssociation(SecurityAssociationPayload {
            proposals: vec![
                proposal(1, vec![triple_des.clone(), sha256.clone()]),
                proposal(2, vec![triple_des, aes.clone(), sha256.clone()]),
            ],
        });
        let request = peer_child_request(&service, payloads);
        assert_eq!(
            service.handle_request(&request).await.unwrap(),
            PeerRequest::ChildSaRekeyed
        );
        let response = script.requests().last().unwrap().clone();
        let Some(Payload::SecurityAssociation(sa)) = sent_payload(&response, PayloadType::SecurityAssociation) else {
            panic!("no SA")
        };
        assert_eq!(sa.proposals[0].proposal_num, 2);
        assert_eq!(sa.proposals[0].transforms[..2], [aes, sha256]);
    }

    fn ike_sa_with(spi: u64, integrity: IntegrityAlgorithm, group: DhGroup) -> Payload {
        sa_with(
            ProtocolId::Ike,
            &spi.to_be_bytes(),
            vec![
                Transform::encryption(EncryptionAlgorithm::AesCbc, Some(32)),
                Transform::prf(PseudoRandomFunction::HmacSha256),
                Transform::integrity(integrity),
                Transform::dh_group(group),
            ],
        )
    }

    #[tokio::test]
    async fn test_peer_ike_sa_rekey_is_held_to_the_configuration() {
        let ecp256 = DhGroup::Ecp256;
        for sa in [
            ike_sa_with(5, IntegrityAlgorithm::HmacMd5_96, ecp256),
            ike_sa_with(5, IntegrityAlgorithm::HmacSha256_128, DhGroup::Modp1024),
        ] {
            let (mut service, script) = service_with_child_sa().await;
            service.config = Ikev2Config::default();
            let spi = service.session.initiator_spi();
            let payloads = vec![
                sa,
                Payload::Nonce(BasicPayload::new(PEER_NONCE)),
                key_exchange(ecp256, &peer_crypto(ecp256)),
            ];
            let request = peer_child_request(&service, payloads);
            assert_eq!(service.handle_request(&request).await.unwrap(), PeerRequest::Other);
            assert_eq!(service.session.initiator_spi(), spi);
            let response = script.requests().last().unwrap().clone();
            assert!(response.find_notify(NotifyType::NoProposalChosen).is_some());
        }
    }

    const PEER_IKE_SPI: u64 = 0x1122_3344_5566_7788;

    #[tokio::test]
    async fn test_our_ike_sa_rekey_keys_a_new_sa_and_deletes_the_old_one() {
        let secret = Arc::new(Mutex::new(Bytes::new()));
        let peer_secret = secret.clone();
        let (mut service, script) = reactive_service(move |request| match Ikev2Service::key_exchange_of(request) {
            None => vec![],
            Some(ke) if ke.dh_group != DhGroup::Curve25519 => vec![invalid_ke_payload(DhGroup::Curve25519)],
            Some(ke) => {
                let crypto = peer_crypto(ke.dh_group);
                *peer_secret.lock().unwrap() = crypto.shared_secret(&ke.data).unwrap();
                vec![
                    ike_sa_with(PEER_IKE_SPI, IntegrityAlgorithm::HmacSha256_128, ke.dh_group),
                    Payload::Nonce(BasicPayload::new(PEER_NONCE)),
                    key_exchange(ke.dh_group, &crypto),
                ]
            }
        })
        .await;
        service.config.dh_groups = vec![DhGroup::Ecp256, DhGroup::Curve25519];

        let (old_crypto, old_keys) = (service.session.crypto(), service.session.session_keys());
        let old_sa = (service.session.initiator_spi(), service.session.responder_spi());
        let (esp_in, message_id, sent) = (service.session.esp_in(), service.message_id(), script.requests().len());

        service.rekey_ike_sa().await.unwrap();

        let requests = script.requests()[sent..].to_vec();
        assert_eq!(requests.len(), 3, "two tries and the Delete");
        for (index, request) in requests.iter().enumerate() {
            assert_eq!((request.initiator_spi, request.responder_spi), old_sa);
            assert_eq!(request.message_id, message_id + index as u32);
            assert_eq!(request.flags, Flags::INITIATOR);
        }
        assert!(matches!(
            requests[2].payloads.as_slice(),
            [Payload::Delete(delete)] if delete.protocol_id == ProtocolId::Ike
        ));

        let Some(Payload::SecurityAssociation(sa)) = sent_payload(&requests[1], PayloadType::SecurityAssociation)
        else {
            panic!("no SA")
        };
        let our_spi = u64::from_be_bytes(sa.proposals[0].spi.as_ref().try_into().unwrap());
        assert_eq!(service.session.initiator_spi(), our_spi);
        assert_eq!(service.session.responder_spi(), PEER_IKE_SPI);
        assert!(!service.session.is_previous_sa(old_sa.0, old_sa.1));
        assert_eq!(service.message_id(), 0);
        assert_eq!(service.session.esp_in(), esp_in, "the child SA moves over");

        // RFC 7296 §2.18
        let nonces = [nonce_in(&requests[1]), PEER_NONCE].concat();
        let skeyseed = old_crypto
            .prf(&old_keys.sk_d, [secret.lock().unwrap().as_ref(), nonces.as_slice()])
            .unwrap();
        let seed = [nonces.as_slice(), &our_spi.to_be_bytes(), &PEER_IKE_SPI.to_be_bytes()].concat();
        let keymat = peer_crypto(DhGroup::Ecp256).prf_plus(&skeyseed, &seed, 32 * 7).unwrap();
        let keys = service.session.session_keys();
        assert_eq!(keys.sk_d, keymat.slice(0..32));
        assert_eq!(keys.sk_ei, keymat.slice(96..128));
        assert_eq!(keys.sk_er, keymat.slice(128..160));

        // we are the initiator of the new SA as well
        service.check_liveness().await.unwrap();
        let probe = script.requests().last().unwrap().clone();
        assert_eq!((probe.initiator_spi, probe.responder_spi), (our_spi, PEER_IKE_SPI));
        assert_eq!((probe.message_id, probe.flags), (0, Flags::INITIATOR));
        assert_eq!(probe.exchange_type, ExchangeType::Informational);
        assert!(probe.payloads.is_empty());
    }

    #[tokio::test]
    async fn test_failed_ike_sa_rekey_keeps_the_sa() {
        let ecp256 = DhGroup::Ecp256;
        let refused = || {
            vec![Payload::Notify(NotifyPayload::new(
                NotifyType::TemporaryFailure,
                Bytes::new(),
            ))]
        };
        let not_offered = move || {
            vec![
                ike_sa_with(PEER_IKE_SPI, IntegrityAlgorithm::HmacMd5_96, ecp256),
                Payload::Nonce(BasicPayload::new(PEER_NONCE)),
                key_exchange(ecp256, &peer_crypto(ecp256)),
            ]
        };
        let answers: [Box<dyn Fn() -> Vec<Payload> + Send + Sync>; 2] = [Box::new(refused), Box::new(not_offered)];
        for answer in answers {
            let (mut service, script) = reactive_service(move |_| answer()).await;
            service.config.dh_groups = vec![ecp256];
            let (spi, message_id) = (service.session.initiator_spi(), service.message_id());
            // with MD5 the choice leaves an SA without integrity, which cannot be keyed
            assert!(service.rekey_ike_sa().await.is_err());
            assert_eq!(service.session.initiator_spi(), spi);
            assert_eq!(service.message_id(), message_id + 1);
            assert_eq!(
                script.requests().last().unwrap().exchange_type,
                ExchangeType::CreateChildSa
            );
        }
    }

    /// A peer's request has a Message ID of its own count, which can be the one we wait for.
    #[tokio::test]
    async fn test_a_crossing_request_is_not_taken_for_the_response() {
        for config in [Ikev2Config::default(), Ikev2Config::check_point()] {
            let told_to_wait = config.check_point.is_none();
            let (mut service, script) = service_with_child_sa().await;
            service.config = config;
            service.transport = Box::new(ReactiveTransport {
                script: script.clone(),
                answers: Box::new(|request| {
                    vec![
                        (
                            ExchangeType::CreateChildSa,
                            Flags::empty(),
                            request.message_id,
                            child_sa_with(&[]),
                        ),
                        (
                            request.exchange_type,
                            Flags::RESPONSE,
                            request.message_id,
                            child_sa_with(&[]),
                        ),
                    ]
                }),
            });

            let sent = script.requests().len();
            service.create_child_sa().await.unwrap();
            let messages = script.requests()[sent..].to_vec();
            assert_eq!(messages.len(), if told_to_wait { 2 } else { 1 });
            if told_to_wait {
                assert!(messages[1].is_response());
                assert!(messages[1].find_notify(NotifyType::TemporaryFailure).is_some());
            }
        }
    }

    #[tokio::test]
    async fn test_liveness_check_of_a_dead_peer() {
        let (mut service, script, _) = lossy_service_with_child_sa(usize::MAX).await;
        let _ = script;
        tokio::time::pause();
        let err = service.check_liveness().await.unwrap_err();
        assert!(format!("{err:#}").contains("does not answer"), "{err:#}");
        assert_eq!(err.kind(), ErrorKind::Timeout);
    }

    #[tokio::test]
    async fn test_responder_identity_is_checked() {
        let issuers = IkeCertificateValidation::TrustedIssuers(Vec::new());
        let certificates = [GATEWAY_CERTIFICATE.1.clone()];
        let subject = X509::from_der(&certificates[0])
            .unwrap()
            .subject_name()
            .to_der()
            .unwrap();
        let subject = IdentificationPayload::dn(subject);
        let stranger = IdentificationPayload::fqdn("client.example.com");

        let (mut service, _) = standard_service(Identity::None).await;
        let check = |service: &Ikev2Service, id: &IdentificationPayload, validation: &IkeCertificateValidation| {
            service.check_responder_identity(id, &certificates, validation).is_ok()
        };

        // an expected identity is held to whatever the validation is, and needs no certificate to have it
        for validation in [&issuers, &IkeCertificateValidation::None] {
            assert!(check(
                &service,
                &IdentificationPayload::fqdn("GW.example.com"),
                validation
            ));
            assert!(!check(&service, &stranger, validation));
            assert!(!check(&service, &subject, validation));
        }

        service.config.id_r = None;
        assert!(check(&service, &subject, &issuers));
        assert!(!check(&service, &stranger, &issuers));
        assert!(check(&service, &stranger, &IkeCertificateValidation::None));
        assert!(check(
            &service,
            &stranger,
            &IkeCertificateValidation::Fingerprints(Vec::new())
        ));

        service.config = Ikev2Config::check_point();
        assert!(check(&service, &stranger, &issuers));
    }
}
