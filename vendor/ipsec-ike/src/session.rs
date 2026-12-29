//! The state of a tunnel as far as both IKE versions share it.

use std::{fmt, net::Ipv4Addr, sync::Arc, time::Duration};

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::{certs::ClientCertificate, error::Result, message::IsakmpMessageCodec, model::EspCryptMaterial};

/// Which side of an IKE SA we are.
#[derive(Default, Clone, Copy, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum SessionType {
    /// We asked for it
    #[default]
    Initiator,
    /// The peer asked for it
    Responder,
}

/// What one side contributed to the key exchanges.
#[derive(Default, Clone, Serialize, Deserialize)]
pub struct EndpointData {
    /// Its SPI of the IKE SA, or its IKEv1 cookie.
    pub spi: u64,
    /// Its Diffie-Hellman public key.
    pub public_key: Bytes,
    /// Its nonce.
    pub nonce: Bytes,
    /// Its nonce for the child SA. IKEv1 only.
    pub esp_nonce: Bytes,
    /// The SPI it receives ESP on. IKEv1 only.
    pub esp_spi: u32,
}

/// The address a gateway assigned, and what came with it. "Office mode" is Check Point's name for this.
#[derive(Clone, Serialize, Deserialize)]
pub struct OfficeMode {
    /// The session cookie of a Check Point gateway, empty for any other.
    pub ccc_session: String,
    /// The user who logged in.
    pub username: String,
    /// Our address in the tunnel.
    pub ip_address: Ipv4Addr,
    /// Its netmask, `0.0.0.0` if the gateway stated none.
    pub netmask: Ipv4Addr,
    /// The DNS servers behind the gateway.
    pub dns: Vec<Ipv4Addr>,
    /// The domains those servers are for.
    pub domains: Vec<String>,
}

/// The session cookie is left out.
impl fmt::Debug for OfficeMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OfficeMode")
            .field("username", &self.username)
            .field("ip_address", &self.ip_address)
            .field("netmask", &self.netmask)
            .field("dns", &self.dns)
            .field("domains", &self.domains)
            .finish_non_exhaustive()
    }
}

/// Surface shared by every IKE version. Anything specific to a version's key
/// schedule, message framing or exchange structure belongs on the concrete
/// session type instead (see `Ikev1Session`).
pub trait IsakmpSession {
    /// The wire message type of this session's IKE version.
    type Message;

    /// What the initiator of the IKE SA contributed.
    fn initiator(&self) -> Arc<EndpointData>;

    /// What the responder of the IKE SA contributed.
    fn responder(&self) -> Arc<EndpointData>;

    /// The initiator's SPI of the IKE SA, or its IKEv1 cookie.
    fn initiator_spi(&self) -> u64 {
        self.initiator().spi
    }

    /// The responder's SPI of the IKE SA, or its IKEv1 cookie.
    fn responder_spi(&self) -> u64 {
        self.responder().spi
    }

    /// The child SA's keys for packets from the gateway. The SPI is 0 while there is none.
    fn esp_in(&self) -> Arc<EspCryptMaterial>;

    /// The child SA's keys for packets to the gateway. The SPI is 0 while there is none.
    fn esp_out(&self) -> Arc<EspCryptMaterial>;

    /// The client certificate, if the session has one.
    fn client_certificate(&self) -> Option<Arc<dyn ClientCertificate + Send + Sync>>;

    /// Restores what [`save`](Self::save) returned, along with the address that was stored. A certificate is not part
    /// of it.
    fn load(&self, data: &[u8]) -> Result<Option<OfficeMode>>;

    /// Serializes the IKE SA, its keys included, and `office_mode` if there is one.
    fn save(&self, office_mode: Option<&OfficeMode>) -> Result<Vec<u8>>;

    /// A codec for this session, to make a transport with.
    fn new_codec(&self) -> Box<dyn IsakmpMessageCodec<Self::Message> + Send + Sync>;

    /// When the IKE SA was set up, in seconds since the Unix epoch.
    fn timestamp(&self) -> u64;

    /// How long the IKE SA lasts from then on.
    fn lifetime(&self) -> Duration;
}
