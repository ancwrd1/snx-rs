use std::{borrow::Cow, fmt, net::Ipv4Addr, path::PathBuf, sync::Arc, time::Duration};

use ipnet::Ipv4Net;
use ipsec_ike::{
    crypto::{CipherType, DigestType, IcvLength},
    ikev2::payload::TrafficSelector,
    model::EspCryptMaterial,
};
use itertools::Itertools;
use jiff::{Timestamp, tz::TimeZone};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    model::{
        params::{IkeVersion, TransportType, TunnelParams, TunnelType},
        wrappers::SessionId,
    },
    platform::SearchDomain,
    util,
};

pub mod params;
pub mod proto;
pub mod wrappers;

#[derive(Debug, Clone, PartialEq)]
pub enum AuthenticatedSession {
    SslSessionKey(String),
    IPsecSession(IPsecSession),
}

#[derive(Debug, Default, Clone, PartialEq)]
pub enum SessionState {
    #[default]
    NoState,
    Authenticated(AuthenticatedSession),
    PendingChallenge(MfaChallenge),
}

#[derive(Debug, Clone, PartialEq)]
pub struct IPsecSession {
    pub version: IkeVersion,
    pub initiator_spi: u64,
    pub responder_spi: u64,
    pub lifetime: Duration,
    pub address: Ipv4Addr,
    pub netmask: Ipv4Addr,
    /// `address` is the host's own address, because the gateway assigned no Office Mode address.
    pub physical_address: bool,
    pub dns: Vec<Ipv4Addr>,
    pub domains: Vec<String>,
    pub esp_in: Arc<EspCryptMaterial>,
    pub esp_out: Arc<EspCryptMaterial>,
    pub transport_type: TransportType,
    pub address_lifetime: Duration,
    pub ike_lifetime: Duration,
    pub ike_timestamp: Timestamp,
    /// The gateway's traffic selectors from IKE_AUTH; without them the routes come from the CCC client settings.
    pub traffic_selectors: Option<Vec<TrafficSelector>>,
}

impl Default for IPsecSession {
    fn default() -> Self {
        Self {
            version: IkeVersion::default(),
            initiator_spi: 0,
            responder_spi: 0,
            lifetime: Duration::default(),
            address: Ipv4Addr::new(0, 0, 0, 0),
            netmask: Ipv4Addr::new(0, 0, 0, 0),
            physical_address: false,
            dns: Vec::new(),
            domains: Vec::new(),
            esp_in: Arc::default(),
            esp_out: Arc::default(),
            transport_type: TransportType::default(),
            address_lifetime: Duration::default(),
            ike_lifetime: Duration::default(),
            ike_timestamp: Timestamp::now(),
            traffic_selectors: None,
        }
    }
}

impl IPsecSession {
    pub fn ipv4net_address(&self) -> Ipv4Net {
        Ipv4Net::with_netmask(self.address, self.netmask).unwrap_or_else(|_| Ipv4Net::from(self.address))
    }

    pub fn to_ike_state(&self) -> IkeState {
        IkeState {
            version: self.version,
            initiator_spi: self.initiator_spi,
            responder_spi: self.responder_spi,
            lifetime: self.ike_lifetime,
            timestamp: self.ike_timestamp,
            esp_in: EspState {
                spi: self.esp_in.spi,
                enc_algorithm: self.esp_in.cipher.into(),
                auth_algorithm: self.esp_in.auth.map(|a| a.digest.into()),
            },
            esp_out: EspState {
                spi: self.esp_out.spi,
                enc_algorithm: self.esp_out.cipher.into(),
                auth_algorithm: self.esp_out.auth.map(|a| a.digest.into()),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct TunnelSession {
    pub session_id: SessionId,
    pub state: SessionState,
    pub username: Option<String>,
}

impl TunnelSession {
    pub fn empty() -> Self {
        Self {
            session_id: SessionId::default(),
            state: SessionState::default(),
            username: None,
        }
    }

    pub fn is_pending_password(&self) -> bool {
        matches!(self.state, SessionState::PendingChallenge(ref c) if c.mfa_type == MfaType::PasswordInput)
    }

    pub fn requires_user_name(&self) -> bool {
        matches!(self.state, SessionState::PendingChallenge(ref c) if c.user_name_required)
    }

    pub fn ssl_session_key(&self) -> Option<&str> {
        match self.state {
            SessionState::Authenticated(AuthenticatedSession::SslSessionKey(ref active_key)) => {
                Some(active_key.as_str())
            }
            _ => None,
        }
    }

    pub fn ipsec_session(&self) -> Option<&IPsecSession> {
        match self.state {
            SessionState::Authenticated(AuthenticatedSession::IPsecSession(ref ipsec_session)) => Some(ipsec_session),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, PartialOrd)]
pub enum MfaType {
    #[default]
    PasswordInput,
    IdentityProvider,
    MobileAccess,
}

impl MfaType {
    pub fn from_id(id: &str) -> Self {
        if id == "CPSC_SP_URL" {
            Self::IdentityProvider
        } else {
            Self::PasswordInput
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, PartialOrd)]
pub struct MfaChallenge {
    pub mfa_type: MfaType,
    pub prompt: String,
    #[serde(default)]
    pub user_name_required: bool,
}

fn format_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = n as f64;
    let mut idx = 0;
    while value >= 1024.0 && idx < UNITS.len() - 1 {
        value /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{n} {}", UNITS[0])
    } else {
        format!("{value:.2} {}", UNITS[idx])
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
pub struct LiveStats {
    pub last_rtt_ms: Option<u64>,
    pub bytes_rx: u64,
    pub bytes_tx: u64,
    pub packets_rx: u64,
    pub packets_tx: u64,
    pub errors_rx: u64,
    pub errors_tx: u64,
    pub bps_rx: u64,
    pub bps_tx: u64,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
pub enum EncryptionAlgorithm {
    Aes128Cbc,
    Aes192Cbc,
    #[default]
    Aes256Cbc,
    DesEde3Cbc,
    Aes128Gcm(IcvLength),
    Aes192Gcm(IcvLength),
    Aes256Gcm(IcvLength),
    Other,
}

impl fmt::Display for EncryptionAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EncryptionAlgorithm::Aes128Cbc => f.write_str("AES-128-CBC"),
            EncryptionAlgorithm::Aes192Cbc => f.write_str("AES-192-CBC"),
            EncryptionAlgorithm::Aes256Cbc => f.write_str("AES-256-CBC"),
            EncryptionAlgorithm::DesEde3Cbc => f.write_str("3DES"),
            EncryptionAlgorithm::Aes128Gcm(_) => f.write_str("AES-128-GCM"),
            EncryptionAlgorithm::Aes192Gcm(_) => f.write_str("AES-192-GCM"),
            EncryptionAlgorithm::Aes256Gcm(_) => f.write_str("AES-256-GCM"),
            EncryptionAlgorithm::Other => f.write_str("?"),
        }
    }
}

impl From<CipherType> for EncryptionAlgorithm {
    fn from(id: CipherType) -> Self {
        match id {
            CipherType::Aes128Cbc => Self::Aes128Cbc,
            CipherType::Aes192Cbc => Self::Aes192Cbc,
            CipherType::Aes256Cbc => Self::Aes256Cbc,
            CipherType::DesEde3Cbc => Self::DesEde3Cbc,
            CipherType::Aes128Gcm(length) => Self::Aes128Gcm(length),
            CipherType::Aes192Gcm(length) => Self::Aes192Gcm(length),
            CipherType::Aes256Gcm(length) => Self::Aes256Gcm(length),
            _ => Self::Other,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
pub enum AuthenticationAlgorithm {
    Md5,
    HmacSha1,
    #[default]
    HmacSha256,
    HmacSha384,
    HmacSha512,
    Other,
}

impl fmt::Display for AuthenticationAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthenticationAlgorithm::Md5 => f.write_str("HMAC-MD5"),
            AuthenticationAlgorithm::HmacSha1 => f.write_str("HMAC-SHA1"),
            AuthenticationAlgorithm::HmacSha256 => f.write_str("HMAC-SHA256"),
            AuthenticationAlgorithm::HmacSha384 => f.write_str("HMAC-SHA384"),
            AuthenticationAlgorithm::HmacSha512 => f.write_str("HMAC-SHA512"),
            AuthenticationAlgorithm::Other => f.write_str("?"),
        }
    }
}

impl From<DigestType> for AuthenticationAlgorithm {
    fn from(algo: DigestType) -> Self {
        match algo {
            DigestType::Md5 => Self::Md5,
            DigestType::Sha1 => Self::HmacSha1,
            DigestType::Sha256 => Self::HmacSha256,
            DigestType::Sha384 => Self::HmacSha384,
            DigestType::Sha512 => Self::HmacSha512,
            _ => Self::Other,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct EspState {
    pub spi: u32,
    pub enc_algorithm: EncryptionAlgorithm,
    pub auth_algorithm: Option<AuthenticationAlgorithm>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct IkeState {
    pub version: IkeVersion,
    pub initiator_spi: u64,
    pub responder_spi: u64,
    pub lifetime: Duration,
    pub timestamp: Timestamp,
    pub esp_in: EspState,
    pub esp_out: EspState,
}

impl IkeState {
    pub fn print(&self) -> String {
        let values = [
            ("info-ike-version", self.version.as_i18n()),
            ("info-ike-initiator-spi", format!("{:016x}", self.initiator_spi)),
            ("info-ike-responder-spi", format!("{:016x}", self.responder_spi)),
            ("info-ike-lifetime", self.lifetime.as_secs().to_string()),
            ("info-ike-timestamp", to_local_rfc3339(self.timestamp)),
            ("info-ike-expiration", to_local_rfc3339(self.timestamp + self.lifetime)),
            ("info-esp-spi-in", format!("{:08x}", self.esp_in.spi)),
            ("info-esp-spi-out", format!("{:08x}", self.esp_out.spi)),
            ("info-esp-encryption-in", self.esp_in.enc_algorithm.to_string()),
            (
                "info-esp-authentication-in",
                self.esp_in.auth_algorithm.map(|a| a.to_string()).unwrap_or_default(),
            ),
            ("info-esp-encryption-out", self.esp_out.enc_algorithm.to_string()),
            (
                "info-esp-authentication-out",
                self.esp_out.auth_algorithm.map(|a| a.to_string()).unwrap_or_default(),
            ),
        ];
        util::format_values(&values)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct ConnectionInfo {
    pub since: Option<Timestamp>,
    pub server_name: String,
    pub username: String,
    pub login_type: String,
    pub tunnel_type: TunnelType,
    pub transport_type: TransportType,
    pub ip_address: Ipv4Net,
    pub dns_servers: Vec<Ipv4Addr>,
    pub search_domains: Vec<SearchDomain>,
    pub interface_name: String,
    pub dns_configured: bool,
    pub routing_configured: bool,
    pub default_route: bool,
    pub profile_id: Uuid,
    pub profile_name: String,
    #[serde(default)]
    pub live: LiveStats,
    #[serde(default)]
    pub ike_state: Option<IkeState>,
}

impl ConnectionInfo {
    fn is_connected(&self) -> bool {
        self.since.is_some()
    }

    fn or_empty<F>(&self, f: F) -> String
    where
        F: Fn() -> String,
    {
        if self.is_connected() { f() } else { String::new() }
    }

    pub fn to_values(&self, with_stats: bool) -> Vec<(&'static str, String)> {
        let mut result = vec![
            (
                "info-connected-since",
                if let Some(ref since) = self.since {
                    to_local_string(*since)
                } else {
                    String::new()
                },
            ),
            ("info-connection-profile", self.or_empty(|| self.profile_name.clone())),
            ("info-server-name", self.or_empty(|| self.server_name.clone())),
            ("info-user-name", self.or_empty(|| self.username.clone())),
            ("info-login-type", self.or_empty(|| self.login_type.clone())),
            ("info-tunnel-type", self.or_empty(|| self.tunnel_type.to_string())),
        ];

        if self.tunnel_type == TunnelType::IPsec {
            result.push(("info-transport-type", self.or_empty(|| self.transport_type.as_i18n())));
        }

        result.extend([
            ("info-ip-address", self.or_empty(|| self.ip_address.to_string())),
            ("info-dns-servers", self.or_empty(|| format!("{:?}", self.dns_servers))),
            (
                "info-search-domains",
                self.or_empty(|| format!("[{}]", self.search_domains.iter().map(|d| d.to_string()).join(", "))),
            ),
            ("info-interface", self.or_empty(|| self.interface_name.clone())),
            ("info-dns-configured", self.or_empty(|| self.dns_configured.to_string())),
            (
                "info-routing-configured",
                self.or_empty(|| self.routing_configured.to_string()),
            ),
            ("info-default-route", self.or_empty(|| self.default_route.to_string())),
        ]);

        if with_stats {
            if self.tunnel_type == TunnelType::IPsec {
                result.push((
                    "info-rtt",
                    self.or_empty(|| match self.live.last_rtt_ms {
                        Some(ms) => format!("{ms} ms"),
                        None => "—".to_string(),
                    }),
                ));
            }

            result.extend([
                (
                    "info-bytes-received",
                    self.or_empty(|| format_bytes(self.live.bytes_rx)),
                ),
                ("info-bytes-sent", self.or_empty(|| format_bytes(self.live.bytes_tx))),
                (
                    "info-rate-received",
                    self.or_empty(|| format!("{}/s", format_bytes(self.live.bps_rx))),
                ),
                (
                    "info-rate-sent",
                    self.or_empty(|| format!("{}/s", format_bytes(self.live.bps_tx))),
                ),
                (
                    "info-packets-received",
                    self.or_empty(|| self.live.packets_rx.to_string()),
                ),
                ("info-packets-sent", self.or_empty(|| self.live.packets_tx.to_string())),
            ]);
        }
        result
    }

    pub fn print(&self, with_stats: bool) -> String {
        util::format_values(&self.to_values(with_stats))
    }

    pub fn without_stats(&self) -> Self {
        Self {
            live: LiveStats::default(),
            ..self.clone()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub enum ConnectionStatus {
    #[default]
    Disconnected,
    Connecting,
    Connected(Box<ConnectionInfo>),
    Mfa(MfaChallenge),
}

impl ConnectionStatus {
    pub fn connected(info: ConnectionInfo) -> Self {
        Self::Connected(Box::new(info))
    }

    pub fn mfa(challenge: MfaChallenge) -> Self {
        Self::Mfa(challenge)
    }

    pub fn print(&self) -> String {
        match self {
            Self::Connected(info) => info.print(true),
            other => other.to_string(),
        }
    }
}

impl fmt::Display for ConnectionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConnectionStatus::Disconnected => write!(f, "{}", i18n::tr!("connection-status-disconnected")),
            ConnectionStatus::Connecting => write!(f, "{}", i18n::tr!("connection-status-connecting")),
            ConnectionStatus::Connected(info) => {
                write!(
                    f,
                    "{}",
                    i18n::tr!(
                        "connection-status-connected-since",
                        since = to_local_string(info.since.unwrap_or_default())
                    )
                )
            }
            ConnectionStatus::Mfa(mfa) => write!(
                f,
                "{}",
                i18n::tr!(
                    "connection-status-mfa-pending",
                    mfa_type = format!("{:?}", mfa.mfa_type)
                )
            ),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TunnelServiceRequest {
    Connect(TunnelParams),
    ChallengeCode(String, TunnelParams),
    Disconnect,
    GetStatus,
    Rekey,
}

impl TunnelServiceRequest {
    pub fn is_polling(&self) -> bool {
        matches!(self, Self::GetStatus)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TunnelServiceResponse {
    Ok,
    Error(String),
    WrongPassword(String),
    ConnectionStatus(ConnectionStatus),
}

// The gateway refused the credentials, as opposed to a network or protocol failure.
#[derive(Debug, Clone, PartialEq)]
pub struct WrongPassword(pub String);

impl fmt::Display for WrongPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for WrongPassword {}

// msg_obj IDs of a refused password. RADIUS gives the same one for a denied MFA request.
const WRONG_PASSWORD_IDS: &[&str] = &["CPSC_RADIUS_ACCESS_DENIED"];

/// A failed SSL login: the gateway names the reason in `error_id`.
impl TryFrom<&proto::AuthResponse> for WrongPassword {
    type Error = anyhow::Error;

    fn try_from(response: &proto::AuthResponse) -> Result<Self, Self::Error> {
        let reason = response.error_text().unwrap_or_else(|| i18n::tr!("error-auth-failed"));

        match &response.error_id {
            Some(id) if WRONG_PASSWORD_IDS.contains(&id.0.as_str()) => Ok(Self(reason)),
            _ => Err(anyhow::anyhow!(reason)),
        }
    }
}

/// Reads the Message attribute of a failed IPsec login: the reason text, a NUL, then a msg_obj.
/// Any other refusal comes back as a plain error with the reason text.
impl TryFrom<&[u8]> for WrongPassword {
    type Error = anyhow::Error;

    fn try_from(message: &[u8]) -> Result<Self, Self::Error> {
        let message = String::from_utf8_lossy(message);
        let (text, msg_obj) = message.split_once('\0').unwrap_or((&message, ""));
        let text = text.trim();
        let reason = if text.is_empty() {
            i18n::tr!("error-auth-failed")
        } else {
            text.to_owned()
        };

        let id = msg_obj
            .parse::<proto::MsgObj>()
            .ok()
            .and_then(|msg| msg.factor_message().map(|f| f.id.clone()));

        match id {
            Some(id) if WRONG_PASSWORD_IDS.contains(&id.as_str()) => Ok(Self(reason)),
            _ => Err(anyhow::anyhow!(reason)),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PromptInfo {
    pub header: String,
    pub prompt: String,
    pub default_entry: Option<String>,
}

impl PromptInfo {
    pub fn new<H, S>(header: H, prompt: S) -> Self
    where
        H: AsRef<str>,
        S: AsRef<str>,
    {
        Self {
            header: header.as_ref().to_owned(),
            prompt: prompt.as_ref().to_owned(),
            default_entry: None,
        }
    }

    pub fn prompt_with_colon(&self) -> Cow<'_, str> {
        if self.prompt.trim().ends_with(':') {
            Cow::Borrowed(self.prompt.as_ref())
        } else {
            Cow::Owned(format!("{}: ", self.prompt.trim()))
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum CacheType {
    /// No caching, always read from the network
    None,
    /// Read and write through memory cache
    Transient,
    /// Read and write through the persistent storage
    Persistent(PathBuf),
    /// Read uncached from the network, store cached in the persistent storage
    Writethrough(PathBuf),
}

fn to_local_string(timestamp: Timestamp) -> String {
    timestamp
        .to_zoned_datetime(TimeZone::system())
        .strftime("%Y-%m-%d %H:%M:%S")
        .to_string()
}

fn to_local_rfc3339(timestamp: Timestamp) -> String {
    let offset = TimeZone::system().to_offset(timestamp);
    timestamp.display_with_offset(offset).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failure_message(text: &str) -> Vec<u8> {
        let msg_obj = std::fs::read_to_string("tests/msg_obj/failure.txt").unwrap();
        format!("{text}\0{msg_obj}").into_bytes()
    }

    #[test]
    fn radius_access_denied_is_a_wrong_password() {
        let error =
            WrongPassword::try_from(failure_message("Access denied - wrong user name or password \n").as_slice());
        assert_eq!(
            error.unwrap(),
            WrongPassword("Access denied - wrong user name or password".to_owned())
        );
    }

    #[test]
    fn ssl_access_denied_is_a_wrong_password() {
        let mut response = proto::AuthResponse {
            authn_status: "done".to_owned(),
            is_authenticated: Some(false),
            error_code: Some(101),
            error_id: Some("CPSC_RADIUS_ACCESS_DENIED".to_owned().into()),
            error_message: Some("Access denied - wrong user name or password ".to_owned().into()),
            ..Default::default()
        };
        let expected = "[101 CPSC_RADIUS_ACCESS_DENIED] Access denied - wrong user name or password ";
        assert_eq!(
            WrongPassword::try_from(&response).unwrap(),
            WrongPassword(expected.to_owned())
        );

        response.error_id = Some("CPSC_ACCOUNT_LOCKED".to_owned().into());
        assert!(WrongPassword::try_from(&response).is_err());

        let error = WrongPassword::try_from(&proto::AuthResponse::default()).unwrap_err();
        assert_eq!(error.to_string(), i18n::tr!("error-auth-failed"));
    }

    #[test]
    fn other_refusals_keep_the_reason() {
        let message = String::from_utf8(failure_message("Account locked"))
            .unwrap()
            .replace("CPSC_RADIUS_ACCESS_DENIED", "CPSC_ACCOUNT_LOCKED");
        let error = WrongPassword::try_from(message.as_bytes()).unwrap_err();
        assert!(!error.is::<WrongPassword>());
        assert_eq!(error.to_string(), "Account locked");

        let error = WrongPassword::try_from(&b""[..]).unwrap_err();
        assert_eq!(error.to_string(), i18n::tr!("error-auth-failed"));
    }
}
