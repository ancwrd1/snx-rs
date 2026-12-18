use std::{collections::BTreeMap, net::Ipv4Addr, str::FromStr};

use itertools::Itertools;
use serde::{Deserialize, Deserializer, Serialize};
use tracing::trace;

use crate::{
    model::{PromptInfo, wrappers::*},
    sexpr::{Named, NamedObject, SExpression},
    util::snx_deobfuscate,
};

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OfficeMode {
    pub ipaddr: String,
    pub keep_address: Option<bool>,
    pub dns_servers: Option<Vec<Ipv4Addr>>,
    pub dns_suffix: Option<StringList>,
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OptionalRequest {
    pub client_type: String,
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClientHello {
    pub client_version: u32,
    pub protocol_version: u32,
    pub protocol_minor_version: Option<u32>,
    #[serde(rename = "OM")]
    pub office_mode: OfficeMode,
    pub optional: Option<OptionalRequest>,
    pub cookie: String,
}

impl NamedObject for ClientHello {
    const NAME: &'static str = "client_hello";
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HelloReply {
    pub version: u32,
    pub protocol_version: u32,
    #[serde(rename = "OM")]
    pub office_mode: OfficeMode,
    pub range: Option<Vec<NetworkRange>>,
    pub timeouts: Timeouts,
    pub optional: Option<OptionalResponse>,
}

impl NamedObject for HelloReply {
    const NAME: &'static str = "hello_reply";
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkRange {
    pub from: Ipv4Addr,
    pub to: Ipv4Addr,
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Timeouts {
    pub authentication: u64,
    pub keepalive: u64,
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OptionalResponse {
    pub subnet: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CccClientRequest {
    #[serde(rename = "RequestHeader")]
    pub header: RequestHeader,
    #[serde(rename = "RequestData")]
    pub data: RequestData,
}

impl NamedObject for CccClientRequest {
    const NAME: &'static str = "CCCclientRequest";
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CccServerResponse<T> {
    #[serde(rename = "ResponseHeader")]
    pub header: ResponseHeader,
    #[serde(rename = "ResponseData")]
    pub data: Option<T>,
}

impl<T> NamedObject for CccServerResponse<T> {
    const NAME: &'static str = "CCCserverResponse";
}

impl<T> CccServerResponse<T> {
    pub fn into_data(self) -> anyhow::Result<T> {
        self.data.ok_or_else(|| {
            anyhow::anyhow!(i18n::tr!(
                "error-request-failed-error-code",
                error_code = self.header.return_code
            ))
        })
    }
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestHeader {
    pub id: u32,
    #[serde(rename = "type")]
    pub request_type: String,
    pub session_id: Option<SessionId>,
    pub protocol_version: Option<u32>,
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuthRequest {
    pub client_type: String,
    pub endpoint_os: Option<String>,
    pub username: Option<ObfuscatedString>,
    pub password: Option<ObfuscatedString>,
    pub client_logging_data: Option<ClientLoggingData>,
    #[serde(rename = "selectedLoginOption")]
    pub selected_login_option: Option<String>,
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MultiChallengeRequest {
    pub client_type: String,
    pub auth_session_id: SessionId,
    pub user_input: ObfuscatedString,
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CertEnrollmentRequest {
    pub regkey: ObfuscatedString,
    pub password: ObfuscatedString,
    pub device_type: String,
    pub device_id: String,
    pub device_name: String,
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CertRenewalRequest {
    pub binary: String,
    pub password: ObfuscatedString,
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClientLoggingData {
    pub client_name: Option<String>,
    pub client_ver: Option<String>,
    pub client_build_number: Option<String>,
    pub os_name: Option<String>,
    pub os_version: Option<String>,
    pub os_edition: Option<String>,
    pub os_service_pack: Option<String>,
    pub os_build: Option<String>,
    pub os_bits: Option<String>,
    pub device_type: Option<String>,
    pub hardware_model: Option<String>,
    pub machine_name: Option<String>,
    pub machine_domain: Option<String>,
    pub device_id: Option<String>,
    pub mac_address: Option<StringList>,
    pub physical_ip: Option<Ipv4Addr>,
    pub is_compliant: Option<String>,
}

impl ClientLoggingData {
    pub fn load<P: AsRef<std::path::Path>>(path: P) -> anyhow::Result<Self> {
        let data = std::fs::read(path)?;
        let data: ClientLoggingData = serde_json::from_slice(&data)?;
        Ok(data)
    }
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClientSettingsRequest {
    pub requested_policies_and_current_versions: PoliciesAndVersions,
}

impl NamedObject for ClientSettingsRequest {
    const NAME: &'static str = "ClientSettings";
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignOutRequest {}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PoliciesAndVersions {
    pub range: Vec<NetworkRange>,
    pub mep: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
#[allow(clippy::large_enum_variant)]
pub enum RequestData {
    Auth(AuthRequest),
    MultiChallenge(MultiChallengeRequest),
    ClientHello { client_info: ClientInfo },
    ClientSettings(Named<ClientSettingsRequest>),
    SignOut(SignOutRequest),
    CertEnrollment(CertEnrollmentRequest),
    CertRenewal(CertRenewalRequest),
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResponseHeader {
    pub id: Option<String>,
    #[serde(rename = "type")]
    pub response_type: String,
    pub session_id: SessionId,
    pub return_code: u32,
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuthResponse {
    pub authn_status: String,
    pub is_authenticated: Option<bool>,
    pub active_key: Option<ObfuscatedString>,
    pub server_fingerprint: Option<String>,
    pub server_cn: Option<String>,
    pub session_id: Option<SessionId>,
    pub active_key_timeout: Option<u64>,
    pub error_message: Option<ObfuscatedString>,
    pub error_id: Option<ObfuscatedString>,
    pub error_code: Option<u32>,
    pub prompt: Option<ObfuscatedString>,
    pub username: Option<String>,
}

impl AuthResponse {
    /// The server's failure message, prefixed with whichever of the error code and id it sent.
    pub fn error_text(&self) -> Option<String> {
        let message = self.error_message.as_ref()?;
        let code = self
            .error_code
            .map(|code| code.to_string())
            .into_iter()
            .chain(self.error_id.as_ref().map(|id| id.0.clone()))
            .join(" ");
        Some(if code.is_empty() {
            message.0.clone()
        } else {
            format!("[{code}] {}", message.0)
        })
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ClientSettingsResponse {
    pub gw_internal_ip: Ipv4Addr,
    pub updated_policies: UpdatedPolicies,
}

impl ClientSettingsResponse {
    /// The first external interface of the current gateway in the MEP policy, its own address when behind NAT.
    pub fn internal_gateway_ip(&self) -> Option<Ipv4Addr> {
        let settings = self.updated_policies.mep.as_ref()?.get("settings")?;
        let current = settings.get("current_gateway");
        let (_, gateways) = settings.get("gateways_summary")?.as_object()?;
        let gateway = gateways
            .values()
            .find(|gateway| current.is_some() && gateway.get("gateway_name") == current)
            .or_else(|| gateways.values().next())?;

        gateway.get("ext_interfaces:0")?.object_name()?.parse().ok()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CertificateResponse {
    pub error_code: u32,
    pub binary: Option<String>,
}

#[derive(Default, Debug, Clone, PartialEq, Deserialize)]
pub struct UpdatedPolicies {
    pub range: Range,
    pub mep: Option<SExpression>,
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Range {
    pub settings: Vec<NetworkRange>,
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeepaliveRequest {
    pub id: String,
}

impl NamedObject for KeepaliveRequest {
    const NAME: &'static str = "keepalive";
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DisconnectRequest {
    pub code: String,
    pub message: Option<String>,
}

impl NamedObject for DisconnectRequest {
    const NAME: &'static str = "disconnect";
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClientInfo {
    pub client_type: String,
    pub client_version: u32,
    pub client_support_saml: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GatewayInformation {
    pub protocol_version: ProtocolVersion,
    pub connectivity_info: ConnectivityInfo,
    pub login_options_data: Option<LoginOptionsData>,
}

const PREFER_IKEV2_PROTOCOL: &str = "Prefer_IKEv2_Support_IKEv1";
const IKEV2_ONLY: &str = "IKEv2_Only";

impl GatewayInformation {
    pub fn get_login_prompts(&self, login_type: &str) -> Vec<PromptInfo> {
        let Some(login_option) = self.get_login_option(login_type) else {
            return Vec::new();
        };

        let result = login_option
            .factors
            .values()
            .filter_map(|factor| match factor.custom_display_labels {
                LoginDisplayLabelSelect::LoginDisplayLabel(ref map) => map.get("password").map(|label| {
                    PromptInfo::new(
                        map.get("header").map(ToOwned::to_owned).unwrap_or_default(),
                        format!("{label}: "),
                    )
                }),
                LoginDisplayLabelSelect::Empty(_) => None,
            })
            .collect();

        trace!("Retrieved server prompts: {:?}", result);

        result
    }

    pub fn is_supported_login_type(&self, login_type: &str) -> bool {
        self.login_options_data
            .as_ref()
            .is_none_or(|_| self.get_login_option(login_type).is_some())
            || login_type == LoginOption::MOBILE_ACCESS_ID
    }

    pub fn get_login_option(&self, login_type: &str) -> Option<&LoginOption> {
        self.login_options_data
            .as_ref()
            .and_then(|data| data.login_options_list.values().find(|option| option.id == login_type))
    }

    pub fn is_multi_factor_login_type(&self, login_type: &str, user_defined_factor: Option<&str>) -> bool {
        self.get_login_option(login_type)
            .map(|opt| opt.is_multi_factor(user_defined_factor))
            .unwrap_or(true)
    }

    pub fn is_certificate_login_type(&self, login_type: &str, user_defined_factor: Option<&str>) -> bool {
        self.get_login_option(login_type)
            .map(|opt| opt.is_certificate(user_defined_factor))
            .unwrap_or(true)
    }

    pub fn is_user_defined_login_type(&self, login_type: &str) -> bool {
        self.get_login_option(login_type)
            .is_some_and(|opt| opt.is_user_defined())
    }

    /// Whether the gateway asks for IKEv2. It advertises the preference as a
    /// pseudo-protocol in the supported data tunnel protocols list.
    pub fn prefers_ikev2(&self) -> bool {
        self.connectivity_info
            .supported_data_tunnel_protocols
            .iter()
            .any(|protocol| protocol == PREFER_IKEV2_PROTOCOL || protocol == IKEV2_ONLY)
    }

    pub fn is_identity_provider_login_type(&self, login_type: &str) -> bool {
        self.get_login_option(login_type)
            .map(|opt| opt.is_identity_provider())
            .unwrap_or(true)
    }

    pub fn print_login_options(&self, server_address: &str) {
        let mut values = vec![
            ("login-options-server-address".to_owned(), server_address.to_owned()),
            (
                "login-options-server-ip".to_owned(),
                self.connectivity_info.server_ip.to_string(),
            ),
            (
                "login-options-client-enabled".to_owned(),
                self.connectivity_info.client_enabled.to_string(),
            ),
            (
                "login-options-supported-protocols".to_owned(),
                self.connectivity_info.supported_data_tunnel_protocols.join(", "),
            ),
            (
                "login-options-preferred-protocol".to_owned(),
                self.connectivity_info.connectivity_type.clone(),
            ),
            (
                "login-options-tcpt-port".to_owned(),
                self.connectivity_info.tcpt_port.to_string(),
            ),
            (
                "login-options-natt-port".to_owned(),
                self.connectivity_info.natt_port.to_string(),
            ),
        ];

        for fingerprint in self.connectivity_info.internal_ca_fingerprint.values() {
            values.push((
                "login-options-internal-ca-fingerprint".to_owned(),
                String::from_utf8_lossy(&snx_deobfuscate(fingerprint).unwrap_or_default()).into_owned(),
            ));
        }

        let mut options_list = self
            .login_options_data
            .clone()
            .map(|data| data.login_options_list)
            .unwrap_or_default();

        if options_list.is_empty() {
            options_list.insert(String::new(), LoginOption::unspecified());
        }

        for opt in options_list.into_values().filter(|opt| opt.show_realm != 0) {
            let factors = opt.factors.into_values().map(|factor| factor.factor_type).join(", ");
            values.push((format!("[{}]", opt.display_name), format!("{} ({})", opt.id, factors)));
        }

        let label_width = values
            .iter()
            .map(|(label, _)| {
                if label.starts_with("[") {
                    label.chars().count()
                } else {
                    i18n::translate(label).chars().count()
                }
            })
            .max()
            .unwrap_or_default();
        let mut result = String::new();
        for (index, (key, value)) in values.iter().enumerate() {
            let key_str = if key.starts_with("[") {
                key.clone()
            } else {
                i18n::translate(key)
            };
            result.push_str(&format!("{key_str:>label_width$}: {value}"));
            if index < values.len() - 1 {
                result.push('\n');
            }
        }

        println!("{result}");
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProtocolVersion {
    pub protocol_version: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectivityInfo {
    pub default_authentication_method: Option<String>,
    pub client_enabled: bool,
    pub supported_data_tunnel_protocols: Vec<String>,
    pub connectivity_type: String,
    pub server_ip: Ipv4Addr,
    pub ipsec_transport: String,
    pub tcpt_port: u16,
    pub natt_port: u16,
    pub connect_with_certificate_url: String,
    pub internal_ca_fingerprint: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoginOptionsData {
    pub login_options_list: BTreeMap<String, LoginOption>,
    pub login_options_md5: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoginOption {
    pub id: String,
    pub secondary_realm_hash: String,
    pub display_name: String,
    pub show_realm: u32,
    pub factors: BTreeMap<String, LoginFactor>,
}

impl LoginOption {
    pub const MOBILE_ACCESS_ID: &'static str = "ma";

    pub fn unspecified() -> Self {
        Self {
            id: "vpn_Username_Password".to_string(),
            secondary_realm_hash: String::new(),
            display_name: i18n::tr!("label-username-password"),
            show_realm: 1,
            factors: BTreeMap::from([(
                "1".to_owned(),
                LoginFactor {
                    factor_type: "password".to_owned(),
                    custom_display_labels: LoginDisplayLabelSelect::Empty(String::new()),
                },
            )]),
        }
    }

    pub fn mobile_access() -> Self {
        Self {
            id: Self::MOBILE_ACCESS_ID.to_string(),
            secondary_realm_hash: String::new(),
            display_name: i18n::tr!("label-mobile-access"),
            show_realm: 1,
            factors: BTreeMap::from([(
                "1".to_owned(),
                LoginFactor {
                    factor_type: "mobile_access".to_owned(),
                    custom_display_labels: LoginDisplayLabelSelect::Empty(String::new()),
                },
            )]),
        }
    }

    pub const USER_DEFINED_FACTOR: &'static str = "user_defined";

    /// Some gateways advertise a generic "user_defined" factor whose real meaning is configured on the client side.
    fn factor_types<'a>(&'a self, user_defined_factor: Option<&'a str>) -> impl Iterator<Item = &'a str> {
        self.factors.values().map(move |v| match user_defined_factor {
            Some(factor) if v.factor_type == Self::USER_DEFINED_FACTOR => factor,
            _ => v.factor_type.as_str(),
        })
    }

    pub fn is_multi_factor(&self, user_defined_factor: Option<&str>) -> bool {
        self.factor_types(user_defined_factor).any(|v| v != "certificate")
    }

    pub fn is_certificate(&self, user_defined_factor: Option<&str>) -> bool {
        self.factor_types(user_defined_factor).any(|v| v == "certificate")
    }

    pub fn is_user_defined(&self) -> bool {
        self.factors
            .values()
            .any(|v| v.factor_type == Self::USER_DEFINED_FACTOR)
    }

    pub fn is_identity_provider(&self) -> bool {
        self.factors.values().any(|v| v.factor_type == "identity_provider")
    }

    pub fn is_mobile_access(&self) -> bool {
        self.id == "ma"
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoginFactor {
    pub factor_type: String,
    pub custom_display_labels: LoginDisplayLabelSelect,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum LoginDisplayLabelSelect {
    LoginDisplayLabel(BTreeMap<String, String>),
    Empty(String),
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuthenticationRealm {
    #[serde(rename = "clientType")]
    pub client_type: String,
    #[serde(rename = "oldSessionId")]
    pub old_session_id: String,
    #[serde(rename = "protocolVersion")]
    pub protocol_version: u32,
    pub client_mode: String,
    pub selected_realm_id: String,
    pub secondary_realm_hash: Option<String>,
    pub client_logging_data: Option<ClientLoggingData>,
}

/// The gateway's account of an IPsec authentication step, sent along with the challenge prompt or the auth result.
#[derive(Default, Debug, Clone, PartialEq, Deserialize)]
pub struct MsgObj {
    pub format: Option<String>,
    #[serde(default)]
    pub id: String,
    pub def_msg: Option<String>,
    #[serde(default, deserialize_with = "indexed")]
    pub arguments: Vec<MsgArgument>,
    pub authentication_state: Option<AuthenticationState>,
}

impl NamedObject for MsgObj {
    const NAME: &'static str = "msg_obj";
}

impl FromStr for MsgObj {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.parse::<SExpression>()?.into_named()
    }
}

impl MsgObj {
    /// `VPN_CUMULATE_PROMPT` accumulates messages: with a new factor the first one reports the factor
    /// already passed, so the current one is the last.
    pub fn factor_message(&self) -> Option<&MsgObj> {
        self.arguments.last()?.as_msg_obj()
    }

    pub fn authenticated_user(&self) -> Option<&str> {
        self.arguments
            .first()?
            .as_msg_obj()?
            .arguments
            .first()?
            .as_value()
            .map(String::as_str)
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize, enum_as_inner::EnumAsInner)]
#[serde(try_from = "RawMsgArgument")]
pub enum MsgArgument {
    MsgObj(MsgObj),
    Value(String),
}

#[derive(Deserialize)]
struct RawMsgArgument {
    #[serde(rename = "type")]
    arg_type: String,
    val: SExpression,
}

impl TryFrom<RawMsgArgument> for MsgArgument {
    type Error = anyhow::Error;

    fn try_from(raw: RawMsgArgument) -> Result<Self, Self::Error> {
        match (raw.arg_type.as_str(), raw.val) {
            ("msg_obj", val) => Ok(Self::MsgObj(val.into_named()?)),
            (_, SExpression::Value(value)) => Ok(Self::Value(value)),
            (_, SExpression::Null) => Ok(Self::Value(String::new())),
            (arg_type, _) => anyhow::bail!("Unexpected value for a msg_obj argument of type {arg_type}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthenticationState {
    Challenge,
    NewFactor,
    FailedAttempt,
    #[serde(other)]
    Other,
}

/// Arrays sent as objects with the indices for field names: `(:0 (...) :1 (...))`.
fn indexed<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(BTreeMap::<String, T>::deserialize(deserializer)?
        .into_iter()
        .sorted_by_key(|(index, _)| index.parse::<usize>().unwrap_or(usize::MAX))
        .map(|(_, value)| value)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_settings(mep: &str) -> ClientSettingsResponse {
        format!(
            "(:gw_internal_ip (198.51.100.1)
              :updated_policies (
                :range (:settings (: (:from (10.0.0.0) :to (10.255.255.255))))
                {mep}
              ))"
        )
        .parse::<SExpression>()
        .unwrap()
        .try_into()
        .unwrap()
    }

    #[test]
    fn internal_gateway_ip_is_the_first_ext_interface_of_the_current_gateway() {
        let settings = client_settings(
            ":mep (:settings (
                :current_gateway (gw-b)
                :gateways_summary (
                    :0 (:gateway_name (gw-a) :ext_interfaces (: (192.0.2.1 :netmask (255.255.255.248))))
                    :1 (:gateway_name (gw-b) :ext_interfaces (
                        : (192.0.2.9 :netmask (255.255.255.248))
                        : (192.0.2.10 :netmask (255.255.255.248))
                    ))
                )
            ))",
        );

        assert_eq!(settings.internal_gateway_ip(), Some(Ipv4Addr::new(192, 0, 2, 9)));
    }

    #[test]
    fn internal_gateway_ip_falls_back_to_the_first_gateway() {
        let settings = client_settings(
            ":mep (:settings (:gateways_summary (
                :0 (:gateway_name (gw-a) :ext_interfaces (: (192.0.2.1 :netmask (255.255.255.248))))
            )))",
        );

        assert_eq!(settings.internal_gateway_ip(), Some(Ipv4Addr::new(192, 0, 2, 1)));
    }

    #[test]
    fn internal_gateway_ip_needs_the_mep_policy() {
        assert_eq!(client_settings("").internal_gateway_ip(), None);
        assert_eq!(client_settings(":mep (:name (mep))").internal_gateway_ip(), None);
        assert_eq!(
            client_settings(":mep (:settings (:gateways_summary ()))").internal_gateway_ip(),
            None
        );
        assert_eq!(
            client_settings(":mep (:settings (:gateways_summary (:0 (:gateway_name (gw-a)))))").internal_gateway_ip(),
            None
        );
        assert_eq!(
            client_settings(":mep (:settings (:gateways_summary (:0 (:ext_interfaces ()))))").internal_gateway_ip(),
            None
        );
    }

    #[test]
    fn internal_gateway_ip_with_quotes_in_the_policy() {
        let settings = client_settings(
            r#":mep (:settings (:gateways_summary (
                :0 (:gateway_name (gw-a) :comments (CN="gw-a") :ext_interfaces (: (192.0.2.1 :netmask (255.255.255.248))))
            )))"#,
        );

        assert_eq!(settings.internal_gateway_ip(), Some(Ipv4Addr::new(192, 0, 2, 1)));
    }

    #[test]
    fn auth_error_text() {
        let response = |message: Option<&str>, id: Option<&str>, code: Option<u32>| AuthResponse {
            error_message: message.map(Into::into),
            error_id: id.map(Into::into),
            error_code: code,
            ..Default::default()
        };

        assert_eq!(
            response(Some("Access denied"), Some("CPSC"), Some(101))
                .error_text()
                .as_deref(),
            Some("[101 CPSC] Access denied")
        );
        assert_eq!(
            response(Some("Access denied"), None, Some(101)).error_text().as_deref(),
            Some("[101] Access denied")
        );
        assert_eq!(
            response(Some("Access denied"), None, None).error_text().as_deref(),
            Some("Access denied")
        );
        assert_eq!(response(None, Some("CPSC"), Some(101)).error_text(), None);
    }

    #[test]
    fn auth_error_text_from_a_reply_with_an_empty_error_id() {
        let text = format!(
            "(CCCserverResponse :ResponseHeader (:id (2) :type (UserPass) :session_id () :return_code (600)) \
             :ResponseData (:authn_status (done) :is_authenticated (false) :error_message ({}) :error_id () :error_code (101)))",
            crate::util::snx_obfuscate(b"Access denied")
        );
        let auth = text
            .parse::<SExpression>()
            .unwrap()
            .into_named::<CccServerResponse<AuthResponse>>()
            .unwrap()
            .into_data()
            .unwrap();

        assert_eq!(auth.error_text().as_deref(), Some("[101] Access denied"));
    }

    #[test]
    fn internal_gateway_ip_from_a_full_client_settings_reply() {
        let response = include_str!("../../tests/client_settings.txt")
            .parse::<SExpression>()
            .unwrap()
            .into_named::<CccServerResponse<ClientSettingsResponse>>()
            .unwrap()
            .into_data()
            .unwrap();

        assert_eq!(response.internal_gateway_ip(), Some(Ipv4Addr::new(1, 1, 1, 1)));
    }

    fn logging_data() -> ClientLoggingData {
        ClientLoggingData {
            client_name: Some("snx-rs".to_owned()),
            os_name: Some("Windows".to_owned()),
            device_id: Some("dev id".to_owned()),
            mac_address: Some(StringList(vec![
                "00:11:22:33:44:55".to_owned(),
                "66:77:88:99:aa:bb".to_owned(),
            ])),
            physical_ip: Some(Ipv4Addr::new(192, 168, 1, 2)),
            ..Default::default()
        }
    }

    fn ccc_request(
        request_type: &str,
        session_id: Option<&str>,
        protocol_version: Option<u32>,
        data: RequestData,
    ) -> String {
        let request = CccClientRequest {
            header: RequestHeader {
                id: 7,
                request_type: request_type.to_owned(),
                session_id: session_id.map(Into::into),
                protocol_version,
            },
            data,
        };
        SExpression::from_named(&request).unwrap().to_string()
    }

    #[test]
    fn request_encodings() {
        let cases = [
            (
                ccc_request(
                    "UserPass",
                    None,
                    None,
                    RequestData::Auth(AuthRequest {
                        client_type: "TRAC".to_owned(),
                        endpoint_os: None,
                        username: Some("user".into()),
                        password: Some("pass word".into()),
                        client_logging_data: Some(logging_data()),
                        selected_login_option: Some("vpn_Username_Password".to_owned()),
                    }),
                ),
                AUTH,
            ),
            (
                ccc_request(
                    "MultiChallange",
                    Some("abc"),
                    None,
                    RequestData::MultiChallenge(MultiChallengeRequest {
                        client_type: "TRAC".to_owned(),
                        auth_session_id: "abc".into(),
                        user_input: "123456".into(),
                    }),
                ),
                CHALLENGE,
            ),
            (
                ccc_request(
                    "ClientSettings",
                    Some("abc"),
                    Some(100),
                    RequestData::ClientSettings(Named(ClientSettingsRequest {
                        requested_policies_and_current_versions: PoliciesAndVersions {
                            range: Vec::new(),
                            mep: Some(String::new()),
                        },
                    })),
                ),
                SETTINGS,
            ),
            (
                ccc_request(
                    "ClientSettings",
                    Some("abc"),
                    Some(100),
                    RequestData::ClientSettings(Named(ClientSettingsRequest {
                        requested_policies_and_current_versions: PoliciesAndVersions {
                            range: vec![NetworkRange {
                                from: Ipv4Addr::new(10, 0, 0, 0),
                                to: Ipv4Addr::new(10, 255, 255, 255),
                            }],
                            mep: None,
                        },
                    })),
                ),
                SETTINGS_NO_MEP,
            ),
            (
                ccc_request(
                    "Signout",
                    Some("abc"),
                    Some(100),
                    RequestData::SignOut(SignOutRequest::default()),
                ),
                SIGNOUT,
            ),
            (
                ccc_request(
                    "ClientHello",
                    None,
                    None,
                    RequestData::ClientHello {
                        client_info: ClientInfo {
                            client_type: "TRAC".to_owned(),
                            client_version: 1,
                            client_support_saml: true,
                        },
                    },
                ),
                HELLO,
            ),
            (
                ccc_request(
                    "CertEnrollmentRequest",
                    None,
                    Some(100),
                    RequestData::CertEnrollment(CertEnrollmentRequest {
                        regkey: "key".into(),
                        password: "pw".into(),
                        device_type: String::new(),
                        device_id: String::new(),
                        device_name: String::new(),
                    }),
                ),
                ENROLL,
            ),
            (
                ccc_request(
                    "CertRenewalRequest",
                    None,
                    Some(100),
                    RequestData::CertRenewal(CertRenewalRequest {
                        binary: "0a0b".to_owned(),
                        password: "pw".into(),
                    }),
                ),
                RENEW,
            ),
            (
                SExpression::from_named(&ClientHello {
                    client_version: 1,
                    protocol_version: 1,
                    protocol_minor_version: Some(1),
                    office_mode: OfficeMode {
                        ipaddr: "0.0.0.0".to_owned(),
                        keep_address: Some(false),
                        dns_servers: None,
                        dns_suffix: None,
                    },
                    optional: Some(OptionalRequest {
                        client_type: "TRAC".to_owned(),
                    }),
                    cookie: "x1234".to_owned(),
                })
                .unwrap()
                .to_string(),
                SSL_HELLO,
            ),
            (
                SExpression::from_named(&KeepaliveRequest { id: "0".to_owned() })
                    .unwrap()
                    .to_string(),
                KEEPALIVE,
            ),
            (
                SExpression::from_named(&DisconnectRequest {
                    code: "28".to_owned(),
                    message: Some("User has disconnected.".to_owned()),
                })
                .unwrap()
                .to_string(),
                DISCONNECT,
            ),
            (
                SExpression::from_named(&DisconnectRequest {
                    code: "28".to_owned(),
                    message: None,
                })
                .unwrap()
                .to_string(),
                DISCONNECT_NO_MESSAGE,
            ),
            (
                SExpression::from_value(&AuthenticationRealm {
                    client_type: "TRAC".to_owned(),
                    old_session_id: String::new(),
                    protocol_version: 100,
                    client_mode: "secure_remote".to_owned(),
                    selected_realm_id: "vpn".to_owned(),
                    secondary_realm_hash: Some("hash".to_owned()),
                    client_logging_data: Some(logging_data()),
                })
                .unwrap()
                .to_string(),
                REALM,
            ),
        ];

        for (encoded, expected) in cases {
            assert_eq!(encoded, expected);
        }
    }

    const AUTH: &str = "(CCCclientRequest\n\t:RequestData (\n\t\t:client_logging_data (\n\t\t\t:client_name (snx-rs)\n\t\t\t:device_id (\"dev id\")\n\t\t\t:mac_address (\"00:11:22:33:44:55,66:77:88:99:aa:bb\")\n\t\t\t:os_name (Windows)\n\t\t\t:physical_ip (192.168.1.2))\n\t\t:client_type (TRAC)\n\t\t:password (42362a3e663a372e5d)\n\t\t:selectedLoginOption (vpn_Username_Password)\n\t\t:username (3b213c58))\n\t:RequestHeader (\n\t\t:id (7)\n\t\t:type (UserPass)))";
    const CHALLENGE: &str = "(CCCclientRequest\n\t:RequestData (\n\t\t:auth_session_id (abc)\n\t\t:client_type (TRAC)\n\t\t:user_input (7f737d777d1c))\n\t:RequestHeader (\n\t\t:id (7)\n\t\t:session_id (abc)\n\t\t:type (MultiChallange)))";
    const SETTINGS: &str = "(CCCclientRequest\n\t:RequestData (ClientSettings\n\t\t:requested_policies_and_current_versions (\n\t\t\t:mep ()\n\t\t\t:range (\n)))\n\t:RequestHeader (\n\t\t:id (7)\n\t\t:protocol_version (100)\n\t\t:session_id (abc)\n\t\t:type (ClientSettings)))";
    const SETTINGS_NO_MEP: &str = "(CCCclientRequest\n\t:RequestData (ClientSettings\n\t\t:requested_policies_and_current_versions (\n\t\t\t:range (\n\t\t\t\t: (\n\t\t\t\t\t:from (10.0.0.0)\n\t\t\t\t\t:to (10.255.255.255)))))\n\t:RequestHeader (\n\t\t:id (7)\n\t\t:protocol_version (100)\n\t\t:session_id (abc)\n\t\t:type (ClientSettings)))";
    const SIGNOUT: &str = "(CCCclientRequest\n\t:RequestData ()\n\t:RequestHeader (\n\t\t:id (7)\n\t\t:protocol_version (100)\n\t\t:session_id (abc)\n\t\t:type (Signout)))";
    const HELLO: &str = "(CCCclientRequest\n\t:RequestData (\n\t\t:client_info (\n\t\t\t:client_support_saml (true)\n\t\t\t:client_type (TRAC)\n\t\t\t:client_version (1)))\n\t:RequestHeader (\n\t\t:id (7)\n\t\t:type (ClientHello)))";
    const ENROLL: &str = "(CCCclientRequest\n\t:RequestData (\n\t\t:device_id ()\n\t\t:device_name ()\n\t\t:device_type ()\n\t\t:password (385d)\n\t\t:regkey (3d2a46))\n\t:RequestHeader (\n\t\t:id (7)\n\t\t:protocol_version (100)\n\t\t:type (CertEnrollmentRequest)))";
    const RENEW: &str = "(CCCclientRequest\n\t:RequestData (\n\t\t:binary (0a0b)\n\t\t:password (385d))\n\t:RequestHeader (\n\t\t:id (7)\n\t\t:protocol_version (100)\n\t\t:type (CertRenewalRequest)))";
    const SSL_HELLO: &str = "(client_hello\n\t:OM (\n\t\t:ipaddr (0.0.0.0)\n\t\t:keep_address (false))\n\t:client_version (1)\n\t:cookie (x1234)\n\t:optional (\n\t\t:client_type (TRAC))\n\t:protocol_minor_version (1)\n\t:protocol_version (1))";
    const KEEPALIVE: &str = "(keepalive\n\t:id (0))";
    const DISCONNECT: &str = "(disconnect\n\t:code (28)\n\t:message (\"User has disconnected.\"))";
    const DISCONNECT_NO_MESSAGE: &str = "(disconnect\n\t:code (28))";
    const REALM: &str = "(\n\t:clientType (TRAC)\n\t:client_logging_data (\n\t\t:client_name (snx-rs)\n\t\t:device_id (\"dev id\")\n\t\t:mac_address (\"00:11:22:33:44:55,66:77:88:99:aa:bb\")\n\t\t:os_name (Windows)\n\t\t:physical_ip (192.168.1.2))\n\t:client_mode (secure_remote)\n\t:oldSessionId ()\n\t:protocolVersion (100)\n\t:secondary_realm_hash (hash)\n\t:selected_realm_id (vpn))";

    fn msg_obj(name: &str) -> MsgObj {
        std::fs::read_to_string(format!("tests/msg_obj/{name}.txt"))
            .unwrap()
            .parse()
            .unwrap()
    }

    #[test]
    fn msg_obj_password_challenge() {
        let msg = msg_obj("challenge-password");
        assert_eq!(msg.format.as_deref(), Some("1.0"));
        assert_eq!(msg.id, "VPN_CUMULATE_PROMPT");
        assert_eq!(msg.authentication_state, Some(AuthenticationState::Challenge));

        let factor = msg.factor_message().unwrap();
        assert_eq!(factor.id, "CPSC_INTERNAL_ENTER_PASSWORD");
        assert_eq!(factor.def_msg.as_deref(), Some("password: "));
        assert!(factor.arguments.is_empty());
        assert_eq!(msg.authenticated_user(), None);
    }

    #[test]
    fn msg_obj_saml_challenge() {
        let msg = msg_obj("challenge-saml");
        assert_eq!(msg.authentication_state, Some(AuthenticationState::Challenge));

        let url = "https://vpn.example.com/saml-vpn/spPortal/ServiceProviderTabs?realm=vpn_Azure_Authentication&session=abcdef0123456789";
        let factor = msg.factor_message().unwrap();
        assert_eq!(factor.id, "CPSC_SP_URL");
        assert_eq!(factor.def_msg.as_deref(), Some(url));
        assert_eq!(factor.arguments, [MsgArgument::Value(url.to_owned())]);
    }

    #[test]
    fn msg_obj_new_factor_challenge() {
        let msg = msg_obj("challenge-dynamic-id");
        assert_eq!(msg.authentication_state, Some(AuthenticationState::NewFactor));
        assert_eq!(msg.arguments.len(), 2);

        let factors = msg
            .arguments
            .iter()
            .map(|arg| arg.as_msg_obj().unwrap().id.as_str())
            .collect::<Vec<_>>();
        assert_eq!(factors, ["CPSC_INTERNAL_USER_AUTHENTICATED", "CPSC_DID_OTP_REQUIRED"]);
        assert_eq!(msg.authenticated_user(), Some("user@example.com"));

        let factor = msg.factor_message().unwrap();
        assert_eq!(factor.id, "CPSC_DID_OTP_REQUIRED");
        assert_eq!(factor.def_msg.as_deref(), Some("DynamicID password "));
    }

    #[test]
    fn msg_obj_success() {
        let msg = msg_obj("success-password");
        assert_eq!(msg.authentication_state, None);
        assert_eq!(msg.factor_message().unwrap().id, "CPSC_DID_USER_AUTHENTICATED");
        assert_eq!(msg.authenticated_user(), Some("user@example.com"));

        let msg = msg_obj("success-saml");
        assert_eq!(msg.factor_message().unwrap().id, "CPSC_SP_USER_AUTHENTICATED");
        assert_eq!(msg.authenticated_user(), Some("User.Name@example.com"));
    }

    #[test]
    fn msg_obj_failure() {
        let msg = msg_obj("failure");
        assert_eq!(msg.authentication_state, None);

        let factor = msg.factor_message().unwrap();
        assert_eq!(factor.id, "CPSC_RADIUS_ACCESS_DENIED");
        assert_eq!(
            factor.def_msg.as_deref(),
            Some("Access denied - wrong user name or password \n")
        );
        assert_eq!(msg.authenticated_user(), None);
    }

    #[test]
    fn msg_obj_arguments_are_ordered_by_index() {
        let msg = (0..12).map(|i| format!(":{i} (:type (int) :val ({i}))")).join(" ");
        let msg = format!("(msg_obj :id (X) :arguments ({msg}) :authentication_state (unknown))")
            .parse::<MsgObj>()
            .unwrap();

        let values = msg
            .arguments
            .iter()
            .map(|arg| arg.as_value().unwrap().as_str())
            .collect::<Vec<_>>();
        assert_eq!(values, (0..12).map(|i| i.to_string()).collect::<Vec<_>>());
        assert_eq!(msg.authentication_state, Some(AuthenticationState::Other));
    }

    #[test]
    fn msg_obj_requires_its_name() {
        assert!("(other :id (X))".parse::<MsgObj>().is_err());
        assert!(
            "(msg_obj :id (X) :arguments (:0 (:type (msg_obj) :val (other :id (Y)))))"
                .parse::<MsgObj>()
                .is_err()
        );
    }
}
