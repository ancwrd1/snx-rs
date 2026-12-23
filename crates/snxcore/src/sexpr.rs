use std::{borrow::Cow, collections::BTreeMap, fmt, str::FromStr};

use anyhow::{Context, anyhow};
use i18n::tr;
use pest::{Parser, iterators::Pairs};
use pest_derive::Parser;
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{DeserializeOwned, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor},
};

mod de;
mod named;
mod ser;

use named::NAMED_MARKER;
pub use named::{Named, NamedObject};

/// Lets an `SExpression` be a field of a deserialized type. Object names reach the visitor as enum variant names.
const RAW_MARKER: &str = "$snxcore::sexpr::SExpression";

/// Fields kept out of the log: passwords, whose obfuscation is trivial to undo, and whatever lets its holder take over
/// a session. `active_key` is the cookie of an SSL tunnel, `binary` a PKCS#12 file with the private key.
const SECRET_FIELDS: &[&str] = &[
    "session_id",
    "auth_session_id",
    "old_session_id",
    "active_key",
    "cookie",
    "password",
    "user_input",
    "regkey",
    "binary",
];

type RulePairs<'a> = Pairs<'a, Rule>;

#[derive(Parser)]
#[grammar = "sexpr.pest"]
struct SExpressionParser;

pub trait SPath<'a> {
    fn path(&self) -> impl Iterator<Item = &'a str> + '_;
}

impl<'a> SPath<'a> for &'a str {
    fn path(&self) -> impl Iterator<Item = &'a str> + '_ {
        self.split(":")
    }
}

impl<'a> SPath<'a> for &'_ [&'a str] {
    fn path(&self) -> impl Iterator<Item = &'a str> + '_ {
        self.iter().copied()
    }
}

impl<'a, const N: usize> SPath<'a> for [&'a str; N] {
    fn path(&self) -> impl Iterator<Item = &'a str> + '_ {
        self.iter().copied()
    }
}

#[derive(Debug, Clone, PartialEq, enum_as_inner::EnumAsInner)]
pub enum SExpression {
    Null,
    Value(String),
    Object(Option<String>, BTreeMap<String, SExpression>),
    Array(Vec<SExpression>),
}

impl SExpression {
    pub fn object_name(&self) -> Option<&str> {
        self.as_object().and_then(|(n, _)| n.as_deref())
    }

    /// A copy for the log, without the session cookies.
    pub fn redacted(&self) -> Self {
        match self {
            SExpression::Object(name, fields) => {
                let fields = fields.iter().map(|(key, value)| {
                    let value = match value {
                        SExpression::Value(_) if SECRET_FIELDS.contains(&key.as_str()) => {
                            SExpression::Value("****".to_owned())
                        }
                        other => other.redacted(),
                    };
                    (key.clone(), value)
                });
                SExpression::Object(name.clone(), fields.collect())
            }
            SExpression::Array(items) => SExpression::Array(items.iter().map(Self::redacted).collect()),
            other => other.clone(),
        }
    }

    pub fn from_value<T: Serialize + ?Sized>(value: &T) -> anyhow::Result<Self> {
        Ok(ser::to_sexpr(value)?)
    }

    pub fn from_named<T: NamedObject + Serialize>(value: &T) -> anyhow::Result<Self> {
        Self::from_value(&Named(value))
    }

    pub fn try_into<D: DeserializeOwned>(self) -> anyhow::Result<D> {
        Ok(de::from_sexpr(&self)?)
    }

    pub fn into_named<D: NamedObject + DeserializeOwned>(self) -> anyhow::Result<D> {
        Ok(self.try_into::<Named<D>>()?.0)
    }

    pub fn get<'a, P: SPath<'a>>(&self, path: P) -> Option<&SExpression> {
        self.get_for_parts(path.path())
    }

    fn get_for_parts<'a, I>(&self, parts: I) -> Option<&SExpression>
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut iter = parts.into_iter();

        match iter.next() {
            Some("") => self.get_for_parts(iter),
            Some(name) => match self {
                SExpression::Object(maybe_name, fields)
                    if maybe_name.as_ref().is_some_and(|n| n == name) || maybe_name.is_none() =>
                {
                    let name = if maybe_name.is_none() { Some(name) } else { iter.next() };
                    match name {
                        Some(name) => {
                            for (f_name, f_value) in fields {
                                if f_name == name {
                                    return f_value.get_for_parts(iter);
                                }
                            }
                            None
                        }
                        None => None,
                    }
                }
                SExpression::Array(items) => match name.parse::<usize>() {
                    Ok(index) => items.get(index).and_then(|item| item.get_for_parts(iter)),
                    Err(_) => None,
                },
                _ => None,
            },
            _ => Some(self),
        }
    }

    fn encode_with_level(&self, level: u32) -> Option<String> {
        match self {
            SExpression::Null => None,
            SExpression::Value(value) => Some(format_value(value)),
            SExpression::Object(name, object) => Some(self.encode_object(level, name.as_deref(), object)),
            SExpression::Array(items) => Some(self.encode_array(level, items)),
        }
    }

    fn encode_object<K: AsRef<str>>(
        &self,
        level: u32,
        name: Option<&str>,
        object: &BTreeMap<K, SExpression>,
    ) -> String {
        let fields = object
            .iter()
            .filter_map(|(k, v)| {
                let v = v.encode_with_level(level + 1);
                v.map(|v| format!("{}:{} {}", indent(level + 1), k.as_ref(), v))
            })
            .collect::<Vec<String>>()
            .join("\n");
        format!(
            "({}{}{})",
            maybe_quote(name.unwrap_or("")),
            if fields.is_empty() { "" } else { "\n" },
            fields
        )
    }

    fn encode_array(&self, level: u32, items: &[SExpression]) -> String {
        let formatted_items = items
            .iter()
            .filter_map(|item| {
                let v = item.encode_with_level(level + 1);
                v.map(|v| format!("{}: {}", indent(level + 1), v))
            })
            .collect::<Vec<_>>()
            .join("\n");

        format!("(\n{formatted_items})")
    }
}

impl<'de> Deserialize<'de> for SExpression {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_newtype_struct(RAW_MARKER, RawVisitor)
    }
}

struct RawVisitor;

impl<'de> Visitor<'de> for RawVisitor {
    type Value = SExpression;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        write!(formatter, "an S-expression")
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<SExpression, E> {
        Ok(SExpression::Null)
    }

    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<SExpression, E> {
        Ok(SExpression::Value(v.to_owned()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<SExpression, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element()? {
            items.push(item);
        }
        Ok(SExpression::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<SExpression, A::Error> {
        let mut fields = BTreeMap::new();
        while let Some((key, value)) = map.next_entry()? {
            fields.insert(key, value);
        }
        Ok(SExpression::Object(None, fields))
    }

    fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<SExpression, A::Error> {
        let (name, fields) = data.variant::<String>()?;
        Ok(SExpression::Object(Some(name), fields.newtype_variant()?))
    }
}

impl FromStr for SExpression {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let rules = SExpressionParser::parse(Rule::top, s)?;
        parse_sexpr(rules)
    }
}

impl fmt::Display for SExpression {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.encode_with_level(0).unwrap_or_default())
    }
}

fn maybe_quote(value: &str) -> Cow<'_, str> {
    // Quoted values cannot contain double quotes; Check Point replaces them with single quotes.
    let value = if value.contains('"') {
        Cow::Owned(value.replace('"', "'"))
    } else {
        Cow::Borrowed(value)
    };
    if value.contains(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-' && c != '.') {
        Cow::Owned(format!("\"{value}\""))
    } else {
        value
    }
}

fn format_value(value: &str) -> String {
    format!("({})", maybe_quote(value))
}

fn indent(level: u32) -> String {
    (0..level).map(|_| "\t").collect()
}

fn parse_sexpr(mut pairs: RulePairs) -> anyhow::Result<SExpression> {
    match pairs.next() {
        None => Ok(SExpression::Value(String::new())),
        Some(rule) if rule.as_rule() == Rule::obj => parse_obj(rule.into_inner()),
        Some(rule) if rule.as_rule() == Rule::array => parse_array(rule.into_inner()),
        Some(rule) if rule.as_rule() == Rule::value => parse_value(rule.into_inner()),
        other => Err(anyhow!(tr!("error-invalid-sexpr", value = format!("{:?}", other)))),
    }
}

fn parse_obj(pairs: RulePairs) -> anyhow::Result<SExpression> {
    let mut name: Option<String> = None;
    let mut fields = BTreeMap::new();

    for pair in pairs {
        match pair.as_rule() {
            Rule::ident => {
                name = Some(pair.as_str().trim_matches('"').to_owned());
            }
            Rule::field => {
                let (key, value) = parse_field(pair.into_inner())?;
                fields.insert(key, value);
            }
            _ => anyhow::bail!(tr!("error-invalid-object")),
        }
    }
    Ok(SExpression::Object(name, fields))
}

fn parse_field(mut pairs: RulePairs) -> anyhow::Result<(String, SExpression)> {
    let rule = pairs.next().context("Invalid field")?;
    let name = rule.as_str()[1..].to_owned();
    let value = parse_sexpr(pairs)?;
    Ok((name, value))
}

fn parse_array(pairs: RulePairs) -> anyhow::Result<SExpression> {
    let mut array = Vec::new();
    for pair in pairs {
        array.push(parse_sexpr(pair.into_inner())?);
    }
    Ok(SExpression::Array(array))
}

fn parse_value(mut pairs: RulePairs) -> anyhow::Result<SExpression> {
    match pairs.next() {
        Some(pair) if pair.as_rule() == Rule::quoted_str => {
            let value = pair.into_inner().as_str().to_owned();
            Ok(SExpression::Value(value))
        }
        Some(pair) if pair.as_rule() == Rule::simple_val => {
            let value = pair.as_str().to_owned();
            Ok(SExpression::Value(value))
        }
        _ => Err(anyhow!(tr!("error-invalid-value"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    use crate::model::proto::{
        AuthRequest, AuthResponse, CccClientRequest, CccServerResponse, CertEnrollmentRequest, CertRenewalRequest,
        ClientHello, ClientSettingsResponse, HelloReply, MultiChallengeRequest, NetworkRange, RequestData,
        RequestHeader, SignOutRequest,
    };

    #[test]
    fn test_session_cookies_are_redacted() {
        let expr = "(CCCserverResponse :ResponseHeader (:id (2) :session_id (secret)) \
            :ResponseData (:active_key (secret) :authn_status (done) :list (: (:cookie (secret)))))"
            .parse::<SExpression>()
            .unwrap();
        let redacted = expr.redacted();

        assert!(!redacted.to_string().contains("secret"));
        assert_eq!(
            redacted.get("CCCserverResponse:ResponseData:authn_status"),
            Some(&SExpression::Value("done".to_owned()))
        );
        assert!(expr.to_string().contains("secret"));
    }

    #[test]
    fn test_passwords_are_redacted() {
        let requests = [
            RequestData::Auth(AuthRequest {
                password: Some("secret".into()),
                ..Default::default()
            }),
            RequestData::MultiChallenge(MultiChallengeRequest {
                user_input: "secret".into(),
                ..Default::default()
            }),
            RequestData::CertEnrollment(CertEnrollmentRequest {
                regkey: "secret".into(),
                password: "secret".into(),
                ..Default::default()
            }),
            RequestData::CertRenewal(CertRenewalRequest {
                password: "secret".into(),
                ..Default::default()
            }),
        ];
        let obfuscated = crate::util::snx_obfuscate("secret");

        for data in requests {
            let expr = SExpression::from_named(&CccClientRequest {
                header: RequestHeader::default(),
                data,
            })
            .unwrap();

            assert!(expr.to_string().contains(&obfuscated));
            assert!(!expr.redacted().to_string().contains(&obfuscated));
        }
    }

    #[test]
    fn test_certificate_data_is_redacted() {
        let request = SExpression::from_named(&CccClientRequest {
            header: RequestHeader::default(),
            data: RequestData::CertRenewal(CertRenewalRequest {
                binary: "0a0b0c".to_owned(),
                ..Default::default()
            }),
        })
        .unwrap();
        let reply = "(CCCserverResponse :ResponseData (:error_code (0) :binary (0a0b0c)))"
            .parse::<SExpression>()
            .unwrap();

        for expr in [request, reply] {
            assert!(expr.to_string().contains("0a0b0c"));
            assert!(!expr.redacted().to_string().contains("0a0b0c"));
        }
    }

    #[test]
    fn test_parse_client_hello() {
        let data = std::fs::read_to_string("tests/client_hello.txt").unwrap();
        let expr = data.parse::<SExpression>().unwrap();

        println!("{expr:#?}");
        println!("{expr}");

        let hello = expr.into_named::<ClientHello>().unwrap();
        assert_eq!(hello.protocol_minor_version, Some(1));
        assert_eq!(hello.office_mode.keep_address, Some(false));
        assert_eq!(hello.cookie, "x1234567890");
    }

    #[test]
    fn test_parse_hello_reply() {
        let data = std::fs::read_to_string("tests/hello_reply.txt").unwrap();
        let expr = data.parse::<SExpression>().unwrap();

        println!("{expr:#?}");
        println!("{expr}");

        assert_eq!(
            expr.get("hello_reply:range:0:from"),
            Some(&SExpression::Value("10.0.0.0".to_string()))
        );

        assert_eq!(
            expr.get("hello_reply:range:0:to"),
            Some(&SExpression::Value("10.255.255.255".to_string()))
        );

        assert_eq!(
            expr.get("hello_reply:range:1"),
            Some(&SExpression::Object(
                None,
                BTreeMap::from([
                    ("from".to_owned(), SExpression::Value("172.16.0.0".to_string())),
                    ("to".to_owned(), SExpression::Value("172.16.255.255".to_string()))
                ])
            ))
        );

        let reply = expr.into_named::<HelloReply>().unwrap();
        assert_eq!(
            reply.range.unwrap()[1],
            NetworkRange {
                from: "172.16.0.0".parse().unwrap(),
                to: "172.16.255.255".parse().unwrap(),
            }
        );
    }

    #[test]
    fn test_parse_client_request() {
        let data = std::fs::read_to_string("tests/client_request.txt").unwrap();
        let expr = data.parse::<SExpression>().unwrap();
        println!("{expr:#?}");
        println!("{expr}");
    }

    #[test]
    fn test_parse_server_response() {
        let data = std::fs::read_to_string("tests/server_response.txt").unwrap();
        let expr = data.parse::<SExpression>().unwrap();
        println!("{expr:#?}");
        println!("{expr}");

        let auth = expr
            .into_named::<CccServerResponse<AuthResponse>>()
            .unwrap()
            .into_data()
            .unwrap();
        assert_eq!(auth.authn_status, "done");
        assert_eq!(auth.is_authenticated, Some(true));
        assert!(auth.active_key.is_some());
    }

    #[test]
    fn test_parse_array() {
        let data = "(Response :data (: (hello) : (world)))";
        let expr = data.parse::<SExpression>().unwrap();
        assert_eq!(
            expr.get("Response:data").unwrap().as_array().unwrap(),
            &vec![
                SExpression::Value("hello".to_string()),
                SExpression::Value("world".to_string())
            ]
        );
    }

    #[test]
    fn test_empty() {
        #[derive(Serialize)]
        struct Data {
            key: Option<u32>,
        }
        let data = Data { key: None };
        let expr = SExpression::from_value(&data).unwrap();
        assert_eq!(expr.get("key"), Some(&SExpression::Null));
    }

    #[test]
    fn test_quoted_value_from_str() {
        let data = "(Response\n\t:data (\"hello world\"))";
        let expr = data.parse::<SExpression>().unwrap();

        let inner = expr.get("Response:data").unwrap().as_value().unwrap();
        assert_eq!(inner, "hello world");

        let encoded = format!("{expr}");
        assert_eq!(encoded, data);
    }

    #[test]
    fn test_quoted_value_from_pod() {
        #[derive(Serialize)]
        struct Data {
            key: String,
        }
        let data = Data {
            key: "Hello_world!".to_owned(),
        };
        let expr = SExpression::from_value(&data).unwrap();

        let inner = expr.get("key").unwrap().as_value().unwrap();
        assert_eq!(inner, "Hello_world!");

        let encoded = format!("{expr}");
        assert_eq!(encoded, "(\n\t:key (\"Hello_world!\"))");
    }

    #[test]
    fn test_non_quoted_value() {
        #[derive(Serialize)]
        struct Data {
            key: String,
        }
        let data = Data {
            key: "Hello_world".to_owned(),
        };
        let expr = SExpression::from_value(&data).unwrap();

        let inner = expr.get("key").unwrap().as_value().unwrap();
        assert_eq!(inner, "Hello_world");

        let encoded = format!("{expr}");
        assert_eq!(encoded, "(\n\t:key (Hello_world))");
    }

    #[test]
    fn test_signout_request() {
        let req = CccClientRequest {
            header: RequestHeader {
                id: 0,
                request_type: "Signout".to_string(),
                session_id: Some("1234".into()),
                protocol_version: Some(100),
            },
            data: RequestData::SignOut(SignOutRequest::default()),
        };

        let expr = SExpression::from_named(&req).unwrap();
        let s_expr = expr.to_string();
        assert!(s_expr.contains("RequestData ()"));
    }

    #[test]
    fn test_nonhex_which_looks_hex_value() {
        #[derive(Deserialize)]
        struct Data {
            key: String,
        }

        let sexpr = "(:key (AD))".parse::<SExpression>().unwrap();
        let data: Data = sexpr.try_into().unwrap();
        assert_eq!(data.key, "AD");
    }

    #[test]
    fn test_hex_value() {
        #[derive(Deserialize)]
        struct Data {
            key: u32,
        }

        let sexpr = "(:key (0xAD))".parse::<SExpression>().unwrap();
        let data: Data = sexpr.try_into().unwrap();
        assert_eq!(data.key, 0xad);
    }

    #[test]
    fn test_quoted_values_with_special_characters() {
        let expr = r#"(:a ("x (y): z") :b ("it's"))"#.parse::<SExpression>().unwrap();
        assert_eq!(expr.get("a"), Some(&SExpression::Value("x (y): z".to_owned())));
        assert_eq!(expr.get("b"), Some(&SExpression::Value("it's".to_owned())));
        assert_eq!(expr.to_string().parse::<SExpression>().unwrap(), expr);
    }

    #[test]
    fn test_double_quotes_are_encoded_as_single_quotes() {
        let expr = SExpression::Object(
            Some(r#"say "hi""#.to_owned()),
            BTreeMap::from([("a".to_owned(), SExpression::Value(r#"CN="gw", O=x"#.to_owned()))]),
        );
        let encoded = expr.to_string();
        assert_eq!(encoded, "(\"say 'hi'\"\n\t:a (\"CN='gw', O=x\"))");

        let decoded = encoded.parse::<SExpression>().unwrap();
        assert_eq!(decoded.object_name(), Some("say 'hi'"));
        assert_eq!(
            decoded.get(["say 'hi'", "a"]),
            Some(&SExpression::Value("CN='gw', O=x".to_owned()))
        );

        let unquoted = r#"(:a (abc"def))"#.parse::<SExpression>().unwrap();
        assert_eq!(
            unquoted.to_string().parse::<SExpression>().unwrap().get("a"),
            Some(&SExpression::Value("abc'def".to_owned()))
        );
    }

    #[test]
    fn test_unusual_idents() {
        let text = r#"("foo bar" :name ("BUILTIN\administrator"))"#;
        let sexpr = text.parse::<SExpression>().unwrap();
        let encoded = format!("{sexpr}");
        assert!(matches!(sexpr, SExpression::Object(Some(name), attrs)
                if name == "foo bar" && attrs.get("name").unwrap().as_value().unwrap() == "BUILTIN\\administrator"));

        assert_eq!(encoded.replace("\t", "").replace("\n", " "), text);
    }

    #[test]
    fn test_parse_client_settings() {
        let text = include_str!("../tests/client_settings.txt");
        let sexpr = text.parse::<SExpression>().unwrap();
        let encoded = format!("{sexpr}");
        let decoded = encoded.parse::<SExpression>().unwrap();
        assert_eq!(decoded, sexpr);
    }

    fn auth_response(username: &str, server_cn: &str) -> String {
        format!(
            r#"(CCCserverResponse
    :ResponseHeader (
        :id (3)
        :type (MultiChallange)
        :session_id (abcdef)
        :return_code (600)
    )
    :ResponseData (
        :authn_status (done)
        :is_authenticated (true)
        :server_fingerprint ()
        :server_cn ({server_cn})
        :session_id (abcdef)
        :active_key_timeout (28800)
        :username ({username})
    )
)"#
        )
    }

    fn parse_auth_response(username: &str, server_cn: &str) -> AuthResponse {
        auth_response(username, server_cn)
            .parse::<SExpression>()
            .unwrap()
            .into_named::<CccServerResponse<AuthResponse>>()
            .unwrap()
            .into_data()
            .unwrap()
    }

    #[test]
    fn test_auth_response_numeric_strings() {
        let auth = parse_auth_response("1234567", "42");
        assert_eq!(auth.username.as_deref(), Some("1234567"));
        assert_eq!(auth.server_cn.as_deref(), Some("42"));
        assert_eq!(auth.server_fingerprint, None);
        assert_eq!(auth.is_authenticated, Some(true));
        assert_eq!(auth.active_key_timeout, Some(28800));
    }

    #[test]
    fn test_auth_response_leading_zeros() {
        let auth = parse_auth_response("0012345", "0x1A");
        assert_eq!(auth.username.as_deref(), Some("0012345"));
        assert_eq!(auth.server_cn.as_deref(), Some("0x1A"));
    }

    #[test]
    fn test_auth_response_alphanumeric_strings() {
        let auth = parse_auth_response("user1", "gw.example.com");
        assert_eq!(auth.username.as_deref(), Some("user1"));
        assert_eq!(auth.server_cn.as_deref(), Some("gw.example.com"));
    }

    #[test]
    fn test_auth_response_boolean_string() {
        let auth = parse_auth_response("true", "false");
        assert_eq!(auth.username.as_deref(), Some("true"));
        assert_eq!(auth.server_cn.as_deref(), Some("false"));
    }

    #[test]
    fn test_header_fields() {
        let response = auth_response("user", "cn")
            .parse::<SExpression>()
            .unwrap()
            .into_named::<CccServerResponse<AuthResponse>>()
            .unwrap();
        assert_eq!(response.header.id.as_deref(), Some("3"));
        assert_eq!(response.header.return_code, 600);
        assert_eq!(response.header.session_id.0, "abcdef");
    }

    #[test]
    fn test_empty_response_data_is_an_error() {
        let text = "(CCCserverResponse :ResponseHeader (:id () :type (UserPass) :session_id () :return_code (403)) :ResponseData ())";
        let response = text
            .parse::<SExpression>()
            .unwrap()
            .into_named::<CccServerResponse<AuthResponse>>()
            .unwrap();
        assert_eq!(response.header.id, None);

        let text = text.replace(":id ()", ":id (-1)");
        let response = text
            .parse::<SExpression>()
            .unwrap()
            .into_named::<CccServerResponse<AuthResponse>>()
            .unwrap();
        assert_eq!(response.header.id.as_deref(), Some("-1"));
        let err = response.into_data().unwrap_err();
        assert!(err.to_string().contains("403"));
    }

    #[test]
    fn test_wrong_response_type_is_an_error() {
        let text = auth_response("user", "cn").parse::<SExpression>().unwrap();
        assert!(text.into_named::<CccServerResponse<ClientSettingsResponse>>().is_err());
    }

    #[test]
    fn test_typed_values() {
        #[derive(Deserialize)]
        struct Data {
            text: String,
            number: u16,
            signed: i32,
            hex: u32,
            flag: bool,
            float: f64,
            empty: Option<u32>,
            missing: Option<u32>,
            list: Vec<String>,
            empty_list: Vec<String>,
        }

        let data: Data = "(:text (007) :number (0080) :signed (-5) :hex (0x10) :flag (false) :float (1.5) :empty () :list (: (1) : (b)) :empty_list ())"
            .parse::<SExpression>()
            .unwrap()
            .try_into()
            .unwrap();

        assert_eq!(data.text, "007");
        assert_eq!(data.number, 80);
        assert_eq!(data.signed, -5);
        assert_eq!(data.hex, 16);
        assert!(!data.flag);
        assert_eq!(data.float, 1.5);
        assert_eq!(data.empty, None);
        assert_eq!(data.missing, None);
        assert_eq!(data.list, ["1", "b"]);
        assert!(data.empty_list.is_empty());
    }

    #[test]
    fn test_invalid_values() {
        #[derive(Deserialize, Debug)]
        struct Number {
            #[allow(dead_code)]
            key: u8,
        }
        #[derive(Deserialize, Debug)]
        struct Flag {
            #[allow(dead_code)]
            key: bool,
        }

        let parse = |text: &str| text.parse::<SExpression>().unwrap();
        assert!(parse("(:key (abc))").try_into::<Number>().is_err());
        assert!(parse("(:key (256))").try_into::<Number>().is_err());
        assert!(parse("(:key ())").try_into::<Number>().is_err());
        assert!(parse("(:key (1))").try_into::<Flag>().is_err());
    }

    #[test]
    fn test_untyped_values_are_strings() {
        #[derive(Deserialize, Debug, PartialEq)]
        #[serde(untagged)]
        enum Untyped {
            Text(String),
            List(Vec<Untyped>),
            Map(BTreeMap<String, Untyped>),
        }

        let value: Untyped = "(:a (1) :b (true) :c (: (x)) :d (name :e (2)))"
            .parse::<SExpression>()
            .unwrap()
            .try_into()
            .unwrap();
        let text = |v: &str| Untyped::Text(v.to_owned());
        assert_eq!(
            value,
            Untyped::Map(BTreeMap::from([
                ("a".to_owned(), text("1")),
                ("b".to_owned(), text("true")),
                ("c".to_owned(), Untyped::List(vec![text("x")])),
                (
                    "d".to_owned(),
                    Untyped::Map(BTreeMap::from([("e".to_owned(), text("2"))]))
                ),
            ]))
        );
    }

    #[derive(Serialize, Deserialize, Debug, Default, PartialEq)]
    struct Inner {
        value: u32,
    }

    impl NamedObject for Inner {
        const NAME: &'static str = "inner";
    }

    #[derive(Serialize, Deserialize, Debug, Default, PartialEq)]
    struct Outer {
        id: u32,
        inner: Named<Inner>,
    }

    #[derive(Deserialize, Debug)]
    struct WithRaw {
        raw: Option<SExpression>,
    }

    impl NamedObject for Outer {
        const NAME: &'static str = "outer";
    }

    #[test]
    fn test_named_objects_roundtrip() {
        let outer = Outer {
            id: 1,
            inner: Named(Inner { value: 2 }),
        };

        let expr = SExpression::from_named(&outer).unwrap();
        assert_eq!(expr.object_name(), Some("outer"));
        assert_eq!(expr.get("outer:inner").unwrap().object_name(), Some("inner"));
        assert_eq!(expr.to_string(), "(outer\n\t:id (1)\n\t:inner (inner\n\t\t:value (2)))");

        let decoded = expr.to_string().parse::<SExpression>().unwrap();
        assert_eq!(decoded.into_named::<Outer>().unwrap(), outer);
    }

    #[test]
    fn test_named_object_without_fields() {
        #[derive(Serialize, Deserialize, Debug, Default, PartialEq)]
        struct Empty {}

        impl NamedObject for Empty {
            const NAME: &'static str = "empty";
        }

        let expr = SExpression::from_named(&Empty {}).unwrap();
        assert_eq!(expr.to_string(), "(empty)");
        assert_eq!(
            expr.to_string()
                .parse::<SExpression>()
                .unwrap()
                .into_named::<Empty>()
                .unwrap(),
            Empty {}
        );
    }

    #[test]
    fn test_wrong_object_name_is_an_error() {
        let parse = |text: &str| text.parse::<SExpression>().unwrap();

        let err = parse("(other :value (1))").into_named::<Inner>().unwrap_err();
        assert_eq!(err.to_string(), "expected `inner` object, found `other`");

        let err = parse("(:value (1))").into_named::<Inner>().unwrap_err();
        assert_eq!(err.to_string(), "expected `inner` object, found an unnamed object");

        assert!(parse("(: (1))").into_named::<Inner>().is_err());
        assert!(
            parse("(outer :id (1) :inner (other :value (2)))")
                .into_named::<Outer>()
                .is_err()
        );
    }

    #[test]
    fn test_raw_field() {
        let parse = |text: &str| text.parse::<SExpression>().unwrap();

        let source =
            parse(r#"(:raw (:a (: (x) : (y)) :b (name :c (3)) :d (abc"def) :e (192.0.2.1 :netmask (255.255.255.0))))"#);
        let raw = source.clone().try_into::<WithRaw>().unwrap().raw.unwrap();
        assert_eq!(Some(&raw), source.get("raw"));
        assert_eq!(raw.get("d"), Some(&SExpression::Value(r#"abc"def"#.to_owned())));
        assert_eq!(raw.get("e").unwrap().object_name(), Some("192.0.2.1"));

        assert_eq!(parse("(:raw ())").try_into::<WithRaw>().unwrap().raw, None);
        assert_eq!(parse("(:other (1))").try_into::<WithRaw>().unwrap().raw, None);
    }

    #[test]
    fn test_unsupported_values_are_errors() {
        #[derive(Serialize)]
        struct Bytes<'a> {
            #[serde(with = "serde_bytes_like")]
            data: &'a [u8],
        }

        mod serde_bytes_like {
            pub fn serialize<S: serde::Serializer>(data: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_bytes(data)
            }
        }

        assert!(SExpression::from_value(&Bytes { data: b"abc" }).is_err());
        assert!(SExpression::from_value(&BTreeMap::from([((1, 2), "x")])).is_err());
    }
}
