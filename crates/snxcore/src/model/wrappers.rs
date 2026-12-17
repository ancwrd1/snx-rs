use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};

/// String separated with commas or semicolons
#[derive(Default, Clone, PartialEq)]
pub struct StringList(pub Vec<String>);

impl Serialize for StringList {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.0.join(",").serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for StringList {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Ok(Self(
            String::deserialize(deserializer)?
                .split([',', ';'])
                .map(ToOwned::to_owned)
                .collect(),
        ))
    }
}

impl From<Vec<String>> for StringList {
    fn from(value: Vec<String>) -> Self {
        Self(value)
    }
}

impl From<StringList> for Vec<String> {
    fn from(value: StringList) -> Self {
        value.0
    }
}

impl fmt::Debug for StringList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        std::fmt::Debug::fmt(&self.0, f)
    }
}

/// An obfuscated string which is used in CheckPoint VPN protocol to send and receive secrets.
#[derive(Default, Clone, PartialEq)]
pub struct ObfuscatedString(pub String);

impl Serialize for ObfuscatedString {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        crate::util::snx_obfuscate(self.0.as_bytes()).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ObfuscatedString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let decrypted = crate::util::snx_deobfuscate(s).map_err(Error::custom)?;
        Ok(Self(String::from_utf8_lossy(&decrypted).into_owned()))
    }
}

impl From<String> for ObfuscatedString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<ObfuscatedString> for String {
    fn from(value: ObfuscatedString) -> Self {
        value.0
    }
}

impl<'a> From<&'a str> for ObfuscatedString {
    fn from(value: &'a str) -> Self {
        Self(value.to_owned())
    }
}

impl fmt::Display for ObfuscatedString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "****")
    }
}

impl fmt::Debug for ObfuscatedString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "****")
    }
}

#[derive(Default, Clone, PartialEq)]
pub struct SessionId(pub String);

impl SessionId {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl Serialize for SessionId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SessionId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Ok(Self(String::deserialize(deserializer)?))
    }
}

impl From<String> for SessionId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<SessionId> for String {
    fn from(value: SessionId) -> Self {
        value.0
    }
}

impl<'a> From<&'a str> for SessionId {
    fn from(value: &'a str) -> Self {
        Self(value.to_owned())
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl fmt::Debug for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_string_list() {
        #[derive(Serialize, Deserialize, PartialEq, Debug)]
        struct Data {
            field: StringList,
        }

        let data = Data {
            field: StringList(vec!["a".to_owned(), "b".to_owned(), "c".to_owned()]),
        };

        let serialized = serde_json::to_string(&data).unwrap();
        assert_eq!(serialized, r#"{"field":"a,b,c"}"#);

        let deserialized = serde_json::from_str::<Data>(&serialized).unwrap();
        assert_eq!(deserialized, data);

        let deserialized = serde_json::from_str::<Data>(r#"{"field":"a;b;c"}"#).unwrap();
        assert_eq!(deserialized, data);
    }

    #[test]
    fn test_obfuscated_string() {
        #[derive(Serialize, Deserialize, PartialEq, Debug)]
        struct Data {
            field: ObfuscatedString,
        }

        let data = Data {
            field: ObfuscatedString("foo".to_owned()),
        };

        let serialized = serde_json::to_string(&data).unwrap();
        assert_eq!(
            serialized,
            format!("{{\"field\":\"{}\"}}", crate::util::snx_obfuscate("foo".as_bytes()))
        );

        let deserialized = serde_json::from_str::<Data>(&serialized).unwrap();
        assert_eq!(deserialized, data);
    }
}
