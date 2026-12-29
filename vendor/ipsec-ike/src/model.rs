//! Types shared by the IKEv1 and IKEv2 models.
//!
//! The two versions agree on almost no wire numbering, so each keeps its own
//! registries in `ikev1::model` and [`crate::ikev2::model`]. What
//! lives here is what they do share: the `registry!` macro both are written
//! with, the attribute TLV both encode, and the version-neutral types that the
//! crypto and ESP layers consume once a negotiation has resolved its own wire
//! values.

use std::{fmt, io::Read};

use byteorder::{BigEndian, ReadBytesExt};
use bytes::{BufMut, Bytes, BytesMut};
use secrecy::{SecretSlice, SecretString};

use crate::{
    crypto::{CipherType, DigestType},
    error::Result,
};

/// Check Point vendor ID, sent by both versions to ask the gateway for its
/// proprietary extensions. The version-specific vendor IDs live in
/// `ikev1::model`.
pub const VID_CHECKPOINT: &[u8] = b"\xde\xfb\x99\xe6\x9a\x9f\x1f\x6e\x06\xf1\x50\x06\xb1\xf1\x66\xae";

/// Declares a wire registry: an enum of the values a field is known to take,
/// plus a fallback variant so unknown ones survive a decode/encode cycle
/// unchanged, and the `From` conversions in both directions.
///
/// The fallback is named `Other` unless a different name is given with `as`.
/// Attributes pass through, so `#[derive(Default)]` on the registry and
/// `#[default]` on one variant work as usual.
///
/// ```ignore
/// registry! {
///     /// Exchange types, RFC 7296 §3.1.
///     ExchangeType: u8 {
///         IkeSaInit = 34,
///         IkeAuth = 35,
///     }
/// }
/// ```
macro_rules! registry {
    (
        $(#[$meta:meta])* $name:ident : $repr:ty as $fallback:ident {
            $($(#[$vmeta:meta])* $variant:ident = $value:expr),* $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[non_exhaustive]
        pub enum $name {
            $(
                #[doc = concat!("`", stringify!($value), "`")]
                #[doc = ""]
                $(#[$vmeta])*
                $variant,
            )*
            /// Any other value, as it is on the wire.
            $fallback($repr),
        }

        impl From<$repr> for $name {
            fn from(value: $repr) -> Self {
                match value {
                    $($value => Self::$variant,)*
                    other => Self::$fallback(other),
                }
            }
        }

        impl From<$name> for $repr {
            fn from(value: $name) -> Self {
                match value {
                    $($name::$variant => $value,)*
                    $name::$fallback(other) => other,
                }
            }
        }
    };

    (
        $(#[$meta:meta])* $name:ident : $repr:ty {
            $($(#[$vmeta:meta])* $variant:ident = $value:expr),* $(,)?
        }
    ) => {
        registry! {
            $(#[$meta])* $name : $repr as Other {
                $($(#[$vmeta])* $variant = $value),*
            }
        }
    };
}

pub(crate) use registry;

/// Value of a [`DataAttribute`]: either inline in the header or appended after
/// an explicit length.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum AttributeValue {
    /// A value of two octets, in place of the length
    Short(u16),
    /// A value of any length
    Long(Bytes),
}

/// The attribute TLV both versions encode the same way: RFC 2408 §3.3 for
/// IKEv1 data attributes, RFC 7296 §3.3.5 for IKEv2 transform attributes. The
/// top bit of the type selects between a 2-octet value carried in the length
/// field and a length-prefixed one that follows.
///
/// The IKEv2 configuration payload uses a *different* TLV with no short form;
/// see [`crate::ikev2::payload::ConfigurationAttribute`].
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct DataAttribute {
    /// The type, numbered per context. Without the bit that tells the two forms apart.
    pub attribute_type: u16,
    /// The value.
    pub value: AttributeValue,
}

impl DataAttribute {
    /// An attribute with a two-octet value.
    pub fn short(attribute_type: u16, value: u16) -> Self {
        Self {
            attribute_type,
            value: AttributeValue::Short(value),
        }
    }

    /// An attribute with a value of any length.
    pub fn long(attribute_type: u16, value: Bytes) -> Self {
        Self {
            attribute_type,
            value: AttributeValue::Long(value),
        }
    }

    /// The value, if it is a two-octet one.
    pub fn as_short(&self) -> Option<u16> {
        match self.value {
            AttributeValue::Short(v) => Some(v),
            AttributeValue::Long(_) => None,
        }
    }

    /// The value, if it is not a two-octet one.
    pub fn as_long(&self) -> Option<&Bytes> {
        match self.value {
            AttributeValue::Short(_) => None,
            AttributeValue::Long(ref v) => Some(v),
        }
    }

    /// Encodes the attribute.
    pub fn to_bytes(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(self.len());
        match self.value {
            AttributeValue::Short(v) => {
                buf.put_u16(self.attribute_type | 0x8000);
                buf.put_u16(v);
            }
            AttributeValue::Long(ref v) => {
                buf.put_u16(self.attribute_type);
                buf.put_u16(v.len() as u16);
                buf.put_slice(v);
            }
        }
        buf.freeze()
    }

    /// Length of the encoded attribute.
    pub fn len(&self) -> usize {
        match self.value {
            AttributeValue::Short(_) => 4,
            AttributeValue::Long(ref v) => 4 + v.len(),
        }
    }

    /// Always `false`: an attribute has a header.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Decodes an attribute.
    pub fn parse<R: Read>(reader: &mut R) -> Result<Self> {
        let attribute_type = reader.read_u16::<BigEndian>()?;
        let length_or_value = reader.read_u16::<BigEndian>()?;

        if (attribute_type & 0x8000) != 0 {
            Ok(Self {
                attribute_type: attribute_type & 0x7fff,
                value: AttributeValue::Short(length_or_value),
            })
        } else {
            let mut data = vec![0u8; length_or_value as _];
            reader.read_exact(&mut data)?;
            Ok(Self {
                attribute_type,
                value: AttributeValue::Long(data.into()),
            })
        }
    }
}

/// How the client proves who it is, whichever version negotiates it.
#[derive(Clone, Default)]
#[non_exhaustive]
pub enum Identity {
    /// No credentials of its own: a login with a password
    #[default]
    None,
    /// A key shared with the gateway, which authenticates both sides and takes the place of the gateway's
    /// certificate. IKEv2 only. Anyone who knows the key can pose as the gateway, so one shared by many users
    /// does not authenticate it to any of them.
    PreSharedKey {
        /// The key
        key: SecretSlice<u8>,
    },
    /// A certificate and its private key in a PKCS#12 file
    Pkcs12 {
        /// The contents of the file
        data: Vec<u8>,
        /// The password of the file
        password: SecretString,
        /// Whether the certificate is for the machine, and the user still has to log in
        hybrid_auth: bool,
    },
    /// A certificate and its unencrypted private key in PEM
    Pkcs8 {
        /// The contents of the file
        data: Vec<u8>,
        /// Whether the certificate is for the machine, and the user still has to log in
        hybrid_auth: bool,
    },
    /// A certificate whose private key is on a PKCS#11 token
    #[cfg(feature = "pkcs11")]
    Pkcs11 {
        /// The PKCS#11 module to load, a shared library
        driver_path: std::path::PathBuf,
        /// The PIN of the token
        pin: SecretString,
        /// The `CKA_ID` of the certificate and key. Without it, the first certificate and key found are used
        key_id: Option<Bytes>,
        /// Whether the certificate is for the machine, and the user still has to log in
        hybrid_auth: bool,
    },
    /// A certificate in the certificate store of the system: the local machine's on Windows, the keychain on macOS.
    #[cfg(any(windows, target_os = "macos"))]
    System {
        /// A part of the certificate's subject to find it by.
        common_name: String,
    },
}

/// Keys and passwords are left out.
impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::PreSharedKey { .. } => f.debug_struct("PreSharedKey").finish_non_exhaustive(),
            Self::Pkcs12 { hybrid_auth, .. } => f
                .debug_struct("Pkcs12")
                .field("hybrid_auth", hybrid_auth)
                .finish_non_exhaustive(),
            Self::Pkcs8 { hybrid_auth, .. } => f
                .debug_struct("Pkcs8")
                .field("hybrid_auth", hybrid_auth)
                .finish_non_exhaustive(),
            #[cfg(feature = "pkcs11")]
            Self::Pkcs11 {
                driver_path,
                key_id,
                hybrid_auth,
                ..
            } => f
                .debug_struct("Pkcs11")
                .field("driver_path", driver_path)
                .field("key_id", key_id)
                .field("hybrid_auth", hybrid_auth)
                .finish_non_exhaustive(),
            #[cfg(any(windows, target_os = "macos"))]
            Self::System { common_name } => f.debug_struct("System").field("common_name", common_name).finish(),
        }
    }
}

/// Integrity algorithm for an ESP SA, resolved from whichever IKE version
/// negotiated it.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct EspAuthentication {
    /// The hash function of the HMAC.
    pub digest: DigestType,
    /// Truncated ICV length carried in the packet, which is not always half
    /// the digest size (HMAC-SHA1-160 keeps all 20 octets).
    pub icv_len: usize,
}

/// Keys and algorithms for one ESP SA.
///
/// Deliberately version-neutral: the negotiating session resolves its own wire
/// registry into these crypto types. The two versions cannot share a registry
/// here — `ikev1::model::EspAuthAlgorithm` reads 5 as HMAC-SHA2-256,
/// while the same value in [`crate::ikev2::model::IntegrityAlgorithm`] is
/// AUTH_AES_XCBC_96, which is not an HMAC at all. Carrying a raw transform
/// number would silently select the wrong algorithm for one of the two.
#[derive(Clone, Eq, PartialEq, Default)]
pub struct EspCryptMaterial {
    /// The SPI in the header of each packet.
    pub spi: u32,
    /// The encryption key, with the salt of an AEAD cipher at its end.
    pub sk_e: Bytes,
    /// The integrity key, empty with an AEAD cipher.
    pub sk_a: Bytes,
    /// The cipher.
    pub cipher: CipherType,
    /// `None` for an AEAD cipher, which authenticates its own output.
    pub auth: Option<EspAuthentication>,
}

/// The keys are left out.
impl fmt::Debug for EspCryptMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EspCryptMaterial")
            .field("spi", &format_args!("{:08x}", self.spi))
            .field("cipher", &self.cipher)
            .field("auth", &self.auth)
            .finish_non_exhaustive()
    }
}

impl EspCryptMaterial {
    /// ICV length appended to each ESP packet.
    pub fn icv_len(&self) -> usize {
        match self.auth {
            Some(auth) => auth.icv_len,
            None => self.cipher.icv_len(),
        }
    }
}

/// How to validate internal gateway certificate during IKE AUTH exchange. There is no default: a login without
/// validation has to say so.
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum IkeCertificateValidation {
    /// No certificate validation, which lets anyone on the path pose as the gateway
    None,
    /// By RFC1751-encoded fingerprints
    Fingerprints(Vec<String>),
    /// By a chain to the given root certificates (DER-encoded) alone, or to the system roots when empty
    TrustedIssuers(Vec<Bytes>),
}
