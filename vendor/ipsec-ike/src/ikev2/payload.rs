//! IKEv2 payload structures per RFC 7296 §3.

use std::{
    fmt,
    io::{Cursor, Read},
    net::Ipv4Addr,
};

use byteorder::{BigEndian, ReadBytesExt};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use openssl::x509::{X509, X509Name};
use tracing::trace;

use crate::{
    error::{Context, Result},
    ikev2::model::{
        ATTRIBUTE_TYPE_KEY_LENGTH, AuthMethod, CertificateEncoding, ConfigurationAttributeType, ConfigurationType,
        DhGroup, EncryptionAlgorithm, ExtendedSequenceNumbers, IdentificationType, IntegrityAlgorithm, NotifyType,
        PayloadType, ProtocolId, PseudoRandomFunction, TrafficSelectorType, TransformType,
    },
    model::DataAttribute,
    payload::{BasicPayload, PayloadLike, read_bytes, read_next_payload, read_to_end, write_payload},
};

/// `Last Substruc` value for a proposal followed by another (RFC 7296 §3.3).
const LAST_SUBSTRUC_PROPOSAL: u8 = 2;
/// `Last Substruc` value for a transform followed by another.
const LAST_SUBSTRUC_TRANSFORM: u8 = 3;

/// One transform inside a proposal, RFC 7296 §3.3.2. The meaning of
/// `transform_id` depends on `transform_type`, so it is kept as the raw number
/// with typed accessors.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Transform {
    /// What the transform is for.
    pub transform_type: TransformType,
    /// The algorithm, numbered per type.
    pub transform_id: u16,
    /// The parameters. Only the key length of a cipher is defined.
    pub attributes: Vec<DataAttribute>,
}

impl Transform {
    /// A transform without attributes.
    pub fn new(transform_type: TransformType, transform_id: u16) -> Self {
        Self {
            transform_type,
            transform_id,
            attributes: Vec::new(),
        }
    }

    /// A cipher. `key_len` is in bytes, and `None` for one whose key length is fixed.
    pub fn encryption(algorithm: EncryptionAlgorithm, key_len: Option<u16>) -> Self {
        let mut transform = Self::new(TransformType::EncryptionAlgorithm, algorithm.into());
        if let Some(key_len) = key_len {
            transform
                .attributes
                .push(DataAttribute::short(ATTRIBUTE_TYPE_KEY_LENGTH, key_len * 8));
        }
        transform
    }

    /// A pseudorandom function.
    pub fn prf(algorithm: PseudoRandomFunction) -> Self {
        Self::new(TransformType::PseudoRandomFunction, algorithm.into())
    }

    /// An integrity algorithm.
    pub fn integrity(algorithm: IntegrityAlgorithm) -> Self {
        Self::new(TransformType::IntegrityAlgorithm, algorithm.into())
    }

    /// A Diffie-Hellman group.
    pub fn dh_group(group: DhGroup) -> Self {
        Self::new(TransformType::DiffieHellmanGroup, group.into())
    }

    /// Whether sequence numbers have 64 bits.
    pub fn esn(esn: ExtendedSequenceNumbers) -> Self {
        Self::new(TransformType::ExtendedSequenceNumbers, esn.into())
    }

    /// The cipher, if this is one.
    pub fn as_encryption(&self) -> Option<EncryptionAlgorithm> {
        (self.transform_type == TransformType::EncryptionAlgorithm).then(|| self.transform_id.into())
    }

    /// The pseudorandom function, if this is one.
    pub fn as_prf(&self) -> Option<PseudoRandomFunction> {
        (self.transform_type == TransformType::PseudoRandomFunction).then(|| self.transform_id.into())
    }

    /// The integrity algorithm, if this is one.
    pub fn as_integrity(&self) -> Option<IntegrityAlgorithm> {
        (self.transform_type == TransformType::IntegrityAlgorithm).then(|| self.transform_id.into())
    }

    /// The Diffie-Hellman group, if this is one.
    pub fn as_dh_group(&self) -> Option<DhGroup> {
        (self.transform_type == TransformType::DiffieHellmanGroup).then(|| self.transform_id.into())
    }

    /// Whether sequence numbers have 64 bits, if this is about that.
    pub fn as_esn(&self) -> Option<ExtendedSequenceNumbers> {
        (self.transform_type == TransformType::ExtendedSequenceNumbers).then(|| self.transform_id.into())
    }

    /// Negotiated key length in bytes, from the Key Length attribute.
    pub fn key_len(&self) -> Option<usize> {
        self.attributes
            .iter()
            .find(|a| a.attribute_type == ATTRIBUTE_TYPE_KEY_LENGTH)
            .and_then(|a| a.as_short())
            .map(|bits| bits as usize / 8)
    }

    fn to_bytes(&self, last: bool) -> Bytes {
        let mut buf = BytesMut::with_capacity(self.len());
        buf.put_u8(if last { 0 } else { LAST_SUBSTRUC_TRANSFORM });
        buf.put_u8(0);
        buf.put_u16(self.len() as u16);
        buf.put_u8(self.transform_type.into());
        buf.put_u8(0);
        buf.put_u16(self.transform_id);
        for attribute in &self.attributes {
            buf.put_slice(&attribute.to_bytes());
        }
        buf.freeze()
    }

    /// Full length including the 8-byte transform header.
    pub fn len(&self) -> usize {
        self.attributes.iter().fold(8, |len, a| len + a.len())
    }

    /// Always `false`: a transform has a header.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Returns the transform and whether more follow.
    fn parse<R: Read>(reader: &mut R) -> Result<(Self, bool)> {
        let last_substruc = reader.read_u8()?;
        reader.read_u8()?;
        let length = reader.read_u16::<BigEndian>()?;
        let length = length.checked_sub(8).context("Transform length below header size")?;

        let transform_type = reader.read_u8()?.into();
        reader.read_u8()?;
        let transform_id = reader.read_u16::<BigEndian>()?;

        let mut cursor = Cursor::new(read_bytes(reader, length as usize)?);
        let mut attributes = Vec::new();
        while cursor.has_remaining() {
            attributes.push(DataAttribute::parse(&mut cursor)?);
        }

        Ok((
            Self {
                transform_type,
                transform_id,
                attributes,
            },
            last_substruc != 0,
        ))
    }
}

/// Proposal substructure, RFC 7296 §3.3.1.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Proposal {
    /// The number of the proposal, from 1. A response has that of the proposal chosen.
    pub proposal_num: u8,
    /// The protocol the proposal is for.
    pub protocol_id: ProtocolId,
    /// Empty for the initial IKE proposal, 4 octets for an ESP/AH child SA.
    pub spi: Bytes,
    /// The algorithms. In an offer there may be several of each type, in order of preference.
    pub transforms: Vec<Transform>,
}

impl Proposal {
    /// The first transform of the given type.
    pub fn find(&self, transform_type: TransformType) -> Option<&Transform> {
        self.transforms.iter().find(|t| t.transform_type == transform_type)
    }

    fn to_bytes(&self, last: bool) -> Bytes {
        let mut buf = BytesMut::with_capacity(self.len());
        buf.put_u8(if last { 0 } else { LAST_SUBSTRUC_PROPOSAL });
        buf.put_u8(0);
        buf.put_u16(self.len() as u16);
        buf.put_u8(self.proposal_num);
        buf.put_u8(self.protocol_id.into());
        buf.put_u8(self.spi.len() as u8);
        buf.put_u8(self.transforms.len() as u8);
        buf.put_slice(&self.spi);

        for (i, transform) in self.transforms.iter().enumerate() {
            buf.put_slice(&transform.to_bytes(i + 1 == self.transforms.len()));
        }
        buf.freeze()
    }

    /// Full length including the 8-byte proposal header.
    pub fn len(&self) -> usize {
        self.transforms.iter().fold(8 + self.spi.len(), |len, t| len + t.len())
    }

    /// Always `false`: a proposal has a header.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Returns the proposal and whether more follow.
    fn parse<R: Read>(reader: &mut R) -> Result<(Self, bool)> {
        let last_substruc = reader.read_u8()?;
        reader.read_u8()?;
        let length = reader.read_u16::<BigEndian>()?;
        let length = length.checked_sub(8).context("Proposal length below header size")?;

        let proposal_num = reader.read_u8()?;
        let protocol_id = reader.read_u8()?.into();
        let spi_size = reader.read_u8()?;
        let num_transforms = reader.read_u8()?;

        let mut cursor = Cursor::new(read_bytes(reader, length as usize)?);
        let spi = read_bytes(&mut cursor, spi_size as usize)?;

        let mut transforms = Vec::with_capacity(num_transforms as usize);
        while cursor.has_remaining() {
            let (transform, more) = Transform::parse(&mut cursor)?;
            transforms.push(transform);
            if !more {
                break;
            }
        }

        if transforms.len() != num_transforms as usize {
            bail!(
                "Proposal declares {} transforms but carries {}",
                num_transforms,
                transforms.len()
            );
        }

        Ok((
            Self {
                proposal_num,
                protocol_id,
                spi,
                transforms,
            },
            last_substruc != 0,
        ))
    }
}

/// SA payload, RFC 7296 §3.3. Unlike IKEv1 there is no DOI or situation, and
/// proposals are substructures rather than nested payloads.
#[derive(Debug, Clone, Default, Eq, PartialEq)]
pub struct SecurityAssociationPayload {
    /// The proposals, in order of preference. A response has one.
    pub proposals: Vec<Proposal>,
}

impl PayloadLike for SecurityAssociationPayload {
    fn to_bytes(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(self.len());
        for (i, proposal) in self.proposals.iter().enumerate() {
            buf.put_slice(&proposal.to_bytes(i + 1 == self.proposals.len()));
        }
        buf.freeze()
    }

    fn len(&self) -> usize {
        self.proposals.iter().map(|p| p.len()).sum()
    }

    fn parse<R: Read>(reader: &mut R) -> Result<Self> {
        let mut cursor = Cursor::new(read_to_end(reader)?);
        let mut proposals = Vec::new();

        while cursor.has_remaining() {
            let (proposal, more) = Proposal::parse(&mut cursor)?;
            proposals.push(proposal);
            if !more {
                break;
            }
        }

        Ok(Self { proposals })
    }
}

/// KE payload, RFC 7296 §3.4.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct KeyExchangePayload {
    /// The group of the public key.
    pub dh_group: DhGroup,
    /// The public key.
    pub data: Bytes,
}

impl PayloadLike for KeyExchangePayload {
    fn to_bytes(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(self.len());
        buf.put_u16(self.dh_group.into());
        buf.put_u16(0);
        buf.put_slice(&self.data);
        buf.freeze()
    }

    fn len(&self) -> usize {
        4 + self.data.len()
    }

    fn parse<R: Read>(reader: &mut R) -> Result<Self> {
        let dh_group = reader.read_u16::<BigEndian>()?.into();
        reader.read_u16::<BigEndian>()?;
        Ok(Self {
            dh_group,
            data: read_to_end(reader)?,
        })
    }
}

/// IDi / IDr payload, RFC 7296 §3.5. The IKEv1 protocol and port fields are
/// reserved in IKEv2.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct IdentificationPayload {
    /// What kind of identity this is.
    pub id_type: IdentificationType,
    /// The identity, in the form its kind calls for.
    pub data: Bytes,
}

impl IdentificationPayload {
    /// An identity of any kind.
    pub fn new(id_type: IdentificationType, data: impl Into<Bytes>) -> Self {
        Self {
            id_type,
            data: data.into(),
        }
    }

    /// An IPv4 address.
    pub fn ipv4(address: Ipv4Addr) -> Self {
        Self::new(IdentificationType::Ipv4Address, address.octets().to_vec())
    }

    /// A fully qualified domain name, without a terminator.
    pub fn fqdn(name: impl Into<String>) -> Self {
        Self::new(IdentificationType::Fqdn, name.into())
    }

    /// An RFC 822 e-mail address, without a terminator.
    pub fn email(address: impl Into<String>) -> Self {
        Self::new(IdentificationType::Rfc822Address, address.into())
    }

    /// A DER-encoded X.501 distinguished name, such as
    /// [`ClientCertificate::subject`](crate::certs::ClientCertificate::subject) returns.
    pub fn dn(der: impl Into<Bytes>) -> Self {
        Self::new(IdentificationType::DerAsn1Dn, der)
    }

    /// Opaque octets with a meaning private to the peers.
    pub fn key_id(id: impl Into<Bytes>) -> Self {
        Self::new(IdentificationType::KeyId, id)
    }

    /// Whether both name the same peer. Names are compared without regard to case.
    pub(crate) fn matches(&self, other: &Self) -> bool {
        if self.id_type != other.id_type {
            return false;
        }
        match self.id_type {
            IdentificationType::Fqdn | IdentificationType::Rfc822Address => self.data.eq_ignore_ascii_case(&other.data),
            IdentificationType::DerAsn1Dn => match (X509Name::from_der(&self.data), X509Name::from_der(&other.data)) {
                (Ok(ours), Ok(theirs)) => ours.try_cmp(&theirs).is_ok_and(|order| order.is_eq()),
                _ => false,
            },
            _ => self.data == other.data,
        }
    }

    /// Whether a certificate is for this identity (RFC 4945 §3.1): it is the subject, or a subject alternative
    /// name of the same kind. A `KEY_ID` is never in a certificate.
    pub(crate) fn is_in_certificate(&self, certificate: &X509) -> Result<bool> {
        if self.id_type == IdentificationType::DerAsn1Dn {
            return Ok(self.matches(&Self::dn(certificate.subject_name().to_der()?)));
        }

        let data = self.data.as_ref();
        Ok(certificate.subject_alt_names().is_some_and(|names| {
            names.iter().any(|name| match self.id_type {
                IdentificationType::Fqdn => name
                    .dnsname()
                    .is_some_and(|name| dns_name_covers(name.as_bytes(), data)),
                IdentificationType::Rfc822Address => name
                    .email()
                    .is_some_and(|email| email.as_bytes().eq_ignore_ascii_case(data)),
                IdentificationType::Ipv4Address | IdentificationType::Ipv6Address => name.ipaddress() == Some(data),
                _ => false,
            })
        }))
    }

    /// Whether the data is what the type calls for. Types this crate has no constructor for are not checked.
    pub(crate) fn validate(&self) -> Result<()> {
        match self.id_type {
            IdentificationType::Ipv4Address => {
                ensure!(self.data.len() == 4, "an IPv4 address identity is not 4 octets long")
            }
            IdentificationType::Fqdn | IdentificationType::Rfc822Address => ensure!(
                !self.data.is_empty() && self.data.iter().all(u8::is_ascii_graphic),
                "a {:?} identity is not plain ASCII text",
                self.id_type
            ),
            IdentificationType::DerAsn1Dn => {
                X509Name::from_der(&self.data).context("the identity is not a DER-encoded distinguished name")?;
            }
            IdentificationType::KeyId => ensure!(!self.data.is_empty(), "an empty KEY_ID identity"),
            _ => {}
        }
        Ok(())
    }
}

/// Whether a DNS name in a certificate covers `host`: they are the same, or a wildcard stands for all of the
/// leftmost label (RFC 6125 §6.4.3).
fn dns_name_covers(name: &[u8], host: &[u8]) -> bool {
    match name.strip_prefix(b"*.") {
        Some(domain) => host
            .iter()
            .position(|octet| *octet == b'.')
            .is_some_and(|dot| dot > 0 && host[dot + 1..].eq_ignore_ascii_case(domain)),
        None => name.eq_ignore_ascii_case(host),
    }
}

impl PayloadLike for IdentificationPayload {
    fn to_bytes(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(self.len());
        buf.put_u8(self.id_type.into());
        buf.put_u8(0);
        buf.put_u16(0);
        buf.put_slice(&self.data);
        buf.freeze()
    }

    fn len(&self) -> usize {
        4 + self.data.len()
    }

    fn parse<R: Read>(reader: &mut R) -> Result<Self> {
        let id_type = reader.read_u8()?.into();
        reader.read_u8()?;
        reader.read_u16::<BigEndian>()?;
        Ok(Self {
            id_type,
            data: read_to_end(reader)?,
        })
    }
}

/// CERT / CERTREQ payload, RFC 7296 §3.6 and §3.7.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct CertificatePayload {
    /// The encoding of the data.
    pub encoding: CertificateEncoding,
    /// The certificate, or in a request the hashes of the keys of acceptable authorities.
    pub data: Bytes,
}

impl PayloadLike for CertificatePayload {
    fn to_bytes(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(self.len());
        buf.put_u8(self.encoding.into());
        buf.put_slice(&self.data);
        buf.freeze()
    }

    fn len(&self) -> usize {
        1 + self.data.len()
    }

    fn parse<R: Read>(reader: &mut R) -> Result<Self> {
        Ok(Self {
            encoding: reader.read_u8()?.into(),
            data: read_to_end(reader)?,
        })
    }
}

/// AUTH payload, RFC 7296 §3.8.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct AuthenticationPayload {
    /// How the data was made.
    pub auth_method: AuthMethod,
    /// The signature or MAC.
    pub data: Bytes,
}

impl PayloadLike for AuthenticationPayload {
    fn to_bytes(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(self.len());
        buf.put_u8(self.auth_method.into());
        buf.put_u8(0);
        buf.put_u16(0);
        buf.put_slice(&self.data);
        buf.freeze()
    }

    fn len(&self) -> usize {
        4 + self.data.len()
    }

    fn parse<R: Read>(reader: &mut R) -> Result<Self> {
        let auth_method = reader.read_u8()?.into();
        reader.read_u8()?;
        reader.read_u16::<BigEndian>()?;
        Ok(Self {
            auth_method,
            data: read_to_end(reader)?,
        })
    }
}

/// N payload, RFC 7296 §3.10.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct NotifyPayload {
    /// The protocol of the SA it is about, or `None`.
    pub protocol_id: ProtocolId,
    /// The SPI of the SA it is about, empty if there is none.
    pub spi: Bytes,
    /// What it says.
    pub notify_type: NotifyType,
    /// What goes with the type.
    pub data: Bytes,
}

impl NotifyPayload {
    /// A notification that is not about a child SA.
    pub fn new(notify_type: NotifyType, data: Bytes) -> Self {
        Self {
            protocol_id: ProtocolId::None,
            spi: Bytes::new(),
            notify_type,
            data,
        }
    }
}

impl PayloadLike for NotifyPayload {
    fn to_bytes(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(self.len());
        buf.put_u8(self.protocol_id.into());
        buf.put_u8(self.spi.len() as u8);
        buf.put_u16(self.notify_type.into());
        buf.put_slice(&self.spi);
        buf.put_slice(&self.data);
        buf.freeze()
    }

    fn len(&self) -> usize {
        4 + self.spi.len() + self.data.len()
    }

    fn parse<R: Read>(reader: &mut R) -> Result<Self> {
        let protocol_id = reader.read_u8()?.into();
        let spi_size = reader.read_u8()?;
        let notify_type = reader.read_u16::<BigEndian>()?.into();

        Ok(Self {
            protocol_id,
            spi: read_bytes(reader, spi_size as usize)?,
            notify_type,
            data: read_to_end(reader)?,
        })
    }
}

/// D payload, RFC 7296 §3.11.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct DeletePayload {
    /// The protocol of the SAs.
    pub protocol_id: ProtocolId,
    /// 0 when deleting the IKE SA itself, otherwise 4 for ESP/AH.
    pub spi_size: u8,
    /// The SPIs the sender received on. Empty for the IKE SA.
    pub spis: Vec<Bytes>,
}

impl PayloadLike for DeletePayload {
    fn to_bytes(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(self.len());
        buf.put_u8(self.protocol_id.into());
        buf.put_u8(self.spi_size);
        buf.put_u16(self.spis.len() as u16);
        for spi in &self.spis {
            buf.put_slice(spi);
        }
        buf.freeze()
    }

    fn len(&self) -> usize {
        4 + self.spis.len() * self.spi_size as usize
    }

    fn parse<R: Read>(reader: &mut R) -> Result<Self> {
        let protocol_id = reader.read_u8()?.into();
        let spi_size = reader.read_u8()?;
        let num_spis = reader.read_u16::<BigEndian>()?;

        let mut spis = Vec::with_capacity(num_spis as usize);
        for _ in 0..num_spis {
            spis.push(read_bytes(reader, spi_size as usize)?);
        }

        Ok(Self {
            protocol_id,
            spi_size,
            spis,
        })
    }
}

/// One traffic selector, RFC 7296 §3.13.1.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct TrafficSelector {
    /// The kind of addresses.
    pub ts_type: TrafficSelectorType,
    /// The IP protocol, 0 for all.
    pub ip_protocol_id: u8,
    /// The first port.
    pub start_port: u16,
    /// The last port.
    pub end_port: u16,
    /// The first address.
    pub start_address: Bytes,
    /// The last address.
    pub end_address: Bytes,
}

/// RFC 7296 §3.13.1: this start and end mean OPAQUE, the ports being unavailable, as in later fragments. It is
/// not a range, and only a selector for all ports covers it.
const OPAQUE_PORTS: (u16, u16) = (u16::MAX, 0);
const ANY_PORTS: (u16, u16) = (0, u16::MAX);

fn intersect_ports(a: (u16, u16), b: (u16, u16)) -> Option<(u16, u16)> {
    match (a, b) {
        (OPAQUE_PORTS, OPAQUE_PORTS) | (OPAQUE_PORTS, ANY_PORTS) | (ANY_PORTS, OPAQUE_PORTS) => Some(OPAQUE_PORTS),
        _ => {
            let (start, end) = (a.0.max(b.0), a.1.min(b.1));
            (start <= end).then_some((start, end))
        }
    }
}

impl TrafficSelector {
    /// A selector matching every IPv4 address, port and protocol.
    pub fn any_ipv4() -> Self {
        Self::ipv4_range(Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST)
    }

    /// A selector matching every port and protocol of an inclusive range of IPv4 addresses.
    pub fn ipv4_range(start: Ipv4Addr, end: Ipv4Addr) -> Self {
        Self {
            ts_type: TrafficSelectorType::Ipv4AddrRange,
            ip_protocol_id: 0,
            start_port: 0,
            end_port: u16::MAX,
            start_address: Bytes::copy_from_slice(&start.octets()),
            end_address: Bytes::copy_from_slice(&end.octets()),
        }
    }

    /// The traffic both selectors match, `None` when there is none or either is malformed.
    pub fn intersection(&self, other: &Self) -> Option<Self> {
        let address_len = self.start_address.len();
        if self.ts_type != other.ts_type
            || [&self.end_address, &other.start_address, &other.end_address]
                .iter()
                .any(|address| address.len() != address_len)
        {
            return None;
        }

        // protocol 0 is any protocol
        let ip_protocol_id = match (self.ip_protocol_id, other.ip_protocol_id) {
            (0, protocol) | (protocol, 0) => protocol,
            (ours, theirs) if ours == theirs => ours,
            _ => return None,
        };

        let (start_port, end_port) =
            intersect_ports((self.start_port, self.end_port), (other.start_port, other.end_port))?;

        // addresses are big-endian and of one length, so octet order is numeric order
        let start_address = self.start_address.clone().max(other.start_address.clone());
        let end_address = self.end_address.clone().min(other.end_address.clone());

        (start_address <= end_address).then_some(Self {
            ts_type: self.ts_type,
            ip_protocol_id,
            start_port,
            end_port,
            start_address,
            end_address,
        })
    }

    /// Whether everything `other` matches is matched by this selector too.
    pub fn contains(&self, other: &Self) -> bool {
        self.intersection(other).as_ref() == Some(other)
    }

    /// Encodes the selector.
    pub fn to_bytes(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(self.len());
        buf.put_u8(self.ts_type.into());
        buf.put_u8(self.ip_protocol_id);
        buf.put_u16(self.len() as u16);
        buf.put_u16(self.start_port);
        buf.put_u16(self.end_port);
        buf.put_slice(&self.start_address);
        buf.put_slice(&self.end_address);
        buf.freeze()
    }

    /// Length of the encoded selector.
    pub fn len(&self) -> usize {
        8 + self.start_address.len() + self.end_address.len()
    }

    /// Always `false`: a selector has a header.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Decodes a selector.
    pub fn parse<R: Read>(reader: &mut R) -> Result<Self> {
        let ts_type = reader.read_u8()?.into();
        let ip_protocol_id = reader.read_u8()?;
        let length = reader.read_u16::<BigEndian>()?;
        let start_port = reader.read_u16::<BigEndian>()?;
        let end_port = reader.read_u16::<BigEndian>()?;

        let address_len = length.checked_sub(8).context("Traffic selector too short")? / 2;

        Ok(Self {
            ts_type,
            ip_protocol_id,
            start_port,
            end_port,
            start_address: read_bytes(reader, address_len as usize)?,
            end_address: read_bytes(reader, address_len as usize)?,
        })
    }
}

/// TSi / TSr payload, RFC 7296 §3.13.
#[derive(Debug, Clone, Default, Eq, PartialEq)]
pub struct TrafficSelectorPayload {
    /// The selectors.
    pub selectors: Vec<TrafficSelector>,
}

impl PayloadLike for TrafficSelectorPayload {
    fn to_bytes(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(self.len());
        buf.put_u8(self.selectors.len() as u8);
        buf.put_u8(0);
        buf.put_u16(0);
        for selector in &self.selectors {
            buf.put_slice(&selector.to_bytes());
        }
        buf.freeze()
    }

    fn len(&self) -> usize {
        self.selectors.iter().fold(4, |len, s| len + s.len())
    }

    fn parse<R: Read>(reader: &mut R) -> Result<Self> {
        let num_selectors = reader.read_u8()?;
        reader.read_u8()?;
        reader.read_u16::<BigEndian>()?;

        let mut selectors = Vec::with_capacity(num_selectors as usize);
        for _ in 0..num_selectors {
            selectors.push(TrafficSelector::parse(reader)?);
        }

        Ok(Self { selectors })
    }
}

/// Configuration attribute, RFC 7296 §3.15.1. Note this is *not* the IKEv1
/// attribute TLV: there is no inline short form, only a reserved bit and an
/// explicit length.
#[derive(Clone, Eq, PartialEq)]
pub struct ConfigurationAttribute {
    /// What the attribute is about.
    pub attribute_type: ConfigurationAttributeType,
    /// The value, empty in a request for any.
    pub data: Bytes,
}

/// The session cookie of a Check Point gateway is left out.
impl fmt::Debug for ConfigurationAttribute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("ConfigurationAttribute");
        debug.field("attribute_type", &self.attribute_type);
        match self.attribute_type {
            ConfigurationAttributeType::CccSessionCookie => debug.finish_non_exhaustive(),
            _ => debug.field("data", &self.data).finish(),
        }
    }
}

impl ConfigurationAttribute {
    /// An empty attribute, as sent in a CFG_REQUEST to ask for a value.
    pub fn request(attribute_type: ConfigurationAttributeType) -> Self {
        Self {
            attribute_type,
            data: Bytes::new(),
        }
    }

    /// Encodes the attribute.
    pub fn to_bytes(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(self.len());
        buf.put_u16(u16::from(self.attribute_type) & 0x7fff);
        buf.put_u16(self.data.len() as u16);
        buf.put_slice(&self.data);
        buf.freeze()
    }

    /// Length of the encoded attribute.
    pub fn len(&self) -> usize {
        4 + self.data.len()
    }

    /// Always `false`: an attribute has a header.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Decodes an attribute.
    pub fn parse<R: Read>(reader: &mut R) -> Result<Self> {
        let attribute_type = (reader.read_u16::<BigEndian>()? & 0x7fff).into();
        let length = reader.read_u16::<BigEndian>()?;

        Ok(Self {
            attribute_type,
            data: read_bytes(reader, length as usize)?,
        })
    }
}

/// CP payload, RFC 7296 §3.15: the IKEv2 replacement for the IKEv1 office-mode
/// transaction exchange.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ConfigurationPayload {
    /// Whether this asks for something, answers, sets something or acknowledges it.
    pub cfg_type: ConfigurationType,
    /// The attributes.
    pub attributes: Vec<ConfigurationAttribute>,
}

impl PayloadLike for ConfigurationPayload {
    fn to_bytes(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(self.len());
        buf.put_u8(self.cfg_type.into());
        buf.put_u8(0);
        buf.put_u16(0);
        for attribute in &self.attributes {
            buf.put_slice(&attribute.to_bytes());
        }
        buf.freeze()
    }

    fn len(&self) -> usize {
        self.attributes.iter().fold(4, |len, a| len + a.len())
    }

    fn parse<R: Read>(reader: &mut R) -> Result<Self> {
        let cfg_type = reader.read_u8()?.into();
        reader.read_u8()?;
        reader.read_u16::<BigEndian>()?;

        let mut cursor = Cursor::new(read_to_end(reader)?);
        let mut attributes = Vec::new();
        while cursor.has_remaining() {
            attributes.push(ConfigurationAttribute::parse(&mut cursor)?);
        }

        Ok(Self { cfg_type, attributes })
    }
}

/// A payload of an IKEv2 message.
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum Payload {
    /// The offer or choice of algorithms
    SecurityAssociation(SecurityAssociationPayload),
    /// A Diffie-Hellman public key
    KeyExchange(KeyExchangePayload),
    /// The identity of the initiator
    IdentificationInitiator(IdentificationPayload),
    /// The identity of the responder. In a request, the one the initiator would like
    IdentificationResponder(IdentificationPayload),
    /// A certificate
    Certificate(CertificatePayload),
    /// The authorities whose certificates the sender accepts
    CertificateRequest(CertificatePayload),
    /// The proof of the sender's identity
    Authentication(AuthenticationPayload),
    /// A nonce
    Nonce(BasicPayload),
    /// A notification
    Notify(NotifyPayload),
    /// SAs the sender no longer has
    Delete(DeletePayload),
    /// An extension the sender supports
    VendorId(BasicPayload),
    /// What the child SA carries on the initiator's side
    TrafficSelectorInitiator(TrafficSelectorPayload),
    /// What the child SA carries on the responder's side
    TrafficSelectorResponder(TrafficSelectorPayload),
    /// SK: the raw `IV | ciphertext | ICV` blob. The codec unwraps it.
    Encrypted(BasicPayload),
    /// The initiator's address and what goes with it
    Configuration(ConfigurationPayload),
    /// An EAP packet, see [`EapMessage`](crate::ikev2::eap::EapMessage)
    Eap(BasicPayload),
    /// Any other payload, with its type
    Other(PayloadType, BasicPayload),
}

impl Payload {
    /// Encodes the body, without the generic header.
    pub fn to_bytes(&self) -> Bytes {
        match self {
            Payload::SecurityAssociation(p) => p.to_bytes(),
            Payload::KeyExchange(p) => p.to_bytes(),
            Payload::IdentificationInitiator(p) | Payload::IdentificationResponder(p) => p.to_bytes(),
            Payload::Certificate(p) | Payload::CertificateRequest(p) => p.to_bytes(),
            Payload::Authentication(p) => p.to_bytes(),
            Payload::Notify(p) => p.to_bytes(),
            Payload::Delete(p) => p.to_bytes(),
            Payload::TrafficSelectorInitiator(p) | Payload::TrafficSelectorResponder(p) => p.to_bytes(),
            Payload::Configuration(p) => p.to_bytes(),
            Payload::Nonce(p) | Payload::VendorId(p) | Payload::Encrypted(p) | Payload::Eap(p) => p.to_bytes(),
            Payload::Other(_, p) => p.to_bytes(),
        }
    }

    /// Length of the body, without the generic header.
    pub fn len(&self) -> usize {
        match self {
            Payload::SecurityAssociation(p) => p.len(),
            Payload::KeyExchange(p) => p.len(),
            Payload::IdentificationInitiator(p) | Payload::IdentificationResponder(p) => p.len(),
            Payload::Certificate(p) | Payload::CertificateRequest(p) => p.len(),
            Payload::Authentication(p) => p.len(),
            Payload::Notify(p) => p.len(),
            Payload::Delete(p) => p.len(),
            Payload::TrafficSelectorInitiator(p) | Payload::TrafficSelectorResponder(p) => p.len(),
            Payload::Configuration(p) => p.len(),
            Payload::Nonce(p) | Payload::VendorId(p) | Payload::Encrypted(p) | Payload::Eap(p) => p.len(),
            Payload::Other(_, p) => p.len(),
        }
    }

    // never empty: every payload carries at least its own fixed fields
    /// Whether the body is empty.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// The type of the payload.
    pub fn as_payload_type(&self) -> PayloadType {
        match self {
            Payload::SecurityAssociation(_) => PayloadType::SecurityAssociation,
            Payload::KeyExchange(_) => PayloadType::KeyExchange,
            Payload::IdentificationInitiator(_) => PayloadType::IdentificationInitiator,
            Payload::IdentificationResponder(_) => PayloadType::IdentificationResponder,
            Payload::Certificate(_) => PayloadType::Certificate,
            Payload::CertificateRequest(_) => PayloadType::CertificateRequest,
            Payload::Authentication(_) => PayloadType::Authentication,
            Payload::Nonce(_) => PayloadType::Nonce,
            Payload::Notify(_) => PayloadType::Notify,
            Payload::Delete(_) => PayloadType::Delete,
            Payload::VendorId(_) => PayloadType::VendorId,
            Payload::TrafficSelectorInitiator(_) => PayloadType::TrafficSelectorInitiator,
            Payload::TrafficSelectorResponder(_) => PayloadType::TrafficSelectorResponder,
            Payload::Encrypted(_) => PayloadType::Encrypted,
            Payload::Configuration(_) => PayloadType::Configuration,
            Payload::Eap(_) => PayloadType::ExtensibleAuthentication,
            Payload::Other(t, _) => *t,
        }
    }

    fn parse<R: Read>(payload_type: PayloadType, critical: bool, reader: &mut R) -> Result<Self> {
        Ok(match payload_type {
            PayloadType::SecurityAssociation => {
                Payload::SecurityAssociation(SecurityAssociationPayload::parse(reader)?)
            }
            PayloadType::KeyExchange => Payload::KeyExchange(KeyExchangePayload::parse(reader)?),
            PayloadType::IdentificationInitiator => {
                Payload::IdentificationInitiator(IdentificationPayload::parse(reader)?)
            }
            PayloadType::IdentificationResponder => {
                Payload::IdentificationResponder(IdentificationPayload::parse(reader)?)
            }
            PayloadType::Certificate => Payload::Certificate(CertificatePayload::parse(reader)?),
            PayloadType::CertificateRequest => Payload::CertificateRequest(CertificatePayload::parse(reader)?),
            PayloadType::Authentication => Payload::Authentication(AuthenticationPayload::parse(reader)?),
            PayloadType::Nonce => Payload::Nonce(BasicPayload::parse(reader)?),
            PayloadType::Notify => Payload::Notify(NotifyPayload::parse(reader)?),
            PayloadType::Delete => Payload::Delete(DeletePayload::parse(reader)?),
            PayloadType::VendorId => Payload::VendorId(BasicPayload::parse(reader)?),
            PayloadType::TrafficSelectorInitiator => {
                Payload::TrafficSelectorInitiator(TrafficSelectorPayload::parse(reader)?)
            }
            PayloadType::TrafficSelectorResponder => {
                Payload::TrafficSelectorResponder(TrafficSelectorPayload::parse(reader)?)
            }
            PayloadType::Encrypted => Payload::Encrypted(BasicPayload::parse(reader)?),
            PayloadType::Configuration => Payload::Configuration(ConfigurationPayload::parse(reader)?),
            PayloadType::ExtensibleAuthentication => Payload::Eap(BasicPayload::parse(reader)?),
            other => {
                // RFC 7296 §2.5: an unrecognised payload flagged critical must
                // abort the exchange with UNSUPPORTED_CRITICAL_PAYLOAD.
                if critical {
                    bail!("Unsupported critical payload: {:?}", other);
                }
                Payload::Other(other, BasicPayload::parse(reader)?)
            }
        })
    }

    /// Decodes a chain of payloads whose first is of the given type.
    pub fn parse_all<R: Read>(next_payload: PayloadType, reader: &mut R) -> Result<Vec<Payload>> {
        let mut result = Vec::new();
        let mut payload_type = next_payload;

        while payload_type != PayloadType::None {
            let (next, critical, data) = read_next_payload(reader)?;
            trace!(
                "Parsing IKEv2 payload: type={:?}, size={}, next={:?}",
                payload_type,
                data.len(),
                next
            );
            result.push(Self::parse(payload_type, critical, &mut Cursor::new(data))?);
            payload_type = next;
        }

        Ok(result)
    }

    /// Serialise a payload chain, each payload preceded by its generic header.
    /// The chain always terminates with a Next Payload of `None`, both at the
    /// top level and inside an SK payload (RFC 7296 §3.14).
    pub fn write_all(payloads: &[Payload]) -> Bytes {
        let mut buf = BytesMut::new();

        for (i, payload) in payloads.iter().enumerate() {
            let next = payloads.get(i + 1).map_or(PayloadType::None, |p| p.as_payload_type());
            write_payload(&mut buf, next.into(), &payload.to_bytes());
        }

        buf.freeze()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::payload::CRITICAL_BIT;

    fn round_trip(payloads: Vec<Payload>) -> Vec<Payload> {
        let first = payloads[0].as_payload_type();
        let encoded = Payload::write_all(&payloads);
        let decoded = Payload::parse_all(first, &mut Cursor::new(encoded.clone())).unwrap();

        assert_eq!(decoded, payloads);
        assert_eq!(Payload::write_all(&decoded), encoded, "re-encoding changed the bytes");
        decoded
    }

    fn ike_proposal() -> Proposal {
        Proposal {
            proposal_num: 1,
            protocol_id: ProtocolId::Ike,
            spi: Bytes::new(),
            transforms: vec![
                Transform::encryption(EncryptionAlgorithm::AesCbc, Some(32)),
                Transform::prf(PseudoRandomFunction::HmacSha256),
                Transform::integrity(IntegrityAlgorithm::HmacSha256_128),
                Transform::dh_group(DhGroup::Ecp256),
            ],
        }
    }

    fn esp_proposal() -> Proposal {
        Proposal {
            proposal_num: 2,
            protocol_id: ProtocolId::Esp,
            spi: Bytes::from_static(&[0xaa, 0xbb, 0xcc, 0xdd]),
            transforms: vec![
                Transform::encryption(EncryptionAlgorithm::AesGcm16, Some(32)),
                Transform::esn(ExtendedSequenceNumbers::None),
            ],
        }
    }

    #[test]
    fn test_security_association_round_trip() {
        let sa = SecurityAssociationPayload {
            proposals: vec![ike_proposal(), esp_proposal()],
        };

        let decoded = round_trip(vec![Payload::SecurityAssociation(sa)]);
        let Payload::SecurityAssociation(sa) = &decoded[0] else {
            panic!("wrong payload type")
        };

        assert_eq!(sa.proposals.len(), 2);
        assert_eq!(sa.proposals[1].spi, Bytes::from_static(&[0xaa, 0xbb, 0xcc, 0xdd]));

        let encr = sa.proposals[0].find(TransformType::EncryptionAlgorithm).unwrap();
        assert_eq!(encr.as_encryption(), Some(EncryptionAlgorithm::AesCbc));
        assert_eq!(encr.key_len(), Some(32));
        assert_eq!(encr.as_prf(), None, "accessors are typed by transform type");

        assert_eq!(
            sa.proposals[0]
                .find(TransformType::DiffieHellmanGroup)
                .unwrap()
                .as_dh_group(),
            Some(DhGroup::Ecp256)
        );
        assert_eq!(
            sa.proposals[1]
                .find(TransformType::ExtendedSequenceNumbers)
                .unwrap()
                .as_esn(),
            Some(ExtendedSequenceNumbers::None)
        );
        assert_eq!(sa.proposals[1].find(TransformType::PseudoRandomFunction), None);
    }

    /// The Key Length attribute is expressed in bits on the wire.
    #[test]
    fn test_key_length_attribute_is_in_bits() {
        let transform = Transform::encryption(EncryptionAlgorithm::AesCbc, Some(32));

        assert_eq!(transform.attributes[0].as_short(), Some(256));
        assert_eq!(transform.key_len(), Some(32));
        assert_eq!(&transform.attributes[0].to_bytes()[..], &[0x80, 0x0e, 0x01, 0x00]);

        assert_eq!(
            Transform::encryption(EncryptionAlgorithm::DesEde3Cbc, None).key_len(),
            None
        );
    }

    #[test]
    fn test_last_substruc_marks_the_final_entry() {
        let sa = SecurityAssociationPayload {
            proposals: vec![ike_proposal(), esp_proposal()],
        };
        let bytes = sa.to_bytes();

        // first proposal is followed by another, second is last
        assert_eq!(bytes[0], 2);
        let second = ike_proposal().len();
        assert_eq!(bytes[second], 0);

        // within a proposal, transforms chain with 3 and end with 0
        assert_eq!(bytes[8], 3);
        let last_transform = ike_proposal().len() - ike_proposal().transforms.last().unwrap().len();
        assert_eq!(bytes[last_transform], 0);
    }

    #[test]
    fn test_basic_payloads_round_trip() {
        round_trip(vec![
            Payload::Nonce(BasicPayload::new(Bytes::from_static(&[0x11; 32]))),
            Payload::VendorId(BasicPayload::new(Bytes::from_static(b"vendor"))),
            Payload::Eap(BasicPayload::new(Bytes::from_static(&[1, 2, 3]))),
            Payload::Encrypted(BasicPayload::new(Bytes::from_static(&[9; 40]))),
        ]);
    }

    #[test]
    fn test_key_exchange_and_identification_round_trip() {
        round_trip(vec![
            Payload::KeyExchange(KeyExchangePayload {
                dh_group: DhGroup::Ecp256,
                data: Bytes::from(vec![0x42; 64]),
            }),
            Payload::IdentificationInitiator(IdentificationPayload {
                id_type: IdentificationType::Rfc822Address,
                data: Bytes::from_static(b"user@example.com"),
            }),
            Payload::IdentificationResponder(IdentificationPayload {
                id_type: IdentificationType::Ipv4Address,
                data: Bytes::from_static(&[10, 0, 0, 1]),
            }),
        ]);
    }

    #[test]
    fn test_certificate_and_auth_round_trip() {
        round_trip(vec![
            Payload::Certificate(CertificatePayload {
                encoding: CertificateEncoding::X509CertificateSignature,
                data: Bytes::from(vec![0x30; 100]),
            }),
            Payload::CertificateRequest(CertificatePayload {
                encoding: CertificateEncoding::X509CertificateSignature,
                data: Bytes::from(vec![0x77; 20]),
            }),
            Payload::Authentication(AuthenticationPayload {
                auth_method: AuthMethod::DigitalSignature,
                data: Bytes::from(vec![0x5a; 256]),
            }),
        ]);
    }

    #[test]
    fn test_notify_round_trip_with_and_without_spi() {
        let decoded = round_trip(vec![
            Payload::Notify(NotifyPayload::new(
                NotifyType::NatDetectionSourceIp,
                Bytes::from(vec![0x11; 20]),
            )),
            Payload::Notify(NotifyPayload {
                protocol_id: ProtocolId::Esp,
                spi: Bytes::from_static(&[1, 2, 3, 4]),
                notify_type: NotifyType::RekeySa,
                data: Bytes::new(),
            }),
            Payload::Notify(NotifyPayload::new(NotifyType::Cookie, Bytes::from(vec![0xc0; 64]))),
        ]);

        let Payload::Notify(notify) = &decoded[1] else {
            panic!("wrong payload type")
        };
        assert_eq!(notify.spi, Bytes::from_static(&[1, 2, 3, 4]));
        assert_eq!(notify.protocol_id, ProtocolId::Esp);
    }

    #[test]
    fn test_delete_round_trip() {
        round_trip(vec![
            // deleting the IKE SA carries no SPIs
            Payload::Delete(DeletePayload {
                protocol_id: ProtocolId::Ike,
                spi_size: 0,
                spis: Vec::new(),
            }),
            Payload::Delete(DeletePayload {
                protocol_id: ProtocolId::Esp,
                spi_size: 4,
                spis: vec![Bytes::from_static(&[1, 2, 3, 4]), Bytes::from_static(&[5, 6, 7, 8])],
            }),
        ]);
    }

    #[test]
    fn test_traffic_selector_round_trip() {
        let decoded = round_trip(vec![
            Payload::TrafficSelectorInitiator(TrafficSelectorPayload {
                selectors: vec![TrafficSelector::any_ipv4()],
            }),
            Payload::TrafficSelectorResponder(TrafficSelectorPayload {
                selectors: vec![
                    TrafficSelector {
                        ts_type: TrafficSelectorType::Ipv4AddrRange,
                        ip_protocol_id: 6,
                        start_port: 443,
                        end_port: 443,
                        start_address: Bytes::from_static(&[10, 0, 0, 1]),
                        end_address: Bytes::from_static(&[10, 0, 0, 255]),
                    },
                    TrafficSelector {
                        ts_type: TrafficSelectorType::Ipv6AddrRange,
                        ip_protocol_id: 0,
                        start_port: 0,
                        end_port: u16::MAX,
                        start_address: Bytes::from(vec![0u8; 16]),
                        end_address: Bytes::from(vec![0xffu8; 16]),
                    },
                ],
            }),
        ]);

        let Payload::TrafficSelectorResponder(ts) = &decoded[1] else {
            panic!("wrong payload type")
        };
        // the address width is derived from the selector length, per selector
        assert_eq!(ts.selectors[0].start_address.len(), 4);
        assert_eq!(ts.selectors[1].start_address.len(), 16);
    }

    #[test]
    fn test_configuration_round_trip() {
        let decoded = round_trip(vec![
            Payload::Configuration(ConfigurationPayload {
                cfg_type: ConfigurationType::Request,
                attributes: vec![
                    ConfigurationAttribute::request(ConfigurationAttributeType::InternalIp4Address),
                    ConfigurationAttribute::request(ConfigurationAttributeType::InternalIp4Netmask),
                    ConfigurationAttribute::request(ConfigurationAttributeType::InternalIp4Dns),
                ],
            }),
            Payload::Configuration(ConfigurationPayload {
                cfg_type: ConfigurationType::Reply,
                attributes: vec![ConfigurationAttribute {
                    attribute_type: ConfigurationAttributeType::InternalIp4Address,
                    data: Bytes::from_static(&[10, 1, 2, 3]),
                }],
            }),
        ]);

        let Payload::Configuration(cfg) = &decoded[0] else {
            panic!("wrong payload type")
        };
        // a CFG_REQUEST asks with zero-length attributes
        assert!(cfg.attributes.iter().all(|a| a.data.is_empty()));
        assert_eq!(&cfg.attributes[0].to_bytes()[..], &[0x00, 0x01, 0x00, 0x00]);
    }

    /// Unlike the IKEv1 attribute TLV there is no inline short form: the
    /// reserved top bit stays clear and the length is always explicit.
    #[test]
    fn test_configuration_attribute_is_not_an_ikev1_tlv() {
        let attribute = ConfigurationAttribute {
            attribute_type: ConfigurationAttributeType::InternalIp4Netmask,
            data: Bytes::from_static(&[255, 255, 255, 0]),
        };

        assert_eq!(&attribute.to_bytes()[..], &[0x00, 0x02, 0x00, 0x04, 255, 255, 255, 0]);
    }

    #[test]
    fn test_unknown_payload_is_preserved() {
        let decoded = round_trip(vec![
            Payload::Nonce(BasicPayload::new(Bytes::from_static(&[7; 16]))),
            Payload::Other(
                PayloadType::Other(200),
                BasicPayload::new(Bytes::from_static(b"opaque")),
            ),
        ]);

        assert_eq!(decoded[1].as_payload_type(), PayloadType::Other(200));
    }

    /// RFC 7296 §2.5: an unrecognised payload with the critical bit set must
    /// abort the exchange rather than being skipped.
    #[test]
    fn test_unknown_critical_payload_is_rejected() {
        let mut encoded = Payload::write_all(&[Payload::Other(
            PayloadType::Other(200),
            BasicPayload::new(Bytes::from_static(b"opaque")),
        )])
        .to_vec();

        assert!(Payload::parse_all(PayloadType::Other(200), &mut Cursor::new(encoded.clone())).is_ok());

        encoded[1] = CRITICAL_BIT;
        let err = Payload::parse_all(PayloadType::Other(200), &mut Cursor::new(encoded)).unwrap_err();
        assert!(err.to_string().contains("critical"), "{err}");
    }

    /// A recognised payload is parsed whether or not it is flagged critical.
    #[test]
    fn test_known_critical_payload_is_accepted() {
        let mut encoded =
            Payload::write_all(&[Payload::Nonce(BasicPayload::new(Bytes::from_static(&[7; 16])))]).to_vec();
        encoded[1] = CRITICAL_BIT;

        let decoded = Payload::parse_all(PayloadType::Nonce, &mut Cursor::new(encoded)).unwrap();
        assert_eq!(decoded.len(), 1);
    }

    #[test]
    fn test_malformed_lengths_are_rejected() {
        // payload length below the 4-byte generic header
        assert!(Payload::parse_all(PayloadType::Nonce, &mut Cursor::new(vec![0, 0, 0, 3])).is_err());

        // length past the end of the buffer
        assert!(Payload::parse_all(PayloadType::Nonce, &mut Cursor::new(vec![0, 0, 0xff, 0])).is_err());

        // proposal claiming more transforms than it carries
        let mut sa = SecurityAssociationPayload {
            proposals: vec![ike_proposal()],
        }
        .to_bytes()
        .to_vec();
        sa[7] = 9;
        assert!(SecurityAssociationPayload::parse(&mut Cursor::new(sa)).is_err());
    }

    #[test]
    fn test_identity_constructors() {
        let cases = [
            (
                IdentificationPayload::ipv4(Ipv4Addr::new(192, 0, 2, 1)),
                "01000000c0000201",
            ),
            (
                IdentificationPayload::fqdn("gw.example"),
                "0200000067772e6578616d706c65",
            ),
            (
                IdentificationPayload::email("a@b.example"),
                "030000006140622e6578616d706c65",
            ),
            (
                // CN=a
                IdentificationPayload::dn(hex::decode("300c310a300806035504030c0161").unwrap()),
                "09000000300c310a300806035504030c0161",
            ),
            (IdentificationPayload::key_id(&b"\x00\xff"[..]), "0b00000000ff"),
        ];

        for (id, expected) in cases {
            assert_eq!(hex::encode(id.to_bytes()), expected);
            id.validate().unwrap();
        }

        for id in [
            IdentificationPayload::new(IdentificationType::Ipv4Address, &b"192.0.2.1"[..]),
            IdentificationPayload::fqdn(""),
            IdentificationPayload::fqdn("gw.example\0"),
            IdentificationPayload::email("j\u{fc}rgen@b.example"),
            IdentificationPayload::dn(&b"CN=a"[..]),
            IdentificationPayload::key_id(Bytes::new()),
        ] {
            assert!(id.validate().is_err(), "{id:?}");
        }
    }

    #[test]
    fn test_selector_containment() {
        let net = |start: [u8; 4], end: [u8; 4]| TrafficSelector::ipv4_range(start.into(), end.into());
        let ports = |start_port, end_port| TrafficSelector {
            start_port,
            end_port,
            ip_protocol_id: 6,
            ..net([10, 1, 0, 0], [10, 1, 255, 255])
        };
        let any = TrafficSelector::any_ipv4();
        let subnet = net([10, 1, 0, 0], [10, 1, 255, 255]);

        assert!(any.contains(&any));
        assert!(any.contains(&subnet));
        assert!(!subnet.contains(&any));
        assert!(subnet.contains(&net([10, 1, 2, 3], [10, 1, 2, 3])));

        // an overlap is not containment, but it does intersect
        let overlapping = net([10, 1, 128, 0], [10, 2, 0, 5]);
        assert!(!subnet.contains(&overlapping));
        assert_eq!(
            subnet.intersection(&overlapping),
            Some(net([10, 1, 128, 0], [10, 1, 255, 255]))
        );
        assert_eq!(subnet.intersection(&net([10, 2, 0, 0], [10, 2, 0, 5])), None);

        // a protocol and ports narrow a selector for any, never the other way round
        assert!(subnet.contains(&ports(443, 443)));
        assert!(!ports(443, 443).contains(&subnet));
        assert!(ports(400, 500).contains(&ports(443, 443)));
        assert!(!ports(400, 500).contains(&ports(443, 501)));
        assert!(!ports(443, 443).contains(&TrafficSelector {
            ip_protocol_id: 17,
            ..ports(443, 443)
        }));

        // OPAQUE is covered by all ports, not by some
        assert!(subnet.contains(&ports(65535, 0)));
        assert!(!ports(400, 500).contains(&ports(65535, 0)));

        // malformed: reversed addresses and ports, a wrong address length, another family
        assert!(!any.contains(&net([10, 0, 0, 2], [10, 0, 0, 1])));
        assert!(!any.contains(&ports(500, 400)));
        assert!(!any.contains(&TrafficSelector {
            end_address: Bytes::from_static(&[255; 16]),
            ..any.clone()
        }));
        assert!(!any.contains(&TrafficSelector {
            ts_type: TrafficSelectorType::Ipv6AddrRange,
            ..any.clone()
        }));
    }

    #[test]
    fn test_identity_in_certificate() {
        use openssl::{
            asn1::Asn1Time,
            hash::MessageDigest,
            pkey::PKey,
            rsa::Rsa,
            x509::{X509NameBuilder, extension::SubjectAlternativeName},
        };

        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let name = |cn| {
            let mut name = X509NameBuilder::new().unwrap();
            name.append_entry_by_text("CN", cn).unwrap();
            name.build()
        };
        let mut builder = X509::builder().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name("cn.example.com")).unwrap();
        builder.set_issuer_name(&name("cn.example.com")).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
        builder.set_not_after(&Asn1Time::days_from_now(1).unwrap()).unwrap();
        let names = SubjectAlternativeName::new()
            .dns("gw.example.com")
            .dns("*.vpn.example.com")
            .email("gw@example.com")
            .ip("192.0.2.1")
            .build(&builder.x509v3_context(None, None))
            .unwrap();
        builder.append_extension(names).unwrap();
        builder.sign(&key, MessageDigest::sha256()).unwrap();
        let certificate = builder.build();

        let dn = |cn| IdentificationPayload::dn(name(cn).to_der().unwrap());
        for (id, expected) in [
            (IdentificationPayload::fqdn("GW.example.com"), true),
            (IdentificationPayload::fqdn("a.vpn.example.com"), true),
            (IdentificationPayload::fqdn("a.b.vpn.example.com"), false),
            (IdentificationPayload::fqdn("vpn.example.com"), false),
            (IdentificationPayload::fqdn(".vpn.example.com"), false),
            // the common name is not a DNS name, nor is an address of another kind
            (IdentificationPayload::fqdn("cn.example.com"), false),
            (IdentificationPayload::fqdn("gw@example.com"), false),
            (IdentificationPayload::email("gw@example.com"), true),
            (IdentificationPayload::ipv4(Ipv4Addr::new(192, 0, 2, 1)), true),
            (IdentificationPayload::ipv4(Ipv4Addr::new(192, 0, 2, 2)), false),
            (IdentificationPayload::key_id("gw.example.com"), false),
            (dn("cn.example.com"), true),
            (dn("other"), false),
        ] {
            assert_eq!(id.is_in_certificate(&certificate).unwrap(), expected, "{id:?}");
        }
    }
}
