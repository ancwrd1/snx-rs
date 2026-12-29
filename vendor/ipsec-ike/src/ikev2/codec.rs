//! IKEv2 message framing: the fixed header, the SK (Encrypted) payload and its fragmented form, the SKF
//! payload (RFC 7383).

use std::{collections::BTreeMap, io::Cursor, sync::Arc};

use byteorder::{BigEndian, ReadBytesExt};
use bytes::{BufMut, Bytes, BytesMut};
use tracing::{debug, trace};

use crate::{
    crypto::Crypto,
    error::{Context, Error, Result},
    ikev2::{
        message::Ikev2Message,
        model::{ExchangeType, Flags, IntegrityAlgorithm, PayloadType},
        payload::Payload,
        session::Ikev2Session,
    },
    message::{IKEV2_VERSION, ISAKMP_HEADER_LEN, IsakmpMessageCodec},
    payload::PAYLOAD_HEADER_LEN,
};

/// The keys that protect one direction of an IKE SA.
#[derive(Clone, Default)]
pub struct DirectionalKeys {
    /// The encryption key, with the salt of an AEAD cipher at its end.
    pub sk_e: Bytes,
    /// The integrity key, empty with an AEAD cipher.
    pub sk_a: Bytes,
}

/// Seals and opens the SK payloads of an IKE SA.
pub struct Ikev2Crypt {
    crypto: Arc<Crypto>,
    checksum_len: usize,
    outbound: DirectionalKeys,
    inbound: DirectionalKeys,
}

impl Ikev2Crypt {
    /// Checks that the keys are as long as the algorithms want, and that exactly one of cipher and integrity
    /// algorithm authenticates.
    pub fn new(
        crypto: impl Into<Arc<Crypto>>,
        integrity: IntegrityAlgorithm,
        outbound: DirectionalKeys,
        inbound: DirectionalKeys,
    ) -> Result<Self> {
        let crypto = crypto.into();
        let checksum_len = integrity.checksum_len()?;

        if crypto.is_aead() {
            if integrity != IntegrityAlgorithm::None {
                bail!("AEAD cipher must be negotiated with INTEG_NONE, got {integrity:?}");
            }
        } else {
            if checksum_len != crypto.integrity_len() {
                bail!(
                    "Integrity transform {integrity:?} wants a {checksum_len}-byte checksum, \
                     {:?} produces {}",
                    crypto.digest_type(),
                    crypto.integrity_len()
                );
            }
            if checksum_len == 0 {
                bail!("A non-AEAD cipher requires an integrity transform");
            }
        }

        let sk_e_len = crypto.key_material_len();
        for (name, keys) in [("outbound", &outbound), ("inbound", &inbound)] {
            if keys.sk_e.len() != sk_e_len {
                bail!("{name} SK_e is {} bytes, expected {}", keys.sk_e.len(), sk_e_len);
            }
            if keys.sk_a.len() != crypto.hash_len() * usize::from(checksum_len != 0) {
                bail!(
                    "{name} SK_a is {} bytes, expected {}",
                    keys.sk_a.len(),
                    crypto.hash_len() * usize::from(checksum_len != 0)
                );
            }
        }

        Ok(Self {
            crypto,
            checksum_len,
            outbound,
            inbound,
        })
    }

    /// The algorithms.
    pub fn crypto(&self) -> &Crypto {
        &self.crypto
    }

    /// Octets the SK payload adds around the ciphertext: IV plus ICV.
    fn overhead(&self) -> usize {
        self.crypto.iv_len() + self.icv_len()
    }

    fn icv_len(&self) -> usize {
        if self.crypto.is_aead() {
            self.crypto.icv_len()
        } else {
            self.checksum_len
        }
    }
}

// Pads `plaintext` to the cipher's block size, appending the Pad Length octet
// (RFC 7296 §3.14). Padding content is unspecified; zeroes are conventional.
fn pad(plaintext: &[u8], block_size: usize) -> Bytes {
    let pad_len = (block_size - ((plaintext.len() + 1) % block_size)) % block_size;

    let mut buf = BytesMut::with_capacity(plaintext.len() + pad_len + 1);
    buf.put_slice(plaintext);
    buf.put_bytes(0, pad_len);
    buf.put_u8(pad_len as u8);
    buf.freeze()
}

fn unpad(plaintext: &[u8]) -> Result<Bytes> {
    let (&pad_len, rest) = plaintext.split_last().context("Empty SK plaintext")?;

    rest.len()
        .checked_sub(pad_len as usize)
        .map(|len| Bytes::copy_from_slice(&rest[..len]))
        .context("SK padding longer than the plaintext")
}

fn random_bytes(len: usize) -> Bytes {
    let mut buf = vec![0u8; len];
    rand::fill(&mut buf[..]);
    buf.into()
}

enum CryptSource {
    Fixed(Option<Arc<Ikev2Crypt>>),
    Session(Ikev2Session),
}

impl CryptSource {
    /// The keys of the IKE SA a message with these SPIs belongs to: after a rekey, the old SA's Delete still
    /// travels under the old keys.
    fn crypt(&self, initiator_spi: u64, responder_spi: u64) -> Option<Arc<Ikev2Crypt>> {
        match self {
            Self::Fixed(crypt) => crypt.clone(),
            Self::Session(session) => session.crypt_for(initiator_spi, responder_spi),
        }
    }

    fn knows_sa(&self, initiator_spi: u64, responder_spi: u64) -> bool {
        match self {
            Self::Fixed(_) => true,
            Self::Session(session) => session.knows_sa(initiator_spi, responder_spi),
        }
    }
}

/// RFC 7383 §2.5: the SKF payload header carries Fragment Number and Total Fragments after the generic
/// payload header.
const SKF_HEADER_LEN: usize = PAYLOAD_HEADER_LEN + 4;

/// Bounds the memory a peer can make us hold for one message under reassembly.
const MAX_FRAGMENTS: usize = 128;

/// Fragments of one message received so far (RFC 7383 §2.6).
struct Reassembly {
    message_id: u32,
    total: u16,
    first_payload: PayloadType,
    fragments: BTreeMap<u16, Bytes>,
}

/// Encodes and decodes IKEv2 messages, with SK or SKF payloads once there are keys.
pub struct Ikev2Codec {
    source: CryptSource,
    fragmentation: bool,
    /// One message under reassembly per direction, indexed by the Response flag: a request from the
    /// gateway can arrive between the fragments of its response to ours.
    reassembly: [Option<Reassembly>; 2],
    /// Whether the last message sent was an IKE_SA_INIT, whose response is unprotected even if the session
    /// still has keys.
    awaiting_sa_init: bool,
}

impl Default for Ikev2Codec {
    fn default() -> Self {
        Self::new()
    }
}

impl Ikev2Codec {
    /// A codec for the unprotected IKE_SA_INIT exchange.
    pub fn new() -> Self {
        Self {
            source: CryptSource::Fixed(None),
            fragmentation: false,
            reassembly: Default::default(),
            awaiting_sa_init: false,
        }
    }

    /// A codec with fixed keys.
    pub fn with_crypt(crypt: Ikev2Crypt) -> Self {
        Self {
            source: CryptSource::Fixed(Some(Arc::new(crypt))),
            fragmentation: false,
            reassembly: Default::default(),
            awaiting_sa_init: false,
        }
    }

    /// A codec that follows a session
    pub fn for_session(session: Ikev2Session) -> Self {
        Self {
            source: CryptSource::Session(session),
            fragmentation: false,
            reassembly: Default::default(),
            awaiting_sa_init: false,
        }
    }

    /// Uses these keys from now on.
    pub fn set_crypt(&mut self, crypt: Ikev2Crypt) {
        self.source = CryptSource::Fixed(Some(Arc::new(crypt)));
    }

    fn record_sa_init(&self, message: &Ikev2Message, data: &[u8]) {
        if message.exchange_type == ExchangeType::IkeSaInit
            && let CryptSource::Session(session) = &self.source
        {
            session.set_sa_init_octets(message.is_response(), Bytes::copy_from_slice(data));
        }
    }

    fn header(message: &Ikev2Message, next_payload: PayloadType, length: usize) -> Bytes {
        let mut buf = BytesMut::with_capacity(ISAKMP_HEADER_LEN);
        buf.put_u64(message.initiator_spi);
        buf.put_u64(message.responder_spi);
        buf.put_u8(next_payload.into());
        buf.put_u8(IKEV2_VERSION);
        buf.put_u8(message.exchange_type.into());
        buf.put_u8(message.flags.bits());
        buf.put_u32(message.message_id);
        buf.put_u32(length as u32);
        buf.freeze()
    }

    fn encode_encrypted(&self, message: &Ikev2Message, crypt: &Ikev2Crypt) -> Result<Bytes> {
        let inner = Payload::write_all(&message.payloads);
        Self::seal(message, crypt, message.next_payload(0), None, &inner)
    }

    /// Splits the protected payload chain over SKF payloads (RFC 7383 §2.5) so that no message is longer
    /// than `max_len`. Each fragment is padded, encrypted and integrity-protected on its own (§2.5.3).
    fn encode_fragments(&self, message: &Ikev2Message, crypt: &Ikev2Crypt, max_len: usize) -> Result<Vec<Bytes>> {
        let inner = Payload::write_all(&message.payloads);
        let block_size = crypt.crypto.block_size();

        // a chunk plus at least the Pad Length octet, rounded up to the block size, has to fit
        let room = max_len.saturating_sub(ISAKMP_HEADER_LEN + SKF_HEADER_LEN + crypt.overhead());
        let chunk_len = (room / block_size * block_size).saturating_sub(1);
        ensure!(chunk_len > 0, "No room for an IKE fragment in {max_len} bytes");

        let total = inner.len().div_ceil(chunk_len);
        ensure!(
            total <= MAX_FRAGMENTS,
            "IKE message of {} bytes needs {total} fragments",
            inner.len()
        );

        debug!(
            "Fragmenting IKEv2 message of {} bytes into {} fragments",
            inner.len(),
            total
        );

        inner
            .chunks(chunk_len)
            .enumerate()
            .map(|(index, chunk)| {
                // RFC 7383 §2.5: only the first fragment names the first inner payload
                let next_payload = if index == 0 {
                    message.next_payload(0)
                } else {
                    PayloadType::None
                };
                Self::seal(
                    message,
                    crypt,
                    next_payload,
                    Some(((index + 1) as u16, total as u16)),
                    chunk,
                )
            })
            .collect()
    }

    /// Builds a message whose single payload is an SK payload, or an SKF payload when `fragment` gives its
    /// Fragment Number and Total Fragments, protecting `inner`.
    fn seal(
        message: &Ikev2Message,
        crypt: &Ikev2Crypt,
        next_payload: PayloadType,
        fragment: Option<(u16, u16)>,
        inner: &[u8],
    ) -> Result<Bytes> {
        let plaintext = pad(inner, crypt.crypto.block_size());

        let (payload_type, payload_header_len) = match fragment {
            Some(_) => (PayloadType::EncryptedFragment, SKF_HEADER_LEN),
            None => (PayloadType::Encrypted, PAYLOAD_HEADER_LEN),
        };

        let sk_len = payload_header_len + crypt.overhead() + plaintext.len();
        let header = Self::header(message, payload_type, ISAKMP_HEADER_LEN + sk_len);

        let mut buf = BytesMut::with_capacity(ISAKMP_HEADER_LEN + sk_len);
        buf.put_slice(&header);
        buf.put_u8(next_payload.into());
        buf.put_u8(0);
        buf.put_u16(sk_len as u16);
        if let Some((number, total)) = fragment {
            buf.put_u16(number);
            buf.put_u16(total);
        }

        let iv = random_bytes(crypt.crypto.iv_len());
        buf.put_slice(&iv);

        if crypt.crypto.is_aead() {
            // RFC 5282 §5.1, RFC 7383 §2.5.3: everything ahead of the IV is the associated data.
            let aad = buf[..ISAKMP_HEADER_LEN + payload_header_len].to_vec();
            let salt = &crypt.outbound.sk_e[crypt.crypto.key_len()..];

            let mut nonce = BytesMut::with_capacity(crypt.crypto.salt_len() + iv.len());
            nonce.put_slice(salt);
            nonce.put_slice(&iv);

            let sealed =
                crypt
                    .crypto
                    .encrypt_aead(&crypt.outbound.sk_e[..crypt.crypto.key_len()], &plaintext, &nonce, &aad)?;
            buf.put_slice(&sealed);
        } else {
            let ciphertext = crypt.crypto.encrypt(&crypt.outbound.sk_e, &plaintext, &iv)?;
            buf.put_slice(&ciphertext);

            let checksum = crypt.crypto.integrity(&crypt.outbound.sk_a, [&buf[..]])?;
            buf.put_slice(&checksum);
        }

        Ok(buf.freeze())
    }

    /// Verifies and decrypts the SK or SKF payload that ends `data`, whose generic header starts at
    /// `header_offset` and, with the SKF fragment fields, is `header_len` bytes long. Returns the
    /// unpadded plaintext.
    fn open(crypt: &Ikev2Crypt, data: &[u8], header_offset: usize, header_len: usize) -> Result<Bytes> {
        let sk_end = data.len();
        let sk_body = data
            .get(header_offset + header_len..sk_end)
            .context("SK payload shorter than its header")?;

        let iv_len = crypt.crypto.iv_len();
        let icv_len = crypt.icv_len();

        let ciphertext_len = sk_body
            .len()
            .checked_sub(iv_len + icv_len)
            .context("SK payload shorter than its IV and ICV")?;

        let iv = &sk_body[..iv_len];
        let ciphertext = &sk_body[iv_len..iv_len + ciphertext_len];

        let plaintext = if crypt.crypto.is_aead() {
            let aad = &data[..header_offset + header_len];
            let salt = &crypt.inbound.sk_e[crypt.crypto.key_len()..];

            let mut nonce = BytesMut::with_capacity(crypt.crypto.salt_len() + iv_len);
            nonce.put_slice(salt);
            nonce.put_slice(iv);

            // the ICV is the AEAD tag, so hand it to the cipher with the ciphertext
            crypt.crypto.decrypt_aead(
                &crypt.inbound.sk_e[..crypt.crypto.key_len()],
                &sk_body[iv_len..],
                &nonce,
                aad,
            )?
        } else {
            let checksum_at = sk_end - icv_len;
            let expected = crypt.crypto.integrity(&crypt.inbound.sk_a, [&data[..checksum_at]])?;

            if !openssl::memcmp::eq(&expected, &data[checksum_at..sk_end]) {
                bail!("SK payload integrity check failed");
            }

            crypt.crypto.decrypt(&crypt.inbound.sk_e, ciphertext, iv)?
        };

        unpad(&plaintext)
    }

    fn fragmentation(&self) -> bool {
        match &self.source {
            CryptSource::Fixed(_) => self.fragmentation,
            CryptSource::Session(session) => session.fragmentation(),
        }
    }

    /// Enables IKE fragmentation for a codec with fixed keys; a session codec follows the session.
    pub fn set_fragmentation(&mut self, fragmentation: bool) {
        self.fragmentation = fragmentation;
    }

    /// Authenticates one SKF payload and files it for reassembly (RFC 7383 §2.6), returning the complete
    /// payload chain once the last missing fragment arrives.
    fn reassemble(
        &mut self,
        crypt: &Ikev2Crypt,
        data: &[u8],
        message_id: u32,
        response: bool,
    ) -> Result<Option<Vec<Payload>>> {
        let header = &data[ISAKMP_HEADER_LEN..];
        ensure!(
            u16::from_be_bytes([header[2], header[3]]) as usize >= SKF_HEADER_LEN,
            "SKF payload shorter than its header"
        );

        let next_payload: PayloadType = header[0].into();
        let number = u16::from_be_bytes([header[4], header[5]]);
        let total = u16::from_be_bytes([header[6], header[7]]);

        // §2.6: fragments are authenticated before anything else is done with them
        let plaintext = Self::open(crypt, data, ISAKMP_HEADER_LEN, SKF_HEADER_LEN)?;

        if number == 0 || number > total || usize::from(total) > MAX_FRAGMENTS {
            debug!("Discarding IKE fragment {number} of {total}");
            return Ok(None);
        }

        let slot = &mut self.reassembly[usize::from(response)];

        match slot {
            Some(pending) if pending.message_id == message_id && total < pending.total => {
                // §2.6: a smaller total belongs to an older, abandoned fragmentation of the message
                debug!("Discarding stale IKE fragment {number} of {total}");
                return Ok(None);
            }
            // a larger total means the sender re-fragmented, and a new message ID supersedes the old one
            Some(pending) if pending.message_id == message_id && total == pending.total => {}
            _ => {
                *slot = Some(Reassembly {
                    message_id,
                    total,
                    first_payload: PayloadType::None,
                    fragments: BTreeMap::new(),
                })
            }
        }

        let Some(pending) = slot.as_mut() else {
            return Ok(None);
        };

        if number == 1 {
            pending.first_payload = next_payload;
        }
        pending.fragments.entry(number).or_insert(plaintext);

        trace!(
            "Received IKE fragment {number} of {total} for message {message_id}, have {}",
            pending.fragments.len()
        );

        if pending.fragments.len() < usize::from(total) {
            return Ok(None);
        }

        let Some(pending) = slot.take() else {
            return Ok(None);
        };

        let inner = pending
            .fragments
            .into_values()
            .fold(BytesMut::new(), |mut buf, fragment| {
                buf.put_slice(&fragment);
                buf
            });

        debug!(
            "Reassembled IKEv2 message of {} bytes from {} fragments",
            inner.len(),
            total
        );

        Payload::parse_all(pending.first_payload, &mut Cursor::new(inner)).map(Some)
    }
}

impl IsakmpMessageCodec<Ikev2Message> for Ikev2Codec {
    fn encode_datagrams(&mut self, message: &Ikev2Message, max_len: usize) -> Result<Vec<Bytes>> {
        let encoded = self.encode(message)?;

        // RFC 7383 §2.5.1: only a protected message too large for a datagram is fragmented
        match self.source.crypt(message.initiator_spi, message.responder_spi) {
            Some(crypt)
                if encoded.len() > max_len
                    && self.fragmentation()
                    && message.exchange_type != ExchangeType::IkeSaInit =>
            {
                self.encode_fragments(message, &crypt, max_len)
            }
            _ => Ok(vec![encoded]),
        }
    }

    fn encode(&mut self, message: &Ikev2Message) -> Result<Bytes> {
        // IKE_SA_INIT is the only exchange that travels unprotected
        let encoded = match self.source.crypt(message.initiator_spi, message.responder_spi) {
            Some(crypt) if message.exchange_type != ExchangeType::IkeSaInit => {
                self.encode_encrypted(message, &crypt)?
            }
            _ => {
                let payloads = Payload::write_all(&message.payloads);
                let header = Self::header(message, message.next_payload(0), ISAKMP_HEADER_LEN + payloads.len());

                let mut buf = BytesMut::with_capacity(header.len() + payloads.len());
                buf.put_slice(&header);
                buf.put_slice(&payloads);
                buf.freeze()
            }
        };

        self.awaiting_sa_init = message.exchange_type == ExchangeType::IkeSaInit;
        self.record_sa_init(message, &encoded);

        Ok(encoded)
    }

    fn decode(&mut self, data: &[u8]) -> Result<Option<Ikev2Message>> {
        self.decode_message(data).map_err(Error::while_parsing)
    }
}

impl Ikev2Codec {
    /// `None` for a message that is not for this session, or a fragment of one that is not complete.
    fn decode_message(&mut self, data: &[u8]) -> Result<Option<Ikev2Message>> {
        if let Err(e) = Ikev2Message::validate(data) {
            debug!("Discarding invalid IKEv2 message: {}", e);
            return Ok(None);
        }

        let mut reader = Cursor::new(data);

        let initiator_spi = reader.read_u64::<BigEndian>()?;
        let responder_spi = reader.read_u64::<BigEndian>()?;
        let next_payload: PayloadType = reader.read_u8()?.into();
        let version = reader.read_u8()?;
        let exchange_type: ExchangeType = reader.read_u8()?.into();
        let flags = Flags::from_bits_retain(reader.read_u8()?);
        let message_id = reader.read_u32::<BigEndian>()?;
        // validate() checked the version, and the length field against the slice size
        let length = reader.read_u32::<BigEndian>()? as usize;

        trace!(
            "Decoding IKEv2 message: exchange={:?}, flags={:?}, id={}, len={}",
            exchange_type, flags, message_id, length
        );

        // An SA we abandoned, e.g. on a failed session restore, may still have the peer retransmitting on
        // the shared port; its messages cannot be opened with any keys we hold.
        if matches!(next_payload, PayloadType::Encrypted | PayloadType::EncryptedFragment)
            && !self.source.knows_sa(initiator_spi, responder_spi)
        {
            debug!(
                "Discarding a message for unknown IKE SA {:016x}/{:016x}",
                initiator_spi, responder_spi
            );
            return Ok(None);
        }

        let payloads = if next_payload == PayloadType::Encrypted {
            // the SK payload is the only one at the top level, so its generic
            // header sits immediately after the message header, and validate()
            // checked that it ends with the message
            let first_payload: PayloadType = data[ISAKMP_HEADER_LEN].into();

            let crypt = self
                .source
                .crypt(initiator_spi, responder_spi)
                .context("Received an SK payload before the SA is keyed")?;

            let plaintext = Self::open(&crypt, data, ISAKMP_HEADER_LEN, PAYLOAD_HEADER_LEN)?;
            Payload::parse_all(first_payload, &mut Cursor::new(plaintext))?
        } else if next_payload == PayloadType::EncryptedFragment {
            let crypt = self
                .source
                .crypt(initiator_spi, responder_spi)
                .context("Received an SKF payload before the SA is keyed")?;

            match self.reassemble(&crypt, data, message_id, flags.contains(Flags::RESPONSE))? {
                Some(payloads) => payloads,
                None => return Ok(None),
            }
        } else {
            // Anyone can send these, and a forged Delete would close the tunnel: once there are keys, only
            // IKE_SA_INIT is unprotected (RFC 7296 §1.2), and what else arrives in the clear must not change the
            // state of an SA (§1.5). A late IKE_SA_INIT must not replace the octets that AUTH signs either.
            if self.source.crypt(initiator_spi, responder_spi).is_some()
                && !(self.awaiting_sa_init && exchange_type == ExchangeType::IkeSaInit)
            {
                debug!("Discarding an unprotected {exchange_type:?} message, the IKE SA has keys");
                return Ok(None);
            }

            let mut cursor = Cursor::new(&data[ISAKMP_HEADER_LEN..]);
            Payload::parse_all(next_payload, &mut cursor)?
        };

        let message = Ikev2Message {
            initiator_spi,
            responder_spi,
            version,
            exchange_type,
            flags,
            message_id,
            payloads,
        };

        self.record_sa_init(&message, data);

        Ok(Some(message))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        crypto::{CipherType, DigestType, GroupType, IcvLength},
        ikev2::{
            model::{
                AuthMethod, CertificateEncoding, DhGroup, EncryptionAlgorithm, IdentificationType, NotifyType,
                ProtocolId, PseudoRandomFunction,
            },
            payload::{
                AuthenticationPayload, CertificatePayload, IdentificationPayload, KeyExchangePayload, NotifyPayload,
                Proposal, SecurityAssociationPayload, TrafficSelector, TrafficSelectorPayload, Transform,
            },
        },
        payload::BasicPayload,
    };

    fn keys(sk_e: usize, sk_a: usize) -> (DirectionalKeys, DirectionalKeys) {
        (
            DirectionalKeys {
                sk_e: Bytes::from(vec![0x11; sk_e]),
                sk_a: Bytes::from(vec![0x22; sk_a]),
            },
            DirectionalKeys {
                sk_e: Bytes::from(vec![0x33; sk_e]),
                sk_a: Bytes::from(vec![0x44; sk_a]),
            },
        )
    }

    /// AES-CBC with a separate HMAC-SHA2-256-128 integrity transform.
    fn cbc_crypt(swap: bool) -> Ikev2Crypt {
        let crypto = Crypto::with_parameters(DigestType::Sha256, CipherType::Aes256Cbc, GroupType::Oakley2)
            .unwrap()
            .with_prf(DigestType::Sha384);
        let (out, inb) = keys(32, 32);
        let (out, inb) = if swap { (inb, out) } else { (out, inb) };

        Ikev2Crypt::new(crypto, IntegrityAlgorithm::HmacSha256_128, out, inb).unwrap()
    }

    /// AES-GCM-16, where the cipher supplies the ICV and INTEG is NONE.
    fn gcm_crypt(swap: bool) -> Ikev2Crypt {
        let crypto = Crypto::with_parameters(
            DigestType::Sha256,
            CipherType::Aes256Gcm(IcvLength::Sixteen),
            GroupType::Oakley2,
        )
        .unwrap();
        // SK_e carries the 4-octet salt after the key
        let (out, inb) = keys(36, 0);
        let (out, inb) = if swap { (inb, out) } else { (out, inb) };

        Ikev2Crypt::new(crypto, IntegrityAlgorithm::None, out, inb).unwrap()
    }

    fn sa_init(payloads: Vec<Payload>) -> Ikev2Message {
        Ikev2Message {
            initiator_spi: 0x0011223344556677,
            responder_spi: 0,
            version: IKEV2_VERSION,
            exchange_type: ExchangeType::IkeSaInit,
            flags: Flags::INITIATOR,
            message_id: 0,
            payloads,
        }
    }

    fn ike_auth(payloads: Vec<Payload>) -> Ikev2Message {
        Ikev2Message {
            initiator_spi: 0x0011223344556677,
            responder_spi: 0x8899aabbccddeeff,
            version: IKEV2_VERSION,
            exchange_type: ExchangeType::IkeAuth,
            flags: Flags::INITIATOR,
            message_id: 1,
            payloads,
        }
    }

    fn sa_init_payloads() -> Vec<Payload> {
        vec![
            Payload::SecurityAssociation(SecurityAssociationPayload {
                proposals: vec![Proposal {
                    proposal_num: 1,
                    protocol_id: ProtocolId::Ike,
                    spi: Bytes::new(),
                    transforms: vec![
                        Transform::encryption(EncryptionAlgorithm::AesCbc, Some(32)),
                        Transform::prf(PseudoRandomFunction::HmacSha256),
                        Transform::integrity(IntegrityAlgorithm::HmacSha256_128),
                        Transform::dh_group(DhGroup::Ecp256),
                    ],
                }],
            }),
            Payload::KeyExchange(KeyExchangePayload {
                dh_group: DhGroup::Ecp256,
                data: Bytes::from(vec![0x42; 64]),
            }),
            Payload::Nonce(BasicPayload::new(Bytes::from(vec![0xaa; 32]))),
            Payload::Notify(NotifyPayload::new(
                NotifyType::NatDetectionSourceIp,
                Bytes::from(vec![0x11; 20]),
            )),
        ]
    }

    fn ike_auth_payloads() -> Vec<Payload> {
        vec![
            Payload::IdentificationInitiator(IdentificationPayload {
                id_type: IdentificationType::Rfc822Address,
                data: Bytes::from_static(b"user@example.com"),
            }),
            Payload::Authentication(AuthenticationPayload {
                auth_method: AuthMethod::DigitalSignature,
                data: Bytes::from(vec![0x5a; 260]),
            }),
            Payload::TrafficSelectorInitiator(TrafficSelectorPayload {
                selectors: vec![TrafficSelector::any_ipv4()],
            }),
        ]
    }

    #[test]
    fn test_unencrypted_round_trip() {
        let message = sa_init(sa_init_payloads());

        let mut codec = Ikev2Codec::new();
        let encoded = codec.encode(&message).unwrap();
        let decoded = codec.decode(&encoded).unwrap().unwrap();

        assert_eq!(decoded.initiator_spi, message.initiator_spi);
        assert_eq!(decoded.responder_spi, 0);
        assert_eq!(decoded.exchange_type, ExchangeType::IkeSaInit);
        assert_eq!(decoded.flags, Flags::INITIATOR);
        assert_eq!(decoded.message_id, 0);
        assert_eq!(decoded.payloads, message.payloads);

        // header fields at their RFC 7296 §3.1 offsets
        assert_eq!(encoded[16], u8::from(PayloadType::SecurityAssociation));
        assert_eq!(encoded[17], IKEV2_VERSION);
        assert_eq!(encoded[18], u8::from(ExchangeType::IkeSaInit));
        assert_eq!(encoded[19], Flags::INITIATOR.bits());
        assert_eq!(
            u32::from_be_bytes(encoded[28 - 4..28].try_into().unwrap()),
            encoded.len() as u32
        );
    }

    #[test]
    fn test_encrypted_round_trip() {
        for (name, mut initiator, mut responder) in [
            (
                "aes-cbc + hmac-sha2-256-128",
                Ikev2Codec::with_crypt(cbc_crypt(false)),
                Ikev2Codec::with_crypt(cbc_crypt(true)),
            ),
            (
                "aes-gcm-16",
                Ikev2Codec::with_crypt(gcm_crypt(false)),
                Ikev2Codec::with_crypt(gcm_crypt(true)),
            ),
        ] {
            let message = ike_auth(ike_auth_payloads());
            let encoded = initiator.encode(&message).unwrap();

            // a single SK payload wraps everything
            assert_eq!(encoded[16], u8::from(PayloadType::Encrypted), "{name}");
            assert_eq!(encoded[28], u8::from(PayloadType::IdentificationInitiator), "{name}");
            assert_eq!(
                u32::from_be_bytes(encoded[24..28].try_into().unwrap()),
                encoded.len() as u32,
                "{name}"
            );

            // the plaintext must not be visible
            assert!(
                !encoded.windows(16).any(|w| w == b"user@example.com"),
                "{name}: identity leaked in the clear"
            );

            let decoded = responder.decode(&encoded).unwrap().unwrap();
            assert_eq!(decoded.payloads, message.payloads, "{name}");
            assert_eq!(decoded.exchange_type, ExchangeType::IkeAuth, "{name}");
            assert_eq!(decoded.message_id, 1, "{name}");
        }
    }

    /// Encoding is not deterministic: each message carries a fresh IV.
    #[test]
    fn test_each_message_uses_a_fresh_iv() {
        let mut codec = Ikev2Codec::with_crypt(cbc_crypt(false));
        let message = ike_auth(ike_auth_payloads());

        let first = codec.encode(&message).unwrap();
        let second = codec.encode(&message).unwrap();

        assert_eq!(first.len(), second.len());
        assert_ne!(first, second);
        assert_eq!(first[..28], second[..28], "only the SK body differs");
    }

    #[test]
    fn test_ike_sa_init_is_never_encrypted() {
        // even once the SA is keyed, a retried IKE_SA_INIT travels in the clear
        let mut codec = Ikev2Codec::with_crypt(cbc_crypt(false));
        let encoded = codec.encode(&sa_init(sa_init_payloads())).unwrap();

        assert_eq!(encoded[16], u8::from(PayloadType::SecurityAssociation));
    }

    #[test]
    fn test_unprotected_messages_are_discarded_once_keyed() {
        let forge = |exchange_type| {
            let message = Ikev2Message {
                exchange_type,
                ..ike_auth(ike_auth_payloads())
            };
            Ikev2Codec::new().encode(&message).unwrap()
        };

        let mut codec = Ikev2Codec::with_crypt(cbc_crypt(false));
        for exchange_type in [
            ExchangeType::IkeSaInit,
            ExchangeType::IkeAuth,
            ExchangeType::CreateChildSa,
            ExchangeType::Informational,
        ] {
            assert!(codec.decode(&forge(exchange_type)).unwrap().is_none());
        }

        // an IKE_SA_INIT of ours is answered in the clear, until the first protected message
        codec.encode(&sa_init(sa_init_payloads())).unwrap();
        assert!(codec.decode(&forge(ExchangeType::Informational)).unwrap().is_none());
        assert!(codec.decode(&forge(ExchangeType::IkeSaInit)).unwrap().is_some());
        codec.encode(&ike_auth(ike_auth_payloads())).unwrap();
        assert!(codec.decode(&forge(ExchangeType::IkeSaInit)).unwrap().is_none());
    }

    #[test]
    fn test_sk_payload_without_keys_is_rejected() {
        let mut initiator = Ikev2Codec::with_crypt(cbc_crypt(false));
        let encoded = initiator.encode(&ike_auth(ike_auth_payloads())).unwrap();

        let err = Ikev2Codec::new().decode(&encoded).unwrap_err();
        assert!(err.to_string().contains("before the SA is keyed"), "{err}");
    }

    #[test]
    fn test_tampering_is_detected() {
        for (name, mut initiator, mut responder) in [
            (
                "aes-cbc",
                Ikev2Codec::with_crypt(cbc_crypt(false)),
                Ikev2Codec::with_crypt(cbc_crypt(true)),
            ),
            (
                "aes-gcm",
                Ikev2Codec::with_crypt(gcm_crypt(false)),
                Ikev2Codec::with_crypt(gcm_crypt(true)),
            ),
        ] {
            let encoded = initiator.encode(&ike_auth(ike_auth_payloads())).unwrap();

            // ciphertext, ICV, the SK header and the message header are all covered
            for offset in [0, 19, 28, 40, encoded.len() - 1] {
                let mut tampered = encoded.to_vec();
                tampered[offset] ^= 1;
                assert!(
                    responder.decode(&tampered).is_err(),
                    "{name}: tampering at offset {offset} went undetected"
                );
            }

            assert!(
                responder.decode(&encoded).is_ok(),
                "{name}: untampered message must verify"
            );
        }
    }

    /// Keys are directional: SK_ei/SK_ai protect one way only.
    #[test]
    fn test_wrong_direction_keys_fail() {
        let mut initiator = Ikev2Codec::with_crypt(cbc_crypt(false));
        let encoded = initiator.encode(&ike_auth(ike_auth_payloads())).unwrap();

        // decoding with the same directional assignment uses SK_er against a
        // message written with SK_ei
        assert!(Ikev2Codec::with_crypt(cbc_crypt(false)).decode(&encoded).is_err());
        assert!(Ikev2Codec::with_crypt(cbc_crypt(true)).decode(&encoded).is_ok());
    }

    #[test]
    fn test_ciphertext_is_block_aligned() {
        let mut codec = Ikev2Codec::with_crypt(cbc_crypt(false));

        for extra in 0..20 {
            let message = ike_auth(vec![Payload::Nonce(BasicPayload::new(Bytes::from(vec![0x5a; extra])))]);
            let encoded = codec.encode(&message).unwrap();

            // total = header + SK header + IV + ciphertext + ICV
            let ciphertext_len = encoded.len() - 28 - 4 - 16 - 16;
            assert_eq!(ciphertext_len % 16, 0, "extra={extra}");

            assert_eq!(
                Ikev2Codec::with_crypt(cbc_crypt(true))
                    .decode(&encoded)
                    .unwrap()
                    .unwrap()
                    .payloads,
                message.payloads
            );
        }
    }

    #[test]
    fn test_non_ikev2_version_is_discarded() {
        let mut codec = Ikev2Codec::new();
        let mut encoded = codec.encode(&sa_init(sa_init_payloads())).unwrap().to_vec();
        encoded[17] = 0x10; // IKEv1

        assert!(codec.decode(&encoded).unwrap().is_none());
    }

    #[test]
    fn test_truncated_and_overlong_messages_are_discarded() {
        let mut codec = Ikev2Codec::new();
        let encoded = codec.encode(&sa_init(sa_init_payloads())).unwrap();

        assert!(codec.decode(&encoded[..20]).unwrap().is_none());

        let mut overlong = encoded.to_vec();
        overlong[27] = overlong[27].wrapping_add(16);
        assert!(codec.decode(&overlong).unwrap().is_none());
    }

    #[test]
    fn test_invalid_data_is_discarded() {
        let mut codec = Ikev2Codec::new();
        let encoded = codec.encode(&sa_init(sa_init_payloads())).unwrap();

        // a length field below the header size used to panic on slicing
        let mut short_length = encoded.to_vec();
        short_length[24..28].copy_from_slice(&20u32.to_be_bytes());

        let mut trailing = encoded.to_vec();
        trailing.push(0);

        for data in [&[][..], &[0xff], &[0; 27], &short_length, &trailing, &[0x5a; 300]] {
            assert!(codec.decode(data).unwrap().is_none());
        }
        assert!(codec.decode(&encoded).unwrap().is_some());
    }

    /// An AEAD cipher may not be paired with an integrity transform, and a
    /// non-AEAD cipher requires one.
    #[test]
    fn test_transform_combinations_are_validated() {
        let aead = || {
            Crypto::with_parameters(
                DigestType::Sha256,
                CipherType::Aes256Gcm(IcvLength::Sixteen),
                GroupType::Oakley2,
            )
            .unwrap()
        };
        let cbc = || Crypto::with_parameters(DigestType::Sha256, CipherType::Aes256Cbc, GroupType::Oakley2).unwrap();

        let (out, inb) = keys(36, 0);
        assert!(Ikev2Crypt::new(aead(), IntegrityAlgorithm::HmacSha256_128, out.clone(), inb.clone()).is_err());
        assert!(Ikev2Crypt::new(aead(), IntegrityAlgorithm::None, out, inb).is_ok());

        let (out, inb) = keys(32, 32);
        assert!(Ikev2Crypt::new(cbc(), IntegrityAlgorithm::None, out.clone(), inb.clone()).is_err());
        // HMAC-SHA1-160 truncates to 20 bytes, which `Crypto::integrity` cannot produce
        assert!(Ikev2Crypt::new(cbc(), IntegrityAlgorithm::HmacSha1_160, out.clone(), inb.clone()).is_err());
        assert!(Ikev2Crypt::new(cbc(), IntegrityAlgorithm::HmacSha256_128, out, inb).is_ok());

        // wrong key sizes are caught up front
        let (out, inb) = keys(16, 32);
        assert!(Ikev2Crypt::new(cbc(), IntegrityAlgorithm::HmacSha256_128, out, inb).is_err());
    }

    #[test]
    fn test_padding_round_trip() {
        for len in 0..40usize {
            let plaintext = vec![0x5a; len];
            let padded = pad(&plaintext, 16);

            assert_eq!(padded.len() % 16, 0, "len={len}");
            assert_eq!(unpad(&padded).unwrap(), Bytes::from(plaintext), "len={len}");
        }

        assert!(unpad(&[]).is_err());
        assert!(unpad(&[9]).is_err(), "pad length past the start of the buffer");
    }

    /// An IKE_AUTH message large enough to need several fragments.
    fn large_ike_auth() -> Ikev2Message {
        let mut payloads = ike_auth_payloads();
        payloads.push(Payload::Certificate(CertificatePayload {
            encoding: CertificateEncoding::X509CertificateSignature,
            data: Bytes::from((0..2000).map(|i| i as u8).collect::<Vec<_>>()),
        }));
        ike_auth(payloads)
    }

    fn fragmenting(crypt: Ikev2Crypt) -> Ikev2Codec {
        let mut codec = Ikev2Codec::with_crypt(crypt);
        codec.set_fragmentation(true);
        codec
    }

    #[test]
    fn test_fragments_round_trip() {
        const MAX_LEN: usize = 544;

        for (name, mut initiator, mut responder) in [
            (
                "aes-cbc",
                fragmenting(cbc_crypt(false)),
                Ikev2Codec::with_crypt(cbc_crypt(true)),
            ),
            (
                "aes-gcm",
                fragmenting(gcm_crypt(false)),
                Ikev2Codec::with_crypt(gcm_crypt(true)),
            ),
        ] {
            let message = large_ike_auth();
            let fragments = initiator.encode_datagrams(&message, MAX_LEN).unwrap();
            assert!(fragments.len() > 3, "{name}: {} fragments", fragments.len());

            for (index, fragment) in fragments.iter().enumerate() {
                assert!(
                    fragment.len() <= MAX_LEN,
                    "{name}: fragment {index} is {}",
                    fragment.len()
                );

                // RFC 7383 §2.5 layout: SKF, then Fragment Number and Total Fragments
                assert_eq!(fragment[16], u8::from(PayloadType::EncryptedFragment), "{name}");
                assert_eq!(&fragment[20..24], &1u32.to_be_bytes(), "{name}: message ID");
                assert_eq!(
                    u32::from_be_bytes(fragment[24..28].try_into().unwrap()) as usize,
                    fragment.len()
                );
                let expected_next = if index == 0 {
                    u8::from(PayloadType::IdentificationInitiator)
                } else {
                    0
                };
                assert_eq!(fragment[28], expected_next, "{name}: fragment {index}");
                assert_eq!(
                    u16::from_be_bytes([fragment[32], fragment[33]]) as usize,
                    index + 1,
                    "{name}"
                );
                assert_eq!(
                    u16::from_be_bytes([fragment[34], fragment[35]]) as usize,
                    fragments.len(),
                    "{name}"
                );
            }

            // delivered out of order and with a duplicate, it comes together only on the last one
            let mut order = (0..fragments.len()).rev().collect::<Vec<_>>();
            order.insert(1, order[0]);
            let (last, rest) = order.split_last().unwrap();

            for index in rest {
                assert!(responder.decode(&fragments[*index]).unwrap().is_none(), "{name}");
            }
            let decoded = responder.decode(&fragments[*last]).unwrap().unwrap();
            assert_eq!(decoded.payloads, message.payloads, "{name}");
            assert_eq!(decoded.exchange_type, ExchangeType::IkeAuth, "{name}");
            assert_eq!(decoded.message_id, 1, "{name}");
        }
    }

    #[test]
    fn test_fragmentation_only_when_negotiated_and_needed() {
        let message = large_ike_auth();

        // not negotiated: one SK message, however large
        let mut codec = Ikev2Codec::with_crypt(cbc_crypt(false));
        let datagrams = codec.encode_datagrams(&message, 544).unwrap();
        assert_eq!(datagrams.len(), 1);
        assert_eq!(datagrams[0][16], u8::from(PayloadType::Encrypted));

        // negotiated, but the message fits
        let mut codec = fragmenting(cbc_crypt(false));
        let datagrams = codec.encode_datagrams(&ike_auth(ike_auth_payloads()), 544).unwrap();
        assert_eq!(datagrams.len(), 1);
        assert_eq!(datagrams[0][16], u8::from(PayloadType::Encrypted));

        // IKE_SA_INIT is never fragmented
        let datagrams = codec.encode_datagrams(&sa_init(sa_init_payloads()), 64).unwrap();
        assert_eq!(datagrams.len(), 1);

        // a stream transport encodes the whole message
        assert_eq!(codec.encode(&message).unwrap()[16], u8::from(PayloadType::Encrypted));
    }

    #[test]
    fn test_tampered_fragment_is_rejected() {
        let mut initiator = fragmenting(cbc_crypt(false));
        let fragments = initiator.encode_datagrams(&large_ike_auth(), 544).unwrap();

        // the fragment fields are covered by the ICV
        for offset in [33, 35, fragments[1].len() - 1] {
            let mut responder = Ikev2Codec::with_crypt(cbc_crypt(true));
            let mut tampered = fragments[1].to_vec();
            tampered[offset] ^= 1;
            assert!(responder.decode(&tampered).is_err(), "offset {offset}");
        }
    }

    /// RFC 7383 §2.6: a sender that re-fragments to a smaller size sends more fragments, and those win.
    #[test]
    fn test_refragmented_message_replaces_the_older_fragments() {
        let message = large_ike_auth();
        let mut initiator = fragmenting(cbc_crypt(false));
        let coarse = initiator.encode_datagrams(&message, 1024).unwrap();
        let fine = initiator.encode_datagrams(&message, 400).unwrap();
        assert!(fine.len() > coarse.len());

        let mut responder = Ikev2Codec::with_crypt(cbc_crypt(true));
        assert!(responder.decode(&coarse[0]).unwrap().is_none());

        let (last, rest) = fine.split_last().unwrap();
        for fragment in rest {
            assert!(responder.decode(fragment).unwrap().is_none());
        }
        // a coarse fragment arriving late is stale and ignored
        assert!(responder.decode(&coarse[1]).unwrap().is_none());

        assert_eq!(responder.decode(last).unwrap().unwrap().payloads, message.payloads);
    }

    #[test]
    fn test_set_crypt_switches_from_plaintext_to_sk() {
        let mut codec = Ikev2Codec::new();
        let message = ike_auth(ike_auth_payloads());

        assert_eq!(
            codec.encode(&message).unwrap()[16],
            u8::from(PayloadType::IdentificationInitiator)
        );

        codec.set_crypt(cbc_crypt(false));
        assert_eq!(codec.encode(&message).unwrap()[16], u8::from(PayloadType::Encrypted));
    }
}
