//! Encoding, decoding and encryption of IKEv1 messages.

use std::io::Cursor;

use byteorder::{BigEndian, ReadBytesExt};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use tracing::{debug, trace};

use crate::{
    error::{Error, Result},
    ikev1::{
        message::Ikev1Message,
        model::{ExchangeType, IsakmpFlags, PayloadType},
        payload::Payload,
        session::Ikev1Session,
    },
    message::{IKEV1_VERSION, ISAKMP_HEADER_LEN, IsakmpMessageCodec},
};

const EXCHANGE_TYPE_OFFSET: usize = 18;
const FLAGS_OFFSET: usize = 19;
const MESSAGE_ID_OFFSET: usize = 20;

/// Encodes and decodes the messages of one [`Ikev1Session`], encrypted once it has keys.
pub struct Ikev1Codec {
    session: Ikev1Session,
}

impl Ikev1Codec {
    /// A codec that follows a session: it uses the keys as soon as the session has them.
    pub fn new(session: Ikev1Session) -> Self {
        Self { session }
    }
}

impl IsakmpMessageCodec<Ikev1Message> for Ikev1Codec {
    fn encode(&mut self, message: &Ikev1Message) -> Result<Bytes> {
        let mut payload_buf = BytesMut::from(Payload::write_all(&message.payloads));

        let payload = if message.flags.contains(IsakmpFlags::ENCRYPTION) {
            let block_size = self.session.cipher_block_size();
            let pad_len = (block_size - ((payload_buf.len() + 1) % block_size)) % block_size;
            payload_buf.extend(1..=pad_len as u8);
            payload_buf.put_u8(pad_len as u8);

            self.session
                .encrypt_and_set_iv(&payload_buf.freeze(), message.message_id)?
        } else {
            payload_buf.freeze()
        };

        let mut buf = BytesMut::new();
        buf.put_u64(message.initiator_spi);
        buf.put_u64(message.responder_spi);

        buf.put_u8(message.next_payload(0).into());
        buf.put_u8(IKEV1_VERSION);
        buf.put_u8(message.exchange_type.into());
        buf.put_u8(message.flags.bits());
        buf.put_u32(message.message_id);
        buf.put_u32((ISAKMP_HEADER_LEN + payload.len()) as u32);
        buf.put_slice(&payload);

        Ok(buf.freeze())
    }

    fn decode(&mut self, data: &[u8]) -> Result<Option<Ikev1Message>> {
        self.decode_new(data).map_err(Error::while_parsing)
    }
}

impl Ikev1Codec {
    /// `None` for a message that is not for this session, or that has been received before.
    fn decode_new(&mut self, data: &[u8]) -> Result<Option<Ikev1Message>> {
        // checked before the duplicate filter so that garbage is not recorded as a received message
        if let Err(e) = Ikev1Message::validate(data) {
            debug!("Discarding invalid IKEv1 message: {}", e);
            return Ok(None);
        }

        if self.is_foreign(data) {
            debug!("Discarding an encrypted message of another IKE SA");
            return Ok(None);
        }

        if self.is_stale_main_mode(data) {
            debug!("Discarding an unencrypted main mode message received after the key exchange");
            return Ok(None);
        }

        let premature = self.is_premature(data);

        // An Informational may still be the peer rejecting our last main mode message, encrypted with an IV
        // we do have. Anything else is dropped before it is recorded, so that its retransmission is accepted.
        if premature && ExchangeType::from(data[EXCHANGE_TYPE_OFFSET]) != ExchangeType::Informational {
            debug!("Discarding a message received before the end of main mode");
            return Ok(None);
        }

        if !self.session.validate_message(data)? {
            trace!("Discarding duplicate message");
            return Ok(None);
        }

        match self.decode_message(data) {
            Err(e) if premature => {
                debug!(
                    "Discarding an undecodable message received before the end of main mode: {}",
                    e
                );
                Ok(None)
            }
            result => result.map(Some),
        }
    }
}

impl Ikev1Codec {
    /// Whether this is encrypted with the keys of another IKE SA: after a login is retried over TCPT, the
    /// gateway keeps sending messages of the abandoned one to the port ESP is using (snx-rs#297).
    fn is_foreign(&self, data: &[u8]) -> bool {
        let mut cookies = data;
        let (initiator_spi, responder_spi) = (cookies.get_u64(), cookies.get_u64());

        IsakmpFlags::from_bits_retain(data[FLAGS_OFFSET]).contains(IsakmpFlags::ENCRYPTION)
            && !self.session.knows_sa(initiator_spi, responder_spi)
    }

    /// Whether this is a main mode message in the clear although the keys are in place. A gateway may answer
    /// our retransmitted authentication message with a key exchange reply that is not an exact duplicate,
    /// and it must not be taken for the authentication reply (snx-rs#297).
    fn is_stale_main_mode(&self, data: &[u8]) -> bool {
        ExchangeType::from(data[EXCHANGE_TYPE_OFFSET]) == ExchangeType::IdentityProtection
            && !IsakmpFlags::from_bits_retain(data[FLAGS_OFFSET]).contains(IsakmpFlags::ENCRYPTION)
            && self.session.has_keys()
    }

    /// Whether an encrypted message of a later exchange overtook the peer's last main mode message, or
    /// arrived because that one was lost.
    fn is_premature(&self, data: &[u8]) -> bool {
        IsakmpFlags::from_bits_retain(data[FLAGS_OFFSET]).contains(IsakmpFlags::ENCRYPTION)
            && data[MESSAGE_ID_OFFSET..MESSAGE_ID_OFFSET + 4] != [0; 4]
            && !self.session.phase1_complete()
    }

    fn decode_message(&self, data: &[u8]) -> Result<Ikev1Message> {
        let mut reader = Cursor::new(data);

        let spi_i = reader.read_u64::<BigEndian>()?;
        let spi_r = reader.read_u64::<BigEndian>()?;

        let next_payload: PayloadType = reader.read_u8()?.into();
        let version = reader.read_u8()?;
        let exchange_type: ExchangeType = reader.read_u8()?.into();
        let flags: IsakmpFlags = IsakmpFlags::from_bits_retain(reader.read_u8()?);
        let message_id = reader.read_u32::<BigEndian>()?;
        // the length field was checked against the slice size by validate()
        reader.read_u32::<BigEndian>()?;

        let mut data = data[ISAKMP_HEADER_LEN..].to_vec();

        if flags.contains(IsakmpFlags::ENCRYPTION) {
            data = self.session.decrypt_and_set_iv(&data, message_id)?.to_vec();
        }

        let mut cursor = Cursor::new(data);

        let payloads = Payload::parse_all(next_payload, &mut cursor)?;

        Ok(Ikev1Message {
            initiator_spi: spi_i,
            responder_spi: spi_r,
            version,
            exchange_type,
            flags,
            message_id,
            payloads,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::{
        crypto::{CipherType, Crypto, DigestType, GroupType},
        ikev1::{model::*, payload::*},
        model::Identity,
        session::{IsakmpSession, OfficeMode, SessionType},
    };

    const MM: &[u8] = include_bytes!("../../tests/mm.bin");

    fn codec() -> Ikev1Codec {
        Ikev1Codec::new(Ikev1Session::new(Identity::None, SessionType::Initiator).unwrap())
    }

    #[test]
    fn test_decode_discards_invalid_data() {
        let mut codec = codec();
        let mut truncated = MM[..100].to_vec();
        truncated[24..28].copy_from_slice(&264u32.to_be_bytes());

        for data in [&[][..], &[0xff], &[0; 27], &MM[..100], &truncated, &[0x5a; 300]] {
            assert!(codec.decode(data).unwrap().is_none());
        }

        // garbage must not be recorded by the duplicate filter
        assert!(codec.decode(MM).unwrap().is_some());
        assert!(codec.decode(MM).unwrap().is_none());
    }

    const INITIATOR_SPI: u64 = 1;
    const RESPONDER_SPI: u64 = 2;

    fn encrypted(exchange_type: ExchangeType, message_id: u32, fill: u8) -> Ikev1Message {
        Ikev1Message {
            initiator_spi: INITIATOR_SPI,
            responder_spi: RESPONDER_SPI,
            version: IKEV1_VERSION,
            exchange_type,
            flags: IsakmpFlags::ENCRYPTION,
            message_id,
            payloads: vec![Payload::Hash(vec![fill; 32].into())],
        }
    }

    /// A client that has sent its last main mode message and a gateway that has received it.
    fn main_mode_peers() -> (Ikev1Codec, Ikev1Codec) {
        let client = Ikev1Session::new(Identity::None, SessionType::Initiator).unwrap();
        client
            .init_from_sa(SaProposal {
                initiator_spi: INITIATOR_SPI,
                responder_spi: RESPONDER_SPI,
                sa_bytes: Bytes::from_static(b"sa bytes"),
                hash_alg: IkeHashAlgorithm::Sha256,
                enc_alg: IkeEncryptionAlgorithm::AesCbc,
                key_len: 32,
                group: IkeGroupDescription::Oakley2,
                ..Default::default()
            })
            .unwrap();
        let peer = Crypto::with_parameters(DigestType::Sha256, CipherType::Aes256Cbc, GroupType::Oakley2).unwrap();
        client
            .init_from_ke(peer.public_key().unwrap(), Bytes::from_static(&[0x42; 32]))
            .unwrap();

        let office_mode = OfficeMode {
            ccc_session: String::new(),
            username: String::new(),
            ip_address: Ipv4Addr::UNSPECIFIED,
            netmask: Ipv4Addr::UNSPECIFIED,
            dns: vec![],
            domains: vec![],
        };
        let gateway = Ikev1Session::new(Identity::None, SessionType::Initiator).unwrap();
        gateway.load(&client.save(Some(&office_mode)).unwrap()).unwrap();

        let (mut client, mut gateway) = (Ikev1Codec::new(client), Ikev1Codec::new(gateway));
        let request = client
            .encode(&encrypted(ExchangeType::IdentityProtection, 0, 1))
            .unwrap();
        assert!(gateway.decode(&request).unwrap().is_some());
        (client, gateway)
    }

    #[test]
    fn test_transaction_before_the_end_of_main_mode_is_accepted_when_resent() {
        let (mut client, mut gateway) = main_mode_peers();
        let main_mode = gateway
            .encode(&encrypted(ExchangeType::IdentityProtection, 0, 2))
            .unwrap();
        let transaction = gateway.encode(&encrypted(ExchangeType::Transaction, 7, 3)).unwrap();

        assert!(client.decode(&transaction).unwrap().is_none());
        assert!(client.decode(&main_mode).unwrap().is_some());

        let decoded = client.decode(&transaction).unwrap().unwrap();
        assert_eq!(decoded.message_id, 7);
        assert!(matches!(&decoded.payloads[..], [Payload::Hash(h)] if h.data[..] == [3; 32]));
    }

    #[test]
    fn test_unencrypted_main_mode_after_the_key_exchange_is_discarded() {
        let (mut client, mut gateway) = main_mode_peers();
        let mut stale = encrypted(ExchangeType::IdentityProtection, 0, 4);
        stale.flags = IsakmpFlags::empty();
        let stale = gateway.encode(&stale).unwrap();
        let main_mode = gateway
            .encode(&encrypted(ExchangeType::IdentityProtection, 0, 2))
            .unwrap();

        assert!(client.decode(&stale).unwrap().is_none());
        let decoded = client.decode(&main_mode).unwrap().unwrap();
        assert!(matches!(&decoded.payloads[..], [Payload::Hash(h)] if h.data[..] == [2; 32]));
    }

    #[test]
    fn test_encrypted_message_of_another_sa_is_discarded() {
        let (mut client, mut gateway) = main_mode_peers();
        let main_mode = gateway
            .encode(&encrypted(ExchangeType::IdentityProtection, 0, 2))
            .unwrap();
        assert!(client.decode(&main_mode).unwrap().is_some());

        let transaction = gateway.encode(&encrypted(ExchangeType::Transaction, 7, 3)).unwrap();
        // the last byte of either cookie
        for offset in [7, 15] {
            let mut foreign = transaction.to_vec();
            foreign[offset] ^= 0xff;
            assert!(client.decode(&foreign).unwrap().is_none());
        }
        // nor may it disturb the IV of a message ID both SAs use
        assert!(client.decode(&transaction).unwrap().is_some());
    }

    #[test]
    fn test_rejection_of_main_mode_is_decoded() {
        let (mut client, mut gateway) = main_mode_peers();
        let rejection = gateway.encode(&encrypted(ExchangeType::Informational, 7, 3)).unwrap();

        let decoded = client.decode(&rejection).unwrap().unwrap();
        assert!(matches!(&decoded.payloads[..], [Payload::Hash(h)] if h.data[..] == [3; 32]));
    }

    #[test]
    fn test_undecodable_informational_is_discarded_only_during_main_mode() {
        let (mut client, mut gateway) = main_mode_peers();
        let main_mode = gateway
            .encode(&encrypted(ExchangeType::IdentityProtection, 0, 2))
            .unwrap();
        let mut garbage = gateway
            .encode(&encrypted(ExchangeType::Informational, 7, 3))
            .unwrap()
            .to_vec();
        // not a whole number of cipher blocks
        garbage.pop();
        let length = (garbage.len() as u32).to_be_bytes();
        garbage[24..28].copy_from_slice(&length);

        assert!(client.decode(&garbage).unwrap().is_none());
        assert!(client.decode(&main_mode).unwrap().is_some());
        garbage[23] = 8;
        assert!(client.decode(&garbage).is_err());
    }
}
