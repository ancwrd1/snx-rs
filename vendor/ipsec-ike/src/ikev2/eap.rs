//! EAP framing carried inside IKE_AUTH (RFC 3748 §4).

use byteorder::{BigEndian, ReadBytesExt};
use bytes::{BufMut, Bytes, BytesMut};

use crate::{
    error::{Context, Result},
    ikev2::model::{EapCode, EapType},
};

// Code, identifier and length; Success and Failure are exactly this long.
const EAP_HEADER_LEN: usize = 4;

/// An EAP packet.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct EapMessage {
    /// Whether this is a request, a response or the outcome.
    pub code: EapCode,
    /// Matches a response to its request.
    pub identifier: u8,
    /// The method. An outcome has none.
    pub eap_type: Option<EapType>,
    /// The data of the method.
    pub data: Bytes,
}

impl EapMessage {
    /// The response to a request, by the same method.
    pub fn response(request: &EapMessage, data: Bytes) -> Self {
        Self {
            code: EapCode::Response,
            identifier: request.identifier,
            eap_type: request.eap_type,
            data,
        }
    }

    /// Whether this is the outcome, after which the conversation is over.
    pub fn is_final(&self) -> bool {
        matches!(self.code, EapCode::Success | EapCode::Failure)
    }

    /// Encodes the packet.
    pub fn to_bytes(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(self.len());
        buf.put_u8(self.code.into());
        buf.put_u8(self.identifier);
        buf.put_u16(self.len() as u16);
        if let Some(eap_type) = self.eap_type {
            buf.put_u8(eap_type.into());
            buf.put_slice(&self.data);
        }
        buf.freeze()
    }

    /// Length of the encoded packet.
    pub fn len(&self) -> usize {
        match self.eap_type {
            Some(_) => EAP_HEADER_LEN + 1 + self.data.len(),
            None => EAP_HEADER_LEN,
        }
    }

    /// Always `false`: a packet has a header.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Decodes a packet.
    pub fn parse(data: &[u8]) -> Result<Self> {
        let mut reader = std::io::Cursor::new(data);

        let code: EapCode = reader.read_u8()?.into();
        let identifier = reader.read_u8()?;
        let length = reader.read_u16::<BigEndian>()? as usize;

        ensure!(
            (EAP_HEADER_LEN..=data.len()).contains(&length),
            "EAP message claims {length} bytes, got {}",
            data.len()
        );

        // Success and Failure stop at the header; anything else names a method
        let (eap_type, body) = match code {
            EapCode::Success | EapCode::Failure => (None, Bytes::new()),
            _ => {
                // within the length, which may stop short of the data
                let (eap_type, body) = data[EAP_HEADER_LEN..length]
                    .split_first()
                    .context("EAP request or response without a method type")?;

                (Some(EapType::from(*eap_type)), Bytes::copy_from_slice(body))
            }
        };

        Ok(Self {
            code,
            identifier,
            eap_type,
            data: body,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(data: &'static [u8]) -> EapMessage {
        EapMessage {
            code: EapCode::Request,
            identifier: 80,
            eap_type: Some(EapType::GenericTokenCard),
            data: Bytes::from_static(data),
        }
    }

    /// Found by fuzzing: the octet behind the packet is not its method type.
    #[test]
    fn test_a_request_that_ends_before_its_method_type() {
        assert!(EapMessage::parse(&[1, 80, 0, 4, 6]).is_err());
        assert!(EapMessage::parse(&[1, 80, 0, 4]).is_err());
    }

    #[test]
    fn test_roundtrip() {
        for message in [
            request(b"Enter your password"),
            request(b""),
            EapMessage {
                code: EapCode::Success,
                identifier: 80,
                eap_type: None,
                data: Bytes::new(),
            },
            EapMessage {
                code: EapCode::Other(9),
                identifier: 1,
                eap_type: Some(EapType::Other(200)),
                data: Bytes::from_static(&[0xff; 64]),
            },
        ] {
            let encoded = message.to_bytes();
            assert_eq!(encoded.len(), message.len());
            assert_eq!(u16::from_be_bytes([encoded[2], encoded[3]]) as usize, message.len());
            assert_eq!(EapMessage::parse(&encoded).unwrap(), message);
        }
    }

    #[test]
    fn test_success_and_failure_are_header_only() {
        let success = EapMessage {
            code: EapCode::Success,
            identifier: 7,
            eap_type: None,
            data: Bytes::new(),
        };

        assert_eq!(success.to_bytes(), Bytes::from_static(&[3, 7, 0, 4]));
        assert!(success.is_final());
        assert!(!request(b"prompt").is_final());
    }

    /// RFC 3748 §4.1: a response echoes the request's identifier and type.
    #[test]
    fn test_response_echoes_the_request() {
        let response = EapMessage::response(&request(b"Enter your password"), Bytes::from_static(b"secret"));

        assert_eq!(response.code, EapCode::Response);
        assert_eq!(response.identifier, 80);
        assert_eq!(response.eap_type, Some(EapType::GenericTokenCard));
        assert_eq!(response.data, Bytes::from_static(b"secret"));
    }

    #[test]
    fn test_parse_rejects_bad_lengths() {
        // claims more than it carries
        assert!(EapMessage::parse(&[1, 80, 0, 32, 6]).is_err());
        // below the header size
        assert!(EapMessage::parse(&[1, 80, 0, 2, 6]).is_err());
        // truncated before the length field
        assert!(EapMessage::parse(&[1, 80]).is_err());
        // a request with no method type
        assert!(EapMessage::parse(&[1, 80, 0, 4]).is_err());
    }

    /// A message longer than its declared length keeps only what it declares:
    /// the EAP payload may be padded by the SK framing around it.
    #[test]
    fn test_parse_stops_at_the_declared_length() {
        let mut data = request(b"prompt").to_bytes().to_vec();
        data.extend_from_slice(&[0xaa; 8]);

        assert_eq!(EapMessage::parse(&data).unwrap(), request(b"prompt"));
    }
}
