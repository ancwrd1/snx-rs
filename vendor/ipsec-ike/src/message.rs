//! What the messages of the two IKE versions have in common, which is little: the length of the header.

use bytes::Bytes;

use crate::error::Result;

/// The version octet of an IKEv1 header.
pub const IKEV1_VERSION: u8 = 0x10;
/// The version octet of an IKEv2 header.
pub const IKEV2_VERSION: u8 = 0x20;

/// Fixed ISAKMP header size: RFC 2408 §3.1 for IKEv1, RFC 7296 §3.1 for IKEv2.
/// The two versions interpret the fields after the SPIs differently but agree
/// on the length.
pub const ISAKMP_HEADER_LEN: usize = 28;

/// Framing for one IKE version. `M` is that version's message type: the two
/// versions share nothing but the 28-byte header size, so the transport is
/// generic over the message and the codec supplies the version-specific
/// encode/decode.
pub trait IsakmpMessageCodec<M> {
    /// Encodes `message`, encrypted if the SA has keys and the exchange calls for it.
    fn encode(&mut self, message: &M) -> Result<Bytes>;

    /// Encodes `message` into the datagrams that carry it. A version that can split a message (IKEv2
    /// fragmentation, RFC 7383) keeps each one within `max_len` bytes where it has agreed to with the
    /// peer; otherwise this is the single encoded message, whatever its size. Only a datagram transport
    /// calls this: a stream carries a message of any length.
    fn encode_datagrams(&mut self, message: &M, max_len: usize) -> Result<Vec<Bytes>> {
        let _ = max_len;
        Ok(vec![self.encode(message)?])
    }

    /// Decodes a datagram or TCPT frame. `None` if there is nothing to act on yet, or ever: a fragment of a message,
    /// a duplicate, or something that is not for this SA.
    fn decode(&mut self, data: &[u8]) -> Result<Option<M>>;
}
