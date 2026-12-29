//! EAP-MSCHAPv2 (draft-kamath-pppext-eap-mschapv2-02), over MS-CHAP-V2 (RFC 2759), with the MSK of RFC 3079.

use bytes::{BufMut, Bytes, BytesMut};
use openssl::{
    sha::Sha1,
    symm::{Cipher, Crypter, Mode},
};
use secrecy::SecretSlice;

use crate::{
    crypto::mac_eq,
    error::{Context, Result},
    ikev2::md4::md4,
};

const OP_CHALLENGE: u8 = 1;
const OP_RESPONSE: u8 = 2;
const OP_SUCCESS: u8 = 3;
const OP_FAILURE: u8 = 4;

const HEADER_LEN: usize = 4;
const CHALLENGE_LEN: usize = 16;
const NT_RESPONSE_LEN: usize = 24;
// peer challenge, reserved, NT response, flags
const RESPONSE_VALUE_LEN: u8 = 49;

const MSK_LEN: usize = 64;

// RFC 2759 §8.7
const SIGNING_MAGIC: &[u8] = b"Magic server to client signing constant";
const PAD_MAGIC: &[u8] = b"Pad to make it do more than one iteration";

// RFC 3079 §3.4. The last two are named for the client's side of the connection.
const MASTER_KEY_MAGIC: &[u8] = b"This is the MPPE Master Key";
const SEND_KEY_MAGIC: &[u8] = b"On the client side, this is the send key; on the server side, it is the receive key.";
const RECEIVE_KEY_MAGIC: &[u8] =
    b"On the client side, this is the receive key; on the server side, it is the send key.";

/// What the server sent, in the data of an EAP request.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Request {
    Challenge { id: u8, challenge: [u8; CHALLENGE_LEN] },
    Success { message: Bytes },
    Failure { message: Bytes },
}

impl Request {
    pub fn parse(data: &[u8]) -> Result<Self> {
        let [op, id, len_hi, len_lo, body @ ..] = data else {
            bail!("Truncated EAP-MSCHAPv2 request");
        };
        let len = usize::from(u16::from_be_bytes([*len_hi, *len_lo]));
        let body = len
            .checked_sub(HEADER_LEN)
            .and_then(|len| body.get(..len))
            .context("EAP-MSCHAPv2 request with a bad length")?;

        match *op {
            OP_CHALLENGE => {
                let (size, rest) = body.split_first().context("Truncated EAP-MSCHAPv2 challenge")?;
                ensure!(
                    usize::from(*size) == CHALLENGE_LEN,
                    "EAP-MSCHAPv2 challenge of {size} octets"
                );
                let challenge = rest.first_chunk().context("Truncated EAP-MSCHAPv2 challenge")?;
                Ok(Self::Challenge {
                    id: *id,
                    challenge: *challenge,
                })
            }
            OP_SUCCESS => Ok(Self::Success {
                message: Bytes::copy_from_slice(body),
            }),
            OP_FAILURE => Ok(Self::Failure {
                message: Bytes::copy_from_slice(body),
            }),
            other => bail!("Unexpected EAP-MSCHAPv2 request {other}"),
        }
    }
}

/// The answers to a success and a failure request, which only acknowledge them.
pub(crate) const SUCCESS_RESPONSE: &[u8] = &[OP_SUCCESS];
pub(crate) const FAILURE_RESPONSE: &[u8] = &[OP_FAILURE];

/// The reason in a failure message, `E=691 R=0 C=... V=3 M=...` (RFC 2759 §6).
pub(crate) fn failure_reason(message: &[u8]) -> String {
    let message = String::from_utf8_lossy(message);
    let code = message
        .split_whitespace()
        .find_map(|field| field.strip_prefix("E="))
        .unwrap_or_default();

    let reason = match code {
        "646" => "logon is restricted at this time",
        "647" => "the account is disabled",
        "648" => "the password has expired",
        "649" => "the account has no dial-in permission",
        "691" => "wrong user name or password",
        "709" => "the password change failed",
        _ => return format!("EAP authentication failed: {}", message.escape_debug()),
    };
    format!("EAP authentication failed: {reason}")
}

/// What a login that answered a challenge still expects, and what it yields.
pub(crate) struct Answered {
    authenticator_response: [u8; 20],
    msk: SecretSlice<u8>,
}

impl Answered {
    /// Checks the server's proof that it knows the password as well, and hands out the MSK.
    pub fn verify(self, message: &[u8]) -> Result<SecretSlice<u8>> {
        let received = message
            .strip_prefix(b"S=")
            .and_then(|message| message.get(..40))
            .and_then(|response| hex::decode(response).ok())
            .context("Malformed EAP-MSCHAPv2 success message")?;

        ensure!(
            mac_eq(&self.authenticator_response, &received),
            Authentication,
            "The EAP server did not prove that it knows the password"
        );
        Ok(self.msk)
    }
}

/// The response to a challenge.
pub(crate) fn respond(
    id: u8,
    challenge: &[u8; CHALLENGE_LEN],
    username: &str,
    password: &[u8],
) -> Result<(Bytes, Answered)> {
    respond_with(id, challenge, &rand::random(), username, password)
}

fn respond_with(
    id: u8,
    challenge: &[u8; CHALLENGE_LEN],
    peer_challenge: &[u8; CHALLENGE_LEN],
    username: &str,
    password: &[u8],
) -> Result<(Bytes, Answered)> {
    let password = std::str::from_utf8(password).map_err(|_| err!(InvalidInput, "The password is not UTF-8"))?;
    let utf16 = password.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>();

    // RFC 2759 §4: the hash is of the user name without its domain, while the name is sent as it is
    let user = username.rsplit('\\').next().unwrap_or_default();
    let challenge_hash = sha1(&[peer_challenge, challenge, user.as_bytes()]);

    let password_hash = md4(&utf16);
    let password_hash_hash = md4(&password_hash);
    let nt_response = challenge_response(&challenge_hash[..8], &password_hash)?;

    let digest = sha1(&[&password_hash_hash, &nt_response, SIGNING_MAGIC]);
    let authenticator_response = sha1(&[&digest, &challenge_hash[..8], PAD_MAGIC]);

    let len = HEADER_LEN + 1 + usize::from(RESPONSE_VALUE_LEN) + username.len();
    let mut data = BytesMut::with_capacity(len);
    data.put_u8(OP_RESPONSE);
    data.put_u8(id);
    data.put_u16(u16::try_from(len).map_err(|_| err!(InvalidInput, "The user name is too long"))?);
    data.put_u8(RESPONSE_VALUE_LEN);
    data.put_slice(peer_challenge);
    data.put_bytes(0, 8);
    data.put_slice(&nt_response);
    data.put_u8(0);
    data.put_slice(username.as_bytes());

    let answered = Answered {
        authenticator_response,
        msk: derive_msk(&password_hash_hash, &nt_response).into(),
    };
    Ok((data.freeze(), answered))
}

fn sha1(parts: &[&[u8]]) -> [u8; 20] {
    let mut hasher = Sha1::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finish()
}

/// RFC 2759 §8.5: the challenge encrypted with DES under each seven octets of the zero-padded password hash.
fn challenge_response(challenge: &[u8], password_hash: &[u8; 16]) -> Result<[u8; NT_RESPONSE_LEN]> {
    let mut padded = [0u8; 21];
    padded[..16].copy_from_slice(password_hash);

    let mut response = [0u8; NT_RESPONSE_LEN];
    for (out, key) in response
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(padded.as_chunks::<7>().0)
    {
        out.copy_from_slice(&des(&expand_des_key(key), challenge)?);
    }
    Ok(response)
}

/// Spreads 56 bits over eight octets, whose lowest bits are parity and ignored.
fn expand_des_key(key: &[u8; 7]) -> [u8; 8] {
    let bits = key.iter().fold(0u64, |bits, octet| bits << 8 | u64::from(*octet));
    std::array::from_fn(|i| ((bits >> (49 - 7 * i)) as u8) << 1)
}

/// Triple DES with one key three times over is DES, which itself is in OpenSSL's legacy provider and need not
/// be there.
fn des(key: &[u8; 8], block: &[u8]) -> Result<Vec<u8>> {
    let mut crypter = Crypter::new(Cipher::des_ede3_ecb(), Mode::Encrypt, &key.repeat(3), None)?;
    crypter.pad(false);
    let mut out = vec![0u8; block.len() + 8];
    let count = crypter.update(block, &mut out)?;
    let rest = crypter.finalize(&mut out[count..])?;
    out.truncate(count + rest);
    Ok(out)
}

/// RFC 3079 §3.4 with 128-bit keys. The MSK is the server's receive key and its send key, zero-padded.
fn derive_msk(password_hash_hash: &[u8; 16], nt_response: &[u8; NT_RESPONSE_LEN]) -> Vec<u8> {
    let master_key = sha1(&[password_hash_hash, nt_response, MASTER_KEY_MAGIC]);
    let session_key = |magic: &[u8]| sha1(&[&master_key[..16], &[0; 40], magic, &[0xf2; 40]]);

    let mut msk = Vec::with_capacity(MSK_LEN);
    msk.extend_from_slice(&session_key(SEND_KEY_MAGIC)[..16]);
    msk.extend_from_slice(&session_key(RECEIVE_KEY_MAGIC)[..16]);
    msk.resize(MSK_LEN, 0);
    msk
}

/// What a server that knows the password makes of a response: its success message and the MSK.
#[cfg(test)]
pub(crate) fn server_side(
    challenge: &[u8; CHALLENGE_LEN],
    peer_challenge: &[u8; CHALLENGE_LEN],
    username: &str,
    password: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    use secrecy::ExposeSecret;

    let (_, answered) = respond_with(0, challenge, peer_challenge, username, password).unwrap();
    let message = format!("S={} M=OK", hex::encode_upper(answered.authenticator_response));
    (message.into_bytes(), answered.msk.expose_secret().to_vec())
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret;

    use super::*;

    // RFC 2759 §9.2 and RFC 3079 §3.5.3
    const CHALLENGE: [u8; 16] = [
        0x5b, 0x5d, 0x7c, 0x7d, 0x7b, 0x3f, 0x2f, 0x3e, 0x3c, 0x2c, 0x60, 0x21, 0x32, 0x26, 0x26, 0x28,
    ];
    const PEER_CHALLENGE: [u8; 16] = [
        0x21, 0x40, 0x23, 0x24, 0x25, 0x5e, 0x26, 0x2a, 0x28, 0x29, 0x5f, 0x2b, 0x3a, 0x33, 0x7c, 0x7e,
    ];
    const NT_RESPONSE: &str = "82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df";
    const SUCCESS: &[u8] = b"S=407A5589115FD0D6209F510FE9C04566932CDA56 M=Welcome";

    fn answer(username: &str) -> (Bytes, Answered) {
        respond_with(7, &CHALLENGE, &PEER_CHALLENGE, username, b"clientPass").unwrap()
    }

    #[test]
    fn test_response_matches_the_rfc_vector() {
        let (data, answered) = answer("User");

        assert_eq!(data[..5], [OP_RESPONSE, 7, 0, 58, 49]);
        assert_eq!(data[5..21], PEER_CHALLENGE);
        assert_eq!(data[21..29], [0; 8]);
        assert_eq!(hex::encode(&data[29..53]), NT_RESPONSE);
        assert_eq!(&data[53..], b"\0User");

        let msk = answered.verify(SUCCESS).unwrap();
        // the RFC's example has the server's send key only
        assert_eq!(
            hex::encode(&msk.expose_secret()[16..32]),
            "8b7cdc149b993a1ba118cb153f56dccb"
        );
        assert_eq!(msk.expose_secret().len(), MSK_LEN);
        assert_eq!(msk.expose_secret()[32..], [0; 32]);
        assert_ne!(msk.expose_secret()[16..32], msk.expose_secret()[..16]);
    }

    #[test]
    fn test_domain_is_sent_but_not_hashed() {
        let (data, answered) = answer("DOMAIN\\User");
        assert_eq!(hex::encode(&data[29..53]), NT_RESPONSE);
        assert_eq!(&data[54..], b"DOMAIN\\User");
        assert_eq!(usize::from(data[3]), data.len());
        answered.verify(SUCCESS).unwrap();
    }

    #[test]
    fn test_server_has_to_prove_itself() {
        for message in [
            &b"S=507A5589115FD0D6209F510FE9C04566932CDA56"[..],
            b"S=407A5589115FD0D6209F510FE9C04566932CDA5",
            b"S=zz7A5589115FD0D6209F510FE9C04566932CDA56",
            b"M=Welcome",
            b"",
        ] {
            assert!(answer("User").1.verify(message).is_err());
        }
    }

    #[test]
    fn test_parse_requests() {
        let challenge = [&[1, 7, 0, 24, 16], &CHALLENGE[..], b"srv"].concat();
        assert_eq!(
            Request::parse(&challenge).unwrap(),
            Request::Challenge {
                id: 7,
                challenge: CHALLENGE
            }
        );
        assert_eq!(
            Request::parse(&[&[3, 7, 0, 7][..], b"S=1"].concat()).unwrap(),
            Request::Success {
                message: Bytes::from_static(b"S=1")
            }
        );

        for end in 0..challenge.len() {
            assert!(Request::parse(&challenge[..end]).is_err());
        }
        // a length below the header's, a challenge of another size or past the declared length, and a response
        assert!(Request::parse(&[3, 7, 0, 3]).is_err());
        assert!(Request::parse(&[&[1, 7, 0, 13, 8], &CHALLENGE[..8]].concat()).is_err());
        assert!(Request::parse(&[&[1, 7, 0, 20, 16], &CHALLENGE[..]].concat()).is_err());
        assert!(Request::parse(&[2, 7, 0, 4]).is_err());
    }

    #[test]
    fn test_failure_reason() {
        let reason = failure_reason(b"E=691 R=1 C=00112233445566778899aabbccddeeff V=3 M=denied");
        assert_eq!(reason, "EAP authentication failed: wrong user name or password");
        assert_eq!(failure_reason(b"E=1 \x1b"), "EAP authentication failed: E=1 \\u{1b}");
    }
}
