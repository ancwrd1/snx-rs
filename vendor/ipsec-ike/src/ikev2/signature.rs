//! Signatures in AUTH payloads: RFC 7427 (method 14), RFC 8420 for Ed25519, RFC 4754 for the ECDSA methods and
//! RFC 7296 §3.8 for the RSA one.

use bytes::{Bytes, BytesMut};
use openssl::{
    nid::Nid,
    pkey::{HasPublic, Id, PKeyRef},
    x509::X509,
};

use crate::{
    certs::ClientCertificate,
    crypto::{DigestType, SignatureScheme, ecdsa_from_der, ecdsa_to_der},
    error::{Context, Result},
    ikev2::{
        model::{AuthMethod, SignatureHashAlgorithm},
        payload::AuthenticationPayload,
    },
};

// AlgorithmIdentifiers, RFC 7427 appendix A and RFC 8420 appendix A
const RSA_SHA256: &[u8] = &[
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
];
const RSA_SHA384: &[u8] = &[
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c, 0x05, 0x00,
];
const RSA_SHA512: &[u8] = &[
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d, 0x05, 0x00,
];
const ECDSA_SHA256: &[u8] = &[0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const ECDSA_SHA384: &[u8] = &[0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
const ECDSA_SHA512: &[u8] = &[0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04];
const ED25519: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];

// object identifiers, without tag and length
const OID_RSASSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
const OID_MGF1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];

const DER_INTEGER: u8 = 0x02;
const DER_NULL: u8 = 0x05;
const DER_OID: u8 = 0x06;
const DER_SEQUENCE: u8 = 0x30;
const DER_CONTEXT: u8 = 0xa0;

/// The schemes whose identifiers have no parameters to read.
const FIXED_SCHEMES: [(SignatureScheme, &[u8]); 7] = [
    (SignatureScheme::Ed25519, ED25519),
    (SignatureScheme::Ecdsa(DigestType::Sha256), ECDSA_SHA256),
    (SignatureScheme::Ecdsa(DigestType::Sha384), ECDSA_SHA384),
    (SignatureScheme::Ecdsa(DigestType::Sha512), ECDSA_SHA512),
    (SignatureScheme::RsaPkcs1(DigestType::Sha256), RSA_SHA256),
    (SignatureScheme::RsaPkcs1(DigestType::Sha384), RSA_SHA384),
    (SignatureScheme::RsaPkcs1(DigestType::Sha512), RSA_SHA512),
];

/// What an IKE_SA_INIT settled about signatures.
#[derive(Debug, Clone, Default)]
pub struct SignaturePolicy {
    /// The hashes we announced in SIGNATURE_HASH_ALGORITHMS, in order of preference. AUTH method 14 is accepted
    /// with these only.
    pub accepted: Vec<SignatureHashAlgorithm>,
    /// Those of them the peer announced as well. When empty, AUTH method 14 is not used.
    pub common: Vec<SignatureHashAlgorithm>,
    /// Whether an RSA key signs with RSASSA-PSS in preference to RSASSA-PKCS1-v1_5 in AUTH method 14.
    pub rsa_pss: bool,
}

impl SignatureHashAlgorithm {
    /// The digest, if we sign with it: not SHA-1, which RFC 8247 §3.2 rules out, and not `Identity`, which has none.
    pub fn to_digest_type(self) -> Option<DigestType> {
        match self {
            Self::Sha2_256 => Some(DigestType::Sha256),
            Self::Sha2_384 => Some(DigestType::Sha384),
            Self::Sha2_512 => Some(DigestType::Sha512),
            _ => None,
        }
    }

    /// Whether we can make and verify signatures with this hash.
    pub fn is_supported(self) -> bool {
        self == Self::Identity || self.to_digest_type().is_some()
    }

    /// The hash that has to be negotiated for a scheme.
    fn of(scheme: SignatureScheme) -> Option<Self> {
        match scheme {
            SignatureScheme::Ed25519 => Some(Self::Identity),
            SignatureScheme::RsaPss(digest) | SignatureScheme::RsaPkcs1(digest) | SignatureScheme::Ecdsa(digest) => {
                [Self::Sha2_256, Self::Sha2_384, Self::Sha2_512]
                    .into_iter()
                    .find(|hash| hash.to_digest_type() == Some(digest))
            }
            SignatureScheme::RsaPkcs1Raw => None,
        }
    }
}

/// The AUTH method, digest and coordinate length of a curve (RFC 4754 §3), if `key` is on one of its three.
fn ecdsa_method<T: HasPublic>(key: &PKeyRef<T>) -> Option<(AuthMethod, DigestType, usize)> {
    match key.ec_key().ok()?.group().curve_name()? {
        Nid::X9_62_PRIME256V1 => Some((AuthMethod::EcdsaSha256P256, DigestType::Sha256, 32)),
        Nid::SECP384R1 => Some((AuthMethod::EcdsaSha384P384, DigestType::Sha384, 48)),
        Nid::SECP521R1 => Some((AuthMethod::EcdsaSha512P521, DigestType::Sha512, 66)),
        _ => None,
    }
}

/// Signs with AUTH method 14 when a hash is agreed that the key can sign with, and else with the method for the
/// kind of key. The RSA one names no hash, so it is the caller's `rsa_digest`.
pub(crate) fn sign(
    certificate: &dyn ClientCertificate,
    policy: &SignaturePolicy,
    rsa_digest: DigestType,
    octets: &[u8],
) -> Result<(SignatureScheme, AuthenticationPayload)> {
    let leaf = certificate
        .certs()
        .into_iter()
        .next()
        .context("No client certificate")?;
    let key = X509::from_der(&leaf)?.public_key()?;
    let ecdsa = ecdsa_method(&key);

    let candidates = signature_candidates(key.id(), ecdsa.map(|(_, digest, _)| digest), policy);
    if let Some(scheme) = candidates.into_iter().find(|scheme| certificate.supports(*scheme)) {
        let signature = certificate.sign(scheme, octets)?;
        let auth = AuthenticationPayload {
            auth_method: AuthMethod::DigitalSignature,
            data: encode(scheme, &signature)?,
        };
        return Ok((scheme, auth));
    }

    match key.id() {
        Id::RSA => {
            let scheme = SignatureScheme::RsaPkcs1(rsa_digest);
            let auth = AuthenticationPayload {
                auth_method: AuthMethod::RsaDigitalSignature,
                data: certificate.sign(scheme, octets)?,
            };
            Ok((scheme, auth))
        }
        Id::EC => {
            let (auth_method, digest, len) = ecdsa.context("No AUTH method for the client certificate's curve")?;
            let scheme = SignatureScheme::Ecdsa(digest);
            let auth = AuthenticationPayload {
                auth_method,
                data: ecdsa_from_der(&certificate.sign(scheme, octets)?, len)?,
            };
            Ok((scheme, auth))
        }
        _ => bail!(
            Crypto,
            "The gateway did not agree to a signature the client certificate's key can make"
        ),
    }
}

/// The schemes for AUTH method 14 with a kind of key, the preferred first.
fn signature_candidates(key: Id, curve_digest: Option<DigestType>, policy: &SignaturePolicy) -> Vec<SignatureScheme> {
    let digests = || policy.common.iter().filter_map(|hash| hash.to_digest_type());

    match key {
        Id::RSA | Id::RSA_PSS => {
            let pss = digests().map(SignatureScheme::RsaPss);
            let pkcs1 = digests().map(SignatureScheme::RsaPkcs1);
            if policy.rsa_pss || key == Id::RSA_PSS {
                pss.chain(pkcs1).collect()
            } else {
                pkcs1.collect()
            }
        }
        Id::EC => {
            let mut digests = digests().collect::<Vec<_>>();
            // the digest as strong as the curve first, the rest as they were
            digests.sort_by_key(|digest| Some(*digest) != curve_digest);
            digests.into_iter().map(SignatureScheme::Ecdsa).collect()
        }
        Id::ED25519 if policy.common.contains(&SignatureHashAlgorithm::Identity) => vec![SignatureScheme::Ed25519],
        _ => Vec::new(),
    }
}

/// Verifies an AUTH method 14, 9, 10 or 11 signature with the key of `certificate`.
pub(crate) fn verify(
    auth: &AuthenticationPayload,
    policy: &SignaturePolicy,
    certificate: &[u8],
    octets: &[u8],
) -> Result<SignatureScheme> {
    let key = X509::from_der(certificate)?.public_key()?;

    if auth.auth_method == AuthMethod::DigitalSignature {
        let (scheme, salt_len, signature) = decode(&auth.data)?;
        ensure!(
            SignatureHashAlgorithm::of(scheme).is_some_and(|hash| policy.accepted.contains(&hash)),
            "Responder signed with {scheme:?}, whose hash we did not offer"
        );
        scheme.verify(&key, salt_len, octets, signature)?;
        return Ok(scheme);
    }

    let (method, digest, len) = ecdsa_method(&key).context("Not a key for the ECDSA AUTH methods")?;
    ensure!(
        auth.auth_method == method,
        "{:?} does not fit the certificate's key",
        auth.auth_method
    );
    ensure!(auth.data.len() == 2 * len, "ECDSA signature of the wrong length");

    let scheme = SignatureScheme::Ecdsa(digest);
    scheme.verify(&key, None, octets, &ecdsa_to_der(&auth.data)?)?;
    Ok(scheme)
}

/// RFC 7427 §3: the length of the AlgorithmIdentifier, the AlgorithmIdentifier, the signature.
fn encode(scheme: SignatureScheme, signature: &[u8]) -> Result<Bytes> {
    let algorithm = algorithm_identifier(scheme)?;

    let mut data = BytesMut::with_capacity(1 + algorithm.len() + signature.len());
    data.extend_from_slice(&[u8::try_from(algorithm.len())?]);
    data.extend_from_slice(&algorithm);
    data.extend_from_slice(signature);
    Ok(data.freeze())
}

/// The scheme, the salt length if it is RSASSA-PSS, and the signature.
fn decode(data: &[u8]) -> Result<(SignatureScheme, Option<u8>, &[u8])> {
    let (len, rest) = data.split_first().context("Empty digital signature")?;
    let (algorithm, signature) = rest
        .split_at_checked(usize::from(*len))
        .context("Truncated digital signature")?;

    if let Some((scheme, _)) = FIXED_SCHEMES.iter().find(|(_, identifier)| *identifier == algorithm) {
        return Ok((*scheme, None, signature));
    }

    let (digest, salt_len) =
        parse_pss(algorithm).with_context(|| format!("Unsupported signature algorithm {}", hex::encode(algorithm)))?;
    Ok((SignatureScheme::RsaPss(digest), Some(salt_len), signature))
}

fn algorithm_identifier(scheme: SignatureScheme) -> Result<Vec<u8>> {
    if let SignatureScheme::RsaPss(digest) = scheme {
        let hash = hash_oid(digest).context("No RSASSA-PSS identifier for the digest")?;
        let hash = der(DER_SEQUENCE, &[&der(DER_OID, &[hash]), &der(DER_NULL, &[])]);
        let mgf = der(DER_SEQUENCE, &[&der(DER_OID, &[OID_MGF1]), &hash]);
        let salt_len = der(DER_INTEGER, &[&[digest.hash_len() as u8]]);
        let parameters = der(
            DER_SEQUENCE,
            &[
                &der(DER_CONTEXT, &[&hash]),
                &der(DER_CONTEXT | 1, &[&mgf]),
                &der(DER_CONTEXT | 2, &[&salt_len]),
            ],
        );
        return Ok(der(DER_SEQUENCE, &[&der(DER_OID, &[OID_RSASSA_PSS]), &parameters]));
    }

    FIXED_SCHEMES
        .iter()
        .find(|(fixed, _)| *fixed == scheme)
        .map(|(_, identifier)| identifier.to_vec())
        .with_context(|| format!("No algorithm identifier for {scheme:?}"))
}

fn hash_oid(digest: DigestType) -> Option<&'static [u8]> {
    match digest {
        DigestType::Sha256 => Some(OID_SHA256),
        DigestType::Sha384 => Some(OID_SHA384),
        DigestType::Sha512 => Some(OID_SHA512),
        DigestType::Md5 | DigestType::Sha1 => None,
    }
}

/// Only for contents shorter than 128 octets, which take a single length octet.
fn der(tag: u8, contents: &[&[u8]]) -> Vec<u8> {
    let contents = contents.concat();
    debug_assert!(contents.len() < 128);
    let mut out = vec![tag, contents.len() as u8];
    out.extend(contents);
    out
}

/// Takes an element with the given tag off the front of `data`. As with [`der`], short lengths only.
fn take_der<'a>(data: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    let [found, len, rest @ ..] = *data else { return None };
    if *found != tag || *len >= 128 {
        return None;
    }
    let (contents, rest) = rest.split_at_checked(usize::from(*len))?;
    *data = rest;
    Some(contents)
}

/// Like [`take_der`], for the last element.
fn only_der(mut data: &[u8], tag: u8) -> Option<&[u8]> {
    let contents = take_der(&mut data, tag)?;
    data.is_empty().then_some(contents)
}

/// The digest and salt length in an id-RSASSA-PSS AlgorithmIdentifier (RFC 4055 §3.1). SHA-1 is the default for
/// both digests, so they have to be there, and have to be the same.
fn parse_pss(algorithm: &[u8]) -> Option<(DigestType, u8)> {
    let mut algorithm = only_der(algorithm, DER_SEQUENCE)?;
    if take_der(&mut algorithm, DER_OID)? != OID_RSASSA_PSS {
        return None;
    }

    let mut parameters = only_der(algorithm, DER_SEQUENCE)?;
    let digest = parse_hash(take_der(&mut parameters, DER_CONTEXT)?)?;

    let mut mgf = only_der(take_der(&mut parameters, DER_CONTEXT | 1)?, DER_SEQUENCE)?;
    if take_der(&mut mgf, DER_OID)? != OID_MGF1 || parse_hash(mgf)? != digest {
        return None;
    }

    // absent, it is 20
    let salt_len = match take_der(&mut parameters, DER_CONTEXT | 2) {
        Some(salt_len) => match only_der(salt_len, DER_INTEGER)? {
            [len] if *len < 128 => *len,
            _ => return None,
        },
        None => 20,
    };

    // the trailer field has one value, 1, whether it is spelled out or not
    if let Some(trailer) = take_der(&mut parameters, DER_CONTEXT | 3)
        && only_der(trailer, DER_INTEGER)? != [1]
    {
        return None;
    }

    parameters.is_empty().then_some((digest, salt_len))
}

/// RFC 4055 §2.1: the NULL parameters of a hash may be left out.
fn parse_hash(algorithm: &[u8]) -> Option<DigestType> {
    let mut algorithm = only_der(algorithm, DER_SEQUENCE)?;
    let oid = take_der(&mut algorithm, DER_OID)?;
    if !algorithm.is_empty() && only_der(algorithm, DER_NULL)? != [0u8; 0] {
        return None;
    }

    [DigestType::Sha256, DigestType::Sha384, DigestType::Sha512]
        .into_iter()
        .find(|digest| hash_oid(*digest) == Some(oid))
}

#[cfg(test)]
mod tests {
    use openssl::{
        asn1::Asn1Time,
        ec::{EcGroup, EcKey},
        hash::MessageDigest,
        pkey::{PKey, Private},
        rsa::Rsa,
        x509::X509NameBuilder,
    };

    use super::*;

    /// A certificate that supports what `limit` lets through.
    struct TestCertificate {
        key: PKey<Private>,
        certificate: Bytes,
        limit: fn(SignatureScheme) -> bool,
    }

    impl TestCertificate {
        fn new(key: PKey<Private>) -> Self {
            let mut name = X509NameBuilder::new().unwrap();
            name.append_entry_by_text("CN", "test").unwrap();
            let name = name.build();

            let mut builder = X509::builder().unwrap();
            builder.set_version(2).unwrap();
            builder.set_subject_name(&name).unwrap();
            builder.set_issuer_name(&name).unwrap();
            builder.set_pubkey(&key).unwrap();
            builder.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
            builder.set_not_after(&Asn1Time::days_from_now(1).unwrap()).unwrap();
            let digest = match key.id() {
                Id::ED25519 => MessageDigest::null(),
                _ => MessageDigest::sha256(),
            };
            builder.sign(&key, digest).unwrap();

            Self {
                key,
                certificate: builder.build().to_der().unwrap().into(),
                limit: |_| true,
            }
        }

        fn rsa() -> Self {
            Self::new(PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap())
        }

        fn ec(curve: Nid) -> Self {
            let group = EcGroup::from_curve_name(curve).unwrap();
            Self::new(PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap())
        }

        fn ed25519() -> Self {
            Self::new(PKey::generate_ed25519().unwrap())
        }
    }

    impl ClientCertificate for TestCertificate {
        fn issuer(&self) -> Bytes {
            Bytes::new()
        }
        fn issuer_name(&self) -> String {
            String::new()
        }
        fn subject(&self) -> Bytes {
            Bytes::new()
        }
        fn subject_name(&self) -> String {
            String::new()
        }
        fn fingerprint(&self) -> Bytes {
            Bytes::new()
        }
        fn certs(&self) -> Vec<Bytes> {
            vec![self.certificate.clone()]
        }
        fn supports(&self, scheme: SignatureScheme) -> bool {
            scheme.fits(&self.key) && (self.limit)(scheme)
        }
        fn sign(&self, scheme: SignatureScheme, data: &[u8]) -> Result<Bytes> {
            scheme.sign(&self.key, data)
        }
    }

    fn policy(common: &[SignatureHashAlgorithm]) -> SignaturePolicy {
        SignaturePolicy {
            accepted: ALL.to_vec(),
            common: common.to_vec(),
            rsa_pss: true,
        }
    }

    const ALL: [SignatureHashAlgorithm; 4] = [
        SignatureHashAlgorithm::Sha2_256,
        SignatureHashAlgorithm::Sha2_384,
        SignatureHashAlgorithm::Sha2_512,
        SignatureHashAlgorithm::Identity,
    ];

    /// Signs and verifies, and returns what was used.
    fn exchange(certificate: &TestCertificate, policy: &SignaturePolicy) -> (AuthMethod, SignatureScheme) {
        let (scheme, auth) = sign(certificate, policy, DigestType::Sha1, b"octets").unwrap();
        if auth.auth_method != AuthMethod::RsaDigitalSignature {
            let verified = verify(&auth, policy, &certificate.certificate, b"octets").unwrap();
            assert_eq!(verified, scheme);
            verify(&auth, policy, &certificate.certificate, b"others").unwrap_err();
        }
        (auth.auth_method, scheme)
    }

    /// The example of RFC 7427 appendix A.4.3 with SHA-256 throughout, and what the encoder makes of the rest.
    #[test]
    fn test_pss_algorithm_identifier() {
        let identifier = algorithm_identifier(SignatureScheme::RsaPss(DigestType::Sha256)).unwrap();
        assert_eq!(
            hex::encode(&identifier),
            "304106092a864886f70d01010a3034a00f300d06096086480165030402010500\
             a11c301a06092a864886f70d010108300d06096086480165030402010500a203020120"
        );

        for digest in [DigestType::Sha256, DigestType::Sha384, DigestType::Sha512] {
            let identifier = algorithm_identifier(SignatureScheme::RsaPss(digest)).unwrap();
            assert_eq!(parse_pss(&identifier), Some((digest, digest.hash_len() as u8)));

            for end in 0..identifier.len() {
                assert_eq!(parse_pss(&identifier[..end]), None);
            }
        }
        assert!(algorithm_identifier(SignatureScheme::RsaPss(DigestType::Sha1)).is_err());
        assert!(algorithm_identifier(SignatureScheme::RsaPkcs1Raw).is_err());
    }

    fn pss(hash: &[u8], mgf_hash: &[u8], rest: &[u8]) -> Vec<u8> {
        let mgf = der(DER_SEQUENCE, &[&der(DER_OID, &[OID_MGF1]), mgf_hash]);
        let parameters = [der(DER_CONTEXT, &[hash]), der(DER_CONTEXT | 1, &[&mgf]), rest.to_vec()].concat();
        der(
            DER_SEQUENCE,
            &[&der(DER_OID, &[OID_RSASSA_PSS]), &der(DER_SEQUENCE, &[&parameters])],
        )
    }

    #[test]
    fn test_pss_parameters_of_other_peers() {
        let sha256 = der(DER_SEQUENCE, &[&der(DER_OID, &[OID_SHA256])]);
        let sha384 = der(DER_SEQUENCE, &[&der(DER_OID, &[OID_SHA384])]);

        // no NULL, no salt length, and a trailer field spelled out
        assert_eq!(parse_pss(&pss(&sha256, &sha256, &[])), Some((DigestType::Sha256, 20)));
        assert_eq!(
            parse_pss(&pss(&sha256, &sha256, &[0xa2, 3, 2, 1, 32, 0xa3, 3, 2, 1, 1])),
            Some((DigestType::Sha256, 32))
        );

        for refused in [
            pss(&sha256, &sha384, &[]),
            pss(&sha256, &sha256, &[0xa3, 3, 2, 1, 2]),
            pss(&sha256, &sha256, &[0xa2, 3, 2, 1, 0xff]),
            pss(&sha256, &sha256, &[0]),
            // all of the defaults, which are SHA-1
            der(
                DER_SEQUENCE,
                &[&der(DER_OID, &[OID_RSASSA_PSS]), &der(DER_SEQUENCE, &[])],
            ),
        ] {
            assert_eq!(parse_pss(&refused), None, "{}", hex::encode(refused));
        }
    }

    #[test]
    fn test_the_key_and_the_agreed_hashes_choose_the_scheme() {
        use SignatureHashAlgorithm::*;

        let rsa = TestCertificate::rsa();
        let p384 = TestCertificate::ec(Nid::SECP384R1);
        let method = AuthMethod::DigitalSignature;

        let cases = [
            (&rsa, &ALL[..], method, SignatureScheme::RsaPss(DigestType::Sha256)),
            (&rsa, &[Sha2_512], method, SignatureScheme::RsaPss(DigestType::Sha512)),
            (
                &rsa,
                &[],
                AuthMethod::RsaDigitalSignature,
                SignatureScheme::RsaPkcs1(DigestType::Sha1),
            ),
            // nothing here is for an RSA key
            (
                &rsa,
                &[Identity],
                AuthMethod::RsaDigitalSignature,
                SignatureScheme::RsaPkcs1(DigestType::Sha1),
            ),
            (&p384, &ALL, method, SignatureScheme::Ecdsa(DigestType::Sha384)),
            (&p384, &[Sha2_256], method, SignatureScheme::Ecdsa(DigestType::Sha256)),
            (
                &p384,
                &[],
                AuthMethod::EcdsaSha384P384,
                SignatureScheme::Ecdsa(DigestType::Sha384),
            ),
        ];
        for (certificate, hashes, method, scheme) in cases {
            assert_eq!(exchange(certificate, &policy(hashes)), (method, scheme), "{hashes:?}");
        }

        for (curve, method) in [
            (Nid::X9_62_PRIME256V1, AuthMethod::EcdsaSha256P256),
            (Nid::SECP521R1, AuthMethod::EcdsaSha512P521),
        ] {
            assert_eq!(exchange(&TestCertificate::ec(curve), &policy(&[])).0, method);
        }

        let ed25519 = TestCertificate::ed25519();
        assert_eq!(exchange(&ed25519, &policy(&ALL)), (method, SignatureScheme::Ed25519));
        // it has no method of its own
        assert!(sign(&ed25519, &policy(&[Sha2_256]), DigestType::Sha1, b"octets").is_err());
    }

    #[test]
    fn test_rsa_falls_back_to_pkcs1() {
        let mut rsa = TestCertificate::rsa();
        let expected = (
            AuthMethod::DigitalSignature,
            SignatureScheme::RsaPkcs1(DigestType::Sha256),
        );

        let no_pss = SignaturePolicy {
            rsa_pss: false,
            ..policy(&ALL)
        };
        assert_eq!(exchange(&rsa, &no_pss), expected);

        // a token without PSS
        rsa.limit = |scheme| !matches!(scheme, SignatureScheme::RsaPss(_));
        assert_eq!(exchange(&rsa, &policy(&ALL)), expected);
    }

    #[test]
    fn test_refused_signatures() {
        let certificate = TestCertificate::ec(Nid::X9_62_PRIME256V1);
        let der = &certificate.certificate;
        let agreed = policy(&ALL);
        let (_, auth) = sign(&certificate, &agreed, DigestType::Sha1, b"octets").unwrap();

        // a hash we did not offer
        let other = SignaturePolicy {
            accepted: vec![SignatureHashAlgorithm::Sha2_384],
            ..agreed.clone()
        };
        let err = verify(&auth, &other, der, b"octets").unwrap_err().to_string();
        assert!(err.contains("did not offer"), "{err}");

        // another key, of the same kind and of another
        for other in [TestCertificate::ec(Nid::X9_62_PRIME256V1), TestCertificate::rsa()] {
            assert!(verify(&auth, &agreed, &other.certificate, b"octets").is_err());
        }

        for data in [&[][..], &[200, 1, 2], &[0], &[2, 5, 0, 1]] {
            let auth = AuthenticationPayload {
                auth_method: AuthMethod::DigitalSignature,
                data: Bytes::from_static(data),
            };
            assert!(verify(&auth, &agreed, der, b"octets").is_err());
        }

        // a curve's method with another curve's key, and a signature cut short
        let (_, auth) = sign(&certificate, &policy(&[]), DigestType::Sha1, b"octets").unwrap();
        let p384 = TestCertificate::ec(Nid::SECP384R1);
        assert!(verify(&auth, &agreed, &p384.certificate, b"octets").is_err());
        let short = AuthenticationPayload {
            data: auth.data.slice(..63),
            ..auth
        };
        assert!(verify(&short, &agreed, der, b"octets").is_err());
    }
}
