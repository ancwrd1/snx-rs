//! Client certificates in the macOS keychain.

use bytes::Bytes;
use openssl::{pkey::Id, x509::X509};
use security_framework::{
    identity::SecIdentity,
    item::{ItemClass, ItemSearchOptions, Limit, Reference, SearchResult},
    key::{Algorithm, SecKey},
    os::macos::keychain::SecKeychain,
    policy::SecPolicy,
    trust::SecTrust,
};
use tracing::debug;

use super::{CertList, ClientCertificate};
use crate::{
    crypto::{DigestType, SignatureScheme},
    error::{Context, Result},
};

const SYSTEM_KEYCHAIN: &str = "/Library/Keychains/System.keychain";

/// Client certificate whose private key stays in the macOS keychain.
///
/// The counterpart of the Windows `SystemCertificate`: the identity is looked
/// up by a substring of its subject, first in the caller's default keychain
/// search list (which also covers CryptoTokenKit smart cards), then in the
/// System keychain, where a root daemon's machine certificate normally lives.
pub(crate) struct SystemCertificate {
    key: SecKey,
    certs: CertList,
}

impl SystemCertificate {
    pub fn new(common_name: &str) -> Result<Self> {
        debug!(
            "Searching keychain for identity with subject containing '{}'",
            common_name
        );

        let (identity, cert) = match Self::find_identity(None, common_name)? {
            Some(found) => found,
            None => {
                debug!("Not found in default keychains, trying {}", SYSTEM_KEYCHAIN);
                let system = SecKeychain::open(SYSTEM_KEYCHAIN).context("Cannot open System keychain")?;
                Self::find_identity(Some(system), common_name)?
                    .ok_or_else(|| err!(Crypto, "No identity matching '{}' in the keychain", common_name))?
            }
        };

        let certs = CertList(Self::build_chain(&identity, cert)?);

        let entity = certs.0.first().context("Empty certificate chain")?;
        if !matches!(entity.public_key()?.id(), Id::RSA | Id::EC) {
            bail!(Crypto, "Certificate public key is neither RSA nor EC");
        }

        debug!("Acquiring private key reference");

        let key = identity.private_key().context("Cannot get private key for identity")?;

        Ok(Self { key, certs })
    }

    fn find_identity(keychain: Option<SecKeychain>, common_name: &str) -> Result<Option<(SecIdentity, X509)>> {
        let mut options = ItemSearchOptions::new();
        options.class(ItemClass::identity()).load_refs(true).limit(Limit::All);
        if let Some(keychain) = keychain {
            options.keychains(&[keychain]);
        }

        // errSecItemNotFound surfaces as an error; an empty search is not a failure here.
        let results = match options.search() {
            Ok(results) => results,
            Err(e) if e.code() == -25300 => return Ok(None),
            Err(e) => return Err(e).context("Keychain identity search failed"),
        };

        for result in results {
            let SearchResult::Ref(Reference::Identity(identity)) = result else {
                continue;
            };
            let Ok(cert) = identity.certificate() else {
                continue;
            };
            let Ok(x509) = X509::from_der(&cert.to_der()) else {
                continue;
            };
            // Mirrors CERT_FIND_SUBJECT_STR on Windows: a substring match against any subject RDN value.
            let matches = x509
                .subject_name()
                .entries()
                .filter_map(|e| e.data().to_string().ok())
                .any(|v| v.contains(common_name));
            if matches {
                debug!("Found identity: {}", cert.subject_summary());
                return Ok(Some((identity, x509)));
            }
        }

        Ok(None)
    }

    /// Builds the chain from the keychain's trust store, leaving out the
    /// self-signed root as the Windows implementation does. Trust
    /// evaluation failing is not fatal: the gateway does its own
    /// validation, and a partial chain still carries the entity cert.
    fn build_chain(identity: &SecIdentity, entity: X509) -> Result<Vec<X509>> {
        let cert = identity.certificate()?;
        let trust = SecTrust::create_with_certificates(&[cert], &[SecPolicy::create_x509()])?;

        if let Err(e) = trust.evaluate_with_error() {
            debug!("Certificate trust evaluation failed: {}", e);
        }

        let mut out = vec![entity];

        for c in trust.chain().iter().skip(1) {
            let x509 = X509::from_der(&c.to_der())?;
            let self_signed = x509.subject_name().try_cmp(x509.issuer_name())? == std::cmp::Ordering::Equal;
            if self_signed {
                break;
            }
            out.push(x509);
        }

        Ok(out)
    }
}

impl ClientCertificate for SystemCertificate {
    fn issuer(&self) -> Bytes {
        self.certs.issuer()
    }

    fn issuer_name(&self) -> String {
        self.certs.issuer_name()
    }

    fn subject(&self) -> Bytes {
        self.certs.subject()
    }

    fn subject_name(&self) -> String {
        self.certs.subject_name()
    }

    fn fingerprint(&self) -> Bytes {
        self.certs.fingerprint()
    }

    fn certs(&self) -> Vec<Bytes> {
        self.certs.certs()
    }

    /// The PKCS#1 v1.5 algorithm is the one that pads the bytes as they are, without adding a
    /// `DigestInfo`: IKEv1 signs the bare hash, and for IKEv2 `prepare` has added it.
    fn sign(&self, scheme: SignatureScheme, data: &[u8]) -> Result<Bytes> {
        let algorithm = match scheme {
            SignatureScheme::RsaPkcs1Raw | SignatureScheme::RsaPkcs1(_) => Algorithm::RSASignatureDigestPKCS1v15Raw,
            SignatureScheme::RsaPss(DigestType::Sha256) => Algorithm::RSASignatureDigestPSSSHA256,
            SignatureScheme::RsaPss(DigestType::Sha384) => Algorithm::RSASignatureDigestPSSSHA384,
            SignatureScheme::RsaPss(DigestType::Sha512) => Algorithm::RSASignatureDigestPSSSHA512,
            SignatureScheme::Ecdsa(DigestType::Sha256) => Algorithm::ECDSASignatureDigestX962SHA256,
            SignatureScheme::Ecdsa(DigestType::Sha384) => Algorithm::ECDSASignatureDigestX962SHA384,
            SignatureScheme::Ecdsa(DigestType::Sha512) => Algorithm::ECDSASignatureDigestX962SHA512,
            other => bail!(Crypto, "The keychain does not sign with {other:?}"),
        };

        let signature = self
            .key
            .create_signature(algorithm, &scheme.prepare(data)?)
            .map_err(|e| err!(Crypto, "SecKeyCreateSignature failed: {}", e))?;
        Ok(signature.into())
    }
}
