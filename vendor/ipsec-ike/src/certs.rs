//! Client certificates, wherever their keys are, and the validation of the gateway's.

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
};

use bytes::Bytes;
use openssl::{
    hash::MessageDigest,
    pkcs12::Pkcs12,
    pkey::{PKey, Private},
    sha::sha1,
    stack::Stack,
    x509::{X509, X509NameRef, X509StoreContext, store::X509StoreBuilder},
};
use rustls::{
    RootCertStore,
    client::{WebPkiServerVerifier, danger::ServerCertVerifier},
    crypto::CryptoProvider,
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use secrecy::ExposeSecret;
use tracing::{debug, trace};

use crate::{
    crypto::SignatureScheme,
    error::{Context, Error, ErrorKind, Result},
    model::{Identity, IkeCertificateValidation},
    rfc1751::key_to_english,
};

#[cfg(target_os = "macos")]
mod macos;
#[cfg(feature = "pkcs11")]
mod pkcs11;
#[cfg(windows)]
mod windows;

pub(crate) fn from_der_or_pem(data: &[u8]) -> Result<X509> {
    Ok(X509::from_der(data).or_else(|_| X509::from_pem(data))?)
}

/// Loads the client certificate an [`Identity`] names, alongside whether it
/// asks for hybrid authentication. Shared by both IKE versions' sessions,
/// which differ in what they do with the certificate, not in how they load it.
pub fn load_identity(identity: Identity) -> Result<(bool, Option<Arc<dyn ClientCertificate + Send + Sync>>)> {
    Ok(match identity {
        Identity::Pkcs12 {
            data,
            password,
            hybrid_auth,
        } => (
            hybrid_auth,
            Some(Arc::new(Pkcs8Certificate::from_pkcs12(
                &data,
                password.expose_secret(),
            )?)),
        ),
        Identity::Pkcs8 { data, hybrid_auth } => (hybrid_auth, Some(Arc::new(Pkcs8Certificate::from_pkcs8(&data)?))),
        #[cfg(feature = "pkcs11")]
        Identity::Pkcs11 {
            driver_path,
            pin,
            key_id,
            hybrid_auth,
        } => (
            hybrid_auth,
            Some(Arc::new(pkcs11::Pkcs11Certificate::new(driver_path, pin, key_id)?)),
        ),
        #[cfg(windows)]
        Identity::System { common_name } => (true, Some(Arc::new(windows::SystemCertificate::new(&common_name)?))),
        #[cfg(target_os = "macos")]
        Identity::System { common_name } => (true, Some(Arc::new(macos::SystemCertificate::new(&common_name)?))),
        Identity::PreSharedKey { .. } => bail!(InvalidInput, "Pre-shared keys are supported with IKEv2 only"),
        Identity::None => (false, None),
    })
}

/// Validates the certificates the gateway sent in its IKE AUTH exchange, the end-entity certificate
/// first, as RFC 7296 §3.6 requires of the certificate whose key signs AUTH.
///
/// For [`IkeCertificateValidation::TrustedIssuers`] the chain must lead to one of the given roots, or to
/// the system store when none are given, and the end-entity certificate must be valid for `server_name`
/// or `server_ip`, at least one of which must be given.
pub async fn validate_peer_certificates(
    certs: &[Bytes],
    validation: &IkeCertificateValidation,
    server_name: Option<&str>,
    server_ip: Option<Ipv4Addr>,
) -> Result<()> {
    let result = match validation {
        IkeCertificateValidation::None => {
            debug!("Gateway certificate validation is disabled");
            Ok(())
        }
        IkeCertificateValidation::Fingerprints(fingerprints) => validate_fingerprints(certs, fingerprints),
        IkeCertificateValidation::TrustedIssuers(roots) => {
            let names = server_names(server_name, server_ip)?;

            // the platform verifier may block on the OS store or on network revocation checks
            let certs = certs.to_vec();
            let roots = roots.clone();
            tokio::task::spawn_blocking(move || validate_trust_chain(&certs, &roots, &names))
                .await
                .unwrap_or_else(|e| Err(Error::new(ErrorKind::Authentication, e)))
        }
    };

    // whatever is wrong with the gateway's certificate, it is not one to trust
    result.map_err(|e| match e.kind() {
        ErrorKind::InvalidInput => e,
        _ => e.with_kind(ErrorKind::Authentication),
    })
}

/// The names the gateway certificate may be valid for: the host name first, then the address.
fn server_names(server_name: Option<&str>, server_ip: Option<Ipv4Addr>) -> Result<Vec<ServerName<'static>>> {
    let mut names = Vec::new();

    if let Some(server_name) = server_name {
        names.push(
            ServerName::try_from(server_name.to_owned())
                .map_err(|e| Error::new(ErrorKind::InvalidInput, e))
                .with_context(|| format!("Invalid gateway server name: {server_name}"))?,
        );
    }

    if let Some(server_ip) = server_ip {
        names.push(ServerName::from(IpAddr::V4(server_ip)));
    }

    ensure!(
        !names.is_empty(),
        InvalidInput,
        "Gateway certificate validation needs the server name or IP address"
    );

    Ok(names)
}

/// Accepts the gateway certificate when it has one of the given RFC 1751-encoded fingerprints: the first
/// 16 bytes of its SHA-1 digest, as the Check Point client displays them. Check Point publishes them as
/// `internal_ca_fingerprint`, but a live gateway showed they are of its own certificate, not of the CA.
///
/// Only the first certificate is checked: it carries the key AUTH is verified with (RFC 7296 §3.6), so a
/// match further down would let a peer sign with its own key while presenting the real gateway's
/// certificate alongside.
fn validate_fingerprints(certs: &[Bytes], fingerprints: &[String]) -> Result<()> {
    for fp in fingerprints {
        debug!("Trusted gateway fingerprint: {}", fp);
    }

    let cert = certs.first().context("No gateway certificate to validate")?;
    let cert_list = CertList::from_ipsec(&[cert])?;
    let fingerprint = key_to_english(cert_list.fingerprint()[0..16].try_into()?).join(" ");

    debug!("Fingerprint for: {}: {}", cert_list.subject_name(), fingerprint);

    if fingerprints.contains(&fingerprint) {
        debug!("Gateway certificate fingerprint validation succeeded");
        Ok(())
    } else {
        bail!(Authentication, "Gateway certificate fingerprint validation failed!");
    }
}

#[cfg(feature = "platform-verifier")]
fn system_verifier(provider: Arc<CryptoProvider>) -> Result<Arc<dyn ServerCertVerifier>> {
    Ok(Arc::new(rustls_platform_verifier::Verifier::new(provider)?))
}

#[cfg(not(feature = "platform-verifier"))]
fn system_verifier(_: Arc<CryptoProvider>) -> Result<Arc<dyn ServerCertVerifier>> {
    bail!(
        InvalidInput,
        "Validation against the system roots needs the platform-verifier feature"
    )
}

/// Builds a chain from the end-entity certificate to one of `roots`, or to a root in the system store when
/// `roots` is empty, and checks that the end-entity certificate is valid for one of `names`.
///
/// Custom roots replace the system store rather than extend it. They pin the gateway to its internal CA,
/// typically because its certificate cannot be validated otherwise; with the public roots also trusted, an
/// on-path attacker holding a publicly issued certificate for an address it controls would pass the name
/// check whenever that address is among `names` (GHSA-9mp7-5rmj-g286).
fn validate_trust_chain(certs: &[Bytes], roots: &[Bytes], names: &[ServerName<'static>]) -> Result<()> {
    // the gateway may send PEM as well as DER, which the verifier does not take
    let certs = CertList::from_ipsec(&certs.iter().collect::<Vec<_>>())?;

    debug!("Validating gateway certificate chain for: {}", certs.subject_name());

    let certs = certs.certs();
    let (end_entity, intermediates) = certs.split_first().context("No gateway certificate to validate")?;

    let provider = CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls_openssl::default_provider()));

    let verifier: Arc<dyn ServerCertVerifier> = if roots.is_empty() {
        debug!("Validating against the system root certificates");
        system_verifier(provider)?
    } else {
        debug!("Validating against {} configured root certificate(s) only", roots.len());
        let mut store = RootCertStore::empty();
        for root in roots {
            store
                .add(CertificateDer::from(root.as_ref()))
                .map_err(|e| Error::from(e).with_kind(ErrorKind::InvalidInput))
                .context("Invalid trusted root certificate")?;
        }
        WebPkiServerVerifier::builder_with_provider(Arc::new(store), provider).build()?
    };

    let end_entity = CertificateDer::from(end_entity.as_ref());
    let intermediates = intermediates
        .iter()
        .map(|cert| CertificateDer::from(cert.as_ref()))
        .collect::<Vec<_>>();

    let mut errors = Vec::new();

    for name in names {
        match verifier.verify_server_cert(&end_entity, &intermediates, name, &[], UnixTime::now()) {
            Ok(_) => {
                debug!("Gateway certificate chain validation succeeded for {}", name.to_str());
                return Ok(());
            }
            Err(e) => {
                debug!("Gateway certificate is not valid for {}: {e}", name.to_str());
                errors.push(format!("{}: {e}", name.to_str()));
            }
        }
    }

    bail!(
        Crypto,
        "Gateway certificate chain validation failed: {}",
        errors.join("; ")
    );
}

/// The client's certificate and the private key to it, wherever that is kept. The accessors are about the first
/// certificate, the one of the client itself.
///
/// An [`Identity`] covers the common cases. An implementation for another key store needs the certificates and
/// [`sign`](Self::sign).
pub trait ClientCertificate {
    /// The issuer's distinguished name, DER-encoded.
    fn issuer(&self) -> Bytes;

    /// The issuer's distinguished name for display.
    fn issuer_name(&self) -> String;

    /// The subject's distinguished name, DER-encoded.
    fn subject(&self) -> Bytes;

    /// The subject's distinguished name for display.
    fn subject_name(&self) -> String;

    /// The SHA-1 digest of the whole certificate.
    fn fingerprint(&self) -> Bytes;

    /// The certificates in DER, the client's own first and the ones that lead to its issuer after it.
    fn certs(&self) -> Vec<Bytes>;

    /// Whether the key can sign with `scheme`. Unless overridden, that is whether the scheme fits the first
    /// certificate's key.
    fn supports(&self, scheme: SignatureScheme) -> bool {
        self.certs()
            .first()
            .and_then(|cert| from_der_or_pem(cert).ok()?.public_key().ok())
            .is_some_and(|key| scheme.fits(&key))
    }

    /// Signs `data`, hashing it first where the scheme does.
    fn sign(&self, scheme: SignatureScheme, data: &[u8]) -> Result<Bytes>;
}

fn public_key_hash(cert: &X509) -> Result<[u8; 20]> {
    Ok(sha1(&cert.public_key()?.public_key_to_der()?))
}

/// The Certification Authority field of a CERTREQ for certificates issued by `roots`: the SHA-1 hashes of
/// their public keys, concatenated (RFC 7296 §3.7).
pub(crate) fn certificate_authority_hashes(roots: &[Bytes]) -> Result<Bytes> {
    let mut hashes = Vec::with_capacity(roots.len() * 20);
    for root in roots {
        let hash = from_der_or_pem(root)
            .and_then(|cert| public_key_hash(&cert))
            .map_err(|e| e.with_kind(ErrorKind::InvalidInput))
            .context("Invalid trusted root certificate")?;
        hashes.extend(hash);
    }
    Ok(hashes.into())
}

/// The subject name of the certificate in `certs` whose key is the one a CERTREQ hash stands for: the SHA-1
/// of the whole DER SubjectPublicKeyInfo (RFC 7296 §3.7), not just of the key bits as a subject key
/// identifier usually is.
pub(crate) fn find_by_key_hash(certs: &[Bytes], hash: &[u8]) -> Option<String> {
    certs
        .iter()
        .filter_map(|cert| from_der_or_pem(cert).ok())
        .find(|cert| public_key_hash(cert).is_ok_and(|key_hash| key_hash == hash))
        .map(|cert| format_x509_name(cert.subject_name()))
}

fn format_x509_name(name: &X509NameRef) -> String {
    name.entries().map(|e| format!("{e:?}")).collect::<Vec<_>>().join(",")
}

/// A certificate followed by those that lead to its issuer. The accessors are about the first and return an empty
/// value when there is none.
pub struct CertList(Vec<X509>);

impl CertList {
    /// Parses certificates as they arrive in CERT payloads. PEM is accepted as well as DER, as Check Point gateways
    /// may send it.
    pub fn from_ipsec(certs: &[&Bytes]) -> Result<Self> {
        let mut x509_list = Vec::new();
        for cert in certs {
            x509_list.push(from_der_or_pem(cert)?);
        }
        Ok(Self(x509_list))
    }

    /// Verifies the chain up to one of `ca_certs` alone. It does not look at names, see
    /// [`validate_peer_certificates`].
    pub fn verify(&self, ca_certs: &[Bytes]) -> Result<()> {
        debug!("Validating IPSec certificate: {}", self.subject_name());

        trace!("Entity certificate: {:#?}", &self.0[0]);

        debug!("Certificate issuer: {}", self.issuer_name());

        let mut chain = Stack::new()?;

        for cert in &self.0[1..] {
            trace!("Chain certificate: {:#?}", cert);
            chain.push(cert.clone())?;
        }

        let mut store_bldr = X509StoreBuilder::new()?;

        for ca in ca_certs {
            store_bldr.add_cert(from_der_or_pem(ca)?)?;
        }

        let store = store_bldr.build();

        let mut context = X509StoreContext::new()?;
        if context.init(&store, &self.0[0], &chain, |c| c.verify_cert())? {
            debug!("IPSec certificate validation succeeded!");
            Ok(())
        } else {
            Err(err!(Crypto, "IPSec certificate validation failed!"))
        }
    }

    /// The issuer's distinguished name, DER-encoded.
    pub fn issuer(&self) -> Bytes {
        self.0
            .first()
            .and_then(|c| c.issuer_name().to_der().ok())
            .unwrap_or_default()
            .into()
    }

    /// The issuer's distinguished name for display.
    pub fn issuer_name(&self) -> String {
        self.0
            .first()
            .map(|c| format_x509_name(c.issuer_name()))
            .unwrap_or_default()
    }

    /// The subject's distinguished name, DER-encoded.
    pub fn subject(&self) -> Bytes {
        self.0
            .first()
            .and_then(|c| c.subject_name().to_der().ok())
            .unwrap_or_default()
            .into()
    }

    /// The subject's distinguished name for display.
    pub fn subject_name(&self) -> String {
        self.0
            .first()
            .map(|c| format_x509_name(c.subject_name()))
            .unwrap_or_default()
    }

    /// The SHA-1 digest of the whole certificate.
    pub fn fingerprint(&self) -> Bytes {
        self.0
            .first()
            .map(|c| {
                c.digest(MessageDigest::sha1())
                    .map(|d| d.to_vec().into())
                    .unwrap_or_default()
            })
            .unwrap_or_default()
    }

    /// All certificates in DER, in order.
    pub fn certs(&self) -> Vec<Bytes> {
        self.0.iter().flat_map(|c| c.to_der().map(|c| c.into())).collect()
    }
}

/// A client certificate whose private key is in memory.
pub struct Pkcs8Certificate {
    pkey: PKey<Private>,
    certs: CertList,
}

impl Pkcs8Certificate {
    /// Reads the key and its certificates from a PKCS#12 file.
    pub fn from_pkcs12(data: &[u8], password: &str) -> Result<Self> {
        let pkcs12 = Pkcs12::from_der(data)?;
        let parsed = pkcs12.parse2(password)?;
        if let (Some(pkey), Some(cert)) = (parsed.pkey, parsed.cert) {
            let mut certs = vec![cert];
            if let Some(ca) = parsed.ca {
                certs.extend(ca);
            }
            Ok(Self {
                pkey,
                certs: CertList(certs),
            })
        } else {
            Err(err!(Crypto, "No certificate chain found in the PKCS12!"))
        }
    }

    /// Reads an unencrypted private key and its certificates from PEM, the client's own certificate first.
    pub fn from_pkcs8(data: &[u8]) -> Result<Self> {
        let pkey = PKey::private_key_from_pem(data)?;
        let stack = X509::stack_from_pem(data)?;

        Ok(Self {
            pkey,
            certs: CertList(stack.into_iter().collect()),
        })
    }
}

impl ClientCertificate for Pkcs8Certificate {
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

    fn sign(&self, scheme: SignatureScheme, data: &[u8]) -> Result<Bytes> {
        scheme.sign(&self.pkey, data)
    }
}

#[cfg(test)]
mod tests {
    use openssl::{
        asn1::Asn1Time,
        bn::{BigNum, MsbOption},
        rsa::Rsa,
        x509::{
            X509NameBuilder,
            extension::{BasicConstraints, SubjectAlternativeName},
        },
    };

    use super::*;

    const GATEWAY_NAME: &str = "gw.example.com";
    const GATEWAY_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

    /// A certificate signed by `issuer`, or self-signed without one. A CA when `ca`, otherwise a gateway
    /// certificate valid for [`GATEWAY_NAME`] and [`GATEWAY_IP`].
    fn certificate(cn: &str, key: &PKey<Private>, issuer: Option<(&X509, &PKey<Private>)>, ca: bool) -> X509 {
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", cn).unwrap();
        let name = name.build();

        let mut serial = BigNum::new().unwrap();
        serial.rand(64, MsbOption::MAYBE_ZERO, false).unwrap();

        let mut builder = X509::builder().unwrap();
        builder.set_version(2).unwrap();
        builder.set_serial_number(&serial.to_asn1_integer().unwrap()).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder
            .set_issuer_name(issuer.map_or(&name, |(cert, _)| cert.subject_name()))
            .unwrap();
        builder.set_pubkey(key).unwrap();
        builder.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
        builder.set_not_after(&Asn1Time::days_from_now(1).unwrap()).unwrap();

        let mut constraints = BasicConstraints::new();
        if ca {
            constraints.critical().ca();
        } else {
            let san = SubjectAlternativeName::new()
                .dns(GATEWAY_NAME)
                .ip(&GATEWAY_IP.to_string())
                .build(&builder.x509v3_context(issuer.map(|(cert, _)| cert.as_ref()), None))
                .unwrap();
            builder.append_extension(san).unwrap();
        }
        builder.append_extension(constraints.build().unwrap()).unwrap();

        builder
            .sign(issuer.map_or(key, |(_, key)| key), MessageDigest::sha256())
            .unwrap();
        builder.build()
    }

    fn rsa_key() -> PKey<Private> {
        PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
    }

    /// An internal CA and the gateway certificate it issued, both DER-encoded.
    fn internal_ca() -> (Bytes, Bytes) {
        let ca_key = rsa_key();
        let ca = certificate("Internal CA", &ca_key, None, true);
        let gateway = certificate("gateway", &rsa_key(), Some((&ca, &ca_key)), false);

        (ca.to_der().unwrap().into(), gateway.to_der().unwrap().into())
    }

    fn fingerprint(cert: &Bytes) -> String {
        let cert_list = CertList::from_ipsec(&[cert]).unwrap();
        key_to_english(cert_list.fingerprint()[0..16].try_into().unwrap()).join(" ")
    }

    #[tokio::test]
    async fn test_no_validation_accepts_anything() {
        validate_peer_certificates(&[], &IkeCertificateValidation::None, None, None)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_fingerprint_validation() {
        let (ca, gateway) = internal_ca();

        // the server name plays no part
        let trusted = IkeCertificateValidation::Fingerprints(vec![fingerprint(&gateway)]);
        validate_peer_certificates(
            &[gateway.clone(), ca.clone()],
            &trusted,
            Some("other.example.com"),
            None,
        )
        .await
        .unwrap();

        // the gateway certificate must come first, as the one AUTH is verified with
        let (_, impostor) = internal_ca();
        assert!(
            validate_peer_certificates(&[impostor, gateway.clone()], &trusted, None, None)
                .await
                .is_err()
        );

        let ca_only = IkeCertificateValidation::Fingerprints(vec![fingerprint(&ca)]);
        assert!(
            validate_peer_certificates(&[gateway.clone(), ca], &ca_only, None, None)
                .await
                .is_err()
        );

        let empty = IkeCertificateValidation::Fingerprints(Vec::new());
        assert!(
            validate_peer_certificates(std::slice::from_ref(&gateway), &empty, None, None)
                .await
                .is_err()
        );

        assert!(validate_peer_certificates(&[], &trusted, None, None).await.is_err());
    }

    #[tokio::test]
    async fn test_trusted_anchor_validation() {
        let (ca, gateway) = internal_ca();
        let trusted = IkeCertificateValidation::TrustedIssuers(vec![ca.clone()]);

        let single = std::slice::from_ref(&gateway);
        let chain = [gateway.clone(), ca];

        validate_peer_certificates(single, &trusted, Some(GATEWAY_NAME), None)
            .await
            .unwrap();
        validate_peer_certificates(&chain, &trusted, Some(GATEWAY_NAME), Some(GATEWAY_IP))
            .await
            .unwrap();
        validate_peer_certificates(single, &trusted, None, Some(GATEWAY_IP))
            .await
            .unwrap();

        // either one matching is enough
        validate_peer_certificates(single, &trusted, Some("other.example.com"), Some(GATEWAY_IP))
            .await
            .unwrap();
        validate_peer_certificates(single, &trusted, Some(GATEWAY_NAME), Some(Ipv4Addr::new(192, 0, 2, 2)))
            .await
            .unwrap();

        let err = validate_peer_certificates(single, &trusted, Some("other.example.com"), None)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("other.example.com"), "{err}");

        assert!(
            validate_peer_certificates(single, &trusted, None, Some(Ipv4Addr::new(192, 0, 2, 2)))
                .await
                .is_err()
        );

        let err = validate_peer_certificates(single, &trusted, None, None)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("needs the server name or IP address"), "{err}");

        let other = IkeCertificateValidation::TrustedIssuers(vec![internal_ca().0]);
        assert!(
            validate_peer_certificates(single, &other, Some(GATEWAY_NAME), None)
                .await
                .is_err()
        );

        let system_only = IkeCertificateValidation::TrustedIssuers(Vec::new());
        assert!(
            validate_peer_certificates(single, &system_only, Some(GATEWAY_NAME), None)
                .await
                .is_err()
        );

        assert!(
            validate_peer_certificates(&[], &trusted, Some(GATEWAY_NAME), None)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn test_trusted_anchor_validation_with_intermediate() {
        let root_key = rsa_key();
        let root = certificate("Root CA", &root_key, None, true);
        let intermediate_key = rsa_key();
        let intermediate = certificate("Intermediate CA", &intermediate_key, Some((&root, &root_key)), true);
        let gateway = certificate("gateway", &rsa_key(), Some((&intermediate, &intermediate_key)), false);

        let root = Bytes::from(root.to_der().unwrap());
        let intermediate = Bytes::from(intermediate.to_der().unwrap());
        let gateway = Bytes::from(gateway.to_der().unwrap());

        let trusted = IkeCertificateValidation::TrustedIssuers(vec![root]);
        validate_peer_certificates(
            &[gateway.clone(), intermediate.clone()],
            &trusted,
            Some(GATEWAY_NAME),
            None,
        )
        .await
        .unwrap();

        // the intermediate is not a root, and without it the chain is incomplete
        assert!(
            validate_peer_certificates(std::slice::from_ref(&gateway), &trusted, Some(GATEWAY_NAME), None)
                .await
                .is_err()
        );

        let intermediate_only = IkeCertificateValidation::TrustedIssuers(vec![intermediate]);
        validate_peer_certificates(&[gateway], &intermediate_only, Some(GATEWAY_NAME), None)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_trusted_anchor_validation_rejects_invalid_root() {
        let (ca, gateway) = internal_ca();
        let trusted = IkeCertificateValidation::TrustedIssuers(vec![ca, Bytes::from_static(b"not a certificate")]);

        let err = validate_peer_certificates(&[gateway], &trusted, Some(GATEWAY_NAME), None)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("Invalid trusted root certificate"), "{err}");
    }
}
