//! Client certificates on a PKCS#11 token.

use std::path::{Path, PathBuf};

use bytes::Bytes;
use cryptoki::{
    context::{CInitializeArgs, CInitializeFlags, Pkcs11},
    error::{Error as Pkcs11Error, RvError},
    mechanism::{
        Mechanism, MechanismType,
        eddsa::{EddsaParams, EddsaSignatureScheme},
        rsa::{PkcsMgfType, PkcsPssParams},
    },
    object::{Attribute, AttributeType, CertificateType, KeyType},
    session::{Session, UserType},
    slot::Slot,
    types::AuthPin,
};
use openssl::{pkey::Id, x509::X509};
use secrecy::{ExposeSecret, SecretString};
use tracing::debug;

use super::{CertList, ClientCertificate};
use crate::{
    crypto::{DigestType, SignatureScheme, ecdsa_to_der},
    error::{Context, Result},
};

pub(crate) struct Pkcs11Certificate {
    driver_path: PathBuf,
    pin: SecretString,
    key_id: Option<Bytes>,
    certs: CertList,
    mechanisms: Vec<MechanismType>,
}

/// The mechanism for a scheme, all of them ones that leave the hashing to us: tokens support those widest.
fn pkcs11_mechanism(scheme: SignatureScheme) -> Result<Mechanism<'static>> {
    Ok(match scheme {
        SignatureScheme::RsaPkcs1Raw | SignatureScheme::RsaPkcs1(_) => Mechanism::RsaPkcs,
        SignatureScheme::RsaPss(digest) => {
            let (hash_alg, mgf) = match digest {
                DigestType::Sha256 => (MechanismType::SHA256, PkcsMgfType::MGF1_SHA256),
                DigestType::Sha384 => (MechanismType::SHA384, PkcsMgfType::MGF1_SHA384),
                DigestType::Sha512 => (MechanismType::SHA512, PkcsMgfType::MGF1_SHA512),
                other => bail!(Crypto, "No RSA-PSS with {other:?}"),
            };
            Mechanism::RsaPkcsPss(PkcsPssParams {
                hash_alg,
                mgf,
                s_len: digest.hash_len().try_into()?,
            })
        }
        SignatureScheme::Ecdsa(_) => Mechanism::Ecdsa,
        SignatureScheme::Ed25519 => Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Pure)),
    })
}

impl Pkcs11Certificate {
    fn init_session(driver_path: &Path, pin: &str) -> Result<(Pkcs11, Slot, Session)> {
        debug!("Initializing PKCS11");
        let pkcs11 = Pkcs11::new(driver_path)?;
        match pkcs11.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
            // Each use loads the module anew, and one that a previous use left in memory, as SoftHSM, is still set up
            Ok(()) | Err(Pkcs11Error::Pkcs11(RvError::CryptokiAlreadyInitialized, _)) => {}
            Err(e) => return Err(e.into()),
        }

        let slots = pkcs11.get_slots_with_token()?;

        debug!("Total slots: {}", slots.len());
        let slot = slots.into_iter().next().context("No slots found")?;

        let user_pin = AuthPin::new(pin.to_owned().into());

        debug!("Opening session");
        let session = pkcs11.open_ro_session(slot)?;

        debug!("Authenticating user");
        session.login(UserType::User, Some(&user_pin))?;

        Ok((pkcs11, slot, session))
    }

    pub fn new(driver_path: PathBuf, pin: SecretString, key_id: Option<Bytes>) -> Result<Self> {
        let (pkcs11, slot, session) = Self::init_session(&driver_path, pin.expose_secret())?;

        // without the list the token is taken to do what every one does, PKCS#1 v1.5
        let mechanisms = pkcs11.get_mechanism_list(slot).unwrap_or_else(|e| {
            debug!("Cannot list the token's mechanisms: {e}");
            Vec::new()
        });

        let mut cert_template = vec![
            Attribute::Token(true),
            Attribute::Private(false),
            Attribute::CertificateType(CertificateType::X_509),
        ];

        if let Some(ref key_id) = key_id {
            cert_template.push(Attribute::Id(key_id.to_vec()));
        }

        let mut certs = Vec::new();

        debug!("Reading certificates");

        for obj in session.find_objects(&cert_template)? {
            if let Some(Attribute::Value(value)) =
                session.get_attributes(obj, &[AttributeType::Value])?.into_iter().next()
            {
                certs.push(X509::from_der(&value)?);
            }
        }

        Ok(Self {
            driver_path,
            pin,
            key_id,
            certs: CertList(certs),
            mechanisms,
        })
    }

    fn key_type(&self) -> Result<KeyType> {
        let certificate = self.certs.0.first().context("No certificate on the token")?;
        Ok(match certificate.public_key()?.id() {
            Id::EC => KeyType::EC,
            Id::ED25519 => KeyType::EC_EDWARDS,
            _ => KeyType::RSA,
        })
    }
}

impl ClientCertificate for Pkcs11Certificate {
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

    fn supports(&self, scheme: SignatureScheme) -> bool {
        let fits = self
            .certs
            .0
            .first()
            .and_then(|cert| cert.public_key().ok())
            .is_some_and(|key| scheme.fits(&key));

        fits && match pkcs11_mechanism(scheme) {
            Ok(Mechanism::RsaPkcs) => true,
            Ok(mechanism) => self.mechanisms.contains(&mechanism.mechanism_type()),
            Err(_) => false,
        }
    }

    fn sign(&self, scheme: SignatureScheme, data: &[u8]) -> Result<Bytes> {
        let (_pkcs11, _, session) = Self::init_session(&self.driver_path, self.pin.expose_secret())?;

        let mut priv_key_template = vec![
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::Sign(true),
            Attribute::KeyType(self.key_type()?),
        ];

        if let Some(ref key_id) = self.key_id {
            priv_key_template.push(Attribute::Id(key_id.to_vec()));
        }

        debug!("Looking up for private key");

        let key = session
            .find_objects(&priv_key_template)?
            .into_iter()
            .next()
            .context("No private key!")?;

        let always_auth = matches!(
            session
                .get_attributes(key, &[AttributeType::AlwaysAuthenticate])?
                .into_iter()
                .next(),
            Some(Attribute::AlwaysAuthenticate(true))
        );

        if always_auth {
            debug!("Authenticating for additional context");
            let user_pin = AuthPin::new(self.pin.expose_secret().to_owned().into());
            session.login(UserType::ContextSpecific, Some(&user_pin))?;
        }

        debug!("Signing with {scheme:?}");

        let signature = session.sign(&pkcs11_mechanism(scheme)?, key, &scheme.prepare(data)?)?;

        match scheme {
            // PKCS#11 returns r | s
            SignatureScheme::Ecdsa(_) => ecdsa_to_der(&signature),
            _ => Ok(signature.into()),
        }
    }
}
