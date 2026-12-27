//! Pieces of the Check Point login that both IKE versions build identically:
//! the client identity, the gateway certificate validation, and the CCC
//! authentication blob which travels in an IKEv1 attribute payload or an IKEv2
//! notify without changing shape.

use std::{
    net::Ipv4Addr,
    path::{Path, PathBuf},
};

use anyhow::Context;
use bytes::Bytes;
use i18n::tr;
use ipsec_ike::{
    certs::ClientCertificate,
    model::{Identity, IkeCertificateValidation},
};
use openssl::{nid::Nid, x509::X509};
use secrecy::ExposeSecret;
use tracing::{debug, warn};

use crate::{
    model::{
        MfaChallenge, MfaType,
        params::{CertType, IkeCertValidation, TunnelParams},
        proto::{AuthenticationRealm, AuthenticationState, ClientLoggingData, GatewayInformation, MsgObj},
    },
    platform::{Platform, PlatformAccess},
    sexpr::SExpression,
    util,
};

/// How the gateway certificate sent in the IKE AUTH exchange is validated, as `ike-cert-validation` selects.
pub(crate) async fn certificate_validation(
    params: &TunnelParams,
    info: &GatewayInformation,
) -> anyhow::Result<IkeCertificateValidation> {
    Ok(match params.ike_cert_validation {
        IkeCertValidation::None => IkeCertificateValidation::None,
        IkeCertValidation::Fingerprints => {
            let fingerprints = info
                .connectivity_info
                .internal_ca_fingerprint
                .values()
                .flat_map(|fp| util::snx_deobfuscate(fp).ok())
                .map(|v| String::from_utf8_lossy(&v).into_owned())
                .collect::<Vec<_>>();

            // A gateway which publishes no fingerprints has always been connected to unvalidated.
            if fingerprints.is_empty() {
                warn!("The gateway publishes no internal CA fingerprints, skipping certificate validation");
                IkeCertificateValidation::None
            } else {
                IkeCertificateValidation::Fingerprints(fingerprints)
            }
        }
        IkeCertValidation::TrustedIssuers => {
            let mut roots = Vec::new();

            for path in &params.ca_cert {
                let data = tokio::fs::read(path)
                    .await
                    .with_context(|| tr!("error-cannot-read-ca-cert", path = path.display().to_string()))?;
                roots.extend(der_certificates(&data)?);
            }

            IkeCertificateValidation::TrustedIssuers(roots)
        }
    })
}

/// The address the gateway certificate may be valid for besides `server-name`. It is taken from the gateway
/// information, which an on-path attacker can forge when `ignore-server-cert` is set, so it is accepted only
/// when the chain must lead to a `ca-cert` root: against the system roots, a publicly issued certificate for an
/// address the attacker controls would pass (GHSA-9mp7-5rmj-g286).
pub(crate) fn certificate_server_ip(
    validation: &IkeCertificateValidation,
    info: &GatewayInformation,
) -> Option<Ipv4Addr> {
    match validation {
        IkeCertificateValidation::TrustedIssuers(roots) if !roots.is_empty() => Some(info.connectivity_info.server_ip),
        _ => None,
    }
}

/// The `ca-cert` files may be PEM bundles or single DER certificates; `ipsec-ike` takes DER only.
fn der_certificates(data: &[u8]) -> anyhow::Result<Vec<Bytes>> {
    let certs = match X509::stack_from_pem(data) {
        Ok(certs) if !certs.is_empty() => certs,
        _ => vec![X509::from_der(data)?],
    };

    certs.iter().map(|cert| Ok(Bytes::from(cert.to_der()?))).collect()
}

pub(crate) fn new_identity(params: &TunnelParams, info: &GatewayInformation) -> anyhow::Result<Identity> {
    let hybrid_auth = !info.is_certificate_login_type(&params.login_type, params.user_defined_factor.as_deref());

    let identity = match params.cert_type {
        CertType::Pkcs12 => match (&params.cert_data, &params.cert_password) {
            (Some(data), Some(password)) => Identity::Pkcs12 {
                data: data.expose_secret().to_vec(),
                password: password.clone(),
                hybrid_auth,
            },
            _ => anyhow::bail!(tr!("error-no-pkcs12")),
        },
        CertType::Pkcs8 => match &params.cert_data {
            Some(data) => Identity::Pkcs8 {
                data: data.expose_secret().to_vec(),
                hybrid_auth,
            },
            None => anyhow::bail!(tr!("error-no-pkcs8")),
        },
        CertType::Pkcs11 => match params.cert_password {
            Some(ref pin) => Identity::Pkcs11 {
                driver_path: pkcs11_driver_path(params)?,
                pin: pin.clone(),
                key_id: params
                    .cert_id
                    .as_ref()
                    .map(|s| hex::decode(s.replace(':', "")).unwrap_or_default().into()),
                hybrid_auth,
            },
            None => anyhow::bail!(tr!("error-no-pkcs11")),
        },
        #[cfg(any(windows, target_os = "macos"))]
        CertType::System => {
            let common_name = match params.cert_id {
                Some(ref id) => id.clone(),
                None => default_system_cert_name()?,
            };
            Identity::System { common_name }
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        CertType::System => anyhow::bail!(tr!("error-not-implemented")),
        CertType::None => Identity::None,
    };
    Ok(identity)
}

// macOS reports the Bonjour name ("host.local"), while the machine certificate's CN carries the bare host name.
#[cfg(any(windows, target_os = "macos"))]
fn default_system_cert_name() -> anyhow::Result<String> {
    let name = hostname::get()?.to_string_lossy().into_owned();
    if cfg!(target_os = "macos") {
        Ok(name.split('.').next().unwrap_or_default().to_owned())
    } else {
        Ok(name)
    }
}

// The driver path comes from the client of the command socket, so it is only loaded when an administrator
// controls the library behind it.
fn pkcs11_driver_path(params: &TunnelParams) -> anyhow::Result<PathBuf> {
    let path = params.cert_path.as_deref().unwrap_or(Path::new("opensc-pkcs11.so"));
    Platform::get()
        .trusted_library_path(path)
        .ok_or_else(|| anyhow::anyhow!(tr!("error-untrusted-pkcs11-driver", path = path.display().to_string())))
}

/// The host part of the machine certificate's common name, which the gateway
/// logs as the machine name.
pub(crate) fn machine_name(certificate: &dyn ClientCertificate) -> Option<String> {
    certificate
        .certs()
        .first()
        .and_then(|der| X509::from_der(der.as_ref()).ok())
        .and_then(|cert| {
            cert.subject_name().entries().find_map(|entry| {
                if entry.object().nid() == Nid::COMMONNAME {
                    entry
                        .data()
                        .to_string()
                        .ok()
                        .and_then(|s| s.split('.').next().map(String::from))
                } else {
                    None
                }
            })
        })
}

pub(crate) fn auth_blob(
    params: &TunnelParams,
    info: &GatewayInformation,
    machine_name: Option<String>,
) -> anyhow::Result<SExpression> {
    let mut client_logging_data = params
        .client_logging_data
        .as_ref()
        .and_then(|path| ClientLoggingData::load(path).ok())
        .unwrap_or_default();

    client_logging_data.os_name.get_or_insert_with(|| "Windows".to_owned());
    client_logging_data.device_id.get_or_insert_with(util::get_device_id);
    if client_logging_data.machine_name.is_none() {
        client_logging_data.machine_name = machine_name;
    }

    debug!("Client logging data: {:?}", client_logging_data);

    let realm = AuthenticationRealm {
        client_type: params.tunnel_type.as_client_type().to_owned(),
        old_session_id: String::new(),
        protocol_version: 100,
        client_mode: params.client_mode.clone(),
        selected_realm_id: params.login_type.clone(),
        secondary_realm_hash: info
            .get_login_option(&params.login_type)
            .map(|o| o.secondary_realm_hash.clone()),
        client_logging_data: Some(client_logging_data),
    };

    SExpression::from_value(&realm)
}

/// The `msg_obj` S-expression that trails the challenge prompt, in both the
/// IKEv1 challenge attribute and the IKEv2 EAP request, and names the factor
/// the gateway is asking for.
pub(crate) fn challenge_from_msg_obj(msg_obj: &MsgObj) -> anyhow::Result<MfaChallenge> {
    if msg_obj
        .authentication_state
        .is_some_and(|state| state == AuthenticationState::Other)
    {
        anyhow::bail!(tr!("error-not-challenge-state"));
    }

    let factor = msg_obj.factor_message().context("Invalid challenge reply!")?;

    debug!("Challenge ID: {}", factor.id);

    let prompt = factor.def_msg.clone().context("No challenge prompt!")?;

    debug!("Challenge prompt: {}", prompt);

    Ok(MfaChallenge {
        mfa_type: MfaType::from_id(&factor.id),
        prompt,
        user_name_required: false,
    })
}

#[cfg(test)]
mod tests {
    use openssl::{
        asn1::Asn1Time,
        hash::MessageDigest,
        pkey::PKey,
        rsa::Rsa,
        x509::{X509, X509NameBuilder},
    };

    use super::*;
    use crate::model::proto::{ConnectivityInfo, ProtocolVersion};

    fn certificate(cn: &str) -> X509 {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();

        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", cn).unwrap();
        let name = name.build();

        let mut builder = X509::builder().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
        builder.set_not_after(&Asn1Time::days_from_now(1).unwrap()).unwrap();
        builder.sign(&key, MessageDigest::sha256()).unwrap();
        builder.build()
    }

    #[test]
    fn test_ca_cert_files_are_converted_to_der() {
        let (first, second) = (certificate("first"), certificate("second"));
        let der = |cert: &X509| Bytes::from(cert.to_der().unwrap());

        let bundle = [first.to_pem().unwrap(), second.to_pem().unwrap()].concat();
        assert_eq!(der_certificates(&bundle).unwrap(), vec![der(&first), der(&second)]);

        assert_eq!(der_certificates(&first.to_der().unwrap()).unwrap(), vec![der(&first)]);

        assert!(der_certificates(b"not a certificate").is_err());
    }

    #[test]
    fn test_gateway_reported_ip_needs_ca_cert_roots() {
        let server_ip = Ipv4Addr::new(192, 0, 2, 1);
        let info = GatewayInformation {
            protocol_version: ProtocolVersion { protocol_version: 0 },
            connectivity_info: ConnectivityInfo {
                default_authentication_method: None,
                client_enabled: true,
                supported_data_tunnel_protocols: vec![],
                connectivity_type: String::new(),
                server_ip,
                ipsec_transport: String::new(),
                tcpt_port: 0,
                natt_port: 0,
                connect_with_certificate_url: String::new(),
                internal_ca_fingerprint: Default::default(),
            },
            login_options_data: None,
        };

        let pinned = IkeCertificateValidation::TrustedIssuers(vec![Bytes::from(certificate("ca").to_der().unwrap())]);
        assert_eq!(certificate_server_ip(&pinned, &info), Some(server_ip));

        let system_roots = IkeCertificateValidation::TrustedIssuers(Vec::new());
        assert_eq!(certificate_server_ip(&system_roots, &info), None);

        let fingerprints = IkeCertificateValidation::Fingerprints(vec!["fp".to_owned()]);
        assert_eq!(certificate_server_ip(&fingerprints, &info), None);
        assert_eq!(certificate_server_ip(&IkeCertificateValidation::None, &info), None);
    }

    fn challenge(name: &str) -> MfaChallenge {
        let msg_obj = std::fs::read_to_string(format!("tests/msg_obj/{name}.txt"))
            .unwrap()
            .parse::<MsgObj>()
            .unwrap();
        challenge_from_msg_obj(&msg_obj).unwrap()
    }

    #[test]
    fn test_challenge_prompts_for_the_current_factor() {
        let password = challenge("challenge-password");
        assert_eq!(password.mfa_type, MfaType::PasswordInput);
        assert_eq!(password.prompt, "password: ");

        let otp = challenge("challenge-dynamic-id");
        assert_eq!(otp.mfa_type, MfaType::PasswordInput);
        assert_eq!(otp.prompt, "DynamicID password ");

        let saml = challenge("challenge-saml");
        assert_eq!(saml.mfa_type, MfaType::IdentityProvider);
        assert!(saml.prompt.starts_with("https://vpn.example.com/"));
    }
}
