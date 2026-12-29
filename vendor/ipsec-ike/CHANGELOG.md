# Changelog

## 0.3.0 (unreleased)

The first version for gateways other than Check Point's.

### Added

- IKEv2 with standard gateways, tested with strongSwan: `Ikev2Config` says what to offer, and `Ikev2Config::check_point()` is the profile for Check Point.
- Logins with a pre-shared key, EAP-MSCHAPv2, and certificates with RSA-PSS, ECDSA and Ed25519 keys (RFC 7427).
- X25519, and key exchanges of their own for child SAs (perfect forward secrecy).
- `Ikev2Service::rekey_ike_sa` and `Ikev2Service::check_liveness`.
- The gateway's identity is held to `Ikev2Config::id_r` or to its certificate.
- An anti-replay window in `EspCodec`.
- The features `esp`, `pkcs11` and `platform-verifier`, which are on by default.
- Documentation of the whole public API.

### Changed

- The crate is now called `ipsec-ike`, so its paths start with `ipsec_ike::`. It was `isakmp`.
- IKEv1 and the TCPT transport, both for Check Point gateways only, need the features `ikev1` and `tcpt`, which are off by default.
- All functions return `ipsec_ike::Error`, whose `kind()` tells apart a refused login, a timeout and the rest. It was `anyhow::Error`; `error.downcast_ref::<ExchangeRejected>()` is now `error.rejection()`.
- `Ikev2Service::new` takes an `Ikev2Config`.
- The steps of a login have new names. `Ikev2Service`: `do_sa_init` is now `init_ike_sa`, `do_auth` is `authenticate` and `step` is `answer_challenge`. `Ikev1Service`: `do_sa_proposal` is now `propose_sa`, `do_key_exchange` is `exchange_keys`, `do_identity_protection` is `exchange_identities`, `do_esp_proposal` is `propose_esp` and `respond_esp_proposal` is `accept_esp`.
- `AuthResult::office_mode` is optional, as are the `OfficeMode` parameter of `IsakmpSession::save` and the result of `IsakmpSession::load`. Sessions saved by 0.2 can still be loaded.
- `ClientCertificate::sign` takes a `SignatureScheme`.
- `Ikev2AuthRequest`, `IdentityRequest` and `IkeCertificateValidation` have no default: a login has to say how to validate the gateway's certificate.
- Enums that may grow, and structs that are only returned, are `#[non_exhaustive]`.
- A rekey by the gateway is held to the configured algorithms.

### Fixed

- Installing the same keys in an `EspCodec` twice no longer restarts the sequence numbers, also when one codec serves both directions or the SA has outlived its `ttl`.
- Unprotected IKEv2 messages are ignored once the IKE SA has keys. A forged one could close the tunnel or replace the keys of the child SA.
- Two panics on malformed messages, found by fuzzing: an EAP request that ends before its method type, and an IKEv1 delete payload with empty SPIs.
- The SPIs of a received IKEv1 delete payload are no longer off by the two octets of their count.
- A request of the gateway that crosses one of ours is no longer taken for the response.
- A PKCS#11 module that stays loaded can be used more than once.
- Over TCPT, a malformed message is no longer taken for a broken connection, which repeated the request.
- Keys are no longer written to the log at trace level, nor to the `Debug` output of the types that hold them. The same goes for the session cookie of a Check Point gateway.

### Removed

- The conversions of `DigestType` and `CipherType` to types of the `openssl` crate.
- The `rfc1751` and `ikev2::signature` modules are private.
