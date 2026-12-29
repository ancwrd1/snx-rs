# IKE initiator and ESP data path in Rust

[![github actions](https://github.com/ancwrd1/ipsec-ike/workflows/CI/badge.svg)](https://github.com/ancwrd1/ipsec-ike/actions)
[![license](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![license](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

## General information

`ipsec-ike` is a library to bring up an IPsec tunnel to a VPN gateway from user space: it negotiates the tunnel and encrypts packets, and leaves moving them to the caller. [snx-rs](https://github.com/ancwrd1/snx-rs) uses it for its Check Point VPN tunnels.

- IKEv2 with standard gateways, tested with strongSwan, and with Check Point gateways
- IKEv1 with Check Point gateways only
- Logins with a pre-shared key, a password (EAP-GTC, EAP-MSCHAPv2) or a certificate (RSA, ECDSA, Ed25519), and Check Point's multi-factor authentication
- Client certificates from PKCS#12 and PEM files, PKCS#11 tokens, the Windows certificate store and the macOS keychain
- ESP in user space with AES-GCM or AES-CBC, over UDP or Check Point's TCPT
- Linux, Windows and macOS

## Roadmap

The following features are not implemented yet:

- [ ] IPv6 support
- [ ] EAP-TLS
- [ ] Post-quantum key exchange
- [ ] Responder API (server side)
- [ ] MOBIKE

## Usage

The [crate documentation](src/lib.rs) shows a login. There are examples for a standard gateway and for Check Point's:

```sh
cargo run --example strongswan -- vpn.example.com --id user@example.com --ca ca.pem --ping 10.98.0.1
cargo run --example cp-ikev2 --features tcpt -- --help
```

OpenSSL comes from the system. The feature `vendored-openssl` builds it from source instead. `esp`, `pkcs11` and `platform-verifier` (validation against the roots of the operating system) are on by default and can be left out.

For Check Point gateways, `ikev1` adds IKEv1 and `tcpt` their TCP transport. Both are off by default. IKEv2 over UDP works with these gateways without them.

## Security

Validating the gateway's certificate is an explicit choice. Without it anyone on the path can pose as the gateway. The library has not been audited. See [SECURITY.md](SECURITY.md) for how to report a vulnerability.

## License

Licensed under the MIT or the Apache 2.0 license, at your option ([LICENSE-MIT](LICENSE-MIT) or [LICENSE-APACHE](LICENSE-APACHE))
