//! An IKE initiator and an ESP data path, to bring up an IPsec tunnel to a VPN gateway from user space.
//!
//! IKEv2 (RFC 7296) works with standard gateways such as strongSwan, and with those of Check Point. IKEv1 is for
//! Check Point only. There is no responder, and addresses inside and outside the tunnel are IPv4.
//!
//! The crate negotiates the tunnel and encrypts packets. Moving the packets is up to the caller, for instance with a
//! TUN device and [`esp::EspCodec`], or by giving the keys to the kernel.
//!
//! # Logging in
//!
//! A login takes a [`Ikev2Session`], which holds the credentials and the keys, a [`transport`] and an
//! [`Ikev2Service`] that runs the exchanges:
//!
//! ```no_run
//! use std::{net::SocketAddr, sync::Arc};
//!
//! use ipsec_ike::{
//!     ikev2::{
//!         config::Ikev2Config,
//!         payload::IdentificationPayload,
//!         service::{Ikev2AuthRequest, Ikev2Service, Ikev2Step},
//!         session::Ikev2Session,
//!     },
//!     model::{Identity, IkeCertificateValidation},
//!     session::{IsakmpSession, SessionType},
//!     transport::UdpTransport,
//! };
//! use tokio::net::UdpSocket;
//!
//! # async fn login() -> ipsec_ike::Result<()> {
//! let socket = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
//! socket.connect("vpn.example.com:4500").await?;
//! let (SocketAddr::V4(local), SocketAddr::V4(gateway)) = (socket.local_addr()?, socket.peer_addr()?) else {
//!     unreachable!("bound to an IPv4 address");
//! };
//!
//! let identity = Identity::PreSharedKey { key: b"a shared key".to_vec().into() };
//! let session = Ikev2Session::new(identity, SessionType::Initiator)?;
//! let transport = UdpTransport::new(socket, session.new_codec());
//! let config = Ikev2Config {
//!     id_i: Some(IdentificationPayload::email("user@example.com")),
//!     id_r: Some(IdentificationPayload::fqdn("vpn.example.com")),
//!     ..Ikev2Config::default()
//! };
//!
//! let mut service = Ikev2Service::new(Box::new(transport), session.clone(), config)?;
//! service.init_ike_sa(local, gateway).await?;
//!
//! // a pre-shared key authenticates the gateway as well, so there is no certificate to validate
//! let request = Ikev2AuthRequest::new(IkeCertificateValidation::None);
//! if let Ikev2Step::Done(result) = service.authenticate(request).await? {
//!     println!("Our address: {:?}", result.office_mode.map(|mode| mode.ip_address));
//!     println!("Ciphers: {:?} and {:?}", session.esp_in().cipher, session.esp_out().cipher);
//! }
//! # Ok(())
//! # }
//! ```
//!
//! `examples/strongswan.rs` in the repository goes on from there: it answers password prompts, sends packets and
//! keeps the tunnel up.
//!
//! # Security
//!
//! How to validate the gateway's certificate is an explicit choice, see [`model::IkeCertificateValidation`]. Without
//! validation anyone on the path can pose as the gateway and collect the password.
//!
//! The defaults of [`Ikev2Config`] leave out algorithms that are too weak today. Its Check Point profile keeps some
//! of them for old gateways.
//!
//! # Features
//!
//! On by default:
//!
//! - `esp`: the ESP data path in user space, the `esp` module
//! - `pkcs11`: client certificates on PKCS#11 tokens
//! - `platform-verifier`: validation of the gateway's certificate against the roots of the operating system
//!
//! Off by default:
//!
//! - `ikev1`: IKEv1 for Check Point gateways, the `ikev1` module
//! - `tcpt`: Check Point's TCP transport, the `transport::tcpt` module
//! - `vendored-openssl`: builds OpenSSL from source rather than use the one of the system
//!
//! [`Ikev2Config`]: ikev2::config::Ikev2Config
//! [`Ikev2Service`]: ikev2::service::Ikev2Service
//! [`Ikev2Session`]: ikev2::session::Ikev2Session

#![warn(missing_docs)]
// pnet's macros check for features of their own
#![allow(unexpected_cfgs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

#[macro_use]
mod error;
pub mod certs;
pub mod crypto;
#[cfg(feature = "esp")]
pub mod esp;
#[cfg(feature = "ikev1")]
pub mod ikev1;
pub mod ikev2;
pub mod message;
pub mod model;
pub mod payload;
mod rfc1751;
pub mod session;
pub mod transport;

pub use error::{Error, ErrorKind, Result};

/// Parsers that are not public, for the targets in `fuzz/`.
#[cfg(all(fuzzing, feature = "esp"))]
#[doc(hidden)]
pub mod fuzzing {
    /// The trailer of a decrypted ESP packet.
    pub fn strip_esp_trailer(data: Vec<u8>) -> crate::Result<Vec<u8>> {
        crate::esp::strip_trailer(data)
    }

    /// The data of an EAP-MSCHAPv2 request.
    pub fn parse_mschapv2(data: &[u8]) -> crate::Result<()> {
        crate::ikev2::mschapv2::Request::parse(data).map(|_| ())
    }
}
