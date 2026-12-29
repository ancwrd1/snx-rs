//! IKEv2 (RFC 7296), for standard and for Check Point gateways. Start at [`service::Ikev2Service`] and
//! [`config::Ikev2Config`].

pub mod codec;
pub mod config;
pub mod eap;
mod md4;
pub mod message;
pub mod model;
pub(crate) mod mschapv2;
pub mod payload;
pub mod service;
pub mod session;
mod signature;
