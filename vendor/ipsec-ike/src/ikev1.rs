//! IKEv1 (RFC 2409), as Check Point gateways speak it: main mode with a certificate or hybrid authentication, their
//! variant of XAUTH and mode config, and quick mode. It is not meant for other gateways.

pub mod codec;
pub mod message;
pub mod model;
pub mod payload;
pub mod service;
pub mod session;
