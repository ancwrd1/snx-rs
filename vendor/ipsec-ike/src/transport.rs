//! How messages get to the gateway: UDP, or Check Point's TCPT.

use std::{fmt, time::Duration};

use async_trait::async_trait;

use crate::error::Result;

#[cfg(feature = "tcpt")]
pub mod tcpt;
mod udp;

#[cfg(feature = "tcpt")]
pub use tcpt::{TcptDataType, TcptTransport};
pub use udp::{EspHandler, UdpTransport};

/// Interval of the NAT-keepalive on an IKE channel, the 20 seconds suggested by RFC 3948 §4. An idle
/// channel is otherwise dropped by a NAT or firewall on the path (issue #2).
const NATT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);

/// The one-octet NAT-keepalive packet (RFC 3948 §2.3). The gateway discards it, and one echoed back
/// fails IKE message validation.
const NATT_KEEPALIVE: &[u8] = &[0xff];

/// A received message that may carry a fatal error notification. Each IKE
/// version decides which notifies abort the exchange, so the transport calls
/// through this rather than inspecting payloads itself.
pub trait CheckInformational {
    /// Fails with what the message reports, if that is fatal.
    fn check_informational(&self) -> Result<()>;
}

/// What a transport requires of the messages it carries.
pub trait TransportMessage: CheckInformational + fmt::Debug + Send + Sync {}

impl<T> TransportMessage for T where T: CheckInformational + fmt::Debug + Send + Sync {}

/// Carries the messages of one IKE SA to the gateway and back.
#[async_trait]
pub trait IsakmpTransport<M> {
    /// Sends a message.
    async fn send(&mut self, message: &M) -> Result<()>;

    /// Receives the next message. Fails with [`ErrorKind::Timeout`](crate::ErrorKind::Timeout) if none arrives in
    /// time, after which it can be called again.
    async fn receive(&mut self, timeout: Duration) -> Result<M>;

    /// Sends a request and waits for the next message, which is not necessarily its response. A transport that
    /// can lose its connection may repeat this on a new one.
    async fn send_receive(&mut self, message: &M, timeout: Duration) -> Result<M>
    where
        M: Sync,
    {
        self.send(message).await?;
        self.receive(timeout).await
    }

    /// Sends a request that `retransmit` can send again until its response arrives. Responses go out with
    /// `send` and leave it in place: the peer's own requests may be answered while ours is outstanding.
    async fn send_request(&mut self, message: &M) -> Result<()>
    where
        M: Sync,
    {
        self.send(message).await
    }

    /// Sends the last request again exactly as it first went out, so that the peer recognises it as a
    /// retransmission and replays its response instead of processing the request twice (RFC 7296 §2.1).
    async fn retransmit(&mut self) -> Result<()> {
        Ok(())
    }

    /// Whether a message once sent always arrives, leaving nothing for `retransmit` to do.
    fn is_reliable(&self) -> bool {
        true
    }

    /// Keeps an idle IKE channel open from now on. Off until the IKE SA is established: a gateway may drop
    /// a negotiation that receives a NAT-keepalive while it waits for the user to log in (snx-rs#279).
    fn enable_keepalive(&mut self) {}

    /// Closes the connection. A transport that knows how opens a new one for the next message.
    fn disconnect(&mut self);
}
