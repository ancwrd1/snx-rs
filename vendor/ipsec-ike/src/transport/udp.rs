use std::{
    iter,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use bytes::Bytes;
use tokio::{
    net::UdpSocket,
    sync::{
        Notify,
        mpsc::{Receiver, channel},
    },
    task::JoinHandle,
    time::Instant,
};
use tracing::{debug, trace, warn};

use crate::{
    error::Result,
    message::IsakmpMessageCodec,
    transport::{IsakmpTransport, NATT_KEEPALIVE, NATT_KEEPALIVE_INTERVAL, TransportMessage},
};

const NATT_PORT: u16 = 4500;

// RFC 7383 §2.5.1: with no knowledge of the path MTU, IKE fragments over IPv4 should fit in 576-byte IP
// datagrams, which leaves this much after the IPv4 and UDP headers.
const MAX_IKE_DATAGRAM: usize = 576 - 20 - 8;

/// Returns the IKE message carried by a datagram received with `marker_len` bytes of Non-ESP Marker
/// (RFC 3948 §2.2), or `None` for anything else sharing the port: a datagram too short for the
/// marker, such as the one-byte NAT-keepalive (RFC 3948 §2.3), or an ESP packet, whose SPI in place
/// of the marker is never zero.
fn strip_non_esp_marker(data: &[u8], marker_len: usize) -> Option<&[u8]> {
    let (marker, message) = data.split_at_checked(marker_len)?;
    marker.iter().all(|b| *b == 0).then_some(message)
}

/// Whether a datagram that is not an IKE message is ESP sharing the NAT-T port: anything past the
/// marker length is, since the SPI that takes the marker's place is never zero. On port 500 there is
/// no marker and so no ESP.
fn is_esp(data: &[u8], marker_len: usize) -> bool {
    marker_len > 0 && data.len() > marker_len
}

/// Receives the ESP datagrams of a socket that IKE shares with the data path (RFC 3948 §2.1), still
/// carrying their UDP payload as sent.
pub type EspHandler = Box<dyn FnMut(Bytes) + Send>;

/// When a datagram was last sent to the gateway.
type LastSent = Arc<Mutex<Instant>>;

fn touch(last_sent: &LastSent) {
    *last_sent.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
}

fn last_sent_at(last_sent: &LastSent) -> Instant {
    *last_sent.lock().unwrap_or_else(|e| e.into_inner())
}

/// Sends a NAT-keepalive after `period` without a datagram sent. Unlike over TCPT, received traffic does
/// not defer it: RFC 3948 §2.3 keys the keepalive to outbound traffic, and many NATs refresh a UDP mapping
/// only on outbound packets.
async fn run_keepalive(socket: Arc<UdpSocket>, last_sent: LastSent, period: Duration) {
    loop {
        tokio::time::sleep_until(last_sent_at(&last_sent) + period).await;
        if last_sent_at(&last_sent) + period > Instant::now() {
            continue;
        }

        trace!("Sending NAT-T keepalive");
        // A failed send (e.g. ICMP unreachable reported on the connected socket) may be transient; the
        // task keeps going, unlike over TCPT where the connection is gone.
        if let Err(e) = socket.send(NATT_KEEPALIVE).await {
            warn!("NAT-T keepalive failed: {}", e);
        }
        touch(&last_sent);
    }
}

/// IKE over UDP. On port 4500 each message has the Non-ESP Marker of RFC 3948 §2.2 in front.
pub struct UdpTransport<M> {
    socket: Arc<UdpSocket>,
    codec: Box<dyn IsakmpMessageCodec<M> + Send + Sync>,
    message_offset: usize,
    receiver: Receiver<Bytes>,
    arrivals: Arc<Notify>,
    reader: Option<JoinHandle<()>>,
    last_sent: LastSent,
    keepalive_interval: Option<Duration>,
    keepalive: Option<JoinHandle<()>>,
    last_request: Vec<Bytes>,
}

impl<M> UdpTransport<M> {
    /// A transport on a connected socket. ESP packets that arrive on it are dropped, see
    /// [`UdpTransport::with_esp_handler`].
    pub fn new(socket: Arc<UdpSocket>, codec: Box<dyn IsakmpMessageCodec<M> + Send + Sync>) -> Self {
        Self::with_esp_handler(socket, codec, None)
    }

    /// A transport on a socket that ESP shares: its datagrams go to `esp`, or are dropped without one,
    /// as when the kernel decapsulates them before they reach the socket.
    pub fn with_esp_handler(
        socket: Arc<UdpSocket>,
        codec: Box<dyn IsakmpMessageCodec<M> + Send + Sync>,
        esp: Option<EspHandler>,
    ) -> Self {
        let port = socket.peer_addr().map(|a| a.port()).unwrap_or_default();
        let message_offset = if port == NATT_PORT { 4 } else { 0 };

        Self::with_message_offset(socket, codec, message_offset, esp)
    }

    fn with_message_offset(
        socket: Arc<UdpSocket>,
        codec: Box<dyn IsakmpMessageCodec<M> + Send + Sync>,
        message_offset: usize,
        mut esp: Option<EspHandler>,
    ) -> Self {
        let (tx, rx) = channel(16);
        let arrivals = Arc::new(Notify::new());

        let socket2 = socket.clone();
        let arrivals2 = arrivals.clone();

        let reader = tokio::spawn(async move {
            let mut receive_buffer = vec![0u8; 65536];

            while let Ok((len, _)) = socket2.recv_from(&mut receive_buffer).await {
                let datagram = &receive_buffer[..len];

                if let Some(data) = strip_non_esp_marker(datagram, message_offset) {
                    debug!("Received ISAKMP message, len: {}", len);
                    if tx.send(Bytes::copy_from_slice(data)).await.is_err() {
                        break;
                    }
                    arrivals2.notify_one();
                } else if let Some(esp) = esp.as_mut().filter(|_| is_esp(datagram, message_offset)) {
                    esp(Bytes::copy_from_slice(datagram));
                } else {
                    debug!("Discarding non-IKE datagram, len: {}", len);
                }
            }
        });

        Self {
            socket,
            codec,
            message_offset,
            receiver: rx,
            arrivals,
            reader: Some(reader),
            last_sent: Arc::new(Mutex::new(Instant::now())),
            keepalive_interval: None,
            keepalive: None,
            last_request: Vec::new(),
        }
    }

    /// Notified each time a message is queued, so that a request the peer opens can be received when it
    /// arrives; by then a receive may already have taken it.
    pub fn arrivals(&self) -> Arc<Notify> {
        self.arrivals.clone()
    }

    async fn send_datagrams(&mut self, datagrams: &[Bytes]) -> Result<()> {
        self.start_keepalive();
        touch(&self.last_sent);

        for data in datagrams {
            debug!(
                "Sending ISAKMP message, len: {}, to: {}",
                data.len() - self.message_offset,
                self.socket.peer_addr()?
            );
            trace!("Sending raw bytes: {}", hex::encode(&data[self.message_offset..]));
            self.socket.send(data).await?;
        }

        Ok(())
    }

    fn start_keepalive(&mut self) {
        if let (Some(interval), None) = (self.keepalive_interval, &self.keepalive) {
            self.keepalive = Some(tokio::spawn(run_keepalive(
                self.socket.clone(),
                self.last_sent.clone(),
                interval,
            )));
        }
    }

    fn stop_keepalive(&mut self) {
        if let Some(keepalive) = self.keepalive.take() {
            keepalive.abort();
        }
    }
}

/// The NAT-keepalive belongs to UDP-encapsulated IKE on port 4500 (RFC 3948 §2.3); on port 500 there is
/// no NAT in the path to keep open, as NAT detection would have moved the exchange to 4500.
fn keepalive_interval(message_offset: usize) -> Option<Duration> {
    (message_offset > 0).then_some(NATT_KEEPALIVE_INTERVAL)
}

impl<M: TransportMessage> UdpTransport<M> {
    /// The datagrams of `message`, each with the Non-ESP Marker this port needs.
    fn encode(&mut self, message: &M) -> Result<Vec<Bytes>> {
        trace!("Sending ISAKMP message: {:#?}", message);

        let datagrams = self
            .codec
            .encode_datagrams(message, MAX_IKE_DATAGRAM - self.message_offset)?;

        Ok(datagrams
            .into_iter()
            .map(|data| {
                if self.message_offset > 0 {
                    let mut buffer = Vec::with_capacity(self.message_offset + data.len());
                    buffer.extend(iter::repeat_n(0, self.message_offset));
                    buffer.extend(&data);
                    buffer.into()
                } else {
                    data
                }
            })
            .collect())
    }
}

#[async_trait]
impl<M: TransportMessage> IsakmpTransport<M> for UdpTransport<M> {
    async fn send(&mut self, message: &M) -> Result<()> {
        let datagrams = self.encode(message)?;
        self.send_datagrams(&datagrams).await
    }

    async fn send_request(&mut self, message: &M) -> Result<()> {
        let datagrams = self.encode(message)?;
        self.send_datagrams(&datagrams).await?;
        self.last_request = datagrams;
        Ok(())
    }

    async fn retransmit(&mut self) -> Result<()> {
        debug!("Retransmitting the last ISAKMP request");
        let datagrams = std::mem::take(&mut self.last_request);
        let result = self.send_datagrams(&datagrams).await;
        self.last_request = datagrams;
        result
    }

    fn is_reliable(&self) -> bool {
        false
    }

    async fn receive(&mut self, timeout: Duration) -> Result<M> {
        // discarded messages must not extend the wait
        let deadline = Instant::now() + timeout;

        let received_message = loop {
            let data = tokio::time::timeout_at(deadline, self.receiver.recv())
                .await?
                .ok_or_else(|| err!(Io, "The socket is closed"))?;

            trace!("Received raw bytes: {}", hex::encode(&data));

            match self.codec.decode(&data)? {
                Some(msg) => {
                    trace!("Received ISAKMP message: {:#?}", msg);
                    msg.check_informational()?;
                    break msg;
                }
                None => continue,
            }
        };

        Ok(received_message)
    }

    fn enable_keepalive(&mut self) {
        self.keepalive_interval = keepalive_interval(self.message_offset);
        self.start_keepalive();
    }

    // The socket is shared with the caller and stays usable; only the keepalive stops, and the next send
    // restarts it, as a reconnect does over TCPT.
    fn disconnect(&mut self) {
        self.stop_keepalive();
    }
}

impl<M> Drop for UdpTransport<M> {
    fn drop(&mut self) {
        if let Some(reader) = self.reader.take() {
            reader.abort();
        }
        self.stop_keepalive();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::CheckInformational;

    #[derive(Debug, Clone, PartialEq)]
    struct TestMessage(Bytes);

    impl CheckInformational for TestMessage {
        fn check_informational(&self) -> Result<()> {
            Ok(())
        }
    }

    struct TestCodec;

    impl IsakmpMessageCodec<TestMessage> for TestCodec {
        fn encode(&mut self, message: &TestMessage) -> Result<Bytes> {
            Ok(message.0.clone())
        }

        fn decode(&mut self, data: &[u8]) -> Result<Option<TestMessage>> {
            Ok((data != b"discard").then(|| TestMessage(Bytes::copy_from_slice(data))))
        }
    }

    /// A transport on a pair of connected loopback sockets, posing as port 4500 with a short keepalive
    /// interval; returns the gateway's socket.
    async fn natt_pair(interval: Duration) -> (UdpTransport<TestMessage>, UdpSocket) {
        let gateway = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(gateway.local_addr().unwrap()).await.unwrap();
        gateway.connect(client.local_addr().unwrap()).await.unwrap();

        let mut transport = UdpTransport::with_message_offset(Arc::new(client), Box::new(TestCodec), 4, None);
        transport.enable_keepalive();
        assert_eq!(transport.keepalive_interval, Some(NATT_KEEPALIVE_INTERVAL));
        transport.keepalive_interval = Some(interval);
        transport.stop_keepalive();
        transport.start_keepalive();
        (transport, gateway)
    }

    async fn recv(socket: &UdpSocket) -> Vec<u8> {
        let mut buf = [0u8; 1500];
        let len = tokio::time::timeout(Duration::from_secs(5), socket.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        buf[..len].to_vec()
    }

    async fn assert_nothing_received(socket: &UdpSocket, wait: Duration) {
        let mut buf = [0u8; 1500];
        assert!(tokio::time::timeout(wait, socket.recv(&mut buf)).await.is_err());
    }

    #[tokio::test]
    async fn test_natt_keepalive() {
        let (mut transport, gateway) = natt_pair(Duration::from_millis(20)).await;
        for _ in 0..2 {
            assert_eq!(recv(&gateway).await, NATT_KEEPALIVE);
        }

        transport.disconnect();
        assert!(transport.keepalive.is_none());
        // drop one that was already sent before the task stopped
        let mut buf = [0u8; 16];
        while gateway.try_recv(&mut buf).is_ok() {}
        assert_nothing_received(&gateway, Duration::from_millis(60)).await;

        transport
            .send(&TestMessage(Bytes::from_static(b"request")))
            .await
            .unwrap();
        assert_eq!(recv(&gateway).await, b"\0\0\0\0request");
        assert_eq!(recv(&gateway).await, NATT_KEEPALIVE);
    }

    #[tokio::test]
    async fn test_keepalive_deferred_by_sending() {
        let (mut transport, gateway) = natt_pair(Duration::from_millis(300)).await;
        for _ in 0..5 {
            transport
                .send(&TestMessage(Bytes::from_static(b"request")))
                .await
                .unwrap();
            assert_eq!(recv(&gateway).await, b"\0\0\0\0request");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(recv(&gateway).await, NATT_KEEPALIVE);
    }

    #[tokio::test]
    async fn test_keepalive_off_until_enabled() {
        let gateway = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(gateway.local_addr().unwrap()).await.unwrap();

        let mut transport =
            UdpTransport::<TestMessage>::with_message_offset(Arc::new(client), Box::new(TestCodec), 4, None);
        transport
            .send(&TestMessage(Bytes::from_static(b"request")))
            .await
            .unwrap();
        assert!(transport.keepalive.is_none());

        transport.enable_keepalive();
        assert!(transport.keepalive.is_some());
    }

    #[tokio::test]
    async fn test_retransmit_resends_the_request_not_a_response() {
        let (mut transport, gateway) = natt_pair(Duration::from_secs(60)).await;

        transport
            .send_request(&TestMessage(Bytes::from_static(b"request")))
            .await
            .unwrap();
        transport
            .send(&TestMessage(Bytes::from_static(b"response")))
            .await
            .unwrap();
        transport.retransmit().await.unwrap();

        assert_eq!(recv(&gateway).await, b"\0\0\0\0request");
        assert_eq!(recv(&gateway).await, b"\0\0\0\0response");
        assert_eq!(recv(&gateway).await, b"\0\0\0\0request");
    }

    #[test]
    fn test_keepalive_only_on_natt_port() {
        assert_eq!(keepalive_interval(4), Some(NATT_KEEPALIVE_INTERVAL));
        assert_eq!(keepalive_interval(0), None);
    }

    #[test]
    fn test_strip_non_esp_marker() {
        assert_eq!(strip_non_esp_marker(&[0, 0, 0, 0, 1, 2], 4), Some(&[1, 2][..]));
        assert_eq!(strip_non_esp_marker(&[0, 0, 0, 0], 4), Some(&[][..]));
        // NAT-keepalive
        assert_eq!(strip_non_esp_marker(&[0xff], 4), None);
        // ESP with a non-zero SPI
        assert_eq!(strip_non_esp_marker(&[0, 0, 0x10, 0, 1, 2], 4), None);
        // no marker on port 500
        assert_eq!(strip_non_esp_marker(&[1, 2], 0), Some(&[1, 2][..]));
    }

    #[test]
    fn test_is_esp() {
        assert!(is_esp(&[0, 0, 0x10, 0, 1, 2, 3, 4], 4));
        // NAT-keepalive
        assert!(!is_esp(&[0xff], 4));
        // no ESP on port 500
        assert!(!is_esp(&[0, 0, 0x10, 0, 1, 2, 3, 4], 0));
    }

    #[tokio::test]
    async fn test_shared_socket_demux() {
        let gateway = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(gateway.local_addr().unwrap()).await.unwrap();
        gateway.connect(client.local_addr().unwrap()).await.unwrap();

        let (esp_tx, mut esp_rx) = channel(16);
        let handler: EspHandler = Box::new(move |data| {
            let _ = esp_tx.try_send(data);
        });

        let mut transport =
            UdpTransport::<TestMessage>::with_message_offset(Arc::new(client), Box::new(TestCodec), 4, Some(handler));
        let arrivals = transport.arrivals();

        gateway.send(NATT_KEEPALIVE).await.unwrap();
        gateway.send(b"\0\0\x10\0esp-data").await.unwrap();
        gateway.send(b"\0\0\0\0request").await.unwrap();

        tokio::time::timeout(Duration::from_secs(5), arrivals.notified())
            .await
            .unwrap();

        let esp = tokio::time::timeout(Duration::from_secs(5), esp_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(esp.as_ref(), b"\0\0\x10\0esp-data");

        let message = transport.receive(Duration::from_secs(5)).await.unwrap();
        assert_eq!(message, TestMessage(Bytes::from_static(b"request")));
        assert!(esp_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn test_discarded_messages_do_not_extend_the_timeout() {
        let (mut transport, gateway) = natt_pair(Duration::from_secs(60)).await;
        let sender = tokio::spawn(async move {
            loop {
                gateway.send(b"\0\0\0\0discard").await.unwrap();
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });

        let result = tokio::time::timeout(Duration::from_secs(5), transport.receive(Duration::from_millis(200)))
            .await
            .expect("the wait was extended");
        assert!(result.unwrap_err().kind() == crate::ErrorKind::Timeout);
        sender.abort();
    }
}
