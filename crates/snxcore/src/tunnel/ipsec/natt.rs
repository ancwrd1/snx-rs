use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, anyhow};
use bytes::Bytes;
use futures::channel::mpsc as packet_mpsc;
use isakmp::{
    message::IsakmpMessageCodec,
    transport::{EspHandler, UdpTransport},
};
use tokio::{
    net::UdpSocket,
    sync::{Notify, mpsc, oneshot},
    task::JoinHandle,
};
use tracing::debug;

use crate::{
    model::params::TransportType,
    platform::{NetworkInterface, Platform, PlatformAccess, UdpSocketExt},
    tunnel::{
        TunnelEvent,
        ipsec::imp::tun::{PacketReceiver, PacketSender},
    },
};

const NON_ESP_MARKER_LEN: usize = 4;
const ESP_CHANNEL_SIZE: usize = 1024;

// Both packets are IKE SA requests that do some magic of unblocking NATT port for some users.
const NMAP_KNOCK: &[&[u8]] = &[
    &[
        0x0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x1, 0x10, 0x2, 0x0,
        0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0xc0, 0x0, 0x0, 0x0, 0xa4, 0x0, 0x0, 0x0, 0x1, 0x0, 0x0, 0x0, 0x1, 0x0, 0x0,
        0x0, 0x98, 0x1, 0x1, 0x0, 0x4, 0x3, 0x0, 0x0, 0x24, 0x1, 0x1, 0x0, 0x0, 0x80, 0x1, 0x0, 0x5, 0x80, 0x2, 0x0,
        0x2, 0x80, 0x3, 0x0, 0x1, 0x80, 0x4, 0x0, 0x2, 0x80, 0xb, 0x0, 0x1, 0x0, 0xc, 0x0, 0x4, 0x0, 0x0, 0x0, 0x1,
        0x3, 0x0, 0x0, 0x24, 0x2, 0x1, 0x0, 0x0, 0x80, 0x1, 0x0, 0x5, 0x80, 0x2, 0x0, 0x1, 0x80, 0x3, 0x0, 0x1, 0x80,
        0x4, 0x0, 0x2, 0x80, 0xb, 0x0, 0x1, 0x0, 0xc, 0x0, 0x4, 0x0, 0x0, 0x0, 0x1, 0x3, 0x0, 0x0, 0x24, 0x3, 0x1, 0x0,
        0x0, 0x80, 0x1, 0x0, 0x1, 0x80, 0x2, 0x0, 0x2, 0x80, 0x3, 0x0, 0x1, 0x80, 0x4, 0x0, 0x2, 0x80, 0xb, 0x0, 0x1,
        0x0, 0xc, 0x0, 0x4, 0x0, 0x0, 0x0, 0x1, 0x0, 0x0, 0x0, 0x24, 0x4, 0x1, 0x0, 0x0, 0x80, 0x1, 0x0, 0x1, 0x80,
        0x2, 0x0, 0x1, 0x80, 0x3, 0x0, 0x1, 0x80, 0x4, 0x0, 0x2, 0x80, 0xb, 0x0, 0x1, 0x0, 0xc, 0x0, 0x4, 0x0, 0x0,
        0x0, 0x1,
    ],
    &[
        0x31, 0x27, 0xfc, 0xb0, 0x38, 0x10, 0x9e, 0x89, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x1, 0x10, 0x2, 0x0,
        0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0xcc, 0xd, 0x0, 0x0, 0x5c, 0x0, 0x0, 0x0, 0x1, 0x0, 0x0, 0x0, 0x1, 0x0, 0x0,
        0x0, 0x50, 0x1, 0x1, 0x0, 0x2, 0x3, 0x0, 0x0, 0x24, 0x1, 0x1, 0x0, 0x0, 0x80, 0x1, 0x0, 0x5, 0x80, 0x2, 0x0,
        0x2, 0x80, 0x4, 0x0, 0x2, 0x80, 0x3, 0x0, 0x3, 0x80, 0xb, 0x0, 0x1, 0x0, 0xc, 0x0, 0x4, 0x0, 0x0, 0xe, 0x10,
        0x0, 0x0, 0x0, 0x24, 0x2, 0x1, 0x0, 0x0, 0x80, 0x1, 0x0, 0x5, 0x80, 0x2, 0x0, 0x1, 0x80, 0x4, 0x0, 0x2, 0x80,
        0x3, 0x0, 0x3, 0x80, 0xb, 0x0, 0x1, 0x0, 0xc, 0x0, 0x4, 0x0, 0x0, 0xe, 0x10, 0xd, 0x0, 0x0, 0x18, 0x1e, 0x2b,
        0x51, 0x69, 0x5, 0x99, 0x1c, 0x7d, 0x7c, 0x96, 0xfc, 0xbf, 0xb5, 0x87, 0xe4, 0x61, 0x0, 0x0, 0x0, 0x4, 0xd,
        0x0, 0x0, 0x14, 0x40, 0x48, 0xb7, 0xd5, 0x6e, 0xbc, 0xe8, 0x85, 0x25, 0xe7, 0xde, 0x7f, 0x0, 0xd6, 0xc2, 0xd3,
        0xd, 0x0, 0x0, 0x14, 0x90, 0xcb, 0x80, 0x91, 0x3e, 0xbb, 0x69, 0x6e, 0x8, 0x63, 0x81, 0xb5, 0xec, 0x42, 0x7b,
        0x1f, 0x0, 0x0, 0x0, 0x14, 0x26, 0x24, 0x4d, 0x38, 0xed, 0xdb, 0x61, 0xb3, 0x17, 0x2a, 0x36, 0xe3, 0xd0, 0xcf,
        0xb8, 0x19,
    ],
];

pub struct NattProber {
    address: SocketAddr,
    port_knock: bool,
}

impl NattProber {
    pub fn new(address: SocketAddr, port_knock: bool) -> Self {
        Self { address, port_knock }
    }

    pub async fn probe(&self) -> anyhow::Result<()> {
        if self.send_probe().await.is_err() {
            if self.port_knock {
                // attempt to unblock NATT port by sending some magic packets to port 500
                self.send_nmap_knock().await?;
                self.send_nmap_knock().await?;
            }

            self.send_probe().await.context(i18n::tr!("error-probing-failed"))
        } else {
            Ok(())
        }
    }

    async fn send_probe(&self) -> anyhow::Result<()> {
        const TIMEOUTS: &[Duration] = &[
            Duration::from_millis(200),
            Duration::from_millis(500),
            Duration::from_secs(1),
        ];

        debug!("Sending NAT-T probe to {}", self.address);
        let udp = UdpSocket::bind("0.0.0.0:0").await?;
        let data = vec![0u8; 32];

        for &timeout in TIMEOUTS {
            if let Ok(reply) = udp.send_receive(&data, timeout, self.address).await
                && reply.len() == 32
            {
                let source_port: [u8; 4] = reply[8..12].try_into()?;
                let dest_port: [u8; 4] = reply[12..16].try_into()?;
                debug!(
                    "Received NAT-T reply from {}: source port: {}, dest port: {}, hash: {}",
                    self.address,
                    u32::from_be_bytes(source_port),
                    u32::from_be_bytes(dest_port),
                    hex::encode(&reply[reply.len() - 16..reply.len()])
                );
                return Ok(());
            }
        }
        Err(anyhow!(i18n::tr!("error-no-natt-reply")))
    }

    async fn send_nmap_knock(&self) -> anyhow::Result<()> {
        debug!("Sending magic knock IKE SAs to {}", self.address);

        let udp = UdpSocket::bind("0.0.0.0:0").await?;
        udp.connect(format!("{}:500", self.address.ip())).await?;

        for probe in NMAP_KNOCK {
            let _ = udp.send(probe).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;

        Ok(())
    }
}

/// The IKE message in a datagram received on the NAT-T port, past its Non-ESP Marker (RFC 3948 §2.2).
/// The kernel hands such datagrams to an ESPINUDP socket with the marker in place.
pub(crate) fn non_esp_payload(data: &[u8]) -> Option<&[u8]> {
    let (marker, message) = data.split_at_checked(NON_ESP_MARKER_LEN)?;
    (marker.iter().all(|b| *b == 0) && !message.is_empty()).then_some(message)
}

// start a fake UDP listener with the UDP_ENCAP option.
// this is necessary to perform automatic decapsulation of incoming ESP packets
pub async fn start_natt_listener(
    socket: Arc<UdpSocket>,
    sender: mpsc::Sender<TunnelEvent>,
) -> anyhow::Result<oneshot::Sender<()>> {
    let (tx, mut rx) = oneshot::channel();

    debug!("Listening for NAT-T packets on port {}", socket.local_addr()?);

    tokio::spawn(async move {
        let mut buf = [0u8; 1024];

        loop {
            tokio::select! {
                result = socket.recv_from(&mut buf) => {
                    if let Ok((size, _)) = result && let Some(message) = non_esp_payload(&buf[0..size]) {
                        let data = Bytes::copy_from_slice(message);
                        let _ = sender.send(TunnelEvent::RemoteControlData(data)).await;
                    }
                }
                _ = &mut rx => {
                    break;
                }
            }
        }
        debug!("NAT-T listener stopped");
    });

    Ok(tx)
}

/// Wakes the connector for each IKE message queued on the shared socket, so that a request the gateway
/// opens is answered right away rather than at the next rekey check.
pub(crate) fn forward_ike_arrivals(arrivals: Arc<Notify>, sender: mpsc::Sender<TunnelEvent>) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            arrivals.notified().await;
            if sender.send(TunnelEvent::IkeMessagePending).await.is_err() {
                break;
            }
        }
    })
}

/// The UDP socket of an IKEv2 SA, which ESP shares on the NAT-T port as RFC 3948 has it: one NAT
/// mapping for both, kept open by the IKE NAT-keepalive. The kernel separates ESP from IKE on the
/// socket when it decapsulates ESP; otherwise the IKE transport's reader does.
#[derive(Clone)]
pub(crate) struct IkeSocket {
    socket: Arc<UdpSocket>,
    esp_sink: Arc<Mutex<Option<PacketSender>>>,
    arrivals: Arc<Notify>,
}

impl IkeSocket {
    pub(crate) async fn connect<M>(
        gateway: SocketAddr,
        esp_transport: TransportType,
        codec: Box<dyn IsakmpMessageCodec<M> + Send + Sync>,
    ) -> anyhow::Result<(Self, UdpTransport<M>)> {
        let socket = if esp_transport == TransportType::Kernel {
            // the official client's port, if no other IKE daemon holds it
            match UdpSocket::bind("0.0.0.0:4500").await {
                Ok(socket) => socket,
                Err(e) => {
                    debug!("UDP bind to port 4500 failed: {e}, falling back to ephemeral port");
                    UdpSocket::bind("0.0.0.0:0").await?
                }
            }
        } else {
            let local_ip = Platform::get().new_network_interface().get_default_ipv4().await?;
            UdpSocket::bind(SocketAddr::from((local_ip, 0))).await?
        };
        socket.connect(gateway).await?;

        Ok(Self::with_socket(Arc::new(socket), esp_transport, codec))
    }

    /// A fresh IKE transport on this socket, for a service rebuilt mid-connection: binding anew
    /// would race the old transport's reader for the port, which it releases only once reaped.
    pub(crate) fn reuse<M>(
        &self,
        esp_transport: TransportType,
        codec: Box<dyn IsakmpMessageCodec<M> + Send + Sync>,
    ) -> (Self, UdpTransport<M>) {
        Self::with_socket(self.socket.clone(), esp_transport, codec)
    }

    fn with_socket<M>(
        socket: Arc<UdpSocket>,
        esp_transport: TransportType,
        codec: Box<dyn IsakmpMessageCodec<M> + Send + Sync>,
    ) -> (Self, UdpTransport<M>) {
        let esp_sink = Arc::new(Mutex::new(None::<PacketSender>));

        let esp_handler: Option<EspHandler> = (esp_transport != TransportType::Kernel).then(|| {
            let sink = esp_sink.clone();
            Box::new(move |packet: Bytes| {
                if let Some(sender) = sink.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
                    // dropped when the tunnel falls behind, as a full NIC queue would
                    let _ = sender.try_send(packet);
                }
            }) as EspHandler
        });

        let transport = UdpTransport::with_esp_handler(socket.clone(), codec, esp_handler);

        let ike_socket = Self {
            socket,
            esp_sink,
            arrivals: transport.arrivals(),
        };

        (ike_socket, transport)
    }

    pub(crate) fn socket(&self) -> &Arc<UdpSocket> {
        &self.socket
    }

    pub(crate) fn arrivals(&self) -> Arc<Notify> {
        self.arrivals.clone()
    }

    /// Routes the ESP datagrams received from now on to the returned receiver.
    pub(crate) fn attach_esp(&self) -> PacketReceiver {
        let (sender, receiver) = packet_mpsc::channel(ESP_CHANNEL_SIZE);
        *self.esp_sink.lock().unwrap_or_else(|e| e.into_inner()) = Some(sender);
        receiver
    }
}

#[cfg(test)]
mod marker_tests {
    use super::*;

    #[test]
    fn test_non_esp_payload() {
        assert_eq!(non_esp_payload(&[0, 0, 0, 0, 1, 2]), Some(&[1, 2][..]));
        assert_eq!(non_esp_payload(&[0, 0, 0, 0]), None);
        assert_eq!(non_esp_payload(&[0xff]), None);
        assert_eq!(non_esp_payload(&[0, 0, 0x10, 0, 1, 2]), None);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::{
        net::{Ipv4Addr, SocketAddr, SocketAddrV4},
        time::Instant,
    };

    use tokio::net::UdpSocket;

    use super::*;

    /// Targets a UDP socket bound on localhost that never replies. The probe
    /// schedule is [200ms, 500ms, 1s] = 1.7s per send_probe; on failure
    /// `probe()` calls send_probe twice, so the elapsed time should land near
    /// 3.4s. The previous fixed 2s-per-call timeout would land at exactly
    /// 4.0s, so the upper bound below is set to fail the test in that case.
    #[tokio::test]
    async fn probe_failure_path_takes_around_two_send_probes() {
        let sink = UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind sink");
        let target = sink.local_addr().expect("sink addr");

        let prober = NattProber::new(target, false);

        let started = Instant::now();
        let result = prober.probe().await;
        let elapsed = started.elapsed();

        assert!(result.is_err(), "probe must fail when target never replies");
        assert!(
            elapsed >= Duration::from_secs(3),
            "elapsed too short: {elapsed:?}, expected >= 3s"
        );
        assert!(
            elapsed < Duration::from_millis(3900),
            "elapsed too long: {elapsed:?}, expected < 3.9s (regression to old fixed 2s timeout?)"
        );
    }
}
