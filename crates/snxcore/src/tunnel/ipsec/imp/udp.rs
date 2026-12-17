use std::{net::SocketAddr, sync::Arc};

use anyhow::anyhow;
use bytes::Bytes;
use futures::{SinkExt, StreamExt, channel::mpsc};
use tokio::{
    net::{UdpSocket, lookup_host},
    sync::{Notify, mpsc as tokio_mpsc},
    task::JoinHandle,
};
use tokio_util::task::AbortOnDropHandle;
use tracing::warn;

use crate::{
    model::{
        TunnelSession,
        params::{TransportType, TunnelParams},
    },
    platform::{NetworkInterface, Platform, PlatformAccess},
    tunnel::{
        GatewayConnector, TunnelCommand, TunnelEvent, VpnTunnel,
        ipsec::{
            imp::tun::{PacketReceiver, PacketSender, TunIPsecTunnel},
            natt::{IkeSocket, forward_ike_arrivals, non_esp_payload},
        },
    },
    util,
};

const CHANNEL_SIZE: usize = 1024;
const CONTROL_CHANNEL_SIZE: usize = 16;

// The socket is connected, so send() needs no destination; macOS rejects sendto() with one on a
// connected socket (EISCONN).
fn spawn_writer(socket: Arc<UdpSocket>) -> PacketSender {
    let (tx, mut rx) = mpsc::channel::<Bytes>(CHANNEL_SIZE);

    tokio::spawn(async move {
        while let Some(packet) = rx.next().await {
            if let Err(e) = socket.send(&packet).await {
                warn!("IPsec UDP tx channel terminated: {e}");
                break;
            }
        }
    });

    tx
}

/// Reads a socket of its own, which the gateway also sends its IKEv1 requests to: those go to
/// `control`, ESP to the returned receiver, and NAT-keepalives nowhere.
fn spawn_reader(socket: Arc<UdpSocket>, control: tokio_mpsc::Sender<Bytes>) -> PacketReceiver {
    let (mut tx, rx) = mpsc::channel::<Bytes>(CHANNEL_SIZE);

    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];

        loop {
            let result = tokio::select! {
                _ = control.closed() => break,
                result = socket.recv(&mut buf) => result,
            };
            let len = match result {
                Ok(len) => len,
                Err(e) => {
                    warn!("IPsec UDP rx channel terminated: {e}");
                    break;
                }
            };

            let datagram = &buf[..len];

            if let Some(message) = non_esp_payload(datagram) {
                let _ = control.try_send(Bytes::copy_from_slice(message));
            } else if len > 1 && tx.send(Bytes::copy_from_slice(datagram)).await.is_err() {
                break;
            }
        }
    });

    rx
}

enum IkeInbound {
    Raw(tokio_mpsc::Receiver<Bytes>),
    Notify(Arc<Notify>),
}

pub(crate) struct UdpIPsecTunnel {
    inner: TunIPsecTunnel,
    ike_inbound: Option<IkeInbound>,
}

impl UdpIPsecTunnel {
    pub(crate) async fn create(
        params: Arc<TunnelParams>,
        session: Arc<TunnelSession>,
        gateway_connector: Arc<dyn GatewayConnector + Send + Sync>,
        ike_socket: Option<IkeSocket>,
    ) -> anyhow::Result<Self> {
        let (sender, receiver, ike_inbound) = if let Some(ike_socket) = ike_socket {
            (
                spawn_writer(ike_socket.socket().clone()),
                ike_socket.attach_esp(),
                IkeInbound::Notify(ike_socket.arrivals()),
            )
        } else {
            let local_ip = Platform::get().new_network_interface().get_default_ipv4().await?;
            let socket = UdpSocket::bind(SocketAddr::from((local_ip, 0))).await?;

            let gateway_information = gateway_connector.get_gateway_information().await?;

            let address_str =
                util::server_name_with_port(&params.server_name, gateway_information.connectivity_info.natt_port);

            let address: SocketAddr = lookup_host(address_str.as_ref())
                .await?
                .next()
                .ok_or_else(|| anyhow!("Failed to resolve {}", address_str.as_ref()))?;

            socket.connect(address).await?;

            let socket = Arc::new(socket);
            let (control_tx, control_rx) = tokio_mpsc::channel(CONTROL_CHANNEL_SIZE);

            (
                spawn_writer(socket.clone()),
                spawn_reader(socket, control_tx),
                IkeInbound::Raw(control_rx),
            )
        };

        Ok(Self {
            inner: TunIPsecTunnel::create(params, session, sender, receiver, TransportType::Udp, gateway_connector)
                .await?,
            ike_inbound: Some(ike_inbound),
        })
    }
}

fn forward_ike_inbound(inbound: IkeInbound, sender: tokio_mpsc::Sender<TunnelEvent>) -> JoinHandle<()> {
    match inbound {
        IkeInbound::Notify(arrivals) => forward_ike_arrivals(arrivals, sender),
        IkeInbound::Raw(mut receiver) => tokio::spawn(async move {
            while let Some(data) = receiver.recv().await {
                if sender.send(TunnelEvent::RemoteControlData(data)).await.is_err() {
                    break;
                }
            }
        }),
    }
}

#[async_trait::async_trait]
impl VpnTunnel for UdpIPsecTunnel {
    async fn run(
        &mut self,
        command_receiver: tokio_mpsc::Receiver<TunnelCommand>,
        event_sender: tokio_mpsc::Sender<TunnelEvent>,
    ) -> anyhow::Result<()> {
        let _forwarder = self
            .ike_inbound
            .take()
            .map(|inbound| AbortOnDropHandle::new(forward_ike_inbound(inbound, event_sender.clone())));

        self.inner.run(command_receiver, event_sender).await
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn idle_reader_releases_socket_when_tunnel_stops() {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let weak = Arc::downgrade(&socket);
        let (control, inbound) = tokio_mpsc::channel(CONTROL_CHANNEL_SIZE);
        let mut packets = spawn_reader(socket, control);
        tokio::task::yield_now().await;

        drop(inbound);
        let packet = tokio::time::timeout(Duration::from_secs(1), packets.next())
            .await
            .expect("reader kept the ESP channel open");
        assert!(packet.is_none());
        assert!(weak.upgrade().is_none());
    }
}
