//! Logs in to a strongSwan or any other standard IKEv2 gateway, and keeps the tunnel up.
//!
//! ```sh
//! cargo run --example strongswan -- vpn.example.com --id user@example.com --psk secret --ping 10.98.0.1
//! cargo run --example strongswan -- vpn.example.com --id user@example.com --ca ca.pem        # asks for a password
//! cargo run --example strongswan -- vpn.example.com --id user@example.com --ca ca.pem --p12 user.p12
//! ```
//!
//! Packets are only sent for `--ping`: a real client would connect a TUN device to the two `EspCodec`s.

use std::{
    io::{self, Write},
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, bail};
use clap::Parser;
use ipnet::Ipv4Net;
use ipsec_ike::{
    ErrorKind,
    esp::{EspCodec, EspEncapType},
    ikev2::{
        config::Ikev2Config,
        payload::{IdentificationPayload, TrafficSelector},
        service::{Ikev2AuthRequest, Ikev2Service, Ikev2Step, PeerRequest},
        session::Ikev2Session,
    },
    model::{Identity, IkeCertificateValidation},
    session::{IsakmpSession, SessionType},
    transport::{EspHandler, UdpTransport},
};
use openssl::x509::X509;
use tokio::{
    net::UdpSocket,
    sync::mpsc::{UnboundedReceiver, unbounded_channel},
    time::Instant,
};

const LIVENESS_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Parser)]
struct Args {
    /// Host name or address of the gateway
    gateway: String,
    /// Our identity, an e-mail address or a host name
    #[clap(long)]
    id: String,
    /// The user name for the password, if not the identity
    #[clap(long)]
    user: Option<String>,
    /// The identity the gateway has to have, if not the one in its certificate
    #[clap(long)]
    remote_id: Option<String>,
    /// Log in with a pre-shared key
    #[clap(long, conflicts_with = "p12")]
    psk: Option<String>,
    /// Log in with the certificate in a PKCS#12 file
    #[clap(long)]
    p12: Option<PathBuf>,
    /// The password of the PKCS#12 file
    #[clap(long, default_value = "")]
    p12_password: String,
    /// A PEM file with the CA of the gateway's certificate, rather than those of the system
    #[clap(long)]
    ca: Option<PathBuf>,
    /// The network behind the gateway
    #[clap(long, default_value = "0.0.0.0/0")]
    network: Ipv4Net,
    /// Ping this address through the tunnel
    #[clap(long)]
    ping: Option<Ipv4Addr>,
    /// Disconnect after so many seconds rather than on Ctrl-C
    #[clap(long)]
    seconds: Option<u64>,
}

fn identification(id: &str) -> IdentificationPayload {
    match (id.parse::<Ipv4Addr>(), id.contains('@')) {
        (Ok(address), _) => IdentificationPayload::ipv4(address),
        (_, true) => IdentificationPayload::email(id),
        _ => IdentificationPayload::fqdn(id),
    }
}

fn ask(prompt: &str) -> io::Result<String> {
    print!("{prompt}: ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

fn checksum(data: &[u8]) -> [u8; 2] {
    let mut sum = data
        .chunks(2)
        .map(|word| u32::from(word[0]) << 8 | u32::from(*word.get(1).unwrap_or(&0)))
        .sum::<u32>();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    (!sum as u16).to_be_bytes()
}

/// An IPv4 packet with an ICMP echo request.
fn echo_request(source: Ipv4Addr, destination: Ipv4Addr) -> Vec<u8> {
    let mut icmp = vec![8, 0, 0, 0, 0, 1, 0, 1];
    icmp.extend(b"isakmp");
    let sum = checksum(&icmp);
    icmp[2..4].copy_from_slice(&sum);

    let mut packet = vec![0x45, 0, 0, 20 + icmp.len() as u8, 0, 0, 0, 0, 64, 1, 0, 0];
    packet.extend(source.octets());
    packet.extend(destination.octets());
    let sum = checksum(&packet);
    packet[10..12].copy_from_slice(&sum);
    packet.extend(icmp);
    packet
}

async fn ping(
    session: &Ikev2Session,
    socket: &UdpSocket,
    received: &mut UnboundedReceiver<bytes::Bytes>,
    source: Ipv4Addr,
    destination: Ipv4Addr,
) -> anyhow::Result<()> {
    // the addresses are those of a header that EspEncapType::None does not add
    let new_codec = || EspCodec::new(Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED, EspEncapType::None);
    let (mut outbound, mut inbound) = (new_codec(), new_codec());
    outbound.set_params(session.esp_out().spi, session.esp_out());
    inbound.set_params(session.esp_in().spi, session.esp_in());

    let sent = Instant::now();
    socket
        .send(&outbound.encode(&echo_request(source, destination))?)
        .await?;

    let reply = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(packet) = received.recv().await {
            // protocol 1 is ICMP, and type 0 an echo reply
            match inbound.decode(&packet) {
                Ok(ip) if ip.len() > 20 && ip[9] == 1 && ip[20] == 0 => return true,
                Ok(_) => {}
                Err(e) => println!("Dropped a packet: {e:#}"),
            }
        }
        false
    });
    match reply.await {
        Ok(true) => println!("Reply from {destination} after {:?}", sent.elapsed()),
        _ => println!("No reply from {destination}"),
    }
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let args = Args::parse();

    // Everything goes to port 4500 from the start, where IKE and ESP share the socket (RFC 3948).
    let socket = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
    let gateway = tokio::net::lookup_host((args.gateway.as_str(), 4500))
        .await?
        .find(SocketAddr::is_ipv4)
        .context("The gateway has no IPv4 address")?;
    socket.connect(gateway).await?;
    let (SocketAddr::V4(local), SocketAddr::V4(gateway)) = (socket.local_addr()?, gateway) else {
        bail!("Not an IPv4 address");
    };

    let has_password = args.psk.is_none() && args.p12.is_none();
    let identity = match (args.psk, args.p12) {
        (Some(key), _) => Identity::PreSharedKey {
            key: key.into_bytes().into(),
        },
        (None, Some(path)) => Identity::Pkcs12 {
            data: std::fs::read(path)?,
            password: args.p12_password.into(),
            // the certificate is the user's own, so there is no password to ask for
            hybrid_auth: false,
        },
        (None, None) => Identity::None,
    };

    let config = Ikev2Config {
        id_i: Some(identification(&args.id)),
        id_r: args.remote_id.as_deref().map(identification),
        ts_r: vec![TrafficSelector::ipv4_range(
            args.network.network(),
            args.network.broadcast(),
        )],
        // the gateway has to send ESP to this socket even without a NAT in between
        force_udp_encapsulation: true,
        ..Ikev2Config::default()
    };

    let roots = match args.ca {
        Some(path) => X509::stack_from_pem(&std::fs::read(path)?)?
            .iter()
            .map(|root| Ok(root.to_der()?.into()))
            .collect::<anyhow::Result<_>>()?,
        // those of the system
        None => Vec::new(),
    };
    // the certificate has to be for the host name we connect to, or else for the identity we expect
    let server_name = [Some(args.gateway), args.remote_id]
        .into_iter()
        .flatten()
        .find(|name| name.parse::<Ipv4Addr>().is_err() && !name.contains('@'));
    let request = Ikev2AuthRequest {
        username: if has_password {
            args.user.unwrap_or(args.id)
        } else {
            String::new()
        },
        server_name,
        server_ip: Some(*gateway.ip()),
        ..Ikev2AuthRequest::new(IkeCertificateValidation::TrustedIssuers(roots))
    };

    let (sender, mut received) = unbounded_channel();
    let handler: EspHandler = Box::new(move |packet| {
        let _ = sender.send(packet);
    });

    let session = Ikev2Session::new(identity, SessionType::Initiator)?;
    let transport = UdpTransport::with_esp_handler(socket.clone(), session.new_codec(), Some(handler));
    let mut service = Ikev2Service::new(Box::new(transport), session.clone(), config)?;

    service.init_ike_sa(local, gateway).await?;
    let mut step = service.authenticate(request).await?;
    let result = loop {
        step = match step {
            Ikev2Step::NeedsChallenge(prompt) => {
                println!("The gateway asks for {:?}", prompt.eap_type());
                service.answer_challenge(ask("Password")?.into()).await?
            }
            Ikev2Step::Done(result) => break result,
        };
    };

    println!("Connected");
    for selector in &result.ts_r {
        if let (Ok(start), Ok(end)) = (
            <[u8; 4]>::try_from(selector.start_address.as_ref()),
            <[u8; 4]>::try_from(selector.end_address.as_ref()),
        ) {
            println!("Network: {} to {}", Ipv4Addr::from(start), Ipv4Addr::from(end));
        }
    }
    let address = result.office_mode.map(|office_mode| office_mode.ip_address);
    if let Some(address) = address {
        println!("Address: {address}");
    }
    if let Some(destination) = args.ping {
        let source = address.unwrap_or(*local.ip());
        ping(&session, &socket, &mut received, source, destination).await?;
    }

    let end = args
        .seconds
        .map(|seconds| Instant::now() + Duration::from_secs(seconds));
    let mut interrupted = std::pin::pin!(tokio::signal::ctrl_c());
    let mut heard = Instant::now();

    while end.is_none_or(|end| Instant::now() < end) {
        let request = tokio::select! {
            _ = &mut interrupted => break,
            request = service.poll_request(Duration::from_millis(500)) => request?,
        };

        if let Some(request) = request {
            heard = Instant::now();
            match service.handle_request(&request).await? {
                PeerRequest::Deleted => bail!("The gateway closed the tunnel"),
                // here the codecs would get the new keys
                PeerRequest::ChildSaRekeyed => println!("The gateway replaced the child SA"),
                PeerRequest::IkeSaRekeyed => println!("The gateway replaced the IKE SA"),
                _ => {}
            }
        } else if heard.elapsed() > LIVENESS_INTERVAL {
            match service.check_liveness().await {
                Ok(()) => heard = Instant::now(),
                Err(e) if e.kind() == ErrorKind::Timeout => bail!("The gateway is gone"),
                Err(e) => return Err(e.into()),
            }
        }
    }

    service.delete_ike_sa().await?;
    println!("Disconnected");
    Ok(())
}
