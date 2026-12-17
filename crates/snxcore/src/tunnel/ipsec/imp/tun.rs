use std::{
    net::Ipv4Addr,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, anyhow};
use bytes::{Bytes, BytesMut};
use futures::{
    SinkExt, StreamExt,
    channel::mpsc::{Receiver, Sender},
    pin_mut,
};
use i18n::tr;
use ipnet::Ipv4Net;
use isakmp::esp::{EspCodec, EspEncapType};
use jiff::Timestamp;
use tokio::time::MissedTickBehavior;
use tokio_util::task::AbortOnDropHandle;
use tracing::{debug, error, warn};

use crate::{
    model::{
        ConnectionInfo, IPsecSession, TunnelSession,
        params::{TransportType, TunnelParams, TunnelType},
        proto::GatewayInformation,
    },
    nat::{StaticNat, placeholder_address},
    platform::{
        DeviceConfig, NetworkInterface, Platform, PlatformAccess, ResolverConfig, RoutingConfig, RoutingConfigurator,
    },
    tunnel::{
        GatewayConnector, TunnelCommand, TunnelEvent,
        device::TunDevice,
        ipsec::{keepalive::KeepaliveRunner, scv::ScvRunner},
    },
    util,
};

const SEND_TIMEOUT: Duration = Duration::from_secs(120);

pub type PacketSender = Sender<Bytes>;
pub type PacketReceiver = Receiver<Bytes>;

pub(crate) struct TunIPsecTunnel {
    params: Arc<TunnelParams>,
    session: Arc<TunnelSession>,
    sender: PacketSender,
    receiver: Option<PacketReceiver>,
    tun_device: Option<TunDevice>,
    routing_configurator: Option<Box<dyn RoutingConfigurator + Send + Sync>>,
    ready: Arc<AtomicBool>,
    gateway_address: Ipv4Addr,
    internal_gateway_address: Option<Ipv4Addr>,
    encap_type: EspEncapType,
    esp_transport: TransportType,
    subnets: Vec<Ipv4Net>,
    gateway_information: GatewayInformation,
}

impl TunIPsecTunnel {
    pub(crate) async fn create(
        params: Arc<TunnelParams>,
        session: Arc<TunnelSession>,
        sender: PacketSender,
        receiver: PacketReceiver,
        esp_transport: TransportType,
        gateway_connector: Arc<dyn GatewayConnector + Send + Sync>,
    ) -> anyhow::Result<Self> {
        let gateway_information = gateway_connector.get_gateway_information().await?;

        let traffic_selectors = session.ipsec_session().and_then(|s| s.traffic_selectors.as_deref());

        let client_settings = if traffic_selectors.is_none() || params.use_internal_gateway_ip {
            Some(gateway_connector.get_client_settings(&session.session_id).await?)
        } else {
            None
        };

        let subnets = match (traffic_selectors, &client_settings) {
            (Some(selectors), _) => util::traffic_selectors_to_subnets(selectors).collect::<Vec<_>>(),
            (None, Some(settings)) => util::ranges_to_subnets(&settings.updated_policies.range.settings).collect(),
            (None, None) => Vec::new(),
        };

        let encap_type = match esp_transport {
            TransportType::Tcpt => EspEncapType::Udp,
            _ => EspEncapType::None,
        };

        let gateway_address =
            util::server_name_to_ipv4(&params.server_name, gateway_information.connectivity_info.tcpt_port)?;

        let internal_gateway_address = client_settings
            .as_ref()
            .filter(|_| params.use_internal_gateway_ip)
            .and_then(|settings| settings.internal_gateway_ip());

        if params.use_internal_gateway_ip && internal_gateway_address.is_none() {
            warn!("No internal gateway address in the client settings, using the server address");
        }

        debug!(
            "Resolved gateway address: {}, ESP gateway address: {}",
            gateway_address,
            internal_gateway_address.unwrap_or(gateway_address)
        );

        let ready = Arc::new(AtomicBool::new(false));

        Ok(Self {
            params,
            session,
            sender,
            receiver: Some(receiver),
            tun_device: None,
            routing_configurator: None,
            ready,
            gateway_address,
            internal_gateway_address,
            encap_type,
            esp_transport,
            subnets,
            gateway_information,
        })
    }

    async fn send(&mut self, packet: Bytes) -> anyhow::Result<()> {
        tokio::time::timeout(SEND_TIMEOUT, self.sender.send(packet)).await??;

        Ok(())
    }

    async fn cleanup(&mut self) {
        let Some(device) = self.tun_device.take() else {
            return;
        };

        if let Some(session) = self.session.ipsec_session()
            && !self.params.no_dns
        {
            let config = ResolverConfig::builder(self.params.clone(), Platform::get().get_features().await)
                .search_domains(&session.domains)
                .dns_servers(session.dns.iter().cloned())
                .build();
            let _ = self.setup_dns(&config, device.name(), true).await;
        }

        if let Some(configurator) = self.routing_configurator.take() {
            let _ = configurator
                .configure(&RoutingConfig::Cleanup {
                    destination: self.gateway_address,
                    enable_ipv6: self.params.disable_ipv6,
                })
                .await
                .inspect_err(|e| warn!("{e}"));
        }

        let _ = Platform::get()
            .new_network_interface()
            .delete_device(device.name())
            .await;
    }

    pub async fn setup_routing(&mut self, dev_name: &str, session: &IPsecSession) -> anyhow::Result<()> {
        let configurator = Platform::get()
            .new_routing_configurator(dev_name, TunnelType::IPsec)
            .await?;

        let config = if self.params.no_routing {
            RoutingConfig::Split {
                destination: self.gateway_address,
                routes: self.params.add_routes.clone(),
            }
        } else if self.params.default_route {
            RoutingConfig::Full {
                destination: self.gateway_address,
                disable_ipv6: self.params.disable_ipv6,
            }
        } else {
            let mut routes = Vec::with_capacity(self.subnets.len() + self.params.add_routes.len());
            routes.extend(&self.params.add_routes);
            routes.extend(&self.subnets);
            routes.retain(|r| !self.params.ignore_routes.contains(r));
            let network = Ipv4Net::with_netmask(session.address, session.netmask)?;
            if network.prefix_len() < 32 {
                routes.push(network.trunc());
            }
            RoutingConfig::Split {
                destination: self.gateway_address,
                routes,
            }
        };

        configurator.configure(&config).await?;
        self.routing_configurator = Some(Box::new(configurator));

        Ok(())
    }

    pub async fn setup_dns(
        &self,
        resolver_config: &ResolverConfig,
        dev_name: &str,
        cleanup: bool,
    ) -> anyhow::Result<()> {
        let resolver = Platform::get().new_resolver_configurator(dev_name)?;

        if cleanup {
            resolver.cleanup(resolver_config).await?;
        } else {
            resolver.configure(resolver_config).await?;
        }

        Ok(())
    }

    pub(super) async fn run(
        &mut self,
        mut command_receiver: tokio::sync::mpsc::Receiver<TunnelCommand>,
        event_sender: tokio::sync::mpsc::Sender<TunnelEvent>,
    ) -> anyhow::Result<()> {
        debug!(
            "Running IPsec ({}) tunnel for session {}",
            self.esp_transport, self.session.session_id,
        );

        let name_hint = self
            .params
            .if_name
            .as_deref()
            .unwrap_or(TunnelParams::DEFAULT_SSL_IF_NAME);

        let session = self
            .session
            .ipsec_session()
            .with_context(|| tr!("error-no-ipsec-session"))?
            .clone();

        let tun = TunDevice::new(name_hint)?;
        let tun_name = tun.name().to_owned();

        let nat = session.physical_address.then(|| {
            let excluded = self
                .subnets
                .iter()
                .chain(&self.params.add_routes)
                .copied()
                .filter(|net| !self.params.ignore_routes.contains(net))
                .collect::<Vec<_>>();
            StaticNat::new(placeholder_address(session.address, &excluded), session.address)
        });

        if let Some(nat) = nat {
            debug!(
                "No Office Mode address: {} uses {}, translated to {}",
                tun_name,
                nat.local(),
                session.address
            );
        }

        let device_config = DeviceConfig {
            name: tun_name.clone(),
            mtu: self.params.mtu,
            address: nat.map_or_else(|| session.ipv4net_address(), |nat| nat.local().into()),
            allow_forwarding: self.params.allow_forwarding,
        };

        Platform::get()
            .new_network_interface()
            .configure_device(&device_config)
            .await?;

        let dev = tun.inner();
        let tun_sender = dev.clone();
        let tun_receiver = dev.clone();

        self.tun_device = Some(tun);

        let resolver_config = ResolverConfig::builder(self.params.clone(), Platform::get().get_features().await)
            .search_domains(&session.domains)
            .dns_servers(session.dns.iter().cloned())
            .build();

        // Routing first (needs &mut self to stash the configurator), then DNS.
        // Borrowing constraints prevent the earlier try_join.
        self.setup_routing(&tun_name, &session).await?;
        if !self.params.no_dns {
            self.setup_dns(&resolver_config, &tun_name, false).await?;
        }

        let mut snx_receiver = self.receiver.take().context("No receiver")?;

        let esp_gateway_address = self.internal_gateway_address.unwrap_or(self.gateway_address);

        let esp_codec_in = Arc::new(RwLock::new(EspCodec::new(
            esp_gateway_address,
            session.address,
            self.encap_type,
        )));
        esp_codec_in
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .set_params(session.esp_in.spi, session.esp_in.clone());

        let esp_codec_out = Arc::new(RwLock::new(EspCodec::new(
            session.address,
            esp_gateway_address,
            self.encap_type,
        )));
        esp_codec_out
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .set_params(session.esp_out.spi, session.esp_out.clone());

        let sender = event_sender.clone();

        // the event channel outlives the tunnel, so the timer has to stop with it
        let _rekey_timer = AbortOnDropHandle::new(tokio::task::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(10));
            interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
            while sender.send(TunnelEvent::RekeyCheck).await.is_ok() {
                interval.tick().await;
            }
        }));

        let esp_codec = esp_codec_in.clone();

        // The ESP channel can outlive the tunnel and keep the TUN device open.
        let _esp_reader = AbortOnDropHandle::new(tokio::spawn(async move {
            while let Some(item) = snx_receiver.next().await {
                let codec = esp_codec.clone();
                let result =
                    tokio::task::spawn_blocking(move || codec.read().unwrap_or_else(|e| e.into_inner()).decode(&item));

                match result.await {
                    Ok(Ok(packet)) => {
                        let _ = match nat {
                            Some(nat) => {
                                let mut packet = packet
                                    .try_into_mut()
                                    .unwrap_or_else(|shared| BytesMut::from(&shared[..]));
                                nat.inbound(&mut packet);
                                tun_sender.send(&packet).await
                            }
                            None => tun_sender.send(&packet).await,
                        };
                    }
                    Ok(Err(e)) => {
                        error!("Failed to decode packet: {}", e);
                    }
                    Err(e) => {
                        error!("Failed to spawn blocking task: {}", e);
                    }
                }
            }
        }));

        let session = self
            .session
            .ipsec_session()
            .with_context(|| tr!("error-no-ipsec-session"))?;

        let mut ip_address = Ipv4Net::with_netmask(session.address, session.netmask)?;

        let info = ConnectionInfo {
            since: Some(Timestamp::now()),
            server_name: self.params.server_name.clone(),
            username: self.session.username.clone().unwrap_or_default(),
            login_type: self.params.login_type.clone(),
            tunnel_type: self.params.tunnel_type,
            transport_type: session.transport_type,
            ip_address,
            dns_servers: resolver_config.dns_servers,
            search_domains: resolver_config.search_domains,
            interface_name: tun_name.clone(),
            dns_configured: !self.params.no_dns,
            routing_configured: !self.params.no_routing,
            default_route: self.params.default_route,
            profile_id: self.params.profile_id,
            profile_name: self.params.profile_name.clone(),
            live: Default::default(),
            ike_state: Some(session.to_ike_state()),
        };
        let _ = event_sender.send(TunnelEvent::Connected(Box::new(info))).await;
        let ready = self.ready.clone();

        let esp_codec_in = esp_codec_in.clone();
        let esp_codec_out = esp_codec_out.clone();

        let params = self.params.clone();

        let keepalive_address = self
            .internal_gateway_address
            .unwrap_or(self.gateway_information.connectivity_info.server_ip);

        let mut keepalive_runner = KeepaliveRunner::new(
            keepalive_address,
            tun_name.clone(),
            if params.no_keepalive || !Platform::get().get_features().await.ipsec_keepalive {
                Arc::new(AtomicBool::new(false))
            } else {
                ready.clone()
            },
            Some(KeepaliveRunner::KEEPALIVE_INTERVAL),
        );
        keepalive_runner.set_event_sender(event_sender.clone());

        let rekey_notifier = keepalive_runner.rekey_notifier();

        let command_fut = async {
            while let Some(cmd) = command_receiver.recv().await {
                match cmd {
                    TunnelCommand::Terminate(_signout) => {
                        break;
                    }
                    TunnelCommand::ReKey(session) => {
                        debug!(
                            "Rekey command received, new lifetime: {}, reconfiguring ESP codec",
                            session.lifetime.as_secs()
                        );
                        ready.store(false, Ordering::SeqCst);

                        esp_codec_in.write().unwrap_or_else(|e| e.into_inner()).add_params(
                            session.esp_in.spi,
                            session.esp_in.clone(),
                            session.lifetime,
                        );

                        esp_codec_out
                            .write()
                            .unwrap_or_else(|e| e.into_inner())
                            .set_params(session.esp_out.spi, session.esp_out.clone());

                        let new_address = Ipv4Net::with_netmask(session.address, session.netmask).unwrap_or(ip_address);

                        if nat.is_none() && ip_address != new_address {
                            debug!(
                                "IP address changed from {} to {}, replacing it for device {}",
                                ip_address, new_address, tun_name
                            );
                            if let Err(e) = Platform::get()
                                .new_network_interface()
                                .replace_ip_address(&tun_name, ip_address, new_address)
                                .await
                            {
                                warn!("Failed to replace IP address: {}", e);
                            }
                            ip_address = new_address;
                        }

                        ready.store(true, Ordering::SeqCst);
                        rekey_notifier.notify();

                        let _ = event_sender.send(TunnelEvent::Rekeyed(session)).await;
                    }
                }
            }
        };
        pin_mut!(command_fut);

        let ka_run = keepalive_runner.run();
        pin_mut!(ka_run);

        let scv_runner = ScvRunner::new(keepalive_address, tun_name.clone(), ready.clone());

        let scv_run = scv_runner.run();
        pin_mut!(scv_run);

        ready.store(true, Ordering::SeqCst);

        let mut buf = vec![0u8; self.params.mtu as usize];

        let result = loop {
            tokio::select! {
                () = &mut command_fut => {
                    debug!("Terminating IPsec tunnel due to stop command");
                    break Ok(());
                }

                err = &mut ka_run => {
                    debug!("Terminating IPsec tunnel due to keepalive failure");
                    break err;
                }

                _ = &mut scv_run => {
                    warn!("SCV runner exited unexpectedly");
                }

                result = tun_receiver.recv(&mut buf) => {
                    if let Ok(size) = result {
                        let mut item = buf[0..size].to_vec();
                        if let Some(nat) = nat {
                            nat.outbound(&mut item);
                        }
                        let codec = esp_codec_out.clone();
                        let result = tokio::task::spawn_blocking(move || {
                            codec.read().unwrap_or_else(|e| e.into_inner()).encode(&item)
                        })
                        .await;
                        match result {
                            Ok(Ok(packet)) => {
                                self.send(packet).await?;
                            },
                            Ok(Err(e)) => {
                                error!("Failed to encode packet: {}", e);
                            }
                            Err(e) => {
                                error!("Failed to spawn blocking task: {}", e);
                            }
                        }
                    } else {
                        break Err(anyhow!(tr!("error-receive-failed")));
                    }
                }
            }
        };

        let _ = event_sender.send(TunnelEvent::Disconnected).await;

        result
    }
}

impl Drop for TunIPsecTunnel {
    fn drop(&mut self) {
        debug!("Cleaning up IPsec ({}) tunnel", self.esp_transport);
        std::thread::scope(|s| {
            s.spawn(|| util::block_on(self.cleanup()));
        });
    }
}
