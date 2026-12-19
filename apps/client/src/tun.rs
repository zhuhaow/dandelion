//! Shared desktop TUN driver and network restart policy.
use crate::platform::{
    self, dns,
    monitor::{Network, Source},
};
use anyhow::{ensure, Context, Result};
use dandelion_client::{
    ip_stack::{PacketBatch, PacketView, MAX_BATCH},
    resolver::{ResolveError, ResolverConfig},
    TunDevice, TunInbound,
};
use dandelion_js::TunConfig;
use std::{future::pending, io, time::Duration};
use tokio::{sync::mpsc, time::sleep};
use tracing::{info, warn};
use tun_rs::AsyncDevice;

#[derive(Default)]
pub struct Host {
    monitor: Option<Monitor>,
    dns: dns::Settings,
    #[cfg(windows)]
    adapter: Option<std::rc::Rc<AsyncDevice>>,
}

impl Host {
    pub fn system_dns(&mut self) -> Result<ResolverConfig, ResolveError> {
        self.dns.snapshot()
    }

    pub async fn prepare(
        &mut self,
        tun: Option<TunConfig>,
        monitor: bool,
    ) -> Result<Option<TunInbound>> {
        if !monitor {
            self.monitor = None;
        } else if self.monitor.is_none() {
            match Monitor::new().await {
                Ok(m) => self.monitor = Some(m),
                Err(error) => {
                    warn!(%error, "network monitoring unavailable, continuing without it")
                }
            }
        }
        let Some(config) = tun else { return Ok(None) };
        let (net4, net6) = config.fake_ip.networks();
        ensure!(
            net4.prefix_len() != 0 && net6.prefix_len() != 0,
            "Fake IP prefixes cannot be default routes"
        );
        let (dns4, dns6) = config.fake_ip.dns_addresses();
        let mtu = config.mtu;
        let input = PacketBatch::new(MAX_BATCH, mtu)?;
        #[cfg(windows)]
        let device = platform::create_device(&config).await?;
        #[cfg(not(windows))]
        let device = platform::create_device(&config)?;
        let name = device.name()?;
        info!(%name, mtu, %net4, %net6, %dns4, %dns6, "TUN ready for Fake IP prefixes");
        if config.try_setup_dns {
            if let Err(error) = self.dns.install(&device, (dns4, dns6)).await {
                warn!(
                    error = %format_args!("{error:#}"),
                    "automatic DNS setup unavailable, manually set DNS to {dns4} or {dns6} while {name} is running"
                );
            }
        } else {
            info!("automatic DNS setup disabled, use {dns4} or {dns6} for manual DNS while {name} is running");
        }
        #[cfg(windows)]
        {
            self.adapter = Some(device.clone());
        }
        Ok(Some(config.attach(Device { device, input })))
    }

    // DNS is restored while the interface is still alive on every platform.
    pub async fn shutdown(&mut self) {
        self.dns.shutdown().await;
        #[cfg(windows)]
        if let Some(device) = self.adapter.take() {
            platform::close_device(device).await;
        }
    }

    pub async fn wait_for_change(&mut self) {
        if let Some(m) = &mut self.monitor {
            match m.changed().await {
                Ok(()) => return,
                Err(error) => {
                    warn!(%error, "network monitoring stopped, continuing without it");
                    self.monitor = None;
                }
            }
        }
        pending().await
    }

    pub async fn wait_until_online(&mut self) {
        if let Some(m) = &mut self.monitor {
            if let Err(error) = m.wait_until_online().await {
                warn!(%error, "network monitoring stopped during restart");
                self.monitor = None;
            }
        }
    }
}

struct Monitor {
    source: Source,
    events: mpsc::Receiver<()>,
    network: Network,
}

impl Monitor {
    async fn new() -> Result<Self> {
        // Subscribe before taking the baseline. One pending notification suffices.
        let (tx, events) = mpsc::channel(1);
        let source = Source::subscribe(tx)?;
        let network = source.snapshot().await?;
        let [ipv4, ipv6] = network
            .each_ref()
            .map(|route| route.as_ref().map_or("none", |r| r.interface.as_str()));
        info!(ipv4, ipv6, "monitoring primary network interfaces");
        Ok(Self {
            source,
            events,
            network,
        })
    }

    async fn refresh(&mut self) -> Result<bool> {
        // Consume queued hints before the snapshot so later changes still wake us.
        let _ = self.events.try_recv();
        let now = self.source.snapshot().await?;
        let changed = now != self.network;
        self.network = now;
        Ok(changed)
    }

    async fn changed(&mut self) -> Result<()> {
        loop {
            self.events
                .recv()
                .await
                .context("network notification channel closed")?;
            sleep(Duration::from_secs(1)).await;
            if self.refresh().await? {
                return Ok(());
            }
        }
    }

    async fn wait_until_online(&mut self) -> Result<()> {
        // DHCP may have changed the network during the previous setup attempt.
        self.refresh().await?;
        if self.network == [None, None] {
            info!("waiting for a default route");
            self.changed().await?;
        }
        Ok(())
    }
}

struct Device {
    #[cfg(windows)]
    device: std::rc::Rc<AsyncDevice>,
    #[cfg(not(windows))]
    device: AsyncDevice,
    input: PacketBatch,
}

#[async_trait::async_trait(?Send)]
impl TunDevice for Device {
    async fn read_batch(&mut self) -> io::Result<&dyn PacketView> {
        self.input.clear();
        let mut slot = self.input.next_slot()?;
        // Wintun poll_recv retains its pending blocking read across select!
        // cancellation instead of interrupting and restarting the worker.
        let mut n = std::future::poll_fn(|cx| self.device.poll_recv(cx, slot.buffer())).await?;
        // Never suspend after consuming a packet: select! can cancel this future.
        while n > 0 {
            slot.commit(n)?;
            if self.input.is_full() {
                break;
            }
            slot = self.input.next_slot()?;
            n = match self.device.try_recv(slot.buffer()) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                result => result?,
            };
        }
        Ok(&self.input)
    }

    async fn write_batch(&mut self, output: &PacketBatch) -> io::Result<()> {
        for packet in output.iter() {
            if self.device.send(packet).await? != packet.len() {
                return Err(io::ErrorKind::WriteZero.into());
            }
        }
        Ok(())
    }
}
