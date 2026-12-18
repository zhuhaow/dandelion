mod dns;
mod monitor;

use anyhow::{Context, Result};
use dandelion_client::resolver::linux::DnsSource;
use dandelion_client::resolver::{linux, ResolveError, Resolver};
use dandelion_client::{ip_stack::PacketBatch, TunDevice, TunInbound};
use dandelion_js::TunConfig;
use std::{future::pending, io, net::IpAddr};
use tracing::{info, warn};
use tun_rs::{AsyncDevice, DeviceBuilder};

#[derive(Default)]
pub struct Host {
    monitor: Option<monitor::Monitor>,
    previous_dns: Option<IpAddr>,
    can_setup_dns: bool,
}

impl Host {
    pub fn system_resolver(&mut self) -> Result<Resolver, ResolveError> {
        self.can_setup_dns = false;
        let snapshot = linux::snapshot()?;
        if snapshot
            .config
            .servers
            .iter()
            .any(|s| Some(s.ip()) == self.previous_dns)
        {
            return Err("system DNS still points to the previous TUN".into());
        }
        self.can_setup_dns = snapshot.source == DnsSource::ResolvedStub;
        match snapshot.source {
            DnsSource::ResolvConf => info!(
                "no 127.0.0.53 stub in /etc/resolv.conf, using its non-loopback DNS servers"
            ),
            DnsSource::ResolvedStub => info!(
                "only 127.0.0.53 in /etc/resolv.conf, assuming systemd-resolved and reading upstreams from /run/systemd/resolve/resolv.conf without split DNS"
            ),
            DnsSource::Mixed => info!(
                "mixed DNS servers including 127.0.0.53 in /etc/resolv.conf, using systemd-resolved upstreams only and skipping automatic DNS setup"
            ),
        }
        Resolver::new(snapshot.config)
    }

    pub async fn prepare(
        &mut self,
        tun: Option<TunConfig>,
        monitor: bool,
    ) -> Result<Option<TunInbound>> {
        if !monitor {
            self.monitor = None;
        } else if self.monitor.is_none() {
            self.monitor = monitor::start().await;
        }
        let Some(tun) = tun else { return Ok(None) };
        self.previous_dns = Some(tun.fake_ip.dns_addresses().0.into());
        attach(tun, self.can_setup_dns).await.map(Some)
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

async fn attach(config: TunConfig, can_setup_dns: bool) -> Result<TunInbound> {
    let (v4, v6) = config.fake_ip.tun_addresses();
    let (net4, net6) = config.fake_ip.networks();
    let (dns4, dns6) = config.fake_ip.dns_addresses();
    let mtu = config.mtu;
    // Linux installs both connected routes with the interface addresses.
    let device = DeviceBuilder::new()
        .mtu(mtu as u16)
        .ipv4(v4, net4.prefix_len(), None)
        .ipv6(v6, net6.prefix_len())
        .build_async()
        .context("creating dual-stack TUN (requires /dev/net/tun and CAP_NET_ADMIN)")?;
    let name = device.name()?;
    info!(%name, mtu, %net4, %net6, %dns4, %dns6, "TUN ready for Fake IP prefixes");
    if config.try_setup_dns {
        if let Err(error) = dns::install(&device, dns4, can_setup_dns).await {
            warn!(error = %format_args!("{error:#}"), "automatic DNS setup unavailable, manually set DNS to {dns4} or {dns6} while {name} is running");
        }
    } else {
        info!("automatic DNS setup disabled, use {dns4} or {dns6} for manual DNS while {name} is running");
    }
    Ok(config.attach(Device {
        device,
        buffer: vec![0; mtu],
    }))
}

struct Device {
    device: AsyncDevice,
    buffer: Vec<u8>,
}

#[async_trait::async_trait(?Send)]
impl TunDevice for Device {
    async fn read_batch(&mut self, input: &mut PacketBatch) -> io::Result<()> {
        let mut n = self.device.recv(&mut self.buffer).await?;
        // Never suspend after consuming a packet: select! can cancel this future.
        while n > 0 {
            input.push(&self.buffer[..n])?;
            if input.is_full() {
                break;
            }
            n = match self.device.try_recv(&mut self.buffer) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                result => result?,
            };
        }
        Ok(())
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
