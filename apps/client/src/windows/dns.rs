//! Best-effort per-adapter DNS. Never change the user's other interfaces.
use anyhow::{Context, Result};
use dandelion_client::resolver::{ResolveError, ResolverConfig};
use std::rc::Rc;
use tracing::{info, warn};
use tun_rs::AsyncDevice;

#[derive(Default)]
pub struct Settings {
    registered: Option<Rc<AsyncDevice>>,
}

impl Settings {
    pub fn snapshot(&self) -> Result<ResolverConfig, ResolveError> {
        let config = ResolverConfig::from_system()?;
        info!("using Windows default-interface DNS via IP Helper without split DNS");
        Ok(config)
    }

    pub async fn install(
        &mut self,
        device: &Rc<AsyncDevice>,
        (dns4, dns6): crate::TunDns,
    ) -> Result<()> {
        device
            .set_dns_servers(&[dns4.into()])
            .context("setting Wintun IPv4 DNS")?;
        self.registered = Some(device.clone());
        if let Err(error) = device
            .set_dns_servers(&[dns6.into()])
            .context("setting Wintun IPv6 DNS")
            .and_then(|_| device.set_metric(1).context("setting Wintun metric"))
        {
            self.clear();
            return Err(error);
        }
        info!(%dns4, %dns6, metric = 1, "configured Wintun DNS, Windows may also query other adapters");
        Ok(())
    }

    fn clear(&mut self) {
        if let Some(device) = self.registered.take() {
            for ipv4 in [true, false] {
                if let Err(error) = device.clear_dns_servers(ipv4) {
                    warn!(%error, ipv4, "could not clear Wintun DNS before closing adapter");
                }
            }
        }
    }

    pub async fn shutdown(&mut self) {
        self.clear();
    }
}

impl Drop for Settings {
    fn drop(&mut self) {
        self.clear();
    }
}
