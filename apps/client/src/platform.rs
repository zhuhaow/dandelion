//! Proxy-only fallback for platforms without a native TUN host yet.
use anyhow::{ensure, Result};
use dandelion_client::{
    resolver::{ResolveError, ResolverConfig},
    TunInbound,
};
use dandelion_js::TunConfig;
use std::future::pending;

#[derive(Default)]
pub struct Host {}

impl Host {
    pub fn system_dns(&self) -> Result<ResolverConfig, ResolveError> {
        ResolverConfig::from_system()
    }

    pub async fn prepare(
        &mut self,
        tun: Option<TunConfig>,
        monitor: bool,
    ) -> Result<Option<TunInbound>> {
        if monitor {
            tracing::warn!("network monitoring is unavailable on this platform");
        }
        ensure!(
            tun.is_none(),
            "this CLI currently supports TUN only on Linux, macOS and Windows"
        );
        Ok(None)
    }

    pub async fn shutdown(&mut self) {}

    pub async fn wait_for_change(&mut self) {
        pending().await
    }

    pub async fn wait_until_online(&mut self) {}
}
