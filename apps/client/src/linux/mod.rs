pub mod dns;
pub mod monitor;

pub use crate::tun::Host;

use anyhow::{Context, Result};
use dandelion_js::TunConfig;
use tun_rs::{AsyncDevice, DeviceBuilder};

pub fn create_device(config: &TunConfig) -> Result<AsyncDevice> {
    let (v4, v6) = config.fake_ip.tun_addresses();
    let (net4, net6) = config.fake_ip.networks();
    // Linux installs both connected routes with the interface addresses.
    DeviceBuilder::new()
        .mtu(config.mtu as u16)
        .ipv4(v4, net4.prefix_len(), None)
        .ipv6(v6, net6.prefix_len())
        .build_async()
        .context("creating dual-stack TUN (requires /dev/net/tun and CAP_NET_ADMIN)")
}
