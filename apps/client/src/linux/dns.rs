//! Configure temporary per-link DNS through systemd-resolved.
use anyhow::{ensure, Context, Result};
use std::{net::Ipv4Addr, time::Duration};
use tokio::time::timeout;
use tun_rs::AsyncDevice;
use zbus::connection::Builder;

#[zbus::proxy(
    interface = "org.freedesktop.resolve1.Manager",
    default_service = "org.freedesktop.resolve1",
    default_path = "/org/freedesktop/resolve1"
)]
trait Resolved {
    #[zbus(name = "SetLinkDNS")]
    fn set_link_dns(&self, index: i32, servers: &[(i32, &[u8])]) -> zbus::Result<()>;
    fn set_link_domains(&self, index: i32, domains: &[(&str, bool)]) -> zbus::Result<()>;
    fn revert_link(&self, index: i32) -> zbus::Result<()>;
}

pub async fn install(device: &AsyncDevice, dns: Ipv4Addr, can_setup_dns: bool) -> Result<()> {
    ensure!(
        can_setup_dns,
        "requires 127.0.0.53 as the only nameserver in /etc/resolv.conf and usable systemd-resolved upstreams"
    );
    let index = i32::try_from(device.if_index()?)?;
    tracing::info!(index, %dns, "requesting temporary TUN DNS via systemd-resolved on the system D-Bus");
    let limit = Duration::from_secs(5);
    let bus = timeout(limit, Builder::system().method_timeout(limit).build())
        .await
        .context("system bus connection timed out")?
        // The connection error may include the host's private bus address.
        .map_err(|_| anyhow::anyhow!("could not connect to system D-Bus"))?;
    let resolved = ResolvedProxy::new(&bus).await?;
    let address = dns.octets();
    let servers = [(libc::AF_INET, address.as_slice())];
    let mut result = resolved.set_link_dns(index, &servers).await;
    // resolved may not have processed the kernel's new-link event yet.
    const NO_SUCH_LINK: &str = "org.freedesktop.resolve1.NoSuchLink";
    if matches!(&result, Err(zbus::Error::MethodError(name, ..)) if name.as_str() == NO_SUCH_LINK) {
        tracing::info!(
            index,
            "systemd-resolved has not seen the new TUN yet, retrying once"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        result = resolved.set_link_dns(index, &servers).await;
    }
    result.context("systemd-resolved SetLinkDNS")?;
    // The root domain with route-only=true is resolved's "~.".
    if let Err(error) = resolved.set_link_domains(index, &[(".", true)]).await {
        if let Err(revert) = resolved.revert_link(index).await {
            tracing::warn!(%revert, index, "could not revert partial TUN DNS setup");
        }
        return Err(error).context("systemd-resolved SetLinkDomains");
    }
    tracing::info!(index, %dns, domain = "~.", "configured temporary TUN DNS via systemd-resolved D-Bus");
    Ok(())
}
