pub mod dns;
pub mod monitor;

pub use crate::tun::Host;

use anyhow::{ensure, Context, Result};
use dandelion_js::TunConfig;
use route_manager::{Route, RouteKind, RouteManager};
use tun_rs::{AsyncDevice, DeviceBuilder};

pub fn create_device(config: &TunConfig) -> Result<AsyncDevice> {
    let (v4, v6) = config.fake_ip.tun_addresses();
    let (net4, net6) = config.fake_ip.networks();
    // tun-rs logs IPv4 route failures and continues. Install missing routes
    // explicitly so that neither family silently falls through to the default.
    let device = DeviceBuilder::new()
        .mtu(config.mtu as u16)
        .associate_route(false)
        .ipv4(
            v4,
            net4.prefix_len(),
            Some(config.fake_ip.spare_addresses().0),
        )
        .ipv6(v6, net6.prefix_len())
        .build_async()
        .context("creating dual-stack utun (requires root)")?;
    let index = device.if_index()?;
    let mut manager = RouteManager::new()?;
    let routes = manager.list().context("reading macOS routing table")?;
    let required = [
        Route::new(net4.network().into(), net4.prefix_len()).with_if_index(index),
        Route::new(net6.network().into(), net6.prefix_len()).with_if_index(index),
    ];
    for route in &required {
        if !has_route(&routes, route)? {
            manager
                .add(route)
                .with_context(|| format!("adding utun route {route}"))?;
        }
    }
    let installed = manager.list().context("checking macOS TUN routes")?;
    for route in &required {
        ensure!(has_route(&installed, route)?, "missing utun route {route}");
    }
    Ok(device)
}

// Interface-scoped entries alone do not route ordinary unbound sockets.
fn has_route(routes: &[Route], required: &Route) -> Result<bool> {
    let Some(route) = routes.iter().find(|r| {
        !r.if_scope()
            && r.destination() == required.destination()
            && r.prefix() == required.prefix()
    }) else {
        return Ok(false);
    };
    ensure!(
        route.if_index() == required.if_index() && route.kind() == RouteKind::Unicast,
        "conflicting route for Fake IP prefix {}/{}",
        required.destination(),
        required.prefix()
    );
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_ip_routes_must_be_unscoped_and_use_our_interface() {
        for (net, prefix) in [("198.18.0.0", 15), ("fd00::", 64)] {
            let route = Route::new(net.parse().unwrap(), prefix).with_if_index(5);
            assert!(has_route(std::slice::from_ref(&route), &route).unwrap());
            assert!(!has_route(&[route.clone().with_if_scope(true)], &route).unwrap());
            assert!(has_route(&[route.clone().with_if_index(6)], &route).is_err());
            assert!(!has_route(&[], &route).unwrap());
        }
    }
}
