//! Treat netlink events as hints. A TUN or unrelated route change should
//! never cause a restart unless it also changes a default path.
use anyhow::{Context, Result};
use futures_util::{StreamExt, TryStreamExt};
use rtnetlink::{
    packet_route::{
        address::{AddressAttribute, AddressHeaderFlags, AddressMessage, AddressScope},
        link::LinkAttribute,
        route::{RouteAddress, RouteAttribute, RouteHeader, RouteMessage, RouteType},
        AddressFamily,
    },
    Handle, MulticastGroup,
};
use std::{net::IpAddr, time::Duration};
use tokio::{
    sync::mpsc,
    time::{sleep, timeout},
};
use tracing::{info, warn};

#[derive(Debug, PartialEq, Eq)]
struct DefaultRoute {
    index: u32,
    interface: String,
    gateway: Option<RouteAddress>,
    addresses: Vec<IpAddr>,
}

type Network = [Option<DefaultRoute>; 2];

fn default_route(message: RouteMessage) -> Option<(u32, DefaultRoute)> {
    let header = message.header;
    if header.destination_prefix_length != 0
        || header.source_prefix_length != 0
        || header.kind != RouteType::Unicast
    {
        return None;
    }
    let mut table = u32::from(header.table);
    let mut index = None;
    let mut metric = 0;
    let mut gateway = None;
    for attr in message.attributes {
        match attr {
            RouteAttribute::Table(id) => table = id,
            RouteAttribute::Priority(priority) => metric = priority,
            RouteAttribute::Oif(id) => index = Some(id),
            RouteAttribute::Gateway(addr) => gateway = Some(addr),
            _ => {}
        }
    }
    if table != u32::from(RouteHeader::RT_TABLE_MAIN) {
        return None;
    }
    Some((
        metric,
        DefaultRoute {
            index: index?,
            interface: String::new(),
            gateway,
            addresses: Vec::new(),
        },
    ))
}

fn stable_address(message: &AddressMessage) -> Option<IpAddr> {
    let header = &message.header;
    // IFA_F_SECONDARY means temporary for IPv6 only.
    if header.scope != AddressScope::Universe
        || header
            .flags
            .intersects(AddressHeaderFlags::Tentative | AddressHeaderFlags::Dadfailed)
        || (header.family == AddressFamily::Inet6
            && header.flags.contains(AddressHeaderFlags::Secondary))
    {
        return None;
    }
    let mut address = None;
    for attr in &message.attributes {
        match attr {
            // For point-to-point links Address can be the peer.
            AddressAttribute::Local(ip) => return Some(*ip),
            AddressAttribute::Address(ip) => address = Some(*ip),
            _ => {}
        }
    }
    address
}

async fn snapshot(handle: &Handle) -> Result<Network> {
    let mut defaults: [Option<(u32, DefaultRoute)>; 2] = [None, None];
    let mut routes = handle.route().get(RouteMessage::default()).execute();
    while let Some(route) = routes.try_next().await? {
        let slot = match route.header.address_family {
            AddressFamily::Inet => &mut defaults[0],
            AddressFamily::Inet6 => &mut defaults[1],
            _ => continue,
        };
        let Some((metric, path)) = default_route(route) else {
            continue;
        };
        if slot.as_ref().is_none_or(|(best, _)| metric < *best) {
            *slot = Some((metric, path));
        }
    }
    let mut network = defaults.map(|slot| slot.map(|(_, path)| path));
    let mut links = handle.link().get().execute();
    while let Some(link) = links.try_next().await? {
        let name = link.attributes.into_iter().find_map(|attr| match attr {
            LinkAttribute::IfName(name) => Some(name),
            _ => None,
        });
        let Some(name) = name else { continue };
        for path in network.iter_mut().flatten() {
            if link.header.index == path.index {
                path.interface.clone_from(&name);
            }
        }
    }
    let mut addresses = handle.address().get().execute();
    while let Some(message) = addresses.try_next().await? {
        let Some(ip) = stable_address(&message) else {
            continue;
        };
        let Some(path) = &mut network[usize::from(ip.is_ipv6())] else {
            continue;
        };
        if path.index == message.header.index {
            path.addresses.push(ip);
        }
    }
    for path in network.iter_mut().flatten() {
        path.addresses.sort_unstable();
    }
    Ok(network)
}

pub struct Monitor {
    handle: Handle,
    events: mpsc::Receiver<()>,
    network: Network,
}

pub async fn start() -> Option<Monitor> {
    match Monitor::new().await {
        Ok(m) => {
            let [ipv4, ipv6] = m
                .network
                .each_ref()
                .map(|route| route.as_ref().map_or("none", |r| r.interface.as_str()));
            info!(
                ipv4,
                ipv6, "monitoring main-table default routes and interface addresses via rtnetlink"
            );
            Some(m)
        }
        Err(error) => {
            warn!(error = %format_args!("{error:#}"), "rtnetlink monitoring unavailable, continuing without it");
            None
        }
    }
}

impl Monitor {
    async fn new() -> Result<Self> {
        use MulticastGroup::*;
        let (connection, handle, mut messages) = rtnetlink::new_multicast_connection(&[
            Link, Ipv4Ifaddr, Ipv6Ifaddr, Ipv4Route, Ipv6Route,
        ])?;
        // Keep at most one pending wakeup, even during a slow client restart.
        let (tx, events) = mpsc::channel(1);
        tokio::spawn(async move {
            tokio::select! {
                _ = connection => {}
                _ = tx.closed() => {}
                _ = async {
                    while messages.next().await.is_some() {
                        let _ = tx.try_send(());
                    }
                } => {}
            }
        });
        let network = timeout(Duration::from_secs(3), snapshot(&handle)).await??;
        Ok(Self {
            handle,
            events,
            network,
        })
    }

    async fn refresh(&mut self) -> Result<bool> {
        // Consume queued hints before the snapshot so later changes still wake us.
        let _ = self.events.try_recv();
        let now = timeout(Duration::from_secs(3), snapshot(&self.handle)).await??;
        let changed = now != self.network;
        self.network = now;
        Ok(changed)
    }

    pub async fn changed(&mut self) -> Result<()> {
        loop {
            self.events.recv().await.context("netlink socket closed")?;
            sleep(Duration::from_secs(1)).await;
            if self.refresh().await? {
                return Ok(());
            }
        }
    }

    pub async fn wait_until_online(&mut self) -> Result<()> {
        // DHCP may have changed the network during the previous setup attempt.
        self.refresh().await?;
        if self.network == [None, None] {
            info!("waiting for a default route");
            self.changed().await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtnetlink::{AddressMessageBuilder, RouteMessageBuilder};
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn only_main_table_defaults_with_an_interface_count() {
        let route = || RouteMessageBuilder::<Ipv4Addr>::new().output_interface(3);
        let gateway = Ipv4Addr::new(192, 0, 2, 1);
        let (metric, first) = default_route(route().priority(10).gateway(gateway).build()).unwrap();
        assert_eq!((metric, first.index), (10, 3));
        let (_, second) =
            default_route(route().gateway(Ipv4Addr::new(192, 0, 2, 2)).build()).unwrap();
        assert_ne!(first, second);
        assert!(default_route(route().table_id(256).build()).is_none());
        assert!(default_route(route().destination_prefix(gateway, 32).build()).is_none());
        assert!(default_route(RouteMessageBuilder::<Ipv6Addr>::new().build()).is_none());
        let mut v6 = RouteMessageBuilder::<Ipv6Addr>::new()
            .output_interface(4)
            .build();
        assert!(default_route(v6.clone()).is_some());
        v6.header.source_prefix_length = 64;
        assert!(default_route(v6).is_none());
    }

    #[test]
    fn ignore_temporary_ipv6_but_keep_secondary_ipv4_and_prefer_local() {
        let mut v6 = AddressMessageBuilder::<Ipv6Addr>::new()
            .address("2001:db8::1".parse().unwrap(), 64)
            .build();
        assert!(stable_address(&v6).is_some());
        for flag in [
            AddressHeaderFlags::Secondary,
            AddressHeaderFlags::Tentative,
            AddressHeaderFlags::Dadfailed,
        ] {
            v6.header.flags = flag;
            assert_eq!(stable_address(&v6), None);
        }
        let mut v4 = AddressMessage::default();
        v4.header.family = AddressFamily::Inet;
        v4.header.flags = AddressHeaderFlags::Secondary;
        let local = "192.0.2.2".parse().unwrap();
        v4.attributes = vec![
            AddressAttribute::Address("192.0.2.1".parse().unwrap()),
            AddressAttribute::Local(local),
        ];
        assert_eq!(stable_address(&v4), Some(local));
        v4.header.scope = AddressScope::Link;
        assert_eq!(stable_address(&v4), None);
    }
}
