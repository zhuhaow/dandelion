//! Windows plain DNS discovery and the default paths used to select upstreams.
use super::{ResolveError, ResolverConfig};
use std::{
    io,
    mem::size_of,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ptr, slice,
};
use windows_sys::Win32::{
    Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, NO_ERROR},
    NetworkManagement::{
        IpHelper::{
            FreeMibTable, GetAdaptersAddresses, GetIpForwardTable2, GAA_FLAG_SKIP_ANYCAST,
            GAA_FLAG_SKIP_MULTICAST, IF_TYPE_SOFTWARE_LOOPBACK, IP_ADAPTER_ADDRESSES_LH,
            MIB_IPFORWARD_ROW2,
        },
        Ndis::IfOperStatusUp,
    },
    Networking::WinSock::{
        IpDadStatePreferred, AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
        SOCKET_ADDRESS,
    },
};

/// Stable path identity for hosts that monitor network changes. DNS-only changes
/// and IPv6 privacy address rotation within a /64 do not change this identity.
#[derive(Debug, PartialEq, Eq)]
pub struct Primary {
    pub interface: String,
    luid: u64,
    gateway: IpAddr,
    addresses: Vec<IpAddr>,
}

pub struct Snapshot {
    pub primary: [Option<Primary>; 2],
    servers: Vec<SocketAddr>,
}

impl Snapshot {
    pub fn resolver_config(self) -> Result<ResolverConfig, ResolveError> {
        if self.servers.is_empty() {
            return Err("no usable DNS servers on Windows default interfaces".into());
        }
        Ok(ResolverConfig {
            servers: self.servers,
        })
    }
}

struct Adapter {
    luid: u64,
    metric: [u32; 2],
    addresses: Vec<IpAddr>,
    dns: Vec<IpAddr>,
}

/// Read both families even on hosts without any usable DNS upstreams.
pub fn snapshot() -> io::Result<Snapshot> {
    let adapters = adapters()?;
    let mut table = ptr::null_mut();
    // SAFETY: IP Helper owns the variable-length table. Borrow its rows only
    // until FreeMibTable, copying the selected paths into owned Rust values.
    unsafe {
        let status = GetIpForwardTable2(AF_UNSPEC, &mut table);
        if status != NO_ERROR {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let rows = slice::from_raw_parts(
            ptr::addr_of!((*table).Table).cast(),
            (*table).NumEntries as usize,
        );
        let result = select(&adapters, rows);
        FreeMibTable(table.cast());
        Ok(result)
    }
}

fn select(adapters: &[Adapter], routes: &[MIB_IPFORWARD_ROW2]) -> Snapshot {
    let mut servers = Vec::new();
    let primary = [AF_INET, AF_INET6].map(|family| {
        let v6 = family == AF_INET6;
        let (route, adapter) = routes
            .iter()
            .filter_map(|route| {
                // SAFETY: both unions expose their common integer identifiers.
                let (af, luid) = unsafe {
                    (
                        route.DestinationPrefix.Prefix.si_family,
                        route.InterfaceLuid.Value,
                    )
                };
                if af != family
                    || route.DestinationPrefix.PrefixLength != 0
                    || route.Loopback != 0
                    || route.ValidLifetime == 0
                {
                    return None;
                }
                let adapter = adapters.iter().find(|a| a.luid == luid)?;
                Some((route, adapter))
            })
            .min_by_key(|(route, adapter)| {
                let metric = u64::from(route.Metric) + u64::from(adapter.metric[v6 as usize]);
                (metric, route.InterfaceIndex)
            })?;
        for &ip in &adapter.dns {
            let ip = ip.to_canonical();
            let addr = SocketAddr::new(ip, 53);
            if usable_dns(ip) && !servers.contains(&addr) {
                servers.push(addr);
            }
        }
        let mut addresses: Vec<_> = adapter
            .addresses
            .iter()
            .copied()
            .filter(|ip| ip.is_ipv6() == v6)
            .filter_map(|ip| match ip {
                IpAddr::V6(a) if a.is_unicast_link_local() => None,
                IpAddr::V6(a) => Some(IpAddr::V6((a.to_bits() & (u128::MAX << 64)).into())),
                _ => Some(ip),
            })
            .collect();
        addresses.sort_unstable();
        addresses.dedup();
        // SAFETY: the next hop has the route's address family.
        let gateway = unsafe {
            if v6 {
                ipv6(&route.NextHop.Ipv6)
            } else {
                ipv4(&route.NextHop.Ipv4)
            }
        };
        Some(Primary {
            interface: route.InterfaceIndex.to_string(),
            luid: adapter.luid,
            gateway,
            addresses,
        })
    });
    Snapshot { primary, servers }
}

fn usable_dns(ip: IpAddr) -> bool {
    if ip.is_unspecified() || ip.is_multicast() || ip.is_loopback() {
        return false;
    }
    match ip {
        IpAddr::V4(_) => true,
        // Windows can list legacy stateless DNS discovery addresses even
        // when the adapter has no configured DNS server.
        IpAddr::V6(a) => {
            !a.is_unicast_link_local()
                && !matches!(a.segments(), [0xfec0, 0, 0, 0xffff, 0, 0, 0, 1..=3])
        }
    }
}

fn ipv4(addr: &SOCKADDR_IN) -> IpAddr {
    // SAFETY: S_addr is the network-order representation of sin_addr.
    Ipv4Addr::from(unsafe { addr.sin_addr.S_un.S_addr }.to_ne_bytes()).into()
}

fn ipv6(addr: &SOCKADDR_IN6) -> IpAddr {
    // SAFETY: Byte covers the full IPv6 address.
    Ipv6Addr::from(unsafe { addr.sin6_addr.u.Byte }).into()
}

// SAFETY: the caller must keep the adapter buffer containing the socket alive.
unsafe fn socket(address: &SOCKET_ADDRESS) -> Option<IpAddr> {
    let raw = address.lpSockaddr;
    let len = usize::try_from(address.iSockaddrLength).ok()?;
    if raw.is_null() || len < size_of::<u16>() {
        return None;
    }
    // Addresses in the adapter buffer need not have SOCKADDR_IN{,6} alignment.
    match unsafe { raw.cast::<u16>().read_unaligned() } {
        AF_INET if len >= size_of::<SOCKADDR_IN>() => {
            let addr = unsafe { raw.cast::<SOCKADDR_IN>().read_unaligned() };
            Some(ipv4(&addr))
        }
        AF_INET6 if len >= size_of::<SOCKADDR_IN6>() => {
            let addr = unsafe { raw.cast::<SOCKADDR_IN6>().read_unaligned() };
            (unsafe { addr.Anonymous.sin6_scope_id } == 0).then(|| ipv6(&addr))
        }
        _ => None,
    }
}

fn adapters() -> io::Result<Vec<Adapter>> {
    let mut bytes = 15 * 1024u32;
    for _ in 0..3 {
        // Use adapter alignment for the OS-owned linked lists in this buffer.
        let count = (bytes as usize).div_ceil(size_of::<IP_ADAPTER_ADDRESSES_LH>());
        let mut buffer = vec![IP_ADAPTER_ADDRESSES_LH::default(); count];
        let mut head = buffer.as_mut_ptr();
        // SAFETY: the buffer covers the requested byte count. On success
        // all links point inside it and no references escape this iteration.
        unsafe {
            match GetAdaptersAddresses(
                AF_UNSPEC.into(),
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                ptr::null(),
                head,
                &mut bytes,
            ) {
                ERROR_BUFFER_OVERFLOW => continue,
                ERROR_NO_DATA => return Ok(Vec::new()),
                NO_ERROR => {}
                code => return Err(io::Error::from_raw_os_error(code as i32)),
            }
            let mut result = Vec::new();
            while let Some(a) = head.as_ref() {
                head = a.Next;
                if a.OperStatus != IfOperStatusUp || a.IfType == IF_TYPE_SOFTWARE_LOOPBACK {
                    continue;
                }
                let mut addresses = Vec::new();
                let mut unicast = a.FirstUnicastAddress;
                while let Some(item) = unicast.as_ref() {
                    if item.DadState == IpDadStatePreferred {
                        addresses.extend(socket(&item.Address));
                    }
                    unicast = item.Next;
                }
                let mut dns = Vec::new();
                let mut server = a.FirstDnsServerAddress;
                while let Some(item) = server.as_ref() {
                    dns.extend(socket(&item.Address));
                    server = item.Next;
                }
                result.push(Adapter {
                    luid: a.Luid.Value,
                    metric: [a.Ipv4Metric, a.Ipv6Metric],
                    addresses,
                    dns,
                });
            }
            return Ok(result);
        }
    }
    Err(io::Error::other("Windows adapter list changed repeatedly"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Networking::WinSock::SOCKADDR_INET;

    #[test]
    fn reads_network_order_addresses_and_rejects_short_or_scoped_entries() {
        fn read(raw: &SOCKADDR_INET, len: usize) -> Option<IpAddr> {
            // Deliberately misalign the packed address relative to SOCKADDR_IN.
            let mut storage = [0u32; 1 + size_of::<SOCKADDR_INET>().div_ceil(4)];
            let bytes = storage.as_mut_ptr().cast::<u8>().wrapping_add(2);
            // SAFETY: the buffer has room for the whole union after the offset.
            unsafe { bytes.cast::<SOCKADDR_INET>().write_unaligned(*raw) };
            let address = SOCKET_ADDRESS {
                lpSockaddr: bytes.cast(),
                iSockaddrLength: len as i32,
            };
            // SAFETY: the packed address stays alive during the call.
            unsafe { socket(&address) }
        }

        let mut raw = SOCKADDR_INET::default();
        raw.Ipv4.sin_family = AF_INET;
        raw.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes([192, 0, 2, 53]);
        assert_eq!(
            read(&raw, size_of::<SOCKADDR_IN>()),
            Some("192.0.2.53".parse().unwrap())
        );
        assert_eq!(read(&raw, size_of::<SOCKADDR_IN>() - 1), None);

        let v6 = "2001:db8::53".parse::<Ipv6Addr>().unwrap();
        raw.Ipv6.sin6_family = AF_INET6;
        raw.Ipv6.sin6_addr.u.Byte = v6.octets();
        assert_eq!(read(&raw, size_of::<SOCKADDR_IN6>()), Some(v6.into()));
        raw.Ipv6.Anonymous.sin6_scope_id = 1;
        assert_eq!(read(&raw, size_of::<SOCKADDR_IN6>()), None);
    }

    fn route(index: u32, family: u16, metric: u32) -> MIB_IPFORWARD_ROW2 {
        let mut row = MIB_IPFORWARD_ROW2 {
            InterfaceIndex: index,
            Metric: metric,
            ValidLifetime: u32::MAX,
            ..Default::default()
        };
        row.InterfaceLuid.Value = index.into();
        row.DestinationPrefix.Prefix.si_family = family;
        row.NextHop.si_family = family;
        row
    }

    fn adapter(luid: u64, metric: u32, dns: &[&str]) -> Adapter {
        Adapter {
            luid,
            metric: [metric; 2],
            addresses: Vec::new(),
            dns: dns.iter().map(|ip| ip.parse().unwrap()).collect(),
        }
    }

    #[test]
    fn chooses_default_routes_by_combined_metric_and_deduplicates_upstreams() {
        let adapters = [
            adapter(1, 25, &["192.0.2.1"]),
            adapter(
                2,
                5,
                &["192.0.2.2", "127.0.0.1", "::", "fe80::1", "ff02::1"],
            ),
            adapter(3, 15, &["::ffff:192.0.2.2", "2001:db8::53"]),
            adapter(4, 1, &["198.18.0.2"]),
        ];
        let mut tun = route(4, AF_INET, 0);
        tun.DestinationPrefix.PrefixLength = 15;
        let routes = [
            route(1, AF_INET, 0),
            route(2, AF_INET, 10),
            route(3, AF_INET6, 0),
            tun,
        ];
        let snapshot = select(&adapters, &routes);
        assert_eq!(
            snapshot
                .primary
                .each_ref()
                .map(|p| p.as_ref().unwrap().luid),
            [2, 3]
        );
        assert_eq!(
            snapshot.resolver_config().unwrap().servers,
            [
                "192.0.2.2:53".parse::<SocketAddr>().unwrap(),
                "[2001:db8::53]:53".parse().unwrap(),
            ]
        );
        let offline = select(&adapters, &[tun]);
        assert_eq!(offline.primary, [None, None]);
        assert!(offline.resolver_config().is_err());
    }

    #[test]
    fn discovery_placeholders_do_not_provide_system_dns() {
        let adapters = [adapter(
            1,
            10,
            &["fec0:0:0:ffff::1", "fec0:0:0:ffff::2", "fec0:0:0:ffff::3"],
        )];
        let snapshot = select(&adapters, &[route(1, AF_INET6, 0)]);
        assert!(snapshot.primary[1].is_some());
        assert!(snapshot.resolver_config().is_err());
    }

    #[test]
    fn monitoring_ignores_dns_and_ipv6_privacy_address_rotation() {
        let mut adapters = [adapter(1, 10, &[])];
        let routes = [route(1, AF_INET6, 0)];
        adapters[0].addresses.push("2001:db8::1".parse().unwrap());
        let before = select(&adapters, &routes);
        assert!(before.primary[1].is_some());
        adapters[0].addresses[0] = "2001:db8::2".parse().unwrap();
        adapters[0].dns.push("192.0.2.1".parse().unwrap());
        assert_eq!(before.primary, select(&adapters, &routes).primary);
        adapters[0].addresses[0] = "2001:db8:1::2".parse().unwrap();
        assert_ne!(before.primary, select(&adapters, &routes).primary);
        assert!(before.resolver_config().is_err());
    }
}
