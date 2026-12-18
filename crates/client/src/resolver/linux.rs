//! Linux system DNS discovery for hosts that also manage tunnel DNS.
use super::{ResolveError, Resolver, ResolverConfig};
use std::{
    fs, io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

pub struct Snapshot {
    pub resolver: Resolver,
    pub source: DnsSource,
}

/// What /etc/resolv.conf suggests about DNS routing. Applications may bypass it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsSource {
    ResolvConf,
    ResolvedStub,
    Mixed,
}

/// Read the system DNS configuration once. On restart, pass the previous
/// tunnel's DNS address to exclude it while resolved removes the old link.
pub fn snapshot(exclude: Option<IpAddr>) -> Result<Snapshot, ResolveError> {
    let (servers, source) = upstreams(exclude, |path| fs::read_to_string(path))?;
    Ok(Snapshot {
        resolver: Resolver::new(ResolverConfig { servers })?,
        source,
    })
}

fn upstreams(
    exclude: Option<IpAddr>,
    read: impl Fn(&str) -> io::Result<String>,
) -> Result<(Vec<SocketAddr>, DnsSource), ResolveError> {
    let mut conf =
        read("/etc/resolv.conf").map_err(|e| format!("cannot read /etc/resolv.conf: {e}"))?;
    let is_stub = |value: &str| parse_ip(value) == Some(Ipv4Addr::new(127, 0, 0, 53).into());
    let source = if !nameservers(&conf).any(is_stub) {
        DnsSource::ResolvConf
    } else if nameservers(&conf).all(is_stub) {
        DnsSource::ResolvedStub
    } else {
        DnsSource::Mixed
    };
    if source != DnsSource::ResolvConf {
        // The stub would follow our own link DNS changes back into the TUN.
        conf = read("/run/systemd/resolve/resolv.conf").map_err(|e| {
            format!("found 127.0.0.53 but cannot read /run/systemd/resolve/resolv.conf: {e}")
        })?;
    }
    let exclude = exclude.map(|ip| ip.to_canonical());
    let servers: Vec<_> = nameservers(&conf)
        .filter_map(parse_ip)
        .filter(|ip| Some(*ip) != exclude)
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast())
        .filter(|ip| !matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local()))
        .map(|ip| SocketAddr::new(ip, 53))
        .collect();
    if servers.is_empty() {
        return Err(match source {
            DnsSource::ResolvConf => "no usable DNS servers in /etc/resolv.conf",
            _ => "found 127.0.0.53 but no usable upstream DNS in /run/systemd/resolve/resolv.conf",
        }
        .into());
    }
    Ok((servers, source))
}

// Even unsupported entries (e.g. scoped IPv6) count when detecting mixed DNS.
fn nameservers(text: &str) -> impl Iterator<Item = &str> {
    text.lines().filter_map(|line| {
        let mut words = line.split_whitespace();
        if words.next()? != "nameserver" {
            return None;
        }
        words.next()
    })
}

fn parse_ip(value: &str) -> Option<IpAddr> {
    Some(value.parse::<IpAddr>().ok()?.to_canonical())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_plain_dns_addresses_only() {
        let conf = "# nameserver 1.1.1.1
            search local
            nameserver 10.0.0.1 # DHCP
            nameserver fd01::1
            nameserver fe80::1%eth0";
        let servers: Vec<_> = nameservers(conf)
            .filter_map(parse_ip)
            .map(|ip| ip.to_string())
            .collect();
        assert_eq!(servers, ["10.0.0.1", "fd01::1"]);
    }

    #[test]
    fn plain_resolv_conf_uses_non_loopback_servers() {
        let (servers, source) = upstreams(None, |path| {
            assert_eq!(path, "/etc/resolv.conf");
            Ok("nameserver 127.0.0.1\nnameserver 192.0.2.1\nnameserver 2001:db8::1".into())
        })
        .unwrap();
        assert_eq!(source, DnsSource::ResolvConf);
        assert_eq!(
            servers,
            [
                "192.0.2.1:53".parse::<SocketAddr>().unwrap(),
                "[2001:db8::1]:53".parse().unwrap()
            ]
        );
    }

    #[test]
    fn resolved_uses_only_upstreams_and_skips_previous_tun() {
        let previous = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2));
        let (servers, source) = upstreams(Some(previous), |path| match path {
            "/etc/resolv.conf" => Ok("nameserver 127.0.0.53\nnameserver 192.0.2.1".into()),
            "/run/systemd/resolve/resolv.conf" => Ok(format!(
                "nameserver {previous}
                 nameserver 127.0.0.53
                 nameserver ::1
                 nameserver ::ffff:127.0.0.53
                 nameserver fe80::1
                 nameserver 192.0.2.2"
            )),
            _ => unreachable!(),
        })
        .unwrap();
        assert_eq!(source, DnsSource::Mixed);
        assert_eq!(servers, ["192.0.2.2:53".parse::<SocketAddr>().unwrap()]);
    }

    #[test]
    fn resolved_stub_alone_is_distinct_from_mixed_dns() {
        for (extra, expected) in [
            ("", DnsSource::ResolvedStub),
            ("nameserver fe80::1%eth0", DnsSource::Mixed),
        ] {
            let (_, source) = upstreams(None, |path| match path {
                "/etc/resolv.conf" => Ok(format!("nameserver 127.0.0.53 # local stub\n{extra}")),
                "/run/systemd/resolve/resolv.conf" => Ok("nameserver 192.0.2.2".into()),
                _ => unreachable!(),
            })
            .unwrap();
            assert_eq!(source, expected);
        }
    }

    #[test]
    fn a_stale_tunnel_alone_cannot_supply_system_dns() {
        let previous = "198.18.0.2".parse().unwrap();
        let result = upstreams(Some(previous), |path| match path {
            "/etc/resolv.conf" => Ok("nameserver 127.0.0.53".into()),
            "/run/systemd/resolve/resolv.conf" => Ok("nameserver ::ffff:198.18.0.2".into()),
            _ => unreachable!(),
        });
        assert!(result.is_err());
    }

    #[test]
    fn missing_resolved_upstreams_never_fall_back_to_stub() {
        let result = upstreams(None, |path| match path {
            "/etc/resolv.conf" => Ok("nameserver 127.0.0.53\nnameserver 192.0.2.1".into()),
            _ => Err(std::io::ErrorKind::NotFound.into()),
        });
        assert!(result.is_err());
    }
}
