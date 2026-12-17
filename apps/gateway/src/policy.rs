use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Gateway outbound IP safety policy applied after DNS resolution and on direct IP targets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OutboundPolicy {
    /// Reject loopback, private, link-local, CGNAT, multicast, documentation, and reserved ranges.
    #[default]
    BlockNonGlobal,
    /// Permit all destination IPs (intended for local integration tests or trusted intranets).
    AllowAll,
}

impl OutboundPolicy {
    /// Returns `true` if connecting or sending UDP datagrams to `ip` is permitted by this policy.
    #[inline]
    pub fn is_ip_allowed(self, ip: IpAddr) -> bool {
        match self {
            Self::BlockNonGlobal => is_routable_unicast_ip(ip),
            Self::AllowAll => true,
        }
    }
}

/// Returns `true` if `ip` is a globally routable unicast address (normalizing IPv4-mapped IPv6).
#[inline]
pub fn is_routable_unicast_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_routable_unicast_ipv4(v4),
        IpAddr::V6(v6) => is_routable_unicast_ipv6(v6),
    }
}

/// Returns `true` if `ip` is a globally routable public unicast IPv4 address.
#[inline]
pub fn is_routable_unicast_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let blocked = a == 0
        || a == 10
        || (a == 100 && (b & 0xc0) == 64)
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (b & 0xf0) == 16)
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 192 && b == 168)
        || (a == 198 && (b & 0xfe) == 18)
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224;
    !blocked
}

/// Returns `true` if `ip` is a globally routable public unicast IPv6 address.
///
/// IPv4-mapped addresses (`::ffff:0:0/96`) are unwrapped and validated with IPv4 rules so
/// non-global IPv4 targets cannot bypass SSRF checks via dual-stack notation.
#[inline]
pub fn is_routable_unicast_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_routable_unicast_ipv4(v4);
    }

    let seg = ip.segments();
    // Only allow global unicast 2000::/3, excluding special-purpose sub-allocations.
    if (seg[0] & 0xe000) != 0x2000 {
        return false;
    }

    let special = (seg[0] == 0x2001 && seg[1] == 0x0000) // Teredo (2001::/32)
        || (seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0x0000) // Benchmarking (2001:2::/48)
        || (seg[0] == 0x2001 && (seg[1] & 0xfff0) == 0x0010) // ORCHID (2001:10::/28)
        || (seg[0] == 0x2001 && (seg[1] & 0xfff0) == 0x0020) // ORCHIDv2 (2001:20::/28)
        || (seg[0] == 0x2001 && seg[1] == 0x0db8) // Documentation (2001:db8::/32)
        || seg[0] == 0x2002 // Deprecated 6to4 (2002::/16)
        || (seg[0] == 0x3fff && (seg[1] & 0xf000) == 0x0000); // Documentation (3fff::/20)
    !special
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_non_global_ipv4_boundaries() {
        let blocked = [
            "0.0.0.0",
            "0.255.255.255",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
        ];
        for raw in blocked {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(!OutboundPolicy::BlockNonGlobal.is_ip_allowed(ip), "{raw}");
            assert!(OutboundPolicy::AllowAll.is_ip_allowed(ip), "{raw}");
        }

        let allowed = [
            "1.1.1.1",
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.255.254",
            "172.32.0.1",
            "192.0.1.1",
            "192.167.255.254",
            "192.169.0.1",
            "198.17.255.254",
            "198.20.0.1",
            "223.255.255.254",
        ];
        for raw in allowed {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(OutboundPolicy::BlockNonGlobal.is_ip_allowed(ip), "{raw}");
        }
    }

    #[test]
    fn block_non_global_ipv6_and_mapped_boundaries() {
        let blocked = [
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:192.168.1.1",
            "64:ff9b::1.1.1.1",
            "100::1",
            "fc00::1",
            "fd12:3456:789a::1",
            "fe80::1",
            "febf::1",
            "ff02::1",
            "2001::1",
            "2001:2::1",
            "2001:10::1",
            "2001:1f:ffff::1",
            "2001:20::1",
            "2001:2f:ffff::1",
            "2001:db8::1",
            "2002:0101:0101::1",
            "3fff::1",
            "3fff:0fff:ffff::1",
            "4000::1",
        ];
        for raw in blocked {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(!OutboundPolicy::BlockNonGlobal.is_ip_allowed(ip), "{raw}");
            assert!(OutboundPolicy::AllowAll.is_ip_allowed(ip), "{raw}");
        }

        let allowed = [
            "::ffff:1.1.1.1",
            "::ffff:8.8.8.8",
            "2000::1",
            "2001:4860:4860::8888",
            "2001:30::1",
            "2606:4700:4700::1111",
            "3fff:1000::1",
        ];
        for raw in allowed {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(OutboundPolicy::BlockNonGlobal.is_ip_allowed(ip), "{raw}");
        }
    }
}
