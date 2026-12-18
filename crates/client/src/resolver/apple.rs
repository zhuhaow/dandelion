//! Snapshot Apple's default nameservers before the tunnel changes DNS.
use super::{ResolveError, ResolverConfig};
use std::{
    mem::size_of,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
};

#[allow(non_camel_case_types, dead_code)]
mod ffi {
    include!(concat!(env!("OUT_DIR"), "/resolv.rs"));
}

/// Read the default plain DNS upstreams from libresolv.
pub fn snapshot() -> Result<ResolverConfig, ResolveError> {
    let mut state = ffi::__res_9_state::default();
    let mut addresses = [ffi::res_9_sockaddr_union::default(); ffi::MAXNS as usize];
    // SAFETY: bindgen zero-initializes the SDK types. The buffer length is in
    // entries, and we destroy the initialized state before processing the result.
    let count = unsafe {
        if ffi::res_9_ninit(&mut state) != 0 {
            return Err("failed to initialize libresolv".into());
        }
        let count = ffi::res_9_getservers(&mut state, addresses.as_mut_ptr(), addresses.len() as _);
        ffi::res_9_ndestroy(&mut state);
        count
    };
    // getservers returns the total count, which can exceed the buffer length.
    let count =
        usize::try_from(count).map_err(|_| "failed to read system DNS servers from libresolv")?;
    let servers: Vec<_> = addresses.iter().take(count).filter_map(server).collect();
    if servers.is_empty() {
        return Err("no usable DNS servers from libresolv".into());
    }
    Ok(ResolverConfig { servers })
}

fn server(addr: &ffi::res_9_sockaddr_union) -> Option<SocketAddr> {
    // SAFETY: both Darwin sockaddr variants start with the same length and
    // family bytes. Read the remaining fields only for the matching variant.
    let (family, len) = unsafe { (addr.sin.sin_family as i32, addr.sin.sin_len as usize) };
    let socket = match family {
        libc::AF_INET if len == size_of::<ffi::sockaddr_in>() => {
            let v4 = unsafe { addr.sin };
            let ip = Ipv4Addr::from(v4.sin_addr.s_addr.to_ne_bytes());
            SocketAddr::new(ip.into(), u16::from_be(v4.sin_port))
        }
        libc::AF_INET6 if len == size_of::<ffi::sockaddr_in6>() => {
            let v6 = unsafe { addr.sin6 };
            let ip = Ipv6Addr::from(unsafe { v6.sin6_addr.__u6_addr.__u6_addr8 });
            // Hickory's nameserver configuration cannot retain an interface scope.
            if v6.sin6_scope_id != 0 || ip.is_unicast_link_local() {
                return None;
            }
            SocketAddr::new(ip.into(), u16::from_be(v6.sin6_port))
        }
        _ => return None,
    };
    (socket.port() != 0 && !socket.ip().is_unspecified() && !socket.ip().is_multicast())
        .then_some(socket)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_ipv4_and_skips_unusable_entries() {
        let mut raw = ffi::res_9_sockaddr_union::default();
        assert_eq!(server(&raw), None);
        raw.sin.sin_family = libc::AF_INET as _;
        raw.sin.sin_len = size_of::<ffi::sockaddr_in>() as _;
        raw.sin.sin_port = 5353_u16.to_be();
        raw.sin.sin_addr.s_addr = u32::from_ne_bytes([192, 0, 2, 1]);
        assert_eq!(server(&raw), Some("192.0.2.1:5353".parse().unwrap()));
        raw.sin.sin_port = 0;
        assert_eq!(server(&raw), None);
        raw.sin.sin_port = 53_u16.to_be();
        raw.sin.sin_len = 0;
        assert_eq!(server(&raw), None);
        raw.sin.sin_len = size_of::<ffi::sockaddr_in>() as _;
        for ip in [Ipv4Addr::UNSPECIFIED, Ipv4Addr::new(224, 0, 0, 1)] {
            raw.sin.sin_addr.s_addr = u32::from_ne_bytes(ip.octets());
            assert_eq!(server(&raw), None, "{ip}");
        }
    }

    #[test]
    fn reads_ipv6_and_skips_unusable_entries() {
        let mut raw = ffi::res_9_sockaddr_union::default();
        raw.sin6.sin6_family = libc::AF_INET6 as _;
        raw.sin6.sin6_len = size_of::<ffi::sockaddr_in6>() as _;
        raw.sin6.sin6_port = 53_u16.to_be();
        raw.sin6.sin6_addr.__u6_addr.__u6_addr8 =
            "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets();
        assert_eq!(server(&raw), Some("[2001:db8::1]:53".parse().unwrap()));
        raw.sin6.sin6_scope_id = 1;
        assert_eq!(server(&raw), None);
        raw.sin6.sin6_scope_id = 0;
        raw.sin6.sin6_len = 0;
        assert_eq!(server(&raw), None);
        raw.sin6.sin6_len = size_of::<ffi::sockaddr_in6>() as _;
        for ip in ["::", "ff02::1", "fe80::1"] {
            raw.sin6.sin6_addr.__u6_addr.__u6_addr8 = ip.parse::<Ipv6Addr>().unwrap().octets();
            assert_eq!(server(&raw), None, "{ip}");
        }
    }

    #[test]
    fn snapshots_libresolv_without_requiring_network_access() {
        // A sandboxed host can have no upstreams.
        match snapshot() {
            Ok(config) => assert!(!config.servers.is_empty()),
            Err(error) => assert!(error.to_string().contains("no usable DNS servers")),
        }
    }
}
