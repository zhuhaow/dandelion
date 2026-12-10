mod checksum;
mod rewrite;
mod synth;

pub use synth::build_udp_ipv4_packet;

use std::net::Ipv4Addr;
use thiserror::Error;

pub const IPV4_MIN_HEADER_LEN: usize = 20;
pub const TCP_MIN_HEADER_LEN: usize = 20;
pub const UDP_HEADER_LEN: usize = 8;
pub const ICMP_MIN_HEADER_LEN: usize = 8;

pub const TCP_FLAG_FIN: u8 = 0x01;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_RST: u8 = 0x04;
pub const TCP_FLAG_PSH: u8 = 0x08;
pub const TCP_FLAG_ACK: u8 = 0x10;

/// IPv4 protocol number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpProtocol {
    Icmp,
    Tcp,
    Udp,
    Other(u8),
}

impl From<u8> for IpProtocol {
    fn from(proto: u8) -> Self {
        match proto {
            1 => Self::Icmp,
            6 => Self::Tcp,
            17 => Self::Udp,
            other => Self::Other(other),
        }
    }
}

impl IpProtocol {
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Icmp => 1,
            Self::Tcp => 6,
            Self::Udp => 17,
            Self::Other(p) => p,
        }
    }
}

/// Errors produced when parsing, validating, or constructing L3/L4 packets.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum PacketError {
    #[error("packet too short: {actual} bytes (minimum {min})")]
    TooShort { actual: usize, min: usize },

    #[error("invalid IP version: expected 4, got {0}")]
    InvalidVersion(u8),

    #[error("invalid IPv4 IHL: {0} bytes")]
    InvalidHeaderLength(usize),

    #[error(
        "invalid IPv4 total_len {total_len} (header {header_len}, available buffer {buf_len})"
    )]
    InvalidTotalLength {
        total_len: usize,
        header_len: usize,
        buf_len: usize,
    },

    #[error("unexpected IPv4 protocol: expected {expected:?}, got {actual:?}")]
    InvalidProtocol {
        expected: IpProtocol,
        actual: IpProtocol,
    },

    #[error("fragmented IPv4 packet cannot be processed as complete L4 datagram")]
    Fragmented,

    #[error("invalid UDP length {udp_len} (available payload {available})")]
    InvalidUdpLength { udp_len: usize, available: usize },

    #[error("UDP payload length {payload_len} exceeds maximum IPv4 payload {max}")]
    PayloadTooLarge { payload_len: usize, max: usize },
}

/// Zero-copy view of a complete, unfragmented IPv4 UDP datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpPacketView<'a> {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

pub(super) fn icmp_error_inner_bounds(bytes: &[u8]) -> Option<(usize, usize, usize)> {
    let outer_ihl = ((bytes[0] & 0x0f) as usize) * 4;
    let total_len = bytes.len();
    if IpProtocol::from(bytes[9]) != IpProtocol::Icmp {
        return None;
    }
    let frag_offset = u16::from_be_bytes([bytes[6], bytes[7]]) & 0x1fff;
    if frag_offset != 0 || total_len < outer_ihl + ICMP_MIN_HEADER_LEN {
        return None;
    }
    if !matches!(bytes[outer_ihl], 3 | 11 | 12) {
        return None;
    }
    let inner_start = outer_ihl + ICMP_MIN_HEADER_LEN;
    if total_len < inner_start + IPV4_MIN_HEADER_LEN || (bytes[inner_start] >> 4) != 4 {
        return None;
    }
    let inner_ihl = ((bytes[inner_start] & 0x0f) as usize) * 4;
    if inner_ihl < IPV4_MIN_HEADER_LEN || total_len < inner_start + inner_ihl {
        return None;
    }
    Some((outer_ihl, inner_start, inner_ihl))
}

/// Validated zero-copy wrapper over an IPv4 packet buffer (`&[u8]`, `&mut [u8]`, `Vec<u8>`, etc.).
///
/// Parse once via [`Ipv4Packet::parse`], inspect fields and handle UDP/ICMP/RST, and perform
/// in-place rewrites/clamping without re-parsing headers.
#[derive(Debug, Clone, Copy)]
pub struct Ipv4Packet<T>(T);

impl<T: AsRef<[u8]>> Ipv4Packet<T> {
    /// Validates the IPv4 header (version, IHL, `total_len <= buf.len()`) and wraps `buf`.
    pub fn parse(buf: T) -> Result<Self, PacketError> {
        let bytes = buf.as_ref();
        if bytes.len() < IPV4_MIN_HEADER_LEN {
            return Err(PacketError::TooShort {
                actual: bytes.len(),
                min: IPV4_MIN_HEADER_LEN,
            });
        }
        let version = bytes[0] >> 4;
        if version != 4 {
            return Err(PacketError::InvalidVersion(version));
        }
        let ihl = ((bytes[0] & 0x0f) as usize) * 4;
        if ihl < IPV4_MIN_HEADER_LEN || ihl > bytes.len() {
            return Err(PacketError::InvalidHeaderLength(ihl));
        }
        let total_len = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
        if total_len < ihl || total_len > bytes.len() {
            return Err(PacketError::InvalidTotalLength {
                total_len,
                header_len: ihl,
                buf_len: bytes.len(),
            });
        }
        Ok(Self(buf))
    }

    /// Consumes this wrapper and returns the underlying buffer.
    pub fn into_inner(self) -> T {
        self.0
    }

    /// Returns the validated IPv4 packet bytes sliced to `total_len`.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        let b = self.0.as_ref();
        &b[..self.total_len()]
    }

    #[inline]
    pub fn ihl(&self) -> usize {
        ((self.0.as_ref()[0] & 0x0f) as usize) * 4
    }

    #[inline]
    pub fn total_len(&self) -> usize {
        let b = self.0.as_ref();
        u16::from_be_bytes([b[2], b[3]]) as usize
    }

    #[inline]
    pub fn ttl(&self) -> u8 {
        self.0.as_ref()[8]
    }

    #[inline]
    pub fn protocol(&self) -> IpProtocol {
        IpProtocol::from(self.0.as_ref()[9])
    }

    #[inline]
    pub fn header_checksum(&self) -> u16 {
        let b = self.0.as_ref();
        u16::from_be_bytes([b[10], b[11]])
    }

    #[inline]
    pub fn src_ip(&self) -> Ipv4Addr {
        let b = self.0.as_ref();
        Ipv4Addr::new(b[12], b[13], b[14], b[15])
    }

    #[inline]
    pub fn dst_ip(&self) -> Ipv4Addr {
        let b = self.0.as_ref();
        Ipv4Addr::new(b[16], b[17], b[18], b[19])
    }

    #[inline]
    pub fn flags_and_fragment(&self) -> u16 {
        let b = self.0.as_ref();
        u16::from_be_bytes([b[6], b[7]])
    }

    #[inline]
    pub fn more_fragments(&self) -> bool {
        (self.flags_and_fragment() & 0x2000) != 0
    }

    /// Fragment offset in bytes.
    #[inline]
    pub fn fragment_offset(&self) -> u16 {
        (self.flags_and_fragment() & 0x1fff) * 8
    }

    #[inline]
    pub fn is_fragment(&self) -> bool {
        (self.flags_and_fragment() & 0x3fff) != 0
    }

    #[inline]
    pub fn payload(&self) -> &[u8] {
        &self.as_bytes()[self.ihl()..]
    }

    /// Extracts `(src_port, dst_port)` for initial TCP/UDP headers when complete.
    pub fn transport_ports(&self) -> Option<(u16, u16)> {
        if self.fragment_offset() != 0 {
            return None;
        }
        let payload = self.payload();
        let min_len = match self.protocol() {
            IpProtocol::Tcp => TCP_MIN_HEADER_LEN,
            IpProtocol::Udp => UDP_HEADER_LEN,
            _ => return None,
        };
        if payload.len() < min_len {
            return None;
        }
        let src = u16::from_be_bytes([payload[0], payload[1]]);
        let dst = u16::from_be_bytes([payload[2], payload[3]]);
        Some((src, dst))
    }

    /// Extracts the TCP flags byte (byte 13 of TCP header) on complete initial TCP segments.
    pub fn tcp_flags(&self) -> Option<u8> {
        if self.protocol() != IpProtocol::Tcp || self.fragment_offset() != 0 {
            return None;
        }
        let payload = self.payload();
        if payload.len() < TCP_MIN_HEADER_LEN {
            return None;
        }
        Some(payload[13])
    }

    /// Extracts validated UDP endpoints and payload if this packet is an unfragmented UDP datagram.
    pub fn as_udp(&self) -> Result<UdpPacketView<'_>, PacketError> {
        let proto = self.protocol();
        if proto != IpProtocol::Udp {
            return Err(PacketError::InvalidProtocol {
                expected: IpProtocol::Udp,
                actual: proto,
            });
        }
        if self.is_fragment() {
            return Err(PacketError::Fragmented);
        }

        let ip_payload = self.payload();
        if ip_payload.len() < UDP_HEADER_LEN {
            return Err(PacketError::TooShort {
                actual: ip_payload.len(),
                min: UDP_HEADER_LEN,
            });
        }

        let src_port = u16::from_be_bytes([ip_payload[0], ip_payload[1]]);
        let dst_port = u16::from_be_bytes([ip_payload[2], ip_payload[3]]);
        let udp_len = u16::from_be_bytes([ip_payload[4], ip_payload[5]]) as usize;
        if udp_len < UDP_HEADER_LEN || udp_len > ip_payload.len() {
            return Err(PacketError::InvalidUdpLength {
                udp_len,
                available: ip_payload.len(),
            });
        }

        Ok(UdpPacketView {
            src_ip: self.src_ip(),
            dst_ip: self.dst_ip(),
            src_port,
            dst_port,
            payload: &ip_payload[UDP_HEADER_LEN..udp_len],
        })
    }

    /// Extracts `(inner_src_ip, inner_dst_ip)` from an ICMP error message (Type 3, 11, or 12).
    pub fn icmp_error_embedded_ips(&self) -> Option<(Ipv4Addr, Ipv4Addr)> {
        let bytes = self.as_bytes();
        let (_, inner_start, _) = icmp_error_inner_bounds(bytes)?;
        let inner_src = Ipv4Addr::new(
            bytes[inner_start + 12],
            bytes[inner_start + 13],
            bytes[inner_start + 14],
            bytes[inner_start + 15],
        );
        let inner_dst = Ipv4Addr::new(
            bytes[inner_start + 16],
            bytes[inner_start + 17],
            bytes[inner_start + 18],
            bytes[inner_start + 19],
        );
        Some((inner_src, inner_dst))
    }
}

/// Returns `true` if `ip` is a globally routable public unicast IPv4 address (SSRF defense).
///
/// Rejects `0.0.0.0/8`, RFC 1918 private networks, CGNAT `100.64.0.0/10`, loopback `127.0.0.0/8`,
/// link-local `169.254.0.0/16`, special-purpose/documentation/benchmarking blocks, multicast
/// `224.0.0.0/4`, and reserved/broadcast `240.0.0.0/4`.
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

#[cfg(test)]
mod tests {
    use super::*;
    use checksum::internet_checksum;

    fn sample_tcp_ipv4(ihl_words: u8, flags: u8) -> Vec<u8> {
        let ihl = (ihl_words as usize) * 4;
        let total = ihl + TCP_MIN_HEADER_LEN;
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x40 | ihl_words;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[100, 64, 0, 2]);
        pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
        pkt[ihl..ihl + 2].copy_from_slice(&51234u16.to_be_bytes());
        pkt[ihl + 2..ihl + 4].copy_from_slice(&443u16.to_be_bytes());
        pkt[ihl + 12] = 0x50;
        pkt[ihl + 13] = flags;
        let ip_csum = internet_checksum(&pkt[..ihl]);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        pkt
    }

    #[test]
    fn ipv4_packet_parse_and_accessors() {
        let mut pkt = sample_tcp_ipv4(6, TCP_FLAG_SYN | TCP_FLAG_ACK);
        // Append trailing padding bytes after total_len; parser should slice to total_len.
        pkt.extend_from_slice(&[0xaa, 0xbb, 0xcc]);

        let parsed = Ipv4Packet::parse(&pkt[..]).unwrap();
        assert_eq!(parsed.ihl(), 24);
        assert_eq!(parsed.total_len(), 44);
        assert_eq!(parsed.as_bytes().len(), 44);
        assert_eq!(parsed.ttl(), 64);
        assert_eq!(parsed.protocol(), IpProtocol::Tcp);
        assert_eq!(parsed.src_ip(), Ipv4Addr::new(100, 64, 0, 2));
        assert_eq!(parsed.dst_ip(), Ipv4Addr::new(1, 1, 1, 1));
        assert_eq!(parsed.transport_ports(), Some((51234, 443)));
        assert_eq!(parsed.tcp_flags(), Some(TCP_FLAG_SYN | TCP_FLAG_ACK));
        assert_eq!(parsed.icmp_error_embedded_ips(), None);
        assert!(!parsed.is_fragment());

        // Non-first fragment hides L4 ports and flags.
        pkt[6] = 0x00;
        pkt[7] = 0x03; // offset = 3 * 8 = 24 bytes
        let frag = Ipv4Packet::parse(pkt).unwrap();
        assert!(frag.is_fragment());
        assert_eq!(frag.fragment_offset(), 24);
        assert_eq!(frag.transport_ports(), None);
        assert_eq!(frag.tcp_flags(), None);
    }

    #[test]
    fn ipv4_packet_parse_rejects_malformed_headers() {
        assert_eq!(
            Ipv4Packet::parse(&[0x45; 19]).unwrap_err(),
            PacketError::TooShort {
                actual: 19,
                min: 20
            }
        );

        let mut v6 = [0u8; 40];
        v6[0] = 0x60;
        assert_eq!(
            Ipv4Packet::parse(&v6).unwrap_err(),
            PacketError::InvalidVersion(6)
        );

        let mut bad_ihl = [0u8; 20];
        bad_ihl[0] = 0x44;
        assert_eq!(
            Ipv4Packet::parse(&bad_ihl).unwrap_err(),
            PacketError::InvalidHeaderLength(16)
        );

        let mut bad_total = sample_tcp_ipv4(5, TCP_FLAG_ACK);
        bad_total[2..4].copy_from_slice(&19u16.to_be_bytes());
        assert_eq!(
            Ipv4Packet::parse(&bad_total).unwrap_err(),
            PacketError::InvalidTotalLength {
                total_len: 19,
                header_len: 20,
                buf_len: 40,
            }
        );

        let truncated = &sample_tcp_ipv4(5, TCP_FLAG_ACK)[..30];
        assert_eq!(
            Ipv4Packet::parse(truncated).unwrap_err(),
            PacketError::InvalidTotalLength {
                total_len: 40,
                header_len: 20,
                buf_len: 30,
            }
        );
    }

    #[test]
    fn icmp_error_embedded_ips_inspects_types_3_11_12() {
        let inner_src = Ipv4Addr::new(10, 0, 0, 2);
        let inner_dst = Ipv4Addr::new(93, 184, 216, 34);
        let mut pkt = vec![0u8; 56];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&56u16.to_be_bytes());
        pkt[9] = IpProtocol::Icmp.as_u8();
        pkt[12..16].copy_from_slice(&[203, 0, 113, 1]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
        // ICMP Type 11 Time Exceeded
        pkt[20] = 11;
        // Embedded IPv4 header starts at 28
        pkt[28] = 0x45;
        pkt[30..32].copy_from_slice(&1500u16.to_be_bytes()); // truncated, larger than 56-28
        pkt[40..44].copy_from_slice(&inner_src.octets());
        pkt[44..48].copy_from_slice(&inner_dst.octets());

        let parsed = Ipv4Packet::parse(&mut pkt).unwrap();
        assert_eq!(
            parsed.icmp_error_embedded_ips(),
            Some((inner_src, inner_dst))
        );
        // Unsupported ICMP type returns None.
        let inner = parsed.into_inner();
        inner[20] = 8;
        assert_eq!(
            Ipv4Packet::parse(&inner[..])
                .unwrap()
                .icmp_error_embedded_ips(),
            None
        );
    }

    #[test]
    fn routable_unicast_ipv4_ssrf_boundaries() {
        let blocked = [
            "0.0.0.0",
            "0.255.255.255",
            "10.0.0.0",
            "10.255.255.255",
            "100.64.0.0",
            "100.127.255.255",
            "127.0.0.1",
            "127.255.255.254",
            "169.254.169.254",
            "172.16.0.0",
            "172.31.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.0.1",
            "198.18.0.0",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
        ];
        for s in blocked {
            let ip: Ipv4Addr = s.parse().unwrap();
            assert!(!is_routable_unicast_ipv4(ip), "{s} should be blocked");
        }

        let allowed = [
            "1.1.1.1",
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.1.1",
            "192.167.255.255",
            "192.169.0.1",
            "198.17.255.255",
            "198.20.0.0",
            "223.255.255.255",
        ];
        for s in allowed {
            let ip: Ipv4Addr = s.parse().unwrap();
            assert!(is_routable_unicast_ipv4(ip), "{s} should be allowed");
        }
    }
}
