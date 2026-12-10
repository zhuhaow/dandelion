use super::{
    checksum::{internet_checksum, transport_checksum, udp_checksum},
    IpProtocol, Ipv4Packet, PacketError, IPV4_MIN_HEADER_LEN, TCP_FLAG_ACK, TCP_FLAG_FIN,
    TCP_FLAG_RST, TCP_FLAG_SYN, TCP_MIN_HEADER_LEN, UDP_HEADER_LEN,
};
use bytes::Bytes;
use std::net::Ipv4Addr;

const MAX_UDP_IPV4_PAYLOAD: usize = (u16::MAX as usize) - IPV4_MIN_HEADER_LEN - UDP_HEADER_LEN;
const DEFAULT_TTL: u8 = 64;

fn fill_ipv4_header(
    buf: &mut [u8],
    total_len: usize,
    proto: IpProtocol,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
) {
    buf[0] = 0x45;
    buf[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    buf[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // Don't Fragment
    buf[8] = DEFAULT_TTL;
    buf[9] = proto.as_u8();
    buf[12..16].copy_from_slice(&src_ip.octets());
    buf[16..20].copy_from_slice(&dst_ip.octets());
    let csum = internet_checksum(&buf[..IPV4_MIN_HEADER_LEN]);
    buf[10..12].copy_from_slice(&csum.to_be_bytes());
}

/// Constructs an unfragmented IPv4 + UDP packet with valid IPv4 and RFC 768 UDP checksums.
pub fn build_udp_ipv4_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Result<Bytes, PacketError> {
    if payload.len() > MAX_UDP_IPV4_PAYLOAD {
        return Err(PacketError::PayloadTooLarge {
            payload_len: payload.len(),
            max: MAX_UDP_IPV4_PAYLOAD,
        });
    }

    let udp_len = UDP_HEADER_LEN + payload.len();
    let total_len = IPV4_MIN_HEADER_LEN + udp_len;
    let mut buf = vec![0u8; total_len];

    fill_ipv4_header(&mut buf, total_len, IpProtocol::Udp, src_ip, dst_ip);

    let udp = &mut buf[IPV4_MIN_HEADER_LEN..];
    udp[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[UDP_HEADER_LEN..].copy_from_slice(payload);
    let csum = udp_checksum(src_ip, dst_ip, udp);
    udp[6..8].copy_from_slice(&csum.to_be_bytes());

    Ok(Bytes::from(buf))
}

impl<T: AsRef<[u8]>> Ipv4Packet<T> {
    /// Statelessly constructs a 40-byte IPv4 + TCP RST packet (RFC 9293 §3.5.2) in response to `self`.
    ///
    /// Returns `None` if `self` is not an initial complete TCP segment or already carries `RST`.
    pub fn build_tcp_rst(&self) -> Option<Bytes> {
        if self.protocol() != IpProtocol::Tcp || self.fragment_offset() != 0 {
            return None;
        }

        let tcp = self.payload();
        if tcp.len() < TCP_MIN_HEADER_LEN {
            return None;
        }
        let orig_hdr_len = ((tcp[12] >> 4) as usize) * 4;
        if orig_hdr_len < TCP_MIN_HEADER_LEN || orig_hdr_len > tcp.len() {
            return None;
        }

        let orig_flags = tcp[13];
        if (orig_flags & TCP_FLAG_RST) != 0 {
            return None;
        }

        let orig_src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
        let orig_dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
        let orig_seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
        let orig_ack = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);

        let (seq, ack, flags) = if (orig_flags & TCP_FLAG_ACK) != 0 {
            (orig_ack, 0u32, TCP_FLAG_RST)
        } else {
            let payload_len = (tcp.len() - orig_hdr_len) as u32;
            let syn = u32::from((orig_flags & TCP_FLAG_SYN) != 0);
            let fin = u32::from((orig_flags & TCP_FLAG_FIN) != 0);
            let seg_len = payload_len.wrapping_add(syn).wrapping_add(fin);
            (
                0u32,
                orig_seq.wrapping_add(seg_len),
                TCP_FLAG_RST | TCP_FLAG_ACK,
            )
        };

        let src_ip = self.dst_ip();
        let dst_ip = self.src_ip();
        let total_len = IPV4_MIN_HEADER_LEN + TCP_MIN_HEADER_LEN;
        let mut buf = vec![0u8; total_len];

        fill_ipv4_header(&mut buf, total_len, IpProtocol::Tcp, src_ip, dst_ip);

        let out_tcp = &mut buf[IPV4_MIN_HEADER_LEN..];
        out_tcp[0..2].copy_from_slice(&orig_dst_port.to_be_bytes());
        out_tcp[2..4].copy_from_slice(&orig_src_port.to_be_bytes());
        out_tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        out_tcp[8..12].copy_from_slice(&ack.to_be_bytes());
        out_tcp[12] = 0x50; // 20-byte header
        out_tcp[13] = flags;
        let csum = transport_checksum(src_ip, dst_ip, 6, out_tcp);
        out_tcp[16..18].copy_from_slice(&csum.to_be_bytes());

        Some(Bytes::from(buf))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_test_tcp(
        src: (Ipv4Addr, u16),
        dst: (Ipv4Addr, u16),
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let total_len = IPV4_MIN_HEADER_LEN + TCP_MIN_HEADER_LEN + payload.len();
        let mut buf = vec![0u8; total_len];
        fill_ipv4_header(&mut buf, total_len, IpProtocol::Tcp, src.0, dst.0);
        let tcp = &mut buf[IPV4_MIN_HEADER_LEN..];
        tcp[0..2].copy_from_slice(&src.1.to_be_bytes());
        tcp[2..4].copy_from_slice(&dst.1.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = flags;
        tcp[TCP_MIN_HEADER_LEN..].copy_from_slice(payload);
        let csum = transport_checksum(src.0, dst.0, 6, tcp);
        tcp[16..18].copy_from_slice(&csum.to_be_bytes());
        buf
    }

    #[test]
    fn build_and_extract_udp_ipv4_roundtrip_and_errors() {
        let src_ip = Ipv4Addr::new(198, 18, 0, 1);
        let dst_ip = Ipv4Addr::new(100, 64, 0, 2);

        for payload in [b"".as_slice(), b"odd", b"hello dandelion"] {
            let pkt = build_udp_ipv4_packet(src_ip, 53, dst_ip, 51234, payload).unwrap();
            let parsed = Ipv4Packet::parse(&pkt).unwrap();
            assert_eq!(internet_checksum(&pkt[..20]), 0);
            assert_eq!(transport_checksum(src_ip, dst_ip, 17, &pkt[20..]), 0);
            assert_ne!(u16::from_be_bytes([pkt[26], pkt[27]]), 0);

            let view = parsed.as_udp().unwrap();
            assert_eq!(view.src_ip, src_ip);
            assert_eq!(view.dst_ip, dst_ip);
            assert_eq!(view.src_port, 53);
            assert_eq!(view.dst_port, 51234);
            assert_eq!(view.payload, payload);
        }

        // Oversized payload is rejected.
        let oversized = vec![0u8; MAX_UDP_IPV4_PAYLOAD + 1];
        assert_eq!(
            build_udp_ipv4_packet(src_ip, 53, dst_ip, 51234, &oversized).unwrap_err(),
            PacketError::PayloadTooLarge {
                payload_len: MAX_UDP_IPV4_PAYLOAD + 1,
                max: MAX_UDP_IPV4_PAYLOAD,
            }
        );

        // Fragmented UDP is rejected.
        let mut frag = build_udp_ipv4_packet(src_ip, 53, dst_ip, 51234, b"hi")
            .unwrap()
            .to_vec();
        frag[6] = 0x20; // More Fragments = 1
        assert_eq!(
            Ipv4Packet::parse(&frag).unwrap().as_udp(),
            Err(PacketError::Fragmented)
        );

        // Invalid UDP length is rejected.
        let mut bad_len = build_udp_ipv4_packet(src_ip, 53, dst_ip, 51234, b"hi")
            .unwrap()
            .to_vec();
        bad_len[24..26].copy_from_slice(&99u16.to_be_bytes());
        assert_eq!(
            Ipv4Packet::parse(&bad_len).unwrap().as_udp(),
            Err(PacketError::InvalidUdpLength {
                udp_len: 99,
                available: 10
            })
        );
    }

    #[test]
    fn build_tcp_rst_follows_rfc9293_stateless_rules() {
        let client_ip = Ipv4Addr::new(100, 64, 0, 2);
        let server_ip = Ipv4Addr::new(198, 18, 0, 5);

        // 1. Incoming SYN (no ACK): response is RST+ACK, seq=0, ack=orig_seq+1.
        let syn = build_test_tcp(
            (client_ip, 51234),
            (server_ip, 443),
            0x0102_0304,
            0,
            TCP_FLAG_SYN,
            &[],
        );
        let rst1 = Ipv4Packet::parse(&syn).unwrap().build_tcp_rst().unwrap();
        let parsed1 = Ipv4Packet::parse(&rst1).unwrap();
        assert_eq!(parsed1.src_ip(), server_ip);
        assert_eq!(parsed1.dst_ip(), client_ip);
        assert_eq!(parsed1.transport_ports(), Some((443, 51234)));
        assert_eq!(parsed1.tcp_flags(), Some(TCP_FLAG_RST | TCP_FLAG_ACK));
        assert_eq!(internet_checksum(&rst1[..20]), 0);
        assert_eq!(transport_checksum(server_ip, client_ip, 6, &rst1[20..]), 0);
        assert_eq!(u32::from_be_bytes(rst1[24..28].try_into().unwrap()), 0);
        assert_eq!(
            u32::from_be_bytes(rst1[28..32].try_into().unwrap()),
            0x0102_0305
        );

        // 2. Established ACK+PSH with payload: response is RST (no ACK), seq=orig_ack, ack=0.
        let psh_ack = build_test_tcp(
            (client_ip, 51234),
            (server_ip, 443),
            100,
            0xdead_beef,
            TCP_FLAG_ACK | 0x08,
            b"GET /",
        );
        let rst2 = Ipv4Packet::parse(&psh_ack)
            .unwrap()
            .build_tcp_rst()
            .unwrap();
        let parsed2 = Ipv4Packet::parse(&rst2).unwrap();
        assert_eq!(parsed2.tcp_flags(), Some(TCP_FLAG_RST));
        assert_eq!(internet_checksum(&rst2[..20]), 0);
        assert_eq!(transport_checksum(server_ip, client_ip, 6, &rst2[20..]), 0);
        assert_eq!(
            u32::from_be_bytes(rst2[24..28].try_into().unwrap()),
            0xdead_beef
        );
        assert_eq!(u32::from_be_bytes(rst2[28..32].try_into().unwrap()), 0);

        // 3. FIN + payload without ACK: ack advances by payload.len() + 1 (wrapping_add).
        let fin = build_test_tcp(
            (client_ip, 51234),
            (server_ip, 443),
            u32::MAX - 2,
            0,
            TCP_FLAG_FIN,
            b"abcde",
        );
        let rst3 = Ipv4Packet::parse(&fin).unwrap().build_tcp_rst().unwrap();
        assert_eq!(
            u32::from_be_bytes(rst3[28..32].try_into().unwrap()),
            (u32::MAX - 2).wrapping_add(6)
        );

        // 4. Incoming RST returns None (prevent RST loops).
        let incoming_rst = build_test_tcp(
            (client_ip, 51234),
            (server_ip, 443),
            1,
            2,
            TCP_FLAG_RST | TCP_FLAG_ACK,
            &[],
        );
        assert_eq!(
            Ipv4Packet::parse(&incoming_rst).unwrap().build_tcp_rst(),
            None
        );

        // 5. Non-initial fragment returns None.
        let mut frag = syn.clone();
        frag[7] = 1; // offset 8
        assert_eq!(Ipv4Packet::parse(&frag).unwrap().build_tcp_rst(), None);

        // 6. Non-TCP packet returns None.
        let udp = build_udp_ipv4_packet(client_ip, 53, server_ip, 53, b"hi").unwrap();
        assert_eq!(Ipv4Packet::parse(&udp).unwrap().build_tcp_rst(), None);
    }
}
