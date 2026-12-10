use super::{
    checksum::{apply_checksum_delta, apply_udp_checksum_delta, ipv4_pair_delta, u16_delta},
    icmp_error_inner_bounds, IpProtocol, Ipv4Packet, TCP_FLAG_SYN, TCP_MIN_HEADER_LEN,
    UDP_HEADER_LEN,
};
use std::net::Ipv4Addr;

#[inline]
fn read_be_u16(buf: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([buf[offset], buf[offset + 1]])
}

#[inline]
fn write_be_u16(buf: &mut [u8], offset: usize, val: u16) {
    buf[offset..offset + 2].copy_from_slice(&val.to_be_bytes());
}

fn rewrite_ipv4_pair(
    pkt: &mut [u8],
    src: Option<(Ipv4Addr, Ipv4Addr)>,
    dst: Option<(Ipv4Addr, Ipv4Addr)>,
    ip_delta: u32,
    csum_offset: usize,
    src_offset: usize,
    dst_offset: usize,
) -> (u16, u16) {
    if let Some((_, new_src)) = src {
        pkt[src_offset..src_offset + 4].copy_from_slice(&new_src.octets());
    }
    if let Some((_, new_dst)) = dst {
        pkt[dst_offset..dst_offset + 4].copy_from_slice(&new_dst.octets());
    }
    let old_csum = read_be_u16(pkt, csum_offset);
    let new_csum = apply_checksum_delta(old_csum, ip_delta);
    write_be_u16(pkt, csum_offset, new_csum);
    (old_csum, new_csum)
}

impl<T: AsRef<[u8]> + AsMut<[u8]>> Ipv4Packet<T> {
    /// Rewrites `src_ip` and/or `dst_ip` in place and incrementally updates IPv4, TCP, and UDP checksums.
    ///
    /// Non-initial IPv4 fragments (`fragment_offset != 0`) only update the IPv4 header checksum.
    pub fn rewrite_ips(&mut self, new_src: Option<Ipv4Addr>, new_dst: Option<Ipv4Addr>) {
        let ihl = self.ihl();
        let total_len = self.total_len();
        let protocol = self.protocol();
        let is_first_frag = self.fragment_offset() == 0;
        let old_src = self.src_ip();
        let old_dst = self.dst_ip();

        let src_change = new_src.filter(|&ip| ip != old_src).map(|ip| (old_src, ip));
        let dst_change = new_dst.filter(|&ip| ip != old_dst).map(|ip| (old_dst, ip));
        if src_change.is_none() && dst_change.is_none() {
            return;
        }

        let ip_delta = ipv4_pair_delta(src_change, dst_change);
        let pkt = &mut self.0.as_mut()[..total_len];
        rewrite_ipv4_pair(pkt, src_change, dst_change, ip_delta, 10, 12, 16);

        if is_first_frag {
            let l4 = &mut pkt[ihl..];
            match protocol {
                IpProtocol::Tcp if l4.len() >= TCP_MIN_HEADER_LEN => {
                    let updated = apply_checksum_delta(read_be_u16(l4, 16), ip_delta);
                    write_be_u16(l4, 16, updated);
                }
                IpProtocol::Udp if l4.len() >= UDP_HEADER_LEN => {
                    let updated = apply_udp_checksum_delta(read_be_u16(l4, 6), ip_delta);
                    write_be_u16(l4, 6, updated);
                }
                _ => {}
            }
        }
    }

    /// Rewrites only the source IPv4 address and increments affected checksums.
    pub fn rewrite_src_ip(&mut self, new_src: Ipv4Addr) {
        self.rewrite_ips(Some(new_src), None);
    }

    /// Rewrites only the destination IPv4 address and increments affected checksums.
    pub fn rewrite_dst_ip(&mut self, new_dst: Ipv4Addr) {
        self.rewrite_ips(None, Some(new_dst));
    }

    /// Rewrites `src_ip`/`dst_ip` inside the embedded IPv4 header of an ICMP error message
    /// (Type 3, 11, or 12) and updates embedded IPv4, embedded TCP/UDP (if present), and outer ICMP checksums.
    ///
    /// Returns `true` if the embedded packet was modified.
    pub fn rewrite_icmp_error_embedded_ips(
        &mut self,
        new_inner_src: Option<Ipv4Addr>,
        new_inner_dst: Option<Ipv4Addr>,
    ) -> bool {
        let total_len = self.total_len();
        let Some((outer_ihl, inner_start, inner_ihl)) = icmp_error_inner_bounds(self.as_bytes())
        else {
            return false;
        };

        let pkt = &mut self.0.as_mut()[..total_len];
        let old_inner_src = Ipv4Addr::new(
            pkt[inner_start + 12],
            pkt[inner_start + 13],
            pkt[inner_start + 14],
            pkt[inner_start + 15],
        );
        let old_inner_dst = Ipv4Addr::new(
            pkt[inner_start + 16],
            pkt[inner_start + 17],
            pkt[inner_start + 18],
            pkt[inner_start + 19],
        );
        let src_change = new_inner_src
            .filter(|&ip| ip != old_inner_src)
            .map(|ip| (old_inner_src, ip));
        let dst_change = new_inner_dst
            .filter(|&ip| ip != old_inner_dst)
            .map(|ip| (old_inner_dst, ip));
        if src_change.is_none() && dst_change.is_none() {
            return false;
        }

        let inner_proto = IpProtocol::from(pkt[inner_start + 9]);
        let inner_frag_offset = read_be_u16(pkt, inner_start + 6) & 0x1fff;
        let ip_delta = ipv4_pair_delta(src_change, dst_change);

        let (old_inner_ip_cksum, new_inner_ip_cksum) = rewrite_ipv4_pair(
            pkt,
            src_change,
            dst_change,
            ip_delta,
            inner_start + 10,
            inner_start + 12,
            inner_start + 16,
        );

        let mut icmp_delta = ip_delta + u16_delta(old_inner_ip_cksum, new_inner_ip_cksum);

        if inner_frag_offset == 0 {
            let inner_l4 = &mut pkt[inner_start + inner_ihl..];
            match inner_proto {
                IpProtocol::Tcp if inner_l4.len() >= 18 => {
                    let old_l4 = read_be_u16(inner_l4, 16);
                    let new_l4 = apply_checksum_delta(old_l4, ip_delta);
                    write_be_u16(inner_l4, 16, new_l4);
                    icmp_delta += u16_delta(old_l4, new_l4);
                }
                IpProtocol::Udp if inner_l4.len() >= UDP_HEADER_LEN => {
                    let old_l4 = read_be_u16(inner_l4, 6);
                    let new_l4 = apply_udp_checksum_delta(old_l4, ip_delta);
                    if new_l4 != old_l4 {
                        write_be_u16(inner_l4, 6, new_l4);
                        icmp_delta += u16_delta(old_l4, new_l4);
                    }
                }
                _ => {}
            }
        }

        let old_icmp_cksum = read_be_u16(pkt, outer_ihl + 2);
        let new_icmp_cksum = apply_checksum_delta(old_icmp_cksum, icmp_delta);
        write_be_u16(pkt, outer_ihl + 2, new_icmp_cksum);

        true
    }

    /// Clamps the TCP MSS option on `SYN` segments to `max_mss` in place and incrementally updates the TCP checksum.
    ///
    /// Returns `true` if an MSS option was clamped.
    pub fn clamp_tcp_mss(&mut self, max_mss: u16) -> bool {
        let ihl = self.ihl();
        let total_len = self.total_len();
        if self.protocol() != IpProtocol::Tcp
            || self.fragment_offset() != 0
            || total_len < ihl + TCP_MIN_HEADER_LEN
        {
            return false;
        }

        let pkt = &mut self.0.as_mut()[..total_len];
        if (pkt[ihl + 13] & TCP_FLAG_SYN) == 0 {
            return false;
        }

        let tcp_hdr_len = ((pkt[ihl + 12] >> 4) as usize) * 4;
        if tcp_hdr_len < TCP_MIN_HEADER_LEN || ihl + tcp_hdr_len > total_len {
            return false;
        }

        let opts_end = ihl + tcp_hdr_len;
        let mut pos = ihl + TCP_MIN_HEADER_LEN;
        let mut clamped = false;

        while pos < opts_end {
            match pkt[pos] {
                0 => break,
                1 => pos += 1,
                2 => {
                    if pos + 4 > opts_end || pkt[pos + 1] != 4 {
                        break;
                    }
                    let old_mss = read_be_u16(pkt, pos + 2);
                    if old_mss > max_mss {
                        write_be_u16(pkt, pos + 2, max_mss);
                        let tcp_csum = read_be_u16(pkt, ihl + 16);
                        // Maintain 16-bit alignment relative to the start of the TCP header.
                        let (old_word, new_word) = if (pos + 2 - ihl).is_multiple_of(2) {
                            (old_mss, max_mss)
                        } else {
                            (old_mss.swap_bytes(), max_mss.swap_bytes())
                        };
                        let updated_csum =
                            apply_checksum_delta(tcp_csum, u16_delta(old_word, new_word));
                        write_be_u16(pkt, ihl + 16, updated_csum);
                        clamped = true;
                    }
                    pos += 4;
                }
                _ => {
                    if pos + 2 > opts_end {
                        break;
                    }
                    let opt_len = pkt[pos + 1] as usize;
                    if opt_len < 2 || pos + opt_len > opts_end {
                        break;
                    }
                    pos += opt_len;
                }
            }
        }

        clamped
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::checksum::{internet_checksum, transport_checksum, udp_checksum};

    fn make_ipv4_packet(
        ihl_words: u8,
        proto: IpProtocol,
        frag_field: u16,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        payload: Vec<u8>,
    ) -> Vec<u8> {
        let ihl = (ihl_words as usize) * 4;
        let total = ihl + payload.len();
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x40 | ihl_words;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[6..8].copy_from_slice(&frag_field.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = proto.as_u8();
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[ihl..].copy_from_slice(&payload);
        let csum = internet_checksum(&pkt[..ihl]);
        pkt[10..12].copy_from_slice(&csum.to_be_bytes());
        pkt
    }

    fn make_tcp_segment(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        flags: u8,
        options: &[u8],
        data: &[u8],
    ) -> Vec<u8> {
        assert!(options.len().is_multiple_of(4));
        let hdr_len = TCP_MIN_HEADER_LEN + options.len();
        let mut seg = vec![0u8; hdr_len + data.len()];
        seg[0..2].copy_from_slice(&44444u16.to_be_bytes());
        seg[2..4].copy_from_slice(&443u16.to_be_bytes());
        seg[4..8].copy_from_slice(&1000u32.to_be_bytes());
        seg[8..12].copy_from_slice(&2000u32.to_be_bytes());
        seg[12] = ((hdr_len / 4) as u8) << 4;
        seg[13] = flags;
        seg[14..16].copy_from_slice(&65535u16.to_be_bytes());
        seg[TCP_MIN_HEADER_LEN..hdr_len].copy_from_slice(options);
        seg[hdr_len..].copy_from_slice(data);
        let csum = transport_checksum(src, dst, 6, &seg);
        seg[16..18].copy_from_slice(&csum.to_be_bytes());
        seg
    }

    fn make_udp_datagram(src: Ipv4Addr, dst: Ipv4Addr, data: &[u8], zero_csum: bool) -> Vec<u8> {
        let len = (UDP_HEADER_LEN + data.len()) as u16;
        let mut dg = vec![0u8; len as usize];
        dg[0..2].copy_from_slice(&55555u16.to_be_bytes());
        dg[2..4].copy_from_slice(&53u16.to_be_bytes());
        dg[4..6].copy_from_slice(&len.to_be_bytes());
        dg[UDP_HEADER_LEN..].copy_from_slice(data);
        let csum = if zero_csum {
            0
        } else {
            udp_checksum(src, dst, &dg)
        };
        dg[6..8].copy_from_slice(&csum.to_be_bytes());
        dg
    }

    #[test]
    fn rewrite_ips_tcp_with_ip_options_and_odd_payload() {
        let old_src = Ipv4Addr::new(192, 168, 1, 10);
        let old_dst = Ipv4Addr::new(198, 18, 0, 5);
        let new_src = Ipv4Addr::new(100, 64, 0, 9);
        let new_dst = Ipv4Addr::new(1, 1, 1, 1);

        let tcp = make_tcp_segment(old_src, old_dst, 0x18, &[], b"hello-odd");
        let raw = make_ipv4_packet(6, IpProtocol::Tcp, 0x4000, old_src, old_dst, tcp);

        let mut pkt = Ipv4Packet::parse(raw).unwrap();
        pkt.rewrite_ips(Some(new_src), Some(new_dst));

        assert_eq!(pkt.src_ip(), new_src);
        assert_eq!(pkt.dst_ip(), new_dst);
        let bytes = pkt.as_bytes();
        assert_eq!(internet_checksum(&bytes[..24]), 0);
        assert_eq!(transport_checksum(new_src, new_dst, 6, &bytes[24..]), 0);
    }

    #[test]
    fn rewrite_ips_udp_normal_zero_and_non_first_fragment() {
        let old_src = Ipv4Addr::new(10, 0, 0, 2);
        let dst = Ipv4Addr::new(8, 8, 8, 8);
        let new_src = Ipv4Addr::new(100, 64, 1, 3);

        // Normal UDP datagram: recomputed checksum matches full RFC 768 checksum.
        let udp = make_udp_datagram(old_src, dst, b"abc", false);
        let mut pkt =
            Ipv4Packet::parse(make_ipv4_packet(5, IpProtocol::Udp, 0, old_src, dst, udp)).unwrap();
        pkt.rewrite_src_ip(new_src);
        let bytes = pkt.as_bytes();
        assert_eq!(internet_checksum(&bytes[..20]), 0);
        assert_eq!(transport_checksum(new_src, dst, 17, &bytes[20..]), 0);

        // UDP with 0x0000 checksum preserves 0x0000.
        let udp_zero = make_udp_datagram(old_src, dst, b"abc", true);
        let mut pkt_zero = Ipv4Packet::parse(make_ipv4_packet(
            5,
            IpProtocol::Udp,
            0,
            old_src,
            dst,
            udp_zero,
        ))
        .unwrap();
        pkt_zero.rewrite_dst_ip(Ipv4Addr::new(9, 9, 9, 9));
        let zero_bytes = pkt_zero.as_bytes();
        assert_eq!(internet_checksum(&zero_bytes[..20]), 0);
        assert_eq!(read_be_u16(zero_bytes, 26), 0x0000);

        // Non-first fragment (`offset = 24`) must NOT alter bytes in L4 payload slice.
        let payload = vec![0xab; 24];
        let mut frag = Ipv4Packet::parse(make_ipv4_packet(
            5,
            IpProtocol::Udp,
            3,
            old_src,
            dst,
            payload.clone(),
        ))
        .unwrap();
        frag.rewrite_src_ip(new_src);
        let frag_bytes = frag.as_bytes();
        assert_eq!(internet_checksum(&frag_bytes[..20]), 0);
        assert_eq!(&frag_bytes[20..], payload.as_slice());
    }

    #[test]
    fn rewrite_icmp_error_embedded_ips_truncated_udp_and_full_tcp() {
        let orig_src = Ipv4Addr::new(100, 64, 0, 7);
        let orig_dst = Ipv4Addr::new(198, 18, 0, 12);
        let rewritten_src = Ipv4Addr::new(10, 0, 0, 2);
        let rewritten_dst = Ipv4Addr::new(93, 184, 216, 34);
        let outer_src = Ipv4Addr::new(203, 0, 113, 1);

        // Case 1: ICMP Type 3 (Destination Unreachable / Fragmentation Needed) embedding truncated 28B UDP.
        let inner_udp = make_udp_datagram(orig_src, orig_dst, b"payload123", false);
        let mut inner_pkt = make_ipv4_packet(5, IpProtocol::Udp, 0, orig_src, orig_dst, inner_udp);
        inner_pkt.truncate(28); // Inner IPv4 (20B) + first 8B of UDP header

        let mut icmp_body = Vec::with_capacity(8 + inner_pkt.len());
        icmp_body.extend_from_slice(&[3, 4, 0, 0, 0, 0, 0x05, 0x00]); // Type 3, Code 4, Next-Hop MTU 1280
        icmp_body.extend_from_slice(&inner_pkt);
        let csum = internet_checksum(&icmp_body);
        icmp_body[2..4].copy_from_slice(&csum.to_be_bytes());

        let mut outer_pkt = Ipv4Packet::parse(make_ipv4_packet(
            5,
            IpProtocol::Icmp,
            0,
            outer_src,
            orig_src,
            icmp_body,
        ))
        .unwrap();
        assert_eq!(
            outer_pkt.icmp_error_embedded_ips(),
            Some((orig_src, orig_dst))
        );
        // Rewrite outer dst + embedded src/dst on the same parsed wrapper.
        outer_pkt.rewrite_dst_ip(rewritten_src);
        assert!(outer_pkt.rewrite_icmp_error_embedded_ips(Some(rewritten_src), Some(rewritten_dst)));

        let out_bytes = outer_pkt.as_bytes();
        assert_eq!(internet_checksum(&out_bytes[..20]), 0);
        assert_eq!(internet_checksum(&out_bytes[20..]), 0);
        assert_eq!(internet_checksum(&out_bytes[28..48]), 0);
        assert_eq!(outer_pkt.dst_ip(), rewritten_src);

        // Case 2: ICMP Type 11 (Time Exceeded) embedding a complete TCP segment (checksum at inner+16).
        let inner_tcp = make_tcp_segment(orig_src, orig_dst, TCP_FLAG_SYN, &[], &[]);
        let full_inner = make_ipv4_packet(5, IpProtocol::Tcp, 0, orig_src, orig_dst, inner_tcp);
        let mut icmp_te = Vec::with_capacity(8 + full_inner.len());
        icmp_te.extend_from_slice(&[11, 0, 0, 0, 0, 0, 0, 0]);
        icmp_te.extend_from_slice(&full_inner);
        let te_csum = internet_checksum(&icmp_te);
        icmp_te[2..4].copy_from_slice(&te_csum.to_be_bytes());

        let mut outer_te = Ipv4Packet::parse(make_ipv4_packet(
            5,
            IpProtocol::Icmp,
            0,
            outer_src,
            orig_src,
            icmp_te,
        ))
        .unwrap();
        assert!(outer_te.rewrite_icmp_error_embedded_ips(Some(rewritten_src), Some(rewritten_dst)));

        let te_bytes = outer_te.as_bytes();
        assert_eq!(internet_checksum(&te_bytes[..20]), 0);
        assert_eq!(internet_checksum(&te_bytes[20..]), 0);
        assert_eq!(internet_checksum(&te_bytes[28..48]), 0);
        assert_eq!(
            transport_checksum(rewritten_src, rewritten_dst, 6, &te_bytes[48..]),
            0
        );

        // Case 3: ICMP Echo Request (Type 8) is left untouched and returns false.
        let mut echo = vec![8, 0, 0, 0, 0, 1, 0, 1];
        let echo_csum = internet_checksum(&echo);
        echo[2..4].copy_from_slice(&echo_csum.to_be_bytes());
        let mut echo_pkt = Ipv4Packet::parse(make_ipv4_packet(
            5,
            IpProtocol::Icmp,
            0,
            outer_src,
            orig_src,
            echo,
        ))
        .unwrap();
        assert!(!echo_pkt.rewrite_icmp_error_embedded_ips(Some(rewritten_src), None));
    }

    #[test]
    fn clamp_tcp_mss_and_chained_ip_rewrite() {
        let orig_src = Ipv4Addr::new(10, 0, 0, 2);
        let new_src = Ipv4Addr::new(100, 64, 0, 2);
        let orig_dst = Ipv4Addr::new(198, 18, 0, 10);
        let new_dst = Ipv4Addr::new(1, 1, 1, 1);

        // 1. Even-aligned MSS [2, 4, 1460] clamped to 1140 + chained IP rewrite.
        let tcp1 = make_tcp_segment(orig_src, orig_dst, TCP_FLAG_SYN, &[2, 4, 0x05, 0xb4], &[]);
        let mut pkt1 = Ipv4Packet::parse(make_ipv4_packet(
            5,
            IpProtocol::Tcp,
            0,
            orig_src,
            orig_dst,
            tcp1,
        ))
        .unwrap();
        pkt1.rewrite_ips(Some(new_src), Some(new_dst));
        assert!(pkt1.clamp_tcp_mss(1140));
        let b1 = pkt1.as_bytes();
        assert_eq!(read_be_u16(b1, 42), 1140);
        assert_eq!(internet_checksum(&b1[..20]), 0);
        assert_eq!(transport_checksum(new_src, new_dst, 6, &b1[20..]), 0);

        // 2. Odd-aligned MSS after NOP: [NOP, MSS=1460, WS(3,3,7)].
        let opts2 = [1, 2, 4, 0x05, 0xb4, 3, 3, 7];
        let tcp2 = make_tcp_segment(new_src, new_dst, TCP_FLAG_SYN | 0x10, &opts2, &[]);
        let mut pkt2 = Ipv4Packet::parse(make_ipv4_packet(
            5,
            IpProtocol::Tcp,
            0,
            new_src,
            new_dst,
            tcp2,
        ))
        .unwrap();
        assert!(pkt2.clamp_tcp_mss(1140));
        let b2 = pkt2.as_bytes();
        assert_eq!(read_be_u16(b2, 43), 1140);
        assert_eq!(transport_checksum(new_src, new_dst, 6, &b2[20..]), 0);

        // 3. Original MSS <= max_mss returns false and leaves checksum/bytes intact.
        let before = pkt1.as_bytes().to_vec();
        assert!(!pkt1.clamp_tcp_mss(1140));
        assert_eq!(pkt1.as_bytes(), before.as_slice());

        // 4. Non-SYN TCP packet returns false.
        let tcp_ack = make_tcp_segment(new_src, new_dst, 0x10, &[2, 4, 0x05, 0xb4], &[]);
        let mut pkt_ack = Ipv4Packet::parse(make_ipv4_packet(
            5,
            IpProtocol::Tcp,
            0,
            new_src,
            new_dst,
            tcp_ack,
        ))
        .unwrap();
        assert!(!pkt_ack.clamp_tcp_mss(1140));

        // 5. Malformed option with length 0 does not infinite-loop and returns false.
        let tcp_bad_opt = make_tcp_segment(new_src, new_dst, TCP_FLAG_SYN, &[99, 0, 0, 0], &[]);
        let mut pkt_bad = Ipv4Packet::parse(make_ipv4_packet(
            5,
            IpProtocol::Tcp,
            0,
            new_src,
            new_dst,
            tcp_bad_opt,
        ))
        .unwrap();
        assert!(!pkt_bad.clamp_tcp_mss(1140));
    }
}
