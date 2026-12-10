use std::net::Ipv4Addr;

#[inline]
pub(super) fn sum_be_words(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let (chunks, rem) = data.as_chunks::<2>();
    for &pair in chunks {
        sum += u16::from_be_bytes(pair) as u32;
    }
    if let Some(&last) = rem.first() {
        sum += (last as u32) << 8;
    }
    sum
}

/// Branchless two-step fold for 32-bit ones'-complement sums (exact for all `u32` inputs).
#[inline]
pub(super) fn fold_ones_complement(sum: u32) -> u16 {
    let s = (sum & 0xffff) + (sum >> 16);
    ((s & 0xffff) + (s >> 16)) as u16
}

/// Computes the standard RFC 1071 16-bit ones'-complement Internet checksum.
pub(super) fn internet_checksum(data: &[u8]) -> u16 {
    !fold_ones_complement(sum_be_words(data))
}

/// Computes the IPv4 transport checksum (RFC 1071) over the IPv4 pseudo-header and `payload`.
pub(super) fn transport_checksum(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload: &[u8]) -> u16 {
    let mut sum = 0u32;
    let s = u32::from(src);
    let d = u32::from(dst);
    sum += (s >> 16) + (s & 0xffff);
    sum += (d >> 16) + (d & 0xffff);
    sum += proto as u32;
    sum += (payload.len() as u16) as u32;
    sum += sum_be_words(payload);
    !fold_ones_complement(sum)
}

/// Computes an RFC 768 UDP checksum over IPv4, encoding a zero result as `0xFFFF`.
pub(super) fn udp_checksum(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> u16 {
    let csum = transport_checksum(src, dst, 17, payload);
    if csum == 0 {
        0xffff
    } else {
        csum
    }
}

#[inline]
pub(super) fn u16_delta(old_val: u16, new_val: u16) -> u32 {
    (!old_val as u32) + (new_val as u32)
}

#[inline]
pub(super) fn ipv4_delta(old_ip: Ipv4Addr, new_ip: Ipv4Addr) -> u32 {
    let old = u32::from(old_ip);
    let new = u32::from(new_ip);
    (!old >> 16) + (!old & 0xffff) + (new >> 16) + (new & 0xffff)
}

#[inline]
pub(super) fn ipv4_pair_delta(
    src: Option<(Ipv4Addr, Ipv4Addr)>,
    dst: Option<(Ipv4Addr, Ipv4Addr)>,
) -> u32 {
    let mut delta = 0u32;
    if let Some((old, new)) = src {
        delta += ipv4_delta(old, new);
    }
    if let Some((old, new)) = dst {
        delta += ipv4_delta(old, new);
    }
    delta
}

#[inline]
pub(super) fn apply_checksum_delta(old_checksum: u16, delta: u32) -> u16 {
    !fold_ones_complement((!old_checksum as u32) + delta)
}

#[inline]
pub(super) fn apply_udp_checksum_delta(old_checksum: u16, delta: u32) -> u16 {
    if old_checksum == 0 {
        return 0;
    }
    let updated = apply_checksum_delta(old_checksum, delta);
    if updated == 0 {
        0xffff
    } else {
        updated
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fold_ones_complement_branchless_boundaries() {
        assert_eq!(fold_ones_complement(0), 0);
        assert_eq!(fold_ones_complement(0xffff), 0xffff);
        assert_eq!(fold_ones_complement(0x1_0000), 1);
        assert_eq!(fold_ones_complement(0x1_fffe), 0xffff);
        assert_eq!(fold_ones_complement(0x1_ffff), 1);
        assert_eq!(fold_ones_complement(u32::MAX), 0xffff);
    }

    #[test]
    fn internet_checksum_rfc1071_and_odd_length() {
        // RFC 1071 §3 example: 0x0001 + 0xF203 + 0xF4F5 + 0xF6F7 => sum 0x2DDF0 => fold 0xDDF2 => ! => 0x220D
        let mut rfc1071 = [0x00u8, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        let csum = internet_checksum(&rfc1071);
        assert_eq!(csum, 0x220d);
        let mut verified = rfc1071.to_vec();
        verified.extend_from_slice(&csum.to_be_bytes());
        assert_eq!(internet_checksum(&verified), 0);

        rfc1071[7] = 0xab;
        let odd_csum = internet_checksum(&rfc1071[..7]);
        assert_eq!(
            odd_csum,
            internet_checksum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0x00])
        );
    }

    #[test]
    fn incremental_delta_matches_rfc1624_and_udp_rules() {
        // RFC 1624 §5 example: HC = 0xDD2F, m = 0x5555, m' = 0x3285 => HC' = 0x0000.
        assert_eq!(
            apply_checksum_delta(0xdd2f, u16_delta(0x5555, 0x3285)),
            0x0000
        );
        // Identity preserves 0x0000 and normalizes -0 (0xFFFF) to canonical +0 (0x0000).
        assert_eq!(
            apply_checksum_delta(0x0000, u16_delta(0x1234, 0x1234)),
            0x0000
        );
        assert_eq!(
            apply_checksum_delta(0xffff, u16_delta(0x1234, 0x1234)),
            0x0000
        );

        let old_src = Ipv4Addr::new(10, 0, 0, 1);
        let new_src = Ipv4Addr::new(100, 64, 0, 2);
        let old_dst = Ipv4Addr::new(198, 18, 0, 5);
        let new_dst = Ipv4Addr::new(1, 1, 1, 1);
        let delta = ipv4_pair_delta(Some((old_src, new_src)), Some((old_dst, new_dst)));

        // UDP disabled checksum (`0x0000`) stays `0x0000`.
        assert_eq!(apply_udp_checksum_delta(0x0000, delta), 0x0000);
        // Identity update on `0xFFFF` stays `0xFFFF`.
        assert_eq!(apply_udp_checksum_delta(0xffff, 0), 0xffff);
        // Replacement yielding 0x0000 becomes 0xFFFF for UDP.
        assert_eq!(
            apply_udp_checksum_delta(0xdd2f, u16_delta(0x5555, 0x3285)),
            0xffff
        );
    }
}
