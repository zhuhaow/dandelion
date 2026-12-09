use super::{codec::validate_ipv4_packet, WireError, MAX_IP_PACKET_LEN, MIN_IPV4_PACKET_LEN};
use bytes::{Buf, BufMut, Bytes, BytesMut};

/// Encodes an IPv4 packet as `[len: u16 BE][raw IPv4 packet]` for H2 `/ip` streams.
pub fn encode_ip_frame(packet: &[u8], dst: &mut BytesMut) -> Result<(), WireError> {
    validate_ipv4_packet(packet)?;
    dst.reserve(2 + packet.len());
    dst.put_u16(packet.len() as u16);
    dst.put_slice(packet);
    Ok(())
}

/// Incrementally decodes an H2 `/ip` stream frame without consuming `src` on incomplete or invalid input.
pub fn try_decode_ip_frame(src: &mut BytesMut) -> Result<Option<Bytes>, WireError> {
    if src.len() < 2 {
        return Ok(None);
    }

    let len = u16::from_be_bytes([src[0], src[1]]) as usize;
    if !(MIN_IPV4_PACKET_LEN..=MAX_IP_PACKET_LEN).contains(&len) {
        return Err(WireError::InvalidIpPacketLength {
            len,
            min: MIN_IPV4_PACKET_LEN,
            max: MAX_IP_PACKET_LEN,
        });
    }

    if src.len() >= 3 {
        let version = src[2] >> 4;
        if version != 4 {
            return Err(WireError::InvalidIpVersion(version));
        }
    }

    if src.len() < 2 + len {
        return Ok(None);
    }

    src.advance(2);
    Ok(Some(src.split_to(len).freeze()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_ipv4_packet(len: usize) -> Vec<u8> {
        let mut pkt = vec![0u8; len];
        pkt[0] = 0x45;
        let total = (len as u16).to_be_bytes();
        pkt[2] = total[0];
        pkt[3] = total[1];
        pkt
    }

    #[test]
    fn roundtrip_partial_and_concatenated_frames() {
        let packets = [
            fake_ipv4_packet(MIN_IPV4_PACKET_LEN),
            fake_ipv4_packet(1280),
            fake_ipv4_packet(MAX_IP_PACKET_LEN),
        ];

        let mut encoded = BytesMut::new();
        for pkt in &packets {
            encode_ip_frame(pkt, &mut encoded).unwrap();
        }

        let mut stream = BytesMut::new();
        let mut decoded = Vec::new();
        for &b in &encoded {
            stream.put_u8(b);
            if let Some(frame) = try_decode_ip_frame(&mut stream).unwrap() {
                decoded.push(frame);
            }
        }

        assert!(stream.is_empty());
        assert_eq!(decoded.len(), packets.len());
        for (actual, expected) in decoded.iter().zip(packets.iter()) {
            assert_eq!(actual.as_ref(), expected.as_slice());
        }
    }

    #[test]
    fn rejects_invalid_lengths_and_ip_versions_early() {
        let mut short = BytesMut::from(&19u16.to_be_bytes()[..]);
        assert_eq!(
            try_decode_ip_frame(&mut short),
            Err(WireError::InvalidIpPacketLength {
                len: 19,
                min: MIN_IPV4_PACKET_LEN,
                max: MAX_IP_PACKET_LEN,
            })
        );
        assert_eq!(&short[..], &19u16.to_be_bytes());

        let mut too_long = BytesMut::from(&4097u16.to_be_bytes()[..]);
        assert_eq!(
            try_decode_ip_frame(&mut too_long),
            Err(WireError::InvalidIpPacketLength {
                len: 4097,
                min: MIN_IPV4_PACKET_LEN,
                max: MAX_IP_PACKET_LEN,
            })
        );

        let mut early_bad_ver = BytesMut::from(&[0x00, 0x20, 0x60][..]);
        assert_eq!(
            try_decode_ip_frame(&mut early_bad_ver),
            Err(WireError::InvalidIpVersion(6))
        );
        assert_eq!(&early_bad_ver[..], &[0x00, 0x20, 0x60]);

        let mut bad_ver = BytesMut::new();
        bad_ver.put_u16(20);
        bad_ver.put_u8(0x60);
        bad_ver.put_bytes(0, 19);
        let snapshot = bad_ver.clone();
        assert_eq!(
            try_decode_ip_frame(&mut bad_ver),
            Err(WireError::InvalidIpVersion(6))
        );
        assert_eq!(bad_ver, snapshot);

        let mut out = BytesMut::new();
        assert_eq!(
            encode_ip_frame(&[0x60; 20], &mut out),
            Err(WireError::InvalidIpVersion(6))
        );
    }

    #[test]
    fn encode_writes_big_endian_length_prefix_and_decode_preserves_trailing() {
        let pkt20 = fake_ipv4_packet(20);
        let mut buf = BytesMut::new();
        encode_ip_frame(&pkt20, &mut buf).unwrap();
        assert_eq!(buf.len(), 22);
        assert_eq!(&buf[..2], &[0x00, 0x14]);
        assert_eq!(&buf[2..], pkt20.as_slice());

        buf.extend_from_slice(&[0xca, 0xfe]);
        assert_eq!(
            try_decode_ip_frame(&mut buf).unwrap().as_deref(),
            Some(pkt20.as_slice())
        );
        assert_eq!(&buf[..], &[0xca, 0xfe]);

        let pkt1280 = fake_ipv4_packet(1280);
        let mut buf1280 = BytesMut::new();
        encode_ip_frame(&pkt1280, &mut buf1280).unwrap();
        assert_eq!(buf1280.len(), 1282);
        assert_eq!(&buf1280[..3], &[0x05, 0x00, 0x45]);
    }
}
