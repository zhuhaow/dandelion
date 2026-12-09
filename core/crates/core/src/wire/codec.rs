use super::{WireError, MAX_IP_PACKET_LEN, MAX_PADDING_LEN, MIN_IPV4_PACKET_LEN};
use bytes::{Buf, BufMut, Bytes, BytesMut};

pub(crate) fn validate_padding_len(len: usize) -> Result<(), WireError> {
    let max = MAX_PADDING_LEN as usize;
    if len > max {
        return Err(WireError::PaddingTooLarge { len, max });
    }
    Ok(())
}

pub(crate) fn write_padding(padding: &Bytes, dst: &mut BytesMut) {
    dst.put_u16(padding.len() as u16);
    dst.put_slice(padding);
}

/// Peeks a `[pad_len: u16 BE][padding]` tail at `pos` without mutating `src`.
/// Returns `(padding_start_offset, padding_len)` once all bytes are available.
pub(crate) fn peek_padding(src: &[u8], pos: usize) -> Result<Option<(usize, usize)>, WireError> {
    if src.len() < pos + 2 {
        return Ok(None);
    }
    let pad_len = u16::from_be_bytes([src[pos], src[pos + 1]]) as usize;
    validate_padding_len(pad_len)?;

    let pad_start = pos + 2;
    if src.len() < pad_start + pad_len {
        return Ok(None);
    }
    Ok(Some((pad_start, pad_len)))
}

pub(crate) fn consume_with_padding(src: &mut BytesMut, pad_start: usize, pad_len: usize) -> Bytes {
    src.advance(pad_start);
    src.split_to(pad_len).freeze()
}

pub(crate) fn validate_ipv4_packet(packet: &[u8]) -> Result<(), WireError> {
    if !(MIN_IPV4_PACKET_LEN..=MAX_IP_PACKET_LEN).contains(&packet.len()) {
        return Err(WireError::InvalidIpPacketLength {
            len: packet.len(),
            min: MIN_IPV4_PACKET_LEN,
            max: MAX_IP_PACKET_LEN,
        });
    }
    let version = packet[0] >> 4;
    if version != 4 {
        return Err(WireError::InvalidIpVersion(version));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_padding_encodes_big_endian_length_prefix() {
        let mut dst = BytesMut::new();
        write_padding(&Bytes::new(), &mut dst);
        assert_eq!(&dst[..], &[0x00, 0x00]);

        dst.clear();
        write_padding(&Bytes::from_static(b"abc"), &mut dst);
        assert_eq!(&dst[..], &[0x00, 0x03, b'a', b'b', b'c']);

        dst.clear();
        let big = Bytes::from(vec![0x5a; 258]);
        write_padding(&big, &mut dst);
        assert_eq!(dst.len(), 260);
        assert_eq!(&dst[..2], &[0x01, 0x02]);
        assert!(dst[2..].iter().all(|&b| b == 0x5a));
    }

    #[test]
    fn peek_and_consume_padding_at_offset_preserves_trailing() {
        let wire = [0xaa, 0xbb, 0x00, 0x03, b'x', b'y', b'z', 0xde, 0xad];
        for end in [2, 3, 4, 6] {
            assert_eq!(peek_padding(&wire[..end], 2).unwrap(), None);
        }

        assert_eq!(peek_padding(&wire, 2).unwrap(), Some((4, 3)));

        let mut buf = BytesMut::from(&wire[..]);
        let padding = consume_with_padding(&mut buf, 4, 3);
        assert_eq!(&padding[..], b"xyz");
        assert_eq!(&buf[..], &[0xde, 0xad]);
    }

    #[test]
    fn peek_padding_rejects_oversized_length_before_payload() {
        let wire = [0xff, 0x02, 0x01];
        assert_eq!(
            peek_padding(&wire, 1),
            Err(WireError::PaddingTooLarge { len: 513, max: 512 })
        );
    }

    #[test]
    fn validate_ipv4_packet_checks_length_bounds_and_version() {
        for bad_len in [0usize, 19, 4097] {
            let mut pkt = vec![0u8; bad_len];
            if !pkt.is_empty() {
                pkt[0] = 0x45;
            }
            assert_eq!(
                validate_ipv4_packet(&pkt),
                Err(WireError::InvalidIpPacketLength {
                    len: bad_len,
                    min: MIN_IPV4_PACKET_LEN,
                    max: MAX_IP_PACKET_LEN,
                })
            );
        }

        for good_len in [20usize, 4096] {
            let mut pkt = vec![0u8; good_len];
            pkt[0] = 0x45;
            assert!(validate_ipv4_packet(&pkt).is_ok());
        }

        for (first_byte, expected) in [
            (0x05, Err(WireError::InvalidIpVersion(0))),
            (0x45, Ok(())),
            (0x4f, Ok(())),
            (0x60, Err(WireError::InvalidIpVersion(6))),
            (0xf5, Err(WireError::InvalidIpVersion(15))),
        ] {
            let mut pkt = vec![0u8; 20];
            pkt[0] = first_byte;
            assert_eq!(validate_ipv4_packet(&pkt), expected);
        }
    }
}
