use super::WireError;
use bytes::{Buf, BufMut, BytesMut};

/// Stream-type discriminator written as the first byte on unwrapped QUIC bidirectional streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum QuicStreamType {
    TcpProxy = 0x01,
}

impl TryFrom<u8> for QuicStreamType {
    type Error = WireError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::TcpProxy),
            other => Err(WireError::InvalidEnumValue {
                kind: "QuicStreamType",
                value: other,
            }),
        }
    }
}

impl QuicStreamType {
    /// Encodes the stream type discriminator into `dst`.
    pub fn encode(self, dst: &mut BytesMut) {
        dst.put_u8(self as u8);
    }

    /// Incrementally decodes a `QuicStreamType` without consuming `src` on incomplete or invalid input.
    pub fn try_decode(src: &mut BytesMut) -> Result<Option<Self>, WireError> {
        if src.is_empty() {
            return Ok(None);
        }
        let stream_type = Self::try_from(src[0])?;
        src.advance(1);
        Ok(Some(stream_type))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_writes_exact_byte_and_appends() {
        let mut dst = BytesMut::new();
        QuicStreamType::TcpProxy.encode(&mut dst);
        assert_eq!(&dst[..], &[0x01]);

        let mut prefixed = BytesMut::from(&[0xaa, 0xbb][..]);
        QuicStreamType::TcpProxy.encode(&mut prefixed);
        assert_eq!(&prefixed[..], &[0xaa, 0xbb, 0x01]);
    }

    #[test]
    fn try_decode_advances_by_one_byte_and_preserves_trailing_bytes() {
        let mut src = BytesMut::from(&[0x01, 0xde, 0xad][..]);
        assert_eq!(
            QuicStreamType::try_decode(&mut src).unwrap(),
            Some(QuicStreamType::TcpProxy)
        );
        assert_eq!(&src[..], &[0xde, 0xad]);
    }

    #[test]
    fn try_decode_empty_and_invalid_leave_buffer_untouched() {
        let mut empty = BytesMut::new();
        assert_eq!(QuicStreamType::try_decode(&mut empty).unwrap(), None);
        assert!(empty.is_empty());

        for bad_byte in [0x00, 0x02, 0xff] {
            let mut src = BytesMut::from(&[bad_byte, 0xaa][..]);
            assert_eq!(
                QuicStreamType::try_decode(&mut src),
                Err(WireError::InvalidEnumValue {
                    kind: "QuicStreamType",
                    value: bad_byte,
                })
            );
            assert_eq!(&src[..], &[bad_byte, 0xaa]);
        }
    }
}
