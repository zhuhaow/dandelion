use super::{
    addr::{peek_target_addr, TargetAddr, TargetAddrRef},
    WireError, MAX_UDP_MESSAGE_BYTES, MAX_UDP_PAYLOAD_LEN, MIN_UDP_HEADER_LEN,
};
use bytes::{Buf, BufMut, Bytes, BytesMut};

/// L4 UDP proxy message carrying session identifier, destination/source target, port, and payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpMessage {
    pub session_id: u32,
    pub addr: TargetAddr,
    pub port: u16,
    pub payload: Bytes,
}

impl UdpMessage {
    /// Creates a new `UdpMessage`.
    pub fn new(session_id: u32, addr: TargetAddr, port: u16, payload: Bytes) -> Self {
        Self {
            session_id,
            addr,
            port,
            payload,
        }
    }

    /// Validates this message and returns its serialized byte length (`4 + addr + 2 + payload`).
    pub fn encoded_len(&self) -> Result<usize, WireError> {
        if self.port == 0 {
            return Err(WireError::InvalidPort);
        }
        if self.payload.len() > MAX_UDP_PAYLOAD_LEN {
            return Err(WireError::UdpPayloadTooLarge {
                len: self.payload.len(),
                max: MAX_UDP_PAYLOAD_LEN,
            });
        }
        let addr_len = self.addr.encoded_len()?;
        Ok(4 + addr_len + 2 + self.payload.len())
    }

    /// Writes raw `[session_id][TargetAddr][port][payload]` assuming validation and `reserve`.
    pub(crate) fn write_raw(&self, dst: &mut BytesMut) {
        dst.put_u32(self.session_id);
        self.addr.write_raw(dst);
        dst.put_u16(self.port);
        dst.put_slice(&self.payload);
    }

    /// Encodes `[session_id: u32 BE][TargetAddr][port: u16 BE][payload...]` into `dst`.
    pub fn encode(&self, dst: &mut BytesMut) -> Result<(), WireError> {
        let total_len = self.encoded_len()?;
        dst.reserve(total_len);
        self.write_raw(dst);
        Ok(())
    }

    /// Decodes an encoded [`UdpMessage`] from `src`, slicing `payload` zero-copy.
    pub fn decode(src: Bytes) -> Result<Self, WireError> {
        let (session_id, addr_ref, port, payload_offset) = decode_udp_header(&src)?;
        let addr = addr_ref.to_owned();
        let payload = src.slice(payload_offset..);
        Ok(Self {
            session_id,
            addr,
            port,
            payload,
        })
    }
}

fn decode_udp_header(frame: &[u8]) -> Result<(u32, TargetAddrRef<'_>, u16, usize), WireError> {
    if frame.len() < 4 {
        return Err(WireError::TruncatedUdpMessage);
    }

    let session_id = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
    let (addr_ref, pos) = peek_target_addr(frame, 4)?.ok_or(WireError::TruncatedUdpMessage)?;

    if frame.len() - pos < 2 {
        return Err(WireError::TruncatedUdpMessage);
    }
    let port = u16::from_be_bytes([frame[pos], frame[pos + 1]]);
    if port == 0 {
        return Err(WireError::InvalidPort);
    }

    let payload_offset = pos + 2;
    let payload_len = frame.len() - payload_offset;
    if payload_len > MAX_UDP_PAYLOAD_LEN {
        return Err(WireError::UdpPayloadTooLarge {
            len: payload_len,
            max: MAX_UDP_PAYLOAD_LEN,
        });
    }

    Ok((session_id, addr_ref, port, payload_offset))
}

/// Encodes a [`UdpMessage`] as `[frame_len: u16 BE][encoded UdpMessage]` for H2 `/v1/udp` streams.
pub fn encode_udp_frame(message: &UdpMessage, dst: &mut BytesMut) -> Result<(), WireError> {
    let frame_len = message.encoded_len()?;
    debug_assert!(frame_len <= u16::MAX as usize);
    dst.reserve(2 + frame_len);
    dst.put_u16(frame_len as u16);
    message.write_raw(dst);
    Ok(())
}

/// Incrementally decodes an H2 `/v1/udp` stream frame without consuming `src` on incomplete or invalid input.
pub fn try_decode_udp_frame(src: &mut BytesMut) -> Result<Option<UdpMessage>, WireError> {
    if src.len() < 2 {
        return Ok(None);
    }

    let frame_len = u16::from_be_bytes([src[0], src[1]]) as usize;
    if !(MIN_UDP_HEADER_LEN..=MAX_UDP_MESSAGE_BYTES).contains(&frame_len) {
        return Err(WireError::InvalidUdpFrameLength {
            len: frame_len,
            min: MIN_UDP_HEADER_LEN,
            max: MAX_UDP_MESSAGE_BYTES,
        });
    }

    if src.len() - 2 < frame_len {
        return Ok(None);
    }

    let (session_id, addr_ref, port, payload_offset) = decode_udp_header(&src[2..2 + frame_len])?;
    let addr = addr_ref.to_owned();
    src.advance(2 + payload_offset);
    let payload = src.split_to(frame_len - payload_offset).freeze();
    Ok(Some(UdpMessage {
        session_id,
        addr,
        port,
        payload,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::addr::{ADDR_TYPE_DOMAIN, ADDR_TYPE_IPV4};
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn encode_and_decode_exact_wire_bytes_zero_copy() {
        let pkt = UdpMessage::new(
            0x0102_0304,
            TargetAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1)),
            53,
            Bytes::from_static(b"dns"),
        );
        let mut encoded = BytesMut::new();
        pkt.encode(&mut encoded).unwrap();
        assert_eq!(
            &encoded[..],
            &[
                0x01, 0x02, 0x03, 0x04, // session_id
                0x01, 1, 1, 1, 1, // Ipv4
                0x00, 53, // port
                b'd', b'n', b's', // payload
            ]
        );

        let raw = encoded.freeze();
        let expected_payload_ptr = raw[11..].as_ptr();
        let decoded = UdpMessage::decode(raw).unwrap();
        assert_eq!(decoded, pkt);
        assert_eq!(decoded.payload.as_ptr(), expected_payload_ptr);

        let domain_pkt = UdpMessage::new(
            7,
            TargetAddr::Domain("a.io".to_owned()),
            443,
            Bytes::from_static(b"q"),
        );
        let mut domain_buf = BytesMut::new();
        domain_pkt.encode(&mut domain_buf).unwrap();
        assert_eq!(
            &domain_buf[..],
            &[0, 0, 0, 7, 0x02, 4, b'a', b'.', b'i', b'o', 0x01, 0xbb, b'q']
        );
        assert_eq!(UdpMessage::decode(domain_buf.freeze()).unwrap(), domain_pkt);

        let v6_pkt = UdpMessage::new(9, TargetAddr::Ipv6(Ipv6Addr::LOCALHOST), 8443, Bytes::new());
        let mut v6_buf = BytesMut::new();
        v6_pkt.encode(&mut v6_buf).unwrap();
        assert_eq!(v6_buf.len(), 23);
        assert_eq!(UdpMessage::decode(v6_buf.freeze()).unwrap(), v6_pkt);
    }

    #[test]
    fn roundtrip_empty_max_partial_and_concatenated_frames() {
        let messages = [
            UdpMessage::new(
                1,
                TargetAddr::Ipv4(Ipv4Addr::new(8, 8, 8, 8)),
                53,
                Bytes::new(),
            ),
            UdpMessage::new(
                2,
                TargetAddr::Domain("quic.example.org".to_owned()),
                443,
                Bytes::from(vec![0xab; MAX_UDP_PAYLOAD_LEN]),
            ),
            UdpMessage::new(
                3,
                TargetAddr::Ipv6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 2)),
                3478,
                Bytes::from_static(b"stun"),
            ),
        ];

        let mut encoded = BytesMut::new();
        for msg in &messages {
            encode_udp_frame(msg, &mut encoded).unwrap();
        }
        encoded.extend_from_slice(&[0xca, 0xfe]);

        let mut stream = BytesMut::new();
        let mut decoded = Vec::new();
        for &b in &encoded[..encoded.len() - 2] {
            stream.put_u8(b);
            if let Some(msg) = try_decode_udp_frame(&mut stream).unwrap() {
                decoded.push(msg);
            }
        }
        stream.extend_from_slice(&[0xca, 0xfe]);

        assert_eq!(&stream[..], &[0xca, 0xfe]);
        assert_eq!(decoded, messages);
    }

    #[test]
    fn rejects_invalid_udp_messages_and_frames_without_mutating() {
        let mut dst = BytesMut::from(&[0xff][..]);
        let bad_port = UdpMessage::new(1, TargetAddr::Ipv4(Ipv4Addr::LOCALHOST), 0, Bytes::new());
        assert_eq!(bad_port.encode(&mut dst), Err(WireError::InvalidPort));
        let too_big = UdpMessage::new(
            1,
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            80,
            Bytes::from(vec![0; MAX_UDP_PAYLOAD_LEN + 1]),
        );
        assert_eq!(
            encode_udp_frame(&too_big, &mut dst),
            Err(WireError::UdpPayloadTooLarge {
                len: MAX_UDP_PAYLOAD_LEN + 1,
                max: MAX_UDP_PAYLOAD_LEN,
            })
        );
        assert_eq!(&dst[..], &[0xff]);

        let mut short_len = BytesMut::from(&(MIN_UDP_HEADER_LEN as u16 - 1).to_be_bytes()[..]);
        let snap = short_len.clone();
        assert_eq!(
            try_decode_udp_frame(&mut short_len),
            Err(WireError::InvalidUdpFrameLength {
                len: MIN_UDP_HEADER_LEN - 1,
                min: MIN_UDP_HEADER_LEN,
                max: MAX_UDP_MESSAGE_BYTES,
            })
        );
        assert_eq!(short_len, snap);

        let mut over_max_len =
            BytesMut::from(&(MAX_UDP_MESSAGE_BYTES as u16 + 1).to_be_bytes()[..]);
        assert_eq!(
            try_decode_udp_frame(&mut over_max_len),
            Err(WireError::InvalidUdpFrameLength {
                len: MAX_UDP_MESSAGE_BYTES + 1,
                min: MIN_UDP_HEADER_LEN,
                max: MAX_UDP_MESSAGE_BYTES,
            })
        );

        // Complete IPv4 frame whose payload exceeds MAX_UDP_PAYLOAD_LEN even within MAX_UDP_MESSAGE_BYTES.
        let mut oversized_v4 = BytesMut::new();
        oversized_v4.put_u16((11 + MAX_UDP_PAYLOAD_LEN + 1) as u16);
        oversized_v4.put_u32(1);
        oversized_v4.put_u8(ADDR_TYPE_IPV4);
        oversized_v4.put_slice(&[1, 1, 1, 1]);
        oversized_v4.put_u16(53);
        oversized_v4.put_bytes(0, MAX_UDP_PAYLOAD_LEN + 1);
        let snap = oversized_v4.clone();
        assert_eq!(
            try_decode_udp_frame(&mut oversized_v4),
            Err(WireError::UdpPayloadTooLarge {
                len: MAX_UDP_PAYLOAD_LEN + 1,
                max: MAX_UDP_PAYLOAD_LEN,
            })
        );
        assert_eq!(oversized_v4, snap);

        // Complete frame with bad addr type leaves src untouched.
        let mut bad_addr_type = BytesMut::from(&[0, 9, 0, 0, 0, 1, 0x99, 0, 0, 0, 0][..]);
        let snap = bad_addr_type.clone();
        assert_eq!(
            try_decode_udp_frame(&mut bad_addr_type),
            Err(WireError::InvalidEnumValue {
                kind: "TargetAddrType",
                value: 0x99,
            })
        );
        assert_eq!(bad_addr_type, snap);

        // Complete frame with invalid domain leaves src untouched.
        let mut bad_domain = BytesMut::from(&[0, 9, 0, 0, 0, 1, ADDR_TYPE_DOMAIN, 0, 0, 0, 53][..]);
        let snap = bad_domain.clone();
        assert!(matches!(
            try_decode_udp_frame(&mut bad_domain),
            Err(WireError::InvalidDomain(_))
        ));
        assert_eq!(bad_domain, snap);

        // Complete frame with zero port leaves src untouched.
        let mut zero_port =
            BytesMut::from(&[0, 11, 0, 0, 0, 1, ADDR_TYPE_IPV4, 1, 2, 3, 4, 0, 0][..]);
        let snap = zero_port.clone();
        assert_eq!(
            try_decode_udp_frame(&mut zero_port),
            Err(WireError::InvalidPort)
        );
        assert_eq!(zero_port, snap);

        // Truncated IPv4 header inside full frame_len=9.
        let mut truncated_frame =
            BytesMut::from(&[0, 9, 0, 0, 0, 1, ADDR_TYPE_IPV4, 1, 2, 3, 4][..]);
        let snap = truncated_frame.clone();
        assert_eq!(
            try_decode_udp_frame(&mut truncated_frame),
            Err(WireError::TruncatedUdpMessage)
        );
        assert_eq!(truncated_frame, snap);
    }
}
