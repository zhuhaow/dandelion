use super::{
    codec::{consume_with_padding, peek_padding, validate_padding_len, write_padding},
    WireError, PROTOCOL_VERSION,
};
use bytes::{BufMut, Bytes, BytesMut};

/// Status code returned inside [`AuthResponse`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AuthStatus {
    Ok = 0x00,
    UnsupportedVersion = 0x01,
}

impl TryFrom<u8> for AuthStatus {
    type Error = WireError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x00 => Ok(Self::Ok),
            0x01 => Ok(Self::UnsupportedVersion),
            other => Err(WireError::InvalidEnumValue {
                kind: "AuthStatus",
                value: other,
            }),
        }
    }
}

/// Client authentication payload sent as the body of `POST <secret_prefix>/auth`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthRequest {
    pub version: u8,
    pub padding: Bytes,
}

impl AuthRequest {
    /// Creates an `AuthRequest` for [`PROTOCOL_VERSION`] with the given random padding.
    pub fn new(padding: Bytes) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            padding,
        }
    }

    /// Encodes the request into `dst`.
    pub fn encode(&self, dst: &mut BytesMut) -> Result<(), WireError> {
        if self.version != PROTOCOL_VERSION {
            return Err(WireError::UnsupportedVersion(self.version));
        }
        validate_padding_len(self.padding.len())?;

        dst.reserve(3 + self.padding.len());
        dst.put_u8(self.version);
        write_padding(&self.padding, dst);
        Ok(())
    }

    /// Incrementally decodes an `AuthRequest` without consuming `src` on incomplete or invalid input.
    pub fn try_decode(src: &mut BytesMut) -> Result<Option<Self>, WireError> {
        if src.is_empty() {
            return Ok(None);
        }
        let version = src[0];
        if version != PROTOCOL_VERSION {
            return Err(WireError::UnsupportedVersion(version));
        }

        let Some((pad_start, pad_len)) = peek_padding(src, 1)? else {
            return Ok(None);
        };
        let padding = consume_with_padding(src, pad_start, pad_len);
        Ok(Some(Self { version, padding }))
    }
}

/// Gateway authentication response payload returned with HTTP status `233`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthResponse {
    pub version: u8,
    pub status: AuthStatus,
    pub padding: Bytes,
}

impl AuthResponse {
    /// Creates a successful `AuthResponse` for [`PROTOCOL_VERSION`].
    pub fn ok(padding: Bytes) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            status: AuthStatus::Ok,
            padding,
        }
    }

    /// Creates an `UnsupportedVersion` response advertising [`PROTOCOL_VERSION`].
    pub fn unsupported_version(padding: Bytes) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            status: AuthStatus::UnsupportedVersion,
            padding,
        }
    }

    /// Encodes the response into `dst`.
    pub fn encode(&self, dst: &mut BytesMut) -> Result<(), WireError> {
        if self.version != PROTOCOL_VERSION {
            return Err(WireError::UnsupportedVersion(self.version));
        }
        validate_padding_len(self.padding.len())?;

        dst.reserve(4 + self.padding.len());
        dst.put_u8(self.version);
        dst.put_u8(self.status as u8);
        write_padding(&self.padding, dst);
        Ok(())
    }

    /// Incrementally decodes an `AuthResponse` without consuming `src` on incomplete or invalid input.
    pub fn try_decode(src: &mut BytesMut) -> Result<Option<Self>, WireError> {
        if src.is_empty() {
            return Ok(None);
        }
        let version = src[0];
        if version != PROTOCOL_VERSION {
            return Err(WireError::UnsupportedVersion(version));
        }
        if src.len() < 2 {
            return Ok(None);
        }
        let status = AuthStatus::try_from(src[1])?;

        let Some((pad_start, pad_len)) = peek_padding(src, 2)? else {
            return Ok(None);
        };
        let padding = consume_with_padding(src, pad_start, pad_len);
        Ok(Some(Self {
            version,
            status,
            padding,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::MAX_PADDING_LEN;

    #[test]
    fn auth_request_roundtrip_and_partial_decode() {
        let cases = [
            Bytes::new(),
            Bytes::from_static(b"rand-pad-123"),
            Bytes::from(vec![0xab; MAX_PADDING_LEN as usize]),
        ];

        for padding in cases {
            let req = AuthRequest::new(padding);
            let mut encoded = BytesMut::new();
            req.encode(&mut encoded).unwrap();

            let mut stream = BytesMut::new();
            for &b in &encoded[..encoded.len() - 1] {
                stream.put_u8(b);
                let before = stream.clone();
                assert_eq!(AuthRequest::try_decode(&mut stream).unwrap(), None);
                assert_eq!(stream, before);
            }
            stream.put_u8(*encoded.last().unwrap());
            assert_eq!(AuthRequest::try_decode(&mut stream).unwrap(), Some(req));
            assert!(stream.is_empty());
        }
    }

    #[test]
    fn auth_response_roundtrip_and_concatenated() {
        let first = AuthResponse::ok(Bytes::from_static(b"hello"));
        let second = AuthResponse::unsupported_version(Bytes::new());

        let mut buf = BytesMut::new();
        first.encode(&mut buf).unwrap();
        second.encode(&mut buf).unwrap();

        assert_eq!(AuthResponse::try_decode(&mut buf).unwrap(), Some(first));
        assert_eq!(AuthResponse::try_decode(&mut buf).unwrap(), Some(second));
        assert!(buf.is_empty());
    }

    #[test]
    fn rejects_oversized_padding_early() {
        let mut req_buf = BytesMut::from(&[PROTOCOL_VERSION, 0x02, 0x01][..]);
        let snapshot = req_buf.clone();
        assert_eq!(
            AuthRequest::try_decode(&mut req_buf),
            Err(WireError::PaddingTooLarge {
                len: 513,
                max: MAX_PADDING_LEN as usize
            })
        );
        assert_eq!(req_buf, snapshot);

        let mut resp_buf = BytesMut::from(&[PROTOCOL_VERSION, 0x00, 0x02, 0x01][..]);
        assert_eq!(
            AuthResponse::try_decode(&mut resp_buf),
            Err(WireError::PaddingTooLarge {
                len: 513,
                max: MAX_PADDING_LEN as usize
            })
        );

        let oversized_req = AuthRequest::new(Bytes::from(vec![0; 513]));
        let mut out = BytesMut::new();
        assert_eq!(
            oversized_req.encode(&mut out),
            Err(WireError::PaddingTooLarge {
                len: 513,
                max: MAX_PADDING_LEN as usize
            })
        );
    }

    #[test]
    fn rejects_invalid_version_and_status() {
        let mut buf = BytesMut::from(&[2u8][..]);
        assert_eq!(
            AuthRequest::try_decode(&mut buf),
            Err(WireError::UnsupportedVersion(2))
        );
        assert_eq!(&buf[..], &[2u8]);

        let mut resp_buf = BytesMut::from(&[PROTOCOL_VERSION, 0x99][..]);
        assert_eq!(
            AuthResponse::try_decode(&mut resp_buf),
            Err(WireError::InvalidEnumValue {
                kind: "AuthStatus",
                value: 0x99,
            })
        );
    }

    #[test]
    fn encode_matches_exact_wire_bytes() {
        let mut req_buf = BytesMut::new();
        AuthRequest::new(Bytes::from_static(b"abc"))
            .encode(&mut req_buf)
            .unwrap();
        assert_eq!(&req_buf[..], &[0x01, 0x00, 0x03, b'a', b'b', b'c']);

        let mut prefixed = BytesMut::from(&[0xfe][..]);
        AuthRequest::new(Bytes::from_static(b"a"))
            .encode(&mut prefixed)
            .unwrap();
        assert_eq!(&prefixed[..], &[0xfe, 0x01, 0x00, 0x01, b'a']);

        let mut dec_buf = BytesMut::from(&[0x01, 0x00, 0x02, b'o', b'k', 0x99][..]);
        assert_eq!(
            AuthRequest::try_decode(&mut dec_buf).unwrap(),
            Some(AuthRequest::new(Bytes::from_static(b"ok")))
        );
        assert_eq!(&dec_buf[..], &[0x99]);

        let mut resp_ok = BytesMut::new();
        AuthResponse::ok(Bytes::from_static(b"hi"))
            .encode(&mut resp_ok)
            .unwrap();
        assert_eq!(&resp_ok[..], &[0x01, 0x00, 0x00, 0x02, b'h', b'i']);

        let mut resp_unsupported = BytesMut::new();
        AuthResponse::unsupported_version(Bytes::new())
            .encode(&mut resp_unsupported)
            .unwrap();
        assert_eq!(&resp_unsupported[..], &[0x01, 0x01, 0x00, 0x00]);
    }
}
