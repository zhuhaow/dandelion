use super::{
    codec::{consume_with_padding, peek_padding, validate_padding_len, write_padding},
    WireError, MAX_DOMAIN_LEN,
};
use bytes::{BufMut, Bytes, BytesMut};
use std::net::{Ipv4Addr, Ipv6Addr};

const ADDR_TYPE_IPV4: u8 = 0x01;
const ADDR_TYPE_DOMAIN: u8 = 0x02;
const ADDR_TYPE_IPV6: u8 = 0x03;

/// Target address inside [`TcpConnectReq`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAddr {
    Ipv4(Ipv4Addr),
    Domain(String),
    Ipv6(Ipv6Addr),
}

fn validate_domain(domain: &str) -> Result<(), WireError> {
    if domain.is_empty() {
        return Err(WireError::InvalidDomain("domain must not be empty"));
    }
    if domain.len() > MAX_DOMAIN_LEN {
        return Err(WireError::InvalidDomain("domain exceeds 253 bytes"));
    }
    if domain.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(WireError::InvalidDomain(
            "domain contains whitespace or control characters",
        ));
    }
    Ok(())
}

/// Client request header sent at the start of a TCP proxy stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpConnectReq {
    pub addr: TargetAddr,
    pub port: u16,
    pub padding: Bytes,
}

impl TcpConnectReq {
    /// Creates a new `TcpConnectReq` with the given destination and padding.
    pub fn new(addr: TargetAddr, port: u16, padding: Bytes) -> Self {
        Self {
            addr,
            port,
            padding,
        }
    }

    /// Encodes the request into `dst` after validating all fields.
    pub fn encode(&self, dst: &mut BytesMut) -> Result<(), WireError> {
        if self.port == 0 {
            return Err(WireError::InvalidPort);
        }
        let addr_wire_len = match &self.addr {
            TargetAddr::Ipv4(_) => 1 + 4,
            TargetAddr::Domain(domain) => {
                validate_domain(domain)?;
                1 + 1 + domain.len()
            }
            TargetAddr::Ipv6(_) => 1 + 16,
        };
        validate_padding_len(self.padding.len())?;

        dst.reserve(addr_wire_len + 4 + self.padding.len());
        match &self.addr {
            TargetAddr::Ipv4(ip) => {
                dst.put_u8(ADDR_TYPE_IPV4);
                dst.put_slice(&ip.octets());
            }
            TargetAddr::Domain(domain) => {
                dst.put_u8(ADDR_TYPE_DOMAIN);
                dst.put_u8(domain.len() as u8);
                dst.put_slice(domain.as_bytes());
            }
            TargetAddr::Ipv6(ip) => {
                dst.put_u8(ADDR_TYPE_IPV6);
                dst.put_slice(&ip.octets());
            }
        }
        dst.put_u16(self.port);
        write_padding(&self.padding, dst);
        Ok(())
    }

    /// Incrementally decodes a `TcpConnectReq` without mutating `src` on incomplete or invalid input.
    pub fn try_decode(src: &mut BytesMut) -> Result<Option<Self>, WireError> {
        if src.is_empty() {
            return Ok(None);
        }

        let mut pos = 1;
        enum DecodedAddr<'a> {
            Ipv4(Ipv4Addr),
            Domain(&'a str),
            Ipv6(Ipv6Addr),
        }

        let decoded_addr = match src[0] {
            ADDR_TYPE_IPV4 => {
                if src.len() < pos + 4 {
                    return Ok(None);
                }
                let octets: [u8; 4] = src[pos..pos + 4].try_into().expect("slice length is 4");
                pos += 4;
                DecodedAddr::Ipv4(Ipv4Addr::from(octets))
            }
            ADDR_TYPE_DOMAIN => {
                if src.len() < pos + 1 {
                    return Ok(None);
                }
                let domain_len = src[pos] as usize;
                if domain_len == 0 {
                    return Err(WireError::InvalidDomain("domain must not be empty"));
                }
                if domain_len > MAX_DOMAIN_LEN {
                    return Err(WireError::InvalidDomain("domain exceeds 253 bytes"));
                }
                pos += 1;
                if src.len() < pos + domain_len {
                    return Ok(None);
                }
                let domain = std::str::from_utf8(&src[pos..pos + domain_len])
                    .map_err(|_| WireError::InvalidDomain("domain is not valid UTF-8"))?;
                validate_domain(domain)?;
                pos += domain_len;
                DecodedAddr::Domain(domain)
            }
            ADDR_TYPE_IPV6 => {
                if src.len() < pos + 16 {
                    return Ok(None);
                }
                let octets: [u8; 16] = src[pos..pos + 16].try_into().expect("slice length is 16");
                pos += 16;
                DecodedAddr::Ipv6(Ipv6Addr::from(octets))
            }
            other => {
                return Err(WireError::InvalidEnumValue {
                    kind: "TargetAddrType",
                    value: other,
                });
            }
        };

        if src.len() < pos + 2 {
            return Ok(None);
        }
        let port = u16::from_be_bytes([src[pos], src[pos + 1]]);
        if port == 0 {
            return Err(WireError::InvalidPort);
        }
        pos += 2;

        let Some((pad_start, pad_len)) = peek_padding(src, pos)? else {
            return Ok(None);
        };

        let addr = match decoded_addr {
            DecodedAddr::Ipv4(ip) => TargetAddr::Ipv4(ip),
            DecodedAddr::Domain(domain) => TargetAddr::Domain(domain.to_owned()),
            DecodedAddr::Ipv6(ip) => TargetAddr::Ipv6(ip),
        };
        let padding = consume_with_padding(src, pad_start, pad_len);
        Ok(Some(Self {
            addr,
            port,
            padding,
        }))
    }
}

/// Dial result status sent in [`TcpConnectResp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TcpConnectStatus {
    Ok = 0x00,
    DialFailed = 0x01,
    PolicyBlocked = 0x02,
    InvalidRequest = 0x03,
    Timeout = 0x04,
    UnsupportedAddress = 0x05,
}

impl TryFrom<u8> for TcpConnectStatus {
    type Error = WireError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x00 => Ok(Self::Ok),
            0x01 => Ok(Self::DialFailed),
            0x02 => Ok(Self::PolicyBlocked),
            0x03 => Ok(Self::InvalidRequest),
            0x04 => Ok(Self::Timeout),
            0x05 => Ok(Self::UnsupportedAddress),
            other => Err(WireError::InvalidEnumValue {
                kind: "TcpConnectStatus",
                value: other,
            }),
        }
    }
}

/// Gateway response header sent on a TCP proxy stream before raw data relay begins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpConnectResp {
    pub status: TcpConnectStatus,
    pub padding: Bytes,
}

impl TcpConnectResp {
    /// Creates a new `TcpConnectResp`.
    pub fn new(status: TcpConnectStatus, padding: Bytes) -> Self {
        Self { status, padding }
    }

    /// Creates an `Ok` response with the given padding.
    pub fn ok(padding: Bytes) -> Self {
        Self::new(TcpConnectStatus::Ok, padding)
    }

    /// Encodes the response into `dst`.
    pub fn encode(&self, dst: &mut BytesMut) -> Result<(), WireError> {
        validate_padding_len(self.padding.len())?;
        dst.reserve(3 + self.padding.len());
        dst.put_u8(self.status as u8);
        write_padding(&self.padding, dst);
        Ok(())
    }

    /// Incrementally decodes a `TcpConnectResp` without mutating `src` on incomplete or invalid input.
    pub fn try_decode(src: &mut BytesMut) -> Result<Option<Self>, WireError> {
        if src.is_empty() {
            return Ok(None);
        }
        let status = TcpConnectStatus::try_from(src[0])?;
        let Some((pad_start, pad_len)) = peek_padding(src, 1)? else {
            return Ok(None);
        };
        let padding = consume_with_padding(src, pad_start, pad_len);
        Ok(Some(Self { status, padding }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::MAX_PADDING_LEN;

    #[test]
    fn encode_matches_exact_wire_bytes() {
        let mut buf = BytesMut::new();
        TcpConnectReq::new(
            TargetAddr::Ipv4(Ipv4Addr::new(1, 2, 3, 4)),
            443,
            Bytes::new(),
        )
        .encode(&mut buf)
        .unwrap();
        assert_eq!(&buf[..], &[0x01, 1, 2, 3, 4, 0x01, 0xbb, 0x00, 0x00]);

        buf.clear();
        TcpConnectReq::new(
            TargetAddr::Domain("a.io".to_owned()),
            8443,
            Bytes::from_static(b"xy"),
        )
        .encode(&mut buf)
        .unwrap();
        assert_eq!(
            &buf[..],
            &[0x02, 4, b'a', b'.', b'i', b'o', 0x20, 0xfb, 0x00, 0x02, b'x', b'y']
        );

        buf.clear();
        TcpConnectReq::new(TargetAddr::Ipv6(Ipv6Addr::LOCALHOST), 80, Bytes::new())
            .encode(&mut buf)
            .unwrap();
        assert_eq!(
            &buf[..],
            &[0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x00, 0x50, 0x00, 0x00]
        );

        buf.clear();
        TcpConnectResp::new(TcpConnectStatus::PolicyBlocked, Bytes::from_static(b"z"))
            .encode(&mut buf)
            .unwrap();
        assert_eq!(&buf[..], &[0x02, 0x00, 0x01, b'z']);
    }

    #[test]
    fn tcp_connect_req_roundtrip_and_preserves_trailing_payload() {
        let requests = [
            TcpConnectReq::new(
                TargetAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1)),
                443,
                Bytes::new(),
            ),
            TcpConnectReq::new(
                TargetAddr::Domain("example.com".to_owned()),
                8443,
                Bytes::from_static(b"pad"),
            ),
            TcpConnectReq::new(
                TargetAddr::Ipv6(Ipv6Addr::LOCALHOST),
                80,
                Bytes::from_static(b"v6pad"),
            ),
        ];

        for req in requests {
            let mut encoded = BytesMut::new();
            req.encode(&mut encoded).unwrap();
            encoded.put_slice(b"GET / HTTP/1.1\r\n");

            let mut stream = BytesMut::new();
            let header_end = encoded.len() - b"GET / HTTP/1.1\r\n".len();
            for &b in &encoded[..header_end - 1] {
                stream.put_u8(b);
                assert_eq!(TcpConnectReq::try_decode(&mut stream).unwrap(), None);
            }
            stream.put_slice(&encoded[header_end - 1..]);

            assert_eq!(TcpConnectReq::try_decode(&mut stream).unwrap(), Some(req));
            assert_eq!(&stream[..], b"GET / HTTP/1.1\r\n");
        }
    }

    #[test]
    fn tcp_connect_resp_all_statuses_and_trailing_payload() {
        let statuses = [
            TcpConnectStatus::Ok,
            TcpConnectStatus::DialFailed,
            TcpConnectStatus::PolicyBlocked,
            TcpConnectStatus::InvalidRequest,
            TcpConnectStatus::Timeout,
            TcpConnectStatus::UnsupportedAddress,
        ];

        for status in statuses {
            let resp = TcpConnectResp::new(status, Bytes::from_static(b"xyz"));
            let mut buf = BytesMut::new();
            resp.encode(&mut buf).unwrap();
            buf.put_slice(b"HTTP/1.1 200 OK\r\n");

            assert_eq!(TcpConnectResp::try_decode(&mut buf).unwrap(), Some(resp));
            assert_eq!(&buf[..], b"HTTP/1.1 200 OK\r\n");
        }
    }

    #[test]
    fn rejects_invalid_tcp_requests_without_consuming_input() {
        let bad_port = TcpConnectReq::new(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST), 0, Bytes::new());
        let mut out = BytesMut::new();
        assert_eq!(bad_port.encode(&mut out), Err(WireError::InvalidPort));

        let empty_domain = TcpConnectReq::new(TargetAddr::Domain(String::new()), 80, Bytes::new());
        assert!(matches!(
            empty_domain.encode(&mut out),
            Err(WireError::InvalidDomain(_))
        ));

        let oversized_domain =
            TcpConnectReq::new(TargetAddr::Domain("a".repeat(254)), 80, Bytes::new());
        assert!(matches!(
            oversized_domain.encode(&mut out),
            Err(WireError::InvalidDomain(_))
        ));

        let bad_char_domain = TcpConnectReq::new(
            TargetAddr::Domain("bad host.com".to_owned()),
            80,
            Bytes::new(),
        );
        assert!(matches!(
            bad_char_domain.encode(&mut out),
            Err(WireError::InvalidDomain(_))
        ));

        let mut bad_type = BytesMut::from(&[0x99][..]);
        assert_eq!(
            TcpConnectReq::try_decode(&mut bad_type),
            Err(WireError::InvalidEnumValue {
                kind: "TargetAddrType",
                value: 0x99,
            })
        );
        assert_eq!(&bad_type[..], &[0x99]);

        let mut early_bad_domain_len = BytesMut::from(&[ADDR_TYPE_DOMAIN, 254][..]);
        assert!(matches!(
            TcpConnectReq::try_decode(&mut early_bad_domain_len),
            Err(WireError::InvalidDomain(_))
        ));
        assert_eq!(&early_bad_domain_len[..], &[ADDR_TYPE_DOMAIN, 254]);

        let mut non_utf8 = BytesMut::from(&[ADDR_TYPE_DOMAIN, 2, 0xff, 0xfe][..]);
        assert!(matches!(
            TcpConnectReq::try_decode(&mut non_utf8),
            Err(WireError::InvalidDomain(_))
        ));

        let mut zero_port_wire = BytesMut::from(&[ADDR_TYPE_IPV4, 1, 2, 3, 4, 0, 0][..]);
        assert_eq!(
            TcpConnectReq::try_decode(&mut zero_port_wire),
            Err(WireError::InvalidPort)
        );

        let mut early_bad_padding =
            BytesMut::from(&[ADDR_TYPE_IPV4, 1, 2, 3, 4, 0, 80, 0x02, 0x01][..]);
        assert_eq!(
            TcpConnectReq::try_decode(&mut early_bad_padding),
            Err(WireError::PaddingTooLarge {
                len: 513,
                max: MAX_PADDING_LEN as usize,
            })
        );

        let mut bad_resp_status = BytesMut::from(&[0xfe][..]);
        assert_eq!(
            TcpConnectResp::try_decode(&mut bad_resp_status),
            Err(WireError::InvalidEnumValue {
                kind: "TcpConnectStatus",
                value: 0xfe,
            })
        );
    }
}
