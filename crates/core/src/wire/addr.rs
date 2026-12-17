use super::{WireError, MAX_DOMAIN_LEN};
use bytes::{BufMut, BytesMut};
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

pub(crate) const ADDR_TYPE_IPV4: u8 = 0x01;
pub(crate) const ADDR_TYPE_DOMAIN: u8 = 0x02;
pub(crate) const ADDR_TYPE_IPV6: u8 = 0x03;

/// Network target address shared across TCP connect requests and UDP messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAddr {
    Ipv4(Ipv4Addr),
    Domain(Arc<str>),
    Ipv6(Ipv6Addr),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TargetAddrRef<'a> {
    Ipv4(Ipv4Addr),
    Domain(&'a str),
    Ipv6(Ipv6Addr),
}

impl TargetAddrRef<'_> {
    pub(crate) fn to_owned(self) -> TargetAddr {
        match self {
            Self::Ipv4(ip) => TargetAddr::Ipv4(ip),
            Self::Domain(domain) => TargetAddr::Domain(domain.into()),
            Self::Ipv6(ip) => TargetAddr::Ipv6(ip),
        }
    }
}

pub(crate) fn validate_domain(domain: &str) -> Result<(), WireError> {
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

impl TargetAddr {
    /// Validates this address and returns its serialized wire length in bytes.
    pub fn encoded_len(&self) -> Result<usize, WireError> {
        match self {
            Self::Ipv4(_) => Ok(1 + 4),
            Self::Domain(domain) => {
                validate_domain(domain)?;
                Ok(1 + 1 + domain.len())
            }
            Self::Ipv6(_) => Ok(1 + 16),
        }
    }

    /// Writes `[addr_type][addr_bytes]` into `dst` assuming prior validation and capacity reservation.
    pub(crate) fn write_raw(&self, dst: &mut BytesMut) {
        match self {
            Self::Ipv4(ip) => {
                dst.put_u8(ADDR_TYPE_IPV4);
                dst.put_slice(&ip.octets());
            }
            Self::Domain(domain) => {
                dst.put_u8(ADDR_TYPE_DOMAIN);
                dst.put_u8(domain.len() as u8);
                dst.put_slice(domain.as_bytes());
            }
            Self::Ipv6(ip) => {
                dst.put_u8(ADDR_TYPE_IPV6);
                dst.put_slice(&ip.octets());
            }
        }
    }

    /// Encodes this address into `dst` after validating all fields.
    pub fn encode(&self, dst: &mut BytesMut) -> Result<(), WireError> {
        let len = self.encoded_len()?;
        dst.reserve(len);
        self.write_raw(dst);
        Ok(())
    }
}

/// Incrementally peeks a [`TargetAddr`] starting at `offset` without mutating `src`.
///
/// Returns `Ok(Some((addr, next_offset)))` once the complete address is present, or `Ok(None)`
/// if more bytes are needed. Rejects invalid address tags or malformed domain lengths early.
pub(crate) fn peek_target_addr(
    src: &[u8],
    offset: usize,
) -> Result<Option<(TargetAddrRef<'_>, usize)>, WireError> {
    if offset >= src.len() {
        return Ok(None);
    }

    let mut pos = offset + 1;
    match src[offset] {
        ADDR_TYPE_IPV4 => {
            if src.len() - pos < 4 {
                return Ok(None);
            }
            let octets: [u8; 4] = src[pos..pos + 4].try_into().expect("slice length is 4");
            Ok(Some((TargetAddrRef::Ipv4(Ipv4Addr::from(octets)), pos + 4)))
        }
        ADDR_TYPE_DOMAIN => {
            if src.len() - pos < 1 {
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
            if src.len() - pos < domain_len {
                return Ok(None);
            }
            let domain = std::str::from_utf8(&src[pos..pos + domain_len])
                .map_err(|_| WireError::InvalidDomain("domain is not valid UTF-8"))?;
            validate_domain(domain)?;
            Ok(Some((TargetAddrRef::Domain(domain), pos + domain_len)))
        }
        ADDR_TYPE_IPV6 => {
            if src.len() - pos < 16 {
                return Ok(None);
            }
            let octets: [u8; 16] = src[pos..pos + 16].try_into().expect("slice length is 16");
            Ok(Some((
                TargetAddrRef::Ipv6(Ipv6Addr::from(octets)),
                pos + 16,
            )))
        }
        other => Err(WireError::InvalidEnumValue {
            kind: "TargetAddrType",
            value: other,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_and_peeks_all_address_variants() {
        let addrs = [
            TargetAddr::Ipv4(Ipv4Addr::new(8, 8, 4, 4)),
            TargetAddr::Domain("sub.example.com".into()),
            TargetAddr::Ipv6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
        ];

        for addr in addrs {
            let mut buf = BytesMut::from(&[0xaa, 0xbb][..]);
            addr.encode(&mut buf).unwrap();
            let encoded_len = addr.encoded_len().unwrap();
            assert_eq!(buf.len(), 2 + encoded_len);
            buf.put_slice(&[0xde, 0xad]);

            for end in 2..2 + encoded_len {
                assert_eq!(peek_target_addr(&buf[..end], 2).unwrap(), None);
            }
            let (decoded_ref, next_pos) = peek_target_addr(&buf, 2).unwrap().unwrap();
            assert_eq!(next_pos, 2 + encoded_len);
            assert_eq!(decoded_ref.to_owned(), addr);
        }
    }

    #[test]
    fn rejects_invalid_addresses_without_mutating_dst() {
        let mut out = BytesMut::from(&[0x55][..]);
        assert!(matches!(
            TargetAddr::Domain("".into()).encode(&mut out),
            Err(WireError::InvalidDomain(_))
        ));
        assert!(matches!(
            TargetAddr::Domain("x".repeat(MAX_DOMAIN_LEN + 1).into()).encode(&mut out),
            Err(WireError::InvalidDomain(_))
        ));
        assert!(matches!(
            TargetAddr::Domain("bad host".into()).encode(&mut out),
            Err(WireError::InvalidDomain(_))
        ));
        assert_eq!(&out[..], &[0x55]);

        assert_eq!(
            peek_target_addr(&[0x04, 1, 2], 0),
            Err(WireError::InvalidEnumValue {
                kind: "TargetAddrType",
                value: 0x04,
            })
        );
        assert!(matches!(
            peek_target_addr(&[ADDR_TYPE_DOMAIN, 0], 0),
            Err(WireError::InvalidDomain(_))
        ));
        assert!(matches!(
            peek_target_addr(&[ADDR_TYPE_DOMAIN, 254], 0),
            Err(WireError::InvalidDomain(_))
        ));
        assert!(matches!(
            peek_target_addr(&[ADDR_TYPE_DOMAIN, 2, 0xff, 0xfe], 0),
            Err(WireError::InvalidDomain(_))
        ));
        assert!(matches!(
            peek_target_addr(&[ADDR_TYPE_DOMAIN, 3, b'a', b'\n', b'b'], 0),
            Err(WireError::InvalidDomain(_))
        ));
        assert_eq!(peek_target_addr(&[ADDR_TYPE_IPV4, 1, 2, 3], 0), Ok(None));
    }
}
