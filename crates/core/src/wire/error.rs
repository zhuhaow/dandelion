use thiserror::Error;

/// Errors produced when encoding, decoding, or reassembling Dandelion wire frames.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WireError {
    #[error("invalid {kind} value: 0x{value:02x}")]
    InvalidEnumValue { kind: &'static str, value: u8 },

    #[error("padding length {len} exceeds maximum {max}")]
    PaddingTooLarge { len: usize, max: usize },

    #[error("invalid domain: {0}")]
    InvalidDomain(&'static str),

    #[error("port must be non-zero")]
    InvalidPort,

    #[error("UDP payload length {len} exceeds maximum {max}")]
    UdpPayloadTooLarge { len: usize, max: usize },

    #[error("UDP frame length {len} outside valid range [{min}, {max}]")]
    InvalidUdpFrameLength { len: usize, min: usize, max: usize },

    #[error("truncated UDP message")]
    TruncatedUdpMessage,

    #[error("datagram size limit {limit} is too small")]
    DatagramLimitTooSmall { limit: usize },

    #[error("UDP message of {len} bytes requires {frags} fragments, exceeding max {max_frags}")]
    TooManyFragments {
        len: usize,
        frags: usize,
        max_frags: u8,
    },

    #[error("invalid datagram fragment: {0}")]
    InvalidFragment(&'static str),

    #[error("unsupported datagram header byte: 0x{0:02x}")]
    UnsupportedDatagramType(u8),

    #[error("datagram cannot be empty")]
    EmptyDatagram,
}
