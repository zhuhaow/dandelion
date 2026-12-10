pub mod auth;
mod codec;
pub mod datagram;
pub mod error;
pub mod ip_stream;
pub mod stream;
pub mod tcp;

pub use auth::{AuthRequest, AuthResponse, AuthStatus};
pub(crate) use codec::validate_ipv4_packet;
pub use datagram::{
    split_datagram, DatagramReassembler, EncodedDatagram, DEFAULT_REASSEMBLY_SLOTS,
    DEFAULT_REASSEMBLY_TIMEOUT,
};
pub use error::WireError;
pub use ip_stream::{encode_ip_frame, try_decode_ip_frame};
pub use stream::QuicStreamType;
pub use tcp::{TargetAddr, TcpConnectReq, TcpConnectResp, TcpConnectStatus};

/// Current Dandelion wire protocol version.
pub const PROTOCOL_VERSION: u8 = 1;

/// HTTP status code returned by the gateway on successful authentication.
pub const AUTH_SUCCESS_STATUS: u16 = 233;

/// Maximum random padding length attached to auth and TCP handshake frames.
pub const MAX_PADDING_LEN: u16 = 512;

/// Maximum length of a domain name target (RFC 1035).
pub const MAX_DOMAIN_LEN: usize = 253;

/// Minimum length of an IPv4 packet header.
pub const MIN_IPV4_PACKET_LEN: usize = 20;

/// Maximum length of an IPv4 packet accepted on `/ip` streams and datagram reassembly.
pub const MAX_IP_PACKET_LEN: usize = 4096;

/// Maximum fragment count for a single fragmented QUIC datagram.
pub const MAX_FRAG_COUNT: u8 = 8;

/// First-byte tag identifying a fragmented QUIC datagram (high nibble 0 cannot collide with IPv4/IPv6).
pub const FRAG_HEADER_TYPE: u8 = 0x01;

/// Fixed byte length of the datagram fragment header.
pub const FRAG_HEADER_LEN: usize = 5;

/// Minimum supported `max_datagram_size` for splitting QUIC datagrams.
pub const MIN_DATAGRAM_SIZE: usize = 64;
