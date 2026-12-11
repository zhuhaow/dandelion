pub mod addr;
mod codec;
pub mod datagram;
pub mod error;
pub mod stream;
pub mod tcp;
pub mod udp;

pub use addr::TargetAddr;
pub use datagram::{
    encode_datagram, DatagramReassembler, EncodedDatagram, DEFAULT_REASSEMBLY_SLOTS,
    DEFAULT_REASSEMBLY_TIMEOUT,
};
pub use error::WireError;
pub use stream::QuicStreamType;
pub use tcp::{TcpConnectReq, TcpConnectResp, TcpConnectStatus};
pub use udp::{encode_udp_frame, try_decode_udp_frame, UdpMessage};

/// Maximum random padding length attached to auth bodies and TCP handshake frames.
pub const MAX_PADDING_LEN: u16 = 512;

/// Maximum length of a domain name target (RFC 1035).
pub const MAX_DOMAIN_LEN: usize = 253;

/// Maximum raw payload length carried by a single L4 UDP message.
pub const MAX_UDP_PAYLOAD_LEN: usize = 4096;

/// Minimum encoded byte length of a [`UdpMessage`] (`session_id(4) + 1B domain addr(3) + port(2)`).
pub const MIN_UDP_HEADER_LEN: usize = 4 + 1 + 1 + 1 + 2;

/// Maximum encoded header length of a [`UdpMessage`] (`session_id(4) + max domain addr(255) + port(2)`).
pub const MAX_UDP_HEADER_LEN: usize = 4 + 1 + 1 + MAX_DOMAIN_LEN + 2;

/// Maximum encoded byte length of a single [`UdpMessage`].
pub const MAX_UDP_MESSAGE_BYTES: usize = MAX_UDP_HEADER_LEN + MAX_UDP_PAYLOAD_LEN;

/// First-byte tag identifying an unfragmented QUIC UDP proxy datagram.
pub const DATAGRAM_TYPE_SINGLE: u8 = 0x00;

/// First-byte tag identifying a fragmented QUIC UDP proxy datagram.
pub const DATAGRAM_TYPE_FRAGMENT: u8 = 0x01;

/// Fixed byte length of the unfragmented datagram header.
pub const SINGLE_DATAGRAM_HEADER_LEN: usize = 1;

/// Fixed byte length of the fragmented datagram header.
pub const FRAG_HEADER_LEN: usize = 5;

/// Maximum fragment count for a single fragmented QUIC datagram.
pub const MAX_FRAG_COUNT: u8 = 8;

/// Minimum supported `max_datagram_size` for splitting QUIC datagrams.
pub const MIN_DATAGRAM_SIZE: usize = 64;
