pub mod h2;
pub mod h3;
pub mod tls;

use crate::wire::{
    AuthRequest, AuthResponse, AuthStatus, TcpConnectReq, TcpConnectResp, TcpConnectStatus,
    WireError, MAX_DOMAIN_LEN, MAX_PADDING_LEN,
};
use bytes::{Bytes, BytesMut};
use http::{header::CONTENT_TYPE, uri::Authority, Response, StatusCode};
use rustls::pki_types::ServerName;
use std::{
    future::Future,
    io,
    net::IpAddr,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(crate) const HANDSHAKE_READ_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);
pub(crate) const MAX_AUTH_REQ_BYTES: usize = 3 + MAX_PADDING_LEN as usize;
pub(crate) const MAX_AUTH_RESP_BYTES: usize = 4 + MAX_PADDING_LEN as usize;
pub(crate) const MAX_TCP_REQ_BYTES: usize =
    1 + 1 + MAX_DOMAIN_LEN + 2 + 2 + MAX_PADDING_LEN as usize;
pub(crate) const MAX_TCP_RESP_BYTES: usize = 3 + MAX_PADDING_LEN as usize;

pub(crate) fn server_name_str(server_name: &ServerName<'_>) -> Result<String, TransportError> {
    match server_name {
        ServerName::DnsName(dns) => Ok(dns.as_ref().to_owned()),
        ServerName::IpAddress(ip) => Ok(IpAddr::from(*ip).to_string()),
        _ => Err(TransportError::InvalidConfig("unsupported TLS server name")),
    }
}

pub(crate) fn authority_from_server_name(
    server_name: &ServerName<'_>,
) -> Result<Authority, TransportError> {
    let raw = match server_name {
        ServerName::IpAddress(ip) => match IpAddr::from(*ip) {
            IpAddr::V6(v6) => format!("[{v6}]"),
            IpAddr::V4(v4) => v4.to_string(),
        },
        other => server_name_str(other)?,
    };
    raw.parse()
        .map_err(|_| TransportError::InvalidConfig("invalid authority in TLS server name"))
}

pub(crate) fn encode_auth_req(max_padding: usize) -> Result<Bytes, TransportError> {
    let mut buf = BytesMut::new();
    AuthRequest::new(tls::random_padding(max_padding)).encode(&mut buf)?;
    Ok(buf.freeze())
}

pub(crate) fn decode_auth_resp(mut body: BytesMut) -> Result<(), TransportError> {
    let auth_resp = AuthResponse::try_decode(&mut body)?.ok_or(TransportError::AuthFailed)?;
    if !body.is_empty() {
        return Err(TransportError::AuthFailed);
    }
    match auth_resp.status {
        AuthStatus::Ok => Ok(()),
        AuthStatus::UnsupportedVersion => {
            Err(TransportError::UnsupportedVersion(auth_resp.version))
        }
    }
}

/// Default bounded capacity for IP packet queues (tail-drops when full).
pub const DEFAULT_PACKET_QUEUE_CAPACITY: usize = 128;

/// Default bounded frame capacity for per-stream proxy channels.
pub const DEFAULT_STREAM_CHANNEL_CAPACITY: usize = 32;

/// Default maximum random padding bytes added to protocol handshake frames.
pub const DEFAULT_HANDSHAKE_MAX_PADDING: usize = 64;

/// Body returned by [`decoy_response`] for unauthenticated or probe requests.
pub const DECOY_BODY: &[u8] = b"404 page not found\n";

/// Builds the uniform uninformative 404 decoy response shared across transports.
pub fn decoy_response() -> Response<Bytes> {
    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Bytes::from_static(DECOY_BODY))
        .expect("static 404 decoy response is always valid")
}

/// Errors produced by Dandelion transport implementations.
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("TLS error: {0}")]
    Tls(String),

    #[error("QUIC error: {0}")]
    Quic(String),

    #[error("HTTP error: {0}")]
    Http(String),

    #[error("unexpected HTTP status: {0}")]
    UnexpectedStatus(u16),

    #[error("wire protocol error: {0}")]
    Wire(#[from] WireError),

    #[error("authentication failed")]
    AuthFailed,

    #[error("unsupported protocol version negotiated: {0}")]
    UnsupportedVersion(u8),

    #[error("TCP proxy connection rejected with status {0:?}")]
    TcpConnectRejected(TcpConnectStatus),

    #[error("IP tunnel request rejected")]
    IpTunnelRejected,

    #[error("transport session is closed")]
    Closed,

    #[error("invalid transport config: {0}")]
    InvalidConfig(&'static str),
}

/// Error returned by [`PacketSender::try_send`].
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum PacketSendError {
    #[error("packet send queue is full (tail-dropped)")]
    Full,

    #[error("invalid IPv4 packet")]
    InvalidPacket,

    #[error("packet tunnel is closed")]
    Closed,
}

#[derive(Debug)]
enum PacketSenderInner {
    H2(h2::H2PacketSender),
    H3(h3::H3PacketSender),
}

/// Non-blocking single-producer sender for raw IPv4 packets over the tunnel.
#[derive(Debug)]
pub struct PacketSender(PacketSenderInner);

impl PacketSender {
    pub(crate) fn from_h2(inner: h2::H2PacketSender) -> Self {
        Self(PacketSenderInner::H2(inner))
    }

    pub(crate) fn from_h3(inner: h3::H3PacketSender) -> Self {
        Self(PacketSenderInner::H3(inner))
    }

    /// Validates and sends/enqueues a raw IPv4 packet without blocking.
    pub fn try_send(&mut self, packet: Bytes) -> Result<(), PacketSendError> {
        match &mut self.0 {
            PacketSenderInner::H2(s) => s.try_send(packet),
            PacketSenderInner::H3(s) => s.try_send(packet),
        }
    }

    /// Total number of packets tail-dropped because the send queue or datagram window was unavailable.
    pub fn dropped_count(&self) -> u64 {
        match &self.0 {
            PacketSenderInner::H2(s) => s.dropped_count(),
            PacketSenderInner::H3(s) => s.dropped_count(),
        }
    }

    /// Returns `true` if the underlying tunnel receiver or connection has closed.
    pub fn is_closed(&self) -> bool {
        match &self.0 {
            PacketSenderInner::H2(s) => s.is_closed(),
            PacketSenderInner::H3(s) => s.is_closed(),
        }
    }
}

#[derive(Debug)]
enum PacketReceiverInner {
    H2(h2::H2PacketReceiver),
    H3(h3::H3PacketReceiver),
}

/// Single-consumer receiver for raw IPv4 packets arriving from the peer.
#[derive(Debug)]
pub struct PacketReceiver(PacketReceiverInner);

impl PacketReceiver {
    pub(crate) fn from_h2(inner: h2::H2PacketReceiver) -> Self {
        Self(PacketReceiverInner::H2(inner))
    }

    pub(crate) fn from_h3(inner: h3::H3PacketReceiver) -> Self {
        Self(PacketReceiverInner::H3(inner))
    }

    /// Receives the next IPv4 packet, or `None` once the tunnel closes.
    pub async fn recv(&mut self) -> Option<Bytes> {
        match &mut self.0 {
            PacketReceiverInner::H2(r) => r.recv().await,
            PacketReceiverInner::H3(r) => r.recv().await,
        }
    }
}

#[derive(Debug)]
enum ProxyStreamInner {
    H2(h2::H2ProxyStream),
    H3(h3::H3ProxyStream),
}

/// Bidirectional stream for a proxied TCP connection.
#[derive(Debug)]
pub struct ProxyStream(ProxyStreamInner);

impl ProxyStream {
    pub(crate) fn from_h2(inner: h2::H2ProxyStream) -> Self {
        Self(ProxyStreamInner::H2(inner))
    }

    pub(crate) fn from_h3(inner: h3::H3ProxyStream) -> Self {
        Self(ProxyStreamInner::H3(inner))
    }
}

impl AsyncRead for ProxyStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.0 {
            ProxyStreamInner::H2(s) => Pin::new(s).poll_read(cx, buf),
            ProxyStreamInner::H3(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ProxyStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.0 {
            ProxyStreamInner::H2(s) => Pin::new(s).poll_write(cx, buf),
            ProxyStreamInner::H3(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.0 {
            ProxyStreamInner::H2(s) => Pin::new(s).poll_flush(cx),
            ProxyStreamInner::H3(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.0 {
            ProxyStreamInner::H2(s) => Pin::new(s).poll_shutdown(cx),
            ProxyStreamInner::H3(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

enum PendingTcpStreamInner {
    H2(h2::H2PendingTcpStream),
    H3(h3::H3PendingTcpStream),
}

pub(crate) fn encode_tcp_resp(
    status: TcpConnectStatus,
    max_padding: usize,
) -> Result<Bytes, TransportError> {
    let mut buf = BytesMut::new();
    TcpConnectResp::new(status, tls::random_padding(max_padding)).encode(&mut buf)?;
    Ok(buf.freeze())
}

/// Server-side TCP proxy stream awaiting policy check and outbound dial before relaying bytes.
pub struct PendingTcpStream(PendingTcpStreamInner);

impl PendingTcpStream {
    pub(crate) fn from_h2(inner: h2::H2PendingTcpStream) -> Self {
        Self(PendingTcpStreamInner::H2(inner))
    }

    pub(crate) fn from_h3(inner: h3::H3PendingTcpStream) -> Self {
        Self(PendingTcpStreamInner::H3(inner))
    }

    /// Sends [`TcpConnectStatus::Ok`] to the client and promotes the stream to a [`ProxyStream`].
    pub async fn accept(self) -> Result<ProxyStream, TransportError> {
        match self.0 {
            PendingTcpStreamInner::H2(p) => Ok(ProxyStream::from_h2(p.accept().await?)),
            PendingTcpStreamInner::H3(p) => Ok(ProxyStream::from_h3(p.accept().await?)),
        }
    }

    /// Sends a rejection status to the client and closes the stream.
    pub async fn reject(self, status: TcpConnectStatus) -> Result<(), TransportError> {
        match self.0 {
            PendingTcpStreamInner::H2(p) => p.reject(status).await,
            PendingTcpStreamInner::H3(p) => p.reject(status).await,
        }
    }
}

/// Boxed `Send` future alias used by [`ServerHandler`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Transport-agnostic gateway handler invoked for authenticated TCP streams and IP tunnels.
pub trait ServerHandler: Send + Sync + 'static {
    /// Handles a validated TCP proxy request after reading [`TcpConnectReq`].
    fn handle_tcp(
        &self,
        user_id: String,
        req: TcpConnectReq,
        pending: PendingTcpStream,
    ) -> BoxFuture<'static, ()>;

    /// Handles an authenticated IPv4 packet tunnel session.
    fn handle_ip_tunnel(
        &self,
        user_id: String,
        tx: PacketSender,
        rx: PacketReceiver,
    ) -> BoxFuture<'static, ()>;
}

#[cfg(test)]
pub(crate) fn test_ipv4_packet(len: usize, tag: u8) -> Bytes {
    let mut pkt = vec![tag; len];
    pkt[0] = 0x45;
    let total = (len as u16).to_be_bytes();
    pkt[2] = total[0];
    pkt[3] = total[1];
    Bytes::from(pkt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoy_response_has_standard_404_format() {
        let resp = decoy_response();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            resp.headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("text/plain; charset=utf-8")
        );
        assert_eq!(resp.body().as_ref(), b"404 page not found\n");
    }
}
