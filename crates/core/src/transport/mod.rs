pub mod h2;
pub mod h3;
pub mod tls;

use crate::wire::{
    TcpConnectReq, TcpConnectResp, TcpConnectStatus, UdpMessage, WireError, MAX_DOMAIN_LEN,
    MAX_PADDING_LEN,
};
use bytes::{Buf, Bytes, BytesMut};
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
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

pub(crate) const HANDSHAKE_READ_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);
// Per connection. H2 uses one stream for UDP, while QUIC uses datagrams.
const MAX_CONCURRENT_STREAMS: u32 = 1024;
pub(crate) const MAX_AUTH_PADDING_BYTES: usize = MAX_PADDING_LEN as usize;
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

pub(crate) fn tcp_connect_rejection_io_error(status: TcpConnectStatus) -> io::Error {
    let kind = match status {
        TcpConnectStatus::Ok => io::ErrorKind::Other,
        TcpConnectStatus::DialFailed => io::ErrorKind::ConnectionRefused,
        TcpConnectStatus::PolicyBlocked => io::ErrorKind::PermissionDenied,
        TcpConnectStatus::InvalidRequest => io::ErrorKind::InvalidInput,
        TcpConnectStatus::Timeout => io::ErrorKind::TimedOut,
        TcpConnectStatus::UnsupportedAddress => io::ErrorKind::AddrNotAvailable,
    };
    io::Error::new(kind, TransportError::TcpConnectRejected(status))
}

fn try_decode_client_connect_resp(handshake_buf: &mut BytesMut) -> io::Result<Option<Bytes>> {
    match TcpConnectResp::try_decode(handshake_buf) {
        Ok(Some(resp)) if resp.status == TcpConnectStatus::Ok => {
            Ok(Some(std::mem::take(handshake_buf).freeze()))
        }
        Ok(Some(resp)) => Err(tcp_connect_rejection_io_error(resp.status)),
        Ok(None) if handshake_buf.len() >= MAX_TCP_RESP_BYTES => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TCP connect response exceeds maximum length",
        )),
        Ok(None) => Ok(None),
        Err(err) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            TransportError::Wire(err),
        )),
    }
}

/// Default bounded capacity for UDP message queues (tail-drops when full).
pub const DEFAULT_UDP_QUEUE_CAPACITY: usize = 128;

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

    #[error("TCP proxy connection rejected with status {0:?}")]
    TcpConnectRejected(TcpConnectStatus),

    #[error("UDP proxy request rejected")]
    UdpProxyRejected,

    #[error("transport session is closed")]
    Closed,

    #[error("invalid transport config: {0}")]
    InvalidConfig(&'static str),
}

/// Error returned by [`UdpSender::try_send`].
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum UdpSendError {
    #[error("UDP send queue is full (tail-dropped)")]
    Full,

    #[error("UDP message exceeds current transport datagram size limit")]
    TooLarge,

    #[error("invalid UDP message")]
    InvalidMessage,

    #[error("UDP proxy channel is closed")]
    Closed,
}

#[derive(Debug)]
enum UdpSenderInner {
    H2(h2::H2UdpSender),
    H3(h3::H3UdpSender),
}

/// Non-blocking single-producer sender for L4 UDP messages over the proxy session.
#[derive(Debug)]
pub struct UdpSender(UdpSenderInner);

impl UdpSender {
    pub(crate) fn from_h2(inner: h2::H2UdpSender) -> Self {
        Self(UdpSenderInner::H2(inner))
    }

    pub(crate) fn from_h3(inner: h3::H3UdpSender) -> Self {
        Self(UdpSenderInner::H3(inner))
    }

    /// Validates and sends/enqueues a [`UdpMessage`] without blocking.
    pub fn try_send(&mut self, msg: UdpMessage) -> Result<(), UdpSendError> {
        match &mut self.0 {
            UdpSenderInner::H2(s) => s.try_send(msg),
            UdpSenderInner::H3(s) => s.try_send(msg),
        }
    }

    /// Total number of messages tail-dropped because the send queue or datagram window was unavailable.
    pub fn dropped_count(&self) -> u64 {
        match &self.0 {
            UdpSenderInner::H2(s) => s.dropped_count(),
            UdpSenderInner::H3(s) => s.dropped_count(),
        }
    }

    /// Returns `true` if the underlying UDP receiver or connection has closed.
    pub fn is_closed(&self) -> bool {
        match &self.0 {
            UdpSenderInner::H2(s) => s.is_closed(),
            UdpSenderInner::H3(s) => s.is_closed(),
        }
    }
}

#[derive(Debug)]
enum UdpReceiverInner {
    H2(h2::H2UdpReceiver),
    H3(h3::H3UdpReceiver),
}

/// Single-consumer receiver for L4 UDP messages arriving from the peer.
#[derive(Debug)]
pub struct UdpReceiver(UdpReceiverInner);

impl UdpReceiver {
    pub(crate) fn from_h2(inner: h2::H2UdpReceiver) -> Self {
        Self(UdpReceiverInner::H2(inner))
    }

    pub(crate) fn from_h3(inner: h3::H3UdpReceiver) -> Self {
        Self(UdpReceiverInner::H3(inner))
    }

    /// Receives the next [`UdpMessage`], or `None` once the UDP channel closes.
    pub async fn recv(&mut self) -> Option<UdpMessage> {
        match &mut self.0 {
            UdpReceiverInner::H2(r) => r.recv().await,
            UdpReceiverInner::H3(r) => r.recv().await,
        }
    }
}

#[derive(Debug)]
enum ProxyStreamInner {
    H2(h2::H2ProxyStream),
    H3(h3::H3ProxyStream),
}

impl ProxyStreamInner {
    fn close_write(&mut self) {
        match self {
            Self::H2(s) => s.close_write(),
            Self::H3(s) => s.close_write(),
        }
    }
}

impl AsyncRead for ProxyStreamInner {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::H2(s) => Pin::new(s).poll_read(cx, buf),
            Self::H3(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ProxyStreamInner {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::H2(s) => Pin::new(s).poll_write(cx, buf),
            Self::H3(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::H2(s) => Pin::new(s).poll_flush(cx),
            Self::H3(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::H2(s) => Pin::new(s).poll_shutdown(cx),
            Self::H3(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

#[derive(Debug)]
enum ReadHandshake {
    Pending(BytesMut),
    Ready(Bytes),
    Failed,
}

fn poll_handshake_read<S: AsyncRead + Unpin>(
    stream: &mut S,
    state: &mut ReadHandshake,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
) -> Poll<io::Result<()>> {
    if buf.remaining() == 0 {
        return Poll::Ready(Ok(()));
    }

    std::task::ready!(poll_handshake(stream, state, cx))?;
    if let ReadHandshake::Ready(buffered) = state {
        if !buffered.is_empty() {
            let to_copy = buffered.len().min(buf.remaining());
            buf.put_slice(&buffered[..to_copy]);
            buffered.advance(to_copy);
            return Poll::Ready(Ok(()));
        }
    }
    Pin::new(stream).poll_read(cx, buf)
}

fn poll_handshake<S: AsyncRead + Unpin>(
    stream: &mut S,
    state: &mut ReadHandshake,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    loop {
        match state {
            ReadHandshake::Failed => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "TCP proxy handshake failed",
                )));
            }
            ReadHandshake::Ready(_) => return Poll::Ready(Ok(())),
            ReadHandshake::Pending(handshake_buf) => {
                match try_decode_client_connect_resp(handshake_buf) {
                    Ok(Some(trailing)) => {
                        *state = ReadHandshake::Ready(trailing);
                        continue;
                    }
                    Ok(None) => {}
                    Err(err) => {
                        *state = ReadHandshake::Failed;
                        return Poll::Ready(Err(err));
                    }
                }

                let mut tmp = [0u8; MAX_TCP_RESP_BYTES];
                let mut tmp_buf = ReadBuf::new(&mut tmp);
                match Pin::new(&mut *stream).poll_read(cx, &mut tmp_buf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => {
                        *state = ReadHandshake::Failed;
                        return Poll::Ready(Err(err));
                    }
                    Poll::Ready(Ok(())) => {
                        let filled = tmp_buf.filled();
                        if filled.is_empty() {
                            *state = ReadHandshake::Failed;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                TransportError::Closed,
                            )));
                        }
                        handshake_buf.extend_from_slice(filled);
                    }
                }
            }
        }
    }
}

/// Bidirectional stream for a proxied TCP connection.
#[derive(Debug)]
pub struct ProxyStream {
    inner: ProxyStreamInner,
    read_state: ReadHandshake,
}

impl ProxyStream {
    /// Wait for the gateway's dial result without consuming application data.
    /// Explicit proxies need this before acknowledging CONNECT. Other callers
    /// can still write immediately and let the first read check the result.
    pub async fn wait_connected(&mut self) -> io::Result<()> {
        let pending = matches!(self.read_state, ReadHandshake::Pending(_));
        let result =
            std::future::poll_fn(|cx| poll_handshake(&mut self.inner, &mut self.read_state, cx))
                .await;
        if pending && result.is_err() {
            self.inner.close_write();
        }
        result
    }

    pub(crate) fn new_client_h2(inner: h2::H2ProxyStream) -> Self {
        Self {
            inner: ProxyStreamInner::H2(inner),
            read_state: ReadHandshake::Pending(BytesMut::new()),
        }
    }

    pub(crate) fn new_client_h3(inner: h3::H3ProxyStream) -> Self {
        Self {
            inner: ProxyStreamInner::H3(inner),
            read_state: ReadHandshake::Pending(BytesMut::new()),
        }
    }

    pub(crate) fn new_server_h2(inner: h2::H2ProxyStream, initial_read: Bytes) -> Self {
        Self {
            inner: ProxyStreamInner::H2(inner),
            read_state: ReadHandshake::Ready(initial_read),
        }
    }

    pub(crate) fn new_server_h3(inner: h3::H3ProxyStream, initial_read: Bytes) -> Self {
        Self {
            inner: ProxyStreamInner::H3(inner),
            read_state: ReadHandshake::Ready(initial_read),
        }
    }
}

impl AsyncRead for ProxyStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let was_pending = matches!(this.read_state, ReadHandshake::Pending(_));
        let res = poll_handshake_read(&mut this.inner, &mut this.read_state, cx, buf);
        if was_pending && matches!(this.read_state, ReadHandshake::Failed) {
            this.inner.close_write();
        }
        res
    }
}

impl AsyncWrite for ProxyStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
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
pub struct PendingTcpStream {
    stream: ProxyStream,
    max_padding: usize,
}

impl PendingTcpStream {
    pub(crate) fn new(stream: ProxyStream, max_padding: usize) -> Self {
        Self {
            stream,
            max_padding,
        }
    }

    /// Sends [`TcpConnectStatus::Ok`] to the client and promotes the stream to a [`ProxyStream`].
    pub async fn accept(mut self) -> Result<ProxyStream, TransportError> {
        let encoded = encode_tcp_resp(TcpConnectStatus::Ok, self.max_padding)?;
        self.stream.write_all(&encoded).await?;
        Ok(self.stream)
    }

    /// Sends a rejection status to the client and closes the stream.
    pub async fn reject(mut self, status: TcpConnectStatus) -> Result<(), TransportError> {
        let encoded = encode_tcp_resp(status, self.max_padding)?;
        self.stream.write_all(&encoded).await?;
        self.stream.shutdown().await?;
        Ok(())
    }
}

/// Boxed `Send` future alias used by [`ServerHandler`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Transport-agnostic gateway handler invoked for authenticated TCP streams and UDP sessions.
pub trait ServerHandler: Send + Sync + 'static {
    /// Handles a validated TCP proxy request after reading [`TcpConnectReq`].
    fn handle_tcp(
        &self,
        user_id: String,
        req: TcpConnectReq,
        pending: PendingTcpStream,
    ) -> BoxFuture<'static, ()>;

    /// Handles an authenticated L4 UDP proxy session.
    fn handle_udp(&self, user_id: String, tx: UdpSender, rx: UdpReceiver)
        -> BoxFuture<'static, ()>;
}

#[cfg(test)]
pub(crate) fn test_udp_message(session_id: u32, payload_len: usize, tag: u8) -> UdpMessage {
    UdpMessage::new(
        session_id,
        crate::wire::TargetAddr::Ipv4(std::net::Ipv4Addr::new(8, 8, 8, 8)),
        53,
        Bytes::from(vec![tag; payload_len]),
    )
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

    #[test]
    fn tcp_connect_rejection_maps_status_to_io_error_kind_and_cause() {
        let cases = [
            (TcpConnectStatus::Ok, io::ErrorKind::Other),
            (
                TcpConnectStatus::DialFailed,
                io::ErrorKind::ConnectionRefused,
            ),
            (
                TcpConnectStatus::PolicyBlocked,
                io::ErrorKind::PermissionDenied,
            ),
            (
                TcpConnectStatus::InvalidRequest,
                io::ErrorKind::InvalidInput,
            ),
            (TcpConnectStatus::Timeout, io::ErrorKind::TimedOut),
            (
                TcpConnectStatus::UnsupportedAddress,
                io::ErrorKind::AddrNotAvailable,
            ),
        ];

        for (status, expected_kind) in cases {
            let err = tcp_connect_rejection_io_error(status);
            assert_eq!(err.kind(), expected_kind);
            let inner = err
                .get_ref()
                .and_then(|e| e.downcast_ref::<TransportError>())
                .expect("inner TransportError");
            assert!(matches!(
                inner,
                TransportError::TcpConnectRejected(s) if *s == status
            ));
        }
    }

    #[tokio::test]
    async fn handshake_read_prepends_initial_bytes_on_ready_stream() {
        use std::future::poll_fn;

        let (mut writer, mut reader) = tokio::io::duplex(64);
        writer.write_all(b" world").await.unwrap();
        drop(writer);

        let mut state = ReadHandshake::Ready(Bytes::from_static(b"hello"));
        let mut out = Vec::new();
        let mut chunk = [0u8; 32];
        loop {
            let n = poll_fn(|cx| {
                let mut read_buf = ReadBuf::new(&mut chunk);
                poll_handshake_read(&mut reader, &mut state, cx, &mut read_buf)
                    .map_ok(|()| read_buf.filled().len())
            })
            .await
            .unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(out, b"hello world");
    }

    #[tokio::test]
    async fn handshake_read_decodes_split_ok_response_and_coalesced_payload() {
        use std::future::poll_fn;

        let (mut writer, mut reader) = tokio::io::duplex(64);
        let mut resp_buf = BytesMut::new();
        TcpConnectResp::new(TcpConnectStatus::Ok, Bytes::from_static(&[1, 2, 3, 4]))
            .encode(&mut resp_buf)
            .unwrap();
        resp_buf.extend_from_slice(b"coalesced-");
        let split = resp_buf.freeze();

        tokio::spawn(async move {
            writer.write_all(&split[..2]).await.unwrap();
            tokio::task::yield_now().await;
            writer.write_all(&split[2..]).await.unwrap();
            writer.write_all(b"tail").await.unwrap();
        });

        let mut state = ReadHandshake::Pending(BytesMut::new());
        let mut out = Vec::new();
        let mut chunk = [0u8; 32];
        loop {
            let n = poll_fn(|cx| {
                let mut read_buf = ReadBuf::new(&mut chunk);
                poll_handshake_read(&mut reader, &mut state, cx, &mut read_buf)
                    .map_ok(|()| read_buf.filled().len())
            })
            .await
            .unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(out, b"coalesced-tail");
    }

    #[tokio::test]
    async fn handshake_read_handles_rejection_and_premature_eof() {
        use std::future::poll_fn;

        let (mut writer, mut reader) = tokio::io::duplex(64);
        let mut resp_buf = BytesMut::new();
        TcpConnectResp::new(TcpConnectStatus::DialFailed, Bytes::new())
            .encode(&mut resp_buf)
            .unwrap();
        writer.write_all(&resp_buf).await.unwrap();
        drop(writer);

        let mut state = ReadHandshake::Pending(BytesMut::new());
        let mut tmp = [0u8; 16];
        let err = poll_fn(|cx| {
            let mut read_buf = ReadBuf::new(&mut tmp);
            poll_handshake_read(&mut reader, &mut state, cx, &mut read_buf)
        })
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
        let inner = err
            .get_ref()
            .and_then(|e| e.downcast_ref::<TransportError>())
            .unwrap();
        assert!(matches!(
            inner,
            TransportError::TcpConnectRejected(TcpConnectStatus::DialFailed)
        ));

        let err2 = poll_fn(|cx| {
            let mut read_buf = ReadBuf::new(&mut tmp);
            poll_handshake_read(&mut reader, &mut state, cx, &mut read_buf)
        })
        .await
        .unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::BrokenPipe);

        let (mut writer2, mut reader2) = tokio::io::duplex(64);
        writer2.write_all(&[0x00, 0x00]).await.unwrap();
        drop(writer2);
        let mut eof_state = ReadHandshake::Pending(BytesMut::new());
        let eof_err = poll_fn(|cx| {
            let mut read_buf = ReadBuf::new(&mut tmp);
            poll_handshake_read(&mut reader2, &mut eof_state, cx, &mut read_buf)
        })
        .await
        .unwrap_err();
        assert_eq!(eof_err.kind(), io::ErrorKind::UnexpectedEof);
    }
}
