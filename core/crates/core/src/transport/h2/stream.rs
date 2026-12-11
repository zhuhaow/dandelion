use crate::{
    transport::{TransportError, UdpSendError},
    wire::{encode_udp_frame, try_decode_udp_frame, UdpMessage},
};
use bytes::{Buf, Bytes, BytesMut};
use futures_channel::mpsc;
use futures_core::Stream;
use http::{Response, StatusCode};
use http_body::{Body, Frame, SizeHint};
use hyper::body::Incoming;
use std::{
    fmt,
    future::{poll_fn, Future},
    io,
    pin::Pin,
    task::{ready, Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MAX_WRITE_CHUNK: usize = 16 * 1024;
const UDP_SEND_BATCH_BYTES: usize = 16 * 1024;
const UDP_SEND_BUF_INIT: usize = 4096;
const UDP_RECV_BUF_INIT: usize = 8192;

pub(crate) type H2ProxyStream = ChannelStream<Incoming>;

type ResponseFuture<B> = Pin<Box<dyn Future<Output = Result<Response<B>, TransportError>> + Send>>;

pub(super) async fn next_frame<B>(body: &mut B) -> Option<Result<Frame<B::Data>, B::Error>>
where
    B: Body + Unpin,
{
    poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await
}

#[cfg(test)]
pub(super) async fn collect_body<B>(mut body: B) -> Result<Bytes, B::Error>
where
    B: Body<Data = Bytes> + Unpin,
{
    let mut buf = BytesMut::new();
    while let Some(frame) = next_frame(&mut body).await {
        if let Ok(data) = frame?.into_data() {
            buf.extend_from_slice(&data);
        }
    }
    Ok(buf.freeze())
}

/// Request/response HTTP body backed by a single payload, a byte stream channel, or a UDP queue.
pub(super) enum H2Body {
    Full(Option<Bytes>),
    Stream(mpsc::Receiver<Bytes>),
    UdpMessages {
        rx: mpsc::Receiver<UdpMessage>,
        buf: BytesMut,
    },
}

impl H2Body {
    pub(super) fn full(data: Bytes) -> Self {
        if data.is_empty() {
            Self::Full(None)
        } else {
            Self::Full(Some(data))
        }
    }

    pub(super) fn stream(rx: mpsc::Receiver<Bytes>) -> Self {
        Self::Stream(rx)
    }

    pub(super) fn udp_messages(rx: mpsc::Receiver<UdpMessage>) -> Self {
        Self::UdpMessages {
            rx,
            buf: BytesMut::with_capacity(UDP_SEND_BUF_INIT),
        }
    }
}

impl Body for H2Body {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match &mut *self {
            Self::Full(data) => Poll::Ready(data.take().map(|b| Ok(Frame::data(b)))),
            Self::Stream(rx) => match ready!(Pin::new(rx).poll_next(cx)) {
                Some(chunk) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
                None => Poll::Ready(None),
            },
            Self::UdpMessages { rx, buf } => loop {
                let first = match ready!(Pin::new(&mut *rx).poll_next(cx)) {
                    Some(msg) => msg,
                    None => return Poll::Ready(None),
                };
                if let Err(err) = encode_udp_frame(&first, buf) {
                    tracing::debug!("dropping invalid outbound UDP message: {}", err);
                    continue;
                }
                while buf.len() < UDP_SEND_BATCH_BYTES {
                    match rx.try_recv() {
                        Ok(next_msg) => {
                            if let Err(err) = encode_udp_frame(&next_msg, buf) {
                                tracing::debug!("dropping invalid outbound UDP message: {}", err);
                            }
                        }
                        Err(_) => break,
                    }
                }
                return Poll::Ready(Some(Ok(Frame::data(buf.split().freeze()))));
            },
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Full(data) => data.is_none(),
            Self::Stream(_) | Self::UdpMessages { .. } => false,
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Full(Some(data)) => SizeHint::with_exact(data.len() as u64),
            Self::Full(None) => SizeHint::with_exact(0),
            Self::Stream(_) | Self::UdpMessages { .. } => SizeHint::default(),
        }
    }
}

/// Shared inbound HTTP body holder supporting both optimistic 0-RTT responses (`Pending`)
/// and already-accepted request bodies (`Body`), with in-place cancel-safe polling.
enum LazyH2Body<B> {
    Pending(ResponseFuture<B>),
    Body(B),
    Done,
}

impl<B: fmt::Debug> fmt::Debug for LazyH2Body<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pending(_) => f.debug_tuple("Pending").field(&"<future>").finish(),
            Self::Body(body) => f.debug_tuple("Body").field(body).finish(),
            Self::Done => f.write_str("Done"),
        }
    }
}

impl<B> LazyH2Body<B> {
    fn pending<F>(fut: F) -> Self
    where
        F: Future<Output = Result<Response<B>, TransportError>> + Send + 'static,
    {
        Self::Pending(Box::pin(fut))
    }

    fn body(body: B) -> Self {
        Self::Body(body)
    }

    fn close(&mut self) {
        *self = Self::Done;
    }

    fn is_done(&self) -> bool {
        matches!(self, Self::Done)
    }
}

impl<B> LazyH2Body<B>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Bytes>>> {
        loop {
            match self {
                Self::Done => return Poll::Ready(None),
                Self::Pending(fut) => {
                    let resp = match fut.as_mut().poll(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(resp)) => resp,
                        Poll::Ready(Err(err)) => {
                            *self = Self::Done;
                            return Poll::Ready(Some(Err(io::Error::other(err))));
                        }
                    };
                    if resp.status() != StatusCode::OK {
                        let status = resp.status().as_u16();
                        *self = Self::Done;
                        return Poll::Ready(Some(Err(io::Error::other(
                            TransportError::UnexpectedStatus(status),
                        ))));
                    }
                    *self = Self::Body(resp.into_body());
                }
                Self::Body(body) => match ready!(Pin::new(body).poll_frame(cx)) {
                    Some(Ok(frame)) => {
                        if let Ok(data) = frame.into_data() {
                            if !data.is_empty() {
                                return Poll::Ready(Some(Ok(data)));
                            }
                        }
                    }
                    Some(Err(err)) => {
                        *self = Self::Done;
                        return Poll::Ready(Some(Err(io::Error::other(err.into()))));
                    }
                    None => {
                        *self = Self::Done;
                        return Poll::Ready(None);
                    }
                },
            }
        }
    }

    async fn next_data(&mut self) -> Option<io::Result<Bytes>> {
        poll_fn(|cx| self.poll_data(cx)).await
    }
}

/// Adapts an inbound HTTP body (direct on server, lazy 0-RTT on client) and outbound bounded
/// `mpsc::Sender` into [`AsyncRead`] + [`AsyncWrite`].
#[derive(Debug)]
pub(crate) struct ChannelStream<B> {
    recv_body: LazyH2Body<B>,
    recv_buf: Bytes,
    send_tx: mpsc::Sender<Bytes>,
    send_closed: bool,
}

impl<B> ChannelStream<B> {
    pub(super) fn new_client<F>(resp_fut: F, send_tx: mpsc::Sender<Bytes>) -> Self
    where
        F: Future<Output = Result<Response<B>, TransportError>> + Send + 'static,
    {
        Self {
            recv_body: LazyH2Body::pending(resp_fut),
            recv_buf: Bytes::new(),
            send_tx,
            send_closed: false,
        }
    }

    pub(super) fn new_server(recv_body: B, send_tx: mpsc::Sender<Bytes>) -> Self {
        Self {
            recv_body: LazyH2Body::body(recv_body),
            recv_buf: Bytes::new(),
            send_tx,
            send_closed: false,
        }
    }

    pub(crate) fn close_write(&mut self) {
        if !self.send_closed {
            self.send_closed = true;
            self.send_tx.close_channel();
        }
    }
}

impl<B> AsyncRead for ChannelStream<B>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let this = &mut *self;
        if this.recv_buf.is_empty() {
            match ready!(this.recv_body.poll_data(cx)) {
                Some(Ok(data)) => this.recv_buf = data,
                Some(Err(err)) => return Poll::Ready(Err(err)),
                None => return Poll::Ready(Ok(())),
            }
        }

        let to_copy = this.recv_buf.len().min(buf.remaining());
        buf.put_slice(&this.recv_buf[..to_copy]);
        this.recv_buf.advance(to_copy);
        Poll::Ready(Ok(()))
    }
}

impl<B> AsyncWrite for ChannelStream<B>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.send_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stream write half is closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        ready!(self.send_tx.poll_ready(cx))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "stream closed"))?;

        let n = buf.len().min(MAX_WRITE_CHUNK);
        let chunk = Bytes::copy_from_slice(&buf[..n]);
        self.send_tx
            .start_send(chunk)
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "stream closed"))?;

        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.close_write();
        Poll::Ready(Ok(()))
    }
}

#[derive(Debug)]
pub(crate) struct H2UdpSender {
    tx: mpsc::Sender<UdpMessage>,
    dropped: u64,
}

impl H2UdpSender {
    pub(crate) fn new(tx: mpsc::Sender<UdpMessage>) -> Self {
        Self { tx, dropped: 0 }
    }

    pub(crate) fn try_send(&mut self, msg: UdpMessage) -> Result<(), UdpSendError> {
        if self.is_closed() {
            return Err(UdpSendError::Closed);
        }
        msg.encoded_len()
            .map_err(|_| UdpSendError::InvalidMessage)?;
        match self.tx.try_send(msg) {
            Ok(()) => Ok(()),
            Err(err) if err.is_full() => {
                self.dropped += 1;
                Err(UdpSendError::Full)
            }
            Err(_) => Err(UdpSendError::Closed),
        }
    }

    pub(crate) fn dropped_count(&self) -> u64 {
        self.dropped
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }
}

#[derive(Debug)]
pub(crate) struct H2UdpReceiver {
    body: LazyH2Body<Incoming>,
    buf: BytesMut,
}

impl H2UdpReceiver {
    pub(crate) fn new_client<F>(resp_fut: F) -> Self
    where
        F: Future<Output = Result<Response<Incoming>, TransportError>> + Send + 'static,
    {
        Self {
            body: LazyH2Body::pending(resp_fut),
            buf: BytesMut::with_capacity(UDP_RECV_BUF_INIT),
        }
    }

    pub(crate) fn new_server(body: Incoming) -> Self {
        Self {
            body: LazyH2Body::body(body),
            buf: BytesMut::with_capacity(UDP_RECV_BUF_INIT),
        }
    }

    pub(crate) async fn recv(&mut self) -> Option<UdpMessage> {
        if self.body.is_done() {
            return None;
        }
        loop {
            match try_decode_udp_frame(&mut self.buf) {
                Ok(Some(msg)) => return Some(msg),
                Ok(None) => {}
                Err(err) => {
                    tracing::debug!("invalid inbound UDP proxy frame: {}", err);
                    self.body.close();
                    self.buf.clear();
                    return None;
                }
            }
            match self.body.next_data().await {
                Some(Ok(data)) => self.buf.extend_from_slice(&data),
                Some(Err(err)) => {
                    tracing::debug!("inbound UDP proxy error: {}", err);
                    self.buf.clear();
                    return None;
                }
                None => {
                    self.buf.clear();
                    return None;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        transport::test_udp_message,
        wire::{TargetAddr, MAX_UDP_PAYLOAD_LEN},
    };
    use bytes::BufMut;
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn write_chunks_large_payload_and_half_close_drains_buffered_data() {
        let (_in_tx, in_rx) = mpsc::channel(4);
        let (out_tx, out_rx) = mpsc::channel(8);

        let mut stream = ChannelStream::new_server(H2Body::stream(in_rx), out_tx);
        let payload = vec![0xab; MAX_WRITE_CHUNK + 123];

        let writer = tokio::spawn(async move {
            stream.write_all(&payload).await.unwrap();
            stream.shutdown().await.unwrap();
            payload
        });

        let mut body = H2Body::stream(out_rx);
        let mut collected = Vec::new();
        let mut frame_sizes = Vec::new();
        while let Some(frame_res) = next_frame(&mut body).await {
            let data = frame_res.unwrap().into_data().unwrap();
            frame_sizes.push(data.len());
            collected.extend_from_slice(&data);
        }

        let expected = writer.await.unwrap();
        assert_eq!(frame_sizes, vec![MAX_WRITE_CHUNK, 123]);
        assert_eq!(collected, expected);

        // Verify channel is cleanly closed.
        let H2Body::Stream(ref mut rx) = body else {
            unreachable!()
        };
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn write_after_shutdown_returns_broken_pipe() {
        let (_in_tx, in_rx) = mpsc::channel(4);
        let (out_tx, _out_rx) = mpsc::channel(4);

        let mut stream = ChannelStream::new_server(H2Body::stream(in_rx), out_tx);
        stream.shutdown().await.unwrap();

        let err = stream.write(b"late").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn client_channel_stream_streams_ok_and_errors_on_status_or_future_failure() {
        let (mut in_tx, in_rx) = mpsc::channel(4);
        let (out_tx, _out_rx) = mpsc::channel(4);
        in_tx.try_send(Bytes::new()).unwrap();
        in_tx.try_send(Bytes::from_static(b"hello ")).unwrap();
        in_tx.try_send(Bytes::from_static(b"world")).unwrap();
        drop(in_tx);

        let mut ok_stream = ChannelStream::new_client(
            async move { Ok(Response::new(H2Body::stream(in_rx))) },
            out_tx,
        );
        let mut out = Vec::new();
        ok_stream.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"hello world");

        // Non-200 status fails on first read.
        let (out_tx, _out_rx) = mpsc::channel(4);
        let mut bad_status = ChannelStream::new_client(
            async move {
                Ok(Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(H2Body::full(Bytes::new()))
                    .unwrap())
            },
            out_tx,
        );
        let mut tmp = [0u8; 16];
        let err = bad_status.read(&mut tmp).await.unwrap_err();
        let inner = err
            .get_ref()
            .and_then(|e| e.downcast_ref::<TransportError>())
            .unwrap();
        assert!(matches!(inner, TransportError::UnexpectedStatus(404)));

        // Pending response future error surfaces cleanly as io::Error and transitions to Done.
        let (out_tx, _out_rx) = mpsc::channel(4);
        let mut failed_fut = ChannelStream::<H2Body>::new_client(
            async move { Err(TransportError::Http("stream reset".to_owned())) },
            out_tx,
        );
        assert!(failed_fut.read(&mut tmp).await.is_err());
        assert_eq!(failed_fut.read(&mut tmp).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn udp_messages_body_batches_queued_messages_and_splits_above_batch_limit() {
        let (mut tx, rx) = mpsc::channel(8);
        let m1 = test_udp_message(1, 0, 0x11);
        let m2 = UdpMessage::new(
            2,
            TargetAddr::Domain("udp.example.com".to_owned()),
            443,
            Bytes::from(vec![0x22; 100]),
        );
        let m3 = test_udp_message(3, 256, 0x33);
        tx.try_send(m1.clone()).unwrap();
        tx.try_send(m2.clone()).unwrap();
        tx.try_send(m3.clone()).unwrap();
        drop(tx);

        let mut body = H2Body::udp_messages(rx);
        let frame = next_frame(&mut body)
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        let mut buf = BytesMut::from(frame.as_ref());
        assert_eq!(try_decode_udp_frame(&mut buf).unwrap(), Some(m1));
        assert_eq!(try_decode_udp_frame(&mut buf).unwrap(), Some(m2));
        assert_eq!(try_decode_udp_frame(&mut buf).unwrap(), Some(m3));
        assert!(buf.is_empty());
        assert!(next_frame(&mut body).await.is_none());

        let (mut tx, rx) = mpsc::channel(8);
        let large_msgs: Vec<UdpMessage> = (0u8..6)
            .map(|i| test_udp_message(i as u32 + 10, MAX_UDP_PAYLOAD_LEN, i))
            .collect();
        for msg in &large_msgs {
            tx.try_send(msg.clone()).unwrap();
        }
        drop(tx);

        let mut body = H2Body::udp_messages(rx);
        let mut frame_count = 0usize;
        let mut decoded = Vec::new();
        while let Some(frame_res) = next_frame(&mut body).await {
            let data = frame_res.unwrap().into_data().unwrap();
            frame_count += 1;
            let mut frame_buf = BytesMut::from(data.as_ref());
            while let Some(msg) = try_decode_udp_frame(&mut frame_buf).unwrap() {
                decoded.push(msg);
            }
            assert!(frame_buf.is_empty());
        }
        assert_eq!(frame_count, 2);
        assert_eq!(decoded, large_msgs);

        // Also validate UDP frame rejection inside H2Body skips invalid messages instead of breaking stream.
        let (mut tx, rx) = mpsc::channel(4);
        tx.try_send(UdpMessage::new(
            1,
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            0,
            Bytes::new(),
        ))
        .unwrap();
        let valid = test_udp_message(99, 8, 0xaa);
        tx.try_send(valid.clone()).unwrap();
        drop(tx);

        let mut body = H2Body::udp_messages(rx);
        let mut raw = BytesMut::new();
        while let Some(frame_res) = next_frame(&mut body).await {
            raw.put(frame_res.unwrap().into_data().unwrap());
        }
        assert_eq!(try_decode_udp_frame(&mut raw).unwrap(), Some(valid));
        assert!(raw.is_empty());
    }
}
