use super::send_h2_tcp_resp;
use crate::{
    transport::{PacketSendError, TransportError},
    wire::TcpConnectStatus,
};
use bytes::{Buf, Bytes, BytesMut};
use futures_channel::mpsc;
use futures_core::Stream;
use http_body::{Body, Frame, SizeHint};
use hyper::body::Incoming;
use std::{
    future::poll_fn,
    io,
    pin::Pin,
    task::{ready, Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MAX_WRITE_CHUNK: usize = 16 * 1024;
const IP_SEND_BATCH_BYTES: usize = 16 * 1024;
const IP_SEND_BUF_INIT: usize = 4096;
const IP_RECV_BUF_INIT: usize = 8192;

pub(crate) type H2ProxyStream = ChannelStream<Incoming>;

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

pub(super) async fn send_channel_bytes(
    tx: &mut mpsc::Sender<Bytes>,
    data: Bytes,
) -> Result<(), TransportError> {
    poll_fn(|cx| tx.poll_ready(cx))
        .await
        .map_err(|_| TransportError::Closed)?;
    tx.start_send(data).map_err(|_| TransportError::Closed)
}

/// Request/response HTTP body backed by a single payload, a byte stream channel, or a packet queue.
pub(super) enum H2Body {
    Full(Option<Bytes>),
    Stream(mpsc::Receiver<Bytes>),
    Packets {
        rx: mpsc::Receiver<Bytes>,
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

    pub(super) fn packets(rx: mpsc::Receiver<Bytes>) -> Self {
        Self::Packets {
            rx,
            buf: BytesMut::with_capacity(IP_SEND_BUF_INIT),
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
            Self::Packets { rx, buf } => loop {
                let first = match ready!(Pin::new(&mut *rx).poll_next(cx)) {
                    Some(pkt) => pkt,
                    None => return Poll::Ready(None),
                };
                if let Err(err) = crate::wire::encode_ip_frame(&first, buf) {
                    tracing::debug!("dropping invalid outbound IP packet: {}", err);
                    continue;
                }
                while buf.len() < IP_SEND_BATCH_BYTES {
                    match rx.try_recv() {
                        Ok(next_pkt) => {
                            if let Err(err) = crate::wire::encode_ip_frame(&next_pkt, buf) {
                                tracing::debug!("dropping invalid outbound IP packet: {}", err);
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
            Self::Stream(_) | Self::Packets { .. } => false,
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Full(Some(data)) => SizeHint::with_exact(data.len() as u64),
            Self::Full(None) => SizeHint::with_exact(0),
            Self::Stream(_) | Self::Packets { .. } => SizeHint::default(),
        }
    }
}

/// Adapts an inbound HTTP body and outbound bounded `mpsc::Sender` into [`AsyncRead`] + [`AsyncWrite`].
#[derive(Debug)]
pub(crate) struct ChannelStream<B> {
    recv_buf: Bytes,
    recv_body: B,
    recv_eof: bool,
    send_tx: mpsc::Sender<Bytes>,
    send_closed: bool,
}

impl<B> ChannelStream<B> {
    pub(super) fn new(recv_body: B, initial_read: Bytes, send_tx: mpsc::Sender<Bytes>) -> Self {
        Self {
            recv_buf: initial_read,
            recv_body,
            recv_eof: false,
            send_tx,
            send_closed: false,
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

        loop {
            if !self.recv_buf.is_empty() {
                let to_copy = self.recv_buf.len().min(buf.remaining());
                buf.put_slice(&self.recv_buf[..to_copy]);
                self.recv_buf.advance(to_copy);
                return Poll::Ready(Ok(()));
            }

            if self.recv_eof {
                return Poll::Ready(Ok(()));
            }

            match ready!(Pin::new(&mut self.recv_body).poll_frame(cx)) {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        if !data.is_empty() {
                            self.recv_buf = data;
                        }
                    }
                }
                Some(Err(err)) => {
                    self.recv_eof = true;
                    return Poll::Ready(Err(io::Error::other(err.into())));
                }
                None => {
                    self.recv_eof = true;
                    return Poll::Ready(Ok(()));
                }
            }
        }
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
        if !self.send_closed {
            self.send_closed = true;
            self.send_tx.close_channel();
        }
        Poll::Ready(Ok(()))
    }
}

#[derive(Debug)]
pub(crate) struct H2PacketSender {
    tx: mpsc::Sender<Bytes>,
    dropped: u64,
}

impl H2PacketSender {
    pub(crate) fn new(tx: mpsc::Sender<Bytes>) -> Self {
        Self { tx, dropped: 0 }
    }

    pub(crate) fn try_send(&mut self, packet: Bytes) -> Result<(), PacketSendError> {
        if self.is_closed() {
            return Err(PacketSendError::Closed);
        }
        crate::wire::validate_ipv4_packet(&packet).map_err(|_| PacketSendError::InvalidPacket)?;
        match self.tx.try_send(packet) {
            Ok(()) => Ok(()),
            Err(err) if err.is_full() => {
                self.dropped += 1;
                Err(PacketSendError::Full)
            }
            Err(_) => Err(PacketSendError::Closed),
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
pub(crate) struct H2PacketReceiver {
    body: Incoming,
    buf: BytesMut,
    closed: bool,
}

impl H2PacketReceiver {
    pub(crate) fn new(body: Incoming) -> Self {
        Self {
            body,
            buf: BytesMut::with_capacity(IP_RECV_BUF_INIT),
            closed: false,
        }
    }

    pub(crate) async fn recv(&mut self) -> Option<Bytes> {
        if self.closed {
            return None;
        }
        loop {
            match crate::wire::try_decode_ip_frame(&mut self.buf) {
                Ok(Some(pkt)) => return Some(pkt),
                Ok(None) => {}
                Err(err) => {
                    tracing::debug!("invalid inbound IP tunnel frame: {}", err);
                    self.closed = true;
                    return None;
                }
            }
            match next_frame(&mut self.body).await {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        if !data.is_empty() {
                            self.buf.extend_from_slice(&data);
                        }
                    }
                }
                Some(Err(err)) => {
                    tracing::debug!("inbound IP tunnel stream error: {}", err);
                    self.closed = true;
                    return None;
                }
                None => {
                    self.closed = true;
                    return None;
                }
            }
        }
    }
}

pub(crate) struct H2PendingTcpStream {
    recv_body: Incoming,
    initial_read: Bytes,
    send_tx: mpsc::Sender<Bytes>,
    max_padding: usize,
}

impl H2PendingTcpStream {
    pub(crate) fn new(
        recv_body: Incoming,
        initial_read: Bytes,
        send_tx: mpsc::Sender<Bytes>,
        max_padding: usize,
    ) -> Self {
        Self {
            recv_body,
            initial_read,
            send_tx,
            max_padding,
        }
    }

    pub(crate) async fn accept(mut self) -> Result<H2ProxyStream, TransportError> {
        send_h2_tcp_resp(&mut self.send_tx, TcpConnectStatus::Ok, self.max_padding).await?;
        Ok(ChannelStream::new(
            self.recv_body,
            self.initial_read,
            self.send_tx,
        ))
    }

    pub(crate) async fn reject(mut self, status: TcpConnectStatus) -> Result<(), TransportError> {
        send_h2_tcp_resp(&mut self.send_tx, status, self.max_padding).await?;
        self.send_tx.close_channel();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::test_ipv4_packet;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn prepends_initial_trailing_bytes_before_body_frames() {
        let (mut in_tx, in_rx) = mpsc::channel(4);
        let (out_tx, _out_rx) = mpsc::channel(4);

        in_tx.try_send(Bytes::from_static(b" world")).unwrap();
        drop(in_tx);

        let mut stream =
            ChannelStream::new(H2Body::stream(in_rx), Bytes::from_static(b"hello"), out_tx);

        let mut out = Vec::new();
        stream.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"hello world");
    }

    #[tokio::test]
    async fn write_chunks_large_payload_and_half_close_drains_buffered_data() {
        let (_in_tx, in_rx) = mpsc::channel(4);
        let (out_tx, out_rx) = mpsc::channel(8);

        let mut stream = ChannelStream::new(H2Body::stream(in_rx), Bytes::new(), out_tx);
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

        let mut stream = ChannelStream::new(H2Body::stream(in_rx), Bytes::new(), out_tx);
        stream.shutdown().await.unwrap();

        let err = stream.write(b"late").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn packets_body_batches_queued_packets_and_splits_above_batch_limit() {
        let (mut tx, rx) = mpsc::channel(8);
        let p1 = test_ipv4_packet(20, 0x11);
        let p2 = test_ipv4_packet(100, 0x22);
        let p3 = test_ipv4_packet(256, 0x33);
        tx.try_send(p1.clone()).unwrap();
        tx.try_send(p2.clone()).unwrap();
        tx.try_send(p3.clone()).unwrap();
        drop(tx);

        let mut body = H2Body::packets(rx);
        let frame = next_frame(&mut body)
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        let mut buf = BytesMut::from(frame.as_ref());
        assert_eq!(
            crate::wire::try_decode_ip_frame(&mut buf).unwrap(),
            Some(p1)
        );
        assert_eq!(
            crate::wire::try_decode_ip_frame(&mut buf).unwrap(),
            Some(p2)
        );
        assert_eq!(
            crate::wire::try_decode_ip_frame(&mut buf).unwrap(),
            Some(p3)
        );
        assert!(buf.is_empty());
        assert!(next_frame(&mut body).await.is_none());

        let (mut tx, rx) = mpsc::channel(8);
        let large_pkts: Vec<Bytes> = (0u8..6).map(|i| test_ipv4_packet(4000, i)).collect();
        for pkt in &large_pkts {
            tx.try_send(pkt.clone()).unwrap();
        }
        drop(tx);

        let mut body = H2Body::packets(rx);
        let mut frame_count = 0usize;
        let mut decoded = Vec::new();
        while let Some(frame_res) = next_frame(&mut body).await {
            let data = frame_res.unwrap().into_data().unwrap();
            frame_count += 1;
            let mut frame_buf = BytesMut::from(data.as_ref());
            while let Some(pkt) = crate::wire::try_decode_ip_frame(&mut frame_buf).unwrap() {
                decoded.push(pkt);
            }
            assert!(frame_buf.is_empty());
        }
        assert_eq!(frame_count, 2);
        assert_eq!(decoded, large_pkts);
    }
}
