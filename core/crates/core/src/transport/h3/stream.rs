use super::send_h3_tcp_resp;
use crate::{
    transport::{PacketSendError, TransportError},
    wire::{split_datagram, DatagramReassembler, TcpConnectStatus},
};
use bytes::{Buf, Bytes};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Debug)]
pub(crate) struct H3PacketSender {
    conn: quinn::Connection,
    next_frag_id: u16,
    dropped: u64,
}

impl H3PacketSender {
    pub(crate) fn new(conn: quinn::Connection) -> Self {
        Self {
            conn,
            next_frag_id: 0,
            dropped: 0,
        }
    }

    pub(crate) fn try_send(&mut self, packet: Bytes) -> Result<(), PacketSendError> {
        if self.is_closed() {
            return Err(PacketSendError::Closed);
        }
        let Some(max_dgram) = self.conn.max_datagram_size() else {
            return Err(PacketSendError::Closed);
        };
        let encoded = split_datagram(packet, max_dgram, &mut self.next_frag_id).map_err(|err| {
            tracing::debug!("dropping invalid outbound IPv4 packet: {}", err);
            PacketSendError::InvalidPacket
        })?;
        for dgram in encoded {
            match self.conn.send_datagram(dgram) {
                Ok(()) => {}
                Err(quinn::SendDatagramError::TooLarge) => {
                    self.dropped += 1;
                    return Err(PacketSendError::Full);
                }
                Err(
                    quinn::SendDatagramError::ConnectionLost(_)
                    | quinn::SendDatagramError::Disabled
                    | quinn::SendDatagramError::UnsupportedByPeer,
                ) => return Err(PacketSendError::Closed),
            }
        }
        Ok(())
    }

    pub(crate) fn dropped_count(&self) -> u64 {
        self.dropped
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.conn.close_reason().is_some()
    }
}

#[derive(Debug)]
pub(crate) struct H3PacketReceiver {
    conn: quinn::Connection,
    reassembler: DatagramReassembler,
}

impl H3PacketReceiver {
    pub(crate) fn new(conn: quinn::Connection) -> Self {
        Self {
            conn,
            reassembler: DatagramReassembler::default(),
        }
    }

    pub(crate) async fn recv(&mut self) -> Option<Bytes> {
        loop {
            match self.conn.read_datagram().await {
                Ok(dgram) => match self.reassembler.process(dgram) {
                    Ok(Some(pkt)) => return Some(pkt),
                    Ok(None) => continue,
                    Err(err) => {
                        tracing::debug!("dropping invalid QUIC datagram: {}", err);
                    }
                },
                Err(err) => {
                    tracing::debug!("QUIC datagram channel closed: {}", err);
                    return None;
                }
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct H3ProxyStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    initial_read: Bytes,
    send_closed: bool,
}

impl H3ProxyStream {
    pub(crate) fn new(
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        initial_read: Bytes,
    ) -> Self {
        Self {
            send,
            recv,
            initial_read,
            send_closed: false,
        }
    }
}

impl AsyncRead for H3ProxyStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !self.initial_read.is_empty() {
            let to_copy = self.initial_read.len().min(buf.remaining());
            buf.put_slice(&self.initial_read[..to_copy]);
            self.initial_read.advance(to_copy);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for H3ProxyStream {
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
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.send_closed {
            return Poll::Ready(Ok(()));
        }
        self.send_closed = true;
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

pub(crate) struct H3PendingTcpStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    initial_read: Bytes,
    max_padding: usize,
}

impl H3PendingTcpStream {
    pub(crate) fn new(
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        initial_read: Bytes,
        max_padding: usize,
    ) -> Self {
        Self {
            send,
            recv,
            initial_read,
            max_padding,
        }
    }

    pub(crate) async fn accept(mut self) -> Result<H3ProxyStream, TransportError> {
        send_h3_tcp_resp(&mut self.send, TcpConnectStatus::Ok, self.max_padding).await?;
        Ok(H3ProxyStream::new(self.send, self.recv, self.initial_read))
    }

    pub(crate) async fn reject(mut self, status: TcpConnectStatus) -> Result<(), TransportError> {
        send_h3_tcp_resp(&mut self.send, status, self.max_padding).await?;
        let _ = self.send.finish();
        Ok(())
    }
}
