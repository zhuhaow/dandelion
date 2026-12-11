use crate::{
    transport::UdpSendError,
    wire::{encode_datagram, DatagramReassembler, UdpMessage, WireError},
};
use std::{
    io,
    pin::Pin,
    task::{ready, Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Debug)]
pub(crate) struct H3UdpSender {
    conn: quinn::Connection,
    next_frag_id: u16,
    dropped: u64,
}

impl H3UdpSender {
    pub(crate) fn new(conn: quinn::Connection) -> Self {
        Self {
            conn,
            next_frag_id: 0,
            dropped: 0,
        }
    }

    pub(crate) fn try_send(&mut self, msg: UdpMessage) -> Result<(), UdpSendError> {
        if self.is_closed() {
            return Err(UdpSendError::Closed);
        }
        let Some(max_dgram) = self.conn.max_datagram_size() else {
            return Err(UdpSendError::Closed);
        };
        let encoded =
            encode_datagram(&msg, max_dgram, &mut self.next_frag_id).map_err(|err| match err {
                WireError::DatagramLimitTooSmall { .. } | WireError::TooManyFragments { .. } => {
                    self.dropped += 1;
                    UdpSendError::TooLarge
                }
                other => {
                    tracing::debug!("dropping invalid outbound UDP message: {}", other);
                    UdpSendError::InvalidMessage
                }
            })?;
        for dgram in encoded {
            match self.conn.send_datagram(dgram) {
                Ok(()) => {}
                Err(quinn::SendDatagramError::TooLarge) => {
                    self.dropped += 1;
                    return Err(UdpSendError::TooLarge);
                }
                Err(
                    quinn::SendDatagramError::ConnectionLost(_)
                    | quinn::SendDatagramError::Disabled
                    | quinn::SendDatagramError::UnsupportedByPeer,
                ) => return Err(UdpSendError::Closed),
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
pub(crate) struct H3UdpReceiver {
    conn: quinn::Connection,
    reassembler: DatagramReassembler,
}

impl H3UdpReceiver {
    pub(crate) fn new(conn: quinn::Connection) -> Self {
        Self {
            conn,
            reassembler: DatagramReassembler::default(),
        }
    }

    pub(crate) async fn recv(&mut self) -> Option<UdpMessage> {
        loop {
            match self.conn.read_datagram().await {
                Ok(dgram) => match self.reassembler.process(dgram) {
                    Ok(Some(msg)) => return Some(msg),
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
    send_closed: bool,
}

impl H3ProxyStream {
    pub(crate) fn new(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self {
            send,
            recv,
            send_closed: false,
        }
    }

    pub(crate) fn close_write(&mut self) {
        let _ = self.send.finish();
        self.send_closed = true;
    }
}

impl AsyncRead for H3ProxyStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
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
        let res = ready!(Pin::new(&mut self.send).poll_shutdown(cx));
        self.send_closed = true;
        Poll::Ready(res)
    }
}
