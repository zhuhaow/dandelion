mod client;
mod server;
mod stream;
#[cfg(test)]
mod tests;

pub use client::H3ClientSession;
pub use server::H3Server;
pub(crate) use stream::{H3PacketReceiver, H3PacketSender, H3PendingTcpStream, H3ProxyStream};

use crate::{
    transport::{encode_tcp_resp, TransportError, DEFAULT_HANDSHAKE_MAX_PADDING},
    wire::{TcpConnectStatus, WireError},
};
use bytes::{Bytes, BytesMut};
use std::{sync::Arc, time::Duration};

const H3_ALPN: &[u8] = b"h3";
const DEFAULT_DATAGRAM_BUFFER_SIZE: usize = 2 * 1024 * 1024;

/// Configuration shared by [`H3ClientSession`] and [`H3Server`].
#[derive(Debug, Clone, Copy)]
pub struct H3Config {
    pub keep_alive_interval: Duration,
    pub max_idle_timeout: Duration,
    pub max_handshake_padding: usize,
    pub datagram_receive_buffer_size: usize,
    pub datagram_send_buffer_size: usize,
}

impl Default for H3Config {
    fn default() -> Self {
        Self {
            keep_alive_interval: Duration::from_secs(20),
            max_idle_timeout: Duration::from_secs(60),
            max_handshake_padding: DEFAULT_HANDSHAKE_MAX_PADDING,
            datagram_receive_buffer_size: DEFAULT_DATAGRAM_BUFFER_SIZE,
            datagram_send_buffer_size: DEFAULT_DATAGRAM_BUFFER_SIZE,
        }
    }
}

impl H3Config {
    fn to_quinn_transport_config(self) -> Result<Arc<quinn::TransportConfig>, TransportError> {
        let mut transport = quinn::TransportConfig::default();
        let idle_timeout: quinn::IdleTimeout = self
            .max_idle_timeout
            .try_into()
            .map_err(|_| TransportError::InvalidConfig("max_idle_timeout out of range"))?;
        transport.max_idle_timeout(Some(idle_timeout));
        transport.keep_alive_interval(Some(self.keep_alive_interval));
        transport.datagram_receive_buffer_size(Some(self.datagram_receive_buffer_size));
        transport.datagram_send_buffer_size(self.datagram_send_buffer_size);
        Ok(Arc::new(transport))
    }
}

struct CloseOnDrop(quinn::Connection, &'static [u8]);

impl CloseOnDrop {
    fn new(conn: quinn::Connection, reason: &'static [u8]) -> Self {
        Self(conn, reason)
    }

    fn disarm(self) {
        std::mem::forget(self);
    }
}

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.close(0u32.into(), self.1);
    }
}

async fn send_h3_tcp_resp(
    send: &mut quinn::SendStream,
    status: TcpConnectStatus,
    max_padding: usize,
) -> Result<(), TransportError> {
    let encoded = encode_tcp_resp(status, max_padding)?;
    send.write_all(&encoded)
        .await
        .map_err(|e| TransportError::Quic(e.to_string()))?;
    Ok(())
}

async fn read_quic_handshake_frame<T, F>(
    recv: &mut quinn::RecvStream,
    max_bytes: usize,
    mut decode: F,
) -> Result<(T, Bytes), TransportError>
where
    F: FnMut(&mut BytesMut) -> Result<Option<T>, WireError>,
{
    let mut buf = BytesMut::new();
    let mut tmp = [0u8; 2048];
    loop {
        if let Some(frame) = decode(&mut buf)? {
            return Ok((frame, buf.freeze()));
        }
        if buf.len() >= max_bytes {
            return Err(TransportError::Quic(
                "handshake frame exceeds maximum length".to_owned(),
            ));
        }
        match recv.read(&mut tmp).await {
            Ok(Some(n)) => buf.extend_from_slice(&tmp[..n]),
            Ok(None) => return Err(TransportError::Closed),
            Err(err) => return Err(TransportError::Quic(err.to_string())),
        }
    }
}
