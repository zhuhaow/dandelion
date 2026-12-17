mod client;
mod server;
mod stream;
#[cfg(test)]
mod tests;

pub use client::H3ClientSession;
pub use server::H3Server;
pub(crate) use stream::{H3ProxyStream, H3UdpReceiver, H3UdpSender};

use crate::{
    transport::{TransportError, DEFAULT_HANDSHAKE_MAX_PADDING, MAX_TCP_REQ_BYTES},
    wire::{QuicStreamType, TcpConnectReq},
};
use bytes::{Bytes, BytesMut};
use std::{sync::Arc, time::Duration};

const H3_ALPN: &[u8] = b"h3";
const DEFAULT_DATAGRAM_BUFFER_SIZE: usize = 2 * 1024 * 1024;
// Allow high-RTT transfers while limiting one slow reader to a quarter
// of the connection's shared receive credit.
const STREAM_RECEIVE_WINDOW: u32 = 8 * 1024 * 1024;
const CONNECTION_RECEIVE_WINDOW: u32 = 32 * 1024 * 1024;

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
        transport.stream_receive_window(STREAM_RECEIVE_WINDOW.into());
        transport.receive_window(CONNECTION_RECEIVE_WINDOW.into());
        transport.datagram_receive_buffer_size(Some(self.datagram_receive_buffer_size));
        transport.datagram_send_buffer_size(self.datagram_send_buffer_size);
        // `quinn::TransportConfig::default()` enables DPLPMTUD by default so `max_datagram_size()` tracks the path MTU.
        Ok(Arc::new(transport))
    }
}

struct CloseOnDrop(Option<quinn::Connection>, &'static [u8]);

impl CloseOnDrop {
    fn new(conn: quinn::Connection, reason: &'static [u8]) -> Self {
        Self(Some(conn), reason)
    }

    fn disarm(mut self) {
        self.0.take();
    }
}

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        if let Some(conn) = &self.0 {
            conn.close(0u32.into(), self.1);
        }
    }
}

async fn read_quic_tcp_connect_req(
    recv: &mut quinn::RecvStream,
) -> Result<(TcpConnectReq, Bytes), TransportError> {
    let mut buf = BytesMut::new();
    let mut tmp = [0u8; 2048];
    let mut stream_type = None;
    loop {
        if stream_type.is_none() {
            stream_type = QuicStreamType::try_decode(&mut buf)?;
        }
        if let Some(QuicStreamType::TcpProxy) = stream_type {
            if let Some(req) = TcpConnectReq::try_decode(&mut buf)? {
                return Ok((req, buf.freeze()));
            }
        }
        if buf.len() >= MAX_TCP_REQ_BYTES {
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
