mod client;
mod server;
mod stream;
#[cfg(test)]
mod tests;

pub use client::H2ClientSession;
pub use server::{H2Server, HttpHandler};
pub(crate) use stream::{H2ProxyStream, H2UdpReceiver, H2UdpSender};

use self::stream::next_frame;
use crate::{
    transport::{
        TransportError, DEFAULT_HANDSHAKE_MAX_PADDING, DEFAULT_UDP_QUEUE_CAPACITY,
        MAX_TCP_REQ_BYTES,
    },
    wire::TcpConnectReq,
};
use bytes::{Bytes, BytesMut};
use hyper::body::Incoming;
use std::time::Duration;

const H2_ALPN: &[u8] = b"h2";
const HTTP1_ALPN: &[u8] = b"http/1.1";

// Hyper's adaptive window starts at 65,535 bytes. h2 derives its small DATA
// frame budget from this window, so a burst of proxy handshakes can exhaust
// it before the first RTT sample. Use fixed windows on both peers.
const CONNECTION_WINDOW: u32 = 16 * 1024 * 1024;
// Leave room for other streams if one downstream socket stops reading.
const STREAM_WINDOW: u32 = CONNECTION_WINDOW / 2;

/// Configuration shared by [`H2ClientSession`] and [`H2Server`].
#[derive(Debug, Clone, Copy)]
pub struct H2Config {
    pub udp_queue_capacity: usize,
    pub keep_alive_interval: Duration,
    pub keep_alive_timeout: Duration,
    pub max_handshake_padding: usize,
}

impl Default for H2Config {
    fn default() -> Self {
        Self {
            udp_queue_capacity: DEFAULT_UDP_QUEUE_CAPACITY,
            keep_alive_interval: Duration::from_secs(20),
            keep_alive_timeout: Duration::from_secs(10),
            max_handshake_padding: DEFAULT_HANDSHAKE_MAX_PADDING,
        }
    }
}

async fn drain_bounded_body(body: &mut Incoming, max_bytes: usize) -> Result<(), TransportError> {
    let mut total = 0usize;
    while let Some(frame_res) = next_frame(body).await {
        let frame = frame_res.map_err(|e| TransportError::Http(e.to_string()))?;
        if let Ok(data) = frame.into_data() {
            total = total.saturating_add(data.len());
            if total > max_bytes {
                return Err(TransportError::Http(
                    "handshake payload exceeds maximum length".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

async fn read_tcp_connect_req(
    body: &mut Incoming,
) -> Result<(TcpConnectReq, Bytes), TransportError> {
    let mut buf = BytesMut::new();
    loop {
        if let Some(req) = TcpConnectReq::try_decode(&mut buf)? {
            return Ok((req, buf.freeze()));
        }
        if buf.len() >= MAX_TCP_REQ_BYTES {
            return Err(TransportError::Http(
                "handshake frame exceeds maximum length".to_owned(),
            ));
        }
        match next_frame(body).await {
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    buf.extend_from_slice(&data);
                }
            }
            Some(Err(err)) => return Err(TransportError::Http(err.to_string())),
            None => return Err(TransportError::Closed),
        }
    }
}
