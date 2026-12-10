mod client;
mod server;
mod stream;
#[cfg(test)]
mod tests;

pub use client::H2ClientSession;
pub use server::H2Server;
pub(crate) use stream::{H2PacketReceiver, H2PacketSender, H2PendingTcpStream, H2ProxyStream};

use self::stream::{next_frame, send_channel_bytes};
use crate::{
    transport::{
        encode_tcp_resp, TransportError, DEFAULT_HANDSHAKE_MAX_PADDING,
        DEFAULT_PACKET_QUEUE_CAPACITY,
    },
    wire::{TcpConnectStatus, WireError},
};
use bytes::{Bytes, BytesMut};
use futures_channel::mpsc as futures_mpsc;
use hyper::body::Incoming;
use std::time::Duration;

const H2_ALPN: &[u8] = b"h2";
const HTTP1_ALPN: &[u8] = b"http/1.1";

/// Configuration shared by [`H2ClientSession`] and [`H2Server`].
#[derive(Debug, Clone, Copy)]
pub struct H2Config {
    pub packet_queue_capacity: usize,
    pub keep_alive_interval: Duration,
    pub keep_alive_timeout: Duration,
    pub max_handshake_padding: usize,
}

impl Default for H2Config {
    fn default() -> Self {
        Self {
            packet_queue_capacity: DEFAULT_PACKET_QUEUE_CAPACITY,
            keep_alive_interval: Duration::from_secs(20),
            keep_alive_timeout: Duration::from_secs(10),
            max_handshake_padding: DEFAULT_HANDSHAKE_MAX_PADDING,
        }
    }
}

async fn send_h2_tcp_resp(
    send_tx: &mut futures_mpsc::Sender<Bytes>,
    status: TcpConnectStatus,
    max_padding: usize,
) -> Result<(), TransportError> {
    let encoded = encode_tcp_resp(status, max_padding)?;
    send_channel_bytes(send_tx, encoded).await
}

async fn read_bounded_body(
    body: &mut Incoming,
    max_bytes: usize,
) -> Result<BytesMut, TransportError> {
    let mut buf = BytesMut::new();
    while let Some(frame_res) = next_frame(body).await {
        let frame = frame_res.map_err(|e| TransportError::Http(e.to_string()))?;
        if let Ok(data) = frame.into_data() {
            if buf.len().saturating_add(data.len()) > max_bytes {
                return Err(TransportError::Http(
                    "handshake payload exceeds maximum length".to_owned(),
                ));
            }
            buf.extend_from_slice(&data);
        }
    }
    Ok(buf)
}

async fn read_handshake_frame<T, F>(
    body: &mut Incoming,
    max_bytes: usize,
    mut decode: F,
) -> Result<(T, Bytes), TransportError>
where
    F: FnMut(&mut BytesMut) -> Result<Option<T>, WireError>,
{
    let mut buf = BytesMut::new();
    loop {
        if let Some(frame) = decode(&mut buf)? {
            return Ok((frame, buf.freeze()));
        }
        if buf.len() >= max_bytes {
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
