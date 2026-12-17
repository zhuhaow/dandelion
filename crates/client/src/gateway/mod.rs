//! Lazy, single-threaded gateway client. Share one client via Rc across local
//! tasks inside a Tokio `LocalSet`. A session owns one UDP channel and any number of TCP streams.
//! Reconnection is demand driven and never replays a previous request.
mod connection;
mod session;
mod udp;

use bytes::Bytes;
use connection::ConnectionState;
use dandelion_core::{
    auth::ClientAuth,
    transport::{ProxyStream, TransportError},
    wire::TargetAddr,
};
use rustls::{pki_types::ServerName, ClientConfig};
use std::{cell::RefCell, net::SocketAddr, rc::Rc, sync::Arc, time::Duration};
pub use udp::GatewayUdp;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum TransportMode {
    /// Try QUIC first on every fresh connection. Fall back to H2 on any
    /// setup failure except authentication or TLS errors.
    #[default]
    Auto,
    Quic,
    H2,
}

pub struct GatewayConfig {
    pub addr: SocketAddr,
    pub server_name: ServerName<'static>,
    pub tls: Arc<ClientConfig>,
    pub auth: ClientAuth,
    pub mode: TransportMode,
    pub quic_timeout: Duration,
    pub h2_timeout: Duration,
}

impl GatewayConfig {
    pub fn new(
        addr: SocketAddr,
        server_name: ServerName<'static>,
        tls: Arc<ClientConfig>,
        auth: ClientAuth,
    ) -> Self {
        Self {
            addr,
            server_name,
            tls,
            auth,
            mode: TransportMode::Auto,
            quic_timeout: Duration::from_secs(3),
            h2_timeout: Duration::from_secs(10),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum GatewayError {
    #[error("gateway connection failed: {0}")]
    Connect(#[source] Arc<TransportError>),
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error("the TUN driver already owns this session's UDP channel")]
    UdpInUse,
}

/// A datagram from addr:port, destined for the original local socket.
#[derive(Debug)]
pub struct UdpReply {
    pub local: SocketAddr,
    pub addr: TargetAddr,
    pub port: u16,
    pub payload: Bytes,
}

/// Run inside a Tokio `LocalSet` so each connection attempt can run independently
/// of its callers. Cancelling all requests leaves the attempt running until it
/// finishes or the client is dropped.
pub struct GatewayClient {
    config: Rc<GatewayConfig>,
    state: Rc<RefCell<ConnectionState>>,
}

impl GatewayClient {
    pub fn new(config: GatewayConfig) -> Self {
        Self {
            config: Rc::new(config),
            state: Rc::new(RefCell::new(ConnectionState::Idle)),
        }
    }

    /// Optional warm-up. Success includes acceptance of the UDP channel.
    pub async fn connect(&self) -> Result<(), GatewayError> {
        self.ensure_session().await.map(|_| ())
    }

    pub async fn open_tcp(&self, addr: TargetAddr, port: u16) -> Result<ProxyStream, GatewayError> {
        let session = self.ensure_session().await?;
        let result = session.open_tcp(addr, port).await;
        if session.is_closed() {
            self.invalidate_session(&session);
        }
        Ok(result?)
    }

    /// Give the TUN driver exclusive access to the current session's UDP channel.
    /// Dropping the handle returns it to the same session, including its mappings.
    pub async fn open_udp(&self) -> Result<GatewayUdp<'_>, GatewayError> {
        let session = self.ensure_session().await?;
        let mut state = self.state.borrow_mut();
        let ConnectionState::Connected { udp, .. } = &mut *state else {
            return Err(TransportError::Closed.into());
        };
        let channel = udp.take().ok_or(GatewayError::UdpInUse)?;
        Ok(GatewayUdp::new(self, session, channel))
    }
}

#[cfg(test)]
pub(crate) mod tests;
