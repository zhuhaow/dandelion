//! Dial one authenticated session and hand its UDP channel to the TUN driver.
use super::{udp::UdpChannel, GatewayConfig, TransportMode};
use dandelion_core::{
    transport::{
        h2::{H2ClientSession, H2Config},
        h3::{H3ClientSession, H3Config},
        ProxyStream, TransportError,
    },
    wire::TargetAddr,
};
use std::io;
use tokio::time::timeout;

impl TransportMode {
    fn should_fallback(self, error: &TransportError) -> bool {
        self == Self::Auto && !matches!(error, TransportError::AuthFailed | TransportError::Tls(_))
    }
}

impl GatewayConfig {
    pub(super) async fn dial(&self) -> Result<(Session, UdpChannel), TransportError> {
        if self.mode != TransportMode::H2 {
            let result = timeout(self.quic_timeout, self.dial_quic())
                .await
                .unwrap_or_else(|_| {
                    Err(io::Error::new(io::ErrorKind::TimedOut, "QUIC connect timed out").into())
                });
            match result {
                Err(err) if self.mode.should_fallback(&err) => {}
                other => return other,
            }
        }
        timeout(self.h2_timeout, self.dial_h2())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "H2 connect timed out"))?
    }

    async fn dial_quic(&self) -> Result<(Session, UdpChannel), TransportError> {
        let conn = H3ClientSession::connect(
            self.addr,
            self.server_name.clone(),
            self.tls.clone(),
            self.auth.clone(),
            H3Config::default(),
        )
        .await?;
        let (tx, rx) = conn.open_udp()?;
        Ok((Session::Quic(conn), UdpChannel::new(tx, rx)))
    }

    async fn dial_h2(&self) -> Result<(Session, UdpChannel), TransportError> {
        let conn = H2ClientSession::connect(
            self.addr,
            self.server_name.clone(),
            self.tls.clone(),
            self.auth.clone(),
            H2Config::default(),
        )
        .await?;
        let (tx, rx) = conn.open_udp().await?;
        Ok((Session::H2(conn), UdpChannel::new(tx, rx)))
    }
}

pub(super) enum Session {
    Quic(H3ClientSession),
    H2(H2ClientSession),
}

impl Session {
    pub fn is_closed(&self) -> bool {
        match self {
            Self::Quic(conn) => conn.is_closed(),
            Self::H2(conn) => conn.is_closed(),
        }
    }

    pub fn close(&self) {
        match self {
            Self::Quic(conn) => conn.close(),
            Self::H2(conn) => conn.close(),
        }
    }

    pub async fn open_tcp(
        &self,
        addr: TargetAddr,
        port: u16,
    ) -> Result<ProxyStream, TransportError> {
        match self {
            Self::Quic(conn) => conn.open_tcp(addr, port).await,
            Self::H2(conn) => conn.open_tcp(addr, port).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_falls_back_on_quic_setup_errors_except_auth_and_tls() {
        for error in [
            TransportError::Http("connection lost during authentication".into()),
            TransportError::Closed,
            TransportError::UdpProxyRejected,
        ] {
            assert!(TransportMode::Auto.should_fallback(&error));
            assert!(!TransportMode::Quic.should_fallback(&error));
        }
        assert!(!TransportMode::Auto.should_fallback(&TransportError::AuthFailed));
        assert!(
            !TransportMode::Auto.should_fallback(&TransportError::Tls("bad certificate".into()))
        );
    }
}
