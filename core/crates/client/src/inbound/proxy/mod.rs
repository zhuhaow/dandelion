//! TCP listeners shared by the HTTP and SOCKS5 proxies.
mod http;
mod socks5;

use super::HANDSHAKE_TIMEOUT;
use crate::{
    outbound::Outbound,
    routing::{normalize_domain, RouteError, Router, Routing},
};
use dandelion_core::{
    tcp::{connect_happy_eyeballs, DEFAULT_CONNECT_DELAY},
    wire::TargetAddr,
};
use std::{io, net::IpAddr, rc::Rc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
    task::JoinSet,
};

/// Unauthenticated proxy. The host should normally bind it to loopback.
pub struct ProxyInbound {
    listener: TcpListener,
    protocol: Protocol,
    max_connections: usize,
}

enum Protocol {
    Http,
    Socks5,
}

impl ProxyInbound {
    /// Maximum concurrent client connections per listener unless overridden.
    pub const DEFAULT_MAX_CONNECTIONS: usize = 512;

    /// HTTP/1 CONNECT or one plain HTTP request per connection.
    pub fn http(listener: TcpListener) -> Self {
        Self {
            listener,
            protocol: Protocol::Http,
            max_connections: Self::DEFAULT_MAX_CONNECTIONS,
        }
    }

    /// SOCKS5 CONNECT only.
    pub fn socks5(listener: TcpListener) -> Self {
        Self {
            listener,
            protocol: Protocol::Socks5,
            max_connections: Self::DEFAULT_MAX_CONNECTIONS,
        }
    }

    /// Limit this listener's active connections, including pending handshakes.
    /// At capacity, acceptance pauses until a connection finishes. The OS
    /// backlog may fill while waiting. A limit of zero is invalid.
    pub fn with_max_connections(mut self, limit: usize) -> io::Result<Self> {
        if limit == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "max_connections must be positive",
            ));
        }
        self.max_connections = limit;
        Ok(self)
    }

    pub(crate) async fn run<R: Router + 'static>(self, routing: Rc<Routing<R>>) -> io::Result<()> {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                accepted = self.listener.accept(), if connections.len() < self.max_connections => {
                    let stream = match accepted {
                        Ok((stream, _)) => stream,
                        Err(err) => match accept_retry_delay(&err) {
                            Some(Duration::ZERO) => continue,
                            Some(delay) => {
                                tracing::warn!(%err, "temporarily pausing proxy accepts");
                                tokio::time::sleep(delay).await;
                                continue;
                            }
                            None => return Err(err),
                        },
                    };
                    match self.protocol {
                        Protocol::Http => connections.spawn_local(http::serve(routing.clone(), stream)),
                        Protocol::Socks5 => connections.spawn_local(socks5::serve(routing.clone(), stream)),
                    };
                }
                Some(result) = connections.join_next(), if !connections.is_empty() => {
                    if let Err(err) = result? {
                        tracing::debug!(%err, "proxy connection ended");
                    }
                }
            }
        }
    }
}

// Explicit proxies route each request. TUN traffic already has an outbound
// recorded by DNS and skips this step entirely.
async fn connect<R: Router>(
    routing: &Routing<R>,
    host: String,
    port: u16,
) -> Result<Remote, ConnectError> {
    let host = normalize_domain(host);
    let ip = host.parse::<IpAddr>().ok();
    let host = match ip {
        Some(ip) => ip.to_string(),
        None if valid_host(&host) => host,
        None => return Err(ConnectError::Invalid),
    };
    if port == 0 {
        return Err(ConnectError::Invalid);
    }
    let (_, outbound) = routing.route(&host).await.map_err(|err| match err {
        RouteError::Rejected => ConnectError::Rejected,
        _ => ConnectError::Failed,
    })?;
    match outbound {
        Outbound::Direct(direct) => {
            let stream = if let Some(ip) = ip {
                TcpStream::connect((ip, port)).await
            } else {
                let ips = direct
                    .resolver
                    .lookup_ip(&host)
                    .await
                    .map_err(|_| ConnectError::Failed)?;
                connect_happy_eyeballs(ips, port, DEFAULT_CONNECT_DELAY).await
            }
            .map_err(|_| ConnectError::Failed)?;
            Ok(Box::new(stream))
        }
        Outbound::Gateway(gateway) => {
            let addr = match ip {
                Some(IpAddr::V4(ip)) => TargetAddr::Ipv4(ip),
                Some(IpAddr::V6(ip)) => TargetAddr::Ipv6(ip),
                None => TargetAddr::Domain(host.into()),
            };
            let mut stream = gateway
                .open_tcp(addr, port)
                .await
                .map_err(|_| ConnectError::Failed)?;
            stream
                .wait_connected()
                .await
                .map_err(|_| ConnectError::Failed)?;
            Ok(Box::new(stream))
        }
    }
}

// A vanished peer affects one connection. Resource pressure needs a delay
// before retrying, while permanent listener errors must reach the host.
fn accept_retry_delay(err: &io::Error) -> Option<Duration> {
    use io::ErrorKind::*;
    match err.kind() {
        ConnectionAborted | ConnectionReset | Interrupted | WouldBlock => Some(Duration::ZERO),
        OutOfMemory => Some(ACCEPT_BACKOFF),
        #[cfg(unix)]
        _ if matches!(
            err.raw_os_error(),
            Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS)
        ) =>
        {
            Some(ACCEPT_BACKOFF)
        }
        #[cfg(windows)]
        // WSAEMFILE and WSAENOBUFS.
        _ if matches!(err.raw_os_error(), Some(10024 | 10055)) => Some(ACCEPT_BACKOFF),
        _ => None,
    }
}

fn valid_host(host: &str) -> bool {
    host.len() <= dandelion_core::wire::MAX_DOMAIN_LEN
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
}

const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

enum ConnectError {
    Invalid,
    Rejected,
    Failed,
}

trait Duplex: AsyncRead + AsyncWrite + Unpin {}
impl<T: AsyncRead + AsyncWrite + Unpin> Duplex for T {}
type Remote = Box<dyn Duplex>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listener_distinguishes_peer_errors_resource_pressure_and_fatal_errors() {
        for kind in [
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::Interrupted,
        ] {
            assert_eq!(accept_retry_delay(&kind.into()), Some(Duration::ZERO));
        }
        assert_eq!(
            accept_retry_delay(&io::ErrorKind::InvalidInput.into()),
            None
        );
        assert_eq!(
            accept_retry_delay(&io::ErrorKind::OutOfMemory.into()),
            Some(ACCEPT_BACKOFF)
        );
        #[cfg(unix)]
        assert_eq!(
            accept_retry_delay(&io::Error::from_raw_os_error(libc::EMFILE)),
            Some(ACCEPT_BACKOFF)
        );
    }
}
