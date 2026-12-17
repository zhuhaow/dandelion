use crate::{policy::OutboundPolicy, resolver::DnsResolver};
use dandelion_core::{
    tcp::{connect_happy_eyeballs, DEFAULT_CONNECT_DELAY},
    transport::PendingTcpStream,
    wire::{TargetAddr, TcpConnectReq, TcpConnectStatus},
};
use socket2::{SockRef, TcpKeepalive};
use std::{
    io::{self, IoSlice},
    net::IpAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    time::Instant,
};

/// Configuration parameters for [`handle_tcp`] and [`dial_target`].
#[derive(Debug, Clone, Copy)]
pub struct TcpProxyConfig {
    /// Total deadline covering both DNS lookup and TCP dialing.
    pub connect_timeout: Duration,
    /// Stagger delay (RFC 8305 Connection Attempt Delay) before dialing the next candidate IP.
    pub happy_eyeballs_delay: Duration,
    /// Optional TCP keepalive idle time and probe interval applied to outbound sockets.
    pub tcp_keepalive: Option<Duration>,
    /// Optional inactivity timeout closing idle TCP relays when no payload flows in either direction.
    pub idle_timeout: Option<Duration>,
}

impl Default for TcpProxyConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(10),
            happy_eyeballs_delay: DEFAULT_CONNECT_DELAY,
            tcp_keepalive: Some(Duration::from_secs(60)),
            idle_timeout: Some(Duration::from_secs(300)),
        }
    }
}

/// Dials a validated outbound TCP target using RFC 8305 Happy Eyeballs and enforces `policy`.
pub async fn handle_tcp(
    req: TcpConnectReq,
    pending: PendingTcpStream,
    policy: OutboundPolicy,
    resolver: Arc<dyn DnsResolver>,
    config: TcpProxyConfig,
) {
    let mut upstream = match dial_target(&req.addr, req.port, policy, &*resolver, config).await {
        Ok(stream) => stream,
        Err(status) => {
            tracing::debug!(
                addr = ?req.addr,
                port = req.port,
                status = ?status,
                "rejected TCP proxy request"
            );
            let _ = pending.reject(status).await;
            return;
        }
    };

    let Ok(mut client) = pending.accept().await else {
        return;
    };

    if let Err(err) = relay_bidirectional(&mut client, &mut upstream, config.idle_timeout).await {
        tracing::debug!(
            addr = ?req.addr,
            port = req.port,
            "TCP relay ended with error: {}",
            err
        );
    }
}

struct ActivityTracker {
    epoch: Instant,
    last_active_ns: AtomicU64,
}

impl ActivityTracker {
    fn new() -> Self {
        Self {
            epoch: Instant::now(),
            last_active_ns: AtomicU64::new(0),
        }
    }

    fn touch(&self) {
        let elapsed = self.epoch.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        self.last_active_ns.store(elapsed, Ordering::Release);
    }

    async fn wait_idle(&self, timeout: Duration) {
        loop {
            let last_ns = self.last_active_ns.load(Ordering::Acquire);
            let now = Instant::now();
            match self
                .epoch
                .checked_add(Duration::from_nanos(last_ns).saturating_add(timeout))
            {
                Some(deadline) if now < deadline => {
                    tokio::time::sleep_until(deadline).await;
                }
                None => {
                    tokio::time::sleep_until(now + timeout).await;
                }
                _ => return,
            }
        }
    }
}

struct TrackedStream<'a, S> {
    inner: &'a mut S,
    tracker: &'a ActivityTracker,
}

impl<S: AsyncRead + Unpin> AsyncRead for TrackedStream<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut *self.inner).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.tracker.touch();
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TrackedStream<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut *self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            if *n > 0 {
                self.tracker.touch();
            }
        }
        res
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut *self.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(n)) = &res {
            if *n > 0 {
                self.tracker.touch();
            }
        }
        res
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

async fn relay_bidirectional<C, U>(
    client: &mut C,
    upstream: &mut U,
    idle_timeout: Option<Duration>,
) -> io::Result<(u64, u64)>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let Some(timeout) = idle_timeout else {
        return tokio::io::copy_bidirectional(client, upstream).await;
    };

    let tracker = ActivityTracker::new();
    let mut tracked_upstream = TrackedStream {
        inner: upstream,
        tracker: &tracker,
    };
    tokio::select! {
        res = tokio::io::copy_bidirectional(client, &mut tracked_upstream) => res,
        () = tracker.wait_idle(timeout) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "TCP relay idle timeout",
        )),
    }
}

/// Resolves `addr` if needed, filters IPs by `policy`, and connects via Happy Eyeballs.
pub async fn dial_target(
    addr: &TargetAddr,
    port: u16,
    policy: OutboundPolicy,
    resolver: &dyn DnsResolver,
    config: TcpProxyConfig,
) -> Result<TcpStream, TcpConnectStatus> {
    if port == 0 {
        return Err(TcpConnectStatus::InvalidRequest);
    }

    let deadline = tokio::time::Instant::now() + config.connect_timeout;
    let direct_ip = match addr {
        TargetAddr::Ipv4(ip) => Some(IpAddr::V4(*ip)),
        TargetAddr::Ipv6(ip) => Some(IpAddr::V6(*ip)),
        TargetAddr::Domain(host) => host.parse::<IpAddr>().ok(),
    };
    let ips = if let Some(ip) = direct_ip {
        if !policy.is_ip_allowed(ip) {
            return Err(TcpConnectStatus::PolicyBlocked);
        }
        vec![ip]
    } else {
        let TargetAddr::Domain(host) = addr else {
            unreachable!();
        };
        let resolved = tokio::time::timeout_at(deadline, resolver.resolve(host))
            .await
            .map_err(|_| TcpConnectStatus::Timeout)?
            .map_err(|err| {
                tracing::debug!("TCP DNS lookup failed for {}:{}: {}", host, port, err);
                TcpConnectStatus::DialFailed
            })?;

        if resolved.is_empty() {
            return Err(TcpConnectStatus::DialFailed);
        }

        let allowed: Vec<IpAddr> = resolved
            .into_iter()
            .filter(|&ip| policy.is_ip_allowed(ip))
            .collect();
        if allowed.is_empty() {
            return Err(TcpConnectStatus::PolicyBlocked);
        }

        allowed
    };

    let stream = tokio::time::timeout_at(
        deadline,
        connect_happy_eyeballs(ips, port, config.happy_eyeballs_delay),
    )
    .await
    .map_err(|_| TcpConnectStatus::Timeout)?
    .map_err(|err| {
        tracing::debug!("TCP dial failed for {:?}:{}: {}", addr, port, err);
        TcpConnectStatus::DialFailed
    })?;

    configure_tcp_stream(&stream, config.tcp_keepalive);
    Ok(stream)
}

fn configure_tcp_stream(stream: &TcpStream, keepalive: Option<Duration>) {
    let _ = stream.set_nodelay(true);
    if let Some(time) = keepalive {
        let sock = SockRef::from(stream);
        let ka = TcpKeepalive::new().with_time(time).with_interval(time);
        let _ = sock.set_tcp_keepalive(&ka);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolver::{ResolveError, ResolveFuture};
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct StaticResolver {
        records: HashMap<String, Vec<IpAddr>>,
        delay: Duration,
    }

    impl StaticResolver {
        fn new(records: impl IntoIterator<Item = (&'static str, Vec<IpAddr>)>) -> Self {
            Self {
                records: records
                    .into_iter()
                    .map(|(k, v)| (k.to_owned(), v))
                    .collect(),
                delay: Duration::ZERO,
            }
        }
    }

    impl DnsResolver for StaticResolver {
        fn resolve<'a>(&'a self, host: &'a str) -> ResolveFuture<'a> {
            let ips = self.records.get(host).cloned();
            let delay = self.delay;
            Box::pin(async move {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                ips.ok_or_else(|| ResolveError::Lookup {
                    host: host.to_owned(),
                    reason: "nxdomain".to_owned(),
                })
            })
        }
    }

    #[tokio::test]
    async fn dial_target_enforces_policy_rebinding_and_timeout() {
        let resolver = StaticResolver::new([
            (
                "rebind.test",
                vec![
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
                    IpAddr::V6("::ffff:10.0.0.1".parse().unwrap()),
                ],
            ),
            ("nxdomain.test", vec![]),
        ]);

        // Port 0 rejected as invalid request, and private IPs / IP literals in Domain blocked.
        let err = dial_target(
            &TargetAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1)),
            0,
            OutboundPolicy::AllowAll,
            &resolver,
            TcpProxyConfig::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(err, TcpConnectStatus::InvalidRequest);

        let err = dial_target(
            &TargetAddr::Domain("127.0.0.1".to_owned()),
            80,
            OutboundPolicy::BlockNonGlobal,
            &resolver,
            TcpProxyConfig::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(err, TcpConnectStatus::PolicyBlocked);

        // Direct private IPv4 and IPv6 ULA/loopback blocked under BlockNonGlobal.
        let err = dial_target(
            &TargetAddr::Ipv4(Ipv4Addr::new(127, 0, 0, 1)),
            80,
            OutboundPolicy::BlockNonGlobal,
            &resolver,
            TcpProxyConfig::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(err, TcpConnectStatus::PolicyBlocked);

        let err = dial_target(
            &TargetAddr::Ipv6("fd00::1".parse().unwrap()),
            80,
            OutboundPolicy::BlockNonGlobal,
            &resolver,
            TcpProxyConfig::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(err, TcpConnectStatus::PolicyBlocked);

        // Domain resolving exclusively to blocked IPs returns PolicyBlocked.
        let err = dial_target(
            &TargetAddr::Domain("rebind.test".to_owned()),
            80,
            OutboundPolicy::BlockNonGlobal,
            &resolver,
            TcpProxyConfig::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(err, TcpConnectStatus::PolicyBlocked);

        // Empty or failed DNS resolution maps to DialFailed.
        let err = dial_target(
            &TargetAddr::Domain("nxdomain.test".to_owned()),
            80,
            OutboundPolicy::BlockNonGlobal,
            &resolver,
            TcpProxyConfig::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(err, TcpConnectStatus::DialFailed);

        // DNS timeout maps cleanly to TcpConnectStatus::Timeout.
        let mut slow_resolver = StaticResolver::new([("slow.test", vec![])]);
        slow_resolver.delay = Duration::from_millis(200);
        let cfg = TcpProxyConfig {
            connect_timeout: Duration::from_millis(30),
            ..TcpProxyConfig::default()
        };
        let err = dial_target(
            &TargetAddr::Domain("slow.test".to_owned()),
            80,
            OutboundPolicy::AllowAll,
            &slow_resolver,
            cfg,
        )
        .await
        .unwrap_err();
        assert_eq!(err, TcpConnectStatus::Timeout);
    }

    #[tokio::test]
    async fn relay_bidirectional_enforces_and_refreshes_idle_timeout() {
        // Idle relay times out once no traffic flows for `idle_timeout`.
        let (mut client_end, mut relay_client) = tokio::io::duplex(1024);
        let (mut upstream_end, mut relay_upstream) = tokio::io::duplex(1024);

        let relay_task = tokio::spawn(async move {
            relay_bidirectional(
                &mut relay_client,
                &mut relay_upstream,
                Some(Duration::from_millis(40)),
            )
            .await
        });

        client_end.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        upstream_end.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");

        // Keep the connection open without traffic past `idle_timeout`.
        let err = tokio::time::timeout(Duration::from_secs(2), relay_task)
            .await
            .expect("timed out waiting for idle TCP relay timeout")
            .unwrap()
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);

        // Periodic traffic resets the idle timer across multiple timeout windows.
        let (mut c2, mut rc2) = tokio::io::duplex(1024);
        let (mut u2, mut ru2) = tokio::io::duplex(1024);
        let relay2 = tokio::spawn(async move {
            relay_bidirectional(&mut rc2, &mut ru2, Some(Duration::from_millis(60))).await
        });

        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(30)).await;
            u2.write_all(b"tick").await.unwrap();
            let mut tick = [0u8; 4];
            c2.read_exact(&mut tick).await.unwrap();
            assert_eq!(&tick, b"tick");
        }
        c2.shutdown().await.unwrap();
        u2.shutdown().await.unwrap();
        let res = tokio::time::timeout(Duration::from_secs(2), relay2)
            .await
            .expect("timed out waiting for active relay completion")
            .unwrap();
        assert!(res.is_ok());

        // `idle_timeout: None` waits cleanly past short intervals until normal EOF.
        let (mut c3, mut rc3) = tokio::io::duplex(1024);
        let (mut u3, mut ru3) = tokio::io::duplex(1024);
        let relay3 =
            tokio::spawn(async move { relay_bidirectional(&mut rc3, &mut ru3, None).await });

        tokio::time::sleep(Duration::from_millis(40)).await;
        c3.write_all(b"done").await.unwrap();
        let mut out = [0u8; 4];
        u3.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"done");
        c3.shutdown().await.unwrap();
        u3.shutdown().await.unwrap();
        let res3 = tokio::time::timeout(Duration::from_secs(2), relay3)
            .await
            .expect("timed out waiting for non-expiring relay completion")
            .unwrap();
        assert!(res3.is_ok());
    }
}
