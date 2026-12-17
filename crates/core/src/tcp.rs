//! Outbound TCP dialing shared by local proxies and the gateway.

use futures_util::{stream::FuturesUnordered, StreamExt};
use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::net::TcpStream;

pub const DEFAULT_CONNECT_DELAY: Duration = Duration::from_millis(250);

/// Race resolved addresses, starting the next candidate on failure or after
/// the stagger delay. The caller applies policy and the overall deadline.
pub async fn connect_happy_eyeballs(
    ips: Vec<IpAddr>,
    port: u16,
    delay: Duration,
) -> io::Result<TcpStream> {
    if let [ip] = ips.as_slice() {
        return TcpStream::connect(SocketAddr::new(*ip, port)).await;
    }
    race(interleave_addrs(ips, port), delay, TcpStream::connect).await
}

/// Deduplicates and interleaves candidate addresses per RFC 8305 (IPv6 first, alternating families).
fn interleave_addrs(ips: Vec<IpAddr>, port: u16) -> Vec<SocketAddr> {
    let mut v6 = Vec::new();
    let mut v4 = Vec::new();
    for ip in ips {
        match ip {
            IpAddr::V6(_) => {
                if !v6.contains(&ip) {
                    v6.push(ip);
                }
            }
            IpAddr::V4(_) => {
                if !v4.contains(&ip) {
                    v4.push(ip);
                }
            }
        }
    }

    let mut out = Vec::with_capacity(v6.len() + v4.len());
    let mut i6 = v6.into_iter();
    let mut i4 = v4.into_iter();
    loop {
        match (i6.next(), i4.next()) {
            (Some(a), Some(b)) => {
                out.push(SocketAddr::new(a, port));
                out.push(SocketAddr::new(b, port));
            }
            (Some(a), None) => {
                out.push(SocketAddr::new(a, port));
                out.extend(i6.map(|ip| SocketAddr::new(ip, port)));
                break;
            }
            (None, Some(b)) => {
                out.push(SocketAddr::new(b, port));
                out.extend(i4.map(|ip| SocketAddr::new(ip, port)));
                break;
            }
            (None, None) => break,
        }
    }
    out
}

async fn race<F, Fut>(
    addrs: Vec<SocketAddr>,
    delay: Duration,
    mut connect_fn: F,
) -> io::Result<TcpStream>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = io::Result<TcpStream>>,
{
    let mut pending_addrs = addrs.into_iter();
    let Some(first) = pending_addrs.next() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no target addresses to connect",
        ));
    };
    if pending_addrs.len() == 0 {
        return connect_fn(first).await;
    }

    let mut attempts = FuturesUnordered::new();
    attempts.push(connect_fn(first));

    let stagger = tokio::time::sleep(delay);
    tokio::pin!(stagger);
    let mut timer_active = true;
    let mut last_err = None;

    loop {
        tokio::select! {
            biased;
            Some(res) = attempts.next() => match res {
                Ok(stream) => return Ok(stream),
                Err(err) => last_err = Some(err),
            },
            () = &mut stagger, if timer_active => {}
        }

        if let Some(next_addr) = pending_addrs.next() {
            attempts.push(connect_fn(next_addr));
            timer_active = pending_addrs.len() > 0;
            if timer_active {
                stagger.as_mut().reset(tokio::time::Instant::now() + delay);
            }
        } else if attempts.is_empty() {
            return Err(last_err.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::ConnectionRefused, "all addresses failed")
            }));
        } else {
            timer_active = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn interleaves_ipv6_first_and_deduplicates() {
        let ips = vec![
            "1.1.1.1".parse().unwrap(),
            "2606:4700::1".parse().unwrap(),
            "1.1.1.1".parse().unwrap(),
            "1.0.0.1".parse().unwrap(),
            "2606:4700::2".parse().unwrap(),
            "2606:4700::1".parse().unwrap(),
            "2606:4700::3".parse().unwrap(),
        ];

        let interleaved = interleave_addrs(ips, 443);
        let expected: Vec<SocketAddr> = [
            "[2606:4700::1]:443",
            "1.1.1.1:443",
            "[2606:4700::2]:443",
            "1.0.0.1:443",
            "[2606:4700::3]:443",
        ]
        .into_iter()
        .map(|s| s.parse().unwrap())
        .collect();
        assert_eq!(interleaved, expected);
    }

    #[tokio::test]
    async fn happy_eyeballs_fails_over_on_refused_and_connects_second_ip() {
        // Bind and drop a listener to allocate an unused port that immediately refuses connections.
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        let live_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = live_listener.accept().await.unwrap();
            let mut buf = [0u8; 5];
            sock.read_exact(&mut buf).await.unwrap();
            sock.write_all(&buf).await.unwrap();
        });

        let mut stream = tokio::time::timeout(
            Duration::from_secs(2),
            race(
                vec![closed_addr, live_addr],
                Duration::from_millis(500),
                TcpStream::connect,
            ),
        )
        .await
        .expect("timed out failing over to live listener")
        .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), live_addr);
        stream.write_all(b"ping!").await.unwrap();
        let mut out = [0u8; 5];
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut out))
            .await
            .expect("timed out reading echoed TCP bytes")
            .unwrap();
        assert_eq!(&out, b"ping!");
    }

    #[tokio::test]
    async fn happy_eyeballs_stagger_timer_races_stalled_first_candidate() {
        let live_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = live_listener.accept().await;
        });

        let fake_stalled: SocketAddr = "198.51.100.1:443".parse().unwrap();
        let start = tokio::time::Instant::now();
        let stream = tokio::time::timeout(
            Duration::from_secs(2),
            race(
                vec![fake_stalled, live_addr],
                Duration::from_millis(25),
                move |addr| async move {
                    if addr == fake_stalled {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                    TcpStream::connect(addr).await
                },
            ),
        )
        .await
        .expect("timed out racing stalled candidate")
        .unwrap();

        assert_eq!(stream.peer_addr().unwrap(), live_addr);
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn happy_eyeballs_stagger_timer_starts_concurrent_fallback_and_reports_error() {
        let first = "[::1]:443".parse().unwrap();
        let second = "127.0.0.1:443".parse().unwrap();
        let delay = Duration::from_millis(10);
        let start = tokio::time::Instant::now();
        let fallback_started = &tokio::sync::Notify::new();
        let connect = |addr| async move {
            if addr == first {
                // Only the stagger timer can start the fallback while this attempt is pending.
                fallback_started.notified().await;
                Err(io::ErrorKind::ConnectionRefused.into())
            } else {
                assert!(start.elapsed() >= delay);
                fallback_started.notify_one();
                Err(io::ErrorKind::AddrNotAvailable.into())
            }
        };

        let err = tokio::time::timeout(
            Duration::from_secs(2),
            race(vec![first, second], delay, connect),
        )
        .await
        .expect("timed out waiting for failed candidates")
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
    }
}
