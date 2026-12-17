use super::{session::Session, *};
use dandelion_core::{
    auth::{ServerAuth, UserCredential},
    transport::{
        h2::{H2Config, H2Server},
        h3::{H3Config, H3Server},
        tls::{build_client_config_with_roots, build_server_config_from_pem},
        BoxFuture, PendingTcpStream, ServerHandler, UdpReceiver, UdpSender,
    },
    wire::TcpConnectReq,
};
use rustls::{RootCertStore, ServerConfig};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{
    future::{poll_fn, Future},
    io,
    task::Poll,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tokio::task::LocalSet;
use tokio::time::timeout;

#[derive(Default)]
struct Echo {
    channels: AtomicUsize,
    end_udp: Arc<Notify>,
}

impl ServerHandler for Echo {
    fn handle_tcp(
        &self,
        _: String,
        request: TcpConnectReq,
        pending: PendingTcpStream,
    ) -> BoxFuture<'static, ()> {
        Box::pin(async move {
            if request.addr == TargetAddr::Domain("refused.test".into()) {
                pending
                    .reject(dandelion_core::wire::TcpConnectStatus::DialFailed)
                    .await
                    .unwrap();
                return;
            }
            let stream = pending.accept().await.unwrap();
            let (mut read, mut write) = tokio::io::split(stream);
            let _ = tokio::io::copy(&mut read, &mut write).await;
        })
    }

    fn handle_udp(
        &self,
        _: String,
        mut tx: UdpSender,
        mut rx: UdpReceiver,
    ) -> BoxFuture<'static, ()> {
        self.channels.fetch_add(1, Ordering::Relaxed);
        let end = self.end_udp.clone();
        Box::pin(async move {
            loop {
                tokio::select! {
                    _ = end.notified() => break,
                    msg = rx.recv() => {
                        let Some(mut msg) = msg else { break };
                        msg.payload = Bytes::copy_from_slice(&msg.session_id.to_be_bytes());
                        if tx.try_send(msg).is_err() { break; }
                    }
                }
            }
        })
    }
}

struct Server {
    addr: SocketAddr,
    tls: Arc<ServerConfig>,
    client_tls: Arc<ClientConfig>,
    echo: Arc<Echo>,
}

impl Server {
    fn auth() -> ServerAuth {
        ServerAuth::new("/secret", [UserCredential::new("alice", "token")]).unwrap()
    }

    async fn h2() -> (Self, UdpSocket) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let tls = Arc::new(
            build_server_config_from_pem(
                cert.cert.pem().as_bytes(),
                cert.signing_key.serialize_pem().as_bytes(),
                vec![],
            )
            .unwrap(),
        );
        let client_tls = Arc::new(build_client_config_with_roots(roots, vec![]).unwrap());
        // An ephemeral TCP port can already be occupied on UDP.
        for _ in 0..16 {
            let server = H2Server::bind(
                ([127, 0, 0, 1], 0).into(),
                tls.clone(),
                Self::auth(),
                H2Config::default(),
            )
            .await
            .unwrap();
            let addr = server.local_addr().unwrap();
            let udp = match UdpSocket::bind(addr).await {
                Ok(socket) => socket,
                Err(err) if err.kind() == io::ErrorKind::AddrInUse => continue,
                Err(err) => panic!("UDP bind failed: {err}"),
            };
            let echo = Arc::new(Echo::default());
            let handler = echo.clone();
            tokio::spawn(async move { server.serve(handler).await.unwrap() });
            return (
                Self {
                    addr,
                    tls,
                    client_tls,
                    echo,
                },
                udp,
            );
        }
        panic!("no shared TCP/UDP port available");
    }

    fn start_quic(&self, udp: UdpSocket) {
        drop(udp);
        let server = H3Server::bind(
            self.addr,
            self.tls.clone(),
            Self::auth(),
            H3Config::default(),
        )
        .unwrap();
        let handler = self.echo.clone();
        tokio::spawn(async move { server.serve(handler).await.unwrap() });
    }

    fn config(&self, mode: TransportMode) -> GatewayConfig {
        let mut config = GatewayConfig::new(
            self.addr,
            ServerName::try_from("localhost").unwrap(),
            self.client_tls.clone(),
            ClientAuth::new("/secret", "token").unwrap(),
        );
        config.mode = mode;
        config
    }
}

fn local(port: u16) -> SocketAddr {
    ([10, 0, 0, 1], port).into()
}

async fn roundtrip(udp: &mut GatewayUdp<'_>, source: SocketAddr, domain: &str) -> u32 {
    let addr = TargetAddr::Domain(domain.into());
    udp.send(source, addr.clone(), 53, Bytes::new()).unwrap();
    let reply = timeout(Duration::from_secs(3), udp.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply.local, source);
    assert_eq!(reply.addr, addr);
    assert_eq!(reply.port, 53);
    u32::from_be_bytes(reply.payload[..].try_into().unwrap())
}

#[tokio::test]
async fn lazy_shared_tcp_and_udp_for_both_transports() {
    LocalSet::new()
        .run_until(async {
            let (srv, udp) = Server::h2().await;
            srv.start_quic(udp);
            for mode in [TransportMode::H2, TransportMode::Quic] {
                let client = GatewayClient::new(srv.config(mode));
                assert!(client.active_session().is_none());
                let (tcp, udp, warm) = tokio::join!(
                    client.open_tcp(TargetAddr::Domain("test.example".into()), 443),
                    client.open_udp(),
                    client.connect()
                );
                warm.unwrap();
                let mut udp = udp.unwrap();
                assert!(matches!(
                    client.open_udp().await,
                    Err(GatewayError::UdpInUse)
                ));
                let id = roundtrip(&mut udp, local(1234), "a.test").await;
                // Cancelling a receive in the driver's select loop permits the next send.
                assert!(timeout(Duration::from_millis(5), udp.recv()).await.is_err());
                let mut tcp = tcp.unwrap();
                assert_eq!(
                    matches!(*client.active_session().unwrap(), Session::H2(_)),
                    mode == TransportMode::H2
                );
                tcp.write_all(b"echo").await.unwrap();
                let mut data = [0; 4];
                timeout(Duration::from_secs(2), tcp.read_exact(&mut data))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(&data, b"echo");
                assert_eq!(roundtrip(&mut udp, local(1234), "b.test").await, id);
                let other = roundtrip(&mut udp, local(1235), "a.test").await;
                assert_ne!(other, id);
                drop(udp);
                let mut reopened = client.open_udp().await.unwrap();
                assert_eq!(roundtrip(&mut reopened, local(1235), "a.test").await, other);
            }
            assert_eq!(srv.echo.channels.load(Ordering::Relaxed), 2);
        })
        .await;
}

#[tokio::test]
async fn one_session_supports_1023_tcp_streams_and_udp() {
    LocalSet::new()
        .run_until(async {
            let (srv, udp) = Server::h2().await;
            srv.start_quic(udp);
            // H2 keeps a UDP stream open. QUIC used one stream for H3 auth
            // and Quinn batches updates to the peer's stream credit.
            let count = 1024 - 1;
            for mode in [TransportMode::H2, TransportMode::Quic] {
                let client = GatewayClient::new(srv.config(mode));
                timeout(Duration::from_secs(30), async {
                    let mut udp = client.open_udp().await.unwrap();
                    let mut streams = Vec::with_capacity(count);
                    for _ in 0..count {
                        let target = TargetAddr::Domain("echo.test".into());
                        streams.push(client.open_tcp(target, 443).await.unwrap());
                    }
                    // open_tcp is optimistic. Keep every stream open until the
                    // server confirms that all of them reached the handler.
                    for stream in &mut streams {
                        stream.wait_connected().await.unwrap();
                    }
                    roundtrip(&mut udp, local(1234), "a.test").await;
                })
                .await
                .unwrap_or_else(|_| panic!("{mode:?} stalled with {count} TCP streams"));
            }
            assert_eq!(srv.echo.channels.load(Ordering::Relaxed), 2);
        })
        .await;
}

#[tokio::test]
async fn auto_falls_back_then_retries_quic_after_udp_ends() {
    LocalSet::new()
        .run_until(async {
            let (srv, silent) = Server::h2().await;
            let mut config = srv.config(TransportMode::Auto);
            config.quic_timeout = Duration::from_millis(500);
            let client = GatewayClient::new(config);
            let mut udp = client.open_udp().await.unwrap();
            assert_eq!(roundtrip(&mut udp, local(1111), "a.test").await, 1);
            let old = client.active_session().unwrap();
            assert!(matches!(*old, Session::H2(_)));
            srv.start_quic(silent);
            assert_eq!(roundtrip(&mut udp, local(1112), "b.test").await, 2);
            srv.echo.end_udp.notify_one();
            assert!(timeout(Duration::from_secs(2), udp.recv())
                .await
                .unwrap()
                .is_none());
            assert!(matches!(*client.state.borrow(), ConnectionState::Idle));
            let mut next = client.open_udp().await.unwrap();
            assert_eq!(
                udp.send(
                    local(1112),
                    TargetAddr::Domain("a.test".into()),
                    53,
                    Bytes::new()
                ),
                Err(dandelion_core::transport::UdpSendError::Closed)
            );
            drop(udp);
            assert!(matches!(
                client.open_udp().await,
                Err(GatewayError::UdpInUse)
            ));
            assert_eq!(roundtrip(&mut next, local(1112), "b.test").await, 1);
            client.invalidate_session(&old);
            assert!(matches!(
                *client.active_session().unwrap(),
                Session::Quic(_)
            ));
        })
        .await;
}

#[tokio::test]
async fn shared_rejection_does_not_fallback_or_cache_failure() {
    LocalSet::new()
        .run_until(async {
            let (srv, udp) = Server::h2().await;
            srv.start_quic(udp);
            for mode in [TransportMode::Auto, TransportMode::H2] {
                let mut config = srv.config(mode);
                config.auth = ClientAuth::new("/secret", "bad-token").unwrap();
                let client = GatewayClient::new(config);
                let (a, b) = tokio::join!(client.connect(), client.connect());
                let (Err(GatewayError::Connect(a)), Err(GatewayError::Connect(b))) = (a, b) else {
                    panic!("expected connection failure");
                };
                assert!(Arc::ptr_eq(&a, &b));
                match mode {
                    TransportMode::Auto => assert!(matches!(*a, TransportError::AuthFailed)),
                    _ => assert!(matches!(*a, TransportError::UdpProxyRejected)),
                }
                let Err(GatewayError::Connect(retry)) = client.connect().await else {
                    panic!("expected a new connection attempt");
                };
                assert!(!Arc::ptr_eq(&a, &retry));
            }
        })
        .await;
}

#[tokio::test]
async fn forced_quic_timeout_never_uses_available_h2() {
    LocalSet::new().run_until(async {
    let (srv, _silent) = Server::h2().await;
    let mut config = srv.config(TransportMode::Quic);
    config.quic_timeout = Duration::from_millis(50);
    let client = GatewayClient::new(config);
    let Err(GatewayError::Connect(e)) = client.connect().await else {
        panic!("expected timeout");
    };
    assert!(matches!(e.as_ref(), TransportError::Io(err) if err.kind() == io::ErrorKind::TimedOut));
    assert_eq!(srv.echo.channels.load(Ordering::Relaxed), 0);
    }).await;
}

#[tokio::test]
async fn quic_certificate_failure_does_not_retry_over_tcp() {
    LocalSet::new()
        .run_until(async {
            let (srv, udp) = Server::h2().await;
            srv.start_quic(udp);
            let mut config = srv.config(TransportMode::Auto);
            config.server_name = ServerName::try_from("wrong.test").unwrap();
            let client = GatewayClient::new(config);
            let Err(GatewayError::Connect(err)) = client.connect().await else {
                panic!("expected TLS error");
            };
            assert!(matches!(*err, TransportError::Tls(_)), "{err}");
        })
        .await;
}

#[tokio::test]
async fn cancelling_first_waiter_preserves_shared_attempt() {
    LocalSet::new()
        .run_until(async {
            let (srv, _udp) = Server::h2().await;
            let client = GatewayClient::new(srv.config(TransportMode::H2));
            let mut callers: Vec<_> = (0..100).map(|_| Box::pin(client.connect())).collect();
            // Enrol the entire batch before the runtime can service the first handshake.
            poll_fn(|cx| {
                for caller in &mut callers {
                    assert!(caller.as_mut().poll(cx).is_pending());
                }
                Poll::Ready(())
            })
            .await;
            drop(callers.remove(0));
            timeout(Duration::from_secs(3), async {
                for caller in callers {
                    caller.await.unwrap();
                }
            })
            .await
            .unwrap();
            assert_eq!(srv.echo.channels.load(Ordering::Relaxed), 1);
        })
        .await;
}

#[tokio::test]
async fn fallback_keeps_original_deadline_without_waiters() {
    LocalSet::new()
        .run_until(async {
            let (srv, silent) = Server::h2().await;
            let mut config = srv.config(TransportMode::Auto);
            config.quic_timeout = Duration::from_secs(30);
            let client = std::rc::Rc::new(GatewayClient::new(config));
            let first = tokio::task::spawn_local({
                let client = client.clone();
                async move { client.connect().await }
            });
            // Ensure QUIC is in flight before cancelling the only request.
            timeout(Duration::from_secs(3), silent.recv_from(&mut [0; 1500]))
                .await
                .unwrap()
                .unwrap();
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(20)).await;
            first.abort();
            assert!(first.await.unwrap_err().is_cancelled());
            tokio::time::advance(Duration::from_secs(11)).await;
            tokio::time::resume();

            // H2 must complete without another request driving the attempt.
            timeout(Duration::from_secs(3), async {
                while client.active_session().is_none() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
            let session = client.active_session().unwrap();
            assert!(matches!(*session, Session::H2(_)));
            client.connect().await.unwrap();
            assert!(std::rc::Rc::ptr_eq(
                &session,
                &client.active_session().unwrap()
            ));
            assert_eq!(srv.echo.channels.load(Ordering::Relaxed), 1);
        })
        .await;
}

#[tokio::test]
async fn udp_open_retries_after_failed_attempt() {
    LocalSet::new()
        .run_until(async {
            let (srv, silent) = Server::h2().await;
            let mut config = srv.config(TransportMode::Quic);
            config.quic_timeout = Duration::from_millis(500);
            let client = GatewayClient::new(config);
            assert!(matches!(
                client.open_udp().await,
                Err(GatewayError::Connect(_))
            ));
            assert!(client.active_session().is_none());
            srv.start_quic(silent);
            let mut udp = client.open_udp().await.unwrap();
            assert_eq!(roundtrip(&mut udp, local(1234), "a.test").await, 1);
            assert_eq!(srv.echo.channels.load(Ordering::Relaxed), 1);
        })
        .await;
}

#[tokio::test]
async fn dropping_client_cancels_dial_without_waiters() {
    LocalSet::new()
        .run_until(async {
            let (srv, silent) = Server::h2().await;
            let mut config = srv.config(TransportMode::Quic);
            config.quic_timeout = Duration::from_secs(30);
            let client = GatewayClient::new(config);
            let dial_config = Rc::downgrade(&client.config);
            let mut packet = [0; 1500];
            tokio::select! {
                result = client.connect() => panic!("unexpected dial result: {result:?}"),
                packet = timeout(Duration::from_secs(3), silent.recv_from(&mut packet)) => {
                    packet.unwrap().unwrap();
                }
            }
            assert!(matches!(
                *client.state.borrow(),
                ConnectionState::Connecting(_)
            ));
            drop(client);
            // The outstanding dial owns the last reference until cancellation runs.
            timeout(Duration::from_secs(1), async {
                while dial_config.upgrade().is_some() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        })
        .await;
}

pub(crate) async fn echo_gateway(mode: TransportMode) -> GatewayClient {
    let (server, udp) = Server::h2().await;
    if mode == TransportMode::Quic {
        server.start_quic(udp);
    }
    GatewayClient::new(server.config(mode))
}

pub(crate) async fn silent_quic_gateway() -> (GatewayClient, UdpSocket) {
    let (server, silent) = Server::h2().await;
    let mut config = server.config(TransportMode::Quic);
    config.quic_timeout = Duration::from_secs(30);
    (GatewayClient::new(config), silent)
}
