use super::{
    stream::{collect_body, next_frame, H2Body, H2UdpSender},
    H2ClientSession, H2Config, H2Server, H2_ALPN, HTTP1_ALPN,
};
use crate::{
    auth::{ClientAuth, ServerAuth, UserCredential},
    transport::{
        test_udp_message, tls::test_certs::test_server_and_client_tls, BoxFuture, PendingTcpStream,
        ProxyStream, ServerHandler, TransportError, UdpReceiver, UdpSendError, UdpSender,
        DECOY_BODY, MAX_TCP_REQ_BYTES,
    },
    wire::{
        try_decode_udp_frame, TargetAddr, TcpConnectReq, TcpConnectResp, TcpConnectStatus,
        UdpMessage, WireError, MAX_PADDING_LEN, MAX_UDP_PAYLOAD_LEN,
    },
};
use bytes::{Bytes, BytesMut};
use futures_channel::mpsc as futures_mpsc;
use http::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::{pki_types::ServerName, ClientConfig};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{oneshot, Notify},
};
use tokio_rustls::TlsConnector;

struct TestHandler {
    tcp_users: tokio::sync::mpsc::UnboundedSender<(String, TargetAddr, u16)>,
    reject_port: Option<u16>,
    reject_status: TcpConnectStatus,
    drop_first_udp: AtomicBool,
    udp_dropped: Option<Arc<Notify>>,
}

impl TestHandler {
    fn new(tcp_users: tokio::sync::mpsc::UnboundedSender<(String, TargetAddr, u16)>) -> Self {
        Self {
            tcp_users,
            reject_port: None,
            reject_status: TcpConnectStatus::PolicyBlocked,
            drop_first_udp: AtomicBool::new(false),
            udp_dropped: None,
        }
    }
}

impl ServerHandler for TestHandler {
    fn handle_tcp(
        &self,
        user_id: String,
        req: TcpConnectReq,
        pending: PendingTcpStream,
    ) -> BoxFuture<'static, ()> {
        let _ = self.tcp_users.send((user_id, req.addr, req.port));
        let reject_port = self.reject_port;
        let reject_status = self.reject_status;
        Box::pin(async move {
            if reject_port == Some(req.port) {
                let _ = pending.reject(reject_status).await;
                return;
            }
            let Ok(mut stream) = pending.accept().await else {
                return;
            };
            let mut buf = [0u8; 4096];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if stream.write_all(&buf[..n]).await.is_err() {
                            return;
                        }
                    }
                    Err(_) => return,
                }
            }
            // After client closes its write half, echo a sentinel trailer before closing.
            let _ = stream.write_all(b"EOF-ACK").await;
            let _ = stream.shutdown().await;
        })
    }

    fn handle_udp(
        &self,
        _user_id: String,
        mut tx: UdpSender,
        mut rx: UdpReceiver,
    ) -> BoxFuture<'static, ()> {
        let should_drop = self
            .drop_first_udp
            .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
            .is_ok();
        let dropped_notify = self.udp_dropped.clone();
        Box::pin(async move {
            if should_drop {
                drop(tx);
                drop(rx);
                if let Some(notify) = dropped_notify {
                    notify.notify_one();
                }
                return;
            }
            while let Some(msg) = rx.recv().await {
                if tx.try_send(msg).is_err() {
                    break;
                }
            }
        })
    }
}

struct ServerGuard {
    addr: SocketAddr,
    shutdown: Option<oneshot::Sender<()>>,
    client_tls: Arc<ClientConfig>,
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

async fn spawn_test_server(handler: TestHandler) -> (ServerGuard, ClientAuth, ClientAuth) {
    let (server_tls, client_tls) = test_server_and_client_tls(
        vec![H2_ALPN.to_vec(), HTTP1_ALPN.to_vec()],
        vec![H2_ALPN.to_vec()],
    );
    let auth = ServerAuth::new(
        "/secret",
        [
            UserCredential::new("alice", "tok-alice"),
            UserCredential::new("bob", "tok-bob"),
        ],
    )
    .unwrap();

    let server = H2Server::bind(
        ([127, 0, 0, 1], 0).into(),
        server_tls,
        auth,
        H2Config::default(),
    )
    .await
    .unwrap();
    let addr = server.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = server
            .serve_with_shutdown(Arc::new(handler), async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    let alice = ClientAuth::new("/secret", "tok-alice").unwrap();
    let bob = ClientAuth::new("/secret", "tok-bob").unwrap();
    let guard = ServerGuard {
        addr,
        shutdown: Some(shutdown_tx),
        client_tls,
    };
    (guard, alice, bob)
}

async fn connect_raw_h2(srv: &ServerGuard) -> hyper::client::conn::http2::SendRequest<H2Body> {
    let tcp = TcpStream::connect(srv.addr).await.unwrap();
    let tls = TlsConnector::from(srv.client_tls.clone())
        .connect(localhost_name(), tcp)
        .await
        .unwrap();
    let (sender, conn) =
        hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .handshake(TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(conn);
    sender
}

fn localhost_name() -> ServerName<'static> {
    ServerName::try_from("localhost").unwrap()
}

#[tokio::test]
async fn direct_tcp_without_pre_auth_identifies_multiple_users_and_optional_auth_ok() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let (srv, alice_auth, bob_auth) = spawn_test_server(TestHandler::new(tx)).await;

    // Optional `/v1/auth` endpoint returns 200 OK + bounded random padding.
    let mut h2_sender = connect_raw_h2(&srv).await;
    let mut auth_req = Request::builder()
        .method(Method::POST)
        .uri("https://localhost/secret/v1/auth")
        .body(H2Body::full(Bytes::from_static(b"pad")))
        .unwrap();
    alice_auth.apply_headers(auth_req.headers_mut());
    let auth_resp = h2_sender.send_request(auth_req).await.unwrap();
    assert_eq!(auth_resp.status(), StatusCode::OK);
    let auth_body = collect_body(auth_resp.into_body()).await.unwrap();
    assert!(auth_body.len() <= MAX_PADDING_LEN as usize);

    // Direct TCP proxy without calling `/v1/auth` first works for multiple independent users.
    let alice = H2ClientSession::connect(
        srv.addr,
        localhost_name(),
        srv.client_tls.clone(),
        alice_auth,
        H2Config::default(),
    )
    .await
    .unwrap();
    let bob = H2ClientSession::connect(
        srv.addr,
        localhost_name(),
        srv.client_tls.clone(),
        bob_auth,
        H2Config::default(),
    )
    .await
    .unwrap();

    let mut s_alice = alice
        .open_tcp(TargetAddr::Domain("example.com".into()), 443)
        .await
        .unwrap();
    s_alice.shutdown().await.unwrap();
    let mut ack_a = Vec::new();
    s_alice.read_to_end(&mut ack_a).await.unwrap();
    assert_eq!(ack_a, b"EOF-ACK");

    let mut s_bob = bob
        .open_tcp(TargetAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1)), 80)
        .await
        .unwrap();
    s_bob.shutdown().await.unwrap();
    let mut ack_b = Vec::new();
    s_bob.read_to_end(&mut ack_b).await.unwrap();
    assert_eq!(ack_b, b"EOF-ACK");

    let mut seen = vec![rx.recv().await.unwrap(), rx.recv().await.unwrap()];
    seen.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        seen,
        vec![
            (
                "alice".to_owned(),
                TargetAddr::Domain("example.com".into()),
                443
            ),
            (
                "bob".to_owned(),
                TargetAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1)),
                80
            ),
        ]
    );
}

#[tokio::test]
async fn probes_and_unauthenticated_requests_return_404_decoy() {
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let (srv, alice_auth, _) = spawn_test_server(TestHandler::new(tx)).await;

    // 1. Wrong token fails on first TCP read or during UDP open.
    let wrong_auth = ClientAuth::new("/secret", "wrong-tok").unwrap();
    let bad_sess = H2ClientSession::connect(
        srv.addr,
        localhost_name(),
        srv.client_tls.clone(),
        wrong_auth,
        H2Config::default(),
    )
    .await
    .unwrap();

    let mut bad_tcp = bad_sess
        .open_tcp(TargetAddr::Domain("example.com".into()), 443)
        .await
        .unwrap();
    let mut tmp = [0u8; 32];
    let err = bad_tcp.read(&mut tmp).await.unwrap_err();
    let inner = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<TransportError>())
        .expect("inner TransportError");
    assert!(matches!(inner, TransportError::UnexpectedStatus(404)));

    assert!(matches!(
        bad_sess.open_udp().await,
        Err(TransportError::UdpProxyRejected)
    ));

    // 2. Direct HTTP/2 probes (unauthenticated, unversioned, wrong version, oversized /v1/auth).
    let mut h2_sender = connect_raw_h2(&srv).await;
    let oversized_padding = Bytes::from(vec![0xaa; MAX_PADDING_LEN as usize + 1]);

    for (method, path, send_auth, body) in [
        (Method::GET, "/", false, Bytes::new()),
        (Method::POST, "/secret/v1/auth", false, Bytes::new()),
        (Method::POST, "/secret/v1/tcp", false, Bytes::new()),
        (Method::POST, "/secret/v1/udp", false, Bytes::new()),
        (Method::POST, "/secret/auth", true, Bytes::new()),
        (Method::POST, "/secret/tcp", true, Bytes::new()),
        (Method::POST, "/secret/ip", true, Bytes::new()),
        (Method::POST, "/secret/v2/tcp", true, Bytes::new()),
        (Method::POST, "/secret/v1/auth", true, oversized_padding),
    ] {
        let mut req = Request::builder()
            .method(method)
            .uri(format!("https://localhost{path}"))
            .body(H2Body::full(body))
            .unwrap();
        if send_auth {
            alice_auth.apply_headers(req.headers_mut());
        }
        let resp = h2_sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), 404, "expected 404 decoy for {path}");
        let body = collect_body(resp.into_body()).await.unwrap();
        assert_eq!(body.as_ref(), DECOY_BODY);
    }

    // 3. HTTP/1.1 probes (even with valid secret v1 path & token) return 404 decoy.
    let mut h1_tls_cfg = (*srv.client_tls).clone();
    h1_tls_cfg.alpn_protocols = vec![HTTP1_ALPN.to_vec()];
    let h1_tcp = TcpStream::connect(srv.addr).await.unwrap();
    let h1_tls = TlsConnector::from(Arc::new(h1_tls_cfg))
        .connect(localhost_name(), h1_tcp)
        .await
        .unwrap();
    let (mut h1_sender, h1_conn) = hyper::client::conn::http1::handshake(TokioIo::new(h1_tls))
        .await
        .unwrap();
    tokio::spawn(h1_conn);

    for (method, path, send_auth) in [
        (Method::GET, "/", false),
        (Method::POST, "/secret/v1/auth", true),
        (Method::POST, "/secret/v1/tcp", true),
    ] {
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "localhost")
            .body(H2Body::full(Bytes::new()))
            .unwrap();
        if send_auth {
            alice_auth.apply_headers(req.headers_mut());
        }
        let resp = h1_sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), 404);
        assert_eq!(
            collect_body(resp.into_body()).await.unwrap().as_ref(),
            DECOY_BODY
        );
    }
}

#[tokio::test]
async fn tcp_proxy_optimistic_0rtt_rejection_concurrent_echo_backpressure_and_half_close() {
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let mut handler = TestHandler::new(tx);
    handler.reject_port = Some(9999);
    handler.reject_status = TcpConnectStatus::PolicyBlocked;

    let (srv, alice_auth, _) = spawn_test_server(handler).await;
    let session = Arc::new(
        H2ClientSession::connect(
            srv.addr,
            localhost_name(),
            srv.client_tls.clone(),
            alice_auth,
            H2Config::default(),
        )
        .await
        .unwrap(),
    );

    // Invalid local target fails upfront before sending an HTTP/2 request.
    let invalid = session
        .open_tcp(TargetAddr::Ipv4(Ipv4Addr::new(10, 0, 0, 1)), 0)
        .await;
    assert!(matches!(
        invalid,
        Err(TransportError::Wire(WireError::InvalidPort))
    ));

    // Optimistic 0-RTT open_tcp returns immediately; server rejection surfaces on first read.
    let mut rejected = session
        .open_tcp(TargetAddr::Ipv4(Ipv4Addr::new(10, 0, 0, 1)), 9999)
        .await
        .unwrap();
    rejected
        .write_all(b"optimistic-first-flight")
        .await
        .unwrap();
    let mut tmp = [0u8; 64];
    let err = rejected.read(&mut tmp).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    let inner = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<TransportError>())
        .expect("inner TransportError");
    assert!(matches!(
        inner,
        TransportError::TcpConnectRejected(TcpConnectStatus::PolicyBlocked)
    ));

    // 4 concurrent streams concurrently writing & reading 640KB (> 32 * 16KB channel buffer)
    // to exercise bidirectional flow control backpressure + half-close sentinel verification.
    let mut joins = Vec::new();
    for idx in 0u8..4 {
        let sess = session.clone();
        joins.push(tokio::spawn(async move {
            let stream: ProxyStream = sess
                .open_tcp(
                    TargetAddr::Domain(format!("s{idx}.example.com").into()),
                    443,
                )
                .await
                .unwrap();
            let (mut reader, mut writer) = tokio::io::split(stream);
            let payload = vec![idx.wrapping_add(1); 640 * 1024];
            let write_payload = payload.clone();

            let write_task = tokio::spawn(async move {
                writer.write_all(&write_payload).await.unwrap();
                writer.shutdown().await.unwrap();
            });

            let mut received = Vec::new();
            reader.read_to_end(&mut received).await.unwrap();
            write_task.await.unwrap();

            let mut expected = payload;
            expected.extend_from_slice(b"EOF-ACK");
            assert_eq!(received, expected);
        }));
    }

    for j in joins {
        j.await.unwrap();
    }
}

#[tokio::test]
async fn tcp_handshake_with_coalesced_payload_exceeding_max_handshake() {
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let (srv, alice_auth, _) = spawn_test_server(TestHandler::new(tx)).await;
    let mut h2_sender = connect_raw_h2(&srv).await;

    // Directly send POST /secret/v1/tcp without prior /v1/auth, coalescing > MAX_TCP_REQ_BYTES.
    let coalesced_payload = vec![0x5a; 4096];
    let mut req_buf = BytesMut::new();
    TcpConnectReq::new(
        TargetAddr::Domain("coalesced.example".into()),
        443,
        Bytes::new(),
    )
    .encode(&mut req_buf)
    .unwrap();
    req_buf.extend_from_slice(&coalesced_payload);
    assert!(req_buf.len() > MAX_TCP_REQ_BYTES);

    let mut tcp_req = Request::builder()
        .method(Method::POST)
        .uri("https://localhost/secret/v1/tcp")
        .body(H2Body::full(req_buf.freeze()))
        .unwrap();
    alice_auth.apply_headers(tcp_req.headers_mut());
    let tcp_resp = h2_sender.send_request(tcp_req).await.unwrap();
    assert_eq!(tcp_resp.status(), StatusCode::OK);

    let mut resp_bytes = BytesMut::from(collect_body(tcp_resp.into_body()).await.unwrap().as_ref());
    let decoded = TcpConnectResp::try_decode(&mut resp_bytes)
        .unwrap()
        .unwrap();
    assert_eq!(decoded.status, TcpConnectStatus::Ok);

    let mut expected = coalesced_payload;
    expected.extend_from_slice(b"EOF-ACK");
    assert_eq!(resp_bytes.as_ref(), expected.as_slice());
}

#[tokio::test]
async fn udp_proxy_bidirectional_messages_and_duplicate_rejected() {
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let (srv, alice_auth, _) = spawn_test_server(TestHandler::new(tx)).await;
    let session = H2ClientSession::connect(
        srv.addr,
        localhost_name(),
        srv.client_tls.clone(),
        alice_auth,
        H2Config::default(),
    )
    .await
    .unwrap();

    let (mut udp_tx, mut udp_rx) = session.open_udp().await.unwrap();

    let messages = [
        UdpMessage::new(
            1,
            TargetAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1)),
            53,
            Bytes::new(),
        ),
        UdpMessage::new(
            2,
            TargetAddr::Domain("quic.example.org".into()),
            443,
            Bytes::from(vec![0x22; 1280]),
        ),
        UdpMessage::new(
            3,
            TargetAddr::Ipv6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
            3478,
            Bytes::from(vec![0x33; MAX_UDP_PAYLOAD_LEN]),
        ),
    ];
    for msg in &messages {
        udp_tx.try_send(msg.clone()).unwrap();
    }

    for expected in &messages {
        let echoed = tokio::time::timeout(Duration::from_secs(2), udp_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&echoed, expected);
    }

    // Opening a second concurrent /v1/udp stream on the same H2 connection is rejected (404 decoy).
    assert!(matches!(
        session.open_udp().await,
        Err(TransportError::UdpProxyRejected)
    ));

    assert!(!session.is_closed());
    session.close();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(session.is_closed());
}

#[tokio::test]
async fn udp_proxy_releases_active_slot_when_handler_exits_idle() {
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let exited = Arc::new(Notify::new());
    let mut handler = TestHandler::new(tx);
    handler.drop_first_udp = AtomicBool::new(true);
    handler.udp_dropped = Some(exited.clone());

    let (srv, alice_auth, _) = spawn_test_server(handler).await;
    let session = H2ClientSession::connect(
        srv.addr,
        localhost_name(),
        srv.client_tls.clone(),
        alice_auth,
        H2Config::default(),
    )
    .await
    .unwrap();

    // Keep the first UDP handles alive and idle while the server handler drops its side.
    let (_idle_tx, mut _idle_rx) = session.open_udp().await.unwrap();
    exited.notified().await;

    let (mut udp_tx2, mut udp_rx2) = tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            let (mut tx2, mut rx2) = match session.open_udp().await {
                Ok(handles) => handles,
                Err(TransportError::UdpProxyRejected) => {
                    tokio::task::yield_now().await;
                    continue;
                }
                Err(err) => panic!("{err}"),
            };
            let probe = test_udp_message(7, 16, 0x77);
            tx2.try_send(probe.clone()).unwrap();
            if let Some(echoed) = rx2.recv().await {
                assert_eq!(echoed, probe);
                break (tx2, rx2);
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("udp_active did not release after idle handler exit");

    let msg = test_udp_message(8, 32, 0x88);
    udp_tx2.try_send(msg.clone()).unwrap();
    let echoed = tokio::time::timeout(Duration::from_secs(2), udp_rx2.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, msg);
}

#[tokio::test]
async fn udp_sender_validates_tail_drops_and_counts_when_full() {
    let (tx, rx) = futures_mpsc::channel(2 - 1);
    let mut sender = UdpSender::from_h2(H2UdpSender::new(tx));
    let mut body = H2Body::udp_messages(rx);

    assert_eq!(
        sender.try_send(UdpMessage::new(
            1,
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            0,
            Bytes::new(),
        )),
        Err(UdpSendError::InvalidMessage)
    );
    assert_eq!(
        sender.try_send(test_udp_message(1, MAX_UDP_PAYLOAD_LEN + 1, 0xff)),
        Err(UdpSendError::InvalidMessage)
    );
    assert_eq!(
        sender.try_send(UdpMessage::new(
            1,
            TargetAddr::Domain("".into()),
            53,
            Bytes::new(),
        )),
        Err(UdpSendError::InvalidMessage)
    );
    assert_eq!(sender.dropped_count(), 0);

    let m1 = test_udp_message(10, 20, 0x11);
    let m2 = test_udp_message(11, 24, 0x22);
    let m3 = test_udp_message(12, 28, 0x33);
    let m4 = test_udp_message(13, 32, 0x44);

    sender.try_send(m1.clone()).unwrap();
    sender.try_send(m2.clone()).unwrap();
    assert_eq!(sender.try_send(m3), Err(UdpSendError::Full));
    assert_eq!(sender.dropped_count(), 1);
    assert!(!sender.is_closed());

    let frame = next_frame(&mut body)
        .await
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    let mut decoded = BytesMut::from(frame.as_ref());
    assert_eq!(try_decode_udp_frame(&mut decoded).unwrap(), Some(m1));
    assert_eq!(try_decode_udp_frame(&mut decoded).unwrap(), Some(m2));
    assert!(decoded.is_empty());

    sender.try_send(m4.clone()).unwrap();
    let frame2 = next_frame(&mut body)
        .await
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    let mut decoded2 = BytesMut::from(frame2.as_ref());
    assert_eq!(try_decode_udp_frame(&mut decoded2).unwrap(), Some(m4));
    assert!(decoded2.is_empty());

    drop(body);
    assert!(sender.is_closed());
    assert_eq!(
        sender.try_send(test_udp_message(14, 20, 0x55)),
        Err(UdpSendError::Closed)
    );
}

#[tokio::test]
async fn acme_tls_alpn_terminates_cleanly_while_h2_traffic_works() {
    use crate::transport::tls::{
        self, build_client_config_with_roots, build_server_config_with_resolver, ring_provider,
        test_certs::{TEST_CA_CERT_PEM, TEST_CERT_PEM, TEST_KEY_PEM},
    };
    use rustls::{
        pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
        server::{ClientHello, ResolvesServerCert},
        sign::CertifiedKey,
        RootCertStore,
    };

    #[derive(Debug)]
    struct StaticResolver(Arc<CertifiedKey>);

    impl ResolvesServerCert for StaticResolver {
        fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    let certs: Vec<_> = CertificateDer::pem_slice_iter(TEST_CERT_PEM)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(TEST_KEY_PEM).unwrap();
    let ck = Arc::new(CertifiedKey::from_der(certs, key, &ring_provider()).unwrap());

    let server_tls = Arc::new(
        build_server_config_with_resolver(
            Arc::new(StaticResolver(ck)),
            vec![
                H2_ALPN.to_vec(),
                HTTP1_ALPN.to_vec(),
                tls::ACME_TLS_ALPN.to_vec(),
            ],
        )
        .unwrap(),
    );

    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(TEST_CA_CERT_PEM) {
        roots.add(cert.unwrap()).unwrap();
    }
    let acme_client_tls = Arc::new(
        build_client_config_with_roots(roots.clone(), vec![tls::ACME_TLS_ALPN.to_vec()]).unwrap(),
    );
    let h2_client_tls =
        Arc::new(build_client_config_with_roots(roots, vec![H2_ALPN.to_vec()]).unwrap());

    let auth = ServerAuth::new("/secret", [UserCredential::new("alice", "tok-alice")]).unwrap();
    let server = H2Server::bind(
        ([127, 0, 0, 1], 0).into(),
        server_tls,
        auth,
        H2Config::default(),
    )
    .await
    .unwrap();
    let addr = server.local_addr().unwrap();
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = server
            .serve_with_shutdown(Arc::new(TestHandler::new(tx)), async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    // 1. ACME `acme-tls/1` validation connection completes TLS handshake and shuts down cleanly.
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut tls = TlsConnector::from(acme_client_tls)
        .connect(localhost_name(), tcp)
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(tls::ACME_TLS_ALPN));
    let mut buf = Vec::new();
    let read_res = tokio::time::timeout(Duration::from_secs(2), tls.read_to_end(&mut buf))
        .await
        .expect("timed out waiting for acme-tls/1 close")
        .unwrap();
    assert_eq!(read_res, 0);

    // 2. Normal H2 proxy traffic continues working on the same listener.
    let alice = H2ClientSession::connect(
        addr,
        localhost_name(),
        h2_client_tls,
        ClientAuth::new("/secret", "tok-alice").unwrap(),
        H2Config::default(),
    )
    .await
    .unwrap();
    let mut stream = alice
        .open_tcp(TargetAddr::Domain("example.com".into()), 443)
        .await
        .unwrap();
    stream.shutdown().await.unwrap();
    let mut out = Vec::new();
    stream.read_to_end(&mut out).await.unwrap();
    assert_eq!(out, b"EOF-ACK");

    let _ = shutdown_tx.send(());
}
