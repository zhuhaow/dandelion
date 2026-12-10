use super::{
    stream::{collect_body, next_frame, H2Body, H2PacketSender},
    H2ClientSession, H2Config, H2Server, H2_ALPN, HTTP1_ALPN,
};
use crate::{
    auth::{ClientAuth, ServerAuth, UserCredential},
    transport::{
        test_ipv4_packet, tls::test_certs::test_server_and_client_tls, BoxFuture, PacketReceiver,
        PacketSendError, PacketSender, PendingTcpStream, ProxyStream, ServerHandler,
        TransportError, DECOY_BODY, MAX_TCP_REQ_BYTES,
    },
    wire::{
        AuthRequest, AuthResponse, AuthStatus, TargetAddr, TcpConnectReq, TcpConnectResp,
        TcpConnectStatus, AUTH_SUCCESS_STATUS, MIN_IPV4_PACKET_LEN, PROTOCOL_VERSION,
    },
};
use bytes::{Bytes, BytesMut};
use futures_channel::mpsc as futures_mpsc;
use http::{Method, Request};
use hyper_util::rt::TokioIo;
use rustls::{pki_types::ServerName, ClientConfig};
use std::{
    net::{Ipv4Addr, SocketAddr},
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
    drop_first_ip_tunnel: AtomicBool,
    ip_tunnel_dropped: Option<Arc<Notify>>,
}

impl TestHandler {
    fn new(tcp_users: tokio::sync::mpsc::UnboundedSender<(String, TargetAddr, u16)>) -> Self {
        Self {
            tcp_users,
            reject_port: None,
            reject_status: TcpConnectStatus::PolicyBlocked,
            drop_first_ip_tunnel: AtomicBool::new(false),
            ip_tunnel_dropped: None,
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

    fn handle_ip_tunnel(
        &self,
        _user_id: String,
        mut tx: PacketSender,
        mut rx: PacketReceiver,
    ) -> BoxFuture<'static, ()> {
        let should_drop = self
            .drop_first_ip_tunnel
            .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
            .is_ok();
        let dropped_notify = self.ip_tunnel_dropped.clone();
        Box::pin(async move {
            if should_drop {
                drop(tx);
                drop(rx);
                if let Some(notify) = dropped_notify {
                    notify.notify_one();
                }
                return;
            }
            while let Some(pkt) = rx.recv().await {
                if tx.try_send(pkt).is_err() {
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
async fn auth_succeeds_for_multiple_users_and_identifies_user_id() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let (srv, alice_auth, bob_auth) = spawn_test_server(TestHandler::new(tx)).await;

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
        .open_tcp(TargetAddr::Domain("example.com".to_owned()), 443)
        .await
        .unwrap();
    s_alice.shutdown().await.unwrap();
    let mut s_bob = bob
        .open_tcp(TargetAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1)), 80)
        .await
        .unwrap();
    s_bob.shutdown().await.unwrap();

    let mut seen = vec![rx.recv().await.unwrap(), rx.recv().await.unwrap()];
    seen.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        seen,
        vec![
            (
                "alice".to_owned(),
                TargetAddr::Domain("example.com".to_owned()),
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

    // 1. Wrong token through H2ClientSession fails auth.
    let wrong_auth = ClientAuth::new("/secret", "wrong-tok").unwrap();
    assert!(matches!(
        H2ClientSession::connect(
            srv.addr,
            localhost_name(),
            srv.client_tls.clone(),
            wrong_auth,
            H2Config::default(),
        )
        .await,
        Err(TransportError::AuthFailed)
    ));

    // 2. Direct HTTP/2 probes (GET /, unauthenticated POST /tcp & /ip).
    let mut h2_sender = connect_raw_h2(&srv).await;

    for (method, path, send_auth) in [
        (Method::GET, "/", false),
        (Method::POST, "/secret/auth", false),
        (Method::POST, "/secret/tcp", true),
        (Method::POST, "/secret/ip", true),
    ] {
        let mut req = Request::builder()
            .method(method)
            .uri(format!("https://localhost{path}"))
            .body(H2Body::full(Bytes::new()))
            .unwrap();
        if send_auth {
            alice_auth.apply_headers(req.headers_mut());
        }
        let resp = h2_sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), 404);
        let body = collect_body(resp.into_body()).await.unwrap();
        assert_eq!(body.as_ref(), DECOY_BODY);
    }

    // 3. HTTP/1.1 probes (even with valid secret path & token) return 404 decoy.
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

    let get_root = Request::builder()
        .method(Method::GET)
        .uri("/")
        .header("host", "localhost")
        .body(H2Body::full(Bytes::new()))
        .unwrap();
    let resp1 = h1_sender.send_request(get_root).await.unwrap();
    assert_eq!(resp1.status(), 404);
    assert_eq!(
        collect_body(resp1.into_body()).await.unwrap().as_ref(),
        DECOY_BODY
    );

    let mut h1_auth_req = Request::builder()
        .method(Method::POST)
        .uri("/secret/auth")
        .header("host", "localhost")
        .body(H2Body::full(Bytes::new()))
        .unwrap();
    alice_auth.apply_headers(h1_auth_req.headers_mut());
    let resp2 = h1_sender.send_request(h1_auth_req).await.unwrap();
    assert_eq!(resp2.status(), 404);
    assert_eq!(
        collect_body(resp2.into_body()).await.unwrap().as_ref(),
        DECOY_BODY
    );
}

#[tokio::test]
async fn tcp_proxy_concurrent_echo_backpressure_and_half_close() {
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

    // Verify rejection status propagation.
    let rejected = session
        .open_tcp(TargetAddr::Ipv4(Ipv4Addr::new(10, 0, 0, 1)), 9999)
        .await;
    assert!(matches!(
        rejected,
        Err(TransportError::TcpConnectRejected(
            TcpConnectStatus::PolicyBlocked
        ))
    ));

    // 4 concurrent streams concurrently writing & reading 640KB (> 32 * 16KB channel buffer)
    // to exercise bidirectional flow control backpressure + half-close sentinel verification.
    let mut joins = Vec::new();
    for idx in 0u8..4 {
        let sess = session.clone();
        joins.push(tokio::spawn(async move {
            let stream: ProxyStream = sess
                .open_tcp(TargetAddr::Domain(format!("s{idx}.example.com")), 443)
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

    let mut auth_buf = BytesMut::new();
    AuthRequest::new(Bytes::new())
        .encode(&mut auth_buf)
        .unwrap();
    let mut auth_req = Request::builder()
        .method(Method::POST)
        .uri("https://localhost/secret/auth")
        .body(H2Body::full(auth_buf.freeze()))
        .unwrap();
    alice_auth.apply_headers(auth_req.headers_mut());
    let auth_resp = h2_sender.send_request(auth_req).await.unwrap();
    assert_eq!(auth_resp.status(), AUTH_SUCCESS_STATUS);
    let _ = collect_body(auth_resp.into_body()).await.unwrap();

    // Coalesce TcpConnectReq with 4096 bytes (> MAX_TCP_REQ_BYTES) in a single DATA frame.
    let coalesced_payload = vec![0x5a; 4096];
    let mut req_buf = BytesMut::new();
    TcpConnectReq::new(
        TargetAddr::Domain("coalesced.example".to_owned()),
        443,
        Bytes::new(),
    )
    .encode(&mut req_buf)
    .unwrap();
    req_buf.extend_from_slice(&coalesced_payload);
    assert!(req_buf.len() > MAX_TCP_REQ_BYTES);

    let mut tcp_req = Request::builder()
        .method(Method::POST)
        .uri("https://localhost/secret/tcp")
        .body(H2Body::full(req_buf.freeze()))
        .unwrap();
    alice_auth.apply_headers(tcp_req.headers_mut());
    let tcp_resp = h2_sender.send_request(tcp_req).await.unwrap();
    assert_eq!(tcp_resp.status(), AUTH_SUCCESS_STATUS);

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
async fn ip_tunnel_bidirectional_packets_and_duplicate_rejected() {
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

    let (mut pkt_tx, mut pkt_rx) = session.open_ip_tunnel().await.unwrap();

    // Opening a second concurrent /ip tunnel on the same connection is rejected.
    assert!(matches!(
        session.open_ip_tunnel().await,
        Err(TransportError::IpTunnelRejected)
    ));

    let packets = [
        test_ipv4_packet(MIN_IPV4_PACKET_LEN, 0x11),
        test_ipv4_packet(1280, 0x22),
        test_ipv4_packet(4096, 0x33),
    ];
    for pkt in &packets {
        pkt_tx.try_send(pkt.clone()).unwrap();
    }

    for expected in &packets {
        let echoed = tokio::time::timeout(Duration::from_secs(2), pkt_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&echoed, expected);
    }

    assert!(!session.is_closed());
    session.close();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(session.is_closed());
}

#[tokio::test]
async fn ip_tunnel_releases_active_slot_when_handler_exits_idle() {
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let exited = Arc::new(Notify::new());
    let mut handler = TestHandler::new(tx);
    handler.drop_first_ip_tunnel = AtomicBool::new(true);
    handler.ip_tunnel_dropped = Some(exited.clone());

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

    // Keep the first tunnel handles alive and idle while the server handler drops its side.
    let (_idle_tx, _idle_rx) = session.open_ip_tunnel().await.unwrap();
    exited.notified().await;

    let (mut pkt_tx2, mut pkt_rx2) = tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            match session.open_ip_tunnel().await {
                Ok(pair) => break pair,
                Err(TransportError::IpTunnelRejected) => {
                    tokio::task::yield_now().await;
                }
                Err(err) => panic!("unexpected error reopening ip tunnel: {err}"),
            }
        }
    })
    .await
    .expect("ip_tunnel_active did not release after idle handler exit");

    let pkt = test_ipv4_packet(MIN_IPV4_PACKET_LEN, 0x77);
    pkt_tx2.try_send(pkt.clone()).unwrap();
    let echoed = tokio::time::timeout(Duration::from_secs(2), pkt_rx2.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, pkt);
}

#[tokio::test]
async fn auth_unsupported_version_leaves_connection_unauthenticated() {
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let (srv, alice_auth, _) = spawn_test_server(TestHandler::new(tx)).await;
    let mut h2_sender = connect_raw_h2(&srv).await;

    // Send AuthRequest with unsupported version 99 and 2-byte padding.
    let mut auth_req = Request::builder()
        .method(Method::POST)
        .uri("https://localhost/secret/auth")
        .body(H2Body::full(Bytes::from_static(&[99, 2, 0xaa, 0xbb])))
        .unwrap();
    alice_auth.apply_headers(auth_req.headers_mut());

    let resp = h2_sender.send_request(auth_req).await.unwrap();
    assert_eq!(resp.status(), AUTH_SUCCESS_STATUS);

    let mut resp_buf = BytesMut::from(collect_body(resp.into_body()).await.unwrap().as_ref());
    let decoded = AuthResponse::try_decode(&mut resp_buf).unwrap().unwrap();
    assert!(resp_buf.is_empty());
    assert_eq!(decoded.version, PROTOCOL_VERSION);
    assert_eq!(decoded.status, AuthStatus::UnsupportedVersion);

    // Connection must remain unauthenticated after version negotiation failure.
    let mut req_buf = BytesMut::new();
    TcpConnectReq::new(
        TargetAddr::Domain("after-bad-ver.example".to_owned()),
        443,
        Bytes::new(),
    )
    .encode(&mut req_buf)
    .unwrap();
    let mut tcp_req = Request::builder()
        .method(Method::POST)
        .uri("https://localhost/secret/tcp")
        .body(H2Body::full(req_buf.freeze()))
        .unwrap();
    alice_auth.apply_headers(tcp_req.headers_mut());

    let tcp_resp = h2_sender.send_request(tcp_req).await.unwrap();
    assert_eq!(tcp_resp.status(), 404);
    assert_eq!(
        collect_body(tcp_resp.into_body()).await.unwrap().as_ref(),
        DECOY_BODY
    );
}

#[tokio::test]
async fn packet_sender_validates_tail_drops_and_counts_when_full() {
    let (tx, rx) = futures_mpsc::channel(2 - 1);
    let mut sender = PacketSender::from_h2(H2PacketSender::new(tx));
    let mut body = H2Body::packets(rx);

    assert_eq!(
        sender.try_send(Bytes::from_static(b"short")),
        Err(PacketSendError::InvalidPacket)
    );
    assert_eq!(
        sender.try_send(Bytes::from(vec![0x60; 20])),
        Err(PacketSendError::InvalidPacket)
    );
    assert_eq!(sender.dropped_count(), 0);

    let p1 = test_ipv4_packet(20, 0x11);
    let p2 = test_ipv4_packet(24, 0x22);
    let p3 = test_ipv4_packet(28, 0x33);
    let p4 = test_ipv4_packet(32, 0x44);

    sender.try_send(p1.clone()).unwrap();
    sender.try_send(p2.clone()).unwrap();
    assert_eq!(sender.try_send(p3), Err(PacketSendError::Full));
    assert_eq!(sender.dropped_count(), 1);
    assert!(!sender.is_closed());

    let frame = next_frame(&mut body)
        .await
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    let mut decoded = BytesMut::from(frame.as_ref());
    assert_eq!(
        crate::wire::try_decode_ip_frame(&mut decoded).unwrap(),
        Some(p1)
    );
    assert_eq!(
        crate::wire::try_decode_ip_frame(&mut decoded).unwrap(),
        Some(p2)
    );
    assert!(decoded.is_empty());

    sender.try_send(p4.clone()).unwrap();
    let frame2 = next_frame(&mut body)
        .await
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    let mut decoded2 = BytesMut::from(frame2.as_ref());
    assert_eq!(
        crate::wire::try_decode_ip_frame(&mut decoded2).unwrap(),
        Some(p4)
    );
    assert!(decoded2.is_empty());

    drop(body);
    assert!(sender.is_closed());
    assert_eq!(
        sender.try_send(test_ipv4_packet(20, 0x55)),
        Err(PacketSendError::Closed)
    );
}
