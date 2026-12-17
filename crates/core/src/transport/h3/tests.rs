use super::{stream::H3ProxyStream, H3ClientSession, H3Config, H3Server, H3_ALPN};
use crate::{
    auth::{ClientAuth, ServerAuth, UserCredential},
    transport::{
        test_udp_message,
        tls::{self, test_certs::test_server_and_client_tls},
        BoxFuture, PendingTcpStream, ProxyStream, ServerHandler, TransportError, UdpReceiver,
        UdpSendError, UdpSender, DECOY_BODY, MAX_TCP_REQ_BYTES,
    },
    wire::{
        QuicStreamType, TargetAddr, TcpConnectReq, TcpConnectStatus, UdpMessage, WireError,
        MAX_PADDING_LEN, MAX_UDP_PAYLOAD_LEN,
    },
};
use bytes::{BufMut, Bytes, BytesMut};
use http::{Method, Request};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::{pki_types::ServerName, ClientConfig};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::oneshot,
};

struct TestHandler {
    tcp_users: tokio::sync::mpsc::UnboundedSender<(String, TargetAddr, u16)>,
    reject_port: Option<u16>,
    reject_status: TcpConnectStatus,
}

impl TestHandler {
    fn new(tcp_users: tokio::sync::mpsc::UnboundedSender<(String, TargetAddr, u16)>) -> Self {
        Self {
            tcp_users,
            reject_port: None,
            reject_status: TcpConnectStatus::PolicyBlocked,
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
        Box::pin(async move {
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

fn localhost_name() -> ServerName<'static> {
    ServerName::try_from("localhost").unwrap()
}

fn spawn_test_server(handler: TestHandler) -> (ServerGuard, ClientAuth, ClientAuth) {
    let (server_tls, client_tls) =
        test_server_and_client_tls(vec![H3_ALPN.to_vec()], vec![H3_ALPN.to_vec()]);
    let auth = ServerAuth::new(
        "/secret",
        [
            UserCredential::new("alice", "tok-alice"),
            UserCredential::new("bob", "tok-bob"),
        ],
    )
    .unwrap();

    let server = H3Server::bind(
        ([127, 0, 0, 1], 0).into(),
        server_tls,
        auth,
        H3Config::default(),
    )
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

async fn connect_raw_h3(
    srv: &ServerGuard,
) -> (
    quinn::Endpoint,
    quinn::Connection,
    h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
) {
    let quic_crypto =
        QuicClientConfig::try_from(tls::ensure_client_alpn(srv.client_tls.clone(), H3_ALPN))
            .unwrap();
    let mut quinn_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    quinn_cfg.transport_config(H3Config::default().to_quinn_transport_config().unwrap());
    let endpoint =
        quinn::Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)).unwrap();
    let conn = endpoint
        .connect_with(quinn_cfg, srv.addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut driver, send_request) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = driver.wait_idle().await;
    });
    (endpoint, conn, send_request)
}

async fn send_raw_h3(
    send_request: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    method: Method,
    path: &str,
    auth: Option<&ClientAuth>,
    body: Bytes,
) -> (u16, Bytes) {
    let mut builder = Request::builder()
        .method(method)
        .uri(format!("https://localhost{path}"));
    if let Some(auth) = auth {
        auth.apply_headers(builder.headers_mut().unwrap());
    }
    let req = builder.body(()).unwrap();
    let mut stream = send_request.send_request(req).await.unwrap();
    if !body.is_empty() {
        stream.send_data(body).await.unwrap();
    }
    stream.finish().await.unwrap();
    let resp = stream.recv_response().await.unwrap();
    let status = resp.status().as_u16();
    let mut buf = BytesMut::new();
    while let Some(chunk) = stream.recv_data().await.unwrap() {
        buf.put(chunk);
    }
    (status, buf.freeze())
}

#[tokio::test]
async fn auth_succeeds_for_multiple_users_and_identifies_user_id() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let (srv, alice_auth, bob_auth) = spawn_test_server(TestHandler::new(tx));

    let alice = H3ClientSession::connect(
        srv.addr,
        localhost_name(),
        srv.client_tls.clone(),
        alice_auth,
        H3Config::default(),
    )
    .await
    .unwrap();
    let bob = H3ClientSession::connect(
        srv.addr,
        localhost_name(),
        srv.client_tls.clone(),
        bob_auth,
        H3Config::default(),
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
async fn probes_and_unauthenticated_h3_requests_return_404_decoy() {
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let (srv, alice_auth, _) = spawn_test_server(TestHandler::new(tx));

    // 1. Wrong token through H3ClientSession fails auth.
    let wrong_auth = ClientAuth::new("/secret", "wrong-tok").unwrap();
    assert!(matches!(
        H3ClientSession::connect(
            srv.addr,
            localhost_name(),
            srv.client_tls.clone(),
            wrong_auth,
            H3Config::default(),
        )
        .await,
        Err(TransportError::AuthFailed)
    ));

    // 2. Direct HTTP/3 probes (unauthenticated, wrong endpoints/versions, oversized padding) return 404 decoy.
    let (_ep, conn, mut send_req) = connect_raw_h3(&srv).await;
    let oversized_padding = Bytes::from(vec![0xaa; MAX_PADDING_LEN as usize + 1]);
    for (method, path, auth, body) in [
        (Method::GET, "/", None, Bytes::new()),
        (Method::POST, "/secret/v1/auth", None, Bytes::new()),
        (
            Method::POST,
            "/secret/v1/tcp",
            Some(&alice_auth),
            Bytes::new(),
        ),
        (
            Method::POST,
            "/secret/v1/udp",
            Some(&alice_auth),
            Bytes::new(),
        ),
        (
            Method::POST,
            "/secret/auth",
            Some(&alice_auth),
            Bytes::new(),
        ),
        (
            Method::POST,
            "/secret/v2/auth",
            Some(&alice_auth),
            Bytes::new(),
        ),
        (
            Method::POST,
            "/secret/v1/auth",
            Some(&alice_auth),
            oversized_padding,
        ),
    ] {
        let (status, resp_body) = send_raw_h3(&mut send_req, method, path, auth, body).await;
        assert_eq!(status, 404, "expected 404 decoy for {path}");
        assert_eq!(resp_body.as_ref(), DECOY_BODY);
    }

    // Connection remains in phase 1, so probes still return 404 decoy.
    let (status2, body2) = send_raw_h3(&mut send_req, Method::GET, "/", None, Bytes::new()).await;
    assert_eq!(status2, 404);
    assert_eq!(body2.as_ref(), DECOY_BODY);
    conn.close(0u32.into(), b"done");
}

#[tokio::test]
async fn tcp_proxy_optimistic_0rtt_rejection_concurrent_echo_coalesced_and_half_close() {
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let mut handler = TestHandler::new(tx);
    handler.reject_port = Some(9999);
    handler.reject_status = TcpConnectStatus::PolicyBlocked;

    let (srv, alice_auth, _) = spawn_test_server(handler);
    let session = Arc::new(
        H3ClientSession::connect(
            srv.addr,
            localhost_name(),
            srv.client_tls.clone(),
            alice_auth.clone(),
            H3Config::default(),
        )
        .await
        .unwrap(),
    );

    // Invalid local target fails upfront before opening a QUIC stream.
    let invalid = session
        .open_tcp(TargetAddr::Ipv4(Ipv4Addr::new(10, 0, 0, 1)), 0)
        .await;
    assert!(matches!(
        invalid,
        Err(TransportError::Wire(WireError::InvalidPort))
    ));

    // Optimistic 0-RTT open_tcp returns immediately; rejection is observed on first read.
    let mut rejected_stream = session
        .open_tcp(TargetAddr::Ipv4(Ipv4Addr::new(10, 0, 0, 1)), 9999)
        .await
        .unwrap();
    rejected_stream
        .write_all(b"optimistic-first-flight")
        .await
        .unwrap();
    let mut tmp = [0u8; 64];
    let err = rejected_stream.read(&mut tmp).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    let inner = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<TransportError>())
        .expect("inner TransportError");
    assert!(matches!(
        inner,
        TransportError::TcpConnectRejected(TcpConnectStatus::PolicyBlocked)
    ));
    assert_eq!(
        rejected_stream.write(b"late").await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    assert_eq!(
        rejected_stream.read(&mut tmp).await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );

    // 4 concurrent streams concurrently writing & reading 640KB + half-close sentinel.
    let mut joins = Vec::new();
    for idx in 0u8..4 {
        let sess = session.clone();
        joins.push(tokio::spawn(async move {
            let stream: ProxyStream = sess
                .open_tcp(
                    TargetAddr::Domain(format!("q{idx}.example.com").into()),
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

    // Coalesced [QuicStreamType::TcpProxy][TcpConnectReq][4096B payload] exceeding MAX_TCP_REQ_BYTES.
    let (_ep, conn, mut send_req) = connect_raw_h3(&srv).await;
    let (auth_status, auth_resp_body) = send_raw_h3(
        &mut send_req,
        Method::POST,
        "/secret/v1/auth",
        Some(&alice_auth),
        Bytes::from_static(b"pad"),
    )
    .await;
    assert_eq!(auth_status, 200);
    assert!(auth_resp_body.len() <= MAX_PADDING_LEN as usize);

    let (mut send, recv) = conn.open_bi().await.unwrap();
    let coalesced_payload = vec![0x3c; 4096];
    let mut wire_buf = BytesMut::new();
    QuicStreamType::TcpProxy.encode(&mut wire_buf);
    TcpConnectReq::new(
        TargetAddr::Domain("coalesced.quic.example".into()),
        443,
        Bytes::new(),
    )
    .encode(&mut wire_buf)
    .unwrap();
    wire_buf.extend_from_slice(&coalesced_payload);
    assert!(wire_buf.len() > MAX_TCP_REQ_BYTES);

    send.write_all(&wire_buf).await.unwrap();
    send.finish().unwrap();

    let mut proxy_stream = ProxyStream::new_client_h3(H3ProxyStream::new(send, recv));
    let mut echoed = Vec::new();
    proxy_stream.read_to_end(&mut echoed).await.unwrap();
    let mut expected = coalesced_payload;
    expected.extend_from_slice(b"EOF-ACK");
    assert_eq!(echoed, expected);
    conn.close(0u32.into(), b"done");
}

#[tokio::test]
async fn udp_proxy_datagrams_unfragmented_and_fragmented_roundtrip() {
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let (srv, alice_auth, _) = spawn_test_server(TestHandler::new(tx));
    let session = H3ClientSession::connect(
        srv.addr,
        localhost_name(),
        srv.client_tls.clone(),
        alice_auth,
        H3Config::default(),
    )
    .await
    .unwrap();

    let (mut udp_tx, mut udp_rx) = session.open_udp().unwrap();

    // Calling open_udp twice on the same session is rejected.
    assert!(matches!(
        session.open_udp(),
        Err(TransportError::UdpProxyRejected)
    ));

    // Invalid UdpMessage is rejected without incrementing dropped_count.
    assert_eq!(
        udp_tx.try_send(UdpMessage::new(
            1,
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            0,
            Bytes::new(),
        )),
        Err(UdpSendError::InvalidMessage)
    );
    assert_eq!(
        udp_tx.try_send(test_udp_message(1, MAX_UDP_PAYLOAD_LEN + 1, 0xff)),
        Err(UdpSendError::InvalidMessage)
    );
    assert_eq!(udp_tx.dropped_count(), 0);

    // Include unfragmented IPv4/Domain/IPv6 messages and max-size 4096-byte fragmented messages.
    let messages = [
        UdpMessage::new(
            10,
            TargetAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1)),
            53,
            Bytes::new(),
        ),
        test_udp_message(11, 900, 0x22),
        UdpMessage::new(
            12,
            TargetAddr::Domain("quic.example.org".into()),
            443,
            Bytes::from(vec![0x44; 512]),
        ),
        UdpMessage::new(
            13,
            TargetAddr::Ipv6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
            3478,
            Bytes::from(vec![0x55; MAX_UDP_PAYLOAD_LEN]),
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

    assert!(!session.is_closed());
    session.close();
    assert!(session.is_closed());
    assert_eq!(
        udp_tx.try_send(test_udp_message(14, 16, 0x66)),
        Err(UdpSendError::Closed)
    );
}
