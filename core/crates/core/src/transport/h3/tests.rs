use super::{
    read_quic_handshake_frame, stream::H3ProxyStream, H3ClientSession, H3Config, H3Server, H3_ALPN,
};
use crate::{
    auth::{ClientAuth, ServerAuth, UserCredential},
    transport::{
        test_ipv4_packet,
        tls::{self, test_certs::test_server_and_client_tls},
        BoxFuture, PacketReceiver, PacketSender, PendingTcpStream, ProxyStream, ServerHandler,
        TransportError, DECOY_BODY, MAX_TCP_REQ_BYTES, MAX_TCP_RESP_BYTES,
    },
    wire::{
        AuthRequest, AuthResponse, AuthStatus, QuicStreamType, TargetAddr, TcpConnectReq,
        TcpConnectResp, TcpConnectStatus, AUTH_SUCCESS_STATUS, MIN_IPV4_PACKET_LEN,
        PROTOCOL_VERSION,
    },
};
use bytes::{BufMut, Bytes, BytesMut};
use http::{Method, Request};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::{pki_types::ServerName, ClientConfig};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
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

    fn handle_ip_tunnel(
        &self,
        _user_id: String,
        mut tx: PacketSender,
        mut rx: PacketReceiver,
    ) -> BoxFuture<'static, ()> {
        Box::pin(async move {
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
async fn probes_unauthenticated_and_bad_version_h3_requests_handled_properly() {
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

    // 2. Direct HTTP/3 probes (GET /, unauthenticated /auth, /tcp & /ip over H3) return 404 decoy.
    let (_ep, conn, mut send_req) = connect_raw_h3(&srv).await;
    for (method, path, auth) in [
        (Method::GET, "/", None),
        (Method::POST, "/secret/auth", None),
        (Method::POST, "/secret/tcp", Some(&alice_auth)),
        (Method::POST, "/secret/ip", Some(&alice_auth)),
    ] {
        let (status, body) = send_raw_h3(&mut send_req, method, path, auth, Bytes::new()).await;
        assert_eq!(status, 404);
        assert_eq!(body.as_ref(), DECOY_BODY);
    }

    // 3. Unsupported version on /auth returns 233 + UnsupportedVersion and leaves conn unauthenticated.
    let (status, resp_body) = send_raw_h3(
        &mut send_req,
        Method::POST,
        "/secret/auth",
        Some(&alice_auth),
        Bytes::from_static(&[99, 2, 0xaa, 0xbb]),
    )
    .await;
    assert_eq!(status, AUTH_SUCCESS_STATUS);
    let mut resp_buf = BytesMut::from(resp_body.as_ref());
    let decoded = AuthResponse::try_decode(&mut resp_buf).unwrap().unwrap();
    assert!(resp_buf.is_empty());
    assert_eq!(decoded.version, PROTOCOL_VERSION);
    assert_eq!(decoded.status, AuthStatus::UnsupportedVersion);

    // Connection remains unauthenticated (phase 1), so probes still return 404 decoy.
    let (status2, body2) = send_raw_h3(&mut send_req, Method::GET, "/", None, Bytes::new()).await;
    assert_eq!(status2, 404);
    assert_eq!(body2.as_ref(), DECOY_BODY);
    conn.close(0u32.into(), b"done");
}

#[tokio::test]
async fn tcp_proxy_concurrent_echo_rejection_coalesced_and_half_close() {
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

    let rejected = session
        .open_tcp(TargetAddr::Ipv4(Ipv4Addr::new(10, 0, 0, 1)), 9999)
        .await;
    assert!(matches!(
        rejected,
        Err(TransportError::TcpConnectRejected(
            TcpConnectStatus::PolicyBlocked
        ))
    ));

    // 4 concurrent streams concurrently writing & reading 640KB + half-close sentinel.
    let mut joins = Vec::new();
    for idx in 0u8..4 {
        let sess = session.clone();
        joins.push(tokio::spawn(async move {
            let stream: ProxyStream = sess
                .open_tcp(TargetAddr::Domain(format!("q{idx}.example.com")), 443)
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
    let mut req_buf = BytesMut::new();
    AuthRequest::new(Bytes::new()).encode(&mut req_buf).unwrap();
    let (_ep, conn, mut send_req) = connect_raw_h3(&srv).await;
    let (auth_status, _) = send_raw_h3(
        &mut send_req,
        Method::POST,
        "/secret/auth",
        Some(&alice_auth),
        req_buf.freeze(),
    )
    .await;
    assert_eq!(auth_status, AUTH_SUCCESS_STATUS);

    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let coalesced_payload = vec![0x3c; 4096];
    let mut wire_buf = BytesMut::new();
    QuicStreamType::TcpProxy.encode(&mut wire_buf);
    TcpConnectReq::new(
        TargetAddr::Domain("coalesced.quic.example".to_owned()),
        443,
        Bytes::new(),
    )
    .encode(&mut wire_buf)
    .unwrap();
    wire_buf.extend_from_slice(&coalesced_payload);
    assert!(wire_buf.len() > MAX_TCP_REQ_BYTES);

    send.write_all(&wire_buf).await.unwrap();
    send.finish().unwrap();

    let (resp_hdr, initial_read) =
        read_quic_handshake_frame(&mut recv, MAX_TCP_RESP_BYTES, TcpConnectResp::try_decode)
            .await
            .unwrap();
    assert_eq!(resp_hdr.status, TcpConnectStatus::Ok);

    let mut proxy_stream = ProxyStream::from_h3(H3ProxyStream::new(send, recv, initial_read));
    let mut echoed = Vec::new();
    proxy_stream.read_to_end(&mut echoed).await.unwrap();
    let mut expected = coalesced_payload;
    expected.extend_from_slice(b"EOF-ACK");
    assert_eq!(echoed, expected);
    conn.close(0u32.into(), b"done");
}

#[tokio::test]
async fn ip_tunnel_datagrams_unfragmented_and_fragmented_roundtrip() {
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

    let (mut pkt_tx, mut pkt_rx) = session.open_ip_tunnel().unwrap();

    // Calling open_ip_tunnel twice on the same session is rejected.
    assert!(matches!(
        session.open_ip_tunnel(),
        Err(TransportError::IpTunnelRejected)
    ));

    // Include both small unfragmented packets and large 4096-byte packets requiring wire::datagram fragmentation.
    let packets = [
        test_ipv4_packet(MIN_IPV4_PACKET_LEN, 0x11),
        test_ipv4_packet(900, 0x22),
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
    assert!(session.is_closed());
}
