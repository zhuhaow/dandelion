use super::websocket::websocket_upgrade;
use super::*;
use crate::{resolver::ResolveFuture, DnsResolver, GatewayHandler};
use bytes::Bytes;
use dandelion_core::{
    auth::{ServerAuth, UserCredential},
    transport::{
        h2::H2Server,
        tls::{build_client_config_with_roots, build_server_config_from_pem},
        DECOY_BODY,
    },
};
use http::Method;
use http_body_util::{BodyExt, Full};
use hyper::{
    client::conn::{http1, http2},
    ext::Protocol,
    service::service_fn,
    upgrade,
};
use hyper_util::rt::TokioIo;
use rustls::{pki_types::ServerName, RootCertStore};
use std::{convert::Infallible, sync::Arc};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_rustls::{client::TlsStream, TlsAcceptor, TlsConnector};
use tungstenite::handshake::{client::generate_key, derive_accept_key};

struct NoDns;

impl DnsResolver for NoDns {
    fn resolve<'a>(&'a self, _: &'a str) -> ResolveFuture<'a> {
        panic!("public HTTP must not dial through Dandelion")
    }
}

async fn gateway(
    routes: Vec<ProxyRoute>,
    alpn: &[u8],
) -> (TokioIo<TlsStream<TcpStream>>, TlsAcceptor) {
    let key = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(key.cert.der().clone()).unwrap();
    let mut client = build_client_config_with_roots(roots, vec![]).unwrap();
    let proxy = ReverseProxy::with_tls(routes, client.clone());
    let tls = Arc::new(
        build_server_config_from_pem(
            key.cert.pem().as_bytes(),
            key.signing_key.serialize_pem().as_bytes(),
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        )
        .unwrap(),
    );
    let auth = ServerAuth::new("/secret/", [UserCredential::new("user", "private-token")]).unwrap();
    let server = H2Server::bind(
        ([127, 0, 0, 1], 0).into(),
        tls.clone(),
        auth,
        Default::default(),
    )
    .await
    .unwrap()
    .with_http_handler(proxy);
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(Arc::new(GatewayHandler::new(Arc::new(NoDns)))));
    client.alpn_protocols.push(alpn.to_vec());
    let socket = TcpStream::connect(addr).await.unwrap();
    let tls_io = TlsConnector::from(Arc::new(client))
        .connect(ServerName::IpAddress(addr.ip().into()), socket)
        .await
        .unwrap();
    (TokioIo::new(tls_io), TlsAcceptor::from(tls))
}

async fn origin() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    (listener, addr)
}

async fn read_headers(socket: &mut BufReader<TcpStream>) -> String {
    let mut headers = String::new();
    while !headers.ends_with("\r\n\r\n") {
        assert_ne!(socket.read_line(&mut headers).await.unwrap(), 0);
    }
    headers
}

fn catch_all(addr: SocketAddr) -> ProxyRoute {
    ProxyRoute::new(None, None, &format!("http://{addr}")).unwrap()
}

#[test]
fn authority_matches_host_by_name_and_effective_port() {
    for (uri, host, accepted) in [
        ("https://site.test/", "SITE.test:443", true),
        ("https://site.test:443/", "site.test", true),
        ("http://site.test/", "site.test:80", true),
        ("https://site.test:8443/", "site.test:8443", true),
        ("https://site.test/", "site.test:80", false),
        ("https://site.test:8443/", "site.test", false),
        ("https://site.test/", "other.test:443", false),
        ("https://site.test/", "site.test:invalid", false),
        ("https://site.test/", "user@site.test", false),
    ] {
        let req = Request::get(uri).header("host", host).body(()).unwrap();
        let expected = if accepted {
            Ok(req.uri().authority().unwrap().clone())
        } else {
            Err(StatusCode::BAD_REQUEST)
        };
        assert_eq!(request_authority(&req), expected, "{uri} vs {host}");
    }
}

#[tokio::test]
async fn h2_routes_to_https_and_preserves_request_and_response() {
    timeout(Duration::from_secs(5), async {
        let (listener, addr) = origin().await;
        let route = ProxyRoute::new(
            Some("Site.Test".into()),
            Some("/api".into()),
            &format!("https://{addr}"),
        )
        .unwrap();
        let (io, tls) = gateway(vec![route, catch_all(addr)], b"h2").await;
        let (mut sender, connection) = http2::handshake(TokioExecutor::new(), io).await.unwrap();
        tokio::spawn(connection);
        let path = "/api/a%2Fb//x.js?key=1&key=2&q=%20&next=/../";
        let service = service_fn(move |req: Request<Incoming>| async move {
            assert_eq!(req.version(), Version::HTTP_11);
            assert_eq!(req.method(), Method::POST);
            assert_eq!(req.uri().to_string(), path);
            assert_eq!(req.headers()["host"], addr.to_string().as_str());
            assert_eq!(req.headers()["x-forwarded-host"], "site.test:443");
            assert_eq!(req.headers()["x-forwarded-for"], "127.0.0.1");
            assert_eq!(req.headers()["x-forwarded-proto"], "https");
            assert!(!req.headers().contains_key("forwarded"));
            assert_eq!(req.headers()["authorization"], "Bearer website");
            assert_eq!(req.headers().get_all("cookie").iter().count(), 1);
            assert_eq!(req.headers()["cookie"], "pref=1; session=2");
            Ok::<_, Infallible>(
                Response::builder()
                    .status(201)
                    .header("connection", "x-internal")
                    .header("x-internal", "private")
                    .header("alt-svc", "h3=\":443\"")
                    .header("set-cookie", "a=1")
                    .header("set-cookie", "b=2")
                    .body(req.into_body())
                    .unwrap(),
            )
        });
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let socket = tls.accept(tcp).await.unwrap();
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(socket), service)
                .await
                .unwrap();
        });
        let body = Bytes::from(vec![1; 256 * 1024]);
        for _ in 0..2 {
            let req = Request::post(format!("https://site.test:443{path}"))
                .header("host", "site.test")
                .header("cookie", "pref=1")
                .header("cookie", "session=2")
                .header("authorization", "Bearer website")
                .header("forwarded", "for=spoofed")
                .header("x-forwarded-for", "spoofed")
                .body(Full::new(body.clone()))
                .unwrap();
            let response = sender.send_request(req).await.unwrap();
            assert_eq!(response.status(), 201);
            assert_eq!(response.headers().get_all("set-cookie").iter().count(), 2);
            assert!(!response.headers().contains_key("alt-svc"));
            assert!(!response.headers().contains_key("x-internal"));
            assert_eq!(response.collect().await.unwrap().to_bytes(), body);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h2_private_requests_never_reach_catch_all() {
    timeout(Duration::from_secs(5), async {
        let (listener, addr) = origin().await;
        let (io, _) = gateway(vec![catch_all(addr)], b"h2").await;
        let (mut sender, connection) = http2::handshake(TokioExecutor::new(), io).await.unwrap();
        tokio::spawn(connection);
        for (path, token, status) in [
            ("/secret", "wrong", 404),
            ("/secret/other", "wrong", 404),
            ("/secret/../public", "wrong", 404),
            ("/secret/v1/tcp", "wrong", 404),
            ("/secret/v1/udp?x", "private-token", 404),
            ("/wrong/v1/auth", "private-token", 404),
            ("/secret/v1/auth", "private-token", 200),
        ] {
            let req = Request::post(format!("https://site.test{path}"))
                .header("authorization", format!("Bearer {token}"))
                .body(Full::new(Bytes::new()))
                .unwrap();
            let response = sender.send_request(req).await.unwrap();
            assert_eq!(response.status(), status);
            if status == 404 {
                assert_eq!(response.collect().await.unwrap().to_bytes(), DECOY_BODY);
            }
        }
        let connect = Request::connect("site.test:443")
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(sender.send_request(connect).await.unwrap().status(), 405);
        drop(listener);
        let req = Request::get("https://site.test/secretary")
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(sender.send_request(req).await.unwrap().status(), 502);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http1_filters_hop_headers_and_matches_whole_path_segments() {
    timeout(Duration::from_secs(5), async {
        let (listener, addr) = origin().await;
        let route = ProxyRoute::new(
            Some("site.test".into()),
            Some("/api".into()),
            &format!("http://{addr}"),
        )
        .unwrap();
        let (io, _) = gateway(vec![route], b"http/1.1").await;
        let (mut sender, connection) = http1::handshake(io).await.unwrap();
        tokio::spawn(connection);
        let service = service_fn(|req: Request<Incoming>| async move {
            assert_eq!(req.uri(), "/api?check");
            assert!(!req.headers().contains_key("x-private"));
            assert!(!req.headers().contains_key("proxy-authorization"));
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
        });
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(tcp), service)
                .await
                .unwrap();
        });
        for (host, path, status) in [
            ("other.test", "/api", 404),
            ("site.test", "/apix", 404),
            ("site.test", "/api/.", 400),
            ("site.test", "/api/../", 400),
            ("site.test", "/api/%2e%2E/other", 400),
            ("site.test", "/api/.%2e", 400),
            ("site.test", "/api/%2E%2Ffile", 400),
            ("site.test", "/api?check", 200),
        ] {
            let req = Request::get(path)
                .header("host", host)
                .header("connection", "keep-alive, X-Private")
                .header("x-private", "secret")
                .header("proxy-authorization", "credentials")
                .body(Full::new(Bytes::new()))
                .unwrap();
            let response = sender.send_request(req).await.unwrap();
            assert_eq!(response.status(), status);
            response.collect().await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http1_ignores_unsupported_upgrades_but_validates_websocket() {
    timeout(Duration::from_secs(5), async {
        let (listener, addr) = origin().await;
        let (io, _) = gateway(vec![catch_all(addr)], b"http/1.1").await;
        let (mut sender, connection) = http1::handshake(io).await.unwrap();
        tokio::spawn(connection.with_upgrades());
        let service = service_fn(|req: Request<Incoming>| async move {
            assert_eq!(req.uri(), "/index.html?q=1");
            for name in ["upgrade", "connection", "http2-settings"] {
                assert!(!req.headers().contains_key(name), "{name}");
            }
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"page"))))
        });
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(tcp), service)
                .await
                .unwrap();
        });

        for (offer, status) in [("websocket", 400), ("h2c", 200), ("h2c, other", 200)] {
            let req = Request::get("/index.html?q=1")
                .header("host", "site.test")
                .header("connection", "Upgrade, HTTP2-Settings")
                .header("upgrade", offer)
                .header("http2-settings", "AAMAAABk")
                .body(Full::new(Bytes::new()))
                .unwrap();
            let response = sender.send_request(req).await.unwrap();
            assert_eq!(response.status(), status, "{offer}");
            let body = response.collect().await.unwrap().to_bytes();
            if status == 200 {
                assert_eq!(body, "page");
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h2_rejects_expect_without_waiting_for_the_body() {
    timeout(Duration::from_secs(5), async {
        let (_listener, addr) = origin().await;
        let (io, _) = gateway(vec![catch_all(addr)], b"h2").await;
        let (mut sender, connection) = http2::handshake(TokioExecutor::new(), io).await.unwrap();
        tokio::spawn(connection);
        // A client waiting for 100 Continue never produces a DATA frame.
        let body = futures_util::stream::pending::<Result<Frame<Bytes>, Infallible>>();
        let request = Request::post("https://site.test/upload")
            .header("expect", "100-continue")
            .header("content-length", "3")
            .body(http_body_util::StreamBody::new(body))
            .unwrap();
        assert_eq!(sender.send_request(request).await.unwrap().status(), 417);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http1_continue_is_handled_locally() {
    timeout(Duration::from_secs(5), async {
        let (listener, addr) = origin().await;
        let (io, _) = gateway(vec![catch_all(addr)], b"http/1.1").await;
        let mut browser = BufReader::new(io.into_inner());
        let request = b"POST / HTTP/1.1\r\nHost: site.test\r\n\
                        Expect: 100-Continue\r\nContent-Length: 3\r\n\r\n";
        browser.write_all(request).await.unwrap();

        // Wait for the interim response before sending a single body byte.
        const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
        let mut interim = [0; CONTINUE.len()];
        browser.read_exact(&mut interim).await.unwrap();
        assert_eq!(interim, CONTINUE);
        browser.write_all(b"abc").await.unwrap();

        let (tcp, _) = listener.accept().await.unwrap();
        let mut backend = BufReader::new(tcp);
        let headers = read_headers(&mut backend).await;
        assert!(!headers.to_ascii_lowercase().contains("expect:"));
        let mut body = [0; 3];
        backend.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"abc");
        backend
            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
        let mut status = String::new();
        browser.read_line(&mut status).await.unwrap();
        assert!(status.starts_with("HTTP/1.1 204 "), "{status}");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http10_origin_does_not_close_http11_client() {
    timeout(Duration::from_secs(5), async {
        let (listener, addr) = origin().await;
        let (io, _) = gateway(vec![catch_all(addr)], b"http/1.1").await;
        let (mut sender, connection) = http1::handshake(io).await.unwrap();
        tokio::spawn(connection);
        tokio::spawn(async move {
            for _ in 0..2 {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut backend = BufReader::new(tcp);
                read_headers(&mut backend).await;
                // The origin signals end of body by closing its connection.
                backend
                    .write_all(b"HTTP/1.0 200 OK\r\n\r\nhello")
                    .await
                    .unwrap();
            }
        });
        for _ in 0..2 {
            let request = Request::get("/")
                .header("host", "site.test")
                .body(Full::new(Bytes::new()))
                .unwrap();
            let response = sender.send_request(request).await.unwrap();
            assert_eq!(response.version(), Version::HTTP_11);
            assert_eq!(response.collect().await.unwrap().to_bytes(), "hello");
        }
    })
    .await
    .unwrap();
}

async fn websocket(extended: bool) {
    let (listener, addr) = origin().await;
    let (io, _) = gateway(
        vec![catch_all(addr)],
        if extended { b"h2" } else { b"http/1.1" },
    )
    .await;
    let service = service_fn(|mut req: Request<Incoming>| async move {
        assert_eq!(req.method(), Method::GET);
        assert_eq!(req.uri(), "/chat?q=1");
        assert!(websocket_upgrade(req.headers()));
        let accept = derive_accept_key(req.headers()[header::SEC_WEBSOCKET_KEY].as_bytes());
        tokio::spawn(async move {
            let mut socket = TokioIo::new(upgrade::on(&mut req).await.unwrap());
            let mut bytes = [0; 8];
            socket.read_exact(&mut bytes).await.unwrap();
            assert_eq!(bytes, [0x81, 0x82, 1, 2, 3, 4, b'h' ^ 1, b'i' ^ 2]);
            socket.write_all(b"\x81\x02hi").await.unwrap();
        });
        Ok::<_, Infallible>(
            Response::builder()
                .status(101)
                .header("connection", "Upgrade")
                .header("upgrade", "websocket")
                .header("sec-websocket-accept", accept)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
    });
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(tcp), service)
            .with_upgrades()
            .await
            .unwrap();
    });

    let req = Request::builder().header("sec-websocket-version", "13");
    let mut response = if extended {
        let (mut sender, connection) = http2::handshake(TokioExecutor::new(), io).await.unwrap();
        tokio::spawn(connection);
        let req = req
            .method(Method::CONNECT)
            .uri("https://site.test/chat?q=1")
            .extension(Protocol::from_static("websocket"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        sender.send_request(req).await.unwrap()
    } else {
        let (mut sender, connection) = http1::handshake(io).await.unwrap();
        tokio::spawn(connection.with_upgrades());
        let req = req
            .uri("/chat?q=1")
            .header("host", "site.test")
            .header("connection", "Upgrade")
            .header("upgrade", "h2c, WebSocket")
            .header("sec-websocket-key", generate_key())
            .body(Full::new(Bytes::new()))
            .unwrap();
        sender.send_request(req).await.unwrap()
    };
    assert_eq!(response.status(), if extended { 200 } else { 101 });
    assert_eq!(
        response.headers().contains_key("sec-websocket-accept"),
        !extended
    );
    let mut socket = TokioIo::new(upgrade::on(&mut response).await.unwrap());
    socket
        .write_all(&[0x81, 0x82, 1, 2, 3, 4, b'h' ^ 1, b'i' ^ 2])
        .await
        .unwrap();
    let mut reply = [0; 4];
    socket.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"\x81\x02hi");
}

#[tokio::test]
async fn websocket_upgrade_and_extended_connect() {
    for extended in [false, true] {
        timeout(Duration::from_secs(5), websocket(extended))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn upload_progress_extends_the_response_deadline() {
    use tokio::time;

    async fn skip(seconds: u64) {
        time::pause();
        time::advance(Duration::from_secs(seconds)).await;
        time::resume();
    }

    // The upstream observes each byte before the client sends the next one.
    // Advance Tokio's clock only while no network I/O is pending.
    let (listener, addr) = origin().await;
    let (io, _) = gateway(vec![catch_all(addr)], b"http/1.1").await;
    let mut browser = io.into_inner();
    browser
        .write_all(b"POST / HTTP/1.1\r\nHost: site.test\r\nContent-Length: 3\r\n\r\na")
        .await
        .unwrap();
    let limit = Duration::from_secs(5);
    let (tcp, _) = timeout(limit, listener.accept()).await.unwrap().unwrap();
    let mut backend = BufReader::new(tcp);
    timeout(limit, async {
        read_headers(&mut backend).await;
        assert_eq!(backend.read_u8().await.unwrap(), b'a');
    })
    .await
    .unwrap();
    for b in b"bc" {
        skip(40).await;
        browser.write_u8(*b).await.unwrap();
        assert_eq!(
            timeout(limit, backend.read_u8()).await.unwrap().unwrap(),
            *b
        );
    }
    // No response headers after a further 61 seconds of inactivity.
    skip(61).await;
    let mut status = String::new();
    timeout(limit, BufReader::new(browser).read_line(&mut status))
        .await
        .unwrap()
        .unwrap();
    assert!(status.starts_with("HTTP/1.1 504 "), "{status}");
}
