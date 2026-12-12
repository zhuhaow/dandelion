use crate::{
    policy::OutboundPolicy,
    resolver::DnsResolver,
    tcp_proxy::{self, TcpProxyConfig},
    udp_proxy::{self, UdpProxyConfig},
};
use dandelion_core::{
    transport::{BoxFuture, PendingTcpStream, ServerHandler, UdpReceiver, UdpSender},
    wire::TcpConnectReq,
};
use std::sync::Arc;
use tracing::Instrument;

/// Pure userspace L4 [`ServerHandler`] bridging Dandelion transport streams to TCP and UDP proxies.
#[derive(Clone)]
pub struct GatewayHandler {
    policy: OutboundPolicy,
    resolver: Arc<dyn DnsResolver>,
    tcp_config: TcpProxyConfig,
    udp_config: UdpProxyConfig,
}

impl GatewayHandler {
    /// Creates a [`GatewayHandler`] with [`OutboundPolicy::BlockNonGlobal`] and default timeouts.
    pub fn new(resolver: Arc<dyn DnsResolver>) -> Self {
        Self {
            policy: OutboundPolicy::default(),
            resolver,
            tcp_config: TcpProxyConfig::default(),
            udp_config: UdpProxyConfig::default(),
        }
    }

    /// Overrides the outbound IP policy (defaults to [`OutboundPolicy::BlockNonGlobal`]).
    pub fn with_policy(mut self, policy: OutboundPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Overrides the TCP proxy configuration.
    pub fn with_tcp_config(mut self, tcp_config: TcpProxyConfig) -> Self {
        self.tcp_config = tcp_config;
        self
    }

    /// Overrides the UDP proxy configuration.
    pub fn with_udp_config(mut self, udp_config: UdpProxyConfig) -> Self {
        self.udp_config = udp_config;
        self
    }
}

impl ServerHandler for GatewayHandler {
    fn handle_tcp(
        &self,
        user_id: String,
        req: TcpConnectReq,
        pending: PendingTcpStream,
    ) -> BoxFuture<'static, ()> {
        let span = tracing::debug_span!("tcp_proxy", user = %user_id);
        Box::pin(
            tcp_proxy::handle_tcp(
                req,
                pending,
                self.policy,
                self.resolver.clone(),
                self.tcp_config,
            )
            .instrument(span),
        )
    }

    fn handle_udp(
        &self,
        user_id: String,
        tx: UdpSender,
        rx: UdpReceiver,
    ) -> BoxFuture<'static, ()> {
        let span = tracing::debug_span!("udp_proxy", user = %user_id);
        Box::pin(
            udp_proxy::run_udp_proxy(tx, rx, self.policy, self.resolver.clone(), self.udp_config)
                .instrument(span),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolver::{ResolveError, ResolveFuture};
    use bytes::Bytes;
    use dandelion_core::{
        auth::{ClientAuth, ServerAuth, UserCredential},
        transport::{
            h2::{H2ClientSession, H2Config, H2Server},
            h3::{H3ClientSession, H3Config, H3Server},
            tls::{build_client_config_with_roots, build_server_config_from_pem},
            TransportError,
        },
        wire::{TargetAddr, TcpConnectStatus, UdpMessage},
    };
    use rustls::{
        pki_types::{pem::PemObject, CertificateDer, ServerName},
        ClientConfig, RootCertStore, ServerConfig,
    };
    use std::{
        io,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        time::Duration,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, UdpSocket},
        sync::oneshot,
    };

    const TEST_CA_CERT_PEM: &[u8] = b"\
-----BEGIN CERTIFICATE-----
MIIBfjCCASSgAwIBAgIUHHc3zd4ETgD+bgj5wNyA7MjtnRIwCgYIKoZIzj0EAwIw
HDEaMBgGA1UEAwwRRGFuZGVsaW9uIFRlc3QgQ0EwIBcNMjYxMjA5MTEwNzE2WhgP
MjEyNjExMTUxMTA3MTZaMBwxGjAYBgNVBAMMEURhbmRlbGlvbiBUZXN0IENBMFkw
EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEkDfe4V3oabP46Dxag5vDw1fOVwKGiJQg
REmc2mbkwlCJuTZvMvaZPT2q/QhShADxVYF+R+8dovGdvc902ZK9+qNCMEAwHQYD
VR0OBBYEFJ7KCi5n3QRAKk9q1GV+vaqsesE0MA8GA1UdEwEB/wQFMAMBAf8wDgYD
VR0PAQH/BAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQClKj7zBYwcOF9f7dhIIOOn
kcRrVnpv+ZJnjY0fMVknIwIgPtXYOfJm8s6XSPCIcho3DsFOZRWDojLEj1iok4Qg
R4I=
-----END CERTIFICATE-----
";

    const TEST_CERT_PEM: &[u8] = b"\
-----BEGIN CERTIFICATE-----
MIIBhDCCASugAwIBAgIUZNGskqU7Hj7XoDdo/y8QChiZz6EwCgYIKoZIzj0EAwIw
HDEaMBgGA1UEAwwRRGFuZGVsaW9uIFRlc3QgQ0EwIBcNMjYxMjA5MTEwNzE2WhgP
MjEyNjExMTUxMTA3MTZaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDBZMBMGByqGSM49
AgEGCCqGSM49AwEHA0IABGbzI7AUE/IH6GCWrGBWMRT1biYqR45tdEliBep/ap+o
q4Bxi4pAPRC1OlIeYU/EfWbF61a6nDcYgM9tudBmBRCjUTBPMAwGA1UdEwEB/wQC
MAAwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMBoGA1UdEQQT
MBGCCWxvY2FsaG9zdIcEfwAAATAKBggqhkjOPQQDAgNHADBEAiAuABS4xbFNFoWa
F+uODAId9ppQGuKe04izfWKAfu/OSQIgYT8akINr3/SPWcnZnF0wDoPhBuPeC7IO
b+7E1AHKDGk=
-----END CERTIFICATE-----
";

    const TEST_KEY_PEM: &[u8] = b"\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgcPeqMjrfq/ZZW2JV
TGdfExmXUJl4KljIthfbLkle4AWhRANCAARm8yOwFBPyB+hglqxgVjEU9W4mKkeO
bXRJYgXqf2qfqKuAcYuKQD0QtTpSHmFPxH1mxetWupw3GIDPbbnQZgUQ
-----END PRIVATE KEY-----
";

    fn test_tls(alpn: &[u8]) -> (Arc<ServerConfig>, Arc<ClientConfig>) {
        let server = build_server_config_from_pem(TEST_CERT_PEM, TEST_KEY_PEM, vec![alpn.to_vec()])
            .expect("valid test cert");
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(TEST_CA_CERT_PEM) {
            roots.add(cert.unwrap()).unwrap();
        }
        let client = build_client_config_with_roots(roots, vec![alpn.to_vec()]).unwrap();
        (Arc::new(server), Arc::new(client))
    }

    fn localhost_name() -> ServerName<'static> {
        ServerName::try_from("localhost").unwrap()
    }

    struct LocalhostResolver;

    impl DnsResolver for LocalhostResolver {
        fn resolve<'a>(&'a self, host: &'a str) -> ResolveFuture<'a> {
            let ok = host == "echo.test" || host == "blocked.test";
            let host = host.to_owned();
            Box::pin(async move {
                if ok {
                    Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
                } else {
                    Err(ResolveError::Lookup {
                        host,
                        reason: "nxdomain".to_owned(),
                    })
                }
            })
        }
    }

    async fn spawn_tcp_echo() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = sock.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        port
    }

    async fn spawn_udp_echo() -> u16 {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let _ = sock.send_to(&buf[..n], peer).await;
            }
        });
        port
    }

    async fn allocate_closed_port() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    }

    #[tokio::test]
    async fn end_to_end_tcp_and_udp_over_h2() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let tcp_port = spawn_tcp_echo().await;
            let udp_port = spawn_udp_echo().await;
            let dead_port = allocate_closed_port().await;

            let (server_tls, client_tls) = test_tls(b"h2");
            let server_auth =
                ServerAuth::new("/gw", [UserCredential::new("alice", "tok-alice")]).unwrap();
            let client_auth = ClientAuth::new("/gw", "tok-alice").unwrap();

            let server = H2Server::bind(
                ([127, 0, 0, 1], 0).into(),
                server_tls,
                server_auth,
                H2Config::default(),
            )
            .await
            .unwrap();
            let addr: SocketAddr = server.local_addr().unwrap();
            let (shutdown_tx, shutdown_rx) = oneshot::channel();
            let handler = Arc::new(
                GatewayHandler::new(Arc::new(LocalhostResolver))
                    .with_policy(OutboundPolicy::AllowAll),
            );
            tokio::spawn(async move {
                let _ = server
                    .serve_with_shutdown(handler, async move {
                        let _ = shutdown_rx.await;
                    })
                    .await;
            });

            let session = H2ClientSession::connect(
                addr,
                localhost_name(),
                client_tls.clone(),
                client_auth.clone(),
                H2Config::default(),
            )
            .await
            .unwrap();

            // 0-RTT TCP roundtrip via Domain target.
            let mut s_dom = session
                .open_tcp(TargetAddr::Domain("echo.test".to_owned()), tcp_port)
                .await
                .unwrap();
            s_dom.write_all(b"hello-h2-domain").await.unwrap();
            s_dom.shutdown().await.unwrap();
            let mut out = Vec::new();
            s_dom.read_to_end(&mut out).await.unwrap();
            assert_eq!(out, b"hello-h2-domain");

            // Dead upstream port rejects optimistically on first read with ConnectionRefused.
            let mut s_dead = session
                .open_tcp(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST), dead_port)
                .await
                .unwrap();
            let mut tmp = [0u8; 16];
            let err = s_dead.read(&mut tmp).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);

            // UDP bidirectional echo with both Ipv4 and Domain reverse-mapping.
            let (mut udp_tx, mut udp_rx) = session.open_udp().await.unwrap();
            let msg_v4 = UdpMessage::new(
                1,
                TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
                udp_port,
                Bytes::from_static(b"udp-v4"),
            );
            let msg_dom = UdpMessage::new(
                2,
                TargetAddr::Domain("echo.test".to_owned()),
                udp_port,
                Bytes::from_static(b"udp-dom"),
            );
            udp_tx.try_send(msg_v4.clone()).unwrap();
            udp_tx.try_send(msg_dom.clone()).unwrap();

            let r1 = tokio::time::timeout(Duration::from_secs(2), udp_rx.recv())
                .await
                .unwrap()
                .unwrap();
            let r2 = tokio::time::timeout(Duration::from_secs(2), udp_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert!([r1.clone(), r2.clone()].contains(&msg_v4));
            assert!([r1, r2].contains(&msg_dom));

            let _ = shutdown_tx.send(());

            // Also verify default BlockNonGlobal policy rejects localhost resolution over H2.
            let (server_tls2, client_tls2) = test_tls(b"h2");
            let srv_auth2 =
                ServerAuth::new("/gw", [UserCredential::new("alice", "tok-alice")]).unwrap();
            let srv2 = H2Server::bind(
                ([127, 0, 0, 1], 0).into(),
                server_tls2,
                srv_auth2,
                H2Config::default(),
            )
            .await
            .unwrap();
            let addr2 = srv2.local_addr().unwrap();
            let (sh_tx2, sh_rx2) = oneshot::channel();
            let strict_handler = Arc::new(GatewayHandler::new(Arc::new(LocalhostResolver)));
            tokio::spawn(async move {
                let _ = srv2
                    .serve_with_shutdown(strict_handler, async move {
                        let _ = sh_rx2.await;
                    })
                    .await;
            });
            let sess2 = H2ClientSession::connect(
                addr2,
                localhost_name(),
                client_tls2,
                client_auth,
                H2Config::default(),
            )
            .await
            .unwrap();
            let mut blocked = sess2
                .open_tcp(TargetAddr::Domain("blocked.test".to_owned()), tcp_port)
                .await
                .unwrap();
            let err = blocked.read(&mut tmp).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            let inner = err
                .get_ref()
                .and_then(|e| e.downcast_ref::<TransportError>())
                .unwrap();
            assert!(matches!(
                inner,
                TransportError::TcpConnectRejected(TcpConnectStatus::PolicyBlocked)
            ));
            let _ = sh_tx2.send(());
        })
        .await
        .expect("end_to_end_tcp_and_udp_over_h2 timed out");
    }

    #[tokio::test]
    async fn end_to_end_tcp_and_udp_over_h3() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let tcp_port = spawn_tcp_echo().await;
            let udp_port = spawn_udp_echo().await;
            let dead_port = allocate_closed_port().await;

            let (server_tls, client_tls) = test_tls(b"h3");
            let server_auth =
                ServerAuth::new("/gw", [UserCredential::new("alice", "tok-alice")]).unwrap();
            let client_auth = ClientAuth::new("/gw", "tok-alice").unwrap();

            let server = H3Server::bind(
                ([127, 0, 0, 1], 0).into(),
                server_tls,
                server_auth,
                H3Config::default(),
            )
            .unwrap();
            let addr = server.local_addr().unwrap();
            let (shutdown_tx, shutdown_rx) = oneshot::channel();
            let handler = Arc::new(
                GatewayHandler::new(Arc::new(LocalhostResolver))
                    .with_policy(OutboundPolicy::AllowAll),
            );
            tokio::spawn(async move {
                let _ = server
                    .serve_with_shutdown(handler, async move {
                        let _ = shutdown_rx.await;
                    })
                    .await;
            });

            let session = H3ClientSession::connect(
                addr,
                localhost_name(),
                client_tls,
                client_auth,
                H3Config::default(),
            )
            .await
            .unwrap();

            let mut s_v4 = session
                .open_tcp(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST), tcp_port)
                .await
                .unwrap();
            s_v4.write_all(b"hello-h3-v4").await.unwrap();
            s_v4.shutdown().await.unwrap();
            let mut out = Vec::new();
            s_v4.read_to_end(&mut out).await.unwrap();
            assert_eq!(out, b"hello-h3-v4");

            let mut s_dead = session
                .open_tcp(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST), dead_port)
                .await
                .unwrap();
            let mut tmp = [0u8; 16];
            let err = s_dead.read(&mut tmp).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);

            let (mut udp_tx, mut udp_rx) = session.open_udp().unwrap();
            let msg_dom = UdpMessage::new(
                3,
                TargetAddr::Domain("echo.test".to_owned()),
                udp_port,
                Bytes::from(vec![0x5a; 1400]),
            );
            udp_tx.try_send(msg_dom.clone()).unwrap();
            let echoed = tokio::time::timeout(Duration::from_secs(2), udp_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(echoed, msg_dom);

            let _ = shutdown_tx.send(());
        })
        .await
        .expect("end_to_end_tcp_and_udp_over_h3 timed out");
    }
}
