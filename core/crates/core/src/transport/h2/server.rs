use super::{
    read_bounded_body, read_handshake_frame, send_h2_tcp_resp,
    stream::{H2Body, H2PacketReceiver, H2PacketSender, H2PendingTcpStream},
    H2Config, H2_ALPN, HTTP1_ALPN,
};
use crate::{
    auth::{Endpoint, Route, ServerAuth},
    transport::{
        decoy_response, tls, PacketReceiver, PacketSender, PendingTcpStream, ServerHandler,
        TransportError, DEFAULT_STREAM_CHANNEL_CAPACITY, GRACEFUL_SHUTDOWN_TIMEOUT,
        HANDSHAKE_READ_TIMEOUT, MAX_AUTH_REQ_BYTES, MAX_TCP_REQ_BYTES,
    },
    wire::{
        AuthRequest, AuthResponse, TcpConnectReq, TcpConnectStatus, WireError, AUTH_SUCCESS_STATUS,
    },
};
use bytes::BytesMut;
use futures_channel::mpsc as futures_mpsc;
use http::{header::CONTENT_TYPE, Request, Response, Version};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto,
};
use rustls::ServerConfig;
use std::{
    future::Future,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, OnceLock,
    },
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{mpsc as tokio_mpsc, watch},
};
use tokio_rustls::TlsAcceptor;

const HTTP1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

struct ActiveFlagGuard(Arc<AtomicBool>);

impl Drop for ActiveFlagGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

struct ConnState {
    authenticated_user: OnceLock<String>,
    ip_tunnel_active: Arc<AtomicBool>,
}

impl ConnState {
    fn new() -> Self {
        Self {
            authenticated_user: OnceLock::new(),
            ip_tunnel_active: Arc::new(AtomicBool::new(false)),
        }
    }

    fn bind_user(&self, user_id: &str) -> bool {
        self.authenticated_user.get_or_init(|| user_id.to_owned()) == user_id
    }

    fn is_authenticated_for(&self, user_id: &str) -> bool {
        self.authenticated_user.get().map(String::as_str) == Some(user_id)
    }
}

fn decoy_h2_response() -> Response<H2Body> {
    decoy_response().map(H2Body::full)
}

fn ok_h2_response(body: H2Body) -> Response<H2Body> {
    Response::builder()
        .status(AUTH_SUCCESS_STATUS)
        .header(CONTENT_TYPE, "application/octet-stream")
        .body(body)
        .expect("static 233 response is always valid")
}

/// TLS + HTTP/2 server with HTTP/1.1 decoy fallback for unauthenticated probes.
pub struct H2Server {
    listener: TcpListener,
    tls_acceptor: TlsAcceptor,
    auth: Arc<ServerAuth>,
    config: H2Config,
}

impl H2Server {
    /// Binds a TCP listener on `addr` using `tls_config`, `auth`, and `config`.
    pub async fn bind(
        addr: SocketAddr,
        tls_config: Arc<ServerConfig>,
        auth: ServerAuth,
        config: H2Config,
    ) -> Result<Self, TransportError> {
        let listener = TcpListener::bind(addr).await?;
        let h2_tls = if tls_config.alpn_protocols.iter().any(|p| p == H2_ALPN) {
            tls_config
        } else {
            let mut cloned = (*tls_config).clone();
            cloned.alpn_protocols = vec![H2_ALPN.to_vec(), HTTP1_ALPN.to_vec()];
            Arc::new(cloned)
        };
        Ok(Self {
            listener,
            tls_acceptor: TlsAcceptor::from(h2_tls),
            auth: Arc::new(auth),
            config,
        })
    }

    /// Returns the local socket address bound by this server.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Runs the accept loop until the runtime stops.
    pub async fn serve<H: ServerHandler>(self, handler: Arc<H>) -> Result<(), TransportError> {
        self.serve_with_shutdown(handler, std::future::pending())
            .await
    }

    /// Runs the accept loop until `shutdown` resolves, then gracefully shuts down active connections.
    pub async fn serve_with_shutdown<H, F>(
        self,
        handler: Arc<H>,
        shutdown: F,
    ) -> Result<(), TransportError>
    where
        H: ServerHandler,
        F: Future<Output = ()>,
    {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (done_tx, mut done_rx) = tokio_mpsc::channel::<()>(1);
        tokio::pin!(shutdown);

        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    let _ = shutdown_tx.send(true);
                    break;
                }
                accept_res = self.listener.accept() => {
                    let (tcp, peer_addr) = match accept_res {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::warn!("h2 accept error: {}", err);
                            tokio::select! {
                                _ = &mut shutdown => {
                                    let _ = shutdown_tx.send(true);
                                    break;
                                }
                                _ = tokio::time::sleep(Duration::from_millis(100)) => continue,
                            }
                        }
                    };
                    let tls_acceptor = self.tls_acceptor.clone();
                    let auth = self.auth.clone();
                    let config = self.config;
                    let handler = handler.clone();
                    let mut conn_shutdown = shutdown_rx.clone();
                    let conn_done = done_tx.clone();

                    tokio::spawn(async move {
                        let _conn_done = conn_done;
                        if let Err(err) = Self::serve_connection(
                            tcp,
                            tls_acceptor,
                            auth,
                            config,
                            handler,
                            &mut conn_shutdown,
                        )
                        .await
                        {
                            tracing::debug!("h2 connection {} ended: {}", peer_addr, err);
                        }
                    });
                }
            }
        }

        drop(done_tx);
        let _ = tokio::time::timeout(
            GRACEFUL_SHUTDOWN_TIMEOUT + Duration::from_millis(200),
            done_rx.recv(),
        )
        .await;
        Ok(())
    }

    async fn serve_connection<H: ServerHandler>(
        tcp: TcpStream,
        tls_acceptor: TlsAcceptor,
        auth: Arc<ServerAuth>,
        config: H2Config,
        handler: Arc<H>,
        conn_shutdown: &mut watch::Receiver<bool>,
    ) -> Result<(), TransportError> {
        let _ = tcp.set_nodelay(true);

        let tls_stream = tokio::select! {
            res = tokio::time::timeout(HANDSHAKE_READ_TIMEOUT, tls_acceptor.accept(tcp)) => {
                res.map_err(|_| TransportError::Tls("TLS handshake timed out".to_owned()))??
            }
            _ = conn_shutdown.changed() => return Ok(()),
        };

        let state = Arc::new(ConnState::new());
        let service = service_fn(move |req| {
            let auth = auth.clone();
            let state = state.clone();
            let handler = handler.clone();
            async move {
                Ok::<_, std::convert::Infallible>(
                    Self::handle_request(req, auth, state, config, handler).await,
                )
            }
        });

        let mut builder = auto::Builder::new(TokioExecutor::new());
        builder
            .http1()
            .timer(TokioTimer::new())
            .header_read_timeout(HTTP1_HEADER_READ_TIMEOUT);
        builder
            .http2()
            .timer(TokioTimer::new())
            .adaptive_window(true)
            .keep_alive_interval(config.keep_alive_interval)
            .keep_alive_timeout(config.keep_alive_timeout);

        let conn = builder.serve_connection(TokioIo::new(tls_stream), service);
        tokio::pin!(conn);

        tokio::select! {
            res = &mut conn => res.map_err(|e| TransportError::Http(e.to_string())),
            _ = conn_shutdown.changed() => {
                conn.as_mut().graceful_shutdown();
                let _ = tokio::time::timeout(GRACEFUL_SHUTDOWN_TIMEOUT, conn).await;
                Ok(())
            }
        }
    }

    async fn handle_request<H: ServerHandler>(
        req: Request<Incoming>,
        auth: Arc<ServerAuth>,
        state: Arc<ConnState>,
        config: H2Config,
        handler: Arc<H>,
    ) -> Response<H2Body> {
        if req.version() != Version::HTTP_2 {
            return decoy_h2_response();
        }

        let (endpoint, user_id) = match auth.classify(req.method(), req.uri(), req.headers()) {
            Route::Authenticated { endpoint, user_id } => (endpoint, user_id.to_owned()),
            Route::Decoy => return decoy_h2_response(),
        };

        match endpoint {
            Endpoint::Auth => {
                let mut body = req.into_body();
                let Ok(Ok(mut buf)) = tokio::time::timeout(
                    HANDSHAKE_READ_TIMEOUT,
                    read_bounded_body(&mut body, MAX_AUTH_REQ_BYTES),
                )
                .await
                else {
                    return decoy_h2_response();
                };

                let resp_frame = match AuthRequest::try_decode(&mut buf) {
                    Ok(Some(_)) if buf.is_empty() => {
                        if !state.bind_user(&user_id) {
                            return decoy_h2_response();
                        }
                        AuthResponse::ok(tls::random_padding(config.max_handshake_padding))
                    }
                    Err(WireError::UnsupportedVersion(_)) => AuthResponse::unsupported_version(
                        tls::random_padding(config.max_handshake_padding),
                    ),
                    _ => return decoy_h2_response(),
                };

                let mut out = BytesMut::new();
                if resp_frame.encode(&mut out).is_err() {
                    return decoy_h2_response();
                }
                ok_h2_response(H2Body::full(out.freeze()))
            }
            Endpoint::TcpProxy => {
                if !state.is_authenticated_for(&user_id) {
                    return decoy_h2_response();
                }

                let (mut resp_tx, resp_rx) = futures_mpsc::channel(DEFAULT_STREAM_CHANNEL_CAPACITY);
                let mut req_body = req.into_body();
                let max_padding = config.max_handshake_padding;

                tokio::spawn(async move {
                    let handshake = tokio::time::timeout(
                        HANDSHAKE_READ_TIMEOUT,
                        read_handshake_frame(
                            &mut req_body,
                            MAX_TCP_REQ_BYTES,
                            TcpConnectReq::try_decode,
                        ),
                    )
                    .await
                    .unwrap_or_else(|_| {
                        Err(TransportError::Http(
                            "H2 tcp handshake timed out".to_owned(),
                        ))
                    });
                    match handshake {
                        Ok((tcp_req, initial_read)) => {
                            let pending = PendingTcpStream::from_h2(H2PendingTcpStream::new(
                                req_body,
                                initial_read,
                                resp_tx,
                                max_padding,
                            ));
                            handler.handle_tcp(user_id, tcp_req, pending).await;
                        }
                        Err(err) => {
                            tracing::debug!(
                                "invalid tcp proxy handshake from user {}: {}",
                                user_id,
                                err
                            );
                            let _ = send_h2_tcp_resp(
                                &mut resp_tx,
                                TcpConnectStatus::InvalidRequest,
                                max_padding,
                            )
                            .await;
                            resp_tx.close_channel();
                        }
                    }
                });

                ok_h2_response(H2Body::stream(resp_rx))
            }
            Endpoint::IpTunnel => {
                if !state.is_authenticated_for(&user_id) {
                    return decoy_h2_response();
                }
                if state
                    .ip_tunnel_active
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
                {
                    return decoy_h2_response();
                }
                let active_guard = ActiveFlagGuard(state.ip_tunnel_active.clone());

                let queue_cap = config.packet_queue_capacity.max(1);
                let (resp_tx, resp_rx) = futures_mpsc::channel(queue_cap - 1);
                let tx = PacketSender::from_h2(H2PacketSender::new(resp_tx));
                let rx = PacketReceiver::from_h2(H2PacketReceiver::new(req.into_body()));
                let fut = handler.handle_ip_tunnel(user_id, tx, rx);
                tokio::spawn(async move {
                    let _guard = active_guard;
                    fut.await;
                });

                ok_h2_response(H2Body::packets(resp_rx))
            }
        }
    }
}
