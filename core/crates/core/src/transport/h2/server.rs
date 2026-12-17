use super::{
    drain_bounded_body, read_tcp_connect_req,
    stream::{ChannelStream, H2Body, H2UdpReceiver, H2UdpSender},
    H2Config, H2_ALPN, HTTP1_ALPN,
};
use crate::{
    auth::{Endpoint, Route, ServerAuth},
    transport::{
        decoy_response, encode_tcp_resp, tls, BoxFuture, PendingTcpStream, ProxyStream,
        ServerHandler, TransportError, UdpReceiver, UdpSender, DEFAULT_STREAM_CHANNEL_CAPACITY,
        GRACEFUL_SHUTDOWN_TIMEOUT, HANDSHAKE_READ_TIMEOUT, MAX_AUTH_PADDING_BYTES,
    },
    wire::TcpConnectStatus,
};
use bytes::Bytes;
use futures_channel::mpsc as futures_mpsc;
use http::{header::CONTENT_TYPE, Request, Response, StatusCode, Version};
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
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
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

fn decoy_h2_response() -> Response<H2Body> {
    decoy_response().map(H2Body::full)
}

fn ok_h2_response(body: H2Body) -> Response<H2Body> {
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/octet-stream")
        .body(body)
        .expect("static 200 OK response is always valid")
}

async fn handle_h2_tcp_stream<H: ServerHandler>(
    mut req_body: Incoming,
    mut resp_tx: futures_mpsc::Sender<Bytes>,
    user_id: String,
    max_padding: usize,
    handler: Arc<H>,
) {
    let handshake =
        tokio::time::timeout(HANDSHAKE_READ_TIMEOUT, read_tcp_connect_req(&mut req_body))
            .await
            .unwrap_or_else(|_| {
                Err(TransportError::Http(
                    "H2 tcp handshake timed out".to_owned(),
                ))
            });

    match handshake {
        Ok((tcp_req, initial_read)) => {
            let stream = ProxyStream::new_server_h2(
                ChannelStream::new_server(req_body, resp_tx),
                initial_read,
            );
            let pending = PendingTcpStream::new(stream, max_padding);
            handler.handle_tcp(user_id, tcp_req, pending).await;
        }
        Err(err) => {
            tracing::debug!("invalid tcp proxy handshake from user {}: {}", user_id, err);
            if let Ok(encoded) = encode_tcp_resp(TcpConnectStatus::InvalidRequest, max_padding) {
                let _ = resp_tx.try_send(encoded);
            }
            resp_tx.close_channel();
        }
    }
}

/// Optional service for ordinary HTTPS requests outside the gateway namespace.
/// Return an error status for a local response, or 404 for the default page.
pub trait HttpHandler: Send + Sync + 'static {
    fn handle(
        &self,
        request: Request<Incoming>,
        peer: SocketAddr,
    ) -> BoxFuture<'_, Result<Response<Incoming>, StatusCode>>;
}

struct Connection<H> {
    auth: Arc<ServerAuth>,
    handler: Arc<H>,
    http: Option<Arc<dyn HttpHandler>>,
    peer: SocketAddr,
    config: H2Config,
    udp_active: Arc<AtomicBool>,
}

/// TLS server with optional HTTP/1.1 and HTTP/2 fallback.
pub struct H2Server {
    listener: TcpListener,
    tls_acceptor: TlsAcceptor,
    auth: Arc<ServerAuth>,
    config: H2Config,
    http: Option<Arc<dyn HttpHandler>>,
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
            http: None,
            config,
        })
    }

    /// Serve ordinary HTTP requests on the same TLS listener.
    pub fn with_http_handler(mut self, handler: impl HttpHandler) -> Self {
        self.http = Some(Arc::new(handler));
        self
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
                    let connection = Connection {
                        auth: self.auth.clone(),
                        handler: handler.clone(),
                        http: self.http.clone(),
                        peer: peer_addr,
                        config: self.config,
                        udp_active: Arc::new(AtomicBool::new(false)),
                    };
                    let mut conn_shutdown = shutdown_rx.clone();
                    let conn_done = done_tx.clone();

                    tokio::spawn(async move {
                        let _conn_done = conn_done;
                        if let Err(err) = Self::serve_connection(
                            tcp,
                            tls_acceptor,
                            connection,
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
        connection: Connection<H>,
        conn_shutdown: &mut watch::Receiver<bool>,
    ) -> Result<(), TransportError> {
        let _ = tcp.set_nodelay(true);

        let mut tls_stream = tokio::select! {
            res = tokio::time::timeout(HANDSHAKE_READ_TIMEOUT, tls_acceptor.accept(tcp)) => {
                res.map_err(|_| TransportError::Tls("TLS handshake timed out".to_owned()))??
            }
            _ = conn_shutdown.changed() => return Ok(()),
        };

        if tls_stream.get_ref().1.alpn_protocol() == Some(tls::ACME_TLS_ALPN) {
            tokio::select! {
                _ = tokio::time::timeout(HANDSHAKE_READ_TIMEOUT, tls_stream.shutdown()) => {}
                _ = conn_shutdown.changed() => {}
            }
            return Ok(());
        }

        let config = connection.config;
        let enable_http = connection.http.is_some();
        let connection = Arc::new(connection);
        let service = service_fn(move |req| {
            let connection = connection.clone();
            async move { Ok::<_, std::convert::Infallible>(connection.handle_request(req).await) }
        });

        let mut builder = auto::Builder::new(TokioExecutor::new());
        builder
            .http1()
            .timer(TokioTimer::new())
            .header_read_timeout(HTTP1_HEADER_READ_TIMEOUT);
        builder
            .http2()
            .timer(TokioTimer::new())
            .max_concurrent_streams(crate::transport::MAX_CONCURRENT_STREAMS)
            .initial_connection_window_size(super::CONNECTION_WINDOW)
            .initial_stream_window_size(super::STREAM_WINDOW)
            .keep_alive_interval(config.keep_alive_interval)
            .keep_alive_timeout(config.keep_alive_timeout);

        if enable_http {
            builder.http2().enable_connect_protocol();
        }
        let conn = builder.serve_connection_with_upgrades(TokioIo::new(tls_stream), service);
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
}

impl<H: ServerHandler> Connection<H> {
    async fn public_http(&self, req: Request<Incoming>) -> Response<H2Body> {
        let Some(http) = &self.http else {
            return decoy_h2_response();
        };
        if self.auth.is_private(req.uri().path(), req.headers()) {
            return decoy_h2_response();
        }
        match http.handle(req, self.peer).await {
            Ok(response) => response.map(|body| H2Body::Http(Box::new(body))),
            Err(StatusCode::NOT_FOUND) => decoy_h2_response(),
            Err(status) => {
                let mut response = Response::new(H2Body::full(Bytes::new()));
                *response.status_mut() = status;
                response
            }
        }
    }

    async fn handle_request(&self, req: Request<Incoming>) -> Response<H2Body> {
        match req.version() {
            Version::HTTP_2 => {}
            Version::HTTP_11 => return self.public_http(req).await,
            _ => return decoy_h2_response(),
        }

        let (endpoint, user_id) = match self.auth.classify(req.method(), req.uri(), req.headers()) {
            Route::Authenticated { endpoint, user_id } => (endpoint, user_id.to_owned()),
            Route::Decoy => return self.public_http(req).await,
        };
        let config = self.config;
        let handler = self.handler.clone();

        match endpoint {
            Endpoint::Auth => {
                let mut body = req.into_body();
                let Ok(Ok(())) = tokio::time::timeout(
                    HANDSHAKE_READ_TIMEOUT,
                    drain_bounded_body(&mut body, MAX_AUTH_PADDING_BYTES),
                )
                .await
                else {
                    return decoy_h2_response();
                };

                ok_h2_response(H2Body::full(tls::random_padding(
                    config.max_handshake_padding,
                )))
            }
            Endpoint::TcpProxy => {
                let (resp_tx, resp_rx) = futures_mpsc::channel(DEFAULT_STREAM_CHANNEL_CAPACITY);
                tokio::spawn(handle_h2_tcp_stream(
                    req.into_body(),
                    resp_tx,
                    user_id,
                    config.max_handshake_padding,
                    handler,
                ));
                ok_h2_response(H2Body::stream(resp_rx))
            }
            Endpoint::UdpProxy => {
                let udp_active = self.udp_active.clone();
                if udp_active
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
                {
                    return decoy_h2_response();
                }
                let active_guard = ActiveFlagGuard(udp_active);

                let queue_cap = config.udp_queue_capacity.max(1);
                let (resp_tx, resp_rx) = futures_mpsc::channel(queue_cap - 1);
                let tx = UdpSender::from_h2(H2UdpSender::new(resp_tx));
                let rx = UdpReceiver::from_h2(H2UdpReceiver::new(req.into_body()));
                let fut = handler.handle_udp(user_id, tx, rx);
                tokio::spawn(async move {
                    let _guard = active_guard;
                    fut.await;
                });

                ok_h2_response(H2Body::udp_messages(resp_rx))
            }
        }
    }
}
