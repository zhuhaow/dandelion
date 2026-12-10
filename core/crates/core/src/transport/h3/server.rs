use super::{
    read_quic_handshake_frame, send_h3_tcp_resp,
    stream::{H3PacketReceiver, H3PacketSender, H3PendingTcpStream},
    CloseOnDrop, H3Config, H3_ALPN,
};
use crate::{
    auth::{Endpoint, Route, ServerAuth},
    transport::{
        decoy_response, tls, PacketReceiver, PacketSender, PendingTcpStream, ServerHandler,
        TransportError, GRACEFUL_SHUTDOWN_TIMEOUT, HANDSHAKE_READ_TIMEOUT, MAX_AUTH_REQ_BYTES,
        MAX_TCP_REQ_BYTES,
    },
    wire::{
        AuthRequest, AuthResponse, QuicStreamType, TcpConnectReq, TcpConnectStatus, WireError,
        AUTH_SUCCESS_STATUS,
    },
};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::{header::CONTENT_TYPE, Response};
use quinn::crypto::rustls::QuicServerConfig;
use rustls::ServerConfig;
use std::{future::Future, net::SocketAddr, sync::Arc, time::Duration};
use tokio::sync::{mpsc as tokio_mpsc, watch};

async fn send_h3_response(
    stream: &mut h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    head: Response<()>,
    body: Bytes,
) -> Result<(), TransportError> {
    stream
        .send_response(head)
        .await
        .map_err(|e| TransportError::Http(e.to_string()))?;
    stream
        .send_data(body)
        .await
        .map_err(|e| TransportError::Http(e.to_string()))?;
    stream
        .finish()
        .await
        .map_err(|e| TransportError::Http(e.to_string()))?;
    Ok(())
}

async fn send_h3_decoy(
    stream: &mut h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
) -> Result<(), TransportError> {
    let (parts, body) = decoy_response().into_parts();
    let mut head = Response::new(());
    *head.status_mut() = parts.status;
    *head.headers_mut() = parts.headers;
    send_h3_response(stream, head, body).await
}

async fn send_h3_auth_response(
    stream: &mut h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    resp_frame: AuthResponse,
) -> Result<(), TransportError> {
    let mut out = BytesMut::new();
    resp_frame.encode(&mut out)?;

    let head = Response::builder()
        .status(AUTH_SUCCESS_STATUS)
        .header(CONTENT_TYPE, "application/octet-stream")
        .body(())
        .expect("static 233 H3 response is always valid");

    send_h3_response(stream, head, out.freeze()).await
}

/// QUIC + HTTP/3 server with one-shot auth unwrapping into raw QUIC streams and datagrams.
pub struct H3Server {
    endpoint: quinn::Endpoint,
    auth: Arc<ServerAuth>,
    config: H3Config,
}

impl H3Server {
    /// Binds a QUIC UDP socket on `addr` using `tls_config`, `auth`, and `config`.
    pub fn bind(
        addr: SocketAddr,
        tls_config: Arc<ServerConfig>,
        auth: ServerAuth,
        config: H3Config,
    ) -> Result<Self, TransportError> {
        let h3_tls = if tls_config.alpn_protocols.as_slice() == [H3_ALPN] {
            tls_config
        } else {
            let mut cloned = (*tls_config).clone();
            cloned.alpn_protocols = vec![H3_ALPN.to_vec()];
            Arc::new(cloned)
        };
        let quic_crypto =
            QuicServerConfig::try_from(h3_tls).map_err(|e| TransportError::Tls(e.to_string()))?;
        let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
        server_cfg.transport_config(config.to_quinn_transport_config()?);

        let endpoint = quinn::Endpoint::server(server_cfg, addr)?;
        Ok(Self {
            endpoint,
            auth: Arc::new(auth),
            config,
        })
    }

    /// Returns the local UDP socket address bound by this server.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    /// Runs the accept loop until the runtime stops.
    pub async fn serve<H: ServerHandler>(self, handler: Arc<H>) -> Result<(), TransportError> {
        self.serve_with_shutdown(handler, std::future::pending())
            .await
    }

    /// Runs the accept loop until `shutdown` resolves, then closes active connections.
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
                incoming = self.endpoint.accept() => {
                    let Some(incoming) = incoming else {
                        break;
                    };
                    let peer_addr = incoming.remote_address();
                    let auth = self.auth.clone();
                    let config = self.config;
                    let handler = handler.clone();
                    let mut conn_shutdown = shutdown_rx.clone();
                    let conn_done = done_tx.clone();

                    tokio::spawn(async move {
                        let _conn_done = conn_done;
                        if let Err(err) = Self::serve_connection(
                            incoming,
                            auth,
                            config,
                            handler,
                            &mut conn_shutdown,
                        )
                        .await
                        {
                            tracing::debug!("h3 connection {} ended: {}", peer_addr, err);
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
        self.endpoint.close(0u32.into(), b"server shutdown");
        Ok(())
    }

    async fn serve_connection<H: ServerHandler>(
        incoming: quinn::Incoming,
        auth: Arc<ServerAuth>,
        config: H3Config,
        handler: Arc<H>,
        conn_shutdown: &mut watch::Receiver<bool>,
    ) -> Result<(), TransportError> {
        let connecting = incoming
            .accept()
            .map_err(|e| TransportError::Quic(e.to_string()))?;

        let conn = tokio::select! {
            res = connecting => res.map_err(|e| TransportError::Quic(e.to_string()))?,
            _ = conn_shutdown.changed() => return Ok(()),
        };
        let close_guard = CloseOnDrop::new(conn.clone(), b"closed");

        let mut h3_conn = h3::server::Connection::new(h3_quinn::Connection::new(conn.clone()))
            .await
            .map_err(|e| TransportError::Http(e.to_string()))?;

        // Phase 1: HTTP/3 authentication (serve 404 decoy until a valid /auth succeeds).
        let user_id = loop {
            let resolver = tokio::select! {
                _ = conn_shutdown.changed() => return Ok(()),
                res = h3_conn.accept() => match res.map_err(|e| TransportError::Http(e.to_string()))? {
                    Some(resolver) => resolver,
                    None => return Ok(()),
                },
            };

            let handled = tokio::time::timeout(HANDSHAKE_READ_TIMEOUT, async {
                let (req, mut stream) = resolver
                    .resolve_request()
                    .await
                    .map_err(|e| TransportError::Http(e.to_string()))?;

                let (endpoint, user_id) =
                    match auth.classify(req.method(), req.uri(), req.headers()) {
                        Route::Authenticated { endpoint, user_id } => {
                            (endpoint, user_id.to_owned())
                        }
                        Route::Decoy => {
                            send_h3_decoy(&mut stream).await?;
                            return Ok::<_, TransportError>(None);
                        }
                    };

                if endpoint != Endpoint::Auth {
                    send_h3_decoy(&mut stream).await?;
                    return Ok(None);
                }

                let mut buf = BytesMut::new();
                loop {
                    match stream.recv_data().await {
                        Ok(Some(chunk)) => {
                            if buf.len().saturating_add(chunk.remaining()) > MAX_AUTH_REQ_BYTES {
                                send_h3_decoy(&mut stream).await?;
                                return Ok(None);
                            }
                            buf.put(chunk);
                        }
                        Ok(None) => break,
                        Err(_) => {
                            send_h3_decoy(&mut stream).await?;
                            return Ok(None);
                        }
                    }
                }

                match AuthRequest::try_decode(&mut buf) {
                    Ok(Some(_)) if buf.is_empty() => {
                        send_h3_auth_response(
                            &mut stream,
                            AuthResponse::ok(tls::random_padding(config.max_handshake_padding)),
                        )
                        .await?;
                        Ok(Some(user_id))
                    }
                    Err(WireError::UnsupportedVersion(_)) => {
                        send_h3_auth_response(
                            &mut stream,
                            AuthResponse::unsupported_version(tls::random_padding(
                                config.max_handshake_padding,
                            )),
                        )
                        .await?;
                        Ok(None)
                    }
                    _ => {
                        send_h3_decoy(&mut stream).await?;
                        Ok(None)
                    }
                }
            })
            .await
            .map_err(|_| TransportError::Http("H3 auth request timed out".to_owned()))??;

            if let Some(user_id) = handled {
                break user_id;
            }
        };

        // Phase 2: Unwrap to raw QUIC — keep `h3_conn` in scope (unpolled) so H3 control/QPACK
        // streams stay open while dispatching DATAGRAMs and raw bi-streams.
        tokio::spawn(handler.handle_ip_tunnel(
            user_id.clone(),
            PacketSender::from_h3(H3PacketSender::new(conn.clone())),
            PacketReceiver::from_h3(H3PacketReceiver::new(conn.clone())),
        ));

        loop {
            tokio::select! {
                _ = conn_shutdown.changed() => {
                    close_guard.disarm();
                    conn.close(0u32.into(), b"server shutdown");
                    return Ok(());
                }
                bi = conn.accept_bi() => {
                    match bi {
                        Ok((mut send, mut recv)) => {
                            let user_id = user_id.clone();
                            let handler = handler.clone();
                            let max_padding = config.max_handshake_padding;
                            tokio::spawn(async move {
                                let handshake = tokio::time::timeout(
                                    HANDSHAKE_READ_TIMEOUT,
                                    read_quic_handshake_frame(
                                        &mut recv,
                                        MAX_TCP_REQ_BYTES,
                                        {
                                            let mut stream_type = None;
                                            move |buf| {
                                                if stream_type.is_none() {
                                                    stream_type = QuicStreamType::try_decode(buf)?;
                                                }
                                                match stream_type {
                                                    Some(QuicStreamType::TcpProxy) => {
                                                        TcpConnectReq::try_decode(buf)
                                                    }
                                                    None => Ok(None),
                                                }
                                            }
                                        },
                                    ),
                                )
                                .await
                                .unwrap_or_else(|_| {
                                    Err(TransportError::Quic(
                                        "tcp handshake timed out".to_owned(),
                                    ))
                                });
                                match handshake {
                                    Ok((tcp_req, initial_read)) => {
                                        let pending = PendingTcpStream::from_h3(
                                            H3PendingTcpStream::new(
                                                send,
                                                recv,
                                                initial_read,
                                                max_padding,
                                            ),
                                        );
                                        handler.handle_tcp(user_id, tcp_req, pending).await;
                                    }
                                    Err(err) => {
                                        tracing::debug!(
                                            "invalid QUIC tcp proxy handshake from user {}: {}",
                                            user_id,
                                            err
                                        );
                                        let _ = send_h3_tcp_resp(
                                            &mut send,
                                            TcpConnectStatus::InvalidRequest,
                                            max_padding,
                                        )
                                        .await;
                                        let _ = send.finish();
                                    }
                                }
                            });
                        }
                        Err(quinn::ConnectionError::ApplicationClosed(_))
                        | Err(quinn::ConnectionError::LocallyClosed) => return Ok(()),
                        Err(err) => return Err(TransportError::Quic(err.to_string())),
                    }
                }
            }
        }
    }
}
