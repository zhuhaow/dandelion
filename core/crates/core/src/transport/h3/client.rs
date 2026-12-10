use super::{
    read_quic_handshake_frame,
    stream::{H3PacketReceiver, H3PacketSender, H3ProxyStream},
    CloseOnDrop, H3Config, H3_ALPN,
};
use crate::{
    auth::{ClientAuth, Endpoint},
    transport::{
        authority_from_server_name, decode_auth_resp, encode_auth_req, server_name_str, tls,
        PacketReceiver, PacketSender, ProxyStream, TransportError, MAX_AUTH_RESP_BYTES,
        MAX_TCP_RESP_BYTES,
    },
    wire::{
        QuicStreamType, TargetAddr, TcpConnectReq, TcpConnectResp, TcpConnectStatus,
        AUTH_SUCCESS_STATUS,
    },
};
use bytes::{Buf, BufMut, BytesMut};
use http::{header::CONTENT_TYPE, uri::Uri, Method, Request};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::{pki_types::ServerName, ClientConfig};
use std::{
    future::poll_fn,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

/// Authenticated QUIC + HTTP/3 client session.
///
/// Authenticates once over HTTP/3 `POST /<prefix>/auth`, then unwraps directly onto raw QUIC
/// bidirectional streams (`open_tcp`) and raw QUIC DATAGRAMs (`open_ip_tunnel`).
pub struct H3ClientSession {
    _endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    config: H3Config,
    ip_tunnel_taken: AtomicBool,
}

impl H3ClientSession {
    /// Connects over QUIC, performs HTTP/3 `/auth`, and keeps the session ready for raw QUIC transport.
    pub async fn connect(
        addr: SocketAddr,
        server_name: ServerName<'static>,
        tls_config: Arc<ClientConfig>,
        auth: ClientAuth,
        config: H3Config,
    ) -> Result<Self, TransportError> {
        let authority = authority_from_server_name(&server_name)?;
        let sni = server_name_str(&server_name)?;
        let quic_crypto = QuicClientConfig::try_from(tls::ensure_client_alpn(tls_config, H3_ALPN))
            .map_err(|e| TransportError::Tls(e.to_string()))?;
        let mut quinn_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
        quinn_cfg.transport_config(config.to_quinn_transport_config()?);

        let uri = Uri::builder()
            .scheme("https")
            .authority(authority)
            .path_and_query(auth.path(Endpoint::Auth))
            .build()
            .map_err(|e| TransportError::Http(e.to_string()))?;
        let mut req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(CONTENT_TYPE, "application/octet-stream")
            .body(())
            .map_err(|e| TransportError::Http(e.to_string()))?;
        auth.apply_headers(req.headers_mut());
        let auth_payload = encode_auth_req(config.max_handshake_padding)?;

        let bind_addr = match addr {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let endpoint = quinn::Endpoint::client(bind_addr)?;
        let conn = endpoint
            .connect_with(quinn_cfg, addr, &sni)
            .map_err(|e| TransportError::Quic(e.to_string()))?
            .await
            .map_err(|e| TransportError::Quic(e.to_string()))?;

        let close_guard = CloseOnDrop::new(conn.clone(), b"auth failed");

        // Perform one-shot HTTP/3 authentication before unwrapping to raw QUIC.
        let (mut h3_driver, mut send_request) =
            h3::client::new(h3_quinn::Connection::new(conn.clone()))
                .await
                .map_err(|e| TransportError::Http(e.to_string()))?;

        let driver_fut = poll_fn(|cx| h3_driver.poll_close(cx));
        let auth_fut = async {
            let mut stream = send_request
                .send_request(req)
                .await
                .map_err(|e| TransportError::Http(e.to_string()))?;
            if !auth_payload.is_empty() {
                stream
                    .send_data(auth_payload)
                    .await
                    .map_err(|e| TransportError::Http(e.to_string()))?;
            }
            stream
                .finish()
                .await
                .map_err(|e| TransportError::Http(e.to_string()))?;

            let resp = stream
                .recv_response()
                .await
                .map_err(|e| TransportError::Http(e.to_string()))?;
            if resp.status().as_u16() != AUTH_SUCCESS_STATUS {
                return Err(TransportError::AuthFailed);
            }

            let mut body_buf = BytesMut::new();
            while let Some(chunk) = stream
                .recv_data()
                .await
                .map_err(|e| TransportError::Http(e.to_string()))?
            {
                if body_buf.len().saturating_add(chunk.remaining()) > MAX_AUTH_RESP_BYTES {
                    return Err(TransportError::Http(
                        "handshake payload exceeds maximum length".to_owned(),
                    ));
                }
                body_buf.put(chunk);
            }
            decode_auth_resp(body_buf)
        };

        let auth_res = {
            tokio::pin!(driver_fut);
            tokio::pin!(auth_fut);
            tokio::select! {
                res = &mut auth_fut => res,
                err = &mut driver_fut => Err(TransportError::Http(err.to_string())),
            }
        };
        auth_res?;
        close_guard.disarm();

        // Keep H3 control/QPACK uni-streams alive until the QUIC connection closes, without polling
        // H3 request dispatchers that would interfere with unwrapped QUIC streams/datagrams.
        let driver_conn = conn.clone();
        tokio::spawn(async move {
            let _keep_alive = (h3_driver, send_request);
            driver_conn.closed().await;
        });

        Ok(Self {
            _endpoint: endpoint,
            conn,
            config,
            ip_tunnel_taken: AtomicBool::new(false),
        })
    }

    /// Opens a proxied TCP stream to `(addr, port)` over a raw QUIC bidirectional stream.
    pub async fn open_tcp(
        &self,
        addr: TargetAddr,
        port: u16,
    ) -> Result<ProxyStream, TransportError> {
        let (mut send, mut recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| TransportError::Quic(e.to_string()))?;

        let mut req_buf = BytesMut::new();
        QuicStreamType::TcpProxy.encode(&mut req_buf);
        TcpConnectReq::new(
            addr,
            port,
            tls::random_padding(self.config.max_handshake_padding),
        )
        .encode(&mut req_buf)?;

        send.write_all(&req_buf)
            .await
            .map_err(|e| TransportError::Quic(e.to_string()))?;

        let (connect_resp, initial_read) =
            read_quic_handshake_frame(&mut recv, MAX_TCP_RESP_BYTES, TcpConnectResp::try_decode)
                .await?;

        if connect_resp.status != TcpConnectStatus::Ok {
            let _ = send.finish();
            return Err(TransportError::TcpConnectRejected(connect_resp.status));
        }

        Ok(ProxyStream::from_h3(H3ProxyStream::new(
            send,
            recv,
            initial_read,
        )))
    }

    /// Returns the direct QUIC DATAGRAM packet handles for this session (can only be called once).
    pub fn open_ip_tunnel(&self) -> Result<(PacketSender, PacketReceiver), TransportError> {
        if self.is_closed() {
            return Err(TransportError::Closed);
        }
        if self
            .ip_tunnel_taken
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(TransportError::IpTunnelRejected);
        }

        Ok((
            PacketSender::from_h3(H3PacketSender::new(self.conn.clone())),
            PacketReceiver::from_h3(H3PacketReceiver::new(self.conn.clone())),
        ))
    }

    /// Returns `true` if the underlying QUIC connection has closed.
    pub fn is_closed(&self) -> bool {
        self.conn.close_reason().is_some()
    }

    /// Closes this QUIC connection immediately.
    pub fn close(&self) {
        self.conn.close(0u32.into(), b"closed");
    }
}

impl Drop for H3ClientSession {
    fn drop(&mut self) {
        self.close();
    }
}
