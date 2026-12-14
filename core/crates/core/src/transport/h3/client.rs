use super::{
    stream::{H3ProxyStream, H3UdpReceiver, H3UdpSender},
    CloseOnDrop, H3Config, H3_ALPN,
};
use crate::{
    auth::{ClientAuth, Endpoint},
    transport::{
        authority_from_server_name, server_name_str, tls, ProxyStream, TransportError, UdpReceiver,
        UdpSender, MAX_AUTH_PADDING_BYTES,
    },
    wire::{QuicStreamType, TargetAddr, TcpConnectReq},
};
use bytes::{Buf, BytesMut};
use http::{header::CONTENT_TYPE, uri::Uri, Method, Request, StatusCode};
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
/// Authenticates once over HTTP/3 `POST /<prefix>/v1/auth`, then unwraps directly onto raw QUIC
/// bidirectional streams (`open_tcp`) and raw QUIC DATAGRAMs (`open_udp`).
pub struct H3ClientSession {
    _endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    config: H3Config,
    udp_taken: AtomicBool,
}

impl H3ClientSession {
    /// Connects over QUIC, performs HTTP/3 `/v1/auth`, and keeps the session ready for raw QUIC transport.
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
        let auth_payload = tls::random_padding(config.max_handshake_padding);

        let bind_addr = match addr {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let endpoint = quinn::Endpoint::client(bind_addr)?;
        let conn = endpoint
            .connect_with(quinn_cfg, addr, &sni)
            .map_err(|e| TransportError::Quic(e.to_string()))?
            .await
            .map_err(|e| match &e {
                // QUIC CRYPTO_ERROR carries the TLS alert in its low byte.
                quinn::ConnectionError::TransportError(err)
                    if (0x100..0x200).contains(&u64::from(err.code)) =>
                {
                    TransportError::Tls(e.to_string())
                }
                quinn::ConnectionError::ConnectionClosed(close)
                    if (0x100..0x200).contains(&u64::from(close.error_code)) =>
                {
                    TransportError::Tls(e.to_string())
                }
                _ => TransportError::Quic(e.to_string()),
            })?;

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
            if resp.status() != StatusCode::OK {
                return Err(TransportError::AuthFailed);
            }

            let mut total_len = 0usize;
            while let Some(chunk) = stream
                .recv_data()
                .await
                .map_err(|e| TransportError::Http(e.to_string()))?
            {
                total_len = total_len.saturating_add(chunk.remaining());
                if total_len > MAX_AUTH_PADDING_BYTES {
                    return Err(TransportError::Http(
                        "handshake payload exceeds maximum length".to_owned(),
                    ));
                }
            }
            Ok(())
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
            udp_taken: AtomicBool::new(false),
        })
    }

    /// Optimistically opens a proxied TCP stream to `(addr, port)` over a raw QUIC bi-stream.
    ///
    /// Writes `TcpConnectReq` immediately and returns the writable stream without waiting for
    /// [`TcpConnectResp`]; the server's handshake status is validated lazily on the first read.
    pub async fn open_tcp(
        &self,
        addr: TargetAddr,
        port: u16,
    ) -> Result<ProxyStream, TransportError> {
        let mut req_buf = BytesMut::new();
        QuicStreamType::TcpProxy.encode(&mut req_buf);
        TcpConnectReq::new(
            addr,
            port,
            tls::random_padding(self.config.max_handshake_padding),
        )
        .encode(&mut req_buf)?;

        let (mut send, recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| TransportError::Quic(e.to_string()))?;

        send.write_all(&req_buf)
            .await
            .map_err(|e| TransportError::Quic(e.to_string()))?;

        Ok(ProxyStream::new_client_h3(H3ProxyStream::new(send, recv)))
    }

    /// Returns the direct QUIC DATAGRAM UDP proxy handles for this session (can only be called once).
    pub fn open_udp(&self) -> Result<(UdpSender, UdpReceiver), TransportError> {
        if self.is_closed() {
            return Err(TransportError::Closed);
        }
        if self.conn.max_datagram_size().is_none() {
            return Err(TransportError::UdpProxyRejected);
        }
        if self
            .udp_taken
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(TransportError::UdpProxyRejected);
        }

        Ok((
            UdpSender::from_h3(H3UdpSender::new(self.conn.clone())),
            UdpReceiver::from_h3(H3UdpReceiver::new(self.conn.clone())),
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
