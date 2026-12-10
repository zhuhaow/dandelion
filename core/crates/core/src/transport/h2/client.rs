use super::{
    read_bounded_body, read_handshake_frame,
    stream::{send_channel_bytes, ChannelStream, H2Body, H2PacketReceiver, H2PacketSender},
    H2Config, H2_ALPN,
};
use crate::{
    auth::{ClientAuth, Endpoint},
    transport::{
        authority_from_server_name, decode_auth_resp, encode_auth_req, tls, PacketReceiver,
        PacketSender, ProxyStream, TransportError, DEFAULT_STREAM_CHANNEL_CAPACITY,
        MAX_AUTH_RESP_BYTES, MAX_TCP_RESP_BYTES,
    },
    wire::{TargetAddr, TcpConnectReq, TcpConnectResp, TcpConnectStatus, AUTH_SUCCESS_STATUS},
};
use bytes::BytesMut;
use futures_channel::mpsc as futures_mpsc;
use http::{
    header::CONTENT_TYPE,
    uri::{Authority, Uri},
    Method, Request, Response,
};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::{pki_types::ServerName, ClientConfig};
use std::{net::SocketAddr, sync::Arc};
use tokio::{net::TcpStream, sync::watch};
use tokio_rustls::TlsConnector;

async fn send_h2_request(
    sender: &mut hyper::client::conn::http2::SendRequest<H2Body>,
    authority: &Authority,
    auth: &ClientAuth,
    endpoint: Endpoint,
    body: H2Body,
) -> Result<Response<Incoming>, TransportError> {
    sender.ready().await.map_err(|_| TransportError::Closed)?;

    let uri = Uri::builder()
        .scheme("https")
        .authority(authority.clone())
        .path_and_query(auth.path(endpoint))
        .build()
        .map_err(|e| TransportError::Http(e.to_string()))?;

    let mut req = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(CONTENT_TYPE, "application/octet-stream")
        .body(body)
        .map_err(|e| TransportError::Http(e.to_string()))?;
    auth.apply_headers(req.headers_mut());

    sender
        .send_request(req)
        .await
        .map_err(|e| TransportError::Http(e.to_string()))
}

/// Authenticated HTTP/2 client session over TLS.
pub struct H2ClientSession {
    sender: hyper::client::conn::http2::SendRequest<H2Body>,
    auth: ClientAuth,
    authority: Authority,
    config: H2Config,
    close_tx: watch::Sender<bool>,
}

impl H2ClientSession {
    /// Connects over TLS/TCP, establishes HTTP/2, and authenticates via `/auth`.
    pub async fn connect(
        addr: SocketAddr,
        server_name: ServerName<'static>,
        tls_config: Arc<ClientConfig>,
        auth: ClientAuth,
        config: H2Config,
    ) -> Result<Self, TransportError> {
        let authority = authority_from_server_name(&server_name)?;
        let tls_config = tls::ensure_client_alpn(tls_config, H2_ALPN);
        let auth_payload = encode_auth_req(config.max_handshake_padding)?;

        let tcp = TcpStream::connect(addr).await?;
        let _ = tcp.set_nodelay(true);

        let connector = TlsConnector::from(tls_config);
        let tls_stream = connector.connect(server_name, tcp).await?;

        let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .timer(TokioTimer::new())
            .adaptive_window(true)
            .keep_alive_interval(config.keep_alive_interval)
            .keep_alive_timeout(config.keep_alive_timeout)
            .keep_alive_while_idle(true)
            .handshake(TokioIo::new(tls_stream))
            .await
            .map_err(|e| TransportError::Http(e.to_string()))?;

        let (close_tx, mut close_rx) = watch::channel(false);
        tokio::spawn(async move {
            tokio::select! {
                res = conn => {
                    if let Err(err) = res {
                        tracing::debug!("h2 client connection ended: {}", err);
                    }
                }
                _ = close_rx.changed() => {
                    tracing::debug!("h2 client connection closed by caller");
                }
            }
        });

        let resp = send_h2_request(
            &mut sender,
            &authority,
            &auth,
            Endpoint::Auth,
            H2Body::full(auth_payload),
        )
        .await?;

        if resp.status().as_u16() != AUTH_SUCCESS_STATUS {
            return Err(TransportError::AuthFailed);
        }

        let mut resp_body = resp.into_body();
        let body_buf = read_bounded_body(&mut resp_body, MAX_AUTH_RESP_BYTES).await?;
        decode_auth_resp(body_buf)?;

        Ok(Self {
            sender,
            auth,
            authority,
            config,
            close_tx,
        })
    }

    /// Opens a proxied TCP stream to `(addr, port)` over this authenticated H2 session.
    pub async fn open_tcp(
        &self,
        addr: TargetAddr,
        port: u16,
    ) -> Result<ProxyStream, TransportError> {
        let mut req_buf = BytesMut::new();
        TcpConnectReq::new(
            addr,
            port,
            tls::random_padding(self.config.max_handshake_padding),
        )
        .encode(&mut req_buf)?;

        let (mut req_tx, req_rx) = futures_mpsc::channel(DEFAULT_STREAM_CHANNEL_CAPACITY);
        send_channel_bytes(&mut req_tx, req_buf.freeze()).await?;

        let mut sender = self.sender.clone();
        let resp = send_h2_request(
            &mut sender,
            &self.authority,
            &self.auth,
            Endpoint::TcpProxy,
            H2Body::stream(req_rx),
        )
        .await?;

        if resp.status().as_u16() != AUTH_SUCCESS_STATUS {
            return Err(TransportError::UnexpectedStatus(resp.status().as_u16()));
        }

        let mut resp_body = resp.into_body();
        let (connect_resp, initial_read) = read_handshake_frame(
            &mut resp_body,
            MAX_TCP_RESP_BYTES,
            TcpConnectResp::try_decode,
        )
        .await?;

        if connect_resp.status != TcpConnectStatus::Ok {
            req_tx.close_channel();
            return Err(TransportError::TcpConnectRejected(connect_resp.status));
        }

        Ok(ProxyStream::from_h2(ChannelStream::new(
            resp_body,
            initial_read,
            req_tx,
        )))
    }

    /// Opens the single IPv4 packet tunnel stream associated with this H2 session.
    pub async fn open_ip_tunnel(&self) -> Result<(PacketSender, PacketReceiver), TransportError> {
        let queue_cap = self.config.packet_queue_capacity.max(1);
        let (req_tx, req_rx) = futures_mpsc::channel(queue_cap - 1);
        let mut sender = self.sender.clone();
        let resp = send_h2_request(
            &mut sender,
            &self.authority,
            &self.auth,
            Endpoint::IpTunnel,
            H2Body::packets(req_rx),
        )
        .await?;

        if resp.status().as_u16() != AUTH_SUCCESS_STATUS {
            return Err(TransportError::IpTunnelRejected);
        }

        Ok((
            PacketSender::from_h2(H2PacketSender::new(req_tx)),
            PacketReceiver::from_h2(H2PacketReceiver::new(resp.into_body())),
        ))
    }

    /// Returns `true` if the underlying H2 connection has terminated.
    pub fn is_closed(&self) -> bool {
        self.sender.is_closed()
    }

    /// Closes this HTTP/2 client session and stops its background connection driver.
    pub fn close(&self) {
        let _ = self.close_tx.send_replace(true);
    }
}

impl Drop for H2ClientSession {
    fn drop(&mut self) {
        self.close();
    }
}
