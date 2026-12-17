use super::{
    stream::{ChannelStream, H2Body, H2UdpReceiver, H2UdpSender},
    H2Config, H2_ALPN,
};
use crate::{
    auth::{ClientAuth, Endpoint},
    transport::{
        authority_from_server_name, tls, ProxyStream, TransportError, UdpReceiver, UdpSender,
        DEFAULT_STREAM_CHANNEL_CAPACITY,
    },
    wire::{TargetAddr, TcpConnectReq},
};
use bytes::BytesMut;
use futures_channel::mpsc as futures_mpsc;
use http::{
    header::CONTENT_TYPE,
    uri::{Authority, Uri},
    Method, Request, Response, StatusCode,
};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::{pki_types::ServerName, ClientConfig};
use std::{future::Future, net::SocketAddr, sync::Arc};
use tokio::{net::TcpStream, sync::watch};
use tokio_rustls::TlsConnector;

async fn start_h2_request(
    sender: &mut hyper::client::conn::http2::SendRequest<H2Body>,
    authority: &Authority,
    auth: &ClientAuth,
    endpoint: Endpoint,
    body: H2Body,
) -> Result<
    impl Future<Output = Result<Response<Incoming>, TransportError>> + Send + 'static,
    TransportError,
> {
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

    let resp_fut = sender.send_request(req);
    Ok(async move {
        resp_fut
            .await
            .map_err(|e| TransportError::Http(e.to_string()))
    })
}

/// HTTP/2 client session over TLS with per-request authentication.
pub struct H2ClientSession {
    sender: hyper::client::conn::http2::SendRequest<H2Body>,
    auth: ClientAuth,
    authority: Authority,
    config: H2Config,
    close_tx: watch::Sender<bool>,
}

impl H2ClientSession {
    /// Connects over TLS/TCP and establishes HTTP/2 without requiring a prior `/v1/auth` round trip.
    pub async fn connect(
        addr: SocketAddr,
        server_name: ServerName<'static>,
        tls_config: Arc<ClientConfig>,
        auth: ClientAuth,
        config: H2Config,
    ) -> Result<Self, TransportError> {
        let authority = authority_from_server_name(&server_name)?;
        let tls_config = tls::ensure_client_alpn(tls_config, H2_ALPN);

        let tcp = TcpStream::connect(addr).await?;
        let _ = tcp.set_nodelay(true);

        let connector = TlsConnector::from(tls_config);
        let tls_stream = connector.connect(server_name, tcp).await?;

        let (sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .timer(TokioTimer::new())
            .initial_connection_window_size(super::CONNECTION_WINDOW)
            .initial_stream_window_size(super::STREAM_WINDOW)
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

        Ok(Self {
            sender,
            auth,
            authority,
            config,
            close_tx,
        })
    }

    /// Optimistically opens a proxied TCP stream to `(addr, port)` over this HTTP/2 session.
    ///
    /// Dispatches `POST /<prefix>/v1/tcp` and `TcpConnectReq` immediately without waiting for the
    /// response headers or [`TcpConnectResp`]; both are validated lazily on the first read.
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
        req_tx
            .try_send(req_buf.freeze())
            .expect("fresh stream channel has capacity");

        let mut sender = self.sender.clone();
        let resp_fut = start_h2_request(
            &mut sender,
            &self.authority,
            &self.auth,
            Endpoint::TcpProxy,
            H2Body::stream(req_rx),
        )
        .await?;

        Ok(ProxyStream::new_client_h2(ChannelStream::new_client(
            resp_fut, req_tx,
        )))
    }

    /// Wait for the gateway to accept the shared UDP stream before exposing either half.
    pub async fn open_udp(&self) -> Result<(UdpSender, UdpReceiver), TransportError> {
        let queue_cap = self.config.udp_queue_capacity.max(1);
        let (req_tx, req_rx) = futures_mpsc::channel(queue_cap - 1);
        let mut sender = self.sender.clone();
        let response = start_h2_request(
            &mut sender,
            &self.authority,
            &self.auth,
            Endpoint::UdpProxy,
            H2Body::udp_messages(req_rx),
        )
        .await?
        .await?;
        if response.status() != StatusCode::OK {
            return Err(TransportError::UdpProxyRejected);
        }

        Ok((
            UdpSender::from_h2(H2UdpSender::new(req_tx)),
            UdpReceiver::from_h2(H2UdpReceiver::new(response.into_body())),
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
