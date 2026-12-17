//! Public HTTP routes share the gateway's TLS listener. Only a configured
//! origin can be dialled, including for WebSocket upgrades.
use self::websocket::WebSocket;
use crate::activity::ActivityTracker;
use anyhow::{ensure, Result};
use bytes::Bytes;
use dandelion_core::transport::{h2::HttpHandler, tls::ring_provider, BoxFuture};
use http::{
    header::{self, HeaderName, HeaderValue},
    uri::{Authority, PathAndQuery},
    HeaderMap, Request, Response, StatusCode, Uri, Version,
};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{connect::HttpConnector, Client},
    rt::{TokioExecutor, TokioTimer},
};
use percent_encoding::percent_decode;
use rustls_platform_verifier::BuilderVerifierExt;
use std::{
    borrow::Cow,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::sync::watch;

type HttpResult = Result<Response<Incoming>, StatusCode>;

pub struct ProxyRoute {
    host: Option<String>,
    path: Option<String>,
    upstream: Uri,
}

impl ProxyRoute {
    pub fn new(host: Option<String>, path: Option<String>, upstream: &str) -> Result<Self> {
        if let Some(host) = &host {
            ensure!(
                host.parse::<Authority>()
                    .is_ok_and(|a| a.host() == host && !host.contains('@')),
                "expected a hostname without a port"
            );
        }
        if let Some(path) = &path {
            ensure!(
                path.starts_with('/')
                    && !path.contains(['?', '#', '\\'])
                    && path.parse::<PathAndQuery>().is_ok(),
                "expected an absolute path without a query"
            );
            ensure!(
                !has_dot_segment(path),
                "path must not contain . or .. segments"
            );
        }
        let uri: Uri = upstream
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid upstream URI"))?;
        ensure!(
            matches!(uri.scheme_str(), Some("http" | "https"))
                && uri.authority().is_some_and(valid_authority)
                && uri.path() == "/"
                && uri.query().is_none()
                && !upstream.contains('#'),
            "upstream must be an HTTP or HTTPS origin without credentials, path or query"
        );
        Ok(Self {
            host,
            path,
            upstream: uri,
        })
    }

    fn matches(&self, host: &str, path: &str) -> bool {
        self.host
            .as_ref()
            .is_none_or(|h| h.eq_ignore_ascii_case(host))
            && self.path.as_ref().is_none_or(|prefix| {
                path.strip_prefix(prefix).is_some_and(|rest| {
                    rest.is_empty() || prefix.ends_with('/') || rest.starts_with('/')
                })
            })
    }
}

// Check the form an origin may normalize, but forward the original path and query.
fn has_dot_segment(path: &str) -> bool {
    let decoded: Cow<'_, [u8]> = percent_decode(path.as_bytes()).into();
    decoded
        .split(|&b| matches!(b, b'/' | b'\\'))
        .any(|segment| matches!(segment, b"." | b".."))
}

fn valid_authority(a: &Authority) -> bool {
    !a.host().is_empty()
        && !a.as_str().contains('@')
        && (a.as_str() == a.host() || a.port_u16().is_some_and(|p| p != 0))
}

pub struct ReverseProxy {
    routes: Vec<ProxyRoute>,
    client: Client<HttpsConnector<HttpConnector>, Upload>,
    // Upgraded HTTP/1 connections outlive Hyper's connection driver.
    shutdown: watch::Sender<()>,
}

impl ReverseProxy {
    pub fn new(routes: Vec<ProxyRoute>) -> Result<Self> {
        let tls = rustls::ClientConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()?
            .with_platform_verifier()?
            .with_no_client_auth();
        Ok(Self::with_tls(routes, tls))
    }

    fn with_tls(routes: Vec<ProxyRoute>, tls: rustls::ClientConfig) -> Self {
        let mut tcp = HttpConnector::new();
        tcp.enforce_http(false);
        tcp.set_connect_timeout(Some(Duration::from_secs(10)));
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_http1()
            .wrap_connector(tcp);
        let client = Client::builder(TokioExecutor::new())
            .pool_timer(TokioTimer::new())
            .pool_max_idle_per_host(32)
            .build(connector);
        Self {
            routes,
            client,
            shutdown: watch::channel(()).0,
        }
    }

    async fn forward(&self, mut req: Request<Incoming>, peer: SocketAddr) -> HttpResult {
        let authority = request_authority(&req)?;
        if has_dot_segment(req.uri().path()) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let route = self
            .routes
            .iter()
            .find(|route| route.matches(authority.host(), req.uri().path()))
            .ok_or(StatusCode::NOT_FOUND)?;
        let downstream = req.version();
        // Hyper sends 100 Continue when we start reading an HTTP/1.1 body.
        // On HTTP/2, fail immediately so the client can retry without Expect.
        for expect in req.headers().get_all(header::EXPECT) {
            if downstream != Version::HTTP_11
                || !expect.as_bytes().eq_ignore_ascii_case(b"100-continue")
            {
                return Err(StatusCode::EXPECTATION_FAILED);
            }
        }
        req.headers_mut().remove(header::EXPECT);
        let ws = WebSocket::from_request(&mut req)?;
        let path = req
            .uri()
            .path_and_query()
            .filter(|p| p.path().starts_with('/'))
            .ok_or(StatusCode::BAD_REQUEST)?
            .clone();
        let mut target = route.upstream.clone().into_parts();
        target.path_and_query = Some(path);
        *req.uri_mut() = Uri::from_parts(target).map_err(|_| StatusCode::BAD_REQUEST)?;
        if downstream == Version::HTTP_2 {
            merge_cookies(req.headers_mut())?;
        }
        *req.version_mut() = Version::HTTP_11;
        req.extensions_mut().clear();

        let chunked = req.body().size_hint().exact().is_none();
        let headers = req.headers_mut();
        strip_hop_headers(headers).map_err(|_| StatusCode::BAD_REQUEST)?;
        headers.remove(header::HOST); // Hyper sets Host from the configured origin.
        headers.remove("forwarded");
        headers.remove("x-forwarded-port");
        headers.remove("x-real-ip");
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_str(&peer.ip().to_string()).unwrap(),
        );
        headers.insert(
            "x-forwarded-host",
            HeaderValue::from_str(authority.as_str()).unwrap(),
        );
        headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        if let Some(ws) = &ws {
            ws.prepare_upstream(headers);
        } else if chunked {
            // Unknown-length bodies need explicit framing even on GET and HEAD.
            headers.remove(header::CONTENT_LENGTH);
            headers.insert(
                header::TRANSFER_ENCODING,
                HeaderValue::from_static("chunked"),
            );
        }

        let mut response = self.send(req).await?;
        *response.version_mut() = downstream;
        response.headers_mut().remove(header::ALT_SVC);
        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
            let ws = ws.ok_or(StatusCode::BAD_GATEWAY)?;
            ws.upgrade(&mut response, self.shutdown.subscribe()).await?;
        } else {
            // A 2xx for extended CONNECT would open a tunnel on the client side.
            if ws.is_some_and(|ws| ws.extended) && response.status().is_success() {
                return Err(StatusCode::BAD_GATEWAY);
            }
            strip_hop_headers(response.headers_mut()).map_err(|_| StatusCode::BAD_GATEWAY)?;
        }
        Ok(response)
    }

    // Bound the wait for headers, but let an active upload run indefinitely.
    async fn send(&self, req: Request<Incoming>) -> HttpResult {
        let progress = Arc::new(ActivityTracker::new());
        let request = req.map(|body| Upload {
            body,
            progress: progress.clone(),
        });
        tokio::select! {
            result = self.client.request(request) => result.map_err(|_| StatusCode::BAD_GATEWAY),
            _ = progress.wait_idle(Duration::from_secs(60)) => Err(StatusCode::GATEWAY_TIMEOUT),
        }
    }
}

struct Upload {
    body: Incoming,
    progress: Arc<ActivityTracker>,
}

impl Body for Upload {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let frame = Pin::new(&mut self.body).poll_frame(cx);
        if matches!(&frame, Poll::Ready(Some(Ok(f))) if f.data_ref().is_some_and(|b| !b.is_empty()))
        {
            self.progress.touch();
        }
        frame
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
}

impl HttpHandler for ReverseProxy {
    fn handle(&self, request: Request<Incoming>, peer: SocketAddr) -> BoxFuture<'_, HttpResult> {
        Box::pin(self.forward(request, peer))
    }
}

// HTTP/2 can split Cookie for compression. HTTP/1.1 expects one field (RFC 9113 §8.2.3).
fn merge_cookies(headers: &mut HeaderMap) -> Result<(), StatusCode> {
    let cookies = headers.get_all(header::COOKIE);
    if cookies.iter().nth(1).is_none() {
        return Ok(());
    }
    let mut joined = Vec::new();
    for (i, cookie) in cookies.iter().enumerate() {
        if i > 0 {
            joined.extend_from_slice(b"; ");
        }
        joined.extend_from_slice(cookie.as_bytes());
    }
    let mut value =
        HeaderValue::from_maybe_shared(Bytes::from(joined)).map_err(|_| StatusCode::BAD_REQUEST)?;
    value.set_sensitive(true);
    headers.insert(header::COOKIE, value);
    Ok(())
}

fn request_authority<B>(req: &Request<B>) -> Result<Authority, StatusCode> {
    let mut hosts = req.headers().get_all(header::HOST).iter();
    let host = hosts
        .next()
        .map(|v| Authority::try_from(v.as_bytes()))
        .transpose()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    if hosts.next().is_some() || host.as_ref().is_some_and(|h| !valid_authority(h)) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let Some(authority) = req.uri().authority() else {
        return host.ok_or(StatusCode::BAD_REQUEST);
    };
    if !valid_authority(authority) {
        return Err(StatusCode::BAD_REQUEST);
    }
    if let Some(host) = host {
        let default_port = match req.uri().scheme_str() {
            Some("https") => Some(443),
            Some("http") => Some(80),
            _ => None,
        };
        if !authority.host().eq_ignore_ascii_case(host.host())
            || authority.port_u16().or(default_port) != host.port_u16().or(default_port)
        {
            return Err(StatusCode::BAD_REQUEST);
        }
    }
    Ok(authority.clone())
}

// Remove fields nominated by Connection as well as the standard hop-by-hop
// fields. The next hop gets its own framing and upgrade headers.
fn strip_hop_headers(headers: &mut HeaderMap) -> Result<(), ()> {
    let names = headers
        .get_all(header::CONNECTION)
        .iter()
        .flat_map(|v| v.as_bytes().split(|&b| b == b','))
        .map(<[u8]>::trim_ascii)
        .filter(|v| !v.is_empty())
        .map(HeaderName::from_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ())?;
    for name in names {
        headers.remove(name);
    }
    for name in [
        "connection",
        "http2-settings",
        "proxy-connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
mod websocket;
