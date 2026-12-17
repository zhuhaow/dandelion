//! Bridge HTTP/1.1 Upgrade and HTTP/2 extended CONNECT to an HTTP/1.1 origin.
use super::strip_hop_headers;
use http::{header, HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Version};
use hyper::{
    body::{Body, Incoming},
    ext::Protocol,
    upgrade::{self, OnUpgrade},
};
use hyper_util::rt::TokioIo;
use tokio::{io::copy_bidirectional, sync::watch};
use tungstenite::handshake::{client::generate_key, derive_accept_key};

pub(super) struct WebSocket {
    downstream: OnUpgrade,
    pub(super) extended: bool,
    key: HeaderValue,
}

fn has_token(headers: &HeaderMap, name: header::HeaderName, token: &[u8]) -> bool {
    headers.get_all(name).iter().any(|v| {
        v.as_bytes()
            .split(|&b| b == b',')
            .any(|v| v.trim_ascii().eq_ignore_ascii_case(token))
    })
}

pub(super) fn websocket_upgrade(headers: &HeaderMap) -> bool {
    // The origin must select only the protocol we offered.
    let mut upgrades = headers.get_all(header::UPGRADE).iter();
    has_token(headers, header::CONNECTION, b"upgrade")
        && upgrades
            .next()
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"))
        && upgrades.next().is_none()
}

fn upgrade_headers(headers: &mut HeaderMap) {
    headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
}

impl WebSocket {
    pub(super) fn from_request(req: &mut Request<Incoming>) -> Result<Option<Self>, StatusCode> {
        let extended = req.method() == Method::CONNECT;
        if extended {
            if req.version() != Version::HTTP_2
                || !req
                    .extensions()
                    .get::<Protocol>()
                    .is_some_and(|p| p.as_str() == "websocket")
            {
                return Err(StatusCode::METHOD_NOT_ALLOWED);
            }
            *req.method_mut() = Method::GET;
        } else if !has_token(req.headers(), header::UPGRADE, b"websocket") {
            // Ignore other upgrade offers and forward the ordinary HTTP request.
            return Ok(None);
        } else if req.method() != Method::GET
            || req.version() != Version::HTTP_11
            || !has_token(req.headers(), header::CONNECTION, b"upgrade")
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        if !req.body().is_end_stream()
            || req
                .headers()
                .get(header::SEC_WEBSOCKET_VERSION)
                .is_none_or(|v| v != "13")
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        // RFC 8441 omits the key exchange. Perform it on the upstream hop.
        let key = if extended {
            HeaderValue::from_str(&generate_key()).unwrap()
        } else {
            req.headers()
                .get(header::SEC_WEBSOCKET_KEY)
                .cloned()
                .ok_or(StatusCode::BAD_REQUEST)?
        };
        Ok(Some(Self {
            downstream: upgrade::on(req),
            extended,
            key,
        }))
    }

    pub(super) fn prepare_upstream(&self, headers: &mut HeaderMap) {
        upgrade_headers(headers);
        headers.insert(
            header::SEC_WEBSOCKET_VERSION,
            HeaderValue::from_static("13"),
        );
        headers.insert(header::SEC_WEBSOCKET_KEY, self.key.clone());
    }

    pub(super) async fn upgrade(
        self,
        response: &mut Response<Incoming>,
        mut shutdown: watch::Receiver<()>,
    ) -> Result<(), StatusCode> {
        let headers = response.headers_mut();
        if !websocket_upgrade(headers)
            || headers
                .get(header::SEC_WEBSOCKET_ACCEPT)
                .is_none_or(|v| v != derive_accept_key(self.key.as_bytes()).as_str())
        {
            return Err(StatusCode::BAD_GATEWAY);
        }
        strip_hop_headers(headers).map_err(|_| StatusCode::BAD_GATEWAY)?;
        headers.remove(header::CONTENT_LENGTH);
        if self.extended {
            headers.remove(header::SEC_WEBSOCKET_ACCEPT);
            *response.status_mut() = StatusCode::OK;
        } else {
            upgrade_headers(headers);
        }
        let upstream = upgrade::on(response)
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)?;
        tokio::spawn(async move {
            let relay = async {
                let downstream = self.downstream.await.map_err(std::io::Error::other)?;
                copy_bidirectional(&mut TokioIo::new(downstream), &mut TokioIo::new(upstream)).await
            };
            tokio::select! {
                _ = shutdown.changed() => {}
                _ = relay => {}
            }
        });
        Ok(())
    }
}
