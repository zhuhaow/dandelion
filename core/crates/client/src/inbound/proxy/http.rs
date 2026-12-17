//! One HTTP/1 request per client connection, or a CONNECT tunnel.
//! Hyper owns framing on both sides, including any body sent before the dial.
use super::{connect, ConnectError, Remote, HANDSHAKE_TIMEOUT};
use crate::routing::{Router, Routing};
use bytes::Bytes;
use http::{
    header::{CONTENT_LENGTH, HOST, TRANSFER_ENCODING},
    HeaderMap, HeaderValue, Method, Request, Response, StatusCode,
};
use http_body_util::{BodyExt, Either, Empty};
use hyper::{
    body::{Body as _, Incoming},
    client::conn::http1,
    server::conn::http1::Builder,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{
    cell::{Cell, RefCell},
    convert::Infallible,
    io,
    rc::Rc,
};
use tokio::{
    io::{copy_bidirectional, AsyncWriteExt},
    net::TcpStream,
    task::JoinSet,
    time::{timeout, timeout_at, Instant},
};

type Body = Either<Incoming, Empty<Bytes>>;

pub(super) async fn serve<R: Router>(routing: Rc<Routing<R>>, client: TcpStream) -> io::Result<()> {
    let tunnel = Cell::new(None);
    let driver = RefCell::new(JoinSet::new());
    let service = service_fn(|request| async {
        let response = match proxy(&routing, request, &tunnel, &driver).await {
            Ok(response) => response,
            Err(status) => {
                let mut response = Response::new(Either::Right(Empty::new()));
                *response.status_mut() = status;
                response
            }
        };
        Ok::<_, Infallible>(response)
    });
    let parts = Builder::new()
        .keep_alive(false)
        .timer(TokioTimer::new())
        .header_read_timeout(HANDSHAKE_TIMEOUT)
        .serve_connection(TokioIo::new(client), service)
        .without_shutdown()
        .await
        .map_err(io::Error::other)?;

    if let Some(mut remote) = tunnel.take() {
        let mut client = parts.io.into_inner();
        // CONNECT and the first TLS bytes can arrive in the same read.
        remote.write_all(&parts.read_buf).await?;
        // Release Hyper's read allocation before the long-lived relay.
        drop(parts.read_buf);
        copy_bidirectional(&mut client, &mut remote).await?;
    }
    Ok(())
}

async fn proxy<R: Router>(
    routing: &Routing<R>,
    mut request: Request<Incoming>,
    tunnel: &Cell<Option<Remote>>,
    driver: &RefCell<JoinSet<()>>,
) -> Result<Response<Body>, StatusCode> {
    let is_connect = request.method() == Method::CONNECT;
    let uri = request.uri();
    let authority = uri.authority().ok_or(StatusCode::BAD_REQUEST)?;
    if authority.as_str().contains('@')
        || (is_connect && uri.scheme().is_some())
        || (!is_connect && uri.scheme_str() != Some("http"))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let host = authority.host();
    let port = match authority.port_u16() {
        Some(port) => port,
        None if !is_connect && host == authority.as_str() => 80,
        None => return Err(StatusCode::BAD_REQUEST),
    };
    let host = host
        .strip_prefix('[')
        .and_then(|ip| ip.strip_suffix(']'))
        .unwrap_or(host);
    let remote = timeout(HANDSHAKE_TIMEOUT, connect(routing, host.to_owned(), port))
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|e| match e {
            ConnectError::Invalid => StatusCode::BAD_REQUEST,
            ConnectError::Rejected => StatusCode::FORBIDDEN,
            ConnectError::Failed => StatusCode::BAD_GATEWAY,
        })?;
    if is_connect {
        tunnel.set(Some(remote));
        return Ok(Response::new(Either::Right(Empty::new())));
    }

    let host = authority
        .as_str()
        .parse()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    *request.uri_mut() = uri
        .path_and_query()
        .ok_or(StatusCode::BAD_REQUEST)?
        .clone()
        .into();
    // Hyper otherwise assumes GET and HEAD have no body when the decoded
    // length is unknown. Explicitly frame the next hop, including for GET.
    let chunked = request.body().size_hint().exact().is_none();
    strip_hop_headers(request.headers_mut());
    if chunked {
        request.headers_mut().remove(CONTENT_LENGTH);
        request
            .headers_mut()
            .insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
    }
    request.headers_mut().insert(HOST, host);

    let (mut sender, connection) = http1::handshake(TokioIo::new(remote))
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    // Keep the upstream driver alive while Hyper streams the response body.
    driver.borrow_mut().spawn_local(async move {
        let _ = connection.await;
    });
    // Bound the wait for response headers without imposing a total time
    // limit on uploads that are still making progress.
    let last_progress = Rc::new(Cell::new(Instant::now()));
    let progress = last_progress.clone();
    let request = request.map(|body| {
        body.map_frame(move |frame| {
            progress.set(Instant::now());
            frame
        })
    });
    let response = sender.send_request(request);
    tokio::pin!(response);
    let mut response = loop {
        let deadline = last_progress.get() + HANDSHAKE_TIMEOUT;
        match timeout_at(deadline, &mut response).await {
            Ok(result) => break result.map_err(|_| StatusCode::BAD_GATEWAY)?,
            Err(_) if last_progress.get() + HANDSHAKE_TIMEOUT > Instant::now() => continue,
            Err(_) => return Err(StatusCode::GATEWAY_TIMEOUT),
        }
    };
    strip_hop_headers(response.headers_mut());
    Ok(response.map(Either::Left))
}

fn strip_hop_headers(headers: &mut HeaderMap) {
    let names: Vec<_> = headers
        .get_all("connection")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|v| v.trim().to_owned())
        .collect();
    for name in names {
        headers.remove(name);
    }
    for name in [
        "connection",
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
}
