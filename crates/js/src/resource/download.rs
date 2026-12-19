//! Fetch the provider archive through one explicitly selected outbound.
use anyhow::{bail, ensure, Context, Result};
use bytes::Bytes;
use dandelion_client::outbound::Outbound;
use http::{header, HeaderValue, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Empty};
use hyper::{body::Incoming, client::conn::http1};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use std::{fs::File, path::Path};
use tokio::io::{AsyncSeekExt, AsyncWriteExt, BufWriter};
use tokio_rustls::TlsConnector;

const MAX_DOWNLOAD: usize = 32 * 1024 * 1024;

pub(crate) struct Validator {
    pub(super) uri: Uri,
    pub(super) etag: HeaderValue,
}

pub(crate) struct Download {
    pub file: File,
    pub validator: Option<Validator>,
}

pub(crate) async fn save(
    uri: Uri,
    response: Response<Incoming>,
    dir: &Path,
) -> Result<Option<Download>> {
    if response.status() == StatusCode::NOT_MODIFIED {
        return Ok(None);
    }
    let validator = response
        .headers()
        .get(header::ETAG)
        .cloned()
        .map(|etag| Validator { uri, etag });
    ensure!(
        response.status() == StatusCode::OK,
        "resource download returned HTTP {}",
        response.status()
    );
    let mut body = response.into_body();
    let file = tempfile::tempfile_in(dir).map_err(super::temp_error)?;
    let mut writer = BufWriter::with_capacity(65536, tokio::fs::File::from_std(file));
    let mut total = 0;
    while let Some(frame) = body.frame().await {
        if let Ok(bytes) = frame?.into_data() {
            total += bytes.len();
            ensure!(total <= MAX_DOWNLOAD, "resource download too large");
            writer.write_all(&bytes).await?;
        }
    }
    writer.flush().await?;
    let mut file = writer.into_inner();
    file.rewind().await?;
    Ok(Some(Download {
        file: file.into_std().await,
        validator,
    }))
}

pub(crate) fn validate_url(uri: &Uri) -> Result<ServerName<'static>> {
    let authority = uri.authority().context("missing resource download host")?;
    let host = authority.host();
    ensure!(
        uri.scheme_str() == Some("https")
            && !host.is_empty()
            && matches!(authority.as_str().strip_prefix(host), Some("" | ":443")),
        "expected HTTPS download on port 443 without credentials"
    );
    let target = host.trim_matches(['[', ']']);
    let target = target.strip_suffix('.').unwrap_or(target);
    Ok(ServerName::try_from(target.to_ascii_lowercase())?)
}

pub(crate) async fn get(
    outbound: &Outbound,
    tls: &TlsConnector,
    mut uri: Uri,
    mut auth: Option<HeaderValue>,
    previous: Option<&Validator>,
) -> Result<(Uri, Response<Incoming>)> {
    for _ in 0..=3 {
        let name = validate_url(&uri)?;
        let host = uri.host().context("missing resource download host")?;
        let stream = outbound.connect_tcp(&name.to_str(), 443).await?;
        let stream = tls.connect(name, stream).await?;
        let (mut sender, driver) = http1::handshake(TokioIo::new(stream)).await?;
        tokio::task::spawn_local(async move {
            let _ = driver.await;
        });

        // Display supplies the leading slash for URLs like https://host?list=a.
        let mut request = Request::get(
            uri.path_and_query()
                .context("missing download path")?
                .to_string(),
        )
        .header(header::HOST, host)
        .header(
            header::USER_AGENT,
            concat!("Dandelion/", env!("CARGO_PKG_VERSION")),
        )
        .body(Empty::<Bytes>::new())?;
        // Never forward credentials to a redirect target.
        if let Some(value) = auth.take() {
            request.headers_mut().insert(header::AUTHORIZATION, value);
        }
        let tag = previous.filter(|tag| tag.uri == uri);
        if let Some(tag) = tag {
            request
                .headers_mut()
                .insert(header::IF_NONE_MATCH, tag.etag.clone());
        }
        let response = sender.send_request(request).await?;
        if response.status() == StatusCode::NOT_MODIFIED {
            ensure!(tag.is_some(), "unexpected HTTP 304");
            return Ok((uri, response));
        }
        if !response.status().is_redirection() {
            return Ok((uri, response));
        }
        uri = response
            .headers()
            .get(header::LOCATION)
            .context("missing resource redirect")?
            .to_str()?
            .parse()?;
    }
    bail!("too many resource redirects")
}
