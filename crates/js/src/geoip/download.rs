use super::Provider;
use crate::resource::download::{get, save, Download, Validator};
use anyhow::Result;
use base64::prelude::*;
use dandelion_client::outbound::Outbound;
use http::{HeaderValue, StatusCode, Uri};
use std::path::Path;
use time::OffsetDateTime;
use tokio_rustls::TlsConnector;

const MAXMIND: &str =
    "https://download.maxmind.com/geoip/databases/GeoLite2-Country/download?suffix=tar.gz";

fn dbip_url(year: i32, month: u8) -> Uri {
    format!("https://download.db-ip.com/free/dbip-country-lite-{year}-{month:02}.mmdb.gz")
        .parse()
        .expect("valid DB-IP URL")
}

pub(super) async fn fetch(
    provider: &Provider,
    outbound: &Outbound,
    dir: &Path,
    tls: &TlsConnector,
    previous: Option<&Validator>,
) -> Result<Option<Download>> {
    let (uri, response) = match provider {
        Provider::DbIp => {
            let now = OffsetDateTime::now_utc();
            let year = now.year();
            let month = now.month() as u8;
            let response = get(outbound, tls, dbip_url(year, month), None, previous).await?;
            // The new monthly edition may not be published on the first day.
            if response.1.status() == StatusCode::NOT_FOUND {
                let fallback = if month == 1 {
                    dbip_url(year - 1, 12)
                } else {
                    dbip_url(year, month - 1)
                };
                get(outbound, tls, fallback, None, previous).await?
            } else {
                response
            }
        }
        Provider::MaxMind { account, key } => {
            let token = BASE64_STANDARD.encode(format!("{account}:{key}"));
            let mut auth = HeaderValue::from_str(&format!("Basic {token}"))?;
            auth.set_sensitive(true);
            get(
                outbound,
                tls,
                Uri::from_static(MAXMIND),
                Some(auth),
                previous,
            )
            .await?
        }
    };
    save(uri, response, dir).await
}
