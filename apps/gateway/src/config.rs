use anyhow::{anyhow, ensure, Context, Result};
use dandelion_core::auth::{ServerAuth, UserCredential};
use dandelion_gateway::{reverse_proxy::ProxyRoute, TlsConfig};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
};
use tracing::level_filters::LevelFilter;

pub struct Config {
    pub listen: SocketAddr,
    pub auth: ServerAuth,
    pub reverse_proxy: Vec<ProxyRoute>,
    pub tls: TlsConfig,
    pub log_level: LevelFilter,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    listen: SocketAddr,
    #[serde(default)]
    path_prefix: String,
    #[serde(default)]
    reverse_proxy: Vec<Rule>,
    users: BTreeMap<String, String>,
    tls: Tls,
    log_level: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    host: Option<String>,
    path: Option<String>,
    upstream: String,
}

#[derive(Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase", deny_unknown_fields)]
enum Tls {
    Manual {
        cert: PathBuf,
        key: PathBuf,
    },
    Acme {
        domains: Vec<String>,
        email: Option<String>,
        cache_dir: Option<PathBuf>,
        #[serde(default)]
        staging: bool,
    },
}

pub fn load(path: &Path) -> Result<Config> {
    let input =
        fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    parse(
        &input,
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )
    .with_context(|| format!("invalid configuration in {}", path.display()))
}

fn parse(input: &str, base: &Path) -> Result<Config> {
    // TOML diagnostics can quote a credential or even the entire users table.
    let file: FileConfig = toml::from_str(input).map_err(|e| {
        let offset = e.span().map_or(0, |span| span.start);
        let line = input.as_bytes()[..offset.min(input.len())]
            .iter()
            .filter(|&&b| b == b'\n')
            .count()
            + 1;
        anyhow!(
            "invalid TOML or unexpected field/type near line {line} (check listen, users and tls)"
        )
    })?;
    let users = file
        .users
        .into_iter()
        .map(|(id, token)| UserCredential::new(id, token));
    let auth = ServerAuth::new(&file.path_prefix, users)?;
    let log_level = match file.log_level {
        Some(level) => {
            ensure!(!level.trim().is_empty(), "empty log_level");
            level
                .trim()
                .parse()
                .map_err(|_| anyhow!("invalid log_level"))?
        }
        None => LevelFilter::INFO,
    };
    let tls = match file.tls {
        Tls::Manual { cert, key } => {
            ensure!(!cert.as_os_str().is_empty(), "empty tls.cert");
            ensure!(!key.as_os_str().is_empty(), "empty tls.key");
            TlsConfig::Manual {
                cert_path: base.join(cert),
                key_path: base.join(key),
            }
        }
        Tls::Acme {
            domains,
            email,
            cache_dir,
            staging,
        } => {
            let cache_dir = cache_dir.unwrap_or_else(|| "acme".into());
            ensure!(!cache_dir.as_os_str().is_empty(), "empty tls.cache_dir");
            TlsConfig::Acme {
                domains,
                email,
                cache_dir: base.join(cache_dir),
                staging,
            }
        }
    };
    let reverse_proxy = file
        .reverse_proxy
        .into_iter()
        .enumerate()
        .map(|(i, rule)| {
            ProxyRoute::new(rule.host, rule.path, &rule.upstream)
                .with_context(|| format!("invalid reverse_proxy rule {}", i + 1))
        })
        .collect::<Result<_>>()?;
    Ok(Config {
        reverse_proxy,
        listen: file.listen,
        auth,
        tls,
        log_level,
    })
}
