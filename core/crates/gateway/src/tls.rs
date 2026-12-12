use dandelion_core::transport::{
    tls::{
        build_server_config_from_pem, build_server_config_with_resolver, ring_provider,
        ACME_TLS_ALPN,
    },
    TransportError,
};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt,
    NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use rcgen::{
    CertificateParams, CustomExtension, DistinguishedName, KeyPair, PKCS_ECDSA_P256_SHA256,
};
use rustls::{
    crypto::CryptoProvider,
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
    ServerConfig,
};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, OpenOptions},
    future::Future,
    io::{self, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, RwLock,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use thiserror::Error;

/// Default lead time before certificate expiration when scheduling ACME renewal.
pub const DEFAULT_ACME_RENEW_BEFORE: Duration = Duration::from_secs(30 * 24 * 60 * 60);

const ACME_MAX_SLEEP_SLICE: Duration = Duration::from_secs(12 * 60 * 60);
const ACME_INITIAL_BACKOFF: Duration = Duration::from_secs(5);
const ACME_MAX_BACKOFF: Duration = Duration::from_secs(60 * 60);
const ACME_POLL_TIMEOUT: Duration = Duration::from_secs(90);
const ACME_ISSUE_TIMEOUT: Duration = Duration::from_secs(180);
const ACME_CLOCK_SKEW_TOLERANCE: Duration = Duration::from_secs(5 * 60);

const ACME_CERT_BUNDLE_FILE: &str = "cert.pem";
const ACME_ACCOUNT_FILE: &str = "account.json";

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Errors returned when configuring, loading, or renewing gateway TLS certificates.
#[derive(Debug, Error)]
pub enum TlsError {
    #[error("invalid TLS configuration: {0}")]
    InvalidConfig(String),

    #[error("TLS I/O failed at {path}: {source}")]
    Io { path: PathBuf, source: io::Error },

    #[error("failed to parse TLS certificate or private key: {0}")]
    CertParse(String),

    #[error("ACME operation failed: {0}")]
    Acme(String),

    #[error(transparent)]
    Transport(#[from] TransportError),
}

struct IssueFailure {
    err: TlsError,
    retry_after: Option<Instant>,
}

impl IssueFailure {
    fn new(err: TlsError) -> Self {
        Self {
            err,
            retry_after: None,
        }
    }

    fn from_acme(err: instant_acme::Error) -> Self {
        let retry_after = match &err {
            instant_acme::Error::Timeout(deadline) => *deadline,
            _ => None,
        };
        Self {
            err: TlsError::Acme(err.to_string()),
            retry_after,
        }
    }
}

impl From<TlsError> for IssueFailure {
    fn from(err: TlsError) -> Self {
        Self::new(err)
    }
}

/// TLS certificate source configuration for the gateway.
#[derive(Debug, Clone)]
pub enum TlsConfig {
    /// Load a static PEM certificate chain and private key from disk at startup.
    Manual {
        cert_path: PathBuf,
        key_path: PathBuf,
    },
    /// Automatically provision and renew certificates using ACME `TLS-ALPN-01` on TCP port 443.
    Acme {
        domains: Vec<String>,
        email: Option<String>,
        cache_dir: PathBuf,
        staging: bool,
    },
}

/// Manages gateway TLS configurations for HTTP/2 and HTTP/3 listeners.
pub struct GatewayTls {
    h2: Arc<ServerConfig>,
    h3: Arc<ServerConfig>,
    acme: Option<AcmeContext>,
}

struct AcmeContext {
    resolver: Arc<DynamicCertResolver>,
    domains: Vec<String>,
    email: Option<String>,
    env_cache_dir: PathBuf,
    staging: bool,
    active_meta: Option<CertMeta>,
}

impl TlsConfig {
    /// Check local inputs without creating ACME state or contacting the CA.
    pub fn check(&self) -> Result<(), TlsError> {
        match self {
            Self::Manual { .. } => GatewayTls::new(self.clone()).map(drop),
            Self::Acme {
                domains,
                email,
                cache_dir,
                staging,
            } => {
                normalize_acme_domains(domains)?;
                checked_acme_dir(cache_dir, *staging, email.as_deref()).map(drop)
            }
        }
    }
}

fn checked_acme_dir(cache: &Path, staging: bool, email: Option<&str>) -> Result<PathBuf, TlsError> {
    if let Some(email) = email {
        let address = email.strip_prefix("mailto:").unwrap_or(email);
        if address.chars().any(|c| c.is_whitespace() || c.is_control())
            || !address.split_once('@').is_some_and(|(local, host)| {
                !local.is_empty()
                    && !local.contains(':')
                    && is_valid_ascii_dns_name(&host.to_ascii_lowercase())
            })
        {
            return Err(TlsError::InvalidConfig("invalid ACME contact email".into()));
        }
    }
    if cache.as_os_str().is_empty() {
        return Err(TlsError::InvalidConfig("empty ACME cache path".into()));
    }
    let dir = cache.join(if staging { "staging" } else { "prod" });
    for path in dir.ancestors() {
        match fs::metadata(path) {
            Ok(meta) if meta.is_dir() => break,
            Ok(_) => {
                return Err(TlsError::InvalidConfig(format!(
                    "{} is not a directory",
                    path.display()
                )))
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(TlsError::Io {
                    path: path.to_owned(),
                    source,
                })
            }
        }
    }
    Ok(dir)
}

impl GatewayTls {
    /// Initializes gateway TLS from `config`, failing fast on invalid settings or unreadable
    /// manual PEM files. Cached valid ACME certificates are preloaded immediately when available.
    pub fn new(config: TlsConfig) -> Result<Self, TlsError> {
        match config {
            TlsConfig::Manual {
                cert_path,
                key_path,
            } => {
                let cert_pem = read_file_bytes(&cert_path)?;
                let key_pem = read_file_bytes(&key_path)?;
                let h2 = Arc::new(build_server_config_from_pem(
                    &cert_pem,
                    &key_pem,
                    vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                )?);
                let h3 = Arc::new(build_server_config_from_pem(
                    &cert_pem,
                    &key_pem,
                    vec![b"h3".to_vec()],
                )?);
                Ok(Self { h2, h3, acme: None })
            }
            TlsConfig::Acme {
                domains,
                email,
                cache_dir,
                staging,
            } => {
                let domains = normalize_acme_domains(&domains)?;
                let env_cache_dir = checked_acme_dir(&cache_dir, staging, email.as_deref())?;
                ensure_dir_secure(&env_cache_dir)?;

                let resolver = Arc::new(DynamicCertResolver::default());
                let active_meta = preload_cached_acme_cert(&env_cache_dir, &domains, &resolver);
                let h2 = Arc::new(build_server_config_with_resolver(
                    resolver.clone(),
                    vec![b"h2".to_vec(), b"http/1.1".to_vec(), ACME_TLS_ALPN.to_vec()],
                )?);
                let h3 = Arc::new(build_server_config_with_resolver(
                    resolver.clone(),
                    vec![b"h3".to_vec()],
                )?);

                Ok(Self {
                    h2,
                    h3,
                    acme: Some(AcmeContext {
                        resolver,
                        domains,
                        email,
                        env_cache_dir,
                        staging,
                        active_meta,
                    }),
                })
            }
        }
    }

    /// Returns the [`ServerConfig`] for [`H2Server`](dandelion_core::transport::h2::H2Server).
    pub fn h2_server_config(&self) -> Arc<ServerConfig> {
        self.h2.clone()
    }

    /// Returns the [`ServerConfig`] for [`H3Server`](dandelion_core::transport::h3::H3Server).
    pub fn h3_server_config(&self) -> Arc<ServerConfig> {
        self.h3.clone()
    }

    /// Drives background ACME issuance and renewal until `shutdown` resolves.
    ///
    /// Returns immediately in [`TlsConfig::Manual`] mode.
    pub async fn run_maintenance(self, shutdown: impl Future<Output = ()>) {
        if let Some(acme) = self.acme {
            tokio::pin!(shutdown);
            run_acme_maintenance(acme, &mut shutdown).await;
        }
    }
}

#[derive(Debug, Default)]
struct DynamicCertResolver {
    current: RwLock<Option<Arc<CertifiedKey>>>,
    challenges: RwLock<HashMap<String, Arc<CertifiedKey>>>,
}

impl DynamicCertResolver {
    fn set_current(&self, cert: Arc<CertifiedKey>) {
        *self.current.write().unwrap_or_else(|p| p.into_inner()) = Some(cert);
    }
}

fn is_acme_tls_alpn(client_hello: &ClientHello<'_>) -> bool {
    let Some(mut alpn) = client_hello.alpn() else {
        return false;
    };
    alpn.next() == Some(ACME_TLS_ALPN) && alpn.next().is_none()
}

impl ResolvesServerCert for DynamicCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if is_acme_tls_alpn(&client_hello) {
            let sni = client_hello.server_name()?.to_ascii_lowercase();
            return self
                .challenges
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .get(&sni)
                .cloned();
        }
        self.current
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

struct ChallengeGuard {
    resolver: Arc<DynamicCertResolver>,
    domains: Vec<String>,
}

impl ChallengeGuard {
    fn new(resolver: Arc<DynamicCertResolver>) -> Self {
        Self {
            resolver,
            domains: Vec::new(),
        }
    }

    fn insert(&mut self, domain: String, cert: Arc<CertifiedKey>) {
        self.resolver
            .challenges
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(domain.clone(), cert);
        self.domains.push(domain);
    }
}

impl Drop for ChallengeGuard {
    fn drop(&mut self) {
        if self.domains.is_empty() {
            return;
        }
        let mut guard = self
            .resolver
            .challenges
            .write()
            .unwrap_or_else(|p| p.into_inner());
        for domain in &self.domains {
            guard.remove(domain);
        }
    }
}

#[derive(Debug, Clone)]
struct CertMeta {
    not_before: SystemTime,
    not_after: SystemTime,
    dns_sans: Vec<String>,
}

impl CertMeta {
    fn covers_domains(&self, domains: &[String]) -> bool {
        domains
            .iter()
            .all(|domain| self.dns_sans.iter().any(|san| san == domain))
    }

    fn is_usable(&self, now: SystemTime, domains: &[String]) -> bool {
        self.not_before < self.not_after
            && self.covers_domains(domains)
            && now < self.not_after
            && self.not_before <= now.checked_add(ACME_CLOCK_SKEW_TOLERANCE).unwrap_or(now)
    }

    fn renew_at(&self, renew_before: Duration) -> SystemTime {
        let lead = match self.not_after.duration_since(self.not_before) {
            Ok(lifetime) => renew_before.min(lifetime / 3),
            Err(_) => Duration::ZERO,
        };
        self.not_after.checked_sub(lead).unwrap_or(self.not_before)
    }

    fn needs_renewal(&self, now: SystemTime, domains: &[String]) -> bool {
        !self.is_usable(now, domains) || now >= self.renew_at(DEFAULT_ACME_RENEW_BEFORE)
    }
}

fn unix_secs_to_system_time(secs: i64) -> SystemTime {
    if secs >= 0 {
        UNIX_EPOCH
            .checked_add(Duration::from_secs(secs as u64))
            .unwrap_or(UNIX_EPOCH)
    } else {
        UNIX_EPOCH
            .checked_sub(Duration::from_secs(secs.unsigned_abs()))
            .unwrap_or(UNIX_EPOCH)
    }
}

fn inspect_leaf_cert(leaf_der: &[u8]) -> Result<CertMeta, TlsError> {
    let (_, x509) = x509_parser::parse_x509_certificate(leaf_der)
        .map_err(|e| TlsError::CertParse(format!("invalid X.509 certificate: {e}")))?;
    let not_before = unix_secs_to_system_time(x509.validity().not_before.timestamp());
    let not_after = unix_secs_to_system_time(x509.validity().not_after.timestamp());
    let mut dns_sans = Vec::new();
    if let Some(san) = x509
        .subject_alternative_name()
        .map_err(|e| TlsError::CertParse(format!("invalid SAN extension: {e}")))?
    {
        for name in &san.value.general_names {
            if let x509_parser::extensions::GeneralName::DNSName(dns) = name {
                dns_sans.push(dns.to_ascii_lowercase());
            }
        }
    }
    Ok(CertMeta {
        not_before,
        not_after,
        dns_sans,
    })
}

fn load_and_inspect_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<(CertifiedKey, CertMeta), TlsError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TlsError::CertParse(e.to_string()))?;
    if certs.is_empty() {
        return Err(TlsError::CertParse(
            "no certificates found in PEM input".to_owned(),
        ));
    }

    let key =
        PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| TlsError::CertParse(e.to_string()))?;
    let meta = inspect_leaf_cert(certs[0].as_ref())?;
    let signing_key = ring_provider()
        .key_provider
        .load_private_key(key)
        .map_err(|e| TlsError::CertParse(e.to_string()))?;
    let certified = CertifiedKey::new(certs, signing_key);
    certified
        .keys_match()
        .map_err(|e| TlsError::CertParse(format!("certificate and key do not match: {e}")))?;
    Ok((certified, meta))
}

fn encode_pem_bundle(cert_pem: &str, key_pem: &str) -> Vec<u8> {
    let mut out = String::with_capacity(cert_pem.len() + key_pem.len() + 2);
    out.push_str(cert_pem);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(key_pem);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.into_bytes()
}

fn read_file_bytes(path: &Path) -> Result<Vec<u8>, TlsError> {
    fs::read(path).map_err(|source| TlsError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn ensure_dir_secure(dir: &Path) -> Result<(), TlsError> {
    fs::create_dir_all(dir).map_err(|source| TlsError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|source| {
            TlsError::Io {
                path: dir.to_path_buf(),
                source,
            }
        })?;
    }
    Ok(())
}

fn write_atomic_secure(path: &Path, contents: &[u8]) -> Result<(), TlsError> {
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("certfile");
    let tmp_path = path.with_file_name(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(&tmp_path).map_err(|source| TlsError::Io {
        path: tmp_path.clone(),
        source,
    })?;

    let write_res = (|| -> io::Result<()> {
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if let Err(source) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(TlsError::Io {
            path: path.to_path_buf(),
            source,
        });
    }
    Ok(())
}

async fn read_file_optional_async(path: PathBuf) -> Result<Option<Vec<u8>>, TlsError> {
    let err_path = path.clone();
    tokio::task::spawn_blocking(move || match fs::read(&path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(TlsError::Io { path, source }),
    })
    .await
    .map_err(|err| TlsError::Io {
        path: err_path,
        source: io::Error::other(format!("blocking read task failed: {err}")),
    })?
}

async fn write_atomic_secure_async(path: PathBuf, contents: Vec<u8>) -> Result<(), TlsError> {
    let err_path = path.clone();
    tokio::task::spawn_blocking(move || write_atomic_secure(&path, &contents))
        .await
        .map_err(|err| TlsError::Io {
            path: err_path,
            source: io::Error::other(format!("blocking write task failed: {err}")),
        })?
}

fn is_valid_ascii_dns_name(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 || !domain.is_ascii() {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

fn normalize_acme_domains(domains: &[String]) -> Result<Vec<String>, TlsError> {
    if domains.is_empty() {
        return Err(TlsError::InvalidConfig(
            "ACME requires at least one domain".to_owned(),
        ));
    }

    let mut seen = HashSet::new();
    let mut normalized = Vec::with_capacity(domains.len());
    for raw in domains {
        let domain = raw.trim().to_ascii_lowercase();
        if domain.contains('*') || domain.parse::<IpAddr>().is_ok() {
            return Err(TlsError::InvalidConfig(format!(
                "ACME TLS-ALPN-01 does not support wildcards or IP addresses: {raw:?}"
            )));
        }
        if !is_valid_ascii_dns_name(&domain) {
            return Err(TlsError::InvalidConfig(format!(
                "invalid ACME ASCII DNS domain identifier: {raw:?}"
            )));
        }
        if seen.insert(domain.clone()) {
            normalized.push(domain);
        }
    }
    Ok(normalized)
}

fn preload_cached_acme_cert(
    env_cache_dir: &Path,
    domains: &[String],
    resolver: &DynamicCertResolver,
) -> Option<CertMeta> {
    let bundle_path = env_cache_dir.join(ACME_CERT_BUNDLE_FILE);
    let bundle_bytes = match fs::read(&bundle_path) {
        Ok(b) => b,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return None,
        Err(err) => {
            tracing::warn!(
                path = %bundle_path.display(),
                "failed to read cached ACME certificate bundle: {}",
                err
            );
            return None;
        }
    };

    let (certified, meta) = match load_and_inspect_pem(&bundle_bytes, &bundle_bytes) {
        Ok(parsed) => parsed,
        Err(err) => {
            tracing::warn!("ignoring unreadable cached ACME certificate: {}", err);
            return None;
        }
    };

    if !meta.is_usable(SystemTime::now(), domains) {
        tracing::info!(
            "cached ACME certificate unusable (missing domains, expired, or not yet valid); will renew"
        );
        return None;
    }

    resolver.set_current(Arc::new(certified));
    tracing::info!(?domains, "loaded cached ACME TLS certificate");
    Some(meta)
}

async fn validate_publish_and_activate_acme_cert(
    cert_pem: &str,
    key_pem: &str,
    domains: &[String],
    cert_bundle_path: PathBuf,
    resolver: &DynamicCertResolver,
) -> Result<CertMeta, TlsError> {
    let (certified, meta) = load_and_inspect_pem(cert_pem.as_bytes(), key_pem.as_bytes())?;
    if !meta.is_usable(SystemTime::now(), domains) {
        return Err(TlsError::Acme(
            "issued ACME certificate failed domain coverage or validity checks".to_owned(),
        ));
    }

    let bundle = encode_pem_bundle(cert_pem, key_pem);
    write_atomic_secure_async(cert_bundle_path, bundle).await?;
    resolver.set_current(Arc::new(certified));
    Ok(meta)
}

fn build_tls_alpn01_challenge_cert(
    domain: &str,
    key_auth_digest: &[u8],
) -> Result<Arc<CertifiedKey>, TlsError> {
    let mut params = CertificateParams::new(vec![domain.to_owned()])
        .map_err(|e| TlsError::Acme(format!("invalid challenge SAN {domain}: {e}")))?;
    let now = SystemTime::now();
    params.not_before = (now - Duration::from_secs(3600)).into();
    params.not_after = (now + Duration::from_secs(24 * 3600)).into();
    params.distinguished_name = DistinguishedName::new();
    params
        .custom_extensions
        .push(CustomExtension::new_acme_identifier(key_auth_digest));
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|e| TlsError::Acme(format!("failed to generate challenge key: {e}")))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| TlsError::Acme(format!("failed to self-sign challenge cert: {e}")))?;

    let certs = vec![cert.der().clone()];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    let signing_key = ring_provider()
        .key_provider
        .load_private_key(key)
        .map_err(|e| TlsError::Acme(format!("invalid challenge keypair: {e}")))?;
    Ok(Arc::new(CertifiedKey::new(certs, signing_key)))
}

fn ensure_ring_default_provider() {
    if CryptoProvider::get_default().is_none() {
        let _ = CryptoProvider::clone(&ring_provider()).install_default();
    }
}

fn acme_directory_url(staging: bool) -> &'static str {
    if staging {
        LetsEncrypt::Staging.url()
    } else {
        LetsEncrypt::Production.url()
    }
}

fn parse_cached_account_credentials(
    bytes: &[u8],
    staging: bool,
) -> Result<AccountCredentials, TlsError> {
    let value: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|e| TlsError::Acme(format!("invalid cached ACME account JSON: {e}")))?;
    let expected = acme_directory_url(staging);
    match value.get("directory").and_then(|v| v.as_str()) {
        Some(actual) if actual == expected => {}
        other => {
            return Err(TlsError::Acme(format!(
                "cached ACME account directory {other:?} does not match expected {expected:?}"
            )));
        }
    }
    serde_json::from_value(value)
        .map_err(|e| TlsError::Acme(format!("invalid cached ACME account JSON: {e}")))
}

async fn load_or_register_account(
    env_cache_dir: &Path,
    email: Option<&str>,
    staging: bool,
) -> Result<Account, TlsError> {
    ensure_ring_default_provider();
    let account_path = env_cache_dir.join(ACME_ACCOUNT_FILE);
    if let Some(bytes) = read_file_optional_async(account_path.clone()).await? {
        let creds = parse_cached_account_credentials(&bytes, staging)?;
        return Account::builder()
            .map_err(|e| TlsError::Acme(e.to_string()))?
            .from_credentials(creds)
            .await
            .map_err(|e| TlsError::Acme(e.to_string()));
    }

    let contact_uri = email.map(|e| {
        if e.starts_with("mailto:") {
            e.to_owned()
        } else {
            format!("mailto:{e}")
        }
    });
    let contact_slice: Vec<&str> = contact_uri.as_deref().into_iter().collect();
    let directory_url = acme_directory_url(staging);

    let (account, creds) = Account::builder()
        .map_err(|e| TlsError::Acme(e.to_string()))?
        .create(
            &NewAccount {
                contact: &contact_slice,
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            directory_url.to_owned(),
            None,
        )
        .await
        .map_err(|e| TlsError::Acme(e.to_string()))?;

    let serialized = serde_json::to_vec_pretty(&creds)
        .map_err(|e| TlsError::Acme(format!("failed to serialize ACME credentials: {e}")))?;
    write_atomic_secure_async(account_path, serialized).await?;
    Ok(account)
}

async fn issue_acme_certificate(acme: &AcmeContext) -> Result<CertMeta, IssueFailure> {
    let account =
        load_or_register_account(&acme.env_cache_dir, acme.email.as_deref(), acme.staging).await?;
    let identifiers: Vec<Identifier> = acme.domains.iter().cloned().map(Identifier::Dns).collect();
    let mut order = account
        .new_order(&NewOrder::new(&identifiers))
        .await
        .map_err(IssueFailure::from_acme)?;

    let mut guard = ChallengeGuard::new(acme.resolver.clone());
    {
        let mut authorizations = order.authorizations();
        while let Some(res) = authorizations.next().await {
            let mut authz = res.map_err(IssueFailure::from_acme)?;
            let domain = match authz.identifier().identifier {
                Identifier::Dns(dns) => dns.to_ascii_lowercase(),
                other => {
                    return Err(
                        TlsError::Acme(format!("unexpected ACME identifier: {other:?}")).into(),
                    );
                }
            };
            match authz.status {
                AuthorizationStatus::Pending => {}
                AuthorizationStatus::Valid => continue,
                other => {
                    return Err(TlsError::Acme(format!(
                        "authorization for {domain} entered unexpected status {other:?}"
                    ))
                    .into());
                }
            }

            let mut challenge = authz.challenge(ChallengeType::TlsAlpn01).ok_or_else(|| {
                TlsError::Acme(format!(
                    "ACME server did not offer tls-alpn-01 for {domain}"
                ))
            })?;
            let digest = challenge.key_authorization().digest();
            let (domain, challenge_cert) = tokio::task::spawn_blocking(move || {
                build_tls_alpn01_challenge_cert(&domain, digest.as_ref()).map(|cert| (domain, cert))
            })
            .await
            .map_err(|e| TlsError::Acme(e.to_string()))??;
            guard.insert(domain, challenge_cert);
            challenge
                .set_ready()
                .await
                .map_err(IssueFailure::from_acme)?;
        }
    }

    let retry_policy = RetryPolicy::new().timeout(ACME_POLL_TIMEOUT);
    let status = order
        .poll_ready(&retry_policy)
        .await
        .map_err(IssueFailure::from_acme)?;
    drop(guard);
    if status != OrderStatus::Ready {
        return Err(TlsError::Acme(format!(
            "ACME order failed validation with status {status:?}"
        ))
        .into());
    }

    let domains = acme.domains.clone();
    let (csr, key_pem) = tokio::task::spawn_blocking(move || {
        let mut csr_params = CertificateParams::new(domains)
            .map_err(|e| TlsError::CertParse(format!("invalid CSR domain params: {e}")))?;
        csr_params.distinguished_name = DistinguishedName::new();
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|e| {
            TlsError::CertParse(format!("failed to generate leaf private key: {e}"))
        })?;
        let csr = csr_params
            .serialize_request(&leaf_key)
            .map_err(|e| TlsError::CertParse(format!("failed to build CSR: {e}")))?;

        Ok::<_, TlsError>((csr, leaf_key.serialize_pem()))
    })
    .await
    .map_err(|e| TlsError::Acme(e.to_string()))??;

    order
        .finalize_csr(csr.der())
        .await
        .map_err(IssueFailure::from_acme)?;
    let cert_pem = order
        .poll_certificate(&retry_policy)
        .await
        .map_err(IssueFailure::from_acme)?;

    let meta = validate_publish_and_activate_acme_cert(
        &cert_pem,
        &key_pem,
        &acme.domains,
        acme.env_cache_dir.join(ACME_CERT_BUNDLE_FILE),
        &acme.resolver,
    )
    .await?;
    tracing::info!(domains = ?acme.domains, staging = acme.staging, "provisioned ACME TLS certificate");
    Ok(meta)
}

fn next_retry_delay(backoff: Duration, retry_after: Option<Instant>, now: Instant) -> Duration {
    let ca_delay = retry_after
        .map(|deadline| {
            deadline
                .saturating_duration_since(now)
                .min(ACME_MAX_SLEEP_SLICE)
        })
        .unwrap_or(Duration::ZERO);
    backoff.max(ca_delay)
}

async fn run_acme_maintenance(
    mut acme: AcmeContext,
    shutdown: &mut Pin<&mut impl Future<Output = ()>>,
) {
    let mut backoff = ACME_INITIAL_BACKOFF;
    loop {
        let now = SystemTime::now();
        if let Some(meta) = acme.active_meta.as_ref() {
            if !meta.needs_renewal(now, &acme.domains) {
                let remaining = meta
                    .renew_at(DEFAULT_ACME_RENEW_BEFORE)
                    .duration_since(now)
                    .unwrap_or(Duration::ZERO);
                let sleep_for = remaining.min(ACME_MAX_SLEEP_SLICE);
                tokio::select! {
                    _ = &mut *shutdown => break,
                    () = tokio::time::sleep(sleep_for) => continue,
                }
            }
        }

        let issued = tokio::select! {
            _ = &mut *shutdown => break,
            res = tokio::time::timeout(ACME_ISSUE_TIMEOUT, issue_acme_certificate(&acme)) => {
                match res {
                    Ok(inner) => inner,
                    Err(_) => Err(IssueFailure::new(TlsError::Acme(format!(
                        "ACME certificate issuance timed out after {ACME_ISSUE_TIMEOUT:?}"
                    )))),
                }
            }
        };

        match issued {
            Ok(meta) => {
                let still_needs_renewal = meta.needs_renewal(SystemTime::now(), &acme.domains);
                acme.active_meta = Some(meta);
                if still_needs_renewal {
                    // Guard against immediate spinning if a CA issues a short-lived or skewed cert.
                    tracing::warn!(
                        domains = ?acme.domains,
                        staging = acme.staging,
                        retry_in = ?backoff,
                        "issued ACME certificate already within renewal window"
                    );
                    tokio::select! {
                        _ = &mut *shutdown => break,
                        () = tokio::time::sleep(backoff) => {}
                    }
                    backoff = backoff.saturating_mul(2).min(ACME_MAX_BACKOFF);
                } else {
                    backoff = ACME_INITIAL_BACKOFF;
                }
            }
            Err(failure) => {
                let sleep_for = next_retry_delay(backoff, failure.retry_after, Instant::now());
                tracing::warn!(
                    domains = ?acme.domains,
                    staging = acme.staging,
                    retry_in = ?sleep_for,
                    "ACME certificate issuance/renewal failed: {}",
                    failure.err
                );
                tokio::select! {
                    _ = &mut *shutdown => break,
                    () = tokio::time::sleep(sleep_for) => {}
                }
                backoff = backoff.saturating_mul(2).min(ACME_MAX_BACKOFF);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dandelion_core::{
        auth::{ClientAuth, ServerAuth, UserCredential},
        transport::{
            h2::{H2ClientSession, H2Config, H2Server},
            h3::{H3ClientSession, H3Config, H3Server},
            tls::build_client_config_with_roots,
        },
        wire::TargetAddr,
    };
    use tokio::{io::AsyncReadExt, net::TcpStream, sync::oneshot};
    use x509_parser::asn1_rs::Oid;

    struct GeneratedTestPki {
        ca_pem: String,
        cert_pem: String,
        key_pem: String,
    }

    struct NoopResolver;

    impl crate::DnsResolver for NoopResolver {
        fn resolve<'a>(&'a self, host: &'a str) -> crate::ResolveFuture<'a> {
            let host = host.to_owned();
            Box::pin(async move {
                Err(crate::ResolveError::Lookup {
                    host,
                    reason: "disabled in TLS test".to_owned(),
                })
            })
        }
    }

    #[derive(Debug)]
    struct AcmeChallengeCertVerifier {
        expected_der: CertificateDer<'static>,
    }

    impl rustls::client::danger::ServerCertVerifier for AcmeChallengeCertVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            if end_entity.as_ref() == self.expected_der.as_ref() {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            } else {
                Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::UnknownIssuer,
                ))
            }
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Err(rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::Tls12NotOffered,
            ))
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            let (_, x509) = x509_parser::parse_x509_certificate(cert.as_ref()).map_err(|_| {
                rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
            })?;
            let spki = rustls::pki_types::SubjectPublicKeyInfoDer::from(x509.public_key().raw);
            rustls::crypto::verify_tls13_signature_with_raw_key(
                message,
                &spki,
                dss,
                &ring_provider().signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            ring_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    fn generate_signed_cert(
        domains: &[&str],
        not_before: SystemTime,
        not_after: SystemTime,
    ) -> GeneratedTestPki {
        use rcgen::{BasicConstraints, IsCa, Issuer};

        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::from_params(&ca_params, &ca_key);

        let mut leaf_params =
            CertificateParams::new(domains.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
                .unwrap();
        leaf_params.distinguished_name = DistinguishedName::new();
        leaf_params.not_before = not_before.into();
        leaf_params.not_after = not_after.into();
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        GeneratedTestPki {
            ca_pem: ca_cert.pem(),
            cert_pem: leaf_cert.pem(),
            key_pem: leaf_key.serialize_pem(),
        }
    }

    fn client_tls_for_ca(ca_pem: &str, alpn: Vec<Vec<u8>>) -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        Arc::new(build_client_config_with_roots(roots, alpn).unwrap())
    }

    #[tokio::test]
    async fn manual_mode_loads_static_configs_and_rejects_mismatched_pair() {
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("fullchain.pem");
        let key_path = dir.path().join("privkey.pem");

        let now = SystemTime::now();
        let pki_a = generate_signed_cert(
            &["localhost"],
            now - Duration::from_secs(60),
            now + Duration::from_secs(86_400),
        );
        let pki_b = generate_signed_cert(
            &["localhost"],
            now - Duration::from_secs(60),
            now + Duration::from_secs(86_400),
        );

        fs::write(&cert_path, &pki_a.cert_pem).unwrap();
        fs::write(&key_path, &pki_a.key_pem).unwrap();

        let tls = GatewayTls::new(TlsConfig::Manual {
            cert_path: cert_path.clone(),
            key_path: key_path.clone(),
        })
        .unwrap();

        let h2_cfg = tls.h2_server_config();
        let h3_cfg = tls.h3_server_config();
        assert_eq!(
            h2_cfg.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        assert_eq!(h3_cfg.alpn_protocols, vec![b"h3".to_vec()]);
        assert!(tls.acme.is_none());

        // `run_maintenance` returns immediately in Manual mode even with a pending shutdown future.
        tokio::time::timeout(
            Duration::from_millis(100),
            tls.run_maintenance(std::future::pending()),
        )
        .await
        .expect("manual maintenance should return immediately");

        // Mismatched certificate/key fails fast at initialization.
        fs::write(&cert_path, &pki_b.cert_pem).unwrap();
        let mismatch = GatewayTls::new(TlsConfig::Manual {
            cert_path,
            key_path,
        });
        assert!(matches!(mismatch, Err(TlsError::Transport(_))));
    }

    #[tokio::test]
    async fn acme_tls_alpn01_challenge_cert_matches_rfc8737_and_multiplexes_on_h2_server() {
        let dir = tempfile::tempdir().unwrap();
        let tls = GatewayTls::new(TlsConfig::Acme {
            domains: vec!["LocalHost".to_owned()],
            email: None,
            cache_dir: dir.path().to_path_buf(),
            staging: true,
        })
        .unwrap();

        let h2_cfg = tls.h2_server_config();
        assert!(h2_cfg.alpn_protocols.contains(&ACME_TLS_ALPN.to_vec()));

        let now = SystemTime::now();
        let pki = generate_signed_cert(
            &["localhost"],
            now - Duration::from_secs(60),
            now + Duration::from_secs(86_400),
        );
        let (prod_ck, _) =
            load_and_inspect_pem(pki.cert_pem.as_bytes(), pki.key_pem.as_bytes()).unwrap();
        let resolver = tls.acme.as_ref().unwrap().resolver.clone();
        resolver.set_current(Arc::new(prod_ck));

        let digest = [0x42u8; 32];
        let challenge_ck = build_tls_alpn01_challenge_cert("localhost", &digest).unwrap();

        // Verify challenge certificate matches RFC 8737: critical OID 1.3.6.1.5.5.7.1.31
        // containing ASN.1 OCTET STRING (0x04, 0x20, <32B digest>) and exact DNS SAN.
        let (_, x509) = x509_parser::parse_x509_certificate(challenge_ck.cert[0].as_ref()).unwrap();
        let acme_oid = Oid::from(&[1, 3, 6, 1, 5, 5, 7, 1, 31]).unwrap();
        let acme_ext = x509.get_extension_unique(&acme_oid).unwrap().unwrap();
        assert!(acme_ext.critical);
        let mut expected_val = vec![0x04, 0x20];
        expected_val.extend_from_slice(&digest);
        assert_eq!(acme_ext.value, expected_val.as_slice());
        let meta = inspect_leaf_cert(challenge_ck.cert[0].as_ref()).unwrap();
        assert_eq!(meta.dns_sans, vec!["localhost".to_owned()]);

        let mut guard = ChallengeGuard::new(resolver.clone());
        guard.insert("localhost".to_owned(), challenge_ck);

        let h2_server = H2Server::bind(
            ([127, 0, 0, 1], 0).into(),
            h2_cfg,
            ServerAuth::new("/gw", [UserCredential::new("alice", "tok")]).unwrap(),
            H2Config::default(),
        )
        .await
        .unwrap();
        let addr = h2_server.local_addr().unwrap();
        let (sh_tx, sh_rx) = oneshot::channel();
        let handler = Arc::new(crate::GatewayHandler::new(Arc::new(NoopResolver)));
        tokio::spawn(async move {
            let _ = h2_server
                .serve_with_shutdown(handler, async move {
                    let _ = sh_rx.await;
                })
                .await;
        });

        // Client presenting `acme-tls/1` receives the self-signed challenge certificate and clean EOF.
        let expected_der = resolver.challenges.read().unwrap()["localhost"].cert[0].clone();
        let mut acme_client_cfg = rustls::ClientConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcmeChallengeCertVerifier {
                expected_der: expected_der.clone(),
            }))
            .with_no_client_auth();
        acme_client_cfg.alpn_protocols = vec![ACME_TLS_ALPN.to_vec()];
        let acme_client_tls = Arc::new(acme_client_cfg);
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut conn = tokio_rustls::TlsConnector::from(acme_client_tls.clone())
            .connect(server_name.clone(), tcp)
            .await
            .unwrap();
        assert_eq!(conn.get_ref().1.alpn_protocol(), Some(ACME_TLS_ALPN));
        let mut buf = Vec::new();
        let eof = tokio::time::timeout(Duration::from_secs(2), conn.read_to_end(&mut buf))
            .await
            .expect("timed out waiting for acme-tls/1 close")
            .unwrap();
        assert_eq!(eof, 0);

        // `acme-tls/1` for an unknown SNI must fail cleanly rather than falling back to prod cert.
        let unknown_sni = rustls::pki_types::ServerName::try_from("unknown.example").unwrap();
        let tcp_unknown = TcpStream::connect(addr).await.unwrap();
        assert!(tokio_rustls::TlsConnector::from(acme_client_tls)
            .connect(unknown_sni, tcp_unknown)
            .await
            .is_err());

        // Mixed ALPN offer `[acme-tls/1, h2]` must NOT trigger challenge mode (needs exact single ALPN);
        // server picks `h2` using the production certificate.
        let mixed_client_tls =
            client_tls_for_ca(&pki.ca_pem, vec![ACME_TLS_ALPN.to_vec(), b"h2".to_vec()]);
        let tcp_mixed = TcpStream::connect(addr).await.unwrap();
        let mixed_conn = tokio_rustls::TlsConnector::from(mixed_client_tls)
            .connect(server_name.clone(), tcp_mixed)
            .await
            .unwrap();
        assert_eq!(
            mixed_conn.get_ref().1.alpn_protocol(),
            Some(b"h2".as_slice())
        );
        drop(mixed_conn);

        // Simultaneously, regular `h2` client receives the production certificate and opens a stream.
        let prod_client_tls = client_tls_for_ca(&pki.ca_pem, vec![b"h2".to_vec()]);
        let h2_sess = H2ClientSession::connect(
            addr,
            server_name,
            prod_client_tls,
            ClientAuth::new("/gw", "tok").unwrap(),
            H2Config::default(),
        )
        .await
        .unwrap();
        let mut rejected = h2_sess
            .open_tcp(TargetAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST), 1)
            .await
            .unwrap();
        let mut tmp = [0u8; 8];
        let err = rejected.read(&mut tmp).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        drop(guard);
        assert!(resolver.challenges.read().unwrap().is_empty());
        let _ = sh_tx.send(());
    }

    #[tokio::test]
    async fn acme_live_h3_cold_start_and_cert_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let tls = GatewayTls::new(TlsConfig::Acme {
            domains: vec!["localhost".to_owned()],
            email: None,
            cache_dir: dir.path().to_path_buf(),
            staging: true,
        })
        .unwrap();
        let resolver = tls.acme.as_ref().unwrap().resolver.clone();

        let h3_server = H3Server::bind(
            ([127, 0, 0, 1], 0).into(),
            tls.h3_server_config(),
            ServerAuth::new("/gw", [UserCredential::new("alice", "tok")]).unwrap(),
            H3Config::default(),
        )
        .unwrap();
        let h3_addr = h3_server.local_addr().unwrap();
        let (sh_tx, sh_rx) = oneshot::channel();
        let handler = Arc::new(crate::GatewayHandler::new(Arc::new(NoopResolver)));
        tokio::spawn(async move {
            let _ = h3_server
                .serve_with_shutdown(handler, async move {
                    let _ = sh_rx.await;
                })
                .await;
        });

        let now = SystemTime::now();
        let pki_a = generate_signed_cert(
            &["localhost"],
            now - Duration::from_secs(60),
            now + Duration::from_secs(86_400),
        );
        let pki_b = generate_signed_cert(
            &["localhost"],
            now - Duration::from_secs(60),
            now + Duration::from_secs(86_400),
        );

        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let client_auth = ClientAuth::new("/gw", "tok").unwrap();

        // Cold start without a cached cert rejects handshakes cleanly.
        assert!(H3ClientSession::connect(
            h3_addr,
            server_name.clone(),
            client_tls_for_ca(&pki_a.ca_pem, vec![b"h3".to_vec()]),
            client_auth.clone(),
            H3Config::default(),
        )
        .await
        .is_err());

        // Activate cert A -> CA A succeeds, CA B fails.
        let (ck_a, _) =
            load_and_inspect_pem(pki_a.cert_pem.as_bytes(), pki_a.key_pem.as_bytes()).unwrap();
        resolver.set_current(Arc::new(ck_a));
        let _sess_a = H3ClientSession::connect(
            h3_addr,
            server_name.clone(),
            client_tls_for_ca(&pki_a.ca_pem, vec![b"h3".to_vec()]),
            client_auth.clone(),
            H3Config::default(),
        )
        .await
        .unwrap();
        assert!(H3ClientSession::connect(
            h3_addr,
            server_name.clone(),
            client_tls_for_ca(&pki_b.ca_pem, vec![b"h3".to_vec()]),
            client_auth.clone(),
            H3Config::default(),
        )
        .await
        .is_err());

        // Rotate to cert B -> CA B succeeds, fresh client trusting only CA A fails.
        let (ck_b, _) =
            load_and_inspect_pem(pki_b.cert_pem.as_bytes(), pki_b.key_pem.as_bytes()).unwrap();
        resolver.set_current(Arc::new(ck_b));
        let _sess_b = H3ClientSession::connect(
            h3_addr,
            server_name.clone(),
            client_tls_for_ca(&pki_b.ca_pem, vec![b"h3".to_vec()]),
            client_auth.clone(),
            H3Config::default(),
        )
        .await
        .unwrap();
        assert!(H3ClientSession::connect(
            h3_addr,
            server_name,
            client_tls_for_ca(&pki_a.ca_pem, vec![b"h3".to_vec()]),
            client_auth,
            H3Config::default(),
        )
        .await
        .is_err());

        let _ = sh_tx.send(());
    }

    #[test]
    fn acme_cert_inspection_renewal_window_and_cache_separation() {
        let dir = tempfile::tempdir().unwrap();
        let prod_dir = dir.path().join("prod");
        ensure_dir_secure(&prod_dir).unwrap();

        // Populate a valid cached 90-day single-bundle cert for `a.example.com` inside `prod/`.
        let now = SystemTime::now();
        let pki = generate_signed_cert(
            &["A.Example.Com"],
            now - Duration::from_secs(3600),
            now + Duration::from_secs(90 * 86_400),
        );
        let bundle_path = prod_dir.join(ACME_CERT_BUNDLE_FILE);
        write_atomic_secure(
            &bundle_path,
            &encode_pem_bundle(&pki.cert_pem, &pki.key_pem),
        )
        .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let bundle_mode = fs::metadata(&bundle_path).unwrap().permissions().mode() & 0o777;
            let dir_mode = fs::metadata(&prod_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(bundle_mode, 0o600);
            assert_eq!(dir_mode, 0o700);
        }

        // Preloads in prod mode (case-insensitive domain match) and needs no immediate renewal.
        let tls_prod = GatewayTls::new(TlsConfig::Acme {
            domains: vec!["a.example.com".to_owned()],
            email: Some("admin@example.com".to_owned()),
            cache_dir: dir.path().to_path_buf(),
            staging: false,
        })
        .unwrap();
        let prod_acme = tls_prod.acme.as_ref().unwrap();
        assert!(prod_acme.resolver.current.read().unwrap().is_some());
        let meta = prod_acme.active_meta.as_ref().unwrap();
        assert!(!meta.needs_renewal(SystemTime::now(), &["a.example.com".to_owned()]));
        // When a domain is added, cached cert does not cover it -> needs renewal.
        assert!(meta.needs_renewal(
            SystemTime::now(),
            &["a.example.com".to_owned(), "b.example.com".to_owned()]
        ));
        // Inside final 30 days -> needs renewal.
        assert!(meta.needs_renewal(
            meta.not_after - Duration::from_secs(10 * 86_400),
            &["a.example.com".to_owned()]
        ));

        // Short-lived 6-day cert uses lifetime / 3 (2 days) rather than 30 days.
        let short_pki = generate_signed_cert(
            &["short.example"],
            now - Duration::from_secs(60),
            now + Duration::from_secs(6 * 86_400 - 60),
        );
        let (_, short_meta) =
            load_and_inspect_pem(short_pki.cert_pem.as_bytes(), short_pki.key_pem.as_bytes())
                .unwrap();
        assert!(!short_meta.needs_renewal(SystemTime::now(), &["short.example".to_owned()]));
        assert!(short_meta.needs_renewal(
            short_meta.not_after - Duration::from_secs(24 * 3600),
            &["short.example".to_owned()]
        ));

        // Future-dated cached certificate beyond clock-skew tolerance is rejected at preload.
        let staging_dir = dir.path().join("staging");
        ensure_dir_secure(&staging_dir).unwrap();
        let future_pki = generate_signed_cert(
            &["a.example.com"],
            now + Duration::from_secs(3600),
            now + Duration::from_secs(90 * 86_400),
        );
        write_atomic_secure(
            &staging_dir.join(ACME_CERT_BUNDLE_FILE),
            &encode_pem_bundle(&future_pki.cert_pem, &future_pki.key_pem),
        )
        .unwrap();

        let tls_staging = GatewayTls::new(TlsConfig::Acme {
            domains: vec!["a.example.com".to_owned()],
            email: None,
            cache_dir: dir.path().to_path_buf(),
            staging: true,
        })
        .unwrap();
        assert!(tls_staging
            .acme
            .as_ref()
            .unwrap()
            .resolver
            .current
            .read()
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn acme_publish_validates_cert_and_preserves_active_cert_on_failure() {
        let dir = tempfile::tempdir().unwrap();
        let bundle_path = dir.path().join(ACME_CERT_BUNDLE_FILE);
        let resolver = DynamicCertResolver::default();
        let domains = vec!["a.example.com".to_owned(), "b.example.com".to_owned()];

        let now = SystemTime::now();
        let valid_a = generate_signed_cert(
            &["a.example.com", "b.example.com"],
            now - Duration::from_secs(60),
            now + Duration::from_secs(90 * 86_400),
        );
        validate_publish_and_activate_acme_cert(
            &valid_a.cert_pem,
            &valid_a.key_pem,
            &domains,
            bundle_path.clone(),
            &resolver,
        )
        .await
        .unwrap();
        let expected_a_der = CertificateDer::from_pem_slice(valid_a.cert_pem.as_bytes()).unwrap();
        let initial_disk_bytes = fs::read(&bundle_path).unwrap();

        // Missing SAN, expired, and future-dated certs are rejected without overwriting disk or resolver.
        let bad_certs = [
            generate_signed_cert(
                &["a.example.com"],
                now - Duration::from_secs(60),
                now + Duration::from_secs(90 * 86_400),
            ),
            generate_signed_cert(
                &["a.example.com", "b.example.com"],
                now - Duration::from_secs(7200),
                now - Duration::from_secs(60),
            ),
            generate_signed_cert(
                &["a.example.com", "b.example.com"],
                now + Duration::from_secs(3600),
                now + Duration::from_secs(90 * 86_400),
            ),
        ];
        for bad in bad_certs {
            let res = validate_publish_and_activate_acme_cert(
                &bad.cert_pem,
                &bad.key_pem,
                &domains,
                bundle_path.clone(),
                &resolver,
            )
            .await;
            assert!(matches!(res, Err(TlsError::Acme(_))));
            assert_eq!(fs::read(&bundle_path).unwrap(), initial_disk_bytes);
            assert_eq!(
                resolver.current.read().unwrap().as_ref().unwrap().cert[0],
                expected_a_der
            );
        }

        // Write failure (target path is an existing directory) preserves active cert A in memory.
        let valid_b = generate_signed_cert(
            &["a.example.com", "b.example.com"],
            now - Duration::from_secs(60),
            now + Duration::from_secs(90 * 86_400),
        );
        let dir_target = dir.path().join("blocked_target");
        fs::create_dir(&dir_target).unwrap();
        let write_err = validate_publish_and_activate_acme_cert(
            &valid_b.cert_pem,
            &valid_b.key_pem,
            &domains,
            dir_target,
            &resolver,
        )
        .await;
        assert!(matches!(write_err, Err(TlsError::Io { .. })));
        assert_eq!(
            resolver.current.read().unwrap().as_ref().unwrap().cert[0],
            expected_a_der
        );

        // Valid cert B succeeds and atomically updates both `cert.pem` and active resolver.
        validate_publish_and_activate_acme_cert(
            &valid_b.cert_pem,
            &valid_b.key_pem,
            &domains,
            bundle_path.clone(),
            &resolver,
        )
        .await
        .unwrap();
        let expected_b_der = CertificateDer::from_pem_slice(valid_b.cert_pem.as_bytes()).unwrap();
        assert_eq!(
            resolver.current.read().unwrap().as_ref().unwrap().cert[0],
            expected_b_der
        );
        let (reloaded, _) = load_and_inspect_pem(
            &fs::read(&bundle_path).unwrap(),
            &fs::read(&bundle_path).unwrap(),
        )
        .unwrap();
        assert_eq!(reloaded.cert[0], expected_b_der);
    }

    #[test]
    fn acme_cached_account_rejects_mismatched_environment() {
        let staging_creds = format!(
            r#"{{"id":"id","key_pkcs8":"MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgJVWC_QzOTCS5vtsJp2IG-UDc8cdDfeoKtxSZxaznM-mhRANCAAQenCPoGgPFTdPJ7VLLKt56RxPlYT1wNXnHc54PEyBg3LxKaH0-sJkX0mL8LyPEdsfL_Oz4TxHkWLJGrXVtNhfH","directory":"{}"}}"#,
            LetsEncrypt::Staging.url()
        );
        assert!(parse_cached_account_credentials(staging_creds.as_bytes(), true).is_ok());

        let swapped = parse_cached_account_credentials(staging_creds.as_bytes(), false);
        assert!(matches!(swapped, Err(TlsError::Acme(_))));

        let missing_dir = br#"{"id":"id","key_pkcs8":"MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgJVWC_QzOTCS5vtsJp2IG-UDc8cdDfeoKtxSZxaznM-mhRANCAAQenCPoGgPFTdPJ7VLLKt56RxPlYT1wNXnHc54PEyBg3LxKaH0-sJkX0mL8LyPEdsfL_Oz4TxHkWLJGrXVtNhfH"}"#;
        assert!(matches!(
            parse_cached_account_credentials(missing_dir, true),
            Err(TlsError::Acme(_))
        ));
    }

    #[test]
    fn acme_retry_delay_honors_ca_deadline_and_caps_maximum() {
        let base = Instant::now();
        let later = base + Duration::from_secs(5);
        let backoff = Duration::from_secs(10);

        assert_eq!(next_retry_delay(backoff, None, later), backoff);
        assert_eq!(next_retry_delay(backoff, Some(base), later), backoff);
        assert_eq!(
            next_retry_delay(backoff, Some(later + Duration::from_secs(3)), later),
            backoff
        );
        assert_eq!(
            next_retry_delay(backoff, Some(later + Duration::from_secs(120)), later),
            Duration::from_secs(120)
        );
        assert_eq!(
            next_retry_delay(
                backoff,
                Some(later + ACME_MAX_SLEEP_SLICE + Duration::from_secs(3600)),
                later,
            ),
            ACME_MAX_SLEEP_SLICE
        );
    }

    #[tokio::test]
    async fn acme_maintenance_sleeps_valid_cert_and_cleans_challenge_on_timeout_drop() {
        let dir = tempfile::tempdir().unwrap();
        let staging_dir = dir.path().join("staging");
        ensure_dir_secure(&staging_dir).unwrap();

        let now = SystemTime::now();
        let pki = generate_signed_cert(
            &["localhost"],
            now - Duration::from_secs(3600),
            now + Duration::from_secs(90 * 86_400),
        );
        write_atomic_secure(
            &staging_dir.join(ACME_CERT_BUNDLE_FILE),
            &encode_pem_bundle(&pki.cert_pem, &pki.key_pem),
        )
        .unwrap();

        let tls = GatewayTls::new(TlsConfig::Acme {
            domains: vec!["localhost".to_owned()],
            email: None,
            cache_dir: dir.path().to_path_buf(),
            staging: true,
        })
        .unwrap();
        let resolver = tls.acme.as_ref().unwrap().resolver.clone();

        // Simulate an issuance future timing out after registering a challenge certificate:
        // dropping the timed-out future must immediately remove the challenge from `resolver`.
        let challenge_ck = build_tls_alpn01_challenge_cert("localhost", &[0x11u8; 32]).unwrap();
        let timed_out = tokio::time::timeout(Duration::from_millis(20), {
            let resolver = resolver.clone();
            async move {
                let mut guard = ChallengeGuard::new(resolver);
                guard.insert("localhost".to_owned(), challenge_ck);
                std::future::pending::<()>().await;
            }
        })
        .await;
        assert!(timed_out.is_err());
        assert!(resolver.challenges.read().unwrap().is_empty());

        // With a valid cached cert outside the renewal window, `run_maintenance` sleeps until shutdown.
        let (sh_tx, sh_rx) = oneshot::channel();
        let maint = tokio::spawn(async move {
            tls.run_maintenance(async move {
                let _ = sh_rx.await;
            })
            .await;
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        let _ = sh_tx.send(());
        tokio::time::timeout(Duration::from_secs(2), maint)
            .await
            .expect("acme maintenance did not stop on shutdown")
            .unwrap();
    }

    #[test]
    fn acme_config_validation_rejects_invalid_domains() {
        let dir = tempfile::tempdir().unwrap();
        let too_long_label = format!("{}.example.com", "a".repeat(64));
        let bad_cases = [
            vec![],
            vec!["".to_owned()],
            vec!["*.example.com".to_owned()],
            vec!["1.2.3.4".to_owned()],
            vec!["bad host.example".to_owned()],
            vec!["https://example.com".to_owned()],
            vec!["example.com:443".to_owned()],
            vec!["a..example.com".to_owned()],
            vec![".example.com".to_owned()],
            vec!["example.com.".to_owned()],
            vec!["-bad.example.com".to_owned()],
            vec!["bad-.example.com".to_owned()],
            vec!["bücher.example".to_owned()],
            vec![too_long_label],
        ];
        for domains in bad_cases {
            let res = GatewayTls::new(TlsConfig::Acme {
                domains,
                email: None,
                cache_dir: dir.path().to_path_buf(),
                staging: true,
            });
            assert!(matches!(res, Err(TlsError::InvalidConfig(_))));
        }

        // Duplicate domains deduplicate cleanly.
        assert_eq!(
            normalize_acme_domains(&["Example.COM".to_owned(), "example.com".to_owned()]).unwrap(),
            vec!["example.com".to_owned()]
        );
    }
}
