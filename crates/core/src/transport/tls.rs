use super::TransportError;
use crate::wire::MAX_PADDING_LEN;
use bytes::Bytes;
use rustls::{
    crypto::CryptoProvider,
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    server::ResolvesServerCert,
    ClientConfig, RootCertStore, ServerConfig,
};
use std::sync::{Arc, OnceLock};

/// ALPN protocol identifier used by ACME TLS-ALPN-01 validation handshakes (RFC 8737).
pub const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

static RING_PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();

fn cached_ring_provider() -> &'static Arc<CryptoProvider> {
    #[expect(
        deprecated,
        reason = "Keep the ring-only transport build without post-quantum key exchange"
    )]
    RING_PROVIDER.get_or_init(|| Arc::new(rustls::crypto::ring::default_provider()))
}

/// Returns the cached [`CryptoProvider`] backed by `ring`.
pub fn ring_provider() -> Arc<CryptoProvider> {
    cached_ring_provider().clone()
}

/// Generates random padding bytes of length `0..=max_len` (clamped to [`MAX_PADDING_LEN`]).
pub fn random_padding(max_len: usize) -> Bytes {
    let capped = max_len.min(MAX_PADDING_LEN as usize);
    if capped == 0 {
        return Bytes::new();
    }

    let rng = cached_ring_provider().secure_random;
    let mut len_bytes = [0u8; 2];
    if rng.fill(&mut len_bytes).is_err() {
        return Bytes::new();
    }
    let len = (u16::from_be_bytes(len_bytes) as usize) % (capped + 1);
    if len == 0 {
        return Bytes::new();
    }

    let mut buf = vec![0u8; len];
    if rng.fill(&mut buf).is_err() {
        return Bytes::new();
    }
    Bytes::from(buf)
}

/// Builds a TLS [`ClientConfig`] with ALPN normalized to `[alpn]` without modifying `tls_config` in place.
pub(crate) fn ensure_client_alpn(tls_config: Arc<ClientConfig>, alpn: &[u8]) -> Arc<ClientConfig> {
    if tls_config.alpn_protocols.as_slice() == [alpn] {
        return tls_config;
    }
    let mut cloned = (*tls_config).clone();
    cloned.alpn_protocols = vec![alpn.to_vec()];
    Arc::new(cloned)
}

/// Builds a TLS [`ClientConfig`] trusting an explicit [`RootCertStore`] using `ring`.
pub fn build_client_config_with_roots(
    roots: RootCertStore,
    alpn: Vec<Vec<u8>>,
) -> Result<ClientConfig, TransportError> {
    let mut config = ClientConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| TransportError::Tls(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn;
    Ok(config)
}

/// Builds a TLS [`ServerConfig`] from PEM-encoded certificate chain and private key using `ring`.
pub fn build_server_config_from_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
    alpn: Vec<Vec<u8>>,
) -> Result<ServerConfig, TransportError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TransportError::Tls(e.to_string()))?;
    if certs.is_empty() {
        return Err(TransportError::Tls(
            "no certificates found in PEM input".to_owned(),
        ));
    }

    let key =
        PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| TransportError::Tls(e.to_string()))?;

    let mut config = ServerConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| TransportError::Tls(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| TransportError::Tls(e.to_string()))?;
    config.alpn_protocols = alpn;
    Ok(config)
}

/// Builds a TLS [`ServerConfig`] backed by a dynamic certificate `resolver` using `ring`.
pub fn build_server_config_with_resolver(
    resolver: Arc<dyn ResolvesServerCert>,
    alpn: Vec<Vec<u8>>,
) -> Result<ServerConfig, TransportError> {
    let mut config = ServerConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| TransportError::Tls(e.to_string()))?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    config.alpn_protocols = alpn;
    Ok(config)
}

#[cfg(test)]
pub(crate) mod test_certs {
    use super::*;

    // Test CA + leaf EC P-256 certificates valid for DNS:localhost and IP:127.0.0.1.
    pub(crate) const TEST_CA_CERT_PEM: &[u8] = b"\
-----BEGIN CERTIFICATE-----
MIIBfjCCASSgAwIBAgIUHHc3zd4ETgD+bgj5wNyA7MjtnRIwCgYIKoZIzj0EAwIw
HDEaMBgGA1UEAwwRRGFuZGVsaW9uIFRlc3QgQ0EwIBcNMjYxMjA5MTEwNzE2WhgP
MjEyNjExMTUxMTA3MTZaMBwxGjAYBgNVBAMMEURhbmRlbGlvbiBUZXN0IENBMFkw
EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEkDfe4V3oabP46Dxag5vDw1fOVwKGiJQg
REmc2mbkwlCJuTZvMvaZPT2q/QhShADxVYF+R+8dovGdvc902ZK9+qNCMEAwHQYD
VR0OBBYEFJ7KCi5n3QRAKk9q1GV+vaqsesE0MA8GA1UdEwEB/wQFMAMBAf8wDgYD
VR0PAQH/BAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQClKj7zBYwcOF9f7dhIIOOn
kcRrVnpv+ZJnjY0fMVknIwIgPtXYOfJm8s6XSPCIcho3DsFOZRWDojLEj1iok4Qg
R4I=
-----END CERTIFICATE-----
";

    pub(crate) const TEST_CERT_PEM: &[u8] = b"\
-----BEGIN CERTIFICATE-----
MIIBhDCCASugAwIBAgIUZNGskqU7Hj7XoDdo/y8QChiZz6EwCgYIKoZIzj0EAwIw
HDEaMBgGA1UEAwwRRGFuZGVsaW9uIFRlc3QgQ0EwIBcNMjYxMjA5MTEwNzE2WhgP
MjEyNjExMTUxMTA3MTZaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDBZMBMGByqGSM49
AgEGCCqGSM49AwEHA0IABGbzI7AUE/IH6GCWrGBWMRT1biYqR45tdEliBep/ap+o
q4Bxi4pAPRC1OlIeYU/EfWbF61a6nDcYgM9tudBmBRCjUTBPMAwGA1UdEwEB/wQC
MAAwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMBoGA1UdEQQT
MBGCCWxvY2FsaG9zdIcEfwAAATAKBggqhkjOPQQDAgNHADBEAiAuABS4xbFNFoWa
F+uODAId9ppQGuKe04izfWKAfu/OSQIgYT8akINr3/SPWcnZnF0wDoPhBuPeC7IO
b+7E1AHKDGk=
-----END CERTIFICATE-----
";

    pub(crate) const TEST_KEY_PEM: &[u8] = b"\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgcPeqMjrfq/ZZW2JV
TGdfExmXUJl4KljIthfbLkle4AWhRANCAARm8yOwFBPyB+hglqxgVjEU9W4mKkeO
bXRJYgXqf2qfqKuAcYuKQD0QtTpSHmFPxH1mxetWupw3GIDPbbnQZgUQ
-----END PRIVATE KEY-----
";

    pub(crate) fn test_server_and_client_tls(
        server_alpn: Vec<Vec<u8>>,
        client_alpn: Vec<Vec<u8>>,
    ) -> (Arc<ServerConfig>, Arc<ClientConfig>) {
        let server = build_server_config_from_pem(TEST_CERT_PEM, TEST_KEY_PEM, server_alpn)
            .expect("valid test server cert");

        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(TEST_CA_CERT_PEM) {
            roots
                .add(cert.expect("valid test cert DER"))
                .expect("add test root cert");
        }
        let client =
            build_client_config_with_roots(roots, client_alpn).expect("valid test client tls");

        (Arc::new(server), Arc::new(client))
    }
}

#[cfg(test)]
mod tests {
    use super::{test_certs::*, *};

    #[test]
    fn random_padding_respects_max_len() {
        assert!(random_padding(0).is_empty());

        for _ in 0..32 {
            assert!(random_padding(16).len() <= 16);
            assert!(random_padding(2048).len() <= MAX_PADDING_LEN as usize);
        }
    }

    #[test]
    fn pem_loading_and_invalid_pem_rejected() {
        let (server, _client) = test_server_and_client_tls(
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            vec![b"h2".to_vec()],
        );
        assert_eq!(
            server.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );

        assert!(matches!(
            build_server_config_from_pem(b"not a cert", TEST_KEY_PEM, vec![]),
            Err(TransportError::Tls(_))
        ));
        assert!(matches!(
            build_server_config_from_pem(TEST_CERT_PEM, b"not a key", vec![]),
            Err(TransportError::Tls(_))
        ));
    }
}
