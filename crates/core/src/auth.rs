use http::{header::AUTHORIZATION, HeaderMap, HeaderValue, Method, Uri};
use std::{collections::HashSet, fmt};
use subtle::ConstantTimeEq;
use thiserror::Error;

/// URL path version segment for the current Dandelion wire protocol.
pub const PROTOCOL_VERSION_SEGMENT: &str = "v1";

/// Errors returned when constructing [`ClientAuth`] or [`ServerAuth`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AuthError {
    #[error("invalid secret prefix: {0}")]
    InvalidPrefix(&'static str),

    #[error("user id must not be empty")]
    EmptyUserId,

    #[error("auth token must not be empty")]
    EmptyToken,

    #[error("invalid auth token: {0}")]
    InvalidToken(&'static str),

    #[error("at least one user credential is required")]
    NoUsers,

    #[error("duplicate user id: {0}")]
    DuplicateUserId(String),

    #[error("duplicate auth token")]
    DuplicateToken,
}

/// Protocol HTTP endpoint exposed by the gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endpoint {
    Auth,
    TcpProxy,
    UdpProxy,
}

/// Server-side request classification result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route<'a> {
    /// Request passed endpoint and credential verification for the identified user.
    Authenticated {
        endpoint: Endpoint,
        user_id: &'a str,
    },
    /// Any unmatched method, path, query, or credential falls back to the decoy site.
    Decoy,
}

/// User credential entry configured on the gateway.
#[derive(Clone, PartialEq, Eq)]
pub struct UserCredential {
    pub id: String,
    pub token: String,
}

impl UserCredential {
    /// Creates a new credential pairing a user identifier with its bearer secret token.
    pub fn new(id: impl Into<String>, token: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            token: token.into(),
        }
    }
}

impl fmt::Debug for UserCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserCredential")
            .field("id", &self.id)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone)]
struct EndpointPaths {
    prefix: String,
    auth: String,
    tcp: String,
    udp: String,
}

impl EndpointPaths {
    fn from_prefix(secret_prefix: &str) -> Result<Self, AuthError> {
        if secret_prefix.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(AuthError::InvalidPrefix(
                "prefix must not contain whitespace or control characters",
            ));
        }
        if secret_prefix.contains(['?', '#', '\\']) {
            return Err(AuthError::InvalidPrefix(
                "prefix must not contain '?', '#', or '\\'",
            ));
        }

        let trimmed = secret_prefix.trim_matches('/');
        if !trimmed.is_empty() {
            for segment in trimmed.split('/') {
                if segment.is_empty() || segment == "." || segment == ".." {
                    return Err(AuthError::InvalidPrefix(
                        "prefix must not contain empty or dot path segments",
                    ));
                }
            }
        }

        let prefix = if trimmed.is_empty() {
            String::new()
        } else {
            format!("/{trimmed}")
        };
        let base = format!("{prefix}/{PROTOCOL_VERSION_SEGMENT}");
        // The longest endpoint must fit the same HTTP path parser used by both clients.
        let auth = format!("{base}/auth");
        http::uri::PathAndQuery::try_from(auth.as_str())
            .map_err(|_| AuthError::InvalidPrefix("prefix produces an invalid HTTP path"))?;
        Ok(Self {
            prefix,
            auth,
            tcp: format!("{base}/tcp"),
            udp: format!("{base}/udp"),
        })
    }

    fn for_endpoint(&self, endpoint: Endpoint) -> &str {
        match endpoint {
            Endpoint::Auth => &self.auth,
            Endpoint::TcpProxy => &self.tcp,
            Endpoint::UdpProxy => &self.udp,
        }
    }

    fn match_path(&self, path: &str) -> Option<Endpoint> {
        if path == self.auth {
            Some(Endpoint::Auth)
        } else if path == self.tcp {
            Some(Endpoint::TcpProxy)
        } else if path == self.udp {
            Some(Endpoint::UdpProxy)
        } else {
            None
        }
    }
}

const BEARER_PREFIX: &str = "Bearer ";

fn build_bearer_header(token: &str) -> Result<HeaderValue, AuthError> {
    if token.is_empty() {
        return Err(AuthError::EmptyToken);
    }
    if token.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(AuthError::InvalidToken(
            "token must not contain whitespace or control characters",
        ));
    }

    let mut value = HeaderValue::from_str(&format!("{BEARER_PREFIX}{token}"))
        .map_err(|_| AuthError::InvalidToken("token contains invalid HTTP header bytes"))?;
    value.set_sensitive(true);
    Ok(value)
}

/// Client-side authentication configuration for constructing Dandelion HTTP requests.
#[derive(Clone)]
pub struct ClientAuth {
    paths: EndpointPaths,
    auth_header: HeaderValue,
}

impl ClientAuth {
    /// Creates a `ClientAuth` from the shared `secret_prefix` and user bearer `token`.
    pub fn new(secret_prefix: &str, token: &str) -> Result<Self, AuthError> {
        let paths = EndpointPaths::from_prefix(secret_prefix)?;
        let auth_header = build_bearer_header(token)?;
        Ok(Self { paths, auth_header })
    }

    /// Returns the normalized request path for `endpoint`.
    pub fn path(&self, endpoint: Endpoint) -> &str {
        self.paths.for_endpoint(endpoint)
    }

    /// Inserts the `Authorization: Bearer <token>` header into `headers`, replacing any prior value.
    pub fn apply_headers(&self, headers: &mut HeaderMap) {
        headers.insert(AUTHORIZATION, self.auth_header.clone());
    }
}

impl fmt::Debug for ClientAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientAuth")
            .field("secret_prefix", &"[REDACTED]")
            .field("token", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone)]
struct VerifiedUser {
    id: String,
    expected_header: Vec<u8>,
}

/// Gateway-side authenticator supporting multiple user credentials and decoy fallback.
#[derive(Clone)]
pub struct ServerAuth {
    paths: EndpointPaths,
    users: Vec<VerifiedUser>,
}

impl ServerAuth {
    /// Creates a `ServerAuth` validating requests against `secret_prefix` and `users`.
    pub fn new(
        secret_prefix: &str,
        users: impl IntoIterator<Item = UserCredential>,
    ) -> Result<Self, AuthError> {
        let paths = EndpointPaths::from_prefix(secret_prefix)?;
        let mut seen_ids = HashSet::new();
        let mut seen_headers = HashSet::new();
        let mut verified = Vec::new();

        for cred in users {
            if cred.id.is_empty() {
                return Err(AuthError::EmptyUserId);
            }
            let header = build_bearer_header(&cred.token)?;
            if !seen_ids.insert(cred.id.clone()) {
                return Err(AuthError::DuplicateUserId(cred.id));
            }
            let expected_header = header.as_bytes().to_vec();
            if !seen_headers.insert(expected_header.clone()) {
                return Err(AuthError::DuplicateToken);
            }
            verified.push(VerifiedUser {
                id: cred.id,
                expected_header,
            });
        }

        if verified.is_empty() {
            return Err(AuthError::NoUsers);
        }

        Ok(Self {
            paths,
            users: verified,
        })
    }

    /// Returns the number of configured user credentials.
    pub fn user_count(&self) -> usize {
        self.users.len()
    }

    /// Keep the private namespace and any misplaced gateway credentials
    /// out of the public HTTP handler, even on malformed requests.
    pub(crate) fn is_private(&self, path: &str, headers: &HeaderMap) -> bool {
        let prefix = &self.paths.prefix;
        if self.paths.match_path(path).is_some()
            || (!prefix.is_empty()
                && path
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/')))
        {
            return true;
        }
        // Accept HTTP scheme casing and extra spaces only for leak prevention.
        // Protocol authentication below still requires the exact wire format.
        headers.get_all(AUTHORIZATION).iter().any(|value| {
            let Some((scheme, token)) = value
                .as_bytes()
                .trim_ascii()
                .split_at_checked(BEARER_PREFIX.len())
            else {
                return false;
            };
            if !scheme.eq_ignore_ascii_case(BEARER_PREFIX.as_bytes()) {
                return false;
            }
            let token = token.trim_ascii_start();
            self.users
                .iter()
                .any(|user| bool::from(token.ct_eq(&user.expected_header[BEARER_PREFIX.len()..])))
        })
    }

    /// Classifies an incoming HTTP request into either an authenticated endpoint or [`Route::Decoy`].
    pub fn classify<'a>(&'a self, method: &Method, uri: &Uri, headers: &HeaderMap) -> Route<'a> {
        if *method != Method::POST || uri.query().is_some() {
            return Route::Decoy;
        }
        let Some(endpoint) = self.paths.match_path(uri.path()) else {
            return Route::Decoy;
        };

        let mut auth_headers = headers.get_all(AUTHORIZATION).iter();
        let Some(presented) = auth_headers.next() else {
            return Route::Decoy;
        };
        if auth_headers.next().is_some() {
            return Route::Decoy;
        }

        let presented_bytes = presented.as_bytes();
        let mut matched_idx = None;
        for (idx, user) in self.users.iter().enumerate() {
            if bool::from(presented_bytes.ct_eq(&user.expected_header)) {
                matched_idx = Some(idx);
            }
        }

        match matched_idx {
            Some(idx) => Route::Authenticated {
                endpoint,
                user_id: &self.users[idx].id,
            },
            None => Route::Decoy,
        }
    }
}

impl fmt::Debug for ServerAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerAuth")
            .field("secret_prefix", &"[REDACTED]")
            .field("user_count", &self.users.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_normalization_builds_exact_paths() {
        let cases = [
            ("", "/v1/auth", "/v1/tcp", "/v1/udp"),
            ("/", "/v1/auth", "/v1/tcp", "/v1/udp"),
            ("///", "/v1/auth", "/v1/tcp", "/v1/udp"),
            (
                "sync-1",
                "/sync-1/v1/auth",
                "/sync-1/v1/tcp",
                "/sync-1/v1/udp",
            ),
            (
                "/sync-1/",
                "/sync-1/v1/auth",
                "/sync-1/v1/tcp",
                "/sync-1/v1/udp",
            ),
            (
                "/api/v2/sync/",
                "/api/v2/sync/v1/auth",
                "/api/v2/sync/v1/tcp",
                "/api/v2/sync/v1/udp",
            ),
        ];

        for (prefix, expected_auth, expected_tcp, expected_udp) in cases {
            let client = ClientAuth::new(prefix, "tok").unwrap();
            assert_eq!(client.path(Endpoint::Auth), expected_auth);
            assert_eq!(client.path(Endpoint::TcpProxy), expected_tcp);
            assert_eq!(client.path(Endpoint::UdpProxy), expected_udp);
        }
    }

    #[test]
    fn empty_prefix_reserves_only_protocol_paths_and_gateway_credentials() {
        let auth = ServerAuth::new("", [UserCredential::new("alice", "key")]).unwrap();
        let mut headers = HeaderMap::new();
        for path in ["/v1/auth", "/v1/tcp", "/v1/udp"] {
            assert!(auth.is_private(path, &headers));
        }
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer website"));
        assert!(!auth.is_private("/v1/posts", &headers));
        headers.append(AUTHORIZATION, HeaderValue::from_static("Bearer key"));
        assert!(auth.is_private("/wrong/v1/auth", &headers));
    }

    #[test]
    fn misplaced_bearer_variants_are_private_but_do_not_authenticate() {
        let auth = ServerAuth::new("/secret", [UserCredential::new("alice", "Key")]).unwrap();
        let endpoint = "/secret/v1/auth".parse().unwrap();
        let mut headers = HeaderMap::new();
        for value in ["bearer Key", "Bearer  Key", "BeArEr   Key"] {
            headers.insert(AUTHORIZATION, HeaderValue::from_static(value));
            assert!(auth.is_private("/public", &headers));
            assert_eq!(
                auth.classify(&Method::POST, &endpoint, &headers),
                Route::Decoy
            );
        }
        for value in ["Basic Key", "Bearer key", "BearerKey", "Bearer"] {
            headers.insert(AUTHORIZATION, HeaderValue::from_static(value));
            assert!(!auth.is_private("/public", &headers));
        }
    }

    #[test]
    fn client_apply_headers_sets_sensitive_bearer_header() {
        let client = ClientAuth::new("/secret", "secret-token-123").unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Basic old"));

        client.apply_headers(&mut headers);

        let all: Vec<&HeaderValue> = headers.get_all(AUTHORIZATION).iter().collect();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].as_bytes(), b"Bearer secret-token-123");
        assert!(all[0].is_sensitive());
    }

    #[test]
    fn server_classify_routes_each_endpoint_and_identifies_multi_user() {
        let server = ServerAuth::new(
            "/api/v2/sync",
            [
                UserCredential::new("alice", "tok-alice"),
                UserCredential::new("bob", "tok-bob"),
            ],
        )
        .unwrap();
        assert_eq!(server.user_count(), 2);

        let alice = ClientAuth::new("api/v2/sync/", "tok-alice").unwrap();
        let bob = ClientAuth::new("/api/v2/sync", "tok-bob").unwrap();

        for (client, expected_user) in [(&alice, "alice"), (&bob, "bob")] {
            for endpoint in [Endpoint::Auth, Endpoint::TcpProxy, Endpoint::UdpProxy] {
                let uri: Uri = client.path(endpoint).parse().unwrap();
                let mut headers = HeaderMap::new();
                client.apply_headers(&mut headers);

                assert_eq!(
                    server.classify(&Method::POST, &uri, &headers),
                    Route::Authenticated {
                        endpoint,
                        user_id: expected_user,
                    }
                );
            }
        }
    }

    #[test]
    fn server_classify_routes_probes_and_invalid_requests_to_decoy() {
        let server = ServerAuth::new(
            "/secret",
            [
                UserCredential::new("alice", "tok-alice"),
                UserCredential::new("bob", "tok-bob"),
            ],
        )
        .unwrap();

        let mut valid_headers = HeaderMap::new();
        valid_headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer tok-alice"));
        let auth_uri: Uri = "/secret/v1/auth".parse().unwrap();

        assert_eq!(
            server.classify(&Method::GET, &auth_uri, &valid_headers),
            Route::Decoy
        );
        assert_eq!(
            server.classify(&Method::PUT, &auth_uri, &valid_headers),
            Route::Decoy
        );
        for non_matching_path in [
            "/secret/other",
            "/secret/auth",
            "/secret/v2/auth",
            "/secret/v2/tcp",
            "/secret/v1/ip",
            "/secret/v1/auth/",
            "/SECRET/v1/auth",
            "/secret/v1/auth?a=1",
        ] {
            assert_eq!(
                server.classify(
                    &Method::POST,
                    &non_matching_path.parse().unwrap(),
                    &valid_headers
                ),
                Route::Decoy,
                "expected Decoy for {non_matching_path}"
            );
        }
        assert_eq!(
            server.classify(&Method::POST, &auth_uri, &HeaderMap::new()),
            Route::Decoy
        );

        for bad_val in ["tok-alice", "bearer tok-alice", "Bearer wrong", "Bearer "] {
            let mut headers = HeaderMap::new();
            headers.insert(AUTHORIZATION, HeaderValue::from_str(bad_val).unwrap());
            assert_eq!(
                server.classify(&Method::POST, &auth_uri, &headers),
                Route::Decoy
            );
        }

        // Reject duplicate Authorization headers in every combination.
        let dup_cases = [
            ("Bearer wrong", "Bearer tok-alice"),
            ("Bearer tok-alice", "Bearer wrong"),
            ("Bearer tok-alice", "Bearer tok-alice"),
            ("Bearer tok-alice", "Bearer tok-bob"),
        ];
        for (first, second) in dup_cases {
            let mut headers = HeaderMap::new();
            headers.append(AUTHORIZATION, HeaderValue::from_static(first));
            headers.append(AUTHORIZATION, HeaderValue::from_static(second));
            assert_eq!(
                server.classify(&Method::POST, &auth_uri, &headers),
                Route::Decoy
            );
        }
    }

    #[test]
    fn rejects_invalid_configs() {
        for bad_prefix in [
            "/bad prefix",
            "/<demo>",
            "/tab\there",
            "/bad?q=1",
            "/bad#frag",
            "/bad\\slash",
            "/a//b",
            "/a/./b",
            "/a/../b",
            "..",
        ] {
            assert!(
                matches!(
                    ClientAuth::new(bad_prefix, "tok"),
                    Err(AuthError::InvalidPrefix(_))
                ),
                "expected InvalidPrefix for {bad_prefix:?}"
            );
            assert!(matches!(
                ServerAuth::new(bad_prefix, [UserCredential::new("u", "tok")]),
                Err(AuthError::InvalidPrefix(_))
            ));
        }

        assert_eq!(
            ClientAuth::new("/p", "").unwrap_err(),
            AuthError::EmptyToken
        );
        for bad_tok in ["has space", "has\ttab", "has\x01ctrl", "has\x7fdel"] {
            assert!(matches!(
                ClientAuth::new("/p", bad_tok),
                Err(AuthError::InvalidToken(_))
            ));
        }

        assert_eq!(
            ServerAuth::new("/p", Vec::<UserCredential>::new()).unwrap_err(),
            AuthError::NoUsers
        );
        assert_eq!(
            ServerAuth::new("/p", [UserCredential::new("", "tok")]).unwrap_err(),
            AuthError::EmptyUserId
        );
        assert_eq!(
            ServerAuth::new(
                "/p",
                [
                    UserCredential::new("alice", "tok-1"),
                    UserCredential::new("alice", "tok-2"),
                ]
            )
            .unwrap_err(),
            AuthError::DuplicateUserId("alice".to_owned())
        );

        let dup_err = ServerAuth::new(
            "/p",
            [
                UserCredential::new("alice", "super-secret-dup-tok"),
                UserCredential::new("bob", "super-secret-dup-tok"),
            ],
        )
        .unwrap_err();
        assert_eq!(dup_err, AuthError::DuplicateToken);
        assert!(!dup_err.to_string().contains("super-secret-dup-tok"));
    }

    #[test]
    fn debug_output_redacts_secrets() {
        let cred = UserCredential::new("alice", "secret-token-xyz");
        let client = ClientAuth::new("/hidden-prefix", "secret-token-xyz").unwrap();
        let server = ServerAuth::new("/hidden-prefix", [cred.clone()]).unwrap();

        for rendered in [
            format!("{cred:?}"),
            format!("{client:?}"),
            format!("{server:?}"),
        ] {
            assert!(!rendered.contains("secret-token-xyz"));
            assert!(!rendered.contains("hidden-prefix"));
            assert!(rendered.contains("REDACTED"));
        }
        assert!(format!("{server:?}").contains("user_count: 1"));
    }
}
