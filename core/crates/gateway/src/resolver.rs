use hickory_resolver::{config::LookupIpStrategy, TokioResolver};
use std::{future::Future, net::IpAddr, pin::Pin};
use thiserror::Error;

/// Future returned by [`DnsResolver::resolve`].
pub type ResolveFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, ResolveError>> + Send + 'a>>;

/// Errors returned while initializing or querying [`DnsResolver`].
#[derive(Debug, Error)]
pub enum ResolveError {
    #[error("failed to initialize system DNS resolver: {0}")]
    Init(String),

    #[error("DNS lookup failed for {host}: {reason}")]
    Lookup { host: String, reason: String },
}

/// Asynchronous hostname-to-IP resolver used by TCP and UDP outbound proxies.
pub trait DnsResolver: Send + Sync + 'static {
    /// Resolves `host` to one or more candidate IP addresses (both A and AAAA when available).
    fn resolve<'a>(&'a self, host: &'a str) -> ResolveFuture<'a>;
}

/// System DNS resolver backed by [`TokioResolver`] (supports `/etc/hosts` and TTL caching).
#[derive(Debug, Clone)]
pub struct HickoryDnsResolver {
    inner: TokioResolver,
}

impl HickoryDnsResolver {
    /// Builds a resolver from system DNS configuration with dual-stack (`Ipv4AndIpv6`) lookup.
    pub fn from_system_conf() -> Result<Self, ResolveError> {
        let mut builder =
            TokioResolver::builder_tokio().map_err(|e| ResolveError::Init(e.to_string()))?;
        builder.options_mut().ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
        let inner = builder
            .build()
            .map_err(|e| ResolveError::Init(e.to_string()))?;
        Ok(Self { inner })
    }
}

impl DnsResolver for HickoryDnsResolver {
    fn resolve<'a>(&'a self, host: &'a str) -> ResolveFuture<'a> {
        Box::pin(async move {
            if let Ok(ip) = host.parse::<IpAddr>() {
                return Ok(vec![ip]);
            }

            let lookup = self
                .inner
                .lookup_ip(host)
                .await
                .map_err(|e| ResolveError::Lookup {
                    host: host.to_owned(),
                    reason: e.to_string(),
                })?;

            let ips: Vec<IpAddr> = lookup.into_iter().collect();
            if ips.is_empty() {
                return Err(ResolveError::Lookup {
                    host: host.to_owned(),
                    reason: "no addresses returned".to_owned(),
                });
            }
            Ok(ips)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[tokio::test]
    async fn system_resolver_initializes_and_fast_paths_ip_literals() {
        let resolver = HickoryDnsResolver::from_system_conf().unwrap();

        let v4 = resolver.resolve("1.1.1.1").await.unwrap();
        assert_eq!(v4, vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);

        let v6 = resolver.resolve("2606:4700:4700::1111").await.unwrap();
        assert_eq!(
            v6,
            vec![IpAddr::V6(
                "2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap()
            )]
        );
    }
}
