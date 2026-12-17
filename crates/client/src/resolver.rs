//! Local DNS resolution shared by routing, direct connections and DNS handlers.

use hickory_proto::{
    op::{Message, MessageType, Metadata, OpCode, ResponseCode},
    rr::{DNSClass, Name},
};
use hickory_resolver::{
    config::{
        LookupIpStrategy, NameServerConfig, ResolveHosts, ResolverConfig as HickoryConfig,
        ResolverOpts,
    },
    net::{runtime::TokioRuntimeProvider, DnsError},
    TokioResolver,
};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

pub use hickory_resolver::net::NetError as ResolveError;

#[cfg(any(target_os = "ios", all(test, target_os = "macos")))]
mod ios;
#[cfg(test)]
mod tests;

pub struct ResolverConfig {
    /// Each upstream accepts UDP and TCP on the same port.
    pub servers: Vec<SocketAddr>,
}

/// Clones share Hickory's connection pool and TTL cache.
#[derive(Clone)]
pub struct Resolver {
    inner: TokioResolver,
}

impl Resolver {
    /// Snapshot the network's DNS configuration before installing TUN DNS.
    /// Rebuild on network changes. A local stub may itself follow system DNS
    /// changes, so its address alone does not guarantee loop-free resolution.
    /// On iOS this snapshots plain DNS servers, without per-domain or encrypted DNS settings.
    pub fn from_system_config() -> Result<Self, ResolveError> {
        #[cfg(target_os = "ios")]
        {
            Self::new(ios::system_config()?)
        }

        #[cfg(not(target_os = "ios"))]
        {
            let (config, options) = hickory_resolver::system_conf::read_system_conf()?;
            Self::build(config, options)
        }
    }

    /// Use only the configured servers, without system search domains or hosts overrides.
    pub fn new(config: ResolverConfig) -> Result<Self, ResolveError> {
        let mut servers = Vec::with_capacity(config.servers.len());
        for addr in config.servers {
            if addr.port() == 0 || addr.ip().is_unspecified() || addr.ip().is_multicast() {
                return Err("invalid DNS server address".into());
            }
            if matches!(addr, SocketAddr::V6(v6) if v6.scope_id() != 0) {
                return Err("scoped IPv6 DNS servers are not supported".into());
            }
            let mut server = NameServerConfig::udp_and_tcp(addr.ip());
            for connection in &mut server.connections {
                connection.port = addr.port();
            }
            servers.push(server);
        }
        let mut options = ResolverOpts::default();
        options.use_hosts_file = ResolveHosts::Never;
        Self::build(HickoryConfig::from_name_servers(servers), options)
    }

    fn build(config: HickoryConfig, mut options: ResolverOpts) -> Result<Self, ResolveError> {
        if config.name_servers().is_empty() {
            return Err("no DNS servers configured".into());
        }
        options.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
        // Keep a silent address family from holding up the other for too long.
        options.timeout = Duration::from_secs(2);
        options.attempts = 1; // Hickory counts retries after the initial attempt.
        let mut builder =
            TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
        *builder.options_mut() = options;
        Ok(Self {
            inner: builder.build()?,
        })
    }

    /// Resolve an absolute host name or return a literal IP without a DNS query.
    pub async fn lookup_ip(&self, host: &str) -> Result<Vec<IpAddr>, ResolveError> {
        if let Ok(ip) = host.parse() {
            return Ok(vec![ip]);
        }
        let mut name = Name::from_str_relaxed(host)?;
        name.set_fqdn(true);
        Ok(self.inner.lookup_ip(name).await?.into_iter().collect())
    }

    /// Resolve one Internet-class question. DNS status codes are responses,
    /// including NXDOMAIN and NODATA. Transport failures remain errors.
    pub async fn query(&self, request: &Message) -> Result<Message, ResolveError> {
        let meta = &request.metadata;
        let mut response = Message::response(meta.id, meta.op_code);
        response.metadata = Metadata::response_from_request(meta);
        response.metadata.recursion_available = true;
        let [question] = request.queries.as_slice() else {
            response.metadata.response_code = ResponseCode::FormErr;
            return Ok(response);
        };
        response.add_query(question.clone());
        if meta.message_type != MessageType::Query
            || meta.op_code != OpCode::Query
            || question.query_class() != DNSClass::IN
        {
            response.metadata.response_code = ResponseCode::NotImp;
            return Ok(response);
        }

        match self
            .inner
            .lookup(question.name().clone(), question.query_type())
            .await
        {
            Ok(lookup) => {
                // Hickory may return the last CNAME hop's question and flags.
                let message = Message::from(lookup);
                response.metadata.response_code = message.metadata.response_code;
                response.answers = message.answers;
                response.authorities = message.authorities;
                response.additionals = message.additionals;
            }
            Err(ResolveError::Dns(DnsError::NoRecordsFound(negative))) => {
                response.metadata.response_code = negative.response_code;
                if let Some(records) = negative.authorities {
                    response.authorities = records.to_vec();
                } else if let Some(soa) = negative.soa {
                    response.add_authority(soa.into_record_of_rdata());
                }
            }
            Err(ResolveError::Dns(DnsError::ResponseCode(code))) => {
                response.metadata.response_code = code;
            }
            Err(error) => return Err(error),
        }
        Ok(response)
    }
}
