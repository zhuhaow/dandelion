//! Dandelion TCP and UDP gateway with optional HTTPS reverse proxy.

mod activity;
pub mod handler;
pub mod policy;
pub mod resolver;
pub mod reverse_proxy;
pub mod tcp_proxy;
pub mod tls;
pub mod udp_proxy;

pub use handler::GatewayHandler;
pub use policy::{
    is_routable_unicast_ip, is_routable_unicast_ipv4, is_routable_unicast_ipv6, OutboundPolicy,
};
pub use resolver::{DnsResolver, HickoryDnsResolver, ResolveError, ResolveFuture};
pub use tcp_proxy::{dial_target, handle_tcp, TcpProxyConfig};
pub use tls::{GatewayTls, TlsConfig, TlsError, DEFAULT_ACME_RENEW_BEFORE};
pub use udp_proxy::{run_udp_proxy, UdpProxyConfig};
