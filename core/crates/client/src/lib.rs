//! Cross-platform Dandelion client core library.
//!
//! Designed to be embedded by both CLI binaries and Apple Network Extension targets.

pub mod dns;
pub mod fake_ip;
pub mod gateway;
pub mod inbound;
pub mod ip_stack;
pub mod outbound;
pub mod resolver;
pub mod routing;

pub use inbound::{ProxyInbound, TunDevice, TunInbound};
use routing::{Router, Routing};
use std::{io, rc::Rc};
use tokio::task::JoinSet;

/// Run an optional TUN and any number of proxies on a Tokio [`LocalSet`](tokio::task::LocalSet).
///
/// At least one inbound is required. When any inbound stops, the others
/// are cancelled. Dropping this future also cancels all inbound tasks.
///
/// ```no_run
/// use dandelion_client::{run, ProxyInbound, TunInbound, routing::{Router, Routing}};
/// use tokio::{net::TcpListener, task::LocalSet};
///
/// async fn start<R: Router + 'static>(routing: Routing<R>, tun: TunInbound)
///     -> std::io::Result<()>
/// {
///     let http = TcpListener::bind("127.0.0.1:8080").await?;
///     let socks = TcpListener::bind("127.0.0.1:1080").await?;
///     let proxies = [
///         ProxyInbound::http(http).with_max_connections(128)?,
///         ProxyInbound::socks5(socks),
///     ];
///     LocalSet::new().run_until(run(routing, Some(tun), proxies)).await
/// }
/// ```
pub async fn run<R: Router + 'static>(
    routing: Routing<R>,
    tun: Option<TunInbound>,
    proxies: impl IntoIterator<Item = ProxyInbound>,
) -> io::Result<()> {
    let routing = Rc::new(routing);
    let mut tasks = JoinSet::new();
    if let Some(tun) = tun {
        tasks.spawn_local(tun.run(routing.clone()));
    }
    for proxy in proxies {
        tasks.spawn_local(proxy.run(routing.clone()));
    }
    let Some(result) = tasks.join_next().await else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "no inbounds"));
    };
    tasks.shutdown().await;
    result?
}

#[cfg(test)]
mod tests;
