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
use std::{future::Future, io, rc::Rc};
use tokio::task::{JoinSet, LocalSet};

/// Run an optional TUN and any number of proxies on a Tokio [`LocalSet`].
///
/// At least one inbound is required. When any inbound stops, the others
/// are cancelled. Dropping this future also cancels all inbound tasks.
/// Use [`run_until_shutdown`] to release resources before restarting.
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
    let result = tasks.join_next().await.ok_or_else(no_inbounds)?;
    tasks.shutdown().await;
    result?
}

fn no_inbounds() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "no inbounds")
}

/// Run until an inbound stops or the host signals shutdown.
///
/// Await this `!Send` future directly on Tokio. Each call owns a private [`LocalSet`],
/// so listeners, the TUN device and local tasks are dropped before return.
/// Active connections are cancelled without waiting for transfers to finish.
/// The host can then restore network settings or start another client.
///
/// At least one inbound is required. The shutdown future runs in the host's
/// context and takes priority when both branches are ready. Shutdown returns
/// success. Otherwise the first inbound to finish determines the result.
pub async fn run_until_shutdown<R: Router + 'static>(
    routing: Routing<R>,
    tun: Option<TunInbound>,
    proxies: impl IntoIterator<Item = ProxyInbound>,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    let mut proxies = proxies.into_iter().peekable();
    if tun.is_none() && proxies.peek().is_none() {
        return Err(no_inbounds());
    }

    // Cancelling the inbound JoinSet alone leaves nested tasks scheduled
    // for cleanup on the next turn of the host's executor.
    let local = LocalSet::new();
    tokio::select! {
        biased;
        () = shutdown => Ok(()),
        result = local.run_until(run(routing, tun, proxies)) => result,
    }
}

#[cfg(test)]
mod tests;
