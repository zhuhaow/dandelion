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

pub use inbound::ProxyInbound;
use routing::{Router, Routing};
use std::{io, rc::Rc};
use tokio::task::JoinSet;

/// Run local proxy listeners on a Tokio [`LocalSet`](tokio::task::LocalSet).
pub async fn run<R: Router + 'static>(
    routing: Routing<R>,
    proxies: impl IntoIterator<Item = ProxyInbound>,
) -> io::Result<()> {
    let routing = Rc::new(routing);
    let mut tasks = JoinSet::new();
    for proxy in proxies {
        tasks.spawn_local(proxy.run(routing.clone()));
    }
    let Some(result) = tasks.join_next().await else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "no inbounds"));
    };
    tasks.shutdown().await;
    result?
}
