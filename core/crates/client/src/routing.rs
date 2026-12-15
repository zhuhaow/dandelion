//! Host-based routing shared by DNS and local proxies.

use crate::outbound::OutboundId;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Via(OutboundId),
    Reject,
}

/// Callers normalize the host before routing and use the same domain as the
/// fake IP key. Use lowercase ASCII domains without a trailing root dot
/// (`Example.COM.` becomes `example.com`) and format IP literals with
/// [`std::net::IpAddr`] (`2001:db8::1`). Omit IPv6 brackets and ports.
///
/// A host's route should stay stable for the lifetime of the client.
#[allow(async_fn_in_trait)] // Rules may borrow single-threaded script state.
pub trait Router {
    type Error: std::error::Error;

    /// Return `Route::Reject` for a policy denial and `Err` if evaluation failed.
    async fn route(&self, host: &str) -> Result<Route, Self::Error>;
}
