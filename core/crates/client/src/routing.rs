//! Host-based routing shared by DNS and local proxies.

use crate::outbound::{Outbound, OutboundId, Outbounds};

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

/// The caller has already separated the port and converted IDNs to ASCII.
pub(crate) fn normalize_domain(mut domain: String) -> String {
    if domain.ends_with('.') {
        domain.pop();
    }
    domain.make_ascii_lowercase();
    domain
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum RouteError<E> {
    #[error("host rejected by routing policy")]
    Rejected,
    #[error("routing failed: {0}")]
    Evaluation(#[source] E),
    #[error("unknown outbound {0:?}")]
    UnknownOutbound(OutboundId),
}

/// Resolve a policy decision once, keeping the ID for subsequent TUN traffic.
pub(crate) async fn select_outbound<'a, R: Router>(
    router: &R,
    outbounds: &'a Outbounds,
    host: &str,
) -> Result<(OutboundId, &'a Outbound), RouteError<R::Error>> {
    let route = router.route(host).await.map_err(RouteError::Evaluation)?;
    let Route::Via(id) = route else {
        return Err(RouteError::Rejected);
    };
    let outbound = outbounds.get(id).ok_or(RouteError::UnknownOutbound(id))?;
    Ok((id, outbound))
}
