//! Host-based routing shared by DNS and local proxies.

use crate::outbound::{Outbound, OutboundId, Outbounds};
use std::rc::Rc;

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
/// Keep decisions stable while the policy data is unchanged. Refreshing a
/// resource affects future evaluations, not existing TCP connections.
/// A policy may cache decisions internally. Release cache borrows before
/// awaiting a lookup so concurrent requests can still evaluate the policy.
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
pub enum RouteError<E> {
    #[error("host rejected by routing policy")]
    Rejected,
    #[error("routing failed: {0}")]
    Evaluation(#[source] E),
    #[error("unknown outbound {0:?}")]
    UnknownOutbound(OutboundId),
}

/// One policy and its fixed outbound table, shared by all inbounds of one client.
pub struct Routing<R> {
    pub(crate) router: R,
    outbounds: Rc<Outbounds>,
}

impl<R: Router> Routing<R> {
    pub fn new(router: R, outbounds: impl Into<Rc<Outbounds>>) -> Self {
        Self {
            router,
            outbounds: outbounds.into(),
        }
    }

    /// Resolve the policy once. TUN DNS stores the ID alongside the fake IP.
    pub async fn route(&self, host: &str) -> Result<(OutboundId, &Outbound), RouteError<R::Error>> {
        let route = self
            .router
            .route(host)
            .await
            .map_err(RouteError::Evaluation)?;
        let Route::Via(id) = route else {
            return Err(RouteError::Rejected);
        };
        let outbound = self.outbound(id).ok_or(RouteError::UnknownOutbound(id))?;
        Ok((id, outbound))
    }

    /// Look up a previously selected outbound without running the policy again.
    pub fn outbound(&self, id: OutboundId) -> Option<&Outbound> {
        self.outbounds.get(id)
    }

    pub(crate) fn gateways(&self) -> impl Iterator<Item = OutboundId> + '_ {
        self.outbounds.gateways()
    }
}
