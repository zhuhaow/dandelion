//! Local proxy listeners.
mod proxy;

pub use proxy::ProxyInbound;

pub(crate) const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
