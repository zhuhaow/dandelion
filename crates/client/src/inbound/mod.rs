//! Host-provided TUN device and local proxy listeners.
mod proxy;
mod tun;

pub use proxy::ProxyInbound;
pub use tun::{TunDevice, TunInbound};

pub(crate) const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
