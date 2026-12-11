//! Shared core library for Dandelion client and gateway (protocol, packet helpers, transport).

pub mod auth;
pub mod packet;
// Temporarily disabled while migrating core modules to pure L4; re-enabled in the transport step.
// pub mod transport;
pub mod wire;
