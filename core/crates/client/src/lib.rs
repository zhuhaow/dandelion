//! Cross-platform Dandelion client core library.
//!
//! Designed to be embedded by both CLI binaries and Apple Network Extension targets.

pub mod dns;
pub mod fake_ip;
pub mod gateway;
pub mod ip_stack;
pub mod outbound;
pub mod resolver;
pub mod routing;
