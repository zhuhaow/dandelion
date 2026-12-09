//! Cross-platform Dandelion client core library.
//!
//! Designed to be embedded by both CLI binaries and Apple Network Extension targets.

pub fn protocol_version() -> u8 {
    dandelion_core::PROTOCOL_VERSION
}

pub fn default_tun_mtu() -> u16 {
    dandelion_core::DEFAULT_TUN_MTU
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_protocol_defaults() {
        assert_eq!(protocol_version(), 1);
        assert_eq!(default_tun_mtu(), 1280);
    }
}
