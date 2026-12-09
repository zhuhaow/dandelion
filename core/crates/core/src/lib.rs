//! Shared core library for Dandelion client and gateway (protocol, packet helpers, transport).

pub const PROTOCOL_VERSION: u8 = 1;
pub const DEFAULT_TUN_MTU: u16 = 1280;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_defaults_are_valid() {
        assert_eq!(PROTOCOL_VERSION, 1);
        assert_eq!(DEFAULT_TUN_MTU, 1280);
    }
}
