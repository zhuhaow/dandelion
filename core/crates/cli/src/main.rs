fn main() {
    let _ = (
        dandelion_client::protocol_version(),
        dandelion_client::default_tun_mtu(),
    );
}
