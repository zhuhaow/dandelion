#[cfg(target_os = "linux")]
fn main() {
    let _ = (
        dandelion_core::PROTOCOL_VERSION,
        dandelion_core::DEFAULT_TUN_MTU,
    );
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    let _ = (
        dandelion_core::PROTOCOL_VERSION,
        dandelion_core::DEFAULT_TUN_MTU,
    );
    eprintln!("dandelion-gateway is only supported on Linux");
    std::process::ExitCode::FAILURE
}
