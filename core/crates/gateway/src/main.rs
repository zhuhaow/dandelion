#[cfg(target_os = "linux")]
fn main() {}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("dandelion-gateway is only supported on Linux");
    std::process::ExitCode::FAILURE
}
