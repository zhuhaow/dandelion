use std::{fs, process::Command};
use tempfile::tempdir;

const BIN: &str = env!("CARGO_BIN_EXE_dandelion-gateway");
const ACME: &str = r#"
listen = "127.0.0.1:443"
path_prefix = "/test"
[users]
alice = "private-token"
bob = "other-token"
[tls]
mode = "acme"
domains = ["example.com"]
"#;

#[test]
fn version_identifies_the_build() {
    let output = Command::new(BIN).arg("--version").output().unwrap();
    let version = match option_env!("DANDELION_GATEWAY_VERSION") {
        None | Some("") => env!("CARGO_PKG_VERSION"),
        Some(value) => value,
    };
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        format!("dandelion-gateway {version}")
    );
}

#[test]
fn check_default_file_without_creating_acme_cache() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("gateway.toml"), ACME).unwrap();
    let output = Command::new(BIN)
        .current_dir(dir.path())
        .arg("--check")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(!dir.path().join("acme").exists());
}

#[test]
fn check_manual_uses_config_directory_and_reads_key() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("custom.toml");
    fs::write(
        &file,
        r#"
listen = "[::1]:443"
log_level = "debug"
[users]
alice = "private-token"
[tls]
mode = "manual"
cert = "cert.pem"
key = "key.pem"
"#,
    )
    .unwrap();
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    fs::write(dir.path().join("cert.pem"), pair.cert.pem()).unwrap();
    let check = || {
        Command::new(BIN)
            .args(["--check", "-c"])
            .arg(&file)
            .output()
            .unwrap()
    };
    assert!(!check().status.success());
    let other = rcgen::KeyPair::generate().unwrap();
    fs::write(dir.path().join("key.pem"), other.serialize_pem()).unwrap();
    assert!(!check().status.success());
    fs::write(dir.path().join("key.pem"), pair.signing_key.serialize_pem()).unwrap();
    let output = check();
    assert!(output.status.success(), "{output:?}");
    let manual = fs::read_to_string(&file).unwrap();
    for bad in [
        manual.replace("cert.pem", ""),
        manual.replace("key.pem", ""),
        format!("{manual}staging = true"),
    ] {
        fs::write(&file, bad).unwrap();
        assert!(!check().status.success());
    }
}

#[test]
fn invalid_configuration_fails_without_exposing_tokens() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("gateway.toml");
    for input in [
        format!("{ACME}email = 'mailto:'"),
        format!("{ACME}email = 'invalid'"),
        format!("{ACME}email = 'a b@example.com'"),
        format!("{ACME}cache_dir = 'gateway.toml'"),
        format!("{ACME}cache_dir = 'gateway.toml/nested'"),
        ACME.replace("alice = \"private-token\"", "")
            .replace("bob = \"other-token\"", ""),
        format!("unknown = true\n{ACME}"),
        format!("log_level = 'invalid'\n{ACME}"),
        format!("{ACME}cert = 'wrong-mode.pem'"),
        ACME.replace("other-token", "private-token"),
        ACME.replace("other-token", "invalid token"),
        ACME.replace("/test", "/../"),
        ACME.replace("/test", "/<demo>"),
        ACME.replace("example.com", "*.example.com"),
        ACME.replace("alice =", "alice == "),
        ACME.replace("alice =", "alice = 1 #"),
    ] {
        fs::write(&file, input).unwrap();
        let output = Command::new(BIN)
            .args(["--config"])
            .arg(&file)
            .arg("--check")
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("private-token"));
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn sample_requires_a_token_and_checks_cache_without_creating_it() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("gateway.toml");
    let sample = include_str!("../gateway.example.toml");
    let check = || {
        Command::new(BIN)
            .current_dir(dir.path())
            .arg("--check")
            .output()
            .unwrap()
            .status
            .success()
    };
    fs::write(&file, sample).unwrap();
    assert!(!check());
    fs::write(
        &file,
        sample
            .replace("alice = \"\"", "alice = 'test-token'")
            .replace("# email", "email"),
    )
    .unwrap();
    assert!(check());
    let cache = dir.path().join("acme");
    assert!(!cache.exists());
    fs::create_dir(&cache).unwrap();
    fs::write(cache.join("prod"), "occupied").unwrap();
    assert!(!check());
}

#[cfg(unix)]
#[test]
fn manual_gateway_listens_on_tcp_and_udp_and_exits_on_sigterm() {
    use std::{
        net::{SocketAddr, TcpStream, UdpSocket},
        time::{Duration, Instant},
    };
    struct Gateway(std::process::Child);
    impl Drop for Gateway {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let dir = tempdir().unwrap();
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    fs::write(dir.path().join("cert.pem"), pair.cert.pem()).unwrap();
    fs::write(dir.path().join("key.pem"), pair.signing_key.serialize_pem()).unwrap();
    fs::write(
        dir.path().join("gateway.toml"),
        r#"
listen = "127.0.0.1:0"
[users]
alice = "test-token"
[tls]
mode = "manual"
cert = "cert.pem"
key = "key.pem"
"#,
    )
    .unwrap();
    let log = dir.path().join("stderr");
    let mut child = Gateway(
        Command::new(BIN)
            .current_dir(dir.path())
            .stderr(fs::File::create(&log).unwrap())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    let addr = loop {
        let output = fs::read_to_string(&log).unwrap();
        if let Some(addr) = output
            .lines()
            .filter(|s| s.contains("gateway listening"))
            .find_map(|s| {
                s.split_whitespace()
                    .find_map(|v| v.strip_prefix("addr=")?.parse::<SocketAddr>().ok())
            })
        {
            break addr;
        }
        assert!(
            child.0.try_wait().unwrap().is_none() && Instant::now() < deadline,
            "{output}"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    let _active = TcpStream::connect_timeout(&addr, Duration::from_secs(1)).unwrap();
    assert_eq!(
        UdpSocket::bind(addr).unwrap_err().kind(),
        std::io::ErrorKind::AddrInUse
    );
    assert!(Command::new("kill")
        .arg("-TERM")
        .arg(child.0.id().to_string())
        .status()
        .unwrap()
        .success());
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(status.success(), "{status}");
            break;
        }
        assert!(Instant::now() < deadline, "gateway failed to stop");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn check_reverse_proxy_rules_offline() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("gateway.toml");
    let check = |rule: &str| {
        fs::write(&file, format!("{ACME}\n[[reverse_proxy]]\n{rule}")).unwrap();
        Command::new(BIN)
            .args(["--check", "-c"])
            .arg(&file)
            .output()
            .unwrap()
    };
    let valid = "host = 'example.com'\npath = '/api'\nupstream = 'https://backend.invalid:4443'\n[[reverse_proxy]]\nupstream = 'http://[::1]:8080/'";
    assert!(check(valid).status.success());
    for rule in [
        "upstream = 'file:///tmp/file'",
        "upstream = 'https://user:secret@host'",
        "upstream = 'http://host:99999'",
        "upstream = 'http://host/api'",
        "upstream = 'http://host?query'",
        "upstream = 'http://host'\npath = 'relative'",
        "upstream = 'http://host'\npath = '/api/./v1'",
        "upstream = 'http://host'\npath = '/api/%2E.'",
        "upstream = 'http://host'\nhost = 'host:8080'",
        "upstream = 'http://host'\nstrip_prefix = true",
        "host = 'example.com'",
    ] {
        let result = check(rule);
        assert!(!result.status.success(), "{rule}");
        assert!(!String::from_utf8_lossy(&result.stderr).contains("secret"));
    }
}
