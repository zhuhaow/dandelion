use super::*;
use tokio::{
    net::TcpListener,
    time::{timeout, Instant},
};

#[cfg(not(windows))]
#[test]
fn root_cache_ignores_inherited_user_directories() {
    let home = Some(PathBuf::from("/home/test"));
    let env = |key: &str| (key == "XDG_CACHE_HOME").then(|| PathBuf::from("/custom"));
    let (root, user) = if cfg!(target_os = "macos") {
        (
            "/var/root/Library/Caches/Dandelion",
            "/home/test/Library/Caches/Dandelion",
        )
    } else {
        ("/var/cache/dandelion", "/custom/dandelion")
    };
    assert_eq!(cache_dir_for(true, home.clone(), env), Some(root.into()));
    assert_eq!(cache_dir_for(false, home, env), Some(user.into()));
    assert_eq!(
        cache_dir_for(false, Some("relative".into()), |_| None),
        None
    );
}

#[cfg(target_os = "linux")]
#[test]
fn snap_cache_takes_precedence_even_for_root() {
    let env = |key: &str| match key {
        "SNAP_USER_COMMON" => Some("/user".into()),
        "SNAP_COMMON" => Some("/shared".into()),
        _ => None,
    };
    for root in [true, false] {
        assert_eq!(cache_dir_for(root, None, env), Some("/user/cache".into()));
    }
    let shared = |key: &str| (key == "SNAP_COMMON").then(|| "/shared".into());
    assert_eq!(
        cache_dir_for(true, None, shared),
        Some("/shared/cache".into())
    );
}

const SCRIPT: &str = r#"
    export default ({ inbound, outbound }) => {
        inbound.tun({ fakeIp: { ipv6: "fd00::/64" } });
        const direct = outbound.direct();
        return { route: () => direct };
    };
"#;

fn snapshot(server: &str) -> ResolverConfig {
    ResolverConfig {
        servers: vec!["192.0.2.1:53".parse().unwrap(), server.parse().unwrap()],
    }
}

#[tokio::test]
async fn refuses_the_entire_snapshot_if_any_server_is_tun_dns() {
    for server in ["198.18.0.2:53", "[::ffff:198.18.0.2]:53", "[fd00::2]:53"] {
        let result = load_config(SCRIPT, Some(snapshot(server)), None).await;
        let error = result.err().expect("conflicting TUN DNS");
        assert!(
            error.to_string().contains("system DNS points to TUN DNS"),
            "{error}"
        );
    }
    load_config(SCRIPT, Some(snapshot("[fd00::3]:53")), None)
        .await
        .unwrap();
}

#[tokio::test]
async fn stale_dns_is_unavailable_during_setup() {
    let old = ("192.0.2.2".parse().unwrap(), "fd01::2".parse().unwrap());
    let err = load_config(
        "export default ({dns}) => { dns.system(); return {route: () => null}; }",
        Some(snapshot("[fd01::2]:53")),
        Some(old),
    )
    .await
    .err()
    .expect("stale system DNS");
    assert!(
        format!("{err:#}").contains("system DNS unavailable"),
        "{err:#}"
    );
    load_config(SCRIPT, Some(snapshot("192.0.2.3:53")), Some(old))
        .await
        .unwrap();
}

#[tokio::test]
async fn manual_tun_dns_allows_explicit_upstreams_on_start_and_restart() {
    let script = r#"
        export default ({ dns, inbound, outbound }) => {
            const resolver = dns.udp({ servers: ["192.0.2.53"] });
            inbound.tun({ resolver });
            const direct = outbound.direct({ resolver });
            return { route: () => direct, tryMonitorNetworkChange: true };
        };
    "#;
    let system = snapshot("198.18.0.2:53");
    let first = load_config(script, Some(system.clone()), None)
        .await
        .unwrap();
    let previous = first.tun.unwrap().fake_ip.dns_addresses();
    load_config(script, Some(system), Some(previous))
        .await
        .unwrap();
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[tokio::test]
async fn rejects_default_routes_before_creating_a_tun() {
    for prefix in [r#"ipv4: "0.0.0.0/0""#, r#"ipv6: "::/0""#] {
        let script = SCRIPT.replace(r#"ipv6: "fd00::/64""#, prefix);
        let config = load_config(&script, Some(snapshot("192.0.2.2:53")), None)
            .await
            .unwrap();
        let error = platform::Host::default()
            .prepare(config.tun, false)
            .await
            .err()
            .expect("default route");
        assert_eq!(
            error.to_string(),
            "Fake IP prefixes cannot be default routes"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn only_restart_retries_failed_binds_and_releases_partial_listeners() {
    let mut host = platform::Host::default();
    let blocked = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second = blocked.local_addr().unwrap();
    let first = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let script = format!(
        r#"
        export default ({{ inbound, reject }}) => {{
            inbound.http("{first}");
            inbound.socks5("{second}");
            return {{ route: () => reject }};
        }};
    "#
    );

    let error = startup(&mut host, &script, None)
        .await
        .err()
        .expect("port busy");
    assert_eq!(error.to_string(), "binding local proxy");
    drop(TcpListener::bind(first).await.unwrap());

    // Keep the second port busy for the attempts at 0s and 3s.
    let start = Instant::now();
    let retry = restart(&mut host, &script, None);
    tokio::pin!(retry);
    assert!(timeout(Duration::from_secs(4), &mut retry).await.is_err());
    drop(TcpListener::bind(first).await.unwrap());
    drop(blocked);

    let client = timeout(Duration::from_secs(3), retry).await.unwrap();
    assert!(start.elapsed() >= Duration::from_secs(6));
    assert_eq!(client.proxies.len(), 2);
}
