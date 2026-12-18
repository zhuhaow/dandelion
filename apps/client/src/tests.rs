use super::*;
use tokio::{
    net::TcpListener,
    time::{timeout, Instant},
};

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
async fn rejects_stale_dns_before_running_setup() {
    let old = ("192.0.2.2".parse().unwrap(), "fd01::2".parse().unwrap());
    let err = load_config(
        "throw new Error()",
        Some(snapshot("[fd01::2]:53")),
        Some(old),
    )
    .await
    .err()
    .expect("stale system DNS");
    assert!(
        err.to_string().contains("system DNS points to TUN DNS"),
        "{err}"
    );
    load_config(SCRIPT, Some(snapshot("192.0.2.3:53")), Some(old))
        .await
        .unwrap();
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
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
