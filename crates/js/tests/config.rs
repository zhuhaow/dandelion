use dandelion_client::{
    outbound::Outbound,
    resolver::{Resolver, ResolverConfig},
    routing::RouteError,
};
use dandelion_js::{Config, ProxyConfig};
use hickory_proto::{
    op::{Message, MessageType},
    rr::{
        rdata::{A, AAAA},
        RData, Record, RecordType,
    },
};
use std::{net::SocketAddr, rc::Rc, time::Duration};
use tokio::{
    net::UdpSocket,
    task::{spawn_local, LocalSet},
    time::timeout,
};

fn resolver(server: SocketAddr) -> Rc<Resolver> {
    Rc::new(
        Resolver::new(ResolverConfig {
            servers: vec![server],
        })
        .unwrap(),
    )
}

async fn load(source: &str) -> Config {
    Config::load(
        source,
        Some(resolver("127.0.0.1:53".parse().unwrap())),
        None,
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn syntax_check_never_evaluates_the_module() {
    Config::check_syntax("throw new Error('must not run'); export default 42;")
        .await
        .unwrap();
    assert!(Config::check_syntax("export default (").await.is_err());
}

#[tokio::test]
async fn registration_and_sync_closure() {
    let system = resolver("127.0.0.1:53".parse().unwrap());
    let config = Config::load(
        r#"
        export default function setup({dns, inbound, outbound, reject}) {
            const direct = outbound.direct()
            const other = outbound.direct({resolver: dns.system()})
            const gateway = outbound.gateway({
                host: "192.0.2.1", token: "test-token", transport: "quic", pathPrefix: "/vpn"
            })
            inbound.http("127.0.0.1:8080")
            inbound.socks5("[::1]:1080")
            inbound.tun({mtu: 1400, fakeIp: {
                ipv4: "198.18.1.0/24", ipv6: "fd00::/64", ttl: 30, capacity: 128
            }})
            const rules = new Map([["local", direct], ["other", other], ["blocked", reject]])
            return {route: host => rules.get(host) ?? gateway}
        }
    "#,
        Some(system.clone()),
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        config.proxies,
        [
            ProxyConfig::Http("127.0.0.1:8080".parse().unwrap()),
            ProxyConfig::Socks5("[::1]:1080".parse().unwrap()),
        ]
    );
    assert!(!config.try_monitor_network_change);
    let tun = config.tun.unwrap();
    assert!(!tun.try_setup_dns);
    assert_eq!((tun.mtu, tun.fake_ttl), (1400, 30));
    assert_eq!(tun.fake_ip.dns_addresses().0.to_string(), "198.18.1.2");
    assert_eq!(tun.fake_ip.dns_addresses().1.to_string(), "fd00::2");
    let routing = config.routing;
    let (id, local) = routing.route("local").await.unwrap();
    let (id2, other) = routing.route("other").await.unwrap();
    assert_ne!(id, id2);
    for outbound in [local, other] {
        let Outbound::Direct(direct) = outbound else {
            panic!()
        };
        assert!(Rc::ptr_eq(&system, &direct.resolver));
    }
    assert!(matches!(
        routing.route("blocked").await,
        Err(RouteError::Rejected)
    ));
    assert!(matches!(
        routing.route("example.org").await.unwrap().1,
        Outbound::Gateway(_)
    ));
    drop(tun);
    drop(routing);
    assert_eq!(Rc::strong_count(&system), 1);
}

#[tokio::test]
async fn optional_host_features() {
    let config = load(
        r#"
        export default async ({inbound, outbound}) => {
            const direct = outbound.direct()
            inbound.tun({trySetupDNS: true})
            return {route: async () => direct, tryMonitorNetworkChange: true}
        }
    "#,
    )
    .await;
    assert!(config.try_monitor_network_change);
    assert!(config.tun.unwrap().try_setup_dns);
    assert!(config.routing.route("example.org").await.is_ok());

    let config = load("export default ({reject}) => ({route: () => reject})").await;
    assert!(!config.try_monitor_network_change);
    assert!(matches!(
        config.routing.route("example.org").await,
        Err(RouteError::Rejected)
    ));
}

#[tokio::test]
async fn missing_system_dns_only_fails_when_requested() {
    for call in [
        "dns.system()",
        "outbound.direct()",
        "inbound.tun()",
        "outbound.gateway({host: 'gateway.example.org', token: 'test-token'})",
    ] {
        let script = format!(
            "export default ({{dns, inbound, outbound, reject}}) => {{
                {call}
                return {{route: () => reject}}
            }}"
        );
        let err = Config::load(&script, None, None).await.err().expect(call);
        let message = format!("{err:#}");
        assert!(
            message.contains("system DNS unavailable"),
            "{call}: {message}"
        );
        assert!(message.contains("dns.udp"), "{call}: {message}");
    }

    let config = Config::load(
        r#"
        export default ({dns, inbound, outbound}) => {
            const resolver = dns.udp({servers: ["192.0.2.1"]})
            inbound.tun({resolver, trySetupDNS: true})
            const direct = outbound.direct({resolver})
            const gateway = outbound.gateway({host: "192.0.2.2", token: "test-token"})
            return {route: host => host === "localhost" ? direct : gateway}
        }
        "#,
        None,
        None,
    )
    .await
    .unwrap();
    assert!(config.tun.unwrap().try_setup_dns);
}

#[tokio::test]
async fn async_setup_lookup_and_route() {
    let config = Config::load(
        r#"
        export default async ({dns, outbound, reject}) => {
            const resolver = dns.udp({servers: ["192.0.2.1", "2001:db8::1", "[::1]:5353"]})
            const [ip] = await resolver.lookup("::1")
            const direct = outbound.direct({resolver})
            return {route: async host => (await resolver.lookup(host)).includes(ip) ? direct : reject}
        }
    "#,
        None,
        None,
    )
    .await
    .unwrap();
    assert!(config.routing.route("::1").await.is_ok());
    assert!(matches!(
        config.routing.route("127.0.0.1").await,
        Err(RouteError::Rejected)
    ));
}

#[tokio::test]
async fn cidr_matches_literals_and_resolver_results() {
    let config = load(
        r#"
        export default ({cidr, dns, outbound, reject}) => {
            const direct = outbound.direct()
            const resolver = dns.system()
            const local = cidr("::1")
            const ranges = cidr([
                "2001:db8::/32", "10.1.0.0/16", "10.0.0.0/8", "10.0.0.0/8",
                "192.0.2.129/25", "203.0.113.9", "fd00::42",
                "172.16.1.0/24", "172.16.2.0/24", "255.255.255.254/32",
            ])
            return {async route(host) {
                if (host === "localhost") {
                    const ips = await resolver.lookup(host)
                    return ips.some(ip => local.contains(ip)) ? direct : reject
                }
                return ranges.contains(host) || local.contains(host) ? direct : reject
            }}
        }
        "#,
    )
    .await;
    for host in [
        "10.0.0.0",
        "10.255.255.255",
        "172.16.1.255",
        "172.16.2.0",
        "192.0.2.128",
        "192.0.2.255",
        "203.0.113.9",
        "255.255.255.254",
        "2001:db8:ffff::1",
        "fd00::42",
        "::1",
        "localhost",
    ] {
        assert!(config.routing.route(host).await.is_ok(), "{host}");
    }
    for host in [
        "9.255.255.255",
        "11.0.0.0",
        "172.16.3.0",
        "192.0.2.127",
        "192.0.3.0",
        "203.0.113.10",
        "255.255.255.255",
        "2001:db9::",
        "fd00::43",
        "::2",
        "[::1]",
        "10.0.0.1:80",
        "10.example.org",
    ] {
        assert!(
            matches!(config.routing.route(host).await, Err(RouteError::Rejected)),
            "{host}"
        );
    }
}

#[tokio::test]
async fn cidr_default_routes_keep_address_families_separate() {
    let config = load(
        r#"
        export default ({cidr, outbound, reject}) => {
            const v4 = cidr("0.0.0.0/0")
            const v6 = cidr("::/0")
            const direct = outbound.direct()
            return {route(host) {
                const ipv6 = host.includes(":")
                return v6.contains(host) === ipv6 && v4.contains(host) !== ipv6 ? direct : reject
            }}
        }
    "#,
    )
    .await;
    for host in [
        "0.0.0.0",
        "255.255.255.255",
        "::",
        "::ffff:10.0.0.1",
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    ] {
        assert!(config.routing.route(host).await.is_ok(), "{host}");
    }
}

#[tokio::test]
async fn invalid_cidr_fails_during_setup() {
    for input in [
        "",
        "[]",
        "[, '10.0.0.0/8']",
        "undefined",
        "null",
        "42",
        "'10.0.0.256'",
        "'10.0.0.1:80'",
        "'[::1]'",
        "'::/129'",
        "'10.0.0.0/33'",
        "['10.0.0.0/8', null]",
        "'::/0', '::/0'",
    ] {
        let script = format!(
            "export default ({{cidr,reject}}) => {{ cidr({input}); return {{route: () => reject}} }}"
        );
        assert!(Config::load(&script, None, None).await.is_err(), "{input}");
    }

    let script = r#"export default ({cidr, reject}) => {
        const entries = ["10.0.0.0/8", "bad"]
        Object.defineProperty(entries, 2, {get() { throw Error("read past invalid CIDR") }})
        cidr(entries)
        return {route: () => reject}
    }"#;
    let err = Config::load(script, None, None).await.err().unwrap();
    assert!(
        format!("{err:#}").contains("invalid IP or CIDR at index 1"),
        "{err:#}"
    );
}

#[tokio::test]
async fn invalid_setup_fails_before_startup() {
    for body in [
        "return () => reject",
        "return {route: false}",
        "return {tryMonitorNetworkChange: true}",
        "return {route: () => reject, tryMonitorNetworkChange: 1}",
        "return {route: () => reject, monitorNetworkChange: true}",
        "inbound.tun({trySetupDNS: null})",
        "inbound.tun({trySetupDNS: 'yes'})",
        "inbound.tun(); inbound.tun()",
        "inbound.tun({mtu: 1200})",
        "inbound.tun({fakeIp:{capacity: 0}})",
        "inbound.http('bad')",
        "inbound.http('127.0.0.1:0', {auth:true})",
        "inbound.tun({}, {mtu:1400})",
        "inbound.tun({fakeIp:new Map()})",
        "dns.system({servers:['192.0.2.1']})",
        "outbound.direct(new Date())",
        "outbound.gateway({host:'0.0.0.0',token:'test-private-token'})",
        "outbound.gateway({host:'ff02::1',token:'test-private-token'})",
        "outbound.gateway({host:'::ffff:224.0.0.1',token:'test-private-token'})",
        "outbound.direct({resolver: {}})",
        "outbound.direct(dns.udp({servers:['192.0.2.1']}))",
        "outbound.direct({resolver: null})",
        "outbound.direct(Promise.resolve({resolver: dns.system()}))",
        "inbound.tun(dns.system())",
        "inbound.tun({fakeIp: dns.system()})",
        "outbound.gateway({host:'a', token:'test-private-token', resolver: null})",
        "outbound.gateway({host:'a', token:'test-private-token', port:443.5})",
        "outbound.gateway({host:'a', token:'test-private-token', transport:'tcp'})",
        "outbound.gateway({host:'a', token:'test-private-token', pathPrefix:'/bad?'})",
        "outbound.gateway({host:'a', token:'test-private-token', mode:'auto'})",
        "dns.udp({servers:[]})",
        "return null",
        "throw new Error('setup error')",
    ] {
        let script = format!(
            "export default ({{inbound,outbound,dns,reject}}) => {{ {body}; return {{route: () => reject}} }}"
        );
        let result = Config::load(
            &script,
            Some(resolver("127.0.0.1:53".parse().unwrap())),
            None,
        )
        .await;
        let Some(err) = result.err() else {
            panic!("accepted {body}")
        };
        assert!(
            !format!("{err:#}").contains("test-private-token"),
            "{err:#}"
        );
    }
    for source in [
        "export default {",
        "export const x = 1",
        "import './other.js'",
    ] {
        assert!(Config::load(source, None, None).await.is_err());
    }
}

#[tokio::test]
async fn closed_registration_and_invalid_decisions_are_evaluation_errors() {
    let config = load(
        r#"
        export default ({cidr, dns, inbound, outbound, reject}) => {
            const direct = outbound.direct()
            async function route(host) {
                switch (host) {
                    case 'direct': return direct
                    case 'rejected': return reject
                    case 'null': return null
                    case 'number': return 0
                    case 'object': return {index: 0}
                    case 'late': return outbound.direct()
                    case 'listen': return inbound.tun()
                    case 'dns': return dns.system()
                    case 'cidr': cidr("::/0"); return direct
                    case 'error': throw new Error('oops')
                }
            }
            return {route}
        }
    "#,
    )
    .await;
    for host in [
        "null", "number", "object", "late", "listen", "dns", "cidr", "error", "missing",
    ] {
        assert!(
            matches!(
                config.routing.route(host).await,
                Err(RouteError::Evaluation(_))
            ),
            "{host}"
        );
    }
    assert!(config.routing.route("direct").await.is_ok());
    assert!(matches!(
        config.routing.route("rejected").await,
        Err(RouteError::Rejected)
    ));
}

#[tokio::test(start_paused = true)]
async fn interrupted_script_and_pending_promise_leave_runtime_usable() {
    let config = load(
        r#"
        export default ({outbound}) => {
            const direct = outbound.direct()
            function route(host) {
                if (host === 'loop') { while (true) {} }
                if (host === 'wait') return new Promise(() => {})
                return direct
            }
            return {route}
        }
    "#,
    )
    .await;
    for host in ["loop", "wait"] {
        assert!(matches!(
            config.routing.route(host).await,
            Err(RouteError::Evaluation(_))
        ));
        assert!(config.routing.route("ok").await.is_ok());
    }
}

#[tokio::test]
async fn undefined_options_use_defaults() {
    let config = load(
        r#"
        export default ({inbound, outbound}) => {
            inbound.tun(undefined)
            const direct = outbound.direct(undefined)
            return {route: () => direct}
        }
    "#,
    )
    .await;
    assert_eq!(config.tun.unwrap().mtu, 1500);
    assert!(config.routing.route("localhost").await.is_ok());
}

#[tokio::test]
async fn microtask_errors_include_the_cause() {
    let script = r#"export default ({reject}) => {
        queueMicrotask(() => { throw new Error("setup job failed") })
        return {route: () => reject}
    }"#;
    let error = Config::load(script, None, None).await.err().unwrap();
    assert!(
        format!("{error:#}").contains("setup job failed"),
        "{error:#}"
    );

    let config = load(
        r#"
        export default ({outbound}) => {
            const direct = outbound.direct()
            async function route(host) {
                if (host === "loop") { await Promise.resolve(); while (true) {} }
                if (host === "throw") {
                    queueMicrotask(() => { throw new Error("route job failed") })
                    queueMicrotask(() => { throw new Error("second failure") })
                }
                return direct
            }
            return {route}
        }
    "#,
    )
    .await;
    for (host, cause) in [("throw", "route job failed"), ("loop", "interrupted")] {
        let err = config.routing.route(host).await.err().unwrap();
        assert!(err.to_string().contains(cause), "{err}");
        assert!(config.routing.route("ok").await.is_ok());
    }
}

#[tokio::test(start_paused = true)]
async fn setup_timeout_releases_the_resolver() {
    let system = resolver("127.0.0.1:53".parse().unwrap());
    let script = "export default ({dns}) => { dns.system(); return new Promise(() => {}) }";
    let err = Config::load(script, Some(system.clone()), None)
        .await
        .err()
        .unwrap();
    assert!(err.to_string().contains("timed out"));
    assert_eq!(Rc::strong_count(&system), 1);
}

#[tokio::test]
async fn ready_microtasks_run_between_synchronous_routes() {
    let config = load(
        r#"
        export default ({outbound, reject}) => {
            const direct = outbound.direct()
            let ready = false
            function route(host) {
                if (host === "start") Promise.resolve().then(() => { ready = true })
                return ready ? direct : reject
            }
            return {route}
        }
    "#,
    )
    .await;
    assert!(matches!(
        config.routing.route("start").await,
        Err(RouteError::Rejected)
    ));
    assert!(config.routing.route("next").await.is_ok());
}

// Keep both DNS answers until the test chooses which route should finish.
async fn hold_answers(socket: &UdpSocket) -> Vec<(Vec<u8>, SocketAddr)> {
    let mut buf = [0; 2048];
    let mut answers = Vec::new();
    for _ in 0..2 {
        let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
        let mut msg = Message::from_vec(&buf[..n]).unwrap();
        msg.metadata.message_type = MessageType::Response;
        let question = &msg.queries[0];
        let data = match question.query_type() {
            RecordType::A => RData::A(A::new(192, 0, 2, 5)),
            RecordType::AAAA => RData::AAAA(AAAA("2001:db8::5".parse().unwrap())),
            _ => unreachable!(),
        };
        msg.add_answer(Record::from_rdata(question.name().clone(), 60, data));
        answers.push((msg.to_vec().unwrap(), peer));
    }
    answers
}

async fn check_order(order: &[usize], cancel_first: usize) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let config = Config::load(
        r#"
        export default ({dns, outbound, reject}) => {
            const resolver = dns.system()
            const direct = outbound.direct()
            async function route(host) {
                if (host === "fast") return direct
                const ips = await resolver.lookup(host)
                return ips.includes("192.0.2.5") ? direct : reject
            }
            return {route}
        }
    "#,
        Some(resolver(socket.local_addr().unwrap())),
        None,
    )
    .await
    .unwrap();
    let routing = Rc::new(config.routing);
    let mut pending = Vec::new();
    // Separate tasks matter here. join! gives every route the same waker.
    for i in 0..order.len() {
        let r = routing.clone();
        let task =
            spawn_local(async move { r.route(&format!("slow{i}.example.org")).await.is_ok() });
        pending.push(Some((task, hold_answers(&socket).await)));
    }
    assert!(routing.route("fast").await.is_ok());
    for (position, &index) in order.iter().enumerate() {
        let (task, replies) = pending[index].take().unwrap();
        if position < cancel_first {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        } else {
            for (reply, peer) in replies {
                socket.send_to(&reply, peer).await.unwrap();
            }
            // No later request or response should be needed to wake this task.
            assert!(task.await.unwrap());
        }
    }
}

#[tokio::test]
async fn concurrent_routes_finish_in_any_order() {
    LocalSet::new()
        .run_until(async {
            for order in [
                [0, 1, 2],
                [0, 2, 1],
                [1, 0, 2],
                [1, 2, 0],
                [2, 0, 1],
                [2, 1, 0],
            ] {
                timeout(Duration::from_secs(2), check_order(&order, 0))
                    .await
                    .unwrap_or_else(|_| panic!("stalled with order {order:?}"));
            }
        })
        .await;
}

#[tokio::test]
async fn concurrent_routes_survive_repeated_cancellation() {
    let order = (0..32).rev().collect::<Vec<_>>();
    LocalSet::new()
        .run_until(timeout(Duration::from_secs(2), check_order(&order, 16)))
        .await
        .unwrap();
}

#[tokio::test]
async fn gateway_resolution_is_covered_by_the_setup_timeout() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let system = resolver(socket.local_addr().unwrap());
    let script = r#"
        export default ({outbound}) => {
            const gateway = outbound.gateway({host: "edge.example.org", token: "test-token"})
            return {route: () => gateway}
        }
    "#;
    let config = Config::load(script, Some(system.clone()), None);
    tokio::pin!(config);
    tokio::select! {
        _ = &mut config => panic!("gateway resolved before DNS replied"),
        result = timeout(Duration::from_secs(2), hold_answers(&socket)) => {result.unwrap();}
    }
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(11)).await;
    let err = config.await.err().unwrap();
    assert!(err.to_string().contains("timed out"), "{err:#}");
    assert_eq!(Rc::strong_count(&system), 1);
}

#[tokio::test]
async fn gateway_dns_is_deferred_until_setup_succeeds() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let system = resolver(socket.local_addr().unwrap());
    let bad = r#"
        export default ({outbound}) => {
            outbound.gateway({host: "gateway.example.org", token: "test-token"})
            throw new Error("stop")
        }
    "#;
    assert!(Config::load(bad, Some(system), None).await.is_err());
    let mut buf = [0; 2048];
    assert_eq!(
        socket.try_recv_from(&mut buf).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    // Changing just the example's resolver must also cover gateway resolution.
    let server = socket.local_addr().unwrap();
    let good = include_str!("../examples/config.mjs")
        .replace("127.0.0.1:8080", "127.0.0.1:0")
        .replace(
            "dns.system()",
            &format!("dns.udp({{servers: ['{server}']}})"),
        );
    let answers = async {
        for _ in 0..2 {
            let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
            let mut msg = Message::from_vec(&buf[..n]).unwrap();
            let q = &msg.queries[0];
            assert_eq!(q.name().to_ascii(), "gateway.example.org.");
            msg.metadata.message_type = MessageType::Response;
            if q.query_type() == RecordType::A {
                msg.add_answer(Record::from_rdata(
                    q.name().clone(),
                    60,
                    RData::A(A::new(192, 0, 2, 10)),
                ));
            }
            socket.send_to(&msg.to_vec().unwrap(), peer).await.unwrap();
        }
    };
    let (config, ()) = timeout(Duration::from_secs(3), async {
        tokio::join!(Config::load(&good, None, None), answers)
    })
    .await
    .unwrap();
    let config = config.unwrap();
    assert!(matches!(
        config.routing.route("example.org").await.unwrap().1,
        Outbound::Gateway(_)
    ));
    assert!(matches!(
        config.routing.route("localhost").await.unwrap().1,
        Outbound::Direct(_)
    ));
    assert!(matches!(
        config.routing.route("blocked.example").await,
        Err(RouteError::Rejected)
    ));
    assert_eq!(config.tun.unwrap().fake_ttl, 60);
    let _inbound = config.proxies[0].bind().await.unwrap();
}

#[tokio::test]
async fn dropping_a_route_mid_lookup_releases_resolver_on_shutdown() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let system = resolver(socket.local_addr().unwrap());
    let config = Config::load(
        r#"
        export default ({dns, reject}) => {
            const resolver = dns.system()
            async function route(host) {
                if (host !== 'fast') await resolver.lookup(host)
                return reject
            }
            return {route}
        }
    "#,
        Some(system.clone()),
        None,
    )
    .await
    .unwrap();
    let mut buf = [0; 2048];
    tokio::select! {
        _ = config.routing.route("slow.example.org") => panic!("lookup finished too early"),
        packet = timeout(Duration::from_secs(1), socket.recv_from(&mut buf)) => {packet.unwrap().unwrap();}
    }
    assert!(matches!(
        config.routing.route("fast").await,
        Err(RouteError::Rejected)
    ));
    drop(config);
    assert_eq!(Rc::strong_count(&system), 1);
}
