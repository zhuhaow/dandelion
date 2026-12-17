mod rewrite;

use super::*;
use crate::{
    dns::{DnsServer, Transport},
    fake_ip::FakeIpConfig,
    gateway::{GatewayClient, GatewayConfig},
    outbound::{Direct, Outbounds},
    resolver::ResolverConfig,
    routing::Route,
};
use dandelion_core::{auth::ClientAuth, transport::tls::build_client_config_with_roots};
use hickory_proto::{
    op::{MessageType, OpCode},
    rr::rdata::{
        svcb::{Alpn, EchConfigList, IpHint, SvcParamKey as Key, SvcParamValue as Value},
        CNAME, HTTPS, MX, NS, NULL, SOA, SRV, SVCB, TXT,
    },
};
use std::{cell::RefCell, io, net::SocketAddr, time::Duration};
use tokio::{net::UdpSocket, time::timeout};

struct Rules {
    direct: OutboundId,
    gateway: OutboundId,
    other_gateway: OutboundId,
    calls: RefCell<Vec<String>>,
}

impl Router for Rules {
    type Error = io::Error;

    async fn route(&self, host: &str) -> Result<Route, Self::Error> {
        self.calls.borrow_mut().push(host.into());
        tokio::task::yield_now().await;
        match host {
            "direct.example" => Ok(Route::Via(self.direct)),
            "b.example" => Ok(Route::Via(self.other_gateway)),
            "blocked.example" => Ok(Route::Reject),
            "error.example" => Err(io::Error::other("policy error")),
            _ => Ok(Route::Via(self.gateway)),
        }
    }
}

fn resolver(addr: SocketAddr) -> Rc<Resolver> {
    Rc::new(
        Resolver::new(ResolverConfig {
            servers: vec![addr],
        })
        .unwrap(),
    )
}

fn handler(direct: SocketAddr, tun: SocketAddr) -> TunDnsHandler<Rules> {
    let mut outbounds = Outbounds::new();
    let direct = outbounds.add(Outbound::Direct(Direct {
        resolver: resolver(direct),
    }));
    let tls = build_client_config_with_roots(rustls::RootCertStore::empty(), vec![]).unwrap();
    let [gateway, other_gateway] = [1, 2].map(|octet| {
        let config = GatewayConfig::new(
            ([192, 0, 2, octet], 443).into(),
            "gateway.example".try_into().unwrap(),
            tls.clone().into(),
            ClientAuth::new("/secret", "token").unwrap(),
        );
        outbounds.add(Outbound::Gateway(GatewayClient::new(config)))
    });
    let store = FakeIpStore::new(FakeIpConfig {
        capacity: 8,
        ipv6: Some("fd00::/64".parse().unwrap()),
        ..Default::default()
    })
    .unwrap();
    let rules = Rules {
        direct,
        gateway,
        other_gateway,
        calls: RefCell::default(),
    };
    TunDnsHandler::new(
        Rc::new(Routing::new(rules, outbounds)),
        resolver(tun),
        Rc::new(store),
    )
}

fn local_handler() -> TunDnsHandler<Rules> {
    let unused = ([127, 0, 0, 1], 1).into();
    handler(unused, unused)
}

async fn tun_fixture() -> (UdpSocket, TunDnsHandler<Rules>) {
    let tun = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = tun.local_addr().unwrap();
    (tun, handler(addr, addr))
}

fn name(host: &str) -> Name {
    Name::from_ascii(host).unwrap()
}

fn request(host: &str, ty: RecordType) -> Message {
    let mut request = Message::query();
    request.add_query(Query::query(name(host), ty));
    request
}

async fn exchange(server: &DnsServer<TunDnsHandler<Rules>>, request: Message) -> Message {
    let bytes = server
        .handle_request(&request.to_vec().unwrap(), Transport::Udp)
        .await
        .unwrap()
        .unwrap();
    Message::from_vec(&bytes).unwrap()
}

// Supply exactly one response from the chosen upstream.
async fn upstream(
    handler: &TunDnsHandler<Rules>,
    socket: &UdpSocket,
    request: Message,
    reply: impl FnOnce(&mut Message),
) -> Message {
    let serve = async {
        let mut buf = [0; 2048];
        let (len, peer) = socket.recv_from(&mut buf).await.unwrap();
        let mut response = Message::from_vec(&buf[..len]).unwrap();
        assert_eq!(response.queries, request.queries);
        response.metadata.message_type = MessageType::Response;
        reply(&mut response);
        socket
            .send_to(&response.to_vec().unwrap(), peer)
            .await
            .unwrap();
    };
    timeout(Duration::from_secs(5), async {
        let ((), result) = tokio::join!(serve, handler.handle(&request));
        result.unwrap()
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn dual_stack_and_reverse_lookups_share_normalized_keys() {
    let server = DnsServer::new(local_handler());
    let handler = &server.handler;
    let (v4, v6) = tokio::join!(
        exchange(&server, request("EXAMPLE.ORG.", RecordType::A)),
        exchange(&server, request("Example.Org.", RecordType::AAAA)),
    );
    for (answer, ip) in [(v4, "198.18.0.4"), (v6, "fd00::4")] {
        let ip = ip.parse::<std::net::IpAddr>().unwrap();
        assert_eq!(answer.answers[0].data.ip_addr(), Some(ip));
        assert_eq!(answer.answers[0].ttl, 60);
        assert_eq!(
            handler.fake_ip.lookup(ip),
            Some(("example.org".into(), handler.routing.router.gateway))
        );
        let reverse = exchange(
            &server,
            request(&Name::from(ip).to_ascii(), RecordType::PTR),
        )
        .await;
        assert_eq!(
            reverse.answers[0].data,
            RData::PTR(PTR(name("example.org.")))
        );
    }
    for addr in ["198.18.0.1", "198.18.0.5", "fd00::7"] {
        let arpa = Name::from(addr.parse::<std::net::IpAddr>().unwrap());
        let missing = exchange(&server, request(&arpa.to_ascii(), RecordType::PTR)).await;
        assert_eq!(missing.metadata.response_code, ResponseCode::NXDomain);
        assert!(missing.metadata.recursion_available);
    }
    assert_eq!(
        *handler.routing.router.calls.borrow(),
        ["example.org", "example.org"]
    );
}

#[tokio::test]
async fn policy_and_unsupported_queries_have_distinct_status_codes() {
    let server = DnsServer::new(local_handler());
    for (host, ty, code) in [
        ("blocked.example.", RecordType::TXT, ResponseCode::Refused),
        (
            "_8443._HTTPS.blocked.example.",
            RecordType::HTTPS,
            ResponseCode::Refused,
        ),
        ("blocked.example.", RecordType::PTR, ResponseCode::Refused),
        ("error.example.", RecordType::A, ResponseCode::ServFail),
        ("proxy.example.", RecordType::ANY, ResponseCode::NoError),
        ("proxy.example.", RecordType::AXFR, ResponseCode::NotImp),
    ] {
        let response = exchange(&server, request(host, ty)).await;
        assert_eq!(response.metadata.response_code, code);
        assert!(response.metadata.recursion_available);
        assert!(response.answers.is_empty());
    }
    let mut other = request("example.org.", RecordType::A);
    other.queries[0].set_query_class(DNSClass::CH);
    assert_eq!(
        server.handler.handle(&other).await.unwrap_err(),
        ResponseCode::NotImp
    );
    assert_eq!(
        server.handler.handle(&Message::query()).await.unwrap_err(),
        ResponseCode::FormErr
    );
}

fn record(owner: &str, ttl: u32, data: RData) -> Record {
    Record::from_rdata(name(owner), ttl, data)
}

fn cname(owner: &str, ttl: u32, target: &str) -> Record {
    record(owner, ttl, RData::CNAME(CNAME(name(target))))
}

fn address() -> RData {
    RData::A(A::new(192, 0, 2, 10))
}

#[tokio::test]
async fn direct_uses_its_resolver_and_proxy_keeps_data_without_glue() {
    let direct = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tun = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let h = handler(direct.local_addr().unwrap(), tun.local_addr().unwrap());
    let response = upstream(
        &h,
        &direct,
        request("direct.example.", RecordType::A),
        |m| {
            m.add_answer(record("direct.example.", 300, address()));
            m.add_additional(record("edge.example.", 300, address()));
        },
    )
    .await;
    assert_eq!(response.answers[0].data, address());
    assert_eq!(response.additionals[0].data, address());

    let edge = name("edge.example.");
    for (host, data) in [
        (
            "txt.example.",
            RData::TXT(TXT::try_new([b"v=spf1 -all".as_slice()].into_iter()).unwrap()),
        ),
        ("mx.example.", RData::MX(MX::new(5, edge.clone()))),
        (
            "_chat._tcp.example.",
            RData::SRV(SRV::new(1, 2, 443, edge.clone())),
        ),
        ("ns.example.", RData::NS(NS(edge.clone()))),
        ("alias.example.", RData::CNAME(CNAME(edge.clone()))),
    ] {
        let response = upstream(&h, &tun, request(host, data.record_type()), |m| {
            m.add_answer(record(host, 300, data.clone()));
            m.add_authority(record("edge.example.", 300, address()));
            m.add_additional(record("edge.example.", 300, address()));
            m.add_additional(record("edge.example.", 300, RData::HTTPS(HTTPS(binding()))));
        })
        .await;
        assert_eq!(response.answers.len(), 1);
        assert_eq!(response.answers[0].data, data);
        assert!(response.answers[0].ttl > 60);
        assert!(response.additionals.is_empty() && response.authorities.is_empty());
    }
    let calls_before_ptr = h.routing.router.calls.borrow().len();
    let response = upstream(
        &h,
        &tun,
        request("1.2.0.192.in-addr.arpa.", RecordType::PTR),
        |m| {
            m.add_answer(record(
                "1.2.0.192.in-addr.arpa.",
                90,
                RData::PTR(PTR(edge.clone())),
            ));
        },
    )
    .await;
    assert_eq!(response.answers[0].data, RData::PTR(PTR(edge)));
    assert_eq!(h.routing.router.calls.borrow().len(), calls_before_ptr);
}

fn binding() -> SVCB {
    binding_with_hints(
        vec![A::new(192, 0, 2, 1), A::new(192, 0, 2, 2)],
        vec![AAAA("2001:db8::1".parse().unwrap())],
    )
}

fn binding_with_hints(v4: Vec<A>, v6: Vec<AAAA>) -> SVCB {
    let mut params = vec![
        (Key::Alpn, Value::Alpn(Alpn(vec!["h3".into(), "h2".into()]))),
        (Key::Port, Value::Port(8443)),
    ];
    if !v4.is_empty() {
        params.push((Key::Ipv4Hint, Value::Ipv4Hint(IpHint(v4))));
    }
    params.push((
        Key::EchConfigList,
        Value::EchConfigList(EchConfigList(vec![0, 2, 3, 4])),
    ));
    if !v6.is_empty() {
        params.push((Key::Ipv6Hint, Value::Ipv6Hint(IpHint(v6))));
    }
    SVCB::new(1, Name::root(), params)
}

fn ipv4_hint(record: &Record) -> A {
    let RData::HTTPS(https) = &record.data else {
        panic!("expected HTTPS");
    };
    let hints = https.svc_params.iter().find_map(|(_, value)| match value {
        Value::Ipv4Hint(hints) => Some(hints.0.as_slice()),
        _ => None,
    });
    let Some([ip]) = hints else {
        panic!("expected one IPv4 hint")
    };
    *ip
}

#[tokio::test]
async fn shared_cdn_keeps_each_origins_address_and_gateway() {
    let (tun, h) = tun_fixture().await;
    let mut ips = Vec::new();
    for host in ["a.example.", "b.example."] {
        let response = upstream(&h, &tun, request(host, RecordType::HTTPS), |m| {
            m.add_answer(cname(host, 300, "shared.example."));
            m.add_answer(record(
                "shared.example.",
                300,
                RData::HTTPS(HTTPS(binding())),
            ));
        })
        .await;
        assert_eq!(response.answers[0].name, name(host));
        let ip = ipv4_hint(&response.answers[0]).0.into();
        let a = h.handle(&request(host, RecordType::A)).await.unwrap();
        assert_eq!(a.answers[0].data.ip_addr(), Some(ip));
        ips.push(ip);
    }
    assert_ne!(ips[0], ips[1]);
    let store = &h.fake_ip;
    assert_eq!(
        store.lookup(ips[0]),
        Some(("a.example".into(), h.routing.router.gateway))
    );
    assert_eq!(
        store.lookup(ips[1]),
        Some(("b.example".into(), h.routing.router.other_gateway))
    );
}

#[tokio::test]
async fn https_flattens_chain_and_changes_only_the_hints() {
    let (tun, h) = tun_fixture().await;
    let h = h.with_fake_ttl(45);
    let q = request("Origin.example.", RecordType::HTTPS);
    let result = upstream(&h, &tun, q.clone(), |m| {
        m.add_answer(cname("origin.example.", 90, "mid.example."));
        m.add_answer(cname("mid.example.", 20, "cdn.example."));
        m.add_answer(record("cdn.example.", 300, RData::HTTPS(HTTPS(binding()))));
        m.add_additional(record("cdn.example.", 300, address()));
    })
    .await;
    let expected = binding_with_hints(
        vec![A::new(198, 18, 0, 4)],
        vec![AAAA("fd00::4".parse().unwrap())],
    );
    assert_eq!(result.answers.len(), 1);
    assert!(result.answers[0].name.eq_case(q.queries[0].name()));
    assert_eq!(result.answers[0].ttl, 20);
    assert_eq!(result.answers[0].data, RData::HTTPS(HTTPS(expected)));
    assert!(result.additionals.is_empty());
    for ip in ["198.18.0.4", "fd00::4"] {
        assert_eq!(
            h.fake_ip.lookup(ip.parse().unwrap()),
            Some(("origin.example".into(), h.routing.router.gateway))
        );
    }
    let original = h.resolver.query(&q).await.unwrap();
    assert_eq!(
        original.answers.last().unwrap().data,
        RData::HTTPS(HTTPS(binding()))
    );
    assert_eq!(*h.routing.router.calls.borrow(), ["origin.example"]);
}

#[tokio::test]
async fn proxy_nxdomain_becomes_nodata_with_soa() {
    let (tun, h) = tun_fixture().await;
    for (host, ty, code) in [
        ("missing.example.", RecordType::HTTPS, ResponseCode::NoError),
        ("missing.example.", RecordType::TXT, ResponseCode::NoError),
        ("direct.example.", RecordType::TXT, ResponseCode::NXDomain),
    ] {
        let response = upstream(&h, &tun, request(host, ty), |m| {
            m.metadata.response_code = ResponseCode::NXDomain;
            let soa = SOA::new(Name::root(), Name::root(), 1, 60, 60, 60, 30);
            m.add_authority(record("example.", 60, RData::SOA(soa)));
        })
        .await;
        assert_eq!(response.metadata.response_code, code);
        assert!(response.answers.is_empty());
        assert_eq!(response.authorities[0].record_type(), RecordType::SOA);
    }
}

#[tokio::test]
async fn proxy_flattens_only_the_owner_and_preserves_explicit_answers() {
    let (tun, h) = tun_fixture().await;
    let origin = "Origin.example.";
    let target = name("service.example.");
    for data in [
        RData::TXT(TXT::try_new([b"hello".as_slice()].into_iter()).unwrap()),
        RData::MX(MX::new(5, target.clone())),
        RData::SRV(SRV::new(1, 2, 443, target.clone())),
    ] {
        let q = request(origin, data.record_type());
        let r = upstream(&h, &tun, q, |m| {
            m.add_answer(cname("origin.example.", 90, "mid.example."));
            m.add_answer(cname("mid.example.", 25, "edge.example."));
            m.add_answer(record("edge.example.", 300, data.clone()));
            m.add_additional(record("service.example.", 60, address()));
        })
        .await;
        assert_eq!(r.answers, [record(origin, 25, data)]);
        assert_eq!(r.answers[0].ttl, 25);
        assert!(r.answers[0].name.eq_case(&name(origin)));
        assert!(r.additionals.is_empty());
    }
    // Hickory represents DS as opaque data without the DNSSEC feature.
    let mut bytes = vec![1, 1, 8, 2];
    bytes.extend([1; 32]);
    let ds = RData::Unknown {
        code: RecordType::DS,
        rdata: NULL::with(bytes),
    };
    let r = upstream(&h, &tun, request(origin, RecordType::DS), |m| {
        m.add_answer(record(origin, 60, ds.clone()));
        m.add_additional(record("other.example.", 60, ds.clone()));
    })
    .await;
    assert_eq!(r.answers[0].data, ds);
    assert!(r.additionals.is_empty());
    assert!(!r.metadata.authentic_data);
}

#[tokio::test]
async fn https_port_prefix_is_only_used_on_the_wire() {
    let (tun, h) = tun_fixture().await;
    let owner = "_8443._HTTPS.B.example.";
    let q = request(owner, RecordType::HTTPS);
    let r = upstream(&h, &tun, q, |m| {
        m.add_answer(record(owner, 300, RData::HTTPS(HTTPS(binding()))));
    })
    .await;
    assert_eq!(r.answers[0].name, name(owner));
    let a = h
        .handle(&request("b.example.", RecordType::A))
        .await
        .unwrap();
    assert_eq!(a.answers[0].data, RData::A(ipv4_hint(&r.answers[0])));
    assert_eq!(*h.routing.router.calls.borrow(), ["b.example", "b.example"]);
    for invalid in ["_x._https.example", "_65536._https.example", "www.example"] {
        assert_eq!(https_host(invalid), invalid);
    }
}

#[tokio::test]
async fn escaped_labels_do_not_create_unusable_fake_ips() {
    let (tun, h) = tun_fixture().await;
    let server = DnsServer::new(h);
    for label in [b"a b".as_slice(), b"-a", &[0xff; 63]] {
        let owner = Name::from_labels([label, b"example"]).unwrap();
        for ty in [RecordType::A, RecordType::AAAA] {
            let mut q = Message::query();
            q.add_query(Query::query(owner.clone(), ty));
            let r = exchange(&server, q).await;
            assert_eq!(r.metadata.response_code, ResponseCode::NoError);
            assert!(r.answers.is_empty());
        }
    }
    let owner = Name::from_labels([b"a b".as_slice(), b"example"]).unwrap();
    for data in [
        RData::HTTPS(HTTPS(binding())),
        RData::TXT(TXT::try_new([b"hello".as_slice()].into_iter()).unwrap()),
    ] {
        let mut q = Message::query();
        q.add_query(Query::query(owner.clone(), data.record_type()));
        let r = upstream(&server.handler, &tun, q, |m| {
            m.add_answer(Record::from_rdata(owner.clone(), 120, data.clone()));
        })
        .await;
        if data.record_type() == RecordType::HTTPS {
            assert!(r.answers.is_empty());
        } else {
            assert_eq!(r.answers[0].data, data);
        }
    }
    let store = &server.handler.fake_ip;
    for ip in ["198.18.0.4", "fd00::4"] {
        assert!(store.lookup(ip.parse().unwrap()).is_none());
    }
}
