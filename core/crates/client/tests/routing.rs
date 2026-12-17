use dandelion_client::{
    fake_ip::{FakeIpConfig, FakeIpStore},
    gateway::{GatewayClient, GatewayConfig},
    outbound::{Direct, Outbound, OutboundId, Outbounds},
    resolver::{Resolver, ResolverConfig},
    routing::{Route, RouteError, Router, Routing},
};
use dandelion_core::{auth::ClientAuth, transport::tls::build_client_config_with_roots};
use std::{io, rc::Rc};

struct Rules {
    direct: OutboundId,
    first: OutboundId,
    second: OutboundId,
}

impl Router for Rules {
    type Error = io::Error;

    async fn route(&self, host: &str) -> Result<Route, Self::Error> {
        match host {
            "192.0.2.1" | "2001:db8::1" => Ok(Route::Via(self.direct)),
            "a.example" => Ok(Route::Via(self.first)),
            "b.example" => Ok(Route::Via(self.second)),
            "blocked.example" => Ok(Route::Reject),
            _ => Err(io::Error::other("rule evaluation failed")),
        }
    }
}

fn gateway(octet: u8) -> Outbound {
    let tls = build_client_config_with_roots(rustls::RootCertStore::empty(), vec![]).unwrap();
    let config = GatewayConfig::new(
        ([192, 0, 2, octet], 443).into(),
        "gateway.example".try_into().unwrap(),
        tls.into(),
        ClientAuth::new("/secret", "token").unwrap(),
    );
    Outbound::Gateway(GatewayClient::new(config))
}

#[tokio::test]
async fn selected_gateway_survives_dual_stack_fake_ip_round_trip() {
    let mut outbounds = Outbounds::new();
    let resolver = Rc::new(
        Resolver::new(ResolverConfig {
            servers: vec!["127.0.0.1:53".parse().unwrap()],
        })
        .unwrap(),
    );
    let rules = Rules {
        direct: outbounds.add(Outbound::Direct(Direct {
            resolver: resolver.clone(),
        })),
        first: outbounds.add(gateway(2)),
        second: outbounds.add(gateway(3)),
    };
    let (direct, first, second) = (rules.direct, rules.first, rules.second);
    let routing = Routing::new(rules, outbounds);
    assert_ne!(first, second);
    assert!(matches!(
        routing.route("blocked.example").await,
        Err(RouteError::Rejected)
    ));
    assert!(matches!(
        routing.route("error.example").await,
        Err(RouteError::Evaluation(_))
    ));
    for host in ["192.0.2.1", "2001:db8::1"] {
        let (id, outbound) = routing.route(host).await.unwrap();
        assert_eq!(id, direct);
        assert!(matches!(outbound, Outbound::Direct(d) if Rc::ptr_eq(&d.resolver, &resolver)));
    }

    let store = FakeIpStore::new(FakeIpConfig {
        capacity: 2,
        ..Default::default()
    })
    .unwrap();
    for (host, expected) in [("a.example", first), ("b.example", second)] {
        let (id, outbound) = routing.route(host).await.unwrap();
        assert_eq!(id, expected);
        assert!(matches!(outbound, Outbound::Gateway(_)));
        assert!(std::ptr::eq(routing.outbound(id).unwrap(), outbound));
        let v4 = store.allocate_ipv4(host, id);
        let v6 = store.allocate_ipv6(host, id);
        assert_eq!(store.lookup(v4.into()), Some((host.into(), expected)));
        assert_eq!(store.lookup(v6.into()), Some((host.into(), expected)));
    }
}

#[test]
fn dns_reallocation_after_eviction_keeps_each_domain_on_its_outbound() {
    let mut outbounds = Outbounds::new();
    let first = outbounds.add(gateway(2));
    let second = outbounds.add(gateway(3));
    let store = FakeIpStore::new(FakeIpConfig {
        capacity: 2,
        ..Default::default()
    })
    .unwrap();
    let a = store.allocate_ipv4("a.example", first);
    let b = store.allocate_ipv4("b.example", second);
    let a6 = store.allocate_ipv6("a.example", first);
    assert_eq!(store.allocate_ipv4("c.example", second), a);
    assert_eq!(store.lookup(a.into()), Some(("c.example".into(), second)));

    // A fresh DNS query can assign a different IP to the evicted domain.
    let new_a = store.allocate_ipv4("a.example", first);
    assert_eq!(new_a, b);
    assert_eq!(
        store.lookup(new_a.into()),
        Some(("a.example".into(), first))
    );
    assert_eq!(store.lookup(a.into()), Some(("c.example".into(), second)));
    assert_eq!(store.lookup(a6.into()), Some(("a.example".into(), first)));
}

#[tokio::test]
async fn empty_table_rejects_an_out_of_range_id() {
    let id = Outbounds::new().add(gateway(2));
    let rules = Rules {
        direct: id,
        first: id,
        second: id,
    };
    let routing = Routing::new(rules, Outbounds::new());
    assert!(routing.outbound(id).is_none());
    assert!(
        matches!(routing.route("a.example").await, Err(RouteError::UnknownOutbound(missing)) if missing == id)
    );
}
