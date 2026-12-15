use dandelion_client::{
    fake_ip::{FakeIpConfig, FakeIpStore},
    gateway::{GatewayClient, GatewayConfig},
    outbound::{Direct, Outbound, OutboundId, Outbounds},
    resolver::{Resolver, ResolverConfig},
    routing::{Route, Router},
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
    assert_ne!(rules.first, rules.second);
    assert_eq!(rules.route("blocked.example").await.unwrap(), Route::Reject);
    assert!(rules.route("error.example").await.is_err());
    for host in ["192.0.2.1", "2001:db8::1"] {
        assert_eq!(rules.route(host).await.unwrap(), Route::Via(rules.direct));
    }
    assert!(
        matches!(outbounds.get(rules.direct), Some(Outbound::Direct(d)) if Rc::ptr_eq(&d.resolver, &resolver))
    );

    let mut store = FakeIpStore::new(FakeIpConfig {
        capacity: 2,
        ..Default::default()
    })
    .unwrap();
    for (host, expected) in [("a.example", rules.first), ("b.example", rules.second)] {
        let Route::Via(id) = rules.route(host).await.unwrap() else {
            panic!("expected a gateway for {host}")
        };
        assert!(matches!(outbounds.get(id), Some(Outbound::Gateway(_))));
        let v4 = store.allocate_ipv4(host, id);
        let v6 = store.allocate_ipv6(host, id);
        assert_eq!(store.lookup(v4.into()), Some((host, &expected)));
        assert_eq!(store.lookup(v6.into()), Some((host, &expected)));
    }
}

#[test]
fn eviction_and_late_reply_keep_the_outbound_with_its_domain() {
    let mut outbounds = Outbounds::new();
    let first = outbounds.add(gateway(2));
    let second = outbounds.add(gateway(3));
    let mut store = FakeIpStore::new(FakeIpConfig {
        capacity: 2,
        ..Default::default()
    })
    .unwrap();
    let a = store.allocate_ipv4("a.example", first);
    let b = store.allocate_ipv4("b.example", second);
    let a6 = store.allocate_ipv6("a.example", first);
    assert_eq!(store.allocate_ipv4("c.example", second), a);
    assert_eq!(store.lookup(a.into()), Some(("c.example", &second)));

    // A late reply for a.example has to allocate again and may get a different IP.
    let reply = store.allocate_ipv4("a.example", first);
    assert_eq!(reply, b);
    assert_eq!(store.lookup(reply.into()), Some(("a.example", &first)));
    assert_eq!(store.lookup(a.into()), Some(("c.example", &second)));
    assert_eq!(store.lookup(a6.into()), Some(("a.example", &first)));
}

#[test]
fn empty_table_rejects_an_out_of_range_id() {
    let id = Outbounds::new().add(gateway(2));
    assert!(Outbounds::new().get(id).is_none());
}
