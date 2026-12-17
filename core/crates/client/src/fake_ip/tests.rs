use super::*;

fn store<T>(capacity: usize) -> FakeIpStore<T> {
    FakeIpStore::new(FakeIpConfig {
        capacity,
        ..Default::default()
    })
    .unwrap()
}

#[test]
fn fixed_offsets_and_independent_families() {
    let store = store(2);
    let (v4, v6) = store.networks();
    assert_eq!(v4.to_string(), "198.18.0.0/15");
    assert_eq!(v6.prefix_len(), 64);
    assert_eq!(v6.addr().octets()[0], 0xfd);
    assert_eq!(v6.addr().segments()[3], 0, "ULA subnet ID");
    let a = store.allocate_ipv4("a.example", 1);
    assert_eq!(a, Ipv4Addr::new(198, 18, 0, 4));
    assert_eq!(store.allocate_ipv4("a.example", 1), a);
    let b = store.allocate_ipv6("b.example", 2);
    assert_eq!(u128::from(b), u128::from(v6.addr()) + 4);
    let a6 = store.allocate_ipv6("a.example", 1);
    assert_eq!(u128::from(a6), u128::from(b) + 1);
    store.allocate_ipv6("c.example", 3);
    store.allocate_ipv6("d.example", 4);
    assert_eq!(store.lookup(a.into()), Some(("a.example".into(), 1)));
    assert_eq!(store.lookup(a6.into()), Some(("d.example".into(), 4)));
}

#[test]
fn lookups_share_the_domain_until_eviction() {
    let store = store(1);
    let ip = store.allocate_ipv4("first.test", 1);
    let (first, _) = store.lookup(ip.into()).unwrap();
    store.allocate_ipv4("first.test", 2);
    let (second, id) = store.lookup(ip.into()).unwrap();
    assert!(Arc::ptr_eq(&first, &second));
    assert_eq!(id, 2);
    assert_eq!(store.allocate_ipv4("next.test", 3), ip);
    assert_eq!(&*first, "first.test");
    assert_eq!(store.lookup(ip.into()), Some(("next.test".into(), 3)));
}

#[test]
fn reallocating_updates_only_the_selected_family_in_place() {
    let store = store(1);
    let v4 = store.allocate_ipv4("a", String::from("first"));
    let v6 = store.allocate_ipv6("a", String::from("first"));
    assert_eq!(store.allocate_ipv4("a", String::from("second")), v4);
    assert_eq!(store.lookup(v4.into()).unwrap().1, "second");
    let original = store.lookup(v6.into()).unwrap();
    assert_eq!(store.allocate_ipv6("b", String::from("third")), v6);
    assert_eq!(original, ("a".into(), "first".into()));
    let (domain, value) = store.lookup(v6.into()).unwrap();
    assert_eq!((domain.as_ref(), value.as_str()), ("b", "third"));
}

#[test]
fn clock_preserves_other_indices_and_refreshes_in_both_directions() {
    let store = store(4);
    let [a, b, c, d] = ["a", "b", "c", "d"].map(|name| store.allocate_ipv4(name, 1));
    // All bits are set. The first pass clears them and wraps back to a.
    assert_eq!(store.allocate_ipv4("e", 2), a);
    assert_eq!(store.allocate_ipv4("b", 3), b);
    assert_eq!(store.lookup(c.into()), Some(("c".into(), 1)));
    assert_eq!(store.allocate_ipv4("f", 4), d);
    for (ip, name, value) in [(a, "e", 2), (b, "b", 3), (c, "c", 1), (d, "f", 4)] {
        assert_eq!(store.lookup(ip.into()), Some((name.into(), value)));
    }
    assert_eq!(store.allocate_ipv4("a", 5), a);
    assert_eq!(store.lookup(a.into()), Some(("a".into(), 5)));
}

#[test]
fn reverse_lookup_rejects_reserved_unassigned_and_outside_addresses() {
    let store = store(2);
    let (v4, v6) = store.networks();
    store.allocate_ipv4("a", ());
    store.allocate_ipv6("b", ());
    for offset in [0, 1, 2, 3, 5, 6] {
        assert_eq!(
            store.lookup(Ipv4Addr::from(u32::from(v4.addr()) + offset).into()),
            None
        );
        assert_eq!(
            store.lookup(Ipv6Addr::from(u128::from(v6.addr()) + offset as u128).into()),
            None
        );
    }
    for ip in [
        "127.0.0.1",
        "198.19.255.255",
        "198.20.0.4",
        "::1",
        "ffff::4",
    ] {
        assert_eq!(store.lookup(ip.parse().unwrap()), None);
    }
    // A distant address with the same low bits must never truncate to slot zero.
    let far = Ipv6Addr::from(u128::from(v6.addr()) + (1u128 << 64) + 4);
    assert_eq!(store.lookup(far.into()), None);
}

#[test]
fn internal_dot_zero_and_dot_255_are_usable() {
    let store = store(254);
    for offset in 4..=257 {
        let name = format!("host-{offset}.example");
        let ip = store.allocate_ipv4(&name, ());
        assert_eq!(ip.octets(), [198, 18, (offset >> 8) as u8, offset as u8]);
        assert_eq!(store.lookup(ip.into()), Some((name.into(), ())));
    }
}

#[test]
fn capacity_respects_reserved_offsets_and_ipv4_broadcast() {
    let mut config = FakeIpConfig {
        capacity: 3,
        ipv4: "198.18.0.0/29".parse().unwrap(),
        ipv6: Some("fd00::/125".parse().unwrap()),
    };
    let pool = FakeIpStore::new(config).unwrap();
    for i in 4..=6 {
        let domain = format!("host-{i}");
        assert_eq!(pool.allocate_ipv4(&domain, ()).octets()[3], i);
        assert_eq!(pool.allocate_ipv6(&domain, ()).octets()[15], i);
    }
    for n in [0, 4, usize::MAX] {
        config.capacity = n;
        assert!(FakeIpStore::<()>::new(config).is_err());
    }
    config.capacity = 1;
    config.ipv6 = Some("fd00::/126".parse().unwrap());
    assert!(FakeIpStore::<()>::new(config).is_err());
}

#[test]
fn ipv4_slash_30_has_no_room_after_reserved_addresses() {
    let config = FakeIpConfig {
        capacity: 1,
        ipv4: "198.18.0.0/30".parse().unwrap(),
        ..Default::default()
    };
    assert!(matches!(
        FakeIpStore::<()>::new(config),
        Err(err) if err.kind() == io::ErrorKind::InvalidInput
    ));
}

#[test]
fn ipv6_can_use_the_last_address_in_the_prefix() {
    let config = FakeIpConfig {
        capacity: 4,
        ipv6: Some("fd00::/125".parse().unwrap()),
        ..Default::default()
    };
    let store = FakeIpStore::new(config).unwrap();
    let [first, _, _, last] = ["a", "b", "c", "d"].map(|name| store.allocate_ipv6(name, ()));
    assert_eq!(last, "fd00::7".parse::<Ipv6Addr>().unwrap());
    assert_eq!(store.lookup(last.into()), Some(("d".into(), ())));
    assert_eq!(store.allocate_ipv6("e", ()), first);
    assert!(matches!(
        FakeIpStore::<()>::new(FakeIpConfig { capacity: 5, ..config }),
        Err(err) if err.kind() == io::ErrorKind::InvalidInput
    ));
}

#[test]
fn mapping_preserves_exact_keys_without_dns_validation() {
    let store = store(8);
    let long = "x".repeat(512);
    for name in [
        "Example.org.",
        "example.org.",
        "example.org",
        "",
        "a..b",
        "中文",
        &long,
    ] {
        let v4 = store.allocate_ipv4(name, ());
        let v6 = store.allocate_ipv6(name, ());
        assert_eq!(store.lookup(v4.into()), Some((name.into(), ())));
        assert_eq!(store.lookup(v6.into()), Some((name.into(), ())));
    }
    assert_ne!(
        store.allocate_ipv4("Example.org.", ()),
        store.allocate_ipv4("example.org.", ())
    );
    assert_ne!(
        store.allocate_ipv6("example.org.", ()),
        store.allocate_ipv6("example.org", ())
    );
}

#[test]
fn reserved_addresses_follow_the_configured_networks() {
    let store = FakeIpStore::new(FakeIpConfig {
        capacity: 4,
        ipv4: "10.1.2.9/24".parse().unwrap(),
        ipv6: Some("fd12:3456::9/64".parse().unwrap()),
    })
    .unwrap();
    let (v4, v6) = store.networks();
    assert_eq!(v4.to_string(), "10.1.2.0/24");
    assert_eq!(v6.to_string(), "fd12:3456::/64");
    for (offset, (a, b)) in [
        (0, (v4.addr(), v6.addr())),
        (1, store.tun_addresses()),
        (2, store.dns_addresses()),
        (3, store.spare_addresses()),
    ] {
        assert_eq!(a, Ipv4Addr::new(10, 1, 2, offset));
        assert_eq!(
            b,
            Ipv6Addr::new(0xfd12, 0x3456, 0, 0, 0, 0, 0, offset.into())
        );
        assert_eq!(store.lookup(a.into()), None);
        assert_eq!(store.lookup(b.into()), None);
    }
    assert_eq!(store.allocate_ipv4("a", ()), Ipv4Addr::new(10, 1, 2, 4));
    assert_eq!(
        store.allocate_ipv6("a", ()),
        Ipv6Addr::new(0xfd12, 0x3456, 0, 0, 0, 0, 0, 4)
    );
}

#[test]
fn repeated_eviction_and_restart_keep_the_same_starting_offset() {
    let config = FakeIpConfig {
        capacity: 3,
        ipv6: Some("fdab:cdef:1234::/64".parse().unwrap()),
        ..Default::default()
    };
    let pool = FakeIpStore::new(config).unwrap();
    for n in 0..300 {
        let domain = format!("host-{n}.example");
        let addr = pool.allocate_ipv4(&domain, n);
        assert_eq!(addr, Ipv4Addr::new(198, 18, 0, 4 + (n % 3) as u8));
        assert_eq!(pool.lookup(addr.into()), Some((domain.into(), n)));
    }
    let v6 = pool.allocate_ipv6("old.example", 0);
    let fresh = FakeIpStore::new(config).unwrap();
    let v4 = Ipv4Addr::new(198, 18, 0, 4);
    assert!(fresh.lookup(v4.into()).is_none());
    assert!(fresh.lookup(v6.into()).is_none());
    assert_eq!(fresh.allocate_ipv4("new.example", ()), v4);
    assert_eq!(fresh.allocate_ipv6("new.example", ()), v6);
}

#[test]
fn udp_replies_refresh_only_the_current_outbound_and_family() {
    let store = store(1);
    let ip = store.allocate_ipv4("a", 1);
    let v6 = store.allocate_ipv6("a", 2);
    assert_eq!(store.reply_ip("a", &1, ip.into()), Some(ip.into()));
    assert_eq!(store.reply_ip("a", &1, v6.into()), None);
    assert_eq!(store.lookup(v6.into()), Some(("a".into(), 2)));
    assert_eq!(store.allocate_ipv4("b", 2), ip);
    assert_eq!(store.reply_ip("a", &1, ip.into()), None);
    assert_eq!(store.lookup(ip.into()), Some(("b".into(), 2)));
}
