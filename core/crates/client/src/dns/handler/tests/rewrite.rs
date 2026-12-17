//! Exercise the same response path as the handler without an upstream socket.

use super::*;

const ORIGIN: &str = "origin.example.";
const CDN: &str = "cdn.example.";

fn rewrite_svcb(h: &TunDnsHandler<Rules>, answers: Vec<Record>) -> Message {
    let mut response = Message::response(7, OpCode::Query);
    response.metadata.authentic_data = true;
    response.answers = answers;
    response.add_authority(record("example.", 300, RData::NS(NS(name("ns.example.")))));
    response.add_additional(record(ORIGIN, 300, address()));
    let question = Query::query(name(ORIGIN), RecordType::SVCB);
    h.rewrite_proxy_response(
        &mut response,
        &question,
        "origin.example",
        h.routing.router.gateway,
    );
    assert!(!response.metadata.authentic_data);
    assert!(response.additionals.is_empty());
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    response
}

#[test]
fn broken_chains_or_mixed_targets_return_nodata_before_allocating() {
    let h = local_handler();
    let good = record(ORIGIN, 100, RData::SVCB(binding()));
    let wrong = record(CDN, 100, RData::SVCB(binding()));
    let link = cname(ORIGIN, 10, CDN);
    let alias = record(ORIGIN, 10, RData::SVCB(SVCB::new(0, name(CDN), vec![])));
    let other = record(ORIGIN, 10, RData::SVCB(SVCB::new(2, name(CDN), vec![])));
    for (case, answers) in [
        ("missing link", vec![wrong.clone()]),
        ("alias mode", vec![good.clone(), alias]),
        ("external target", vec![good.clone(), other]),
        ("mixed owners", vec![good.clone(), wrong.clone()]),
        ("CNAME and data", vec![link.clone(), good]),
        (
            "cycle",
            vec![link.clone(), cname(CDN, 10, ORIGIN), wrong.clone()],
        ),
        (
            "duplicate owner",
            vec![link, cname(ORIGIN, 10, "other.example."), wrong],
        ),
    ] {
        let response = rewrite_svcb(&h, answers);
        assert!(response.answers.is_empty(), "{case}");
        assert!(response.authorities.is_empty(), "{case}");
        for ip in ["198.18.0.4", "fd00::4"] {
            assert!(h.fake_ip.lookup(ip.parse().unwrap()).is_none(), "{case}");
        }
    }
}

#[test]
fn svcb_keeps_absent_hints_and_caps_ttl_only_for_synthetic_addresses() {
    let h = local_handler().with_fake_ttl(12);
    let plain = record(ORIGIN, 180, RData::SVCB(SVCB::new(1, Name::root(), vec![])));
    let result = rewrite_svcb(&h, vec![plain.clone()]);
    assert_eq!(result.answers[0].data, plain.data);
    assert_eq!(result.answers[0].ttl, 180);
    let v4 = binding_with_hints(vec![A::new(192, 0, 2, 1)], vec![]);
    let result = rewrite_svcb(&h, vec![record(ORIGIN, 180, RData::SVCB(v4))]);
    assert_eq!(result.answers[0].ttl, 12);
    let store = &h.fake_ip;
    assert!(store.lookup("fd00::4".parse().unwrap()).is_none());
    assert_eq!(
        store.lookup("198.18.0.4".parse().unwrap()),
        Some(("origin.example".into(), h.routing.router.gateway))
    );
}

#[test]
fn unordered_chain_and_multiple_bindings_share_hints_and_minimum_ttl() {
    let h = local_handler();
    let mut alternate = binding();
    alternate.svc_priority = 2;
    let plain = SVCB::new(3, Name::root(), vec![]);
    let result = rewrite_svcb(
        &h,
        vec![
            record(CDN, 120, RData::SVCB(binding())),
            cname("mid.example.", 25, CDN),
            record(CDN, 90, RData::SVCB(alternate)),
            record(CDN, 180, RData::SVCB(plain.clone())),
            cname(ORIGIN, 30, "mid.example."),
        ],
    );
    let expected = binding_with_hints(
        vec![A::new(198, 18, 0, 4)],
        vec![AAAA("fd00::4".parse().unwrap())],
    );
    let mut second = expected.clone();
    second.svc_priority = 2;
    assert_eq!(result.answers.len(), 3);
    for (answer, binding) in result.answers.iter().zip([expected, second, plain]) {
        assert_eq!(answer.name, name(ORIGIN));
        assert_eq!(answer.ttl, 25);
        assert_eq!(answer.data, RData::SVCB(binding));
    }
}

#[test]
fn service_binding_errors_keep_the_upstream_code() {
    let h = local_handler();
    for ty in [RecordType::HTTPS, RecordType::SVCB] {
        let question = Query::query(name(ORIGIN), ty);
        for code in [ResponseCode::ServFail, ResponseCode::Refused] {
            let mut response = Message::error_msg(7, OpCode::Query, code);
            h.rewrite_proxy_response(
                &mut response,
                &question,
                "origin.example",
                h.routing.router.gateway,
            );
            assert_eq!(response.metadata.response_code, code);
            assert!(response.answers.is_empty());
        }
    }
}
