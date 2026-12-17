use super::*;
use hickory_proto::{
    op::Query,
    rr::{
        rdata::{
            svcb::{IpHint, SvcParamKey, SvcParamValue},
            A, AAAA, CNAME, HTTPS, NS, SOA, SVCB,
        },
        RData, Record, RecordType,
    },
};
use std::{cell::Cell, future::Future, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    time::timeout,
};

fn request(host: &str, ty: RecordType) -> Message {
    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(Name::from_ascii(host).unwrap(), ty));
    message
}

fn resolver(addr: SocketAddr) -> Resolver {
    Resolver::new(ResolverConfig {
        servers: vec![addr],
    })
    .unwrap()
}

fn answer(mut request: Message, data: RData) -> Message {
    request.metadata.message_type = MessageType::Response;
    request.add_answer(Record::from_rdata(
        request.queries[0].name().clone(),
        60,
        data,
    ));
    request
}

// Drive a loopback upstream alongside the client without a detached task.
async fn with_udp<F: Future>(
    client: impl FnOnce(Resolver) -> F,
    mut reply: impl FnMut(Message) -> Message,
) {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = async {
        let mut buf = [0; 2048];
        loop {
            let (len, peer) = udp.recv_from(&mut buf).await.unwrap();
            let response = reply(Message::from_vec(&buf[..len]).unwrap());
            udp.send_to(&response.to_vec().unwrap(), peer)
                .await
                .unwrap();
        }
    };
    tokio::select! {
        _ = server => unreachable!(),
        result = timeout(Duration::from_secs(5), client(resolver(udp.local_addr().unwrap()))) => {result.unwrap();}
    }
}

#[test]
fn requires_usable_servers() {
    for servers in [
        vec![],
        vec!["127.0.0.1:0".parse().unwrap()],
        vec!["[::]:53".parse().unwrap()],
    ] {
        assert!(Resolver::new(ResolverConfig { servers }).is_err());
    }
}

#[tokio::test]
async fn ip_and_record_lookups_share_the_cache_in_both_directions() {
    let count = Cell::new(0);
    with_udp(
        |r| async move {
            let clone = r.clone();
            for host in ["one.example.org", "two.example.org"] {
                let first = host.starts_with("one");
                if first {
                    assert_eq!(clone.lookup_ip(host).await.unwrap().len(), 2);
                }
                for ty in [RecordType::A, RecordType::AAAA] {
                    let query = request(&format!("{host}."), ty);
                    let response = r.query(&query).await.unwrap();
                    assert_eq!(response.answers[0].record_type(), ty);
                }
                if !first {
                    assert_eq!(clone.lookup_ip(host).await.unwrap().len(), 2);
                }
            }
            assert_eq!(
                r.lookup_ip("::1").await.unwrap(),
                ["::1".parse::<IpAddr>().unwrap()]
            );
        },
        |q| {
            count.set(count.get() + 1);
            let data = match q.queries[0].query_type() {
                RecordType::A => RData::A(A::new(192, 0, 2, 1)),
                RecordType::AAAA => RData::AAAA(AAAA("2001:db8::1".parse().unwrap())),
                _ => unreachable!(),
            };
            answer(q, data)
        },
    )
    .await;
    assert_eq!(count.get(), 4);
}

#[tokio::test]
async fn cname_hops_keep_the_original_question_and_recursion_flags() {
    let count = Cell::new(0);
    with_udp(
        |r| async move {
            let mut q = request("Alias.example.org.", RecordType::A);
            q.metadata.checking_disabled = true;
            for id in [10, 11] {
                q.metadata.id = id;
                let response = r.query(&q).await.unwrap();
                assert_eq!(response.metadata.id, id);
                assert!(response.metadata.recursion_available);
                assert!(response.metadata.checking_disabled);
                assert!(response.queries[0].name().eq_case(q.queries[0].name()));
                assert_eq!(response.answers[0].record_type(), RecordType::CNAME);
                assert_eq!(response.answers[1].record_type(), RecordType::A);
            }
        },
        |q| {
            count.set(count.get() + 1);
            let target = Name::from_ascii("edge.example.org.").unwrap();
            if q.queries[0].name() == &target {
                answer(q, RData::A(A::new(192, 0, 2, 1)))
            } else {
                answer(q, RData::CNAME(CNAME(target)))
            }
        },
    )
    .await;
    assert_eq!(count.get(), 2);
}

#[tokio::test]
async fn dns_errors_are_responses_and_negative_answers_are_cached() {
    for code in [
        ResponseCode::NXDomain,
        ResponseCode::NoError,
        ResponseCode::Refused,
        ResponseCode::ServFail,
    ] {
        let negative = matches!(code, ResponseCode::NXDomain | ResponseCode::NoError);
        let count = Cell::new(0);
        with_udp(
            |r| async move {
                let q = request("empty.example.org.", RecordType::A);
                for _ in 0..2 {
                    let response = r.query(&q).await.unwrap();
                    assert_eq!(response.metadata.response_code, code);
                    assert!(response.answers.is_empty());
                    if negative {
                        assert_eq!(response.authorities[0].record_type(), RecordType::SOA);
                    }
                }
            },
            |mut q| {
                count.set(count.get() + 1);
                q.metadata.message_type = MessageType::Response;
                q.metadata.response_code = code;
                if negative {
                    q.add_authority(Record::from_rdata(
                        Name::from_ascii("example.org.").unwrap(),
                        60,
                        RData::SOA(SOA::new(Name::root(), Name::root(), 1, 60, 60, 60, 30)),
                    ));
                }
                q
            },
        )
        .await;
        if negative {
            assert_eq!(count.get(), 1);
        }
    }
}

#[tokio::test]
async fn truncated_udp_answer_retries_over_tcp_and_caches_full_https_record() {
    let (tcp, udp) = loop {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        match UdpSocket::bind(tcp.local_addr().unwrap()).await {
            Ok(udp) => break (tcp, udp),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(e) => panic!("{e}"),
        }
    };
    let r = resolver(tcp.local_addr().unwrap());
    let target = Name::from_ascii("edge.example.org.").unwrap();
    let ip = A::new(192, 0, 2, 3);
    let https = RData::HTTPS(HTTPS(SVCB::new(
        1,
        target.clone(),
        vec![(
            SvcParamKey::Ipv4Hint,
            SvcParamValue::Ipv4Hint(IpHint(vec![ip])),
        )],
    )));
    let server = async {
        let mut buf = [0; 2048];
        let (len, peer) = udp.recv_from(&mut buf).await.unwrap();
        let mut truncated = Message::from_vec(&buf[..len]).unwrap().truncate();
        truncated.metadata.message_type = MessageType::Response;
        udp.send_to(&truncated.to_vec().unwrap(), peer)
            .await
            .unwrap();
        let (mut stream, _) = tcp.accept().await.unwrap();
        let len = stream.read_u16().await.unwrap() as usize;
        stream.read_exact(&mut buf[..len]).await.unwrap();
        let q = Message::from_vec(&buf[..len]).unwrap();
        assert_eq!(q.queries, truncated.queries);
        let mut full = answer(q, https.clone());
        full.add_authority(Record::from_rdata(
            Name::from_ascii("example.org.").unwrap(),
            60,
            RData::NS(NS(target.clone())),
        ));
        full.add_additional(Record::from_rdata(target.clone(), 60, RData::A(ip)));
        let bytes = full.to_vec().unwrap();
        stream.write_u16(bytes.len() as u16).await.unwrap();
        stream.write_all(&bytes).await.unwrap();
    };
    let client = async {
        let q = request("www.example.org.", RecordType::HTTPS);
        for _ in 0..2 {
            let m = r.query(&q).await.unwrap();
            assert!(!m.metadata.truncation);
            assert_eq!(m.answers[0].data, https);
            assert_eq!(m.authorities[0].record_type(), RecordType::NS);
            assert_eq!(m.additionals[0].data, RData::A(ip));
        }
    };
    timeout(Duration::from_secs(5), async {
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}
