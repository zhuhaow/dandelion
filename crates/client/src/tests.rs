use super::*;
use crate::{
    fake_ip::{FakeIpConfig, FakeIpStore},
    gateway::{
        tests::{echo_gateway, silent_quic_gateway},
        TransportMode,
    },
    inbound::HANDSHAKE_TIMEOUT,
    ip_stack::{
        tests::{segment, tcp, udp_packet, Flow},
        Event, IpStack, PacketBatch, PacketView, StackConfig, UdpDatagram, MAX_BATCH,
    },
    outbound::{Direct, Outbound, OutboundId, Outbounds},
    resolver::{Resolver, ResolverConfig},
    routing::Route,
};
use hickory_proto::{
    op::{Message, Query},
    rr::{Name, RData, RecordType},
};
use smoltcp::wire::TcpControl;
use std::{
    cell::RefCell,
    convert::Infallible,
    future::Future,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::LocalSet,
    time::timeout,
};

#[derive(Clone)]
struct Rules {
    id: OutboundId,
    calls: Rc<RefCell<Vec<String>>>,
}

impl Router for Rules {
    type Error = Infallible;
    async fn route(&self, host: &str) -> Result<Route, Self::Error> {
        self.calls.borrow_mut().push(host.to_string());
        if host == "pending.test" {
            return std::future::pending().await;
        }
        Ok(if host == "blocked.test" {
            Route::Reject
        } else {
            Route::Via(self.id)
        })
    }
}

fn resolver() -> Rc<Resolver> {
    Rc::new(
        Resolver::new(ResolverConfig {
            servers: vec!["127.0.0.1:1".parse().unwrap()],
        })
        .unwrap(),
    )
}

fn routing(outbound: Outbound) -> (Routing<Rules>, Rules) {
    let mut outbounds = Outbounds::new();
    let rules = Rules {
        id: outbounds.add(outbound),
        calls: Rc::default(),
    };
    (Routing::new(rules.clone(), outbounds), rules)
}

async fn listen() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    (listener, addr)
}

async fn run_local(test: impl Future<Output = ()>) {
    LocalSet::new()
        .run_until(timeout(Duration::from_secs(5), test))
        .await
        .expect("client stalled");
}

async fn http_headers(stream: &mut BufReader<TcpStream>) -> String {
    let mut headers = String::new();
    while !headers.ends_with("\r\n\r\n") {
        assert_ne!(stream.read_line(&mut headers).await.unwrap(), 0);
    }
    headers
}

async fn http_request(addr: SocketAddr, request: &str, status: u16) -> BufReader<TcpStream> {
    let mut stream = BufReader::new(TcpStream::connect(addr).await.unwrap());
    stream.write_all(request.as_bytes()).await.unwrap();
    let headers = http_headers(&mut stream).await;
    assert!(
        headers.starts_with(&format!("HTTP/1.1 {status} ")),
        "{headers:?}"
    );
    stream
}

async fn direct_http_proxy() -> (SocketAddr, TcpListener, SocketAddr) {
    let (routing, _) = routing(Outbound::Direct(Direct {
        resolver: resolver(),
    }));
    let (listener, addr) = listen().await;
    let (origin, dst) = listen().await;
    tokio::task::spawn_local(run(routing, None, [ProxyInbound::http(listener)]));
    (addr, origin, dst)
}

#[tokio::test]
async fn http_connect_waits_for_gateway_and_preserves_early_data() {
    run_local(async {
        let (routing, rules) = routing(Outbound::Gateway(echo_gateway(TransportMode::H2).await));
        let (listener, addr) = listen().await;
        let task = tokio::task::spawn_local(run(routing, None, [ProxyInbound::http(listener)]));
        let mut tunnel = http_request(
            addr,
            "CONNECT a.TEST.:443 HTTP/1.1\r\nHost: a.TEST.:443\r\n\r\nhello",
            200,
        )
        .await;
        let mut buf = [0; 5];
        tunnel.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        http_request(addr, "CONNECT refused.test:443 HTTP/1.1\r\n\r\n", 502).await;
        http_request(addr, "CONNECT blocked.test:443 HTTP/1.1\r\n\r\n", 403).await;
        assert_eq!(
            *rules.calls.borrow(),
            ["a.test", "refused.test", "blocked.test"]
        );
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(tunnel.read(&mut buf).await.unwrap(), 0);
    })
    .await;
}

#[tokio::test]
async fn direct_http_rewrites_origin_and_removes_proxy_headers() {
    run_local(async {
        let (addr, origin, dst) = direct_http_proxy().await;
        let origin = async {
            let mut connection = BufReader::new(origin.accept().await.unwrap().0);
            let headers = http_headers(&mut connection).await;
            assert!(headers.starts_with("POST /path?k=1 HTTP/1.1\r\n"));
            assert!(headers.to_lowercase().contains(&format!("host: {dst}\r\n")));
            assert!(!headers.contains("secret"));
            let mut body = [0; 3];
            connection.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"req");
            connection.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nres").await.unwrap();
        };
        let client = async {
            let mut stream = http_request(addr, &format!("POST http://{dst}/path?k=1 HTTP/1.1\r\nHost: wrong.host\r\nConnection: x-hidden\r\nX-Hidden: secret\r\nProxy-Authorization: secret\r\nContent-Length: 3\r\n\r\nreq"), 200).await;
            let mut body = Vec::new();
            stream.read_to_end(&mut body).await.unwrap();
            assert_eq!(body, b"res");
        };
        tokio::join!(client, origin);
    }).await;
}

#[tokio::test]
async fn direct_http_supplies_root_for_an_empty_path() {
    run_local(async {
        let (addr, origin, dst) = direct_http_proxy().await;
        let server = async {
            let mut connection = BufReader::new(origin.accept().await.unwrap().0);
            let headers = http_headers(&mut connection).await;
            assert!(headers.starts_with("GET / HTTP/1.1\r\n"), "{headers:?}");
            connection
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
        };
        let request = format!("GET http://{dst} HTTP/1.1\r\nHost: {dst}\r\n\r\n");
        tokio::join!(server, http_request(addr, &request, 204));
    })
    .await;
}

#[tokio::test]
async fn proxy_connection_limit_rejects_zero() {
    let (listener, _) = listen().await;
    let result = ProxyInbound::http(listener).with_max_connections(0);
    assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::InvalidInput));
}

#[tokio::test]
async fn proxy_limit_pauses_only_the_full_listener_and_resumes_after_close() {
    run_local(async {
        let (routing, _) = routing(Outbound::Direct(Direct {
            resolver: resolver(),
        }));
        let (socks, addr) = listen().await;
        let (http, http_addr) = listen().await;
        let proxies = [
            ProxyInbound::socks5(socks).with_max_connections(1).unwrap(),
            ProxyInbound::http(http),
        ];
        let _task = tokio::task::spawn_local(run(routing, None, proxies));
        let mut first = TcpStream::connect(addr).await.unwrap();
        first.write_all(&[5, 1, 0]).await.unwrap();
        assert_eq!(first.read_u16().await.unwrap(), 0x0500);

        // The OS can complete the TCP handshake while the proxy pauses accept.
        let mut second = TcpStream::connect(addr).await.unwrap();
        second.write_all(&[5, 1, 0]).await.unwrap();
        http_request(http_addr, "CONNECT blocked.test:443 HTTP/1.1\r\n\r\n", 403).await;
        assert!(timeout(Duration::from_millis(50), second.readable())
            .await
            .is_err());
        drop(first);
        assert_eq!(second.read_u16().await.unwrap(), 0x0500);
    })
    .await;
}

#[tokio::test]
async fn socks5_connect_and_rejection() {
    run_local(async {
        let (routing, rules) = routing(Outbound::Direct(Direct {
            resolver: resolver(),
        }));
        let (listener, addr) = listen().await;
        let (origin, dst) = listen().await;
        let _task = tokio::task::spawn_local(run(routing, None, [ProxyInbound::socks5(listener)]));
        for (request, status) in [
            (vec![5, 3, 0, 1], 7),
            (b"\x05\x01\x00\x03\x0cBlocked.TEST\x00\x50".to_vec(), 2),
            (
                [
                    &[5, 1, 0, 1, 127, 0, 0, 1][..],
                    &dst.port().to_be_bytes(),
                    b"ping",
                ]
                .concat(),
                0,
            ),
        ] {
            let mut client = TcpStream::connect(addr).await.unwrap();
            client.write_all(&[5, 1, 0]).await.unwrap();
            assert_eq!(client.read_u16().await.unwrap(), 0x0500);
            client.write_all(&request).await.unwrap();
            let mut reply = [0; 10];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[..2], [5, status]);
            if status == 0 {
                let mut server = origin.accept().await.unwrap().0;
                let mut buf = [0; 4];
                server.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"ping");
                client.shutdown().await.unwrap();
                assert_eq!(server.read(&mut buf).await.unwrap(), 0);
                server.write_all(b"pong").await.unwrap();
                client.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"pong");
            }
        }
        assert_eq!(*rules.calls.borrow(), ["blocked.test", "127.0.0.1"]);
    })
    .await;
}

// The platform boundary is the only mocked layer. The client receives
// complete IP packets and speaks H2 or QUIC to the loopback gateway.
struct Device {
    incoming: mpsc::Receiver<Vec<u8>>,
    outgoing: mpsc::Sender<Vec<u8>>,
    packets: Vec<Vec<u8>>,
}

#[async_trait::async_trait(?Send)]
impl TunDevice for Device {
    async fn read_batch(&mut self) -> io::Result<&dyn PacketView> {
        self.packets.clear();
        self.incoming.recv_many(&mut self.packets, MAX_BATCH).await;
        Ok(&self.packets)
    }

    async fn write_batch(&mut self, output: &PacketBatch) -> io::Result<()> {
        for packet in output.iter() {
            self.outgoing
                .send(packet.to_vec())
                .await
                .map_err(io::Error::other)?;
        }
        Ok(())
    }
}

#[tokio::test]
async fn tun_borrows_device_packets_across_batch_boundaries() {
    let (tx, incoming) = mpsc::channel(MAX_BATCH + 1);
    let (outgoing, _) = mpsc::channel(1);
    let mut device = Device {
        incoming,
        outgoing,
        packets: Vec::new(),
    };
    tokio::select! {
        biased;
        _ = device.read_batch() => panic!("empty input should wait"),
        _ = std::future::ready(()) => {}
    }
    let first = vec![1; 128];
    let address = first.as_ptr();
    tx.try_send(first).unwrap();
    for i in 1..=MAX_BATCH {
        tx.try_send(vec![i as u8]).unwrap();
    }
    drop(tx);
    let view = device.read_batch().await.unwrap();
    assert_eq!(view.len(), MAX_BATCH);
    assert_eq!(view.packet(0).as_ptr(), address);
    let tail = device.read_batch().await.unwrap();
    assert_eq!(tail.len(), 1);
    assert_eq!(tail.packet(0), &[MAX_BATCH as u8]);
    assert!(device.read_batch().await.unwrap().is_empty());
}

struct Host {
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<Vec<u8>>,
    flow: Flow,
}

fn tun(ipv6: bool) -> (TunInbound, Host) {
    let (tx, incoming) = mpsc::channel(3 * MAX_BATCH);
    let (outgoing, rx) = mpsc::channel(128);
    let store = FakeIpStore::new(FakeIpConfig {
        capacity: 8,
        ..Default::default()
    })
    .unwrap();
    let (v4, v6) = store.dns_addresses();
    let flow = if ipv6 {
        Flow {
            src: "[fd00::1]:3000".parse().unwrap(),
            dst: (v6, 53).into(),
        }
    } else {
        Flow {
            src: "10.1.0.1:3000".parse().unwrap(),
            dst: (v4, 53).into(),
        }
    };
    let device = Device {
        incoming,
        outgoing,
        packets: Vec::with_capacity(MAX_BATCH),
    };
    let inbound = TunInbound::new(device, store, resolver());
    (inbound, Host { tx, rx, flow })
}

fn query(domain: &str, ty: RecordType) -> Vec<u8> {
    let mut message = Message::query();
    message.add_query(Query::query(Name::from_ascii(domain).unwrap(), ty));
    message.to_vec().unwrap()
}

impl Host {
    async fn udp(&mut self, payload: Vec<u8>) -> Vec<u8> {
        let Flow { src, dst } = self.flow;
        let packet = udp_packet(&UdpDatagram { src, dst, payload });
        self.tx.send(packet).await.unwrap();
        self.recv_udp().await
    }

    async fn recv_udp(&mut self) -> Vec<u8> {
        let Flow { src, dst } = self.flow;
        let reply = self.rx.recv().await.unwrap();
        let mut events = Vec::new();
        let mut batch = PacketBatch::new(1, 1500).unwrap();
        IpStack::new(StackConfig::default())
            .unwrap()
            .process_packets(&[&reply], &mut batch, &mut events);
        let Some(Event::Udp(reply)) = events.pop() else {
            panic!("no UDP response")
        };
        assert_eq!((reply.src, reply.dst), (dst, src));
        reply.payload
    }

    async fn resolve(&mut self, domain: &str) {
        let ty = if self.flow.src.is_ipv4() {
            RecordType::A
        } else {
            RecordType::AAAA
        };
        let bytes = self.udp(query(domain, ty)).await;
        let response = Message::from_vec(&bytes).unwrap();
        let ip = match response.answers[0].data {
            RData::A(ip) => IpAddr::V4(ip.0),
            RData::AAAA(ip) => IpAddr::V6(ip.0),
            _ => panic!("expected an address"),
        };
        self.flow.dst = SocketAddr::new(ip, 443);
    }

    async fn tcp(&mut self, data: &[u8], expected: usize) -> Vec<u8> {
        let flow = self.flow;
        self.tx
            .send(tcp(flow, TcpControl::Syn, 100, None, &[]))
            .await
            .unwrap();
        let reply = self.rx.recv().await.unwrap();
        let syn_ack = segment(&reply, flow);
        assert!(syn_ack.syn() && syn_ack.ack());
        let mut ack = syn_ack.seq_number() + 1;
        self.tx
            .send(tcp(flow, TcpControl::None, 101, Some(ack), data))
            .await
            .unwrap();
        let mut response = Vec::new();
        while response.len() < expected {
            let reply = self.rx.recv().await.unwrap();
            let p = segment(&reply, flow);
            assert!(!p.rst());
            if !p.payload().is_empty() {
                assert_eq!(p.seq_number(), ack);
                response.extend_from_slice(p.payload());
                ack += p.payload().len();
            }
        }
        response
    }
}

#[tokio::test]
async fn tun_dns_then_tcp_and_udp_reuse_the_route() {
    for mode in [TransportMode::H2, TransportMode::Quic] {
        for ipv6 in [false, true] {
            run_local(async {
                let (routing, rules) = routing(Outbound::Gateway(echo_gateway(mode).await));
                let (inbound, mut host) = tun(ipv6);
                let task = tokio::task::spawn_local(run(routing, Some(inbound), []));
                host.resolve("A.TEST.").await;
                let id = host.udp(vec![1]).await;
                assert_eq!(host.udp(vec![2]).await, id);
                assert_eq!(host.tcp(b"hello", 5).await, b"hello");
                assert_eq!(*rules.calls.borrow(), ["a.test"]);
                drop(host.tx);
                task.await.unwrap().unwrap();
            })
            .await;
        }
    }
}

#[tokio::test]
async fn ready_tun_reads_give_udp_worker_time_to_drain() {
    run_local(async {
        let (routing, _) = routing(Outbound::Gateway(echo_gateway(TransportMode::H2).await));
        let (inbound, mut host) = tun(false);
        let _task = tokio::task::spawn_local(run(routing, Some(inbound), []));
        host.resolve("burst.test.").await;
        let id = host.udp(vec![1]).await;

        // Preload more than the worker queue can hold, without yielding
        // between batches. The gateway session is already established.
        let Flow { src, dst } = host.flow;
        let packet = udp_packet(&UdpDatagram {
            src,
            dst,
            payload: vec![7; 512],
        });
        for _ in 0..3 * MAX_BATCH {
            host.tx.try_send(packet.clone()).unwrap();
        }
        for _ in 0..3 * MAX_BATCH {
            assert_eq!(host.recv_udp().await, id);
        }
    })
    .await;
}

#[tokio::test]
async fn clients_with_identical_tun_addresses_run_independently() {
    run_local(async {
        let (first, first_rules) =
            routing(Outbound::Gateway(echo_gateway(TransportMode::H2).await));
        let (second, second_rules) =
            routing(Outbound::Gateway(echo_gateway(TransportMode::Quic).await));
        let (a, mut host) = tun(false);
        let (b, mut other) = tun(false);
        let first_task = tokio::task::spawn_local(run(first, Some(a), []));
        let second_task = tokio::task::spawn_local(run(second, Some(b), []));
        tokio::join!(host.resolve("a.test."), other.resolve("b.test."));
        assert_eq!(host.flow, other.flow);
        let (_, id) = tokio::join!(host.udp(vec![1]), other.udp(vec![2]));
        drop(host.tx);
        first_task.await.unwrap().unwrap();
        assert_eq!(other.udp(vec![3]).await, id);
        assert_eq!(*first_rules.calls.borrow(), ["a.test"]);
        assert_eq!(*second_rules.calls.borrow(), ["b.test"]);
        drop(other.tx);
        second_task.await.unwrap().unwrap();
    })
    .await;
}

#[tokio::test]
async fn tun_and_both_proxy_protocols_share_one_policy_and_shutdown() {
    run_local(async {
        let (routing, rules) = routing(Outbound::Gateway(echo_gateway(TransportMode::H2).await));
        let (inbound, mut host) = tun(false);
        let (http, http_addr) = listen().await;
        let (socks, socks_addr) = listen().await;
        let proxies = vec![ProxyInbound::http(http), ProxyInbound::socks5(socks)];
        let task = tokio::task::spawn_local(run(routing, Some(inbound), proxies));

        host.resolve("tun.test.").await;
        let mut tunnel =
            http_request(http_addr, "CONNECT http.test:443 HTTP/1.1\r\n\r\n", 200).await;
        let mut client = TcpStream::connect(socks_addr).await.unwrap();
        client
            .write_all(b"\x05\x01\x00\x05\x01\x00\x03\x0asocks.test\x01\xbb")
            .await
            .unwrap();
        assert_eq!(client.read_u16().await.unwrap(), 0x0500);
        let mut reply = [0; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[..2], [5, 0]);
        assert_eq!(
            *rules.calls.borrow(),
            ["tun.test", "http.test", "socks.test"]
        );

        drop(host.tx);
        task.await.unwrap().unwrap();
        assert_eq!(tunnel.read(&mut reply).await.unwrap(), 0);
        assert_eq!(client.read(&mut reply).await.unwrap(), 0);
    })
    .await;
}

#[tokio::test]
async fn stalled_udp_dial_does_not_block_another_gateway() {
    struct Split {
        slow: OutboundId,
        fast: OutboundId,
    }

    impl Router for Split {
        type Error = Infallible;
        async fn route(&self, host: &str) -> Result<Route, Self::Error> {
            Ok(Route::Via(if host == "slow.test" {
                self.slow
            } else {
                self.fast
            }))
        }
    }

    run_local(async {
        let (slow, silent) = silent_quic_gateway().await;
        let mut outbounds = Outbounds::new();
        let rules = Split {
            slow: outbounds.add(Outbound::Gateway(slow)),
            fast: outbounds.add(Outbound::Gateway(echo_gateway(TransportMode::H2).await)),
        };
        let routing = Routing::new(rules, outbounds);
        let (inbound, mut host) = tun(false);
        let task = tokio::task::spawn_local(run(routing, Some(inbound), []));

        let dns = host.flow.dst;
        host.resolve("slow.test.").await;
        let Flow { src, dst } = host.flow;
        host.tx
            .send(udp_packet(&UdpDatagram {
                src,
                dst,
                payload: vec![1],
            }))
            .await
            .unwrap();
        // Observe the first QUIC flight before using the second gateway.
        silent.recv_from(&mut [0; 1500]).await.unwrap();
        host.flow.dst = dns;
        host.resolve("fast.test.").await;
        let id = host.udp(vec![2]).await;
        assert_eq!(host.udp(vec![3]).await, id);
        drop(host.tx);
        task.await.unwrap().unwrap();
    })
    .await;
}

#[tokio::test]
async fn shutdown_releases_inbounds_and_active_tasks_before_restart() {
    run_local(async {
        let (mut listener, addr) = listen().await;
        for _ in 0..2 {
            let (routing, rules) = routing(Outbound::Direct(Direct {
                resolver: resolver(),
            }));
            let (inbound, host) = tun(false);
            let (socks, socks_addr) = listen().await;
            let proxies = [ProxyInbound::http(listener), ProxyInbound::socks5(socks)];
            let mut peer = TcpStream::connect(socks_addr).await.unwrap();
            let (stop, stopped) = tokio::sync::oneshot::channel();
            let driver = tokio::task::spawn_local(async move {
                // Signal from the host while the proxy is waiting for CONNECT.
                peer.write_all(b"\x05\x01\x00").await.unwrap();
                assert_eq!(peer.read_u16().await.unwrap(), 0x0500);
                stop.send(()).unwrap();
                assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
            });
            run_until_shutdown(routing, Some(inbound), proxies, async {
                stopped.await.unwrap();
                // The host can await per-link DNS cleanup before the TUN disappears.
                tokio::task::yield_now().await;
                assert!(!host.tx.is_closed());
            })
            .await
            .unwrap();

            // No yield or teardown of the host LocalSet between runs.
            assert!(host.tx.is_closed());
            assert_eq!(Rc::strong_count(&rules.calls), 1);
            listener = TcpListener::bind(addr).await.unwrap();
            driver.await.unwrap();
        }
    })
    .await;
}

#[tokio::test]
async fn ready_shutdown_skips_queued_tun_input() {
    let (routing, _) = routing(Outbound::Direct(Direct {
        resolver: resolver(),
    }));
    let (inbound, host) = tun(false);
    let syn = tcp(host.flow, TcpControl::Syn, 100, None, &[]);
    host.tx.try_send(syn).unwrap();
    run_until_shutdown(routing, Some(inbound), [], std::future::ready(()))
        .await
        .unwrap();
    // The device was dropped without sending a SYN-ACK.
    assert!(host.tx.is_closed());
    assert!(host.rx.is_empty());
}

#[tokio::test]
async fn inbound_failure_releases_other_listeners_without_host_local_set() {
    let (routing, _) = routing(Outbound::Direct(Direct {
        resolver: resolver(),
    }));
    let (mut inbound, host) = tun(false);
    inbound.stack.mtu = 0;
    let (listener, addr) = listen().await;
    let client = run_until_shutdown(
        routing,
        Some(inbound),
        [ProxyInbound::http(listener)],
        std::future::pending(),
    );
    let err = timeout(Duration::from_secs(5), client)
        .await
        .expect("client stalled")
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    assert!(host.tx.is_closed());
    TcpListener::bind(addr).await.unwrap();
}

#[tokio::test]
async fn no_inbounds_is_an_error() {
    let policy = || {
        routing(Outbound::Direct(Direct {
            resolver: resolver(),
        }))
        .0
    };
    assert_eq!(
        run(policy(), None, []).await.unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    // An already signalled stop must not hide an invalid configuration.
    assert_eq!(
        run_until_shutdown(policy(), None, [], std::future::ready(()))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
}

#[tokio::test]
async fn tun_tcp_dns_frames_multiple_queries_on_one_stream() {
    run_local(async {
        let (routing, rules) = routing(Outbound::Gateway(echo_gateway(TransportMode::H2).await));
        let (inbound, mut host) = tun(false);
        let _task = tokio::task::spawn_local(run(routing, Some(inbound), []));
        let mut requests = Vec::new();
        for name in ["one.test.", "two.test."] {
            let bytes = query(name, RecordType::A);
            requests.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
            requests.extend(bytes);
        }
        // Each synthetic A response includes a compressed 16-byte answer.
        let response = host.tcp(&requests, requests.len() + 32).await;
        let mut remaining = &response[..];
        for name in ["one.test.", "two.test."] {
            let len = remaining.read_u16().await.unwrap() as usize;
            let answer = Message::from_vec(&remaining[..len]).unwrap();
            assert_eq!(answer.answers[0].name.to_ascii(), name);
            remaining = &remaining[len..];
        }
        assert!(remaining.is_empty());
        assert_eq!(*rules.calls.borrow(), ["one.test", "two.test"]);
    })
    .await;
}

#[tokio::test]
async fn pending_dns_does_not_block_the_batch_or_shutdown() {
    run_local(async {
        let (routing, rules) = routing(Outbound::Direct(Direct {
            resolver: resolver(),
        }));
        let (inbound, mut host) = tun(false);
        let Flow { src, dst } = host.flow;
        let blocked = udp_packet(&UdpDatagram {
            src,
            dst,
            payload: query("pending.test.", RecordType::A),
        });
        host.tx.send(blocked).await.unwrap();
        let task = tokio::task::spawn_local(run(routing, Some(inbound), []));
        let response = host.udp(query("blocked.test.", RecordType::AAAA)).await;
        assert_eq!(
            Message::from_vec(&response).unwrap().metadata.response_code,
            hickory_proto::op::ResponseCode::Refused
        );
        assert!(rules
            .calls
            .borrow()
            .iter()
            .any(|host| host == "pending.test"));
        drop(host.tx);
        task.await.unwrap().unwrap();
        assert!(host.rx.recv().await.is_none());
    })
    .await;
}

#[tokio::test]
async fn chunked_get_preserves_its_request_body() {
    run_local(async {
        let (addr, origin, dst) = direct_http_proxy().await;
        let server = async {
            let mut stream = BufReader::new(origin.accept().await.unwrap().0);
            let headers = http_headers(&mut stream).await;
            assert!(headers.starts_with("GET /?q=1 HTTP/1.1\r\n"));
            assert!(headers.to_lowercase().contains("transfer-encoding: chunked\r\n"));
            let mut body = Vec::new();
            loop {
                let mut len = String::new();
                stream.read_line(&mut len).await.unwrap();
                let len = usize::from_str_radix(len.trim(), 16).unwrap();
                let mut data = vec![0; len];
                stream.read_exact(&mut data).await.unwrap();
                assert_eq!(stream.read_u16().await.unwrap(), 0x0d0a);
                if len == 0 { break; }
                body.extend(data);
            }
            assert_eq!(body, b"hello");
            stream.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await.unwrap();
        };
        let request = format!("GET http://{dst}?q=1 HTTP/1.1\r\nHost: {dst}\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhe\r\n3\r\nllo\r\n0\r\n\r\n");
        tokio::join!(server, http_request(addr, &request, 204));
    }).await;
}

async fn advance_time(duration: Duration) {
    tokio::time::pause();
    tokio::time::advance(duration).await;
    tokio::time::resume();
}

#[tokio::test]
async fn stalled_http_response_returns_gateway_timeout() {
    LocalSet::new()
        .run_until(async {
            let (addr, origin, dst) = direct_http_proxy().await;
            let mut client = BufReader::new(TcpStream::connect(addr).await.unwrap());
            client
                .write_all(format!("GET http://{dst}/ HTTP/1.1\r\nHost: {dst}\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut server = BufReader::new(origin.accept().await.unwrap().0);
            http_headers(&mut server).await;
            advance_time(HANDSHAKE_TIMEOUT + Duration::from_secs(1)).await;
            let headers = timeout(Duration::from_secs(2), http_headers(&mut client))
                .await
                .unwrap();
            assert!(headers.starts_with("HTTP/1.1 504 "), "{headers:?}");
        })
        .await;
}

#[tokio::test]
async fn upload_progress_extends_http_response_deadline() {
    LocalSet::new()
        .run_until(async {
            let (addr, origin, dst) = direct_http_proxy().await;
            let mut client = BufReader::new(TcpStream::connect(addr).await.unwrap());
            let head =
                format!("POST http://{dst}/ HTTP/1.1\r\nHost: {dst}\r\nContent-Length: 3\r\n\r\na");
            client.write_all(head.as_bytes()).await.unwrap();
            let mut server = BufReader::new(origin.accept().await.unwrap().0);
            http_headers(&mut server).await;
            assert_eq!(server.read_u8().await.unwrap(), b'a');
            // The total upload exceeds the deadline, but neither gap does.
            for &byte in b"bc" {
                advance_time(HANDSHAKE_TIMEOUT * 2 / 3).await;
                client.write_u8(byte).await.unwrap();
                assert_eq!(
                    timeout(Duration::from_secs(2), server.read_u8())
                        .await
                        .unwrap()
                        .unwrap(),
                    byte
                );
            }
            server
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
            let headers = timeout(Duration::from_secs(2), http_headers(&mut client))
                .await
                .unwrap();
            assert!(headers.starts_with("HTTP/1.1 204 "), "{headers:?}");
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn timed_out_dns_queries_return_servfail_and_free_slots() {
    LocalSet::new()
        .run_until(async {
            let (routing, rules) = routing(Outbound::Direct(Direct {
                resolver: resolver(),
            }));
            let (inbound, mut host) = tun(false);
            let _task = tokio::task::spawn_local(run(routing, Some(inbound), []));
            let Flow { src, dst } = host.flow;
            let count = 2 * MAX_BATCH;
            let query_packet = udp_packet(&UdpDatagram {
                src,
                dst,
                payload: query("pending.test.", RecordType::A),
            });
            for _ in 0..count {
                host.tx.send(query_packet.clone()).await.unwrap();
            }
            for _ in 0..count {
                let bytes = timeout(Duration::from_secs(15), host.recv_udp())
                    .await
                    .unwrap();
                let response = Message::from_vec(&bytes).unwrap();
                assert_eq!(
                    response.metadata.response_code,
                    hickory_proto::op::ResponseCode::ServFail
                );
                assert_eq!(response.queries[0].name().to_ascii(), "pending.test.");
            }
            let response = timeout(
                Duration::from_secs(1),
                host.udp(query("blocked.test.", RecordType::A)),
            )
            .await
            .unwrap();
            assert_eq!(
                Message::from_vec(&response).unwrap().metadata.response_code,
                hickory_proto::op::ResponseCode::Refused
            );
            assert_eq!(rules.calls.borrow().len(), count + 1);
        })
        .await;
}

#[tokio::test]
async fn fast_dns_burst_drains_completed_queries_in_batches() {
    run_local(async {
        let (routing, rules) = routing(Outbound::Direct(Direct {
            resolver: resolver(),
        }));
        let (inbound, mut host) = tun(false);
        let _task = tokio::task::spawn_local(run(routing, Some(inbound), []));
        let Flow { src, dst } = host.flow;
        let packet = udp_packet(&UdpDatagram {
            src,
            dst,
            payload: query("blocked.test.", RecordType::A),
        });
        let count = 32 * MAX_BATCH;
        let send = async {
            for _ in 0..count {
                host.tx.send(packet.clone()).await.unwrap();
            }
        };
        let receive = async {
            for _ in 0..count {
                host.rx.recv().await.unwrap();
            }
        };
        tokio::join!(send, receive);
        assert_eq!(rules.calls.borrow().len(), count);
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn udp_dns_preserves_tcp_retransmission_across_full_batches() {
    run_local(async {
        let (routing, _) = routing(Outbound::Direct(Direct {
            resolver: resolver(),
        }));
        let (inbound, mut host) = tun(false);
        let _task = tokio::task::spawn_local(run(routing, Some(inbound), []));
        // Leave one more SYN unacknowledged than fits in an output batch.
        let flows = (0..=MAX_BATCH)
            .map(|i| {
                let mut flow = host.flow;
                flow.src.set_port(3000 + i as u16);
                flow
            })
            .collect::<Vec<_>>();
        for &flow in &flows {
            host.tx
                .try_send(tcp(flow, TcpControl::Syn, 100, None, &[]))
                .unwrap();
        }
        for &flow in &flows {
            let packet = host.rx.recv().await.unwrap();
            assert!(segment(&packet, flow).syn());
        }
        // Neither UDP ingress nor its DNS response should clear the TCP timer.
        host.udp(query("blocked.test.", RecordType::A)).await;
        for &flow in &flows {
            let packet = host.rx.recv().await.unwrap();
            assert!(segment(&packet, flow).syn());
        }
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn idle_tcp_dns_stream_closes() {
    LocalSet::new()
        .run_until(async {
            let (routing, _) = routing(Outbound::Direct(Direct {
                resolver: resolver(),
            }));
            let (inbound, mut host) = tun(false);
            let _task = tokio::task::spawn_local(run(routing, Some(inbound), []));
            host.tcp(&[], 0).await;
            let frame = timeout(Duration::from_secs(35), host.rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(segment(&frame, host.flow).fin());
        })
        .await;
}
