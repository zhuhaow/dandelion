use super::*;
pub(crate) use packet::Flow;
use smoltcp::{
    phy::ChecksumCapabilities,
    wire::{IpProtocol, IpRepr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

fn flows() -> [Flow; 2] {
    [
        Flow {
            src: "10.0.0.1:52134".parse().unwrap(),
            dst: "198.18.0.123:443".parse().unwrap(),
        },
        Flow {
            src: "[fd00::1]:52134".parse().unwrap(),
            dst: "[2001:db8::123]:443".parse().unwrap(),
        },
    ]
}

pub(crate) fn tcp(
    flow: Flow,
    control: TcpControl,
    seq: i32,
    ack: Option<TcpSeqNumber>,
    data: &[u8],
) -> Vec<u8> {
    let caps = ChecksumCapabilities::default();
    let (src, dst) = (flow.src.ip().into(), flow.dst.ip().into());
    let tcp = TcpRepr {
        src_port: flow.src.port(),
        dst_port: flow.dst.port(),
        control,
        seq_number: TcpSeqNumber(seq),
        ack_number: ack,
        window_len: 65535,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: None,
        payload: data,
    };
    let ip = IpRepr::new(src, dst, IpProtocol::Tcp, tcp.buffer_len(), 64);
    let mut bytes = vec![0; ip.buffer_len()];
    ip.emit(&mut bytes[..], &caps);
    tcp.emit(
        &mut TcpPacket::new_unchecked(&mut bytes[ip.header_len()..]),
        &src,
        &dst,
        &caps,
    );
    bytes
}

pub(crate) fn segment(bytes: &[u8], flow: Flow) -> TcpPacket<&[u8]> {
    let offset = if flow.src.is_ipv4() { 20 } else { 40 };
    let p = TcpPacket::new_checked(&bytes[offset..]).unwrap();
    assert!(p.verify_checksum(&flow.dst.ip().into(), &flow.src.ip().into()));
    assert_eq!(
        (p.src_port(), p.dst_port()),
        (flow.dst.port(), flow.src.port())
    );
    p
}

struct Driver {
    stack: IpStack,
    output: PacketBatch,
    events: Vec<Event>,
}

impl Driver {
    fn new(config: StackConfig) -> io::Result<Self> {
        Ok(Self {
            stack: IpStack::new(config)?,
            output: PacketBatch::new(MAX_BATCH, config.mtu)?,
            events: Vec::with_capacity(MAX_BATCH),
        })
    }

    fn process_packets(&mut self, packets: &[&[u8]]) -> usize {
        self.stack
            .process_packets(packets, &mut self.output, &mut self.events)
    }

    fn poll(&mut self) -> Option<Duration> {
        self.stack.poll(&mut self.output)
    }

    fn dirty_first_slot(&mut self) {
        assert!(self.output.is_empty());
        self.output
            .push_with(self.output.mtu(), |slot| slot.fill(0xff));
        self.output.clear();
    }

    fn single_packet(&mut self) -> Vec<u8> {
        assert_eq!(self.output.len(), 1);
        let bytes = self.output.iter().next().unwrap().to_vec();
        self.output.clear();
        bytes
    }
}

pub(crate) fn udp_packet(msg: &UdpDatagram) -> Vec<u8> {
    let mut output = PacketBatch::new(1, 1500).unwrap();
    msg.encode(&mut output).unwrap();
    let bytes = output.iter().next().unwrap();
    bytes.to_vec()
}

async fn packet(s: &mut Driver) -> Vec<u8> {
    timeout(Duration::from_secs(2), async {
        loop {
            let delay = s.poll();
            if !s.output.is_empty() {
                return s.single_packet();
            }
            if let Some(delay) = delay {
                tokio::select! {
                    _ = s.stack.wait_for_socket_activity() => {}
                    _ = tokio::time::sleep(delay) => {}
                }
            } else {
                s.stack.wait_for_socket_activity().await;
            }
        }
    })
    .await
    .expect("driver stalled")
}

async fn connect(s: &mut Driver, flow: Flow) -> (TcpStream, TcpSeqNumber) {
    let syn = tcp(flow, TcpControl::Syn, 100, None, &[]);
    assert_eq!(s.process_packets(&[&syn]), 1);
    let reply = packet(s).await;
    let p = segment(&reply, flow);
    assert!(p.syn() && p.ack());
    assert_eq!(p.ack_number(), TcpSeqNumber(101));
    let ack = p.seq_number() + 1;
    let confirm = tcp(flow, TcpControl::None, 101, Some(ack), &[]);
    assert_eq!(s.process_packets(&[&syn, &confirm, &confirm]), 3);
    let Some(Event::Tcp(stream)) = s.events.pop() else {
        panic!("expected completed handshake")
    };
    assert_eq!((stream.src(), stream.dst()), (flow.src, flow.dst));
    assert!(!s.events.iter().any(|e| matches!(e, Event::Tcp(_))));
    (stream, ack)
}

#[tokio::test(start_paused = true)]
async fn udp_skips_poll_but_a_pure_ack_in_the_batch_requires_it() {
    let mut s = Driver::new(StackConfig::default()).unwrap();
    let flow = flows()[0];
    let (_stream, ack) = connect(&mut s, flow).await;
    let udp = udp_packet(&UdpDatagram {
        src: flow.src,
        dst: flow.dst,
        payload: vec![1],
    });
    let ack = tcp(flow, TcpControl::None, 101, Some(ack), &[]);
    for (packets, needs_poll) in [
        (vec![udp.as_slice()], false),
        (vec![ack.as_slice(), udp.as_slice()], true),
    ] {
        s.events.clear();
        let ingress = s
            .stack
            .process_iter(packets.into_iter(), &mut s.output, &mut s.events);
        assert!(matches!(s.events.as_slice(), [Event::Udp(_)]));
        assert_eq!(ingress.needs_poll, needs_poll);
    }
}

#[tokio::test(start_paused = true)]
async fn dual_stack_tcp_reassembly_and_half_close() {
    for flow in flows() {
        let mut s = Driver::new(StackConfig::default()).unwrap();
        let (mut stream, ack) = connect(&mut s, flow).await;
        let first = tcp(flow, TcpControl::None, 101, Some(ack), b"hel");
        let second = tcp(flow, TcpControl::None, 104, Some(ack), b"lo");
        let fin = tcp(flow, TcpControl::Fin, 106, Some(ack), &[]);
        assert_eq!(s.process_packets(&[&second, &first, &fin]), 3);
        let mut data = Vec::new();
        timeout(Duration::from_secs(1), stream.read_to_end(&mut data))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(data, b"hello");
        stream.write_all(b"world").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut response = Vec::new();
        s.poll();
        let mut finished = false;
        for bytes in s.output.iter() {
            let p = segment(bytes, flow);
            assert!(!finished);
            response.extend_from_slice(p.payload());
            finished = p.fin();
        }
        assert!(finished);
        assert_eq!(response, b"world");
    }
}

#[tokio::test(start_paused = true)]
async fn bounded_write_resumes_after_ack_and_reset_wakes_reader() {
    let flow = flows()[0];
    let mut s = Driver::new(StackConfig {
        tcp_buffer_size: 1024,
        ..Default::default()
    })
    .unwrap();
    let (mut stream, ack) = connect(&mut s, flow).await;
    assert_eq!(stream.write(&[0; 2048]).await.unwrap(), 1024);
    let bytes = packet(&mut s).await;
    let n = segment(&bytes, flow).payload().len();
    assert!(n > 0);
    let confirm = tcp(flow, TcpControl::None, 101, Some(ack + n), &[]);
    let (result, _) = tokio::join!(timeout(Duration::from_secs(1), stream.write(b"x")), async {
        tokio::task::yield_now().await;
        s.process_packets(&[&confirm]);
    });
    assert_eq!(result.unwrap().unwrap(), 1);
    let rst = tcp(flow, TcpControl::Rst, 101, Some(ack + n), &[]);
    let (result, _) = tokio::join!(timeout(Duration::from_secs(1), stream.read_u8()), async {
        tokio::task::yield_now().await;
        s.process_packets(&[&rst]);
    });
    assert_eq!(
        result.unwrap().unwrap_err().kind(),
        io::ErrorKind::ConnectionReset
    );
    drop(stream);
    s.poll();
    assert_eq!(s.stack.tcp.socket_count(), 0);
}

#[tokio::test(start_paused = true)]
async fn timers_retransmit_and_reclaim_half_open_connections() {
    let mut s = Driver::new(StackConfig {
        max_tcp_connections: 1,
        ..Default::default()
    })
    .unwrap();
    let syn = tcp(flows()[0], TcpControl::Syn, 100, None, &[]);
    s.process_packets(&[&syn]);
    let first = packet(&mut s).await;
    let retry = packet(&mut s).await;
    assert_eq!(
        segment(&first, flows()[0]).seq_number(),
        segment(&retry, flows()[0]).seq_number()
    );
    tokio::time::advance(Duration::from_secs(16)).await;
    s.poll();
    assert_eq!(s.stack.tcp.socket_count(), 0);
}

#[tokio::test(start_paused = true)]
async fn dropping_stack_wakes_stream() {
    let mut s = Driver::new(StackConfig::default()).unwrap();
    let (mut stream, _) = connect(&mut s, flows()[1]).await;
    let (result, _) = tokio::join!(timeout(Duration::from_secs(1), stream.read_u8()), async {
        tokio::task::yield_now().await;
        drop(s);
    });
    assert_eq!(
        result.unwrap().unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
}

#[test]
fn udp_dual_stack_preserves_datagrams_and_checksums() {
    let mut s = Driver::new(StackConfig::default()).unwrap();
    for Flow { src, dst } in flows() {
        for payload in [vec![], b"datagram".to_vec()] {
            let msg = UdpDatagram { src, dst, payload };
            let mut bytes = udp_packet(&msg);
            s.process_packets(&[&bytes]);
            let Event::Udp(got) = s.events.pop().unwrap() else {
                panic!()
            };
            assert_eq!(msg, got);
            *bytes.last_mut().unwrap() ^= 1;
            s.process_packets(&[&bytes]);
            assert!(s.events.pop().is_none());
            let mut reply = UdpDatagram {
                src: dst,
                dst: src,
                payload: vec![1; 50],
            };
            reply.src.set_port(5555);
            reply.encode(&mut s.output).unwrap();
            let out = s.single_packet();
            let Some(Input::Udp(got)) = packet::parse(&out) else {
                panic!()
            };
            assert_eq!(got, reply);
        }
    }
}

#[test]
fn batch_budget_backpressure_and_mtu() {
    let mut s = Driver::new(StackConfig::default()).unwrap();
    s.output = PacketBatch::new(1, 1500).unwrap();
    assert_eq!(s.process_packets(&[&[] as &[u8]; 100]), MAX_BATCH);
    let Flow { src, dst } = flows()[0];
    let mut msg = UdpDatagram {
        src,
        dst,
        payload: vec![0; 1472],
    };
    let bytes = udp_packet(&msg);
    assert_eq!(s.process_packets(&[bytes.as_slice(); 8]), 8);
    assert_eq!(s.events.len(), 8);
    msg.encode(&mut s.output).unwrap();
    assert_eq!(
        msg.encode(&mut s.output).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(s.process_packets(&[&bytes]), 0);
    assert_eq!(s.single_packet(), bytes);
    assert_eq!(s.process_packets(&[&bytes]), 1);
    msg.payload.push(0);
    assert_eq!(
        msg.encode(&mut s.output).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    msg.dst = flows()[1].dst;
    assert!(msg.encode(&mut s.output).is_err());
}

#[tokio::test(start_paused = true)]
async fn reset_before_accept_and_connection_limit() {
    let mut s = Driver::new(StackConfig {
        max_tcp_connections: 1,
        ..Default::default()
    })
    .unwrap();
    let [flow, other] = flows();
    let syn = tcp(flow, TcpControl::Syn, 100, None, &[]);
    s.process_packets(&[&syn]);
    let ack = segment(&packet(&mut s).await, flow).seq_number() + 1;
    s.process_packets(&[&tcp(other, TcpControl::Syn, 100, None, &[])]);
    assert!(segment(&packet(&mut s).await, other).rst());
    let confirm = tcp(flow, TcpControl::None, 101, Some(ack), &[]);
    let rst = tcp(flow, TcpControl::Rst, 101, Some(ack), &[]);
    s.process_packets(&[&confirm, &rst]);
    assert!(s.events.pop().is_none());
    assert_eq!(s.stack.tcp.socket_count(), 0);
    let _ = connect(&mut s, other).await;
}

#[tokio::test(start_paused = true)]
async fn continuous_udp_does_not_starve_tcp_egress() {
    let mut s = Driver::new(StackConfig::default()).unwrap();
    let [flow, Flow { src, dst }] = flows();
    let (mut stream, _) = connect(&mut s, flow).await;
    stream.write_all(b"queued").await.unwrap();
    let udp = udp_packet(&UdpDatagram {
        src,
        dst,
        payload: vec![7],
    });
    assert_eq!(s.process_packets(&[udp.as_slice(); MAX_BATCH]), MAX_BATCH);
    assert_eq!(s.events.len(), MAX_BATCH);
    assert_eq!(segment(&packet(&mut s).await, flow).payload(), b"queued");
}

#[test]
fn dual_stack_icmp_echo() {
    use smoltcp::wire::{Icmpv4Packet, Icmpv4Repr, Icmpv6Packet, Icmpv6Repr, IpAddress};
    let mut s = Driver::new(StackConfig {
        local_echo: true,
        ..Default::default()
    })
    .unwrap();
    let caps = ChecksumCapabilities::default();
    for Flow { src, dst } in flows() {
        let protocol = if src.is_ipv4() {
            IpProtocol::Icmp
        } else {
            IpProtocol::Icmpv6
        };
        let ip = IpRepr::new(src.ip().into(), dst.ip().into(), protocol, 12, 64);
        let mut bytes = vec![0; ip.buffer_len()];
        ip.emit(&mut bytes[..], &caps);
        let data = &mut bytes[ip.header_len()..];
        let payload = b"ping";
        match (ip.src_addr(), ip.dst_addr()) {
            (IpAddress::Ipv6(a), IpAddress::Ipv6(b)) => {
                Icmpv6Repr::EchoRequest {
                    ident: 1,
                    seq_no: 2,
                    data: payload,
                }
                .emit(&a, &b, &mut Icmpv6Packet::new_unchecked(data), &caps);
            }
            _ => Icmpv4Repr::EchoRequest {
                ident: 1,
                seq_no: 2,
                data: payload,
            }
            .emit(&mut Icmpv4Packet::new_unchecked(data), &caps),
        }
        s.process_packets(&[&bytes]);
        let reply = s.single_packet();
        assert_eq!(reply[ip.header_len()], if src.is_ipv4() { 0 } else { 129 });
        assert_eq!(&reply[ip.header_len() + 8..], payload);
        s.dirty_first_slot();
        s.process_packets(&[&bytes]);
        assert_eq!(s.single_packet(), reply);
    }
}

#[tokio::test(start_paused = true)]
async fn concurrent_flows_reuse_slots_after_local_abort() {
    let mut s = Driver::new(StackConfig::default()).unwrap();
    let limit = s.stack.config.max_tcp_connections;
    for _ in 0..2 {
        let mut streams = Vec::new();
        for index in 0..limit {
            let Flow { mut src, dst } = flows()[index % 2];
            src.set_port(10000 + index as u16);
            let (stream, ack) = connect(&mut s, Flow { src, dst }).await;
            streams.push((stream, ack));
        }
        assert_eq!(s.stack.tcp.socket_count(), limit);
        for (mut stream, ack) in streams.into_iter().rev() {
            let flow = Flow {
                src: stream.src(),
                dst: stream.dst(),
            };
            let data = flow.src.port().to_be_bytes();
            s.process_packets(&[&tcp(flow, TcpControl::None, 101, Some(ack), &data)]);
            assert_eq!(stream.read_u16().await.unwrap(), flow.src.port());
            stream.abort();
            let bytes = packet(&mut s).await;
            assert!(segment(&bytes, flow).rst());
        }
        assert_eq!(s.stack.tcp.socket_count(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn pending_driver_wakes_on_application_write() {
    let mut s = Driver::new(StackConfig::default()).unwrap();
    let flow = flows()[0];
    let (mut stream, _) = connect(&mut s, flow).await;
    let (bytes, ()) = tokio::join!(packet(&mut s), async {
        tokio::task::yield_now().await;
        stream.write_all(b"wake").await.unwrap();
    });
    assert_eq!(segment(&bytes, flow).payload(), b"wake");
}

#[tokio::test(start_paused = true)]
async fn idle_stream_starts_close_timeout_on_drop() {
    let mut s = Driver::new(StackConfig::default()).unwrap();
    let flow = flows()[0];
    let (stream, _) = connect(&mut s, flow).await;
    tokio::time::advance(Duration::from_secs(31)).await;
    drop(stream);
    let fin = packet(&mut s).await;
    let p = segment(&fin, flow);
    assert!(p.fin() && !p.rst());

    // ACK the FIN, but never close the peer's half. FIN-WAIT-2 must expire.
    let ack = tcp(flow, TcpControl::None, 101, Some(p.seq_number() + 1), &[]);
    s.process_packets(&[&ack]);
    assert_eq!(s.poll(), Some(Duration::from_secs(30)));
    tokio::time::advance(Duration::from_secs(30)).await;
    assert!(segment(&packet(&mut s).await, flow).rst());
    assert_eq!(s.stack.tcp.socket_count(), 0);
}

#[tokio::test(start_paused = true)]
async fn tcp_egress_resumes_after_flushing_full_batch() {
    let mut s = Driver::new(StackConfig::default()).unwrap();
    s.output = PacketBatch::new(4, 1500).unwrap();
    let [flow, Flow { src, dst }] = flows();
    let (mut stream, _) = connect(&mut s, flow).await;
    stream.write_all(b"queued").await.unwrap();
    let msg = UdpDatagram {
        src,
        dst,
        payload: vec![1],
    };
    while !s.output.is_full() {
        msg.encode(&mut s.output).unwrap();
    }
    s.poll();
    assert!(s.output.iter().all(|bytes| bytes == udp_packet(&msg)));
    s.output.clear();
    assert_eq!(segment(&packet(&mut s).await, flow).payload(), b"queued");
}

#[tokio::test(start_paused = true)]
async fn closing_flow_can_be_reused_in_same_batch() {
    let mut s = Driver::new(StackConfig {
        max_tcp_connections: 1,
        ..Default::default()
    })
    .unwrap();
    let flow = flows()[0];
    let (stream, ack) = connect(&mut s, flow).await;
    drop(stream);
    let rst = tcp(flow, TcpControl::Rst, 101, Some(ack), &[]);
    let syn = tcp(flow, TcpControl::Syn, 200, None, &[]);
    assert_eq!(s.process_packets(&[&rst, &syn]), 2);
    let bytes = packet(&mut s).await;
    let reply = segment(&bytes, flow);
    assert!(reply.syn() && reply.ack());
    assert_eq!(reply.ack_number(), TcpSeqNumber(201));
}

#[tokio::test(start_paused = true)]
async fn slow_reader_keeps_last_bytes_and_eof_after_time_wait() {
    let mut s = Driver::new(StackConfig::default()).unwrap();
    let flow = flows()[0];
    let (mut stream, ack) = connect(&mut s, flow).await;
    stream.shutdown().await.unwrap();
    assert!(segment(&packet(&mut s).await, flow).fin());
    let fin = tcp(flow, TcpControl::Fin, 101, Some(ack + 1), b"final");
    s.process_packets(&[&fin]);
    let _ack = packet(&mut s).await;
    tokio::time::advance(Duration::from_secs(11)).await;
    s.poll();
    assert_eq!(stream.read_u8().await.unwrap(), b'f');
    let mut data = Vec::new();
    stream.read_to_end(&mut data).await.unwrap();
    assert_eq!(data, b"inal");
}

#[test]
fn udp_zero_checksum_is_ipv4_only_and_reply_must_be_unicast() {
    for Flow { src, dst } in flows() {
        let mut msg = UdpDatagram {
            src,
            dst,
            payload: vec![1],
        };
        let mut bytes = udp_packet(&msg);
        let offset = if src.is_ipv4() { 20 } else { 40 };
        bytes[offset + 6..offset + 8].fill(0);
        assert_eq!(packet::parse(&bytes).is_some(), src.is_ipv4());
        msg.dst = if src.is_ipv4() {
            "224.0.0.1:53"
        } else {
            "[ff02::1]:53"
        }
        .parse()
        .unwrap();
        assert!(msg.encode(&mut PacketBatch::new(1, 1500).unwrap()).is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn one_pass_visits_all_sockets_when_slots_are_available() {
    let mut s = Driver::new(StackConfig {
        max_tcp_connections: 5,
        ..Default::default()
    })
    .unwrap();
    let mut streams = Vec::new();
    for port in 4000..4005 {
        let mut flow = flows()[0];
        flow.src.set_port(port);
        streams.push(connect(&mut s, flow).await.0);
    }
    for stream in &mut streams {
        stream.write_all(&[1; 4096]).await.unwrap();
    }
    s.output = PacketBatch::new(5, 1500).unwrap();
    s.poll();
    assert!(s.output.is_full());
    let mut ports: Vec<_> = s
        .output
        .iter()
        .map(|bytes| TcpPacket::new_checked(&bytes[20..]).unwrap().dst_port())
        .collect();
    ports.sort_unstable();
    assert_eq!(ports, [4000, 4001, 4002, 4003, 4004]);
}

#[tokio::test(start_paused = true)]
async fn cancelled_wait_preserves_notifications_and_queued_events() {
    let mut s = Driver::new(StackConfig::default()).unwrap();
    let [flow, Flow { src, dst }] = flows();
    let (mut stream, _) = connect(&mut s, flow).await;
    let udp = udp_packet(&UdpDatagram {
        src,
        dst,
        payload: vec![1],
    });
    s.process_packets(&[&udp]);
    assert!(!s.events.is_empty());
    // Queued device input does not signal local TCP activity.
    assert!(
        timeout(Duration::from_millis(1), s.stack.wait_for_socket_activity())
            .await
            .is_err()
    );
    stream.write_all(b"data").await.unwrap();
    timeout(Duration::from_millis(1), s.stack.wait_for_socket_activity())
        .await
        .unwrap();
    assert!(matches!(s.events.pop(), Some(Event::Udp(_))));
    assert!(s.events.is_empty());
    assert!(s.events.pop().is_none());
    s.poll();
    assert_eq!(segment(&s.single_packet(), flow).payload(), b"data");
    assert!(s.events.is_empty());
}

#[test]
fn receive_slot_publishes_only_committed_bytes() {
    let mut batch = PacketBatch::new(2, 1500).unwrap();
    batch.push(b"first").unwrap();
    let address = {
        // Simulate a cancelled read into the last slot.
        let mut slot = batch.next_slot().unwrap();
        assert_eq!(slot.buffer().len(), 1500);
        slot.buffer().fill(0xaa);
        slot.buffer().as_ptr()
    };
    for len in [0, 1501] {
        assert_eq!(
            batch.next_slot().unwrap().commit(len).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
    assert!(batch.iter().eq([b"first"]));
    let mut slot = batch.next_slot().unwrap();
    slot.buffer()[..2].copy_from_slice(b"ok");
    slot.commit(2).unwrap();
    assert!(matches!(batch.next_slot(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
    let view: &dyn PacketView = &batch;
    assert_eq!(view.len(), 2);
    assert_eq!(view.packet(1).as_ptr(), address);
    assert_eq!(view.packet(1), b"ok");
}

#[test]
fn batch_reuses_slots_and_hides_stale_bytes() {
    assert!(PacketBatch::new(0, 1500).is_err());
    assert!(PacketBatch::new(1, 1279).is_err());
    assert!(PacketBatch::new(usize::MAX, 1500).is_err());
    let mut batch = PacketBatch::new(2, 1500).unwrap();
    let base = batch.push_with(1500, |first| {
        first.fill(0xaa);
        first.as_ptr()
    });
    batch.push_with(3, |slot| slot.copy_from_slice(b"end"));
    assert!(batch.is_full());
    assert_eq!(batch.iter().len(), 2);
    assert_eq!(batch.iter().last().unwrap(), b"end");
    batch.clear();
    assert!(batch.is_empty());
    assert_eq!(batch.iter().len(), 0);
    batch.push_with(2, |slot| slot.copy_from_slice(b"ok"));
    let packet = batch.iter().next().unwrap();
    assert_eq!(packet.as_ptr(), base);
    assert_eq!(packet, b"ok");
}

#[tokio::test(start_paused = true)]
async fn single_stream_fills_multiple_batches_in_sequence() {
    let flow = flows()[0];
    let mut s = Driver::new(StackConfig::default()).unwrap();
    let (mut stream, mut next) = connect(&mut s, flow).await;
    s.output = PacketBatch::new(2, 1500).unwrap();
    let data: Vec<_> = (0..8192).map(|i| (i % 251) as u8).collect();
    stream.write_all(&data).await.unwrap();
    let mut sent = 0;
    for _ in 0..2 {
        s.poll();
        assert!(s.output.is_full());
        for bytes in s.output.iter() {
            let p = segment(bytes, flow);
            assert_eq!(p.seq_number(), next);
            let len = p.payload().len();
            assert!(len > 0);
            assert_eq!(p.payload(), &data[sent..sent + len]);
            sent += len;
            next += len;
        }
        s.output.clear();
    }
}

#[test]
fn immediate_replies_stop_at_capacity_and_resume_from_suffix() {
    let mut s = Driver::new(StackConfig::default()).unwrap();
    s.output = PacketBatch::new(1, 1500).unwrap();
    let [a, b] = flows();
    let first = tcp(a, TcpControl::None, 10, Some(TcpSeqNumber(2)), &[]);
    let second = tcp(b, TcpControl::None, 12, Some(TcpSeqNumber(3)), &[]);
    let input = [first.as_slice(), second.as_slice()];
    let consumed = s.process_packets(&input);
    assert_eq!(consumed, 1);
    assert!(segment(&s.single_packet(), a).rst());
    assert_eq!(s.process_packets(&input[consumed..]), 1);
    assert!(segment(&s.single_packet(), b).rst());
}

#[tokio::test(start_paused = true)]
async fn dropped_reset_stream_frees_slot_before_poll() {
    let flow = flows()[0];
    for next in flows() {
        let mut s = Driver::new(StackConfig {
            max_tcp_connections: 1,
            ..Default::default()
        })
        .unwrap();
        let (stream, ack) = connect(&mut s, flow).await;
        let rst = tcp(flow, TcpControl::Rst, 101, Some(ack), &[]);
        s.process_packets(&[&rst]);
        assert_eq!(s.stack.tcp.socket_count(), 1);
        drop(stream);
        assert_eq!(s.stack.tcp.socket_count(), 0);
        let _ = connect(&mut s, next).await;
    }
}

#[tokio::test(start_paused = true)]
async fn reset_pending_accept_frees_slot_within_batch() {
    let flow = flows()[0];
    for next in flows() {
        let mut s = Driver::new(StackConfig {
            max_tcp_connections: 1,
            ..Default::default()
        })
        .unwrap();
        let syn = tcp(flow, TcpControl::Syn, 100, None, &[]);
        s.process_packets(&[&syn]);
        let ack = segment(&packet(&mut s).await, flow).seq_number() + 1;
        let confirm = tcp(flow, TcpControl::None, 101, Some(ack), &[]);
        let rst = tcp(flow, TcpControl::Rst, 101, Some(ack), &[]);
        let new_syn = tcp(next, TcpControl::Syn, 200, None, &[]);
        assert_eq!(s.process_packets(&[&confirm, &rst, &new_syn]), 3);
        assert!(s.events.is_empty());
        let bytes = packet(&mut s).await;
        let reply = segment(&bytes, next);
        assert!(reply.syn() && reply.ack());
        assert_eq!(reply.ack_number(), TcpSeqNumber(201));
    }
}

#[test]
fn panicking_encoder_does_not_publish_partial_packet() {
    let mut batch = PacketBatch::new(2, 1500).unwrap();
    batch.push_with(1, |slot| slot[0] = 42);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        batch.push_with(3, |slot| {
            slot[0] = 1;
            panic!("interrupted encoder");
        });
    }));
    assert!(result.is_err());
    assert_eq!(batch.len(), 1);
    batch.push_with(2, |slot| slot.copy_from_slice(b"ok"));
    assert!(batch.iter().eq([&[42][..], b"ok"]));
}

#[test]
fn reused_slots_match_fresh_tcp_and_udp_packets() {
    for flow in flows() {
        let mut s = Driver::new(StackConfig::default()).unwrap();
        let ack = tcp(flow, TcpControl::None, 100, Some(TcpSeqNumber(200)), &[]);
        s.process_packets(&[&ack]);
        let reset = s.single_packet();
        assert!(segment(&reset, flow).rst());
        s.dirty_first_slot();
        s.process_packets(&[&ack]);
        assert_eq!(s.single_packet(), reset);

        let msg = UdpDatagram {
            src: flow.src,
            dst: flow.dst,
            payload: b"hello".to_vec(),
        };
        s.dirty_first_slot();
        msg.encode(&mut s.output).unwrap();
        assert_eq!(s.single_packet(), udp_packet(&msg));
    }
}

#[test]
fn batch_aligns_every_packet_and_excludes_padding() {
    for mtu in [1280, 1499, 1500, 1502, 1503, 65535] {
        let mut batch = PacketBatch::new(7, mtu).unwrap();
        for lengths in [[mtu; 7], [1, 40, 52, 128, mtu - 1, mtu, 64]] {
            for (i, len) in lengths.into_iter().enumerate() {
                assert!(!batch.is_full());
                batch.push_with(len, |packet| {
                    assert_eq!(packet.as_ptr().align_offset(16), 0);
                    packet.fill(i as u8);
                });
            }
            assert!(batch.is_full());
            assert_eq!(batch.iter().len(), 7);
            for (i, packet) in batch.iter().enumerate() {
                assert_eq!(packet.as_ptr().align_offset(16), 0);
                assert_eq!(packet.len(), lengths[i]);
                assert!(packet.iter().all(|&byte| byte == i as u8));
            }
            batch.clear();
        }
    }
}
