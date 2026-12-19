mod udp;

use super::HANDSHAKE_TIMEOUT;
use crate::{
    dns::{DnsServer, Transport, TunDnsHandler},
    fake_ip::FakeIpStore,
    gateway::UdpReply,
    ip_stack::{
        Event, IpStack, PacketBatch, PacketView, StackConfig, TcpStream, UdpDatagram, MAX_BATCH,
    },
    outbound::{Outbound, OutboundId},
    resolver::Resolver,
    routing::{Router, Routing},
};
use dandelion_core::wire::TargetAddr;
use std::{future::pending, io, net::SocketAddr, rc::Rc, sync::Arc, time::Duration};
use tokio::{
    io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt},
    task::JoinSet,
    time::{sleep_until, timeout, Instant},
};
use udp::TunUdp;

const MAX_UDP_DNS_QUERIES: usize = 128;
const DNS_TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Platform boundary. Packets start at the IP header. The host configures
/// addresses, routes and DNS before starting the client.
#[async_trait::async_trait(?Send)]
pub trait TunDevice {
    /// Borrow up to [MAX_BATCH] packets from the device, or an empty view at EOF.
    /// Return as soon as data is available. Keep any excess for the next read.
    /// Cancelling this future must not lose packets or duplicate pending reads.
    async fn read_batch(&mut self) -> io::Result<&dyn PacketView>;

    /// Write every packet in order, preserving packet boundaries.
    async fn write_batch(&mut self, output: &PacketBatch) -> io::Result<()>;
}

pub struct TunInbound {
    device: Box<dyn TunDevice>,
    fake_ip: FakeIpStore<OutboundId>,
    resolver: Rc<Resolver>,
    pub stack: StackConfig,
    pub fake_ttl: u32,
}

impl TunInbound {
    pub fn new(
        device: impl TunDevice + 'static,
        fake_ip: FakeIpStore<OutboundId>,
        resolver: Rc<Resolver>,
    ) -> Self {
        Self {
            device: Box::new(device),
            fake_ip,
            resolver,
            stack: StackConfig::default(),
            fake_ttl: 60,
        }
    }

    pub(crate) async fn run<R: Router + 'static>(
        mut self,
        routing: Rc<Routing<R>>,
    ) -> io::Result<()> {
        let mut stack = IpStack::new(self.stack)?;
        let mut output = PacketBatch::new(MAX_BATCH, self.stack.mtu)?;
        let mut events = Vec::with_capacity(MAX_BATCH);
        let (v4, v6) = self.fake_ip.dns_addresses();
        let fake_ip = Rc::new(self.fake_ip);
        let handler = TunDnsHandler::new(routing.clone(), self.resolver, fake_ip.clone())
            .with_fake_ttl(self.fake_ttl);
        let mut flows = Flows {
            dns: Rc::new(DnsServer::new(handler)),
            dns_addresses: [(v4, 53).into(), (v6, 53).into()],
            fake_ip,
            udp: TunUdp::new(routing.clone()),
            routing,
            tcp: JoinSet::new(),
            udp_dns: JoinSet::new(),
        };
        let mut deadline = None;
        let mut packets_since_yield = 0;
        loop {
            let mut received = 0;
            let mut needs_poll = false;
            tokio::select! {
                result = self.device.read_batch() => {
                    let input = result?;
                    received = input.len();
                    if received == 0 {
                        return Ok(());
                    }
                    if received > MAX_BATCH {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "oversized TUN batch"));
                    }
                    // A packet produces at most one immediate reply. The empty
                    // output batch has space for the entire input batch.
                    let packets = (0..received).map(|i| input.packet(i));
                    let ingress = stack.process_iter(packets, &mut output, &mut events);
                    debug_assert_eq!(ingress.consumed, received);
                    needs_poll = ingress.needs_poll;
                }
                result = flows.udp.recv() => {
                    let (id, reply) = result?;
                    flows.udp_reply(id, reply, &mut output);
                }
                Some(result) = flows.tcp.join_next(), if !flows.tcp.is_empty() => result?,
                Some(result) = flows.udp_dns.join_next(), if !flows.udp_dns.is_empty() => {
                    if let Some(msg) = result? {
                        let _ = msg.encode(&mut output);
                    }
                }
                _ = stack.wait_for_socket_activity() => needs_poll = true,
                _ = wait_deadline(deadline) => needs_poll = true,
            }
            // Drain ready work on every wake, even when the device stays readable.
            flows.drain_ready(&mut output)?;
            for event in events.drain(..) {
                flows.dispatch(event);
            }

            // UDP bypasses smoltcp. Keep the previous deadline and honor it
            // even if a different ready branch won the select.
            if needs_poll || deadline.is_some_and(|at| at <= Instant::now()) {
                if output.is_full() {
                    self.device.write_batch(&output).await?;
                    packets_since_yield += output.len();
                    output.clear();
                }
                let now = Instant::now();
                deadline = stack.poll(&mut output).map(|delay| now + delay);
                if output.is_full() {
                    // Retry promptly, but let reads and UDP replies compete too.
                    deadline = Some(now);
                }
            }
            if !output.is_empty() {
                self.device.write_batch(&output).await?;
            }

            // Ready device I/O may never suspend. Count packets across short
            // reads so UDP workers and DNS tasks can drain their queues.
            packets_since_yield += (received + output.len()).max(1);
            output.clear();
            if packets_since_yield >= MAX_BATCH {
                packets_since_yield = 0;
                tokio::task::yield_now().await;
            }
        }
    }
}

async fn wait_deadline(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) if deadline <= Instant::now() => {}
        Some(deadline) => sleep_until(deadline).await,
        None => pending().await,
    }
}

struct Flows<R> {
    dns: Rc<DnsServer<TunDnsHandler<R>>>,
    dns_addresses: [SocketAddr; 2],
    fake_ip: Rc<FakeIpStore<OutboundId>>,
    routing: Rc<Routing<R>>,
    udp: TunUdp,
    tcp: JoinSet<()>,
    udp_dns: JoinSet<Option<UdpDatagram>>,
}

impl<R: Router + 'static> Flows<R> {
    fn drain_ready(&mut self, output: &mut PacketBatch) -> io::Result<()> {
        for _ in 0..MAX_BATCH {
            let Some(result) = self.tcp.try_join_next() else {
                break;
            };
            result?;
        }
        for _ in 0..MAX_BATCH {
            if output.is_full() {
                break;
            }
            let Some(result) = self.udp_dns.try_join_next() else {
                break;
            };
            if let Some(msg) = result? {
                let _ = msg.encode(output);
            }
        }
        while !output.is_full() {
            let Some((id, reply)) = self.udp.try_recv() else {
                break;
            };
            self.udp_reply(id, reply, output);
        }
        Ok(())
    }

    fn dispatch(&mut self, event: Event) {
        match event {
            Event::Tcp(stream) if self.dns_addresses.contains(&stream.dst()) => {
                let server = self.dns.clone();
                self.tcp.spawn_local(async move {
                    let _ = tcp_dns(stream, &server).await;
                });
            }
            Event::Tcp(stream) => {
                let Some((domain, id)) = self.fake_ip.lookup(stream.dst().ip()) else {
                    return stream.abort();
                };
                self.tcp
                    .spawn_local(tcp_proxy(stream, self.routing.clone(), id, domain));
            }
            Event::Udp(msg) if self.dns_addresses.contains(&msg.dst) => {
                // Bound outstanding UDP DNS work even if the upstream stalls.
                if self.udp_dns.len() >= MAX_UDP_DNS_QUERIES {
                    return;
                }
                let server = self.dns.clone();
                self.udp_dns.spawn_local(async move {
                    let payload = server
                        .handle_request(&msg.payload, Transport::Udp)
                        .await
                        .ok()??;
                    Some(UdpDatagram {
                        src: msg.dst,
                        dst: msg.src,
                        payload,
                    })
                });
            }
            Event::Udp(msg) => {
                if let Some((domain, id)) = self.fake_ip.lookup(msg.dst.ip()) {
                    self.udp.send(id, domain, msg);
                }
            }
        }
    }

    fn udp_reply(&self, id: OutboundId, reply: UdpReply, output: &mut PacketBatch) {
        let TargetAddr::Domain(domain) = reply.addr else {
            return;
        };
        let Some(ip) = self.fake_ip.reply_ip(&domain, &id, reply.local.ip()) else {
            return;
        };
        let src = SocketAddr::new(ip, reply.port);
        // A reply exceeding the device MTU is dropped, just like a full queue.
        let _ = UdpDatagram::encode_payload(src, reply.local, &reply.payload, output);
    }
}

async fn tcp_proxy<R: Router>(
    mut stream: TcpStream,
    routing: Rc<Routing<R>>,
    id: OutboundId,
    domain: Arc<str>,
) {
    // Direct DNS responses contain real addresses and bypass TUN.
    let Some(Outbound::Gateway(gateway)) = routing.outbound(id) else {
        return stream.abort();
    };
    // Keep optimistic open: this timeout covers opening the stream. The
    // relay can send early data while waiting for the gateway's dial result.
    let dial = gateway.open_tcp(TargetAddr::Domain(domain), stream.dst().port());
    let Ok(Ok(mut remote)) = timeout(HANDSHAKE_TIMEOUT, dial).await else {
        return stream.abort();
    };
    if copy_bidirectional(&mut stream, &mut remote).await.is_err() {
        stream.abort();
    }
}

async fn tcp_dns<R: Router>(
    mut stream: TcpStream,
    server: &DnsServer<TunDnsHandler<R>>,
) -> io::Result<()> {
    let mut buffer = Vec::new();
    loop {
        timeout(DNS_TCP_IDLE_TIMEOUT, async {
            let len = stream.read_u16().await?;
            buffer.resize(usize::from(len), 0);
            stream.read_exact(&mut buffer).await
        })
        .await??;
        if let Some(response) = server
            .handle_request(&buffer, Transport::Tcp)
            .await
            .map_err(io::Error::other)?
        {
            let len = u16::try_from(response.len()).map_err(io::Error::other)?;
            timeout(DNS_TCP_IDLE_TIMEOUT, async {
                stream.write_u16(len).await?;
                stream.write_all(&response).await
            })
            .await??;
        }
    }
}
