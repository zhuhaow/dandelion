use crate::{policy::OutboundPolicy, resolver::DnsResolver};
use bytes::Bytes;
use dandelion_core::{
    transport::{UdpReceiver, UdpSendError, UdpSender},
    wire::{TargetAddr, UdpMessage, MAX_UDP_PAYLOAD_LEN},
};
use lru::LruCache;
use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, Type};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    num::NonZeroUsize,
    ops::ControlFlow,
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::mpsc,
    task::{AbortHandle, JoinSet},
    time::Instant,
};
use tracing::Instrument;

const CLIENT_REPLY_CHANNEL_CAPACITY: usize = 256;
const MAX_PENDING_DNS_DOMAINS: usize = 64;
const MAX_PENDING_PACKETS_PER_DOMAIN: usize = 16;
const MAX_FORWARD_DOMAINS_PER_SESSION: usize = 32;
const MAX_REVERSE_ADDRS_PER_SESSION: usize = 64;

/// Configuration parameters for [`run_udp_proxy`].
#[derive(Debug, Clone, Copy)]
pub struct UdpProxyConfig {
    /// Maximum concurrent active NAT sessions kept per client proxy connection.
    pub max_sessions_per_conn: usize,
    /// Idle timeout after which an inactive UDP NAT session closes.
    pub idle_timeout: Duration,
    /// Maximum time allowed for a single asynchronous UDP domain resolution.
    pub dns_timeout: Duration,
}

impl Default for UdpProxyConfig {
    fn default() -> Self {
        Self {
            max_sessions_per_conn: 256,
            idle_timeout: Duration::from_secs(120),
            dns_timeout: Duration::from_secs(5),
        }
    }
}

#[derive(Debug)]
struct DualStackUdpSocket {
    inner: UdpSocket,
    dual_stack: bool,
}

impl DualStackUdpSocket {
    fn bind() -> io::Result<Self> {
        if let Ok(sock) = Self::try_bind_dual_stack() {
            return Ok(sock);
        }
        let std_sock = std::net::UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))?;
        std_sock.set_nonblocking(true)?;
        let inner = UdpSocket::from_std(std_sock)?;
        Ok(Self {
            inner,
            dual_stack: false,
        })
    }

    fn try_bind_dual_stack() -> io::Result<Self> {
        let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        sock.set_only_v6(false)?;
        sock.set_nonblocking(true)?;
        let bind_addr = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0));
        sock.bind(&bind_addr.into())?;
        let std_sock: std::net::UdpSocket = sock.into();
        let inner = UdpSocket::from_std(std_sock)?;
        Ok(Self {
            inner,
            dual_stack: true,
        })
    }

    fn try_send_to(&self, payload: &[u8], target: SocketAddr) -> io::Result<usize> {
        let wire_target = match target {
            SocketAddr::V4(v4) if self.dual_stack => {
                SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
            }
            SocketAddr::V6(_) if !self.dual_stack => {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "IPv6 unsupported on IPv4-only UDP socket",
                ));
            }
            other => other,
        };
        // Bypass Tokio's `UdpSocket::try_send_to`, which checks cached `WRITABLE` readiness
        // (initially unset on newly bound sockets) and can return spurious `WouldBlock` without
        // calling `sendto`. `self.inner` is non-blocking, so calling `SockRef::send_to` directly
        // gives true non-blocking tail-drop semantics without blocking the proxy loop.
        let sock = SockRef::from(&self.inner);
        let addr = SockAddr::from(wire_target);
        loop {
            match sock.send_to(payload, &addr) {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                res => return res,
            }
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let (n, peer) = self.inner.recv_from(buf).await?;
        Ok((n, normalize_peer_addr(peer)))
    }
}

fn normalize_peer_addr(peer: SocketAddr) -> SocketAddr {
    match canonicalize_ip(peer.ip()) {
        IpAddr::V4(v4) => SocketAddr::V4(SocketAddrV4::new(v4, peer.port())),
        IpAddr::V6(_) => peer,
    }
}

fn direct_ip(addr: &TargetAddr) -> Option<IpAddr> {
    match addr {
        TargetAddr::Ipv4(ip) => Some(IpAddr::V4(*ip)),
        TargetAddr::Ipv6(ip) => Some(IpAddr::V6(*ip)),
        TargetAddr::Domain(domain) => domain.parse::<IpAddr>().ok(),
    }
}

fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

fn ip_to_target_addr(ip: IpAddr) -> TargetAddr {
    match ip {
        IpAddr::V4(v4) => TargetAddr::Ipv4(v4),
        IpAddr::V6(v6) => TargetAddr::Ipv6(v6),
    }
}

fn send_on_socket(
    socket: &DualStackUdpSocket,
    session_id: u32,
    target: SocketAddr,
    payload: &[u8],
) -> io::Result<()> {
    match socket.try_send_to(payload, target) {
        Ok(_) => Ok(()),
        Err(err) => {
            tracing::debug!(session_id, %target, "outbound UDP send_to error: {}", err);
            Err(err)
        }
    }
}

fn send_first_reachable_on_socket(
    socket: &DualStackUdpSocket,
    session_id: u32,
    allowed_ips: &[IpAddr],
    port: u16,
    payload: &[u8],
) -> Option<IpAddr> {
    for &ip in allowed_ips {
        let canonical = canonicalize_ip(ip);
        let target = SocketAddr::new(canonical, port);
        match send_on_socket(socket, session_id, target, payload) {
            Ok(()) => return Some(canonical),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => return None,
            Err(_) => continue,
        }
    }
    None
}

fn is_transient_udp_recv_error(err: &io::Error) -> bool {
    let common = matches!(
        err.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::Interrupted
    );
    #[cfg(windows)]
    {
        // WSAEMSGSIZE (10040): peer sent a datagram larger than our receive buffer.
        common || err.raw_os_error() == Some(10040)
    }
    #[cfg(not(windows))]
    {
        common
    }
}

async fn join_next_ok<T: 'static>(tasks: &mut JoinSet<T>) -> Option<T> {
    while let Some(res) = tasks.join_next().await {
        if let Ok(val) = res {
            return Some(val);
        }
    }
    None
}

// ============================================================================
// Inner Layer: Pure-IP Full-Cone UDP NAT
// ============================================================================

struct NatReply {
    session_id: u32,
    peer: SocketAddr,
    payload: Bytes,
}

#[derive(Clone)]
struct NatReplyTx(mpsc::Sender<NatReply>);

impl NatReplyTx {
    /// Enqueues an inbound NAT reply without blocking (tail-drops when full).
    /// Returns [`ControlFlow::Break`] once the proxy event loop has shut down.
    fn try_send(&self, reply: NatReply) -> ControlFlow<()> {
        match self.0.try_send(reply) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => ControlFlow::Continue(()),
            Err(mpsc::error::TrySendError::Closed(_)) => ControlFlow::Break(()),
        }
    }
}

struct NatReplyRx(mpsc::Receiver<NatReply>);

impl NatReplyRx {
    async fn recv(&mut self) -> Option<NatReply> {
        self.0.recv().await
    }
}

fn nat_reply_channel(capacity: usize) -> (NatReplyTx, NatReplyRx) {
    let (tx, rx) = mpsc::channel(capacity);
    (NatReplyTx(tx), NatReplyRx(rx))
}

struct NatSession {
    socket: Arc<DualStackUdpSocket>,
    last_active: Instant,
    abort: AbortHandle,
}

impl Drop for NatSession {
    fn drop(&mut self) {
        self.abort.abort();
    }
}

async fn run_nat_reader(
    session_id: u32,
    socket: Arc<DualStackUdpSocket>,
    policy: OutboundPolicy,
    reply_tx: NatReplyTx,
) {
    let mut recv_buf = [0u8; MAX_UDP_PAYLOAD_LEN + 1];
    loop {
        match socket.recv_from(&mut recv_buf).await {
            Ok((n, peer)) => {
                if n > MAX_UDP_PAYLOAD_LEN {
                    tracing::debug!(
                        session_id,
                        len = n,
                        "dropping oversized inbound UDP datagram"
                    );
                    continue;
                }
                if !policy.is_ip_allowed(peer.ip()) {
                    continue;
                }
                let reply = NatReply {
                    session_id,
                    peer,
                    payload: Bytes::copy_from_slice(&recv_buf[..n]),
                };
                if reply_tx.try_send(reply).is_break() {
                    break;
                }
            }
            Err(err) if is_transient_udp_recv_error(&err) => continue,
            Err(err) => {
                tracing::debug!(session_id, "UDP socket recv error: {}", err);
                break;
            }
        }
    }
}

struct IpNatTable {
    policy: OutboundPolicy,
    idle_timeout: Duration,
    reply_tx: NatReplyTx,
    sessions: LruCache<u32, NatSession>,
}

impl IpNatTable {
    fn new(policy: OutboundPolicy, config: UdpProxyConfig, reply_tx: NatReplyTx) -> Self {
        let cap = NonZeroUsize::new(config.max_sessions_per_conn.max(1)).unwrap();
        Self {
            policy,
            idle_timeout: config.idle_timeout,
            reply_tx,
            sessions: LruCache::new(cap),
        }
    }

    fn insert_session(&mut self, session_id: u32, socket: Arc<DualStackUdpSocket>) -> Option<u32> {
        let abort = tokio::spawn(
            run_nat_reader(
                session_id,
                socket.clone(),
                self.policy,
                self.reply_tx.clone(),
            )
            .instrument(tracing::Span::current()),
        )
        .abort_handle();
        let session = NatSession {
            socket,
            last_active: Instant::now(),
            abort,
        };
        self.sessions
            .push(session_id, session)
            .and_then(|(evicted_id, _)| (evicted_id != session_id).then_some(evicted_id))
    }

    /// Sends using an existing live session or binds a fresh session on successful send.
    /// Returns `(result, removed_session_id)` where `removed_session_id` identifies any dead or
    /// LRU-evicted session removed from the table.
    fn send_with<T>(
        &mut self,
        session_id: u32,
        try_send: impl FnOnce(&DualStackUdpSocket) -> Option<T>,
    ) -> (Option<T>, Option<u32>) {
        let mut removed = None;
        if let Some(session) = self.sessions.peek(&session_id) {
            if !session.abort.is_finished() {
                let res = try_send(&session.socket);
                if res.is_some() {
                    if let Some(s) = self.sessions.get_mut(&session_id) {
                        s.last_active = Instant::now();
                    }
                }
                return (res, None);
            }
            self.sessions.pop(&session_id);
            removed = Some(session_id);
        }

        let socket = match DualStackUdpSocket::bind() {
            Ok(sock) => Arc::new(sock),
            Err(err) => {
                tracing::debug!(session_id, "failed to bind outbound UDP socket: {}", err);
                return (None, removed);
            }
        };

        let Some(sent) = try_send(&socket) else {
            return (None, removed);
        };
        let evicted = self.insert_session(session_id, socket);
        debug_assert!(removed.is_none() || evicted.is_none());
        (Some(sent), removed.or(evicted))
    }

    fn send(&mut self, session_id: u32, target: SocketAddr, payload: &[u8]) -> (bool, Option<u32>) {
        let (sent, removed) = self.send_with(session_id, |sock| {
            send_on_socket(sock, session_id, target, payload).ok()
        });
        (sent.is_some(), removed)
    }

    fn send_first_reachable(
        &mut self,
        session_id: u32,
        allowed_ips: &[IpAddr],
        port: u16,
        payload: &[u8],
    ) -> (Option<IpAddr>, Option<u32>) {
        self.send_with(session_id, |sock| {
            send_first_reachable_on_socket(sock, session_id, allowed_ips, port, payload)
        })
    }

    fn touch_on_reply(&mut self, session_id: u32) -> bool {
        let Some(session) = self.sessions.get_mut(&session_id) else {
            return false;
        };
        session.last_active = Instant::now();
        true
    }

    fn next_expiry(&self) -> Option<Instant> {
        self.sessions
            .peek_lru()
            .and_then(|(_, s)| s.last_active.checked_add(self.idle_timeout))
    }

    fn evict_expired(&mut self, mut on_evict: impl FnMut(u32)) {
        let now = Instant::now();
        while let Some((_, session)) = self.sessions.peek_lru() {
            let expired = session
                .last_active
                .checked_add(self.idle_timeout)
                .is_some_and(|deadline| now >= deadline);
            if !expired {
                break;
            }
            if let Some((session_id, _)) = self.sessions.pop_lru() {
                on_evict(session_id);
            }
        }
    }
}

// ============================================================================
// Outer Layer: Domain Resolution & Reverse-Mapping Adapter
// ============================================================================

struct SessionDomains {
    forward: LruCache<Arc<str>, IpAddr>,
    reverse: LruCache<SocketAddr, Arc<str>>,
}

impl SessionDomains {
    fn new() -> Self {
        Self {
            forward: LruCache::new(NonZeroUsize::new(MAX_FORWARD_DOMAINS_PER_SESSION).unwrap()),
            reverse: LruCache::new(NonZeroUsize::new(MAX_REVERSE_ADDRS_PER_SESSION).unwrap()),
        }
    }

    // A shared UDP socket only identifies the peer by IP and port. If
    // multiple domains resolve to that peer, the last successful send wins,
    // including for replies to earlier datagrams that arrive later.
    fn record_reverse(&mut self, target: SocketAddr, domain: &Arc<str>) {
        if let Some(existing) = self.reverse.get(&target) {
            if existing.as_ref() == domain.as_ref() {
                return;
            }
        }
        self.reverse.put(target, domain.clone());
    }
}

struct PendingPacket {
    session_id: u32,
    port: u16,
    payload: Bytes,
}

struct DnsResolution {
    domain: Arc<str>,
    allowed_ips: Option<Vec<IpAddr>>,
}

async fn resolve_domain_ips(
    domain: Arc<str>,
    policy: OutboundPolicy,
    resolver: Arc<dyn DnsResolver>,
    dns_timeout: Duration,
) -> DnsResolution {
    let resolved = tokio::time::timeout(dns_timeout, resolver.resolve(&domain)).await;
    let ips = match resolved {
        Ok(Ok(ips)) => ips,
        Ok(Err(err)) => {
            tracing::debug!(%domain, "UDP DNS lookup failed: {}", err);
            return DnsResolution {
                domain,
                allowed_ips: None,
            };
        }
        Err(_) => {
            tracing::debug!(%domain, "UDP DNS lookup timed out");
            return DnsResolution {
                domain,
                allowed_ips: None,
            };
        }
    };

    let allowed: Vec<IpAddr> = ips
        .into_iter()
        .filter(|&ip| policy.is_ip_allowed(ip))
        .collect();
    DnsResolution {
        domain,
        allowed_ips: (!allowed.is_empty()).then_some(allowed),
    }
}

struct UdpDomainProxy {
    policy: OutboundPolicy,
    resolver: Arc<dyn DnsResolver>,
    dns_timeout: Duration,
    nat: IpNatTable,
    session_domains: HashMap<u32, SessionDomains>,
    pending_dns: HashMap<Arc<str>, Vec<PendingPacket>>,
    dns_tasks: JoinSet<DnsResolution>,
}

impl UdpDomainProxy {
    fn new(
        policy: OutboundPolicy,
        resolver: Arc<dyn DnsResolver>,
        config: UdpProxyConfig,
        reply_tx: NatReplyTx,
    ) -> Self {
        let nat = IpNatTable::new(policy, config, reply_tx);
        Self {
            policy,
            resolver,
            dns_timeout: config.dns_timeout,
            nat,
            session_domains: HashMap::new(),
            pending_dns: HashMap::new(),
            dns_tasks: JoinSet::new(),
        }
    }

    fn cleanup_removed(&mut self, removed: Option<u32>) {
        if let Some(id) = removed {
            self.session_domains.remove(&id);
        }
    }

    fn record_mapping(
        &mut self,
        session_id: u32,
        target: SocketAddr,
        domain: Arc<str>,
        pin_forward: bool,
    ) {
        let domains = self
            .session_domains
            .entry(session_id)
            .or_insert_with(SessionDomains::new);
        if pin_forward {
            domains.forward.put(domain.clone(), target.ip());
        }
        domains.record_reverse(target, &domain);
    }

    fn handle_client_msg(&mut self, msg: UdpMessage) {
        if msg.port == 0 || msg.payload.len() > MAX_UDP_PAYLOAD_LEN {
            return;
        }

        if let Some(ip) = direct_ip(&msg.addr) {
            if !self.policy.is_ip_allowed(ip) {
                return;
            }
            let target = SocketAddr::new(canonicalize_ip(ip), msg.port);
            let (sent, removed) = self.nat.send(msg.session_id, target, &msg.payload);
            self.cleanup_removed(removed);
            if sent {
                match msg.addr {
                    TargetAddr::Domain(lit) => {
                        self.record_mapping(msg.session_id, target, lit, false);
                    }
                    TargetAddr::Ipv4(_) | TargetAddr::Ipv6(_) => {
                        if let Some(domains) = self.session_domains.get_mut(&msg.session_id) {
                            domains.reverse.pop(&target);
                        }
                    }
                }
            }
            return;
        }

        let TargetAddr::Domain(domain) = msg.addr else {
            unreachable!();
        };

        let cached = self.session_domains.get_mut(&msg.session_id).and_then(|d| {
            d.forward
                .get_key_value(domain.as_ref())
                .map(|(k, &ip)| (k.clone(), ip))
        });
        if let Some((domain_arc, ip)) = cached {
            let target = SocketAddr::new(ip, msg.port);
            let (sent, removed) = self.nat.send(msg.session_id, target, &msg.payload);
            self.cleanup_removed(removed);
            if sent {
                let respawned = removed == Some(msg.session_id);
                self.record_mapping(msg.session_id, target, domain_arc, respawned);
            }
            return;
        }

        if let Some(queue) = self.pending_dns.get_mut(&domain) {
            if queue.len() < MAX_PENDING_PACKETS_PER_DOMAIN {
                queue.push(PendingPacket {
                    session_id: msg.session_id,
                    port: msg.port,
                    payload: msg.payload,
                });
            }
            return;
        }

        if self.pending_dns.len() >= MAX_PENDING_DNS_DOMAINS {
            tracing::debug!(%domain, "dropping UDP packet: too many pending DNS lookups");
            return;
        }

        self.pending_dns.insert(
            domain.clone(),
            vec![PendingPacket {
                session_id: msg.session_id,
                port: msg.port,
                payload: msg.payload,
            }],
        );
        self.dns_tasks.spawn(
            resolve_domain_ips(domain, self.policy, self.resolver.clone(), self.dns_timeout)
                .instrument(tracing::Span::current()),
        );
    }

    fn handle_dns_done(&mut self, res: DnsResolution) {
        let Some(packets) = self.pending_dns.remove(&res.domain) else {
            return;
        };
        let Some(allowed_ips) = res.allowed_ips else {
            return;
        };

        for pkt in packets {
            let cached_ip = self
                .session_domains
                .get_mut(&pkt.session_id)
                .and_then(|d| d.forward.get(&res.domain).copied());

            let (chosen_ip, removed) = if let Some(ip) = cached_ip {
                let target = SocketAddr::new(ip, pkt.port);
                let (sent, removed) = self.nat.send(pkt.session_id, target, &pkt.payload);
                (sent.then_some(ip), removed)
            } else {
                self.nat
                    .send_first_reachable(pkt.session_id, &allowed_ips, pkt.port, &pkt.payload)
            };

            self.cleanup_removed(removed);

            if let Some(ip) = chosen_ip {
                self.record_mapping(
                    pkt.session_id,
                    SocketAddr::new(ip, pkt.port),
                    res.domain.clone(),
                    cached_ip.is_none() || removed == Some(pkt.session_id),
                );
            }
        }
    }

    fn handle_nat_reply(&mut self, reply: NatReply) -> Option<UdpMessage> {
        if !self.nat.touch_on_reply(reply.session_id) {
            return None;
        }
        let addr = self
            .session_domains
            .get_mut(&reply.session_id)
            .and_then(|d| d.reverse.get(&reply.peer))
            .cloned()
            .map(TargetAddr::Domain)
            .unwrap_or_else(|| ip_to_target_addr(reply.peer.ip()));

        Some(UdpMessage::new(
            reply.session_id,
            addr,
            reply.peer.port(),
            reply.payload,
        ))
    }

    fn next_idle_expiry(&self) -> Option<Instant> {
        self.nat.next_expiry()
    }

    fn evict_expired(&mut self) {
        let domains = &mut self.session_domains;
        self.nat.evict_expired(|session_id| {
            domains.remove(&session_id);
        });
    }
}

/// Runs the per-connection Full-Cone L4 UDP proxy until the client channel closes.
pub async fn run_udp_proxy(
    mut tx: UdpSender,
    mut rx: UdpReceiver,
    policy: OutboundPolicy,
    resolver: Arc<dyn DnsResolver>,
    config: UdpProxyConfig,
) {
    let (reply_tx, mut reply_rx) = nat_reply_channel(CLIENT_REPLY_CHANNEL_CAPACITY);
    let mut proxy = UdpDomainProxy::new(policy, resolver, config, reply_tx);
    let idle_sleep = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(idle_sleep);
    let mut armed_expiry = None;

    loop {
        let next_expiry = proxy.next_idle_expiry();
        if next_expiry != armed_expiry {
            if let Some(deadline) = next_expiry {
                idle_sleep.as_mut().reset(deadline);
            }
            armed_expiry = next_expiry;
        }

        tokio::select! {
            inbound_msg = rx.recv() => match inbound_msg {
                Some(msg) => proxy.handle_client_msg(msg),
                None => break,
            },
            ret = reply_rx.recv() => match ret {
                Some(reply) => {
                    let Some(msg) = proxy.handle_nat_reply(reply) else {
                        continue;
                    };
                    let session_id = msg.session_id;
                    let port = msg.port;
                    match tx.try_send(msg) {
                        Ok(()) | Err(UdpSendError::Full) => {}
                        Err(err @ (UdpSendError::TooLarge | UdpSendError::InvalidMessage)) => {
                            tracing::debug!(
                                session_id,
                                port,
                                "dropped inbound UDP packet: {}",
                                err
                            );
                        }
                        Err(UdpSendError::Closed) => break,
                    }
                }
                None => break,
            },
            Some(res) = join_next_ok(&mut proxy.dns_tasks), if !proxy.dns_tasks.is_empty() => {
                proxy.handle_dns_done(res);
            },
            () = &mut idle_sleep, if armed_expiry.is_some() => {
                armed_expiry = None;
                proxy.evict_expired();
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolver::{ResolveError, ResolveFuture};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingResolver {
        records: HashMap<String, Vec<IpAddr>>,
        calls: Arc<AtomicUsize>,
        delay: Duration,
    }

    impl DnsResolver for CountingResolver {
        fn resolve<'a>(&'a self, host: &'a str) -> ResolveFuture<'a> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let ips = self.records.get(host).cloned();
            let delay = self.delay;
            Box::pin(async move {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                ips.ok_or_else(|| ResolveError::Lookup {
                    host: host.to_owned(),
                    reason: "nxdomain".to_owned(),
                })
            })
        }
    }

    async fn spawn_echo_observer() -> (SocketAddr, mpsc::UnboundedReceiver<SocketAddr>) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let (peer_tx, peer_rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut buf = [0u8; MAX_UDP_PAYLOAD_LEN + 256];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let _ = peer_tx.send(peer);
                let _ = sock.send_to(&buf[..n], peer).await;
            }
        });
        (addr, peer_rx)
    }

    struct Harness {
        proxy: UdpDomainProxy,
        reply_rx: NatReplyRx,
    }

    impl Harness {
        fn new(
            policy: OutboundPolicy,
            resolver: Arc<dyn DnsResolver>,
            config: UdpProxyConfig,
        ) -> Self {
            let (reply_tx, reply_rx) = nat_reply_channel(CLIENT_REPLY_CHANNEL_CAPACITY);
            let proxy = UdpDomainProxy::new(policy, resolver, config, reply_tx);
            Self { proxy, reply_rx }
        }

        async fn step(&mut self) -> Option<UdpMessage> {
            let expiry = self.proxy.next_idle_expiry();
            tokio::select! {
                ret = self.reply_rx.recv() => {
                    let reply = ret.expect("reply channel closed unexpectedly");
                    self.proxy.handle_nat_reply(reply)
                }
                Some(res) = join_next_ok(&mut self.proxy.dns_tasks), if !self.proxy.dns_tasks.is_empty() => {
                    self.proxy.handle_dns_done(res);
                    None
                }
                () = tokio::time::sleep_until(expiry.unwrap_or_else(Instant::now)), if expiry.is_some() => {
                    self.proxy.evict_expired();
                    None
                }
            }
        }

        async fn recv_inbound(&mut self) -> UdpMessage {
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if let Some(msg) = self.step().await {
                        return msg;
                    }
                }
            })
            .await
            .expect("timed out waiting for inbound UDP message")
        }

        async fn wait_dns_drained(&mut self) {
            tokio::time::timeout(Duration::from_secs(2), async {
                while !self.proxy.dns_tasks.is_empty() {
                    let _ = self.step().await;
                }
            })
            .await
            .expect("timed out waiting for pending DNS lookup");
        }

        async fn wait_session_reaped(&mut self, session_id: u32) {
            tokio::time::timeout(Duration::from_secs(2), async {
                while self.proxy.nat.sessions.peek(&session_id).is_some() {
                    let _ = self.step().await;
                }
            })
            .await
            .expect("timed out waiting for session to exit and reap");
        }
    }

    #[test]
    fn normalize_peer_addr_unwraps_ipv4_mapped() {
        let mapped = SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::new(8, 8, 8, 8).to_ipv6_mapped(),
            53,
            0,
            0,
        ));
        assert_eq!(
            normalize_peer_addr(mapped),
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53))
        );

        let v6 = SocketAddr::V6("[2001:4860:4860::8888]:53".parse().unwrap());
        assert_eq!(normalize_peer_addr(v6), v6);
    }

    #[tokio::test]
    async fn full_cone_nat_reuses_external_port_across_destinations() {
        let (echo1, mut peer1_rx) = spawn_echo_observer().await;
        let (echo2, mut peer2_rx) = spawn_echo_observer().await;
        let resolver = Arc::new(CountingResolver {
            records: HashMap::new(),
            calls: Arc::new(AtomicUsize::new(0)),
            delay: Duration::ZERO,
        });
        let mut h = Harness::new(
            OutboundPolicy::AllowAll,
            resolver,
            UdpProxyConfig::default(),
        );

        h.proxy.handle_client_msg(UdpMessage::new(
            7,
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            echo1.port(),
            Bytes::from_static(b"one"),
        ));
        h.proxy.handle_client_msg(UdpMessage::new(
            7,
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            echo2.port(),
            Bytes::from_static(b"two"),
        ));

        let p1 = tokio::time::timeout(Duration::from_secs(2), peer1_rx.recv())
            .await
            .expect("timed out waiting for peer1 datagram")
            .unwrap();
        let p2 = tokio::time::timeout(Duration::from_secs(2), peer2_rx.recv())
            .await
            .expect("timed out waiting for peer2 datagram")
            .unwrap();
        assert_eq!(p1.port(), p2.port());
        assert_eq!(h.proxy.nat.sessions.len(), 1);
        assert!(h.proxy.session_domains.is_empty());

        let r1 = h.recv_inbound().await;
        let r2 = h.recv_inbound().await;
        let mut pairs = [(r1.port, r1.payload), (r2.port, r2.payload)];
        pairs.sort_by_key(|(port, _)| *port);
        let mut expected = [
            (echo1.port(), Bytes::from_static(b"one")),
            (echo2.port(), Bytes::from_static(b"two")),
        ];
        expected.sort_by_key(|(port, _)| *port);
        assert_eq!(pairs, expected);
    }

    #[tokio::test]
    async fn domain_dns_buffers_pending_pins_session_and_reverse_maps() {
        let (echo, _peers) = spawn_echo_observer().await;
        let calls = Arc::new(AtomicUsize::new(0));
        let resolver = Arc::new(CountingResolver {
            records: [("dns.test".to_owned(), vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])]
                .into_iter()
                .collect(),
            calls: calls.clone(),
            delay: Duration::from_millis(15),
        });
        let mut h = Harness::new(
            OutboundPolicy::AllowAll,
            resolver,
            UdpProxyConfig::default(),
        );

        let domain: Arc<str> = "dns.test".into();
        for payload in [b"a".as_slice(), b"b", b"c"] {
            h.proxy.handle_client_msg(UdpMessage::new(
                9,
                TargetAddr::Domain(domain.clone()),
                echo.port(),
                Bytes::copy_from_slice(payload),
            ));
        }

        let mut replies = Vec::new();
        for _ in 0..3 {
            replies.push(h.recv_inbound().await);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        for reply in &replies {
            assert_eq!(reply.session_id, 9);
            assert!(matches!(&reply.addr, TargetAddr::Domain(name) if Arc::ptr_eq(name, &domain)));
            assert_eq!(reply.port, echo.port());
        }

        // Subsequent send hits pinned session IP without invoking resolver again.
        h.proxy.handle_client_msg(UdpMessage::new(
            9,
            TargetAddr::Domain("dns.test".into()),
            echo.port(),
            Bytes::from_static(b"pinned"),
        ));
        let pinned_reply = h.recv_inbound().await;
        assert_eq!(pinned_reply.payload, Bytes::from_static(b"pinned"));
        assert_eq!(pinned_reply.addr, TargetAddr::Domain("dns.test".into()));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn same_udp_peer_uses_last_domain_even_for_a_delayed_reply() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = peer.local_addr().unwrap().port();
        let resolver = Arc::new(CountingResolver {
            records: ["a.test", "b.test"]
                .into_iter()
                .map(|name| (name.to_owned(), vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]))
                .collect(),
            calls: Arc::new(AtomicUsize::new(0)),
            delay: Duration::ZERO,
        });
        let mut h = Harness::new(
            OutboundPolicy::AllowAll,
            resolver,
            UdpProxyConfig::default(),
        );
        let mut source = None;
        for name in ["a.test", "b.test"] {
            h.proxy.handle_client_msg(UdpMessage::new(
                5,
                TargetAddr::Domain(name.into()),
                port,
                Bytes::from_static(name.as_bytes()),
            ));
            h.wait_dns_drained().await;
            let mut buf = [0; 16];
            let (n, addr) = tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], name.as_bytes());
            assert_eq!(*source.get_or_insert(addr), addr);
        }
        peer.send_to(b"reply to a", source.unwrap()).await.unwrap();
        let reply = h.recv_inbound().await;
        assert_eq!(reply.addr, TargetAddr::Domain("b.test".into()));
        assert_eq!(reply.port, port);
        assert_eq!(&reply.payload[..], b"reply to a");
    }

    #[tokio::test]
    async fn same_session_mixes_multiple_domains_and_direct_ip_without_corrupting_replies() {
        let (echo1, _p1) = spawn_echo_observer().await;
        let (echo2, _p2) = spawn_echo_observer().await;
        let (echo3, _p3) = spawn_echo_observer().await;
        let (echo4, _p4) = spawn_echo_observer().await;
        let calls = Arc::new(AtomicUsize::new(0));
        let resolver = Arc::new(CountingResolver {
            records: [
                ("a.test".to_owned(), vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
                ("b.test".to_owned(), vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
            ]
            .into_iter()
            .collect(),
            calls: calls.clone(),
            delay: Duration::from_millis(5),
        });
        let mut h = Harness::new(
            OutboundPolicy::AllowAll,
            resolver,
            UdpProxyConfig::default(),
        );

        // Mix a.test:p1, raw 127.0.0.1:p2, and b.test:p3 on the same session (all sharing IP).
        h.proxy.handle_client_msg(UdpMessage::new(
            5,
            TargetAddr::Domain("a.test".into()),
            echo1.port(),
            Bytes::from_static(b"dom-a"),
        ));
        h.proxy.handle_client_msg(UdpMessage::new(
            5,
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            echo2.port(),
            Bytes::from_static(b"raw-ip"),
        ));
        h.proxy.handle_client_msg(UdpMessage::new(
            5,
            TargetAddr::Domain("b.test".into()),
            echo3.port(),
            Bytes::from_static(b"dom-b"),
        ));

        let mut got = HashMap::new();
        for _ in 0..3 {
            let reply = h.recv_inbound().await;
            got.insert(reply.port, (reply.addr, reply.payload));
        }
        assert_eq!(
            got.get(&echo1.port()),
            Some(&(
                TargetAddr::Domain("a.test".into()),
                Bytes::from_static(b"dom-a")
            ))
        );
        assert_eq!(
            got.get(&echo2.port()),
            Some(&(
                TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
                Bytes::from_static(b"raw-ip")
            ))
        );
        assert_eq!(
            got.get(&echo3.port()),
            Some(&(
                TargetAddr::Domain("b.test".into()),
                Bytes::from_static(b"dom-b")
            ))
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // Sending a.test on another port reuses pinned IP without extra DNS lookup.
        h.proxy.handle_client_msg(UdpMessage::new(
            5,
            TargetAddr::Domain("a.test".into()),
            echo4.port(),
            Bytes::from_static(b"dom-a-p4"),
        ));
        let r4 = h.recv_inbound().await;
        assert_eq!(r4.addr, TargetAddr::Domain("a.test".into()));
        assert_eq!(r4.port, echo4.port());
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // Raw IP targeting the exact same IP:port (echo1) follows last-writer-wins without
        // disturbing other ports (echo4 still maps back to a.test).
        h.proxy.handle_client_msg(UdpMessage::new(
            5,
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            echo1.port(),
            Bytes::from_static(b"override-p1"),
        ));
        let override_reply = h.recv_inbound().await;
        assert_eq!(override_reply.addr, TargetAddr::Ipv4(Ipv4Addr::LOCALHOST));
        assert_eq!(override_reply.port, echo1.port());

        h.proxy.handle_client_msg(UdpMessage::new(
            5,
            TargetAddr::Domain("a.test".into()),
            echo4.port(),
            Bytes::from_static(b"still-dom-a"),
        ));
        let r4_again = h.recv_inbound().await;
        assert_eq!(r4_again.addr, TargetAddr::Domain("a.test".into()));
        assert_eq!(r4_again.port, echo4.port());
    }

    #[tokio::test]
    async fn slow_or_failed_dns_does_not_block_or_drop_other_targets_in_same_session() {
        let (echo, mut peer_rx) = spawn_echo_observer().await;
        let resolver = Arc::new(CountingResolver {
            records: HashMap::new(),
            calls: Arc::new(AtomicUsize::new(0)),
            delay: Duration::from_millis(120),
        });
        let cfg = UdpProxyConfig {
            dns_timeout: Duration::from_millis(80),
            ..UdpProxyConfig::default()
        };
        let mut h = Harness::new(OutboundPolicy::AllowAll, resolver, cfg);

        // Queue a slow failing domain on session 1, then immediately send direct IP on session 1.
        h.proxy.handle_client_msg(UdpMessage::new(
            1,
            TargetAddr::Domain("slow-nxdomain.test".into()),
            echo.port(),
            Bytes::from_static(b"doomed"),
        ));
        h.proxy.handle_client_msg(UdpMessage::new(
            1,
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            echo.port(),
            Bytes::from_static(b"fast-ip"),
        ));

        let start = Instant::now();
        let fast_reply = h.recv_inbound().await;
        assert_eq!(fast_reply.session_id, 1);
        assert_eq!(fast_reply.payload, Bytes::from_static(b"fast-ip"));
        assert!(start.elapsed() < Duration::from_millis(60));
        assert!(!h.proxy.dns_tasks.is_empty());

        let first_ext_addr = peer_rx.recv().await.unwrap();

        // Let the slow DNS timeout finish; session 1 remains alive and keeps its NAT port.
        h.wait_dns_drained().await;
        assert!(h.proxy.nat.sessions.peek(&1).is_some());

        h.proxy.handle_client_msg(UdpMessage::new(
            1,
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            echo.port(),
            Bytes::from_static(b"after-dns-fail"),
        ));
        let second_reply = h.recv_inbound().await;
        assert_eq!(second_reply.payload, Bytes::from_static(b"after-dns-fail"));
        let second_ext_addr = peer_rx.recv().await.unwrap();
        assert_eq!(first_ext_addr, second_ext_addr);
    }

    #[tokio::test]
    async fn exited_session_is_reaped_from_lru_and_does_not_evict_active_session() {
        let (echo1, mut peer1_rx) = spawn_echo_observer().await;
        let (echo2, _peer2_rx) = spawn_echo_observer().await;
        let resolver = Arc::new(CountingResolver {
            records: [("b.test".to_owned(), vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])]
                .into_iter()
                .collect(),
            calls: Arc::new(AtomicUsize::new(0)),
            delay: Duration::ZERO,
        });
        let cfg = UdpProxyConfig {
            max_sessions_per_conn: 2,
            idle_timeout: Duration::from_millis(80),
            ..UdpProxyConfig::default()
        };
        let mut h = Harness::new(OutboundPolicy::AllowAll, resolver, cfg);

        // Session A active, session B fails DNS -> B must never occupy LRU and evict A.
        h.proxy.handle_client_msg(UdpMessage::new(
            10,
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            echo1.port(),
            Bytes::from_static(b"a-init"),
        ));
        let port_a = tokio::time::timeout(Duration::from_secs(2), peer1_rx.recv())
            .await
            .unwrap()
            .unwrap()
            .port();
        let _ = h.recv_inbound().await;

        h.proxy.handle_client_msg(UdpMessage::new(
            20,
            TargetAddr::Domain("nxdomain.test".into()),
            echo2.port(),
            Bytes::from_static(b"b-fail"),
        ));
        h.wait_dns_drained().await;
        assert_eq!(h.proxy.nat.sessions.len(), 1);
        assert!(h.proxy.nat.sessions.peek(&10).is_some());

        // Session B created via domain, then kept idle while A is refreshed before 80ms.
        h.proxy.handle_client_msg(UdpMessage::new(
            20,
            TargetAddr::Domain("b.test".into()),
            echo2.port(),
            Bytes::from_static(b"b-live"),
        ));
        let _ = h.recv_inbound().await;
        assert_eq!(h.proxy.nat.sessions.len(), 2);
        assert!(h.proxy.session_domains.contains_key(&20));

        tokio::time::sleep(Duration::from_millis(45)).await;
        h.proxy.handle_client_msg(UdpMessage::new(
            10,
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            echo1.port(),
            Bytes::from_static(b"a-keepalive"),
        ));
        let _ = h.recv_inbound().await;

        // Wait for session B to expire and get reaped from LRU along with its domain state.
        h.wait_session_reaped(20).await;
        assert_eq!(h.proxy.nat.sessions.len(), 1);
        assert!(h.proxy.nat.sessions.peek(&10).is_some());
        assert!(!h.proxy.session_domains.contains_key(&20));

        // Adding session C must NOT evict active session A.
        h.proxy.handle_client_msg(UdpMessage::new(
            30,
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            echo2.port(),
            Bytes::from_static(b"c-live"),
        ));
        let _ = h.recv_inbound().await;
        assert_eq!(h.proxy.nat.sessions.len(), 2);
        assert!(h.proxy.nat.sessions.peek(&10).is_some());
        assert!(h.proxy.nat.sessions.peek(&30).is_some());

        h.proxy.handle_client_msg(UdpMessage::new(
            10,
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            echo1.port(),
            Bytes::from_static(b"a-still-same-port"),
        ));
        let reply = h.recv_inbound().await;
        assert_eq!(reply.payload, Bytes::from_static(b"a-still-same-port"));
        // Drain keepalive peer event (1) then verify the newest packet kept port_a.
        let _ = peer1_rx.recv().await.unwrap();
        let port_a_after = peer1_rx.recv().await.unwrap().port();
        assert_eq!(port_a, port_a_after);
    }

    #[tokio::test]
    async fn blocks_ssrf_targets_and_evicts_lru_and_domain_state() {
        let (echo, _peers) = spawn_echo_observer().await;
        let resolver = Arc::new(CountingResolver {
            records: [
                (
                    "rebind.test".to_owned(),
                    vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
                ),
                ("ok.test".to_owned(), vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
            ]
            .into_iter()
            .collect(),
            calls: Arc::new(AtomicUsize::new(0)),
            delay: Duration::ZERO,
        });
        let mut h = Harness::new(
            OutboundPolicy::BlockNonGlobal,
            resolver.clone(),
            UdpProxyConfig::default(),
        );
        h.proxy.handle_client_msg(UdpMessage::new(
            1,
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            53,
            Bytes::from_static(b"blocked"),
        ));
        assert!(h.proxy.nat.sessions.peek(&1).is_none());

        // DNS rebinding to loopback drops pending packets without inserting a NAT session.
        h.proxy.handle_client_msg(UdpMessage::new(
            2,
            TargetAddr::Domain("rebind.test".into()),
            53,
            Bytes::from_static(b"rebind"),
        ));
        h.wait_dns_drained().await;
        assert!(h.proxy.nat.sessions.peek(&2).is_none());

        // LRU cap = 2 also cleans up outer `session_domains` on eviction.
        let cfg = UdpProxyConfig {
            max_sessions_per_conn: 2,
            idle_timeout: Duration::from_secs(60),
            ..UdpProxyConfig::default()
        };
        let mut h2 = Harness::new(OutboundPolicy::AllowAll, resolver, cfg);

        h2.proxy.handle_client_msg(UdpMessage::new(
            10,
            TargetAddr::Domain("ok.test".into()),
            echo.port(),
            Bytes::from_static(b"udp10"),
        ));
        let _ = h2.recv_inbound().await;
        assert!(h2.proxy.session_domains.contains_key(&10));

        h2.proxy.handle_client_msg(UdpMessage::new(
            11,
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            echo.port(),
            Bytes::from_static(b"udp11"),
        ));
        let _ = h2.recv_inbound().await;

        h2.proxy.handle_client_msg(UdpMessage::new(
            12,
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            echo.port(),
            Bytes::from_static(b"udp12"),
        ));
        let _ = h2.recv_inbound().await;

        assert_eq!(h2.proxy.nat.sessions.len(), 2);
        assert!(h2.proxy.nat.sessions.peek(&10).is_none());
        assert!(!h2.proxy.session_domains.contains_key(&10));
        assert!(h2.proxy.nat.sessions.peek(&11).is_some());
        assert!(h2.proxy.nat.sessions.peek(&12).is_some());
    }

    #[tokio::test]
    async fn oversized_inbound_datagram_is_dropped_without_closing_session() {
        let (echo, mut peer_rx) = spawn_echo_observer().await;
        let resolver = Arc::new(CountingResolver {
            records: HashMap::new(),
            calls: Arc::new(AtomicUsize::new(0)),
            delay: Duration::ZERO,
        });
        let mut h = Harness::new(
            OutboundPolicy::AllowAll,
            resolver,
            UdpProxyConfig::default(),
        );

        h.proxy.handle_client_msg(UdpMessage::new(
            42,
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            echo.port(),
            Bytes::from_static(b"init"),
        ));
        let ext_addr = tokio::time::timeout(Duration::from_secs(2), peer_rx.recv())
            .await
            .expect("timed out waiting for external socket addr")
            .unwrap();
        let init_reply = h.recv_inbound().await;
        assert_eq!(init_reply.payload, Bytes::from_static(b"init"));

        // Send > MAX_UDP_PAYLOAD_LEN (dropped) followed by valid datagram (delivered).
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let big = vec![0xab; MAX_UDP_PAYLOAD_LEN + 1];
        sender.send_to(&big, ext_addr).await.unwrap();
        sender.send_to(b"ok", ext_addr).await.unwrap();

        let msg = h.recv_inbound().await;
        assert_eq!(msg.session_id, 42);
        assert_eq!(msg.payload, Bytes::from_static(b"ok"));
    }

    #[tokio::test]
    async fn dns_timeout_drops_pending_and_allows_retry() {
        struct SlowThenFastResolver {
            calls: AtomicUsize,
        }

        impl DnsResolver for SlowThenFastResolver {
            fn resolve<'a>(&'a self, host: &'a str) -> ResolveFuture<'a> {
                let idx = self.calls.fetch_add(1, Ordering::SeqCst);
                let host = host.to_owned();
                Box::pin(async move {
                    if idx == 0 {
                        tokio::time::sleep(Duration::from_millis(80)).await;
                    }
                    if host == "timeout.test" {
                        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
                    } else {
                        Err(ResolveError::Lookup {
                            host,
                            reason: "nxdomain".to_owned(),
                        })
                    }
                })
            }
        }

        let (echo, _peers) = spawn_echo_observer().await;
        let resolver = Arc::new(SlowThenFastResolver {
            calls: AtomicUsize::new(0),
        });
        let cfg = UdpProxyConfig {
            dns_timeout: Duration::from_millis(20),
            ..UdpProxyConfig::default()
        };
        let mut h = Harness::new(OutboundPolicy::AllowAll, resolver, cfg);

        // First lookup times out and drops only the pending domain packets.
        h.proxy.handle_client_msg(UdpMessage::new(
            1,
            TargetAddr::Domain("timeout.test".into()),
            echo.port(),
            Bytes::from_static(b"first"),
        ));
        h.wait_dns_drained().await;
        assert!(h.proxy.nat.sessions.peek(&1).is_none());

        // Second lookup succeeds cleanly.
        h.proxy.handle_client_msg(UdpMessage::new(
            1,
            TargetAddr::Domain("timeout.test".into()),
            echo.port(),
            Bytes::from_static(b"second"),
        ));
        let reply = h.recv_inbound().await;
        assert_eq!(reply.payload, Bytes::from_static(b"second"));
        assert_eq!(reply.addr, TargetAddr::Domain("timeout.test".into()));
    }
}
