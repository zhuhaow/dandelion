use super::{device::IpDevice, packet::Flow, StackConfig};
use smoltcp::{
    iface::{Interface, SocketHandle, SocketSet},
    socket::tcp::{RecvError, Socket, SocketBuffer, State},
    time::{Duration, Instant as StackInstant},
};
use std::{
    cell::{RefCell, RefMut},
    collections::HashMap,
    io,
    net::SocketAddr,
    pin::Pin,
    rc::{Rc, Weak},
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Notify,
    time::Instant,
};

#[derive(Default)]
pub(super) struct TcpStack {
    pub connections: RefCell<TcpConnections>,
    pub activity: Notify,
}

impl TcpStack {
    pub fn process_packet(
        self: &Rc<Self>,
        interface: &mut Interface,
        device: &mut IpDevice<'_>,
        now: StackInstant,
        flow: Flow,
        initial_syn: bool,
        config: &StackConfig,
    ) -> Option<TcpStream> {
        let mut connections = self.connections.borrow_mut();
        if initial_syn {
            connections.prepare_listener(flow, config);
        }
        interface.poll_ingress_single(now, device, &mut connections.sockets);
        let handle = connections.on_packet_processed(flow)?;
        Some(TcpStream {
            flow,
            handle,
            tcp: Rc::downgrade(self),
        })
    }

    fn socket_mut(&self, handle: SocketHandle) -> RefMut<'_, Socket<'static>> {
        RefMut::map(self.connections.borrow_mut(), |connections| {
            connections.sockets.get_mut::<Socket>(handle)
        })
    }

    #[cfg(test)]
    pub fn socket_count(&self) -> usize {
        self.connections.borrow().sockets.iter().count()
    }
}

pub(super) struct TcpConnections {
    pub sockets: SocketSet<'static>,
    flows: HashMap<Flow, TcpConnection>,
}

impl Default for TcpConnections {
    fn default() -> Self {
        Self {
            sockets: SocketSet::new(vec![]),
            flows: HashMap::new(),
        }
    }
}

struct TcpConnection {
    handle: SocketHandle,
    phase: ConnectionPhase,
}

// Tracks ownership of the stream independently of smoltcp's TCP state.
enum ConnectionPhase {
    Handshaking,
    Accepted {
        final_bytes: Option<io::Cursor<Vec<u8>>>,
    },
    Closing {
        deadline: Instant,
    },
}

// A local abort keeps the tuple until smoltcp has emitted the RST.
fn can_release(socket: &Socket<'_>) -> bool {
    socket.state() == State::Closed && socket.remote_endpoint().is_none()
}

impl TcpConnections {
    fn prepare_listener(&mut self, flow: Flow, config: &StackConfig) {
        if self.flows.len() >= config.max_tcp_connections || self.flows.contains_key(&flow) {
            return;
        }
        let buffer = || SocketBuffer::new(vec![0; config.tcp_buffer_size]);
        let mut socket = Socket::new(buffer(), buffer());
        socket.set_timeout(Some(Duration::from_secs(15)));
        if socket.listen(flow.dst).is_ok() {
            let handle = self.sockets.add(socket);
            self.flows.insert(
                flow,
                TcpConnection {
                    handle,
                    phase: ConnectionPhase::Handshaking,
                },
            );
        }
    }

    fn on_packet_processed(&mut self, flow: Flow) -> Option<SocketHandle> {
        let entry = self.flows.get_mut(&flow)?;
        let socket = self.sockets.get_mut::<Socket>(entry.handle);
        match &mut entry.phase {
            ConnectionPhase::Accepted { final_bytes } => {
                // smoltcp clears unread bytes and EOF when TIME-WAIT expires.
                // Preserve only the final unread tail, never a second live buffer.
                if socket.state() == State::TimeWait && final_bytes.is_none() {
                    let mut tail = vec![0; socket.recv_queue()];
                    if !tail.is_empty() {
                        socket
                            .recv_slice(&mut tail)
                            .expect("TIME-WAIT has queued data");
                    }
                    *final_bytes = Some(io::Cursor::new(tail));
                }
                return None;
            }
            ConnectionPhase::Closing { .. } => {
                // A new SYN can reuse this tuple within the same input batch.
                if can_release(socket) {
                    self.sockets.remove(entry.handle);
                    self.flows.remove(&flow);
                }
                return None;
            }
            ConnectionPhase::Handshaking => {}
        }
        match socket.state() {
            State::Established | State::CloseWait => {
                entry.phase = ConnectionPhase::Accepted { final_bytes: None };
                socket.set_timeout(None);
                Some(entry.handle)
            }
            // Invalid SYN, or RST during the handshake. A wildcard peer listener
            // must never survive to take an unrelated connection to this port.
            State::Listen | State::Closed => {
                self.sockets.remove(entry.handle);
                self.flows.remove(&flow);
                None
            }
            _ => None,
        }
    }

    pub fn cleanup_closed_connections(&mut self) -> Option<std::time::Duration> {
        let now = Instant::now();
        let mut next = None;
        self.flows.retain(|_, entry| {
            // An accepted handle stays valid until its owner drops it.
            let socket = self.sockets.get_mut::<Socket>(entry.handle);
            if let ConnectionPhase::Closing { deadline } = entry.phase {
                if socket.is_open() {
                    if deadline <= now {
                        socket.abort();
                    } else {
                        next = Some(deadline.min(next.unwrap_or(deadline)));
                    }
                }
            }
            if !matches!(entry.phase, ConnectionPhase::Accepted { .. }) && can_release(socket) {
                self.sockets.remove(entry.handle);
                false
            } else {
                true
            }
        });
        next.map(|deadline| deadline.saturating_duration_since(now))
    }
}

impl Drop for TcpStack {
    fn drop(&mut self) {
        // Wake pending reads and writes before freeing the socket set.
        let connections = self.connections.get_mut();
        for entry in connections.flows.values() {
            connections.sockets.get_mut::<Socket>(entry.handle).abort();
        }
    }
}

/// Local side of an intercepted TCP flow. Reads and writes access smoltcp's
/// own socket buffers. Keep driving the stack concurrently with stream I/O.
#[derive(Debug)]
pub struct TcpStream {
    flow: Flow,
    handle: SocketHandle,
    tcp: Weak<TcpStack>,
}

impl TcpStream {
    pub fn src(&self) -> SocketAddr {
        self.flow.src
    }
    pub fn dst(&self) -> SocketAddr {
        self.flow.dst
    }

    /// Request a local TCP reset, for example when the upstream dial failed.
    /// The stack must still be driven to transmit the RST.
    pub fn abort(self) {
        if let Some(tcp) = self.tcp.upgrade() {
            tcp.socket_mut(self.handle).abort();
        }
    }

    pub(super) fn is_reset(&self) -> bool {
        self.tcp.upgrade().is_none_or(|tcp| {
            let connections = tcp.connections.borrow();
            connections.sockets.get::<Socket>(self.handle).state() == State::Closed
        })
    }

    fn tcp_stack(&self) -> io::Result<Rc<TcpStack>> {
        self.tcp.upgrade().ok_or(io::ErrorKind::NotConnected.into())
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let tcp = self.tcp_stack()?;
        let mut connections = tcp.connections.borrow_mut();
        if let ConnectionPhase::Accepted {
            final_bytes: Some(tail),
        } = &mut connections.flows.get_mut(&self.flow).unwrap().phase
        {
            return Pin::new(tail).poll_read(cx, out);
        }
        let socket = connections.sockets.get_mut::<Socket>(self.handle);
        match socket.recv(|data| {
            let n = data.len().min(out.remaining());
            out.put_slice(&data[..n]);
            (n, n)
        }) {
            Ok(0) => {
                socket.register_recv_waker(cx.waker());
                Poll::Pending
            }
            Ok(_) => {
                tcp.activity.notify_one();
                Poll::Ready(Ok(()))
            }
            Err(RecvError::Finished) => Poll::Ready(Ok(())),
            Err(RecvError::InvalidState) => Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
        }
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let tcp = self.tcp_stack()?;
        let mut socket = tcp.socket_mut(self.handle);
        match socket.send_slice(data) {
            Ok(0) => {
                socket.register_send_waker(cx.waker());
                Poll::Pending
            }
            Ok(n) => {
                tcp.activity.notify_one();
                Poll::Ready(Ok(n))
            }
            Err(_) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        // There is no adapter-side write buffer.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let tcp = self.tcp_stack()?;
        tcp.socket_mut(self.handle).close();
        tcp.activity.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        if let Some(tcp) = self.tcp.upgrade() {
            let mut connections = tcp.connections.borrow_mut();
            // A peer reset or completed close frees the slot before the next SYN,
            // even if the driver has not polled yet.
            if can_release(connections.sockets.get::<Socket>(self.handle)) {
                connections.sockets.remove(self.handle);
                connections.flows.remove(&self.flow);
                return;
            }
            // smoltcp's socket timeout starts at the last received segment,
            // which may predate this close by minutes.
            let entry = connections.flows.get_mut(&self.flow).unwrap();
            entry.phase = ConnectionPhase::Closing {
                deadline: Instant::now() + std::time::Duration::from_secs(30),
            };
            let socket = connections.sockets.get_mut::<Socket>(self.handle);
            socket.close();

            tcp.activity.notify_one();
        }
    }
}
