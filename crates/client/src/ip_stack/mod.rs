//! Single-threaded transparent IP adapter. Submit complete unicast IP packets
//! without link headers. The caller owns the driver loop and its work budgets.
//!
//! Reuse a [PacketBatch] and a Vec of [Event] across turns. Process input,
//! dispatch events, call [IpStack::poll] and write the batch to TUN before
//! clearing it. If immediate replies fill the batch, flush it before polling.
//! Retry unconsumed input and poll again promptly when polling fills the
//! batch or the timer delay is zero.
//! Otherwise wait on device readiness, [IpStack::wait_for_socket_activity],
//! the returned deadline (accounting for write time), and shutdown.
//!
//! smoltcp scans sockets in slot order. A persistently full batch may delay
//! later sockets. Size the batch for expected concurrent senders.
//!
//! Fragmented packets and IPv6 extension headers are not supported yet.
mod batch;
mod device;
mod packet;
mod tcp;

pub use batch::{PacketBatch, PacketSlot, PacketView};
use device::IpDevice;
use packet::Input;
pub use packet::UdpDatagram;
use smoltcp::{
    iface::{Config, Interface},
    time::Instant,
    wire::HardwareAddress,
};
use std::{io, rc::Rc, time::Duration};
pub use tcp::TcpStream;
use tokio::time::Instant as Clock;

pub const MAX_BATCH: usize = 64;

#[derive(Clone, Copy, Debug)]
pub struct StackConfig {
    pub mtu: usize,
    pub max_tcp_connections: usize,
    /// Per direction, including connections still handshaking.
    pub tcp_buffer_size: usize,
    /// Answer unicast pings locally. This cannot measure remote reachability.
    pub local_echo: bool,
}

impl Default for StackConfig {
    fn default() -> Self {
        Self {
            mtu: 1500,
            max_tcp_connections: 256,
            tcp_buffer_size: 16384,
            local_echo: false,
        }
    }
}

#[derive(Debug)]
pub enum Event {
    /// A completed local TCP handshake.
    Tcp(TcpStream),
    /// Application datagram extracted from TUN input.
    Udp(UdpDatagram),
}

pub(crate) struct Ingress {
    pub consumed: usize,
    /// Even a TCP ACK that emits no event can unblock pending writes.
    pub needs_poll: bool,
}

/// Owned by one local task. Dropping the stack shuts down all streams.
pub struct IpStack {
    config: StackConfig,
    interface: Interface,
    epoch: Clock,
    tcp: Rc<tcp::TcpStack>,
}

impl IpStack {
    pub fn new(config: StackConfig) -> io::Result<Self> {
        if !(1280..=65535).contains(&config.mtu)
            || !(1..=1 << 30).contains(&config.tcp_buffer_size)
            || config.max_tcp_connections == 0
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut device = IpDevice {
            input: None,
            output: &mut PacketBatch::empty_device(config.mtu),
        };
        let mut settings = Config::new(HardwareAddress::Ip);
        settings.random_seed =
            getrandom::u64().map_err(|_| io::Error::other("cannot seed IP stack"))?;
        let mut interface = Interface::new(settings, &mut device, Instant::ZERO);
        interface.set_any_ip(true);
        Ok(Self {
            config,
            interface,
            epoch: Clock::now(),
            tcp: Rc::default(),
        })
    }

    fn now(&self) -> Instant {
        Instant::from_micros(self.epoch.elapsed().as_micros() as i64)
    }

    /// Append application events and immediate replies. Returns the consumed
    /// prefix length, including discarded packets. Retry the suffix after
    /// flushing output. Dispatch new events before processing another batch.
    ///
    /// # Panics
    /// Panics if the batch MTU differs from the stack's MTU.
    pub fn process_packets(
        &mut self,
        packets: &[&[u8]],
        output: &mut PacketBatch,
        events: &mut Vec<Event>,
    ) -> usize {
        self.process_iter(packets.iter().copied(), output, events)
            .consumed
    }

    pub(crate) fn process_iter<'a>(
        &mut self,
        packets: impl Iterator<Item = &'a [u8]>,
        output: &mut PacketBatch,
        events: &mut Vec<Event>,
    ) -> Ingress {
        assert_eq!(output.mtu(), self.config.mtu);
        let now = self.now();
        let first_event = events.len();
        let mut ingress = Ingress {
            consumed: 0,
            needs_poll: false,
        };
        for bytes in packets.take(MAX_BATCH) {
            if output.is_full() {
                break;
            }
            ingress.consumed += 1;
            if bytes.len() > self.config.mtu {
                continue;
            }
            let Some(input) = packet::parse(bytes) else {
                continue;
            };
            let mut device = IpDevice {
                input: Some(bytes),
                output,
            };
            match input {
                Input::Udp(msg) => events.push(Event::Udp(msg)),
                Input::Tcp {
                    flow,
                    initial_syn,
                    rst,
                } => {
                    ingress.needs_poll = true;
                    if let Some(stream) = self.tcp.process_packet(
                        &mut self.interface,
                        &mut device,
                        now,
                        flow,
                        initial_syn,
                        &self.config,
                    ) {
                        events.push(Event::Tcp(stream));
                    } else if rst {
                        // Only discard accepts that smoltcp actually reset. Drop
                        // them before the next SYN can reuse the slot.
                        events
                            .extract_if(
                                first_event..,
                                |event| matches!(event, Event::Tcp(stream) if stream.is_reset()),
                            )
                            .for_each(drop);
                    }
                }
                Input::Icmp if self.config.local_echo => {
                    ingress.needs_poll = true;
                    self.interface.poll_ingress_single(
                        now,
                        &mut device,
                        &mut self.tcp.connections.borrow_mut().sockets,
                    );
                }
                Input::Icmp => {}
            }
        }
        ingress
    }

    /// Append segments until output is full or a pass emits nothing.
    /// Returns the next timer delay. Flush a full batch before polling again.
    ///
    /// # Panics
    /// Panics if the batch MTU differs from the stack's MTU.
    pub fn poll(&mut self, output: &mut PacketBatch) -> Option<Duration> {
        assert_eq!(output.mtu(), self.config.mtu);
        let now = self.now();
        let mut connections = self.tcp.connections.borrow_mut();
        self.interface.poll_maintenance(now);
        let mut device = IpDevice {
            input: None,
            output,
        };
        while !device.output.is_full() {
            let before = device.output.len();
            self.interface
                .poll_egress(now, &mut device, &mut connections.sockets);
            if device.output.len() == before {
                break;
            }
        }
        let close_delay = connections.cleanup_closed_connections();
        let stack_delay = self
            .interface
            .poll_delay(now, &connections.sockets)
            .map(Into::into);
        stack_delay.into_iter().chain(close_delay).min()
    }

    /// Wait for local TCP stream activity that may require another poll.
    /// Notifications coalesce and may predate the wait. This single-driver
    /// wait can be cancelled without consuming events or advancing timers.
    pub async fn wait_for_socket_activity(&self) {
        self.tcp.activity.notified().await;
    }
}

#[cfg(test)]
pub(crate) mod tests;
