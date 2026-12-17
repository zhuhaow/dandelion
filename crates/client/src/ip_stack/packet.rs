use super::PacketBatch;
use smoltcp::{
    phy::ChecksumCapabilities,
    wire::{
        IpProtocol, IpRepr, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr, TcpPacket, UdpPacket,
        UdpRepr,
    },
};
use std::{io, net::SocketAddr};

/// One datagram in transmission order. Reverse the endpoints for a reply.
#[derive(Debug, PartialEq, Eq)]
pub struct UdpDatagram {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub payload: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Flow {
    pub src: SocketAddr,
    pub dst: SocketAddr,
}

pub(super) enum Input {
    Tcp {
        flow: Flow,
        initial_syn: bool,
        rst: bool,
    },
    Udp(UdpDatagram),
    Icmp,
}

// Only classify the traffic needed for transparent dispatch. smoltcp checks
// TCP segments before transitioning a listener out of LISTEN.
pub(super) fn parse(bytes: &[u8]) -> Option<Input> {
    let caps = ChecksumCapabilities::default();
    let (ip, payload) = match bytes.first()? >> 4 {
        4 => {
            let p = Ipv4Packet::new_checked(bytes).ok()?;
            if p.more_frags() || p.frag_offset() != 0 {
                return None;
            }
            (IpRepr::Ipv4(Ipv4Repr::parse(&p, &caps).ok()?), p.payload())
        }
        6 => {
            let p = Ipv6Packet::new_checked(bytes).ok()?;
            (IpRepr::Ipv6(Ipv6Repr::parse(&p).ok()?), p.payload())
        }
        _ => return None,
    };
    let (src, dst) = (ip.src_addr(), ip.dst_addr());
    if !src.is_unicast() || !dst.is_unicast() {
        return None;
    }
    let endpoints = |a, b| Flow {
        src: SocketAddr::new(src.into(), a),
        dst: SocketAddr::new(dst.into(), b),
    };
    match ip.next_header() {
        IpProtocol::Tcp => {
            let p = TcpPacket::new_checked(payload).ok()?;
            if p.src_port() == 0 || p.dst_port() == 0 || (p.syn() && (p.rst() || p.fin())) {
                return None;
            }
            Some(Input::Tcp {
                flow: endpoints(p.src_port(), p.dst_port()),
                initial_syn: p.syn() && !p.ack(),
                rst: p.rst(),
            })
        }
        IpProtocol::Udp => {
            let p = UdpPacket::new_checked(payload).ok()?;
            if matches!(ip, IpRepr::Ipv6(_)) && p.checksum() == 0 {
                return None;
            }
            let header = UdpRepr::parse(&p, &src, &dst, &caps).ok()?;
            let Flow { src, dst } = endpoints(header.src_port, header.dst_port);
            Some(Input::Udp(UdpDatagram {
                src,
                dst,
                payload: p.payload().to_vec(),
            }))
        }
        IpProtocol::Icmp if matches!(ip, IpRepr::Ipv4(_)) => Some(Input::Icmp),
        IpProtocol::Icmpv6 if matches!(ip, IpRepr::Ipv6(_)) => Some(Input::Icmp),
        _ => None,
    }
}

impl UdpDatagram {
    /// Append one IP packet. On WouldBlock, flush the batch and retry.
    pub fn encode(&self, output: &mut PacketBatch) -> io::Result<()> {
        Self::encode_payload(self.src, self.dst, &self.payload, output)
    }

    // Gateway replies already own Bytes. Encode directly into the batch.
    pub(crate) fn encode_payload(
        source: SocketAddr,
        destination: SocketAddr,
        payload: &[u8],
        output: &mut PacketBatch,
    ) -> io::Result<()> {
        let mtu = output.mtu();
        let src = smoltcp::wire::IpAddress::from(source.ip());
        let dst = smoltcp::wire::IpAddress::from(destination.ip());
        if !src.is_unicast()
            || !dst.is_unicast()
            || source.is_ipv4() != destination.is_ipv4()
            || destination.port() == 0
            || payload.len() > mtu
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let caps = ChecksumCapabilities::default();
        let udp = UdpRepr {
            src_port: source.port(),
            dst_port: destination.port(),
        };
        let ip = IpRepr::new(
            src,
            dst,
            IpProtocol::Udp,
            udp.header_len() + payload.len(),
            64,
        );
        if ip.buffer_len() > mtu {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP packet exceeds MTU",
            ));
        }
        if output.is_full() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        output.push_with(ip.buffer_len(), |bytes| {
            ip.emit(&mut bytes[..], &caps);
            let mut packet = UdpPacket::new_unchecked(&mut bytes[ip.header_len()..]);
            udp.emit(
                &mut packet,
                &src,
                &dst,
                payload.len(),
                |out| out.copy_from_slice(payload),
                &caps,
            );
        });
        Ok(())
    }
}
