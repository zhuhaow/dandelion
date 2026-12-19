//! Outbound connections available to one client.

use crate::{gateway::GatewayClient, resolver::Resolver};
use dandelion_core::{
    tcp::{connect_happy_eyeballs, DEFAULT_CONNECT_DELAY},
    wire::TargetAddr,
};
use std::{io, net::IpAddr, rc::Rc};
use tokio::io::{AsyncRead, AsyncWrite};

/// An index valid only in the client that registered this outbound.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OutboundId(usize);

pub struct Direct {
    pub resolver: Rc<Resolver>,
}

pub enum Outbound {
    Direct(Direct),
    Gateway(GatewayClient),
}

pub trait Duplex: AsyncRead + AsyncWrite + Unpin {}
impl<T: AsyncRead + AsyncWrite + Unpin> Duplex for T {}
pub type Remote = Box<dyn Duplex>;

impl Outbound {
    /// Dial a normalized host on this outbound without evaluating routing rules.
    /// Gateway connections require a Tokio LocalSet.
    pub async fn connect_tcp(&self, host: &str, port: u16) -> io::Result<Remote> {
        match self {
            Self::Direct(direct) => {
                let ips = direct
                    .resolver
                    .lookup_ip(host)
                    .await
                    .map_err(io::Error::other)?;
                Ok(Box::new(
                    connect_happy_eyeballs(ips, port, DEFAULT_CONNECT_DELAY).await?,
                ))
            }
            Self::Gateway(gateway) => {
                let addr = match host.parse() {
                    Ok(IpAddr::V4(ip)) => TargetAddr::Ipv4(ip),
                    Ok(IpAddr::V6(ip)) => TargetAddr::Ipv6(ip),
                    Err(_) => TargetAddr::Domain(host.into()),
                };
                let mut stream = gateway
                    .open_tcp(addr, port)
                    .await
                    .map_err(io::Error::other)?;
                stream.wait_connected().await?;
                Ok(Box::new(stream))
            }
        }
    }
}

/// Register outbounds before handing the table to the routing policy.
/// IDs remain stable across gateway reconnects.
#[derive(Default)]
pub struct Outbounds {
    entries: Vec<Outbound>,
}

impl Outbounds {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, outbound: Outbound) -> OutboundId {
        let id = OutboundId(self.entries.len());
        self.entries.push(outbound);
        id
    }

    pub(crate) fn gateways(&self) -> impl Iterator<Item = OutboundId> + '_ {
        self.entries.iter().enumerate().filter_map(|(i, outbound)| {
            matches!(outbound, Outbound::Gateway(_)).then_some(OutboundId(i))
        })
    }

    pub fn get(&self, id: OutboundId) -> Option<&Outbound> {
        self.entries.get(id.0)
    }
}
