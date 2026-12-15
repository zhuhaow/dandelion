//! Outbound connections available to one client.

use crate::{gateway::GatewayClient, resolver::Resolver};
use std::rc::Rc;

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

/// Register outbounds during initialization, then share the table via `Rc`.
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

    pub fn get(&self, id: OutboundId) -> Option<&Outbound> {
        self.entries.get(id.0)
    }
}
