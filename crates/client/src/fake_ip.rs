//! In-memory fake addresses for one client lifetime. Keep the store across
//! gateway reconnects. DNS TTLs never expire mappings. When full, CLOCK can
//! reuse an address, so an old cached IP may resolve to a different domain.

use indexmap::IndexMap;
use ipnet::{Ipv4Net, Ipv6Net};
use std::{
    cell::RefCell,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

// Offset zero is the network address.
const TUN_OFFSET: usize = 1;
const DNS_OFFSET: usize = 2;
const SPARE_OFFSET: usize = 3;
const FIRST_OFFSET: usize = SPARE_OFFSET + 1;

#[derive(Debug, Clone, Copy)]
pub struct FakeIpConfig {
    /// Maximum number of mappings per address family.
    pub capacity: usize,
    pub ipv4: Ipv4Net,
    /// None generates a fresh locally assigned ULA /64 at startup.
    pub ipv6: Option<Ipv6Net>,
}

impl Default for FakeIpConfig {
    fn default() -> Self {
        Self {
            capacity: 32_768,
            ipv4: Ipv4Net::new_assert(Ipv4Addr::new(198, 18, 0, 0), 15),
            ipv6: None,
        }
    }
}

/// Independent IPv4 and IPv6 mappings keyed by the exact input string.
/// The DNS layer is responsible for validating and normalizing domain names.
/// Allocating an existing name keeps its address and updates its associated value.
pub struct FakeIpStore<T> {
    ipv4_network: Ipv4Net,
    ipv6_network: Ipv6Net,
    ipv4: RefCell<DomainPool<T>>,
    ipv6: RefCell<DomainPool<T>>,
}

impl<T> FakeIpStore<T> {
    pub fn new(config: FakeIpConfig) -> io::Result<Self> {
        let ipv4 = config.ipv4.trunc();
        let ipv6 = match config.ipv6 {
            Some(net) => net.trunc(),
            None => {
                let mut bytes = [0; 16];
                bytes[0] = 0xfd;
                // RFC 4193: random 40-bit Global ID, subnet zero.
                getrandom::fill(&mut bytes[1..6])
                    .map_err(|_| io::Error::other("cannot generate fake IPv6 prefix"))?;
                Ipv6Net::new_assert(bytes.into(), 64)
            }
        };
        // The final IPv4 address is the subnet broadcast address.
        let last = FIRST_OFFSET as u128 + config.capacity as u128 - 1;
        if config.capacity == 0
            || last >= u32::from(ipv4.hostmask()) as u128
            || last > u128::from(ipv6.hostmask())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid fake IP pool capacity",
            ));
        }
        Ok(Self {
            ipv4_network: ipv4,
            ipv6_network: ipv6,
            ipv4: RefCell::new(DomainPool::new(config.capacity)),
            ipv6: RefCell::new(DomainPool::new(config.capacity)),
        })
    }

    /// Route both entire prefixes to TUN, including unassigned addresses.
    pub fn networks(&self) -> (Ipv4Net, Ipv6Net) {
        (self.ipv4_network, self.ipv6_network)
    }

    pub fn tun_addresses(&self) -> (Ipv4Addr, Ipv6Addr) {
        self.addresses_at(TUN_OFFSET)
    }

    pub fn dns_addresses(&self) -> (Ipv4Addr, Ipv6Addr) {
        self.addresses_at(DNS_OFFSET)
    }

    pub fn spare_addresses(&self) -> (Ipv4Addr, Ipv6Addr) {
        self.addresses_at(SPARE_OFFSET)
    }

    fn addresses_at(&self, offset: usize) -> (Ipv4Addr, Ipv6Addr) {
        (
            (u32::from(self.ipv4_network.addr()) + offset as u32).into(),
            (u128::from(self.ipv6_network.addr()) + offset as u128).into(),
        )
    }

    pub fn allocate_ipv4(&self, domain: &str, value: T) -> Ipv4Addr {
        let index = self.ipv4.borrow_mut().allocate(domain, value);
        self.addresses_at(FIRST_OFFSET + index).0
    }

    pub fn allocate_ipv6(&self, domain: &str, value: T) -> Ipv6Addr {
        let index = self.ipv6.borrow_mut().allocate(domain, value);
        self.addresses_at(FIRST_OFFSET + index).1
    }

    /// Refresh a UDP return mapping only if the domain still belongs to
    /// this outbound. Late replies must not recreate or replace a DNS route.
    pub(crate) fn reply_ip(&self, domain: &str, value: &T, local: IpAddr) -> Option<IpAddr>
    where
        T: PartialEq,
    {
        let pool = if local.is_ipv4() {
            &self.ipv4
        } else {
            &self.ipv6
        };
        let mut pool = pool.borrow_mut();
        let (index, _, current) = pool.domains.get_full(domain)?;
        if current != value {
            return None;
        }
        pool.accessed[index] = true;
        let (v4, v6) = self.addresses_at(FIRST_OFFSET + index);
        Some(if local.is_ipv4() {
            v4.into()
        } else {
            v6.into()
        })
    }

    /// Both allocation and reverse lookup give the mapping a second chance.
    /// The result stays valid even if DNS reuses the slot during an async dial.
    pub fn lookup(&self, ip: IpAddr) -> Option<(Arc<str>, T)>
    where
        T: Clone,
    {
        let (pool, offset) = match ip {
            IpAddr::V4(addr) => (
                &self.ipv4,
                u32::from(addr).checked_sub(self.ipv4_network.addr().into())? as usize,
            ),
            IpAddr::V6(addr) => (
                &self.ipv6,
                usize::try_from(u128::from(addr).checked_sub(self.ipv6_network.addr().into())?)
                    .ok()?,
            ),
        };
        let index = offset.checked_sub(FIRST_OFFSET)?;
        let mut pool = pool.borrow_mut();
        let (domain, value) = pool.domains.get_index(index)?;
        let mapping = (domain.clone(), value.clone());
        pool.accessed[index] = true;
        Some(mapping)
    }
}

struct DomainPool<T> {
    domains: IndexMap<Arc<str>, T>,
    accessed: Box<[bool]>,
    cursor: usize,
}

impl<T> DomainPool<T> {
    fn new(capacity: usize) -> Self {
        Self {
            domains: IndexMap::with_capacity(capacity),
            accessed: vec![false; capacity].into_boxed_slice(),
            cursor: 0,
        }
    }

    fn allocate(&mut self, name: &str, value: T) -> usize {
        let index = if let Some((index, _, current)) = self.domains.get_full_mut(name) {
            *current = value;
            index
        } else if self.domains.len() < self.accessed.len() {
            self.domains.insert_full(name.into(), value).0
        } else {
            let index = self.reclaim();
            // Replacing in place keeps every other fake IP stable.
            self.domains
                .replace_index(index, name.into())
                .expect("new domain");
            self.domains[index] = value;
            index
        };
        self.accessed[index] = true;
        index
    }

    fn reclaim(&mut self) -> usize {
        loop {
            let index = self.cursor;
            self.cursor = (index + 1) % self.accessed.len();
            // A full pass clears every bit, so the next pass must find a slot.
            if !std::mem::take(&mut self.accessed[index]) {
                return index;
            }
        }
    }
}

#[cfg(test)]
mod tests;
