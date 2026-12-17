mod rewrite;

use super::DnsHandler;
use crate::{
    fake_ip::FakeIpStore,
    outbound::{Outbound, OutboundId},
    resolver::Resolver,
    routing::{normalize_domain, RouteError, Router, Routing},
};
use hickory_proto::{
    op::{Message, Metadata, Query, ResponseCode},
    rr::{
        rdata::{A, AAAA, PTR},
        DNSClass, Name, RData, Record, RecordType,
    },
};
use ipnet::IpNet;
use std::{rc::Rc, time::Duration};

// Includes asynchronous routing and any subsequent resolver query.
const QUERY_TIMEOUT: Duration = Duration::from_secs(10);

// RFC 9460 §9.1. Keep the original question on the wire, but route HTTPS
// for a non-default port and allocate its hints under the origin host.
fn https_host(domain: &str) -> &str {
    let Some((port, host)) = domain
        .strip_prefix('_')
        .and_then(|s| s.split_once("._https."))
    else {
        return domain;
    };
    if !host.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && matches!(port.parse::<u16>(), Ok(1..))
    {
        host
    } else {
        domain
    }
}

// Hickory escapes arbitrary DNS label bytes in presentation form. Such
// strings are not usable as host names for gateway dialing and reverse PTR.
fn can_map_host(host: &str) -> bool {
    !host.is_empty() && host.len() <= dandelion_core::wire::MAX_DOMAIN_LEN && !host.contains('\\')
}

/// Routes each question independently. Share the fake IP table with the TUN
/// driver and keep the same outbound table for the lifetime of the mappings.
pub struct TunDnsHandler<R> {
    routing: Rc<Routing<R>>,
    resolver: Rc<Resolver>,
    fake_ip: Rc<FakeIpStore<OutboundId>>,
    fake_ttl: u32,
}

impl<R> TunDnsHandler<R> {
    /// The TUN resolver supplies proxy records and ordinary reverse lookups.
    /// Each direct outbound uses its own resolver.
    pub fn new(
        routing: Rc<Routing<R>>,
        resolver: Rc<Resolver>,
        fake_ip: Rc<FakeIpStore<OutboundId>>,
    ) -> Self {
        Self {
            routing,
            resolver,
            fake_ip,
            fake_ttl: 60,
        }
    }

    /// DNS TTL in seconds. The mapping itself survives until CLOCK eviction.
    pub fn with_fake_ttl(mut self, ttl: u32) -> Self {
        self.fake_ttl = ttl;
        self
    }

    fn answer(&self, request: &Message, question: &Query, data: Option<RData>) -> Message {
        let mut response = Message::response(request.metadata.id, request.metadata.op_code);
        response.metadata = Metadata::response_from_request(&request.metadata);
        response.metadata.recursion_available = true;
        response.add_query(question.clone());
        if let Some(data) = data {
            response.add_answer(Record::from_rdata(
                question.name().clone(),
                self.fake_ttl,
                data,
            ));
        }
        response
    }

    // Only complete reverse names identify a host. A partial ARPA prefix
    // must never match the address obtained by padding the remaining bits.
    fn fake_ptr(&self, network: IpNet) -> Result<Option<RData>, ResponseCode> {
        let (v4, v6) = self.fake_ip.networks();
        let ip = match network {
            IpNet::V4(net) if net.prefix_len() == 32 && v4.contains(&net.addr()) => {
                net.addr().into()
            }
            IpNet::V6(net) if net.prefix_len() == 128 && v6.contains(&net.addr()) => {
                net.addr().into()
            }
            _ => return Ok(None),
        };
        let (domain, _) = self.fake_ip.lookup(ip).ok_or(ResponseCode::NXDomain)?;
        let mut target = Name::from_ascii(domain).map_err(|_| ResponseCode::ServFail)?;
        target.set_fqdn(true);
        Ok(Some(RData::PTR(PTR(target))))
    }

    async fn proxy_query(
        &self,
        request: &Message,
        question: &Query,
        host: &str,
        id: OutboundId,
    ) -> Result<Message, ResponseCode> {
        let data = match question.query_type() {
            RecordType::A | RecordType::AAAA if !can_map_host(host) => None,
            RecordType::A => {
                let ip = self.fake_ip.allocate_ipv4(host, id);
                Some(RData::A(A(ip)))
            }
            RecordType::AAAA => {
                let ip = self.fake_ip.allocate_ipv6(host, id);
                Some(RData::AAAA(AAAA(ip)))
            }
            RecordType::ANY => None,
            _ => {
                let mut response = query(&self.resolver, request).await?;
                self.rewrite_proxy_response(&mut response, question, host, id);
                return Ok(response);
            }
        };
        Ok(self.answer(request, question, data))
    }
}

impl<R: Router> DnsHandler for TunDnsHandler<R> {
    const RECURSION_AVAILABLE: bool = true;

    async fn handle(&self, request: &Message) -> Result<Message, ResponseCode> {
        tokio::time::timeout(QUERY_TIMEOUT, self.resolve_question(request))
            .await
            .unwrap_or(Err(ResponseCode::ServFail))
    }
}

impl<R: Router> TunDnsHandler<R> {
    async fn resolve_question(&self, request: &Message) -> Result<Message, ResponseCode> {
        let [question] = request.queries.as_slice() else {
            return Err(ResponseCode::FormErr);
        };
        if question.query_class() != DNSClass::IN {
            return Err(ResponseCode::NotImp);
        }
        let name = question.name();
        match question.query_type() {
            RecordType::AXFR | RecordType::IXFR => return Err(ResponseCode::NotImp),
            _ if name.is_root() => return query(&self.resolver, request).await,
            RecordType::PTR => {
                // Service discovery also uses PTR. Only IP reverse queries bypass routing.
                if let Ok(network) = name.parse_arpa_name() {
                    if let Some(data) = self.fake_ptr(network)? {
                        return Ok(self.answer(request, question, Some(data)));
                    }
                    return query(&self.resolver, request).await;
                }
            }
            _ => {}
        }

        let domain = normalize_domain(name.to_ascii());
        let host = match question.query_type() {
            RecordType::HTTPS => https_host(&domain),
            _ => &domain,
        };
        let (id, outbound) = self.routing.route(host).await.map_err(|e| match e {
            RouteError::Rejected => ResponseCode::Refused,
            _ => ResponseCode::ServFail,
        })?;
        match outbound {
            Outbound::Direct(direct) => query(&direct.resolver, request).await,
            Outbound::Gateway(_) => self.proxy_query(request, question, host, id).await,
        }
    }
}

async fn query(resolver: &Resolver, request: &Message) -> Result<Message, ResponseCode> {
    resolver
        .query(request)
        .await
        .map_err(|_| ResponseCode::ServFail)
}

#[cfg(test)]
mod tests;
