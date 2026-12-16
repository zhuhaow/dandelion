//! Rewrite only the response copy. The resolver cache keeps the original data.

use super::{can_map_host, TunDnsHandler};
use crate::{outbound::OutboundId, routing::normalize_domain};
use hickory_proto::{
    op::{Message, Query, ResponseCode},
    rr::{
        rdata::{svcb::SvcParamValue, A, AAAA, CNAME, HTTPS},
        DNSClass, RData, Record, RecordType,
    },
};
use std::collections::HashMap;

impl<R> TunDnsHandler<R> {
    pub(super) fn rewrite_proxy_response(
        &self,
        response: &mut Message,
        question: &Query,
        host: &str,
        id: OutboundId,
    ) {
        response.metadata.authentic_data = false;
        // Local NXDOMAIN must not suppress synthetic A/AAAA in downstream caches.
        if response.metadata.response_code == ResponseCode::NXDomain {
            return nodata(response);
        }
        response.authorities.retain(keep_extra);
        response.additionals.retain(keep_extra);
        if response.metadata.response_code != ResponseCode::NoError {
            response.answers.clear();
            return;
        }

        let Some(ttl) = validated_answer_ttl(question, &response.answers) else {
            return nodata(response);
        };
        // Flatten the owner only. Targets embedded in MX, SRV, etc. keep their own route.
        response.answers.retain_mut(|record| {
            if record.record_type() != question.query_type() {
                return false;
            }
            record.name = question.name().clone();
            record.ttl = ttl;
            true
        });

        if matches!(question.query_type(), RecordType::HTTPS | RecordType::SVCB) {
            self.rewrite_service_bindings(response, host, id);
        }
    }

    fn rewrite_service_bindings(&self, response: &mut Message, host: &str, id: OutboundId) {
        // Validate the whole RRset before an allocation can evict a live mapping.
        let (mut needs_v4, mut needs_v6) = (false, false);
        for record in &response.answers {
            let (RData::HTTPS(HTTPS(binding)) | RData::SVCB(binding)) = &record.data else {
                return nodata(response);
            };
            if binding.svc_priority == 0
                || (!binding.target_name.is_root()
                    && normalize_domain(binding.target_name.to_ascii()) != host)
            {
                return nodata(response);
            }
            for (_, value) in &binding.svc_params {
                match value {
                    SvcParamValue::Ipv4Hint(_) => needs_v4 = true,
                    SvcParamValue::Ipv6Hint(_) => needs_v6 = true,
                    _ => {}
                }
            }
        }
        if !needs_v4 && !needs_v6 {
            return;
        }
        if !can_map_host(host) {
            return nodata(response);
        }

        let mut store = self.fake_ip.borrow_mut();
        let v4 = needs_v4.then(|| A(store.allocate_ipv4(host, id)));
        let v6 = needs_v6.then(|| AAAA(store.allocate_ipv6(host, id)));
        for record in &mut response.answers {
            record.ttl = record.ttl.min(self.fake_ttl);
            let (RData::HTTPS(HTTPS(binding)) | RData::SVCB(binding)) = &mut record.data else {
                continue;
            };
            for (_, value) in &mut binding.svc_params {
                match value {
                    SvcParamValue::Ipv4Hint(hints) => {
                        hints.0.clear();
                        hints.0.extend(v4);
                    }
                    SvcParamValue::Ipv6Hint(hints) => {
                        hints.0.clear();
                        hints.0.extend(v6);
                    }
                    _ => {}
                }
            }
        }
    }
}

// A CNAME query asks for the alias itself. For other types collect links
// regardless of wire order and require a single owner for the final RRset.
fn validated_answer_ttl(question: &Query, answers: &[Record]) -> Option<u32> {
    let mut aliases = HashMap::new();
    let mut terminal = None;
    let mut ttl = u32::MAX;
    for record in answers {
        if record.record_type() == question.query_type() {
            if terminal.is_some_and(|name| name != &record.name) {
                return None;
            }
            terminal = Some(&record.name);
        } else if let RData::CNAME(CNAME(target)) = &record.data {
            if aliases.insert(&record.name, target).is_some() {
                return None;
            }
        } else {
            continue;
        }
        if record.dns_class != DNSClass::IN {
            return None;
        }
        ttl = ttl.min(record.ttl);
    }

    // Every link must be used exactly once, excluding cycles and stray aliases.
    let terminal = terminal?;
    let mut owner = question.name();
    while owner != terminal {
        owner = aliases.remove(owner)?;
    }
    aliases.is_empty().then_some(ttl)
}

// Don't let glue, aliases or unsolicited hints bypass routing for another host.
fn keep_extra(record: &Record) -> bool {
    let ty = record.record_type();
    !ty.is_dnssec()
        && !matches!(
            ty,
            RecordType::A
                | RecordType::AAAA
                | RecordType::CNAME
                | RecordType::HTTPS
                | RecordType::SVCB
        )
}

fn nodata(response: &mut Message) {
    // Preserve a negative SOA, but never turn a discarded answer into a referral.
    response.metadata.response_code = ResponseCode::NoError;
    response.answers.clear();
    response
        .authorities
        .retain(|r| r.record_type() == RecordType::SOA);
    response.additionals.clear();
}
