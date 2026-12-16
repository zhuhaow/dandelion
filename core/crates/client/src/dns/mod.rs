//! DNS message processing and the routing handler for a TUN inbound.

mod handler;

pub use handler::TunDnsHandler;

use hickory_proto::{
    op::{Edns, Header, Message, MessageType, OpCode, ResponseCode, DEFAULT_MAX_PAYLOAD_LEN},
    rr::{Record, RecordType},
    serialize::binary::{BinDecodable, BinDecoder, BinEncodable, BinEncoder},
    ProtoError,
};

#[cfg(test)]
mod tests;

/// Receives every valid, single-question query. Return a DNS error code for
/// failures (e.g. ServFail for an upstream timeout).
#[allow(async_fn_in_trait)] // Handlers may borrow single-threaded client state.
pub trait DnsHandler {
    /// Advertise recursion even when the server constructs an error response.
    const RECURSION_AVAILABLE: bool = false;

    async fn handle(&self, request: &Message) -> Result<Message, ResponseCode>;
}

/// Determines the wire size limit. TCP framing belongs to the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
}

pub struct DnsServer<H> {
    handler: H,
}

// Hickory can leave message signatures in the additional section depending
// on its enabled features. RRSIG signs record sets and is unrelated.
fn is_message_signature(record: &Record) -> bool {
    matches!(record.record_type(), RecordType::TSIG | RecordType::SIG)
}

impl<H: DnsHandler> DnsServer<H> {
    pub fn new(handler: H) -> Self {
        Self { handler }
    }

    /// Process one DNS message without any framing. Ignore incoming responses
    /// and packets without a readable header to avoid sending unsolicited replies.
    pub async fn handle_request(
        &self,
        packet: &[u8],
        transport: Transport,
    ) -> Result<Option<Vec<u8>>, ProtoError> {
        let mut decoder = BinDecoder::new(packet);
        let request = match Message::read(&mut decoder) {
            Ok(message) if decoder.is_empty() => message,
            _ => {
                let Ok(header) = Header::from_bytes(packet) else {
                    return Ok(None);
                };
                if header.message_type == MessageType::Response {
                    return Ok(None);
                }
                let mut error =
                    Message::error_msg(header.id, header.op_code, ResponseCode::FormErr);
                error.metadata.recursion_available = H::RECURSION_AVAILABLE;
                error.metadata.recursion_desired = header.recursion_desired;
                error.metadata.checking_disabled = header.checking_disabled;
                return error.to_vec().map(Some);
            }
        };

        let meta = request.metadata;
        if meta.message_type == MessageType::Response {
            return Ok(None);
        }
        let limit = match transport {
            Transport::Udp => request.max_payload().min(DEFAULT_MAX_PAYLOAD_LEN),
            Transport::Tcp => u16::MAX,
        };
        let result = if meta.op_code != OpCode::Query
            || request.signature.is_some()
            || request.additionals.iter().any(is_message_signature)
        {
            Err(ResponseCode::NotImp)
        } else if request.version() != 0 {
            Err(ResponseCode::BADVERS)
        } else if request.queries.len() != 1 || meta.truncation {
            Err(ResponseCode::FormErr)
        } else {
            self.handler.handle(&request).await
        };

        // A forwarded answer can have a different transaction ID and question
        // casing. Restore the client's envelope, including on handler errors.
        let mut response =
            result.unwrap_or_else(|code| Message::error_msg(meta.id, meta.op_code, code));
        // Without OPT only four bits survive, so BADVERS would become NoError.
        if request.edns.is_none() && response.metadata.response_code.high() != 0 {
            response = Message::error_msg(meta.id, meta.op_code, ResponseCode::ServFail);
        }
        response.metadata.id = meta.id;
        response.metadata.message_type = MessageType::Response;
        response.metadata.op_code = meta.op_code;
        response.metadata.recursion_available |= H::RECURSION_AVAILABLE;
        response.metadata.recursion_desired = meta.recursion_desired;
        response.metadata.checking_disabled = meta.checking_disabled;
        if request.queries.len() == 1 {
            response.queries = request.queries;
        }
        response.signature = None;
        response.additionals.retain(|record| {
            !is_message_signature(record) && record.record_type() != RecordType::OPT
        });
        // OPT options are hop-local. Do not echo upstream cookies or padding.
        response.edns = request.edns.map(|client| {
            let mut edns = Edns::new();
            edns.set_max_payload(DEFAULT_MAX_PAYLOAD_LEN)
                .set_dnssec_ok(client.version() == 0 && client.flags().dnssec_ok);
            edns
        });

        let mut bytes = Vec::with_capacity(512);
        let mut encoder = BinEncoder::new(&mut bytes);
        encoder.set_max_size(limit);
        response.emit(&mut encoder)?;
        Ok(Some(bytes))
    }
}
