use super::*;
use hickory_proto::{
    op::Query,
    rr::{
        rdata::{tsig::TsigAlgorithm, A, TSIG},
        DNSClass, Name, RData,
    },
};
use std::cell::Cell;

fn query() -> Message {
    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii("Example.org.").unwrap(),
        RecordType::A,
    ));
    message
}

#[derive(Default)]
struct Handler {
    calls: Cell<usize>,
    answers: usize,
    reply: Option<Result<Message, ResponseCode>>,
}

impl DnsHandler for Handler {
    async fn handle(&self, request: &Message) -> Result<Message, ResponseCode> {
        self.calls.set(self.calls.get() + 1);
        tokio::task::yield_now().await;
        if let Some(reply) = &self.reply {
            return reply.clone();
        }
        let mut response = Message::response(!request.metadata.id, OpCode::Query);
        let mut question = request.queries[0].clone();
        question.set_name(question.name().to_lowercase());
        response.add_query(question);
        for i in 0..self.answers {
            response.add_answer(Record::from_rdata(
                request.queries[0].name().clone(),
                42,
                RData::A(A::new(192, 0, 2, i as u8)),
            ));
        }
        Ok(response)
    }
}

async fn exchange(server: &DnsServer<Handler>, request: &Message, transport: Transport) -> Message {
    let bytes = server
        .handle_request(&request.to_vec().unwrap(), transport)
        .await
        .unwrap()
        .unwrap();
    if matches!(transport, Transport::Udp) {
        assert!(bytes.len() <= request.max_payload().min(DEFAULT_MAX_PAYLOAD_LEN) as usize);
    }
    let response = Message::from_vec(&bytes).unwrap();
    assert_eq!(response.metadata.message_type, MessageType::Response);
    assert_eq!(response.metadata.id, request.metadata.id);
    assert_eq!(
        response.metadata.recursion_desired,
        request.metadata.recursion_desired
    );
    assert_eq!(
        response.metadata.checking_disabled,
        request.metadata.checking_disabled
    );
    response
}

#[tokio::test]
async fn concurrent_identical_queries_both_reach_handler() {
    let server = DnsServer::new(Handler {
        answers: 1,
        ..Default::default()
    });
    let request = query();
    let (a, b) = tokio::join!(
        exchange(&server, &request, Transport::Udp),
        exchange(&server, &request, Transport::Udp)
    );
    assert_eq!(server.handler.calls.get(), 2);
    assert_eq!(a, b);
    assert_eq!(a.queries, request.queries);
    assert!(a.queries[0].name().eq_case(request.queries[0].name()));
    assert_eq!(a.answers[0].ttl, 42);
    assert!(a.edns.is_none());
}

#[tokio::test]
async fn handler_error_preserves_question_and_edns() {
    let server = DnsServer::new(Handler {
        reply: Some(Err(ResponseCode::ServFail)),
        ..Default::default()
    });
    let mut request = query();
    request.metadata.checking_disabled = true;
    let mut edns = Edns::new();
    edns.set_dnssec_ok(true);
    request.set_edns(edns);
    let response = exchange(&server, &request, Transport::Udp).await;
    assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(response.queries, request.queries);
    assert!(response.edns.unwrap().flags().dnssec_ok);
    assert_eq!(server.handler.calls.get(), 1);
}

#[tokio::test]
async fn invalid_requests_bypass_handler() {
    let server = DnsServer::new(Handler::default());
    let mut multiple = query();
    multiple.add_query(Query::new());
    let mut unsupported = query();
    unsupported.metadata.op_code = OpCode::Status;
    let mut truncated = query();
    truncated.metadata.truncation = true;
    for (request, code) in [
        (truncated, ResponseCode::FormErr),
        (Message::query(), ResponseCode::FormErr),
        (multiple, ResponseCode::FormErr),
        (unsupported, ResponseCode::NotImp),
    ] {
        let response = exchange(&server, &request, Transport::Udp).await;
        assert_eq!(response.metadata.response_code, code);
    }
    for mut request in [Message::query(), query()] {
        let mut edns = Edns::new();
        edns.set_version(1).set_dnssec_ok(true);
        request.set_edns(edns);
        let response = exchange(&server, &request, Transport::Udp).await;
        assert_eq!(u16::from(response.metadata.response_code), 16);
        assert_eq!(response.version(), 0);
        assert!(!response.edns.unwrap().flags().dnssec_ok);
    }
    assert_eq!(server.handler.calls.get(), 0);
}

#[tokio::test]
async fn malformed_body_gets_formerr_but_short_headers_and_responses_are_ignored() {
    let server = DnsServer::new(Handler::default());
    let mut request = query();
    request.metadata.checking_disabled = true;
    let mut bytes = request.to_vec().unwrap();
    for packet in [
        &bytes[..5],
        &Message::response(1, OpCode::Query).to_vec().unwrap(),
    ] {
        assert!(server
            .handle_request(packet, Transport::Udp)
            .await
            .unwrap()
            .is_none());
    }
    let end = bytes.len();
    bytes.push(0);
    for packet in [&bytes[..end - 1], &bytes[..]] {
        let reply = server
            .handle_request(packet, Transport::Udp)
            .await
            .unwrap()
            .unwrap();
        let response = Message::from_vec(&reply).unwrap();
        assert_eq!(response.metadata.response_code, ResponseCode::FormErr);
        assert_eq!(response.metadata.id, request.metadata.id);
        assert!(response.metadata.checking_disabled);
    }
    request.metadata.message_type = MessageType::Response;
    let response = request.to_vec().unwrap();
    assert!(server
        .handle_request(&response[..end - 1], Transport::Udp)
        .await
        .unwrap()
        .is_none());
    assert_eq!(server.handler.calls.get(), 0);
}

#[tokio::test]
async fn udp_respects_both_payload_limits_and_tcp_ignores_them() {
    let server = DnsServer::new(Handler {
        answers: 100,
        ..Default::default()
    });
    let mut request = query();
    let plain = exchange(&server, &request, Transport::Udp).await;
    assert!(plain.metadata.truncation);
    let mut edns = Edns::new();
    for size in [256, 600] {
        edns.set_max_payload(size);
        request.set_edns(edns.clone());
        let reply = exchange(&server, &request, Transport::Udp).await;
        assert!(reply.metadata.truncation);
        assert_eq!(reply.max_payload(), DEFAULT_MAX_PAYLOAD_LEN);
        assert_eq!(reply.answers.len() > plain.answers.len(), size > 512);
    }
    edns.set_max_payload(4096);
    request.set_edns(edns);
    let larger = exchange(&server, &request, Transport::Udp).await;
    assert!(larger.metadata.truncation);
    assert!(larger.answers.len() > plain.answers.len());
    assert_eq!(larger.max_payload(), DEFAULT_MAX_PAYLOAD_LEN);
    let full = exchange(&server, &request, Transport::Tcp).await;
    assert!(!full.metadata.truncation);
    assert_eq!(full.answers.len(), 100);
}

#[tokio::test]
async fn extended_errors_require_edns() {
    let mut upstream = Message::error_msg(1, OpCode::Query, ResponseCode::BADCOOKIE);
    upstream.add_answer(Record::from_rdata(
        Name::root(),
        42,
        RData::A(A::new(192, 0, 2, 1)),
    ));
    for result in [Err(ResponseCode::BADVERS), Ok(upstream)] {
        let server = DnsServer::new(Handler {
            reply: Some(result),
            ..Default::default()
        });
        let request = query();
        let reply = exchange(&server, &request, Transport::Udp).await;
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(reply.queries, request.queries);
        assert!(reply.answers.is_empty());
        assert!(reply.edns.is_none());
    }
}

#[tokio::test]
async fn message_signatures_are_rejected_on_input_and_removed_from_answers() {
    let mut request = query();
    let mut signature = Record::from_rdata(
        Name::from_ascii("key.example.").unwrap(),
        0,
        RData::TSIG(TSIG::new(
            TsigAlgorithm::HmacSha256,
            0,
            300,
            vec![0; 32],
            request.metadata.id,
            None,
            vec![],
        )),
    );
    signature.dns_class = DNSClass::ANY;
    // Without DNSSEC Hickory represents SIG(0) as opaque data.
    let mut sig = Record::from_rdata(
        Name::root(),
        0,
        RData::Unknown {
            code: RecordType::SIG,
            rdata: hickory_proto::rr::rdata::NULL::with(vec![0; 20]),
        },
    );
    sig.dns_class = DNSClass::ANY;
    for record in [signature, sig] {
        let mut upstream = Message::response(1, OpCode::Query);
        upstream.add_additional(record.clone());
        let server = DnsServer::new(Handler {
            reply: Some(Ok(upstream)),
            ..Default::default()
        });
        let reply = exchange(&server, &request, Transport::Udp).await;
        assert!(reply.additionals.is_empty());
        assert!(reply.signature.is_none());
        request.additionals = vec![record];
        let reply = exchange(&server, &request, Transport::Udp).await;
        assert_eq!(reply.metadata.response_code, ResponseCode::NotImp);
        assert_eq!(server.handler.calls.get(), 1);
        request.additionals.clear();
    }
}
