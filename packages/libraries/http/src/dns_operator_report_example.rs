//! Socket-free example of an operator report from one caller-owned DNS batch.

use crate::QuicError;
use crate::dns::{DiscoveryAnswer, DnsError, DnsName, DnsObservation, RecordType};
use mrml_runtime::{Text, mrml_format};

/// Read only observations from the caller's current batch. The question
/// check keeps results for other names and record types out of this report.
fn aaaa_report(
    expected_name: &DnsName,
    observation: Option<&DnsObservation>,
    resolver_ipv6_expected: bool,
) -> Text {
    let matching = observation.filter(|observation| {
        observation.question.record_type() == RecordType::Aaaa
            && observation.question.name() == expected_name
    });
    let outcome = match matching.map(|observation| &observation.answer) {
        None => "not-observed",
        Some(Ok(DiscoveryAnswer::Reply(reply))) if reply.is_nxdomain() => "name-not-found",
        Some(Ok(DiscoveryAnswer::Reply(reply))) if reply.records().next().is_none() => "no-records",
        Some(Ok(DiscoveryAnswer::Reply(_))) => "records-present",
        Some(Err(DnsError::Quic(QuicError::SocketTimeout))) => "transport-timeout",
        Some(_) => "lookup-failed",
    };
    mrml_format!(
        "dns-observation|question=AAAA|resolver-ipv6-expected={resolver_ipv6_expected}|outcome={outcome}"
    )
}

#[test]
fn operator_aaaa_report_preserves_negative_and_unavailable_results() {
    use super::{DnsDiscovery, DnsQuestion, DnsReply, reply_from_answers, tests::wire_reply_from_answers};

    let question = DnsQuestion::new("origin.example", RecordType::Aaaa).unwrap();
    let report = |observation| aaaa_report(question.name(), observation, true);
    let read_current_batch = |observation| {
        let (sender, receiver) = mrml_runtime::blocking_channel(1);
        assert!(sender.try_send(observation).is_ok());
        let mut discovery = DnsDiscovery::with_queued_answers_for_test(receiver);
        discovery.next_answer().unwrap().unwrap()
    };

    let empty = read_current_batch(DnsObservation {
        question: question.clone(),
        answer: Ok(DiscoveryAnswer::Reply(reply_from_answers(&question, &[]))),
    });
    let mut packet = wire_reply_from_answers(&question, &[]);
    packet[3] = 0x83;
    let missing = DnsObservation {
        question: question.clone(),
        answer: Ok(DiscoveryAnswer::Reply(DnsReply::parse(&question, packet).unwrap())),
    };
    let timeout = read_current_batch(DnsObservation {
        question: question.clone(),
        answer: Err(DnsError::Quic(QuicError::SocketTimeout)),
    });
    let other_failure = DnsObservation {
        question: question.clone(),
        answer: Err(DnsError::DnsFailure(2)),
    };
    let other_name = DnsObservation {
        question: DnsQuestion::new("other.example", RecordType::Aaaa).unwrap(),
        answer: Err(DnsError::Quic(QuicError::SocketTimeout)),
    };
    let other_family = DnsObservation {
        question: DnsQuestion::new("origin.example", RecordType::A).unwrap(),
        answer: Err(DnsError::Quic(QuicError::SocketTimeout)),
    };
    let address = core::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets();
    let positive = DnsObservation {
        question: question.clone(),
        answer: Ok(DiscoveryAnswer::Reply(reply_from_answers(&question, &[&address]))),
    };

    for (observation, expected) in [
        (None, "not-observed"),
        (Some(&other_name), "not-observed"),
        (Some(&other_family), "not-observed"),
        (Some(&empty), "no-records"),
        (Some(&missing), "name-not-found"),
        (Some(&timeout), "transport-timeout"),
        (Some(&other_failure), "lookup-failed"),
        (Some(&positive), "records-present"),
    ] {
        assert_eq!(
            report(observation),
            mrml_format!("dns-observation|question=AAAA|resolver-ipv6-expected=true|outcome={expected}")
        );
    }
    assert_eq!(
        aaaa_report(question.name(), Some(&empty), false).as_str(),
        "dns-observation|question=AAAA|resolver-ipv6-expected=false|outcome=no-records"
    );
}
