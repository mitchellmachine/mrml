//! Socket-free example of an operator report from one caller-owned DNS batch.

use crate::QuicError;
use crate::dns::{DiscoveryAnswer, DnsError, DnsName, DnsObservation, RecordType};
use mrml_runtime::{Text, mrml_format};

/// Read only observations from the caller's current batch. The question
/// check keeps results for other names and record types out of a report.
fn address_outcome(
    expected_name: &DnsName,
    record_type: RecordType,
    observation: Option<&DnsObservation>,
) -> &'static str {
    let matching = observation.filter(|observation| {
        observation.question.record_type() == record_type
            && observation.question.name() == expected_name
    });
    match matching.map(|observation| &observation.answer) {
        None => "not-observed",
        Some(Ok(DiscoveryAnswer::Reply(reply))) if reply.is_nxdomain() => "name-not-found",
        Some(Ok(DiscoveryAnswer::Reply(reply))) if reply.records().next().is_none() => "no-records",
        Some(Ok(DiscoveryAnswer::Reply(_))) => "records-present",
        Some(Err(DnsError::Quic(QuicError::SocketTimeout))) => "transport-timeout",
        Some(Err(DnsError::DnsFailure(2))) => "server-failure",
        Some(_) => "lookup-failed",
    }
}

fn aaaa_report(
    expected_name: &DnsName,
    observation: Option<&DnsObservation>,
    resolver_ipv6_expected: bool,
) -> Text {
    let outcome = address_outcome(expected_name, RecordType::Aaaa, observation);
    mrml_format!(
        "dns-observation|question=AAAA|resolver-ipv6-expected={resolver_ipv6_expected}|outcome={outcome}"
    )
}

pub(super) fn address_family_report(
    expected_name: &DnsName,
    a: Option<&DnsObservation>,
    aaaa: Option<&DnsObservation>,
    prefer_ipv6: bool,
) -> Text {
    let preferred = if prefer_ipv6 { "ipv6" } else { "ipv4" };
    let a = address_outcome(expected_name, RecordType::A, a);
    let aaaa = address_outcome(expected_name, RecordType::Aaaa, aaaa);
    mrml_format!("dns-address-report|preferred-family={preferred}|a={a}|aaaa={aaaa}")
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
    let server_failure = DnsObservation {
        question: question.clone(),
        answer: Err(DnsError::DnsFailure(2)),
    };
    let other_failure = DnsObservation {
        question: question.clone(),
        answer: Err(DnsError::DnsFailure(5)),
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
        (Some(&server_failure), "server-failure"),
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

#[test]
fn operator_family_report_retains_a_across_distinct_aaaa_outcomes() {
    use super::{
        DnsDiscovery, DnsQuestion, reply_from_answers, tests::authoritative_example_nxdomain,
    };

    let a_question = DnsQuestion::new("origin.example", RecordType::A).unwrap();
    let aaaa_question = DnsQuestion::new("origin.example", RecordType::Aaaa).unwrap();
    let name = a_question.name();

    for aaaa_first in [false, true] {
        let cases = [
            (
                Ok(DiscoveryAnswer::Reply(reply_from_answers(&aaaa_question, &[]))),
                "no-records",
            ),
            (
                Ok(DiscoveryAnswer::Reply(authoritative_example_nxdomain(&aaaa_question))),
                "name-not-found",
            ),
            (
                Err(DnsError::Quic(QuicError::SocketTimeout)),
                "transport-timeout",
            ),
        ];
        for (aaaa_result, aaaa_outcome) in cases {
            // Independent replies can reflect different DNS state. Keep the
            // A observation even when the AAAA lookup reports NXDOMAIN.
            let a_answer = DnsObservation {
                question: a_question.clone(),
                answer: Ok(DiscoveryAnswer::Reply(reply_from_answers(
                    &a_question,
                    &[&[192, 0, 2, 9]],
                ))),
            };
            let aaaa_answer = DnsObservation {
                question: aaaa_question.clone(),
                answer: aaaa_result,
            };
            let (send, receive) = mrml_runtime::blocking_channel(2);
            let answers = if aaaa_first { [aaaa_answer, a_answer] } else { [a_answer, aaaa_answer] };
            for answer in answers {
                assert!(send.try_send(answer).is_ok());
            }

            let mut batch = DnsDiscovery::with_queued_answers_for_test(receive);
            let first = batch.next_answer().unwrap().unwrap();
            let (a, aaaa, a_label, aaaa_label) = if aaaa_first {
                (None, Some(&first), "not-observed", aaaa_outcome)
            } else {
                (Some(&first), None, "records-present", "not-observed")
            };
            assert_eq!(
                address_family_report(name, a, aaaa, true),
                mrml_format!("dns-address-report|preferred-family=ipv6|a={a_label}|aaaa={aaaa_label}")
            );

            let second = batch.next_answer().unwrap().unwrap();
            let (a, aaaa) = if aaaa_first { (&second, &first) } else { (&first, &second) };
            for (prefer_ipv6, preferred) in [(false, "ipv4"), (true, "ipv6")] {
                assert_eq!(
                    address_family_report(name, Some(a), Some(aaaa), prefer_ipv6),
                    mrml_format!(
                        "dns-address-report|preferred-family={preferred}|a=records-present|aaaa={aaaa_outcome}"
                    )
                );
            }
        }
    }
}

#[test]
fn operator_family_report_preserves_aaaa_alongside_a_servfail() {
    use super::{DnsDiscovery, DnsQuestion, DnsReply, reply_from_answers, tests::wire_reply_from_answers};

    let a = DnsQuestion::new("origin.example", RecordType::A).unwrap();
    let aaaa = DnsQuestion::new("origin.example", RecordType::Aaaa).unwrap();
    let address = core::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets();
    for aaaa_first in [false, true] {
        let mut packet = wire_reply_from_answers(&a, &[]);
        packet[3] = 0x82; // SERVFAIL.
        let result = DnsReply::parse(&a, packet).map(DiscoveryAnswer::Reply);
        assert!(matches!(&result, Err(DnsError::DnsFailure(2))));
        let failed = DnsObservation { question: a.clone(), answer: result };
        let positive = DnsObservation {
            question: aaaa.clone(),
            answer: Ok(DiscoveryAnswer::Reply(reply_from_answers(&aaaa, &[&address]))),
        };
        let (send, receive) = mrml_runtime::blocking_channel(2);
        for observation in if aaaa_first { [positive, failed] } else { [failed, positive] } {
            assert!(send.try_send(observation).is_ok());
        }
        let mut batch = DnsDiscovery::with_queued_answers_for_test(receive);
        let first = batch.next_answer().unwrap().unwrap();
        let (seen_a, seen_aaaa, expected) = if aaaa_first {
            (None, Some(&first), "a=not-observed|aaaa=records-present")
        } else {
            (Some(&first), None, "a=server-failure|aaaa=not-observed")
        };
        assert_eq!(
            address_family_report(a.name(), seen_a, seen_aaaa, false),
            mrml_format!("dns-address-report|preferred-family=ipv4|{expected}")
        );

        let second = batch.next_answer().unwrap().unwrap();
        let (failed, positive) = if aaaa_first { (&second, &first) } else { (&first, &second) };
        assert_eq!(
            address_family_report(a.name(), Some(failed), Some(positive), false).as_str(),
            "dns-address-report|preferred-family=ipv4|a=server-failure|aaaa=records-present"
        );
    }
}
