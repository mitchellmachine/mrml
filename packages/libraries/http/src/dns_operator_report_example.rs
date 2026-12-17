//! Socket-free example of an operator report from one caller-owned DNS batch.

use core::time::Duration;

use crate::QuicError;
use crate::dns::{DiscoveryAnswer, DnsError, DnsName, DnsObservation, RecordType};
use mrml_runtime::{Text, mrml_format};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AddressOutcome {
    NotObserved,
    NameNotFound,
    NoRecords,
    RecordsPresent,
    TransportTimeout,
    ServerFailure,
    LookupFailed,
}

impl AddressOutcome {
    fn label(self) -> &'static str {
        match self {
            Self::NotObserved => "not-observed",
            Self::NameNotFound => "name-not-found",
            Self::NoRecords => "no-records",
            Self::RecordsPresent => "records-present",
            Self::TransportTimeout => "transport-timeout",
            Self::ServerFailure => "server-failure",
            Self::LookupFailed => "lookup-failed",
        }
    }
}

/// Read only observations from the caller's current batch. The question
/// check keeps results for other names and record types out of a report.
fn address_outcome(
    expected_name: &DnsName,
    record_type: RecordType,
    observation: Option<&DnsObservation>,
) -> AddressOutcome {
    let matching = observation.filter(|observation| {
        observation.question.record_type() == record_type
            && observation.question.name() == expected_name
    });
    match matching.map(|observation| &observation.answer) {
        None => AddressOutcome::NotObserved,
        Some(Ok(DiscoveryAnswer::Reply(reply))) if reply.is_nxdomain() => AddressOutcome::NameNotFound,
        Some(Ok(DiscoveryAnswer::Reply(reply))) if reply.records().next().is_none() => {
            AddressOutcome::NoRecords
        }
        Some(Ok(DiscoveryAnswer::Reply(_))) => AddressOutcome::RecordsPresent,
        Some(Err(DnsError::Quic(QuicError::SocketTimeout))) => AddressOutcome::TransportTimeout,
        Some(Err(DnsError::DnsFailure(2))) => AddressOutcome::ServerFailure,
        Some(_) => AddressOutcome::LookupFailed,
    }
}

fn aaaa_report(
    expected_name: &DnsName,
    observation: Option<&DnsObservation>,
    resolver_ipv6_expected: bool,
) -> Text {
    let outcome = address_outcome(expected_name, RecordType::Aaaa, observation).label();
    mrml_format!(
        "dns-observation|question=AAAA|resolver-ipv6-expected={resolver_ipv6_expected}|outcome={outcome}"
    )
}

/// One status per address family for a single caller-owned discovery batch.
struct AddressFamilyStatus {
    prefer_ipv6: bool,
    a: AddressOutcome,
    aaaa: AddressOutcome,
    closed_at: Option<Duration>,
}

impl AddressFamilyStatus {
    fn new(prefer_ipv6: bool) -> Self {
        Self {
            prefer_ipv6,
            a: AddressOutcome::NotObserved,
            aaaa: AddressOutcome::NotObserved,
            closed_at: None,
        }
    }

    fn observe(&mut self, expected_name: &DnsName, observation: &DnsObservation) {
        if self.closed_at.is_some() {
            return;
        }
        let record_type = observation.question.record_type();
        let slot = match record_type {
            RecordType::A => &mut self.a,
            RecordType::Aaaa => &mut self.aaaa,
            RecordType::Https => return,
        };
        let outcome = address_outcome(expected_name, record_type, Some(observation));
        if outcome != AddressOutcome::NotObserved {
            *slot = outcome;
        }
    }

    /// Close on a caller-observed Finished poll. Duplicate closure leaves
    /// the first elapsed time and both family outcomes intact.
    fn close(&mut self, elapsed: Duration) {
        if self.closed_at.is_none() {
            self.closed_at = Some(elapsed);
        }
    }

    fn walkthrough_line(&self) -> Text {
        let families = self.line();
        match self.closed_at {
            None => mrml_format!("{families}|request=open|route-diagnostics=unavailable"),
            Some(elapsed) => {
                let millis = elapsed.as_millis();
                mrml_format!(
                    "{families}|request=closed|closed-at-ms={millis}|route-diagnostics=unavailable"
                )
            }
        }
    }

    fn line(&self) -> Text {
        let preferred = if self.prefer_ipv6 { "ipv6" } else { "ipv4" };
        let a = self.a.label();
        let aaaa = self.aaaa.label();
        mrml_format!("dns-address-report|preferred-family={preferred}|a={a}|aaaa={aaaa}")
    }
}

pub(super) fn address_family_report(
    expected_name: &DnsName,
    a: Option<&DnsObservation>,
    aaaa: Option<&DnsObservation>,
    prefer_ipv6: bool,
) -> Text {
    AddressFamilyStatus {
        prefer_ipv6,
        a: address_outcome(expected_name, RecordType::A, a),
        aaaa: address_outcome(expected_name, RecordType::Aaaa, aaaa),
        closed_at: None,
    }
    .line()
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

#[test]
fn operator_walkthrough_freezes_closed_summary_in_either_reply_order() {
    use super::{
        DnsDiscovery, DnsDiscoveryPoll, DnsDiscoveryStatus, DnsQuestion, reply_from_answers,
        tests::authoritative_example_nxdomain,
    };

    let a = DnsQuestion::new("origin.example", RecordType::A).unwrap();
    let aaaa = DnsQuestion::new("origin.example", RecordType::Aaaa).unwrap();
    let https = DnsQuestion::new("origin.example", RecordType::Https).unwrap();

    for aaaa_first in [false, true] {
        let a_reply = DnsObservation {
            question: a.clone(),
            answer: Ok(DiscoveryAnswer::Reply(reply_from_answers(&a, &[&[192, 0, 2, 9]]))),
        };
        let aaaa_reply = DnsObservation {
            question: aaaa.clone(),
            answer: Ok(DiscoveryAnswer::Reply(authoritative_example_nxdomain(&aaaa))),
        };
        let https_reply = DnsObservation {
            question: https.clone(),
            answer: Ok(DiscoveryAnswer::Reply(reply_from_answers(&https, &[]))),
        };
        let (send, receive) = mrml_runtime::blocking_channel(1);
        let mut batch = DnsDiscovery::with_queued_answers_for_test(receive);
        let mut report = AddressFamilyStatus::new(true);
        assert!(matches!(batch.poll_answer().unwrap(), DnsDiscoveryPoll::Pending));
        assert_eq!(
            report.walkthrough_line().as_str(),
            concat!(
                "dns-address-report|preferred-family=ipv6|a=not-observed|aaaa=not-observed",
                "|request=open|route-diagnostics=unavailable",
            )
        );

        let expected_partial = if aaaa_first {
            "dns-address-report|preferred-family=ipv6|a=not-observed|aaaa=name-not-found"
        } else {
            "dns-address-report|preferred-family=ipv6|a=records-present|aaaa=not-observed"
        };
        let (first, second) = if aaaa_first { (aaaa_reply, a_reply) } else { (a_reply, aaaa_reply) };
        let expected_final =
            "dns-address-report|preferred-family=ipv6|a=records-present|aaaa=name-not-found";
        let mut deliver = |observation, expected| {
            assert!(send.try_send(observation).is_ok());
            let DnsDiscoveryPoll::Answer(observed) = batch.poll_answer().unwrap() else {
                panic!("expected a queued observation");
            };
            report.observe(a.name(), &observed);
            assert_eq!(
                report.walkthrough_line(),
                mrml_format!("{expected}|request=open|route-diagnostics=unavailable")
            );
            observed
        };
        deliver(first, expected_partial);
        deliver(https_reply, expected_partial);
        let duplicate = deliver(second, expected_final);

        assert!(matches!(batch.poll_answer().unwrap(), DnsDiscoveryPoll::Finished));
        assert_eq!(batch.status(), DnsDiscoveryStatus::Exhausted);
        report.close(Duration::from_millis(25));
        let closed = report.walkthrough_line();
        assert_eq!(
            closed.as_str(),
            concat!(
                "dns-address-report|preferred-family=ipv6|a=records-present|aaaa=name-not-found",
                "|request=closed|closed-at-ms=25|route-diagnostics=unavailable",
            )
        );

        // Model callbacks already queued at the caller, outside the finished
        // discovery batch. A repeated completion and a late timeout both
        // leave the displayed summary and the original closing time alone.
        report.observe(a.name(), &duplicate);
        assert_eq!(report.walkthrough_line(), closed);
        report.observe(
            a.name(),
            &DnsObservation {
                question: a.clone(),
                answer: Err(DnsError::Quic(QuicError::SocketTimeout)),
            },
        );
        assert_eq!(report.walkthrough_line(), closed);
        report.close(Duration::from_millis(40));
        assert_eq!(report.walkthrough_line(), closed);
        assert_eq!(
            (report.a, report.aaaa),
            (AddressOutcome::RecordsPresent, AddressOutcome::NameNotFound)
        );
    }
}
