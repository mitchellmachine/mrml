//! DNS discovery for the Happy Eyeballs v3 work. No destination is dialed here.

use super::{
    DnsError, DnsName, DnsQuestion, DnsRecord, DnsReply, DohResolver, DoqResolver, RecordType,
};
use crate::Url;
use crate::direct_socket::SocketRoute;
use crate::service_binding::{ServiceBinding, ServiceBindingMode};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use core::time::Duration;
use mrml_runtime::{
    IoBudget, JoinHandle, Receiver, Shared, TryRecvError, Vector, blocking_channel, fill_random,
    spawn_joinable,
};

const QUESTION_COUNT: usize = 3;
const MAX_ACTIVE_DISCOVERIES: usize = 8;
const MAX_SERVICE_ALIASES: usize = 8;
static ACTIVE_DISCOVERIES: AtomicUsize = AtomicUsize::new(0);

/// Exactly one caller-configured, authenticated DNS transport. There is no
/// implicit change of resolver or fallback to cleartext or system DNS.
pub enum EncryptedResolver {
    Https(DohResolver),
    Quic(DoqResolver),
}

impl EncryptedResolver {
    pub(crate) fn query_bounded(
        &self,
        question: &DnsQuestion,
        budget: mrml_runtime::IoBudget,
        sockets: &SocketRoute,
    ) -> Result<DnsReply, DnsError> {
        match self {
            Self::Https(resolver) => resolver.query_bounded(question, budget, sockets),
            Self::Quic(resolver) => resolver.query_bounded(question, budget, sockets),
        }
    }

    pub fn query(&self, question: &DnsQuestion) -> Result<DnsReply, DnsError> {
        match self {
            Self::Https(resolver) => resolver.query(question),
            Self::Quic(resolver) => resolver.query(question),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiscoveryError {
    Question(DnsError),
    Busy,
    WorkerStart,
    WorkerExited,
}

pub enum DiscoveryAnswer {
    Reply(DnsReply),
    /// HTTPS AliasMode returned the root target. This is not NXDOMAIN.
    ServiceUnavailable,
}

pub struct DnsObservation {
    pub question: DnsQuestion,
    pub answer: Result<DiscoveryAnswer, DnsError>,
}

pub enum DnsDiscoveryPoll {
    Pending,
    Answer(DnsObservation),
    Finished,
}

/// Caller-visible progress of a discovery batch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsDiscoveryStatus {
    /// No stop was requested and some expected observations remain unread.
    Active,
    /// All observations were consumed without a stop request.
    Exhausted,
    /// A stop was requested. Workers may still finish and leave observations.
    StopRequested,
}

struct Permit;
impl Permit {
    fn acquire() -> Result<Self, DiscoveryError> {
        let mut active = ACTIVE_DISCOVERIES.load(Ordering::Acquire);
        loop {
            if active >= MAX_ACTIVE_DISCOVERIES {
                return Err(DiscoveryError::Busy);
            }
            match ACTIVE_DISCOVERIES.compare_exchange_weak(
                active,
                active + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(Self),
                Err(current) => active = current,
            }
        }
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        ACTIVE_DISCOVERIES.fetch_sub(1, Ordering::Release);
    }
}

/// Owns one bounded batch of independent HTTPS, AAAA, and A DNS lookups.
/// Results become visible in completion order. This does not authorize or
/// rank destinations, choose a connection, or change any default DNS route.
pub struct DnsDiscovery {
    answers: Receiver<DnsObservation>,
    remaining: usize,
    stop: Shared<AtomicBool>,
    workers: [Option<JoinHandle>; QUESTION_COUNT],
}

impl DnsDiscovery {
    /// Starts up to three joinable workers, all using the same encrypted
    /// resolver. Only the hostname and service port determine DNS questions;
    /// the HTTP path and request data are not passed to the resolver.
    pub fn start(
        origin: &Url,
        resolver: Shared<EncryptedResolver>,
    ) -> Result<Self, DiscoveryError> {
        Self::start_with(origin, None, move |question| resolver.query(question))
    }

    fn start_with<F>(
        origin: &Url,
        budget: Option<IoBudget>,
        query: F,
    ) -> Result<Self, DiscoveryError>
    where
        F: Fn(&DnsQuestion) -> Result<DnsReply, DnsError> + Send + Sync + 'static,
    {
        let questions = [
            DnsQuestion::for_https_origin(origin),
            DnsQuestion::new(&origin.host, RecordType::Aaaa),
            DnsQuestion::new(&origin.host, RecordType::A),
        ];
        let [https, aaaa, a] = questions;
        let questions = [
            https.map_err(DiscoveryError::Question)?,
            aaaa.map_err(DiscoveryError::Question)?,
            a.map_err(DiscoveryError::Question)?,
        ];
        let permit = Shared::new(Permit::acquire()?);
        let (sender, answers) = blocking_channel(QUESTION_COUNT);
        let query = Shared::new(query);
        let mut batch = Self {
            answers,
            remaining: QUESTION_COUNT,
            stop: Shared::new(AtomicBool::new(false)),
            workers: [None, None, None],
        };
        for (slot, question) in batch.workers.iter_mut().zip(questions) {
            let query = query.clone();
            let sender = sender.clone();
            let stop = batch.stop.clone();
            let permit = permit.clone();
            let budget = budget.clone();
            let worker = spawn_joinable(move || {
                let _permit = permit;
                let mut question = question;
                let elapsed = || budget.as_ref().map(IoBudget::elapsed);
                let answer = find_answer(&mut question, &stop, elapsed, &*query);
                let _ = sender.try_send(DnsObservation { question, answer });
            })
            .map_err(|_| DiscoveryError::WorkerStart)?;
            *slot = Some(worker);
        }
        Ok(batch)
    }

    #[cfg(test)]
    pub(crate) fn start_for_test<F>(
        origin: &Url,
        budget: IoBudget,
        query: F,
    ) -> Result<Self, DiscoveryError>
    where
        F: Fn(&DnsQuestion) -> Result<DnsReply, DnsError> + Send + Sync + 'static,
    {
        Self::start_with(origin, Some(budget), query)
    }

    #[cfg(test)]
    pub(crate) fn with_queued_answers_for_test(answers: Receiver<DnsObservation>) -> Self {
        Self {
            answers,
            remaining: QUESTION_COUNT,
            stop: Shared::new(AtomicBool::new(false)),
            workers: [None, None, None],
        }
    }


    /// Reads batch status without consuming an observation or joining a worker.
    /// A stop request takes precedence, including after the batch is drained.
    /// Use the answer methods for observation delivery and worker errors.
    pub fn status(&self) -> DnsDiscoveryStatus {
        if self.stop.load(Ordering::Acquire) {
            DnsDiscoveryStatus::StopRequested
        } else if self.remaining == 0 {
            DnsDiscoveryStatus::Exhausted
        } else {
            DnsDiscoveryStatus::Active
        }
    }

    /// Wait for the next independent result, not for all lookups.
    pub fn next_answer(&mut self) -> Result<Option<DnsObservation>, DiscoveryError> {
        if self.remaining == 0 {
            return Ok(None);
        }
        let answer = self
            .answers
            .recv()
            .map_err(|_| DiscoveryError::WorkerExited)?;
        self.remaining -= 1;
        Ok(Some(answer))
    }

    pub fn poll_answer(&mut self) -> Result<DnsDiscoveryPoll, DiscoveryError> {
        if self.remaining == 0 {
            return Ok(DnsDiscoveryPoll::Finished);
        }
        match self.answers.try_recv() {
            Ok(answer) => {
                self.remaining -= 1;
                Ok(DnsDiscoveryPoll::Answer(answer))
            }
            Err(TryRecvError::Empty) => Ok(DnsDiscoveryPoll::Pending),
            Err(TryRecvError::Disconnected) => Err(DiscoveryError::WorkerExited),
        }
    }

    /// Prevent another query once the current socket operation returns. This
    /// does not interrupt a blocking native socket call already in progress.
    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::Release);
    }

    pub(crate) fn stop_and_join(&mut self) -> Result<(), DiscoveryError> {
        self.request_stop();
        let mut clean = true;
        for worker in &mut self.workers {
            if let Some(worker) = worker.take() {
                clean &= worker.join();
            }
        }
        if clean {
            Ok(())
        } else {
            Err(DiscoveryError::WorkerExited)
        }
    }
}

impl Drop for DnsDiscovery {
    fn drop(&mut self) {
        let _ = self.stop_and_join();
    }
}

pub(crate) fn start_bounded_discovery(
    origin: &Url,
    resolver: Shared<EncryptedResolver>,
    budget: IoBudget,
    sockets: SocketRoute,
) -> Result<DnsDiscovery, DiscoveryError> {
    DnsDiscovery::start_with(origin, Some(budget.clone()), move |question| {
        resolver.query_bounded(question, budget.clone(), &sockets)
    })
}

fn find_answer<F>(
    question: &mut DnsQuestion,
    stop: &AtomicBool,
    elapsed: impl Fn() -> Option<Duration>,
    query: &F,
) -> Result<DiscoveryAnswer, DnsError>
where
    F: Fn(&DnsQuestion) -> Result<DnsReply, DnsError>,
{
    let mut seen = Vector::new();
    let mut hops = 0;
    let mut alias_ttl = None;
    let mut expires_at: Option<Duration> = None;
    loop {
        if stop.load(Ordering::Acquire) {
            return Err(DnsError::DiscoveryCancelled);
        }
        let mut reply = query(question)?;
        if let Some(received) = elapsed() {
            reply.stamp_discovery_receipt(received);
        }
        if question.record_type != RecordType::Https {
            return Ok(DiscoveryAnswer::Reply(reply));
        }
        // All observations are on this request's owner-local clock. A
        // zero-TTL answer can be used in this one call, without extending
        // a positive lifetime already observed for another hop.
        if let Some(expiry) = reply.discovery_expires_at() {
            expires_at = Some(expires_at.map_or(expiry, |previous| previous.min(expiry)));
        }

        let Some(alias) = select_alias(&reply)? else {
            reply.limit_ttl(alias_ttl);
            reply.discovery_expires_at = expires_at;
            return Ok(DiscoveryAnswer::Reply(reply));
        };
        alias_ttl = super::min_ttl(alias_ttl, reply.minimum_ttl());
        if alias.target_is_root() {
            return Ok(DiscoveryAnswer::ServiceUnavailable);
        }
        if hops == MAX_SERVICE_ALIASES {
            return Err(DnsError::Limit);
        }

        let target = answer_https_target(alias)?;
        if target == question.name
            || &target == reply.canonical_name()
            || seen.contains(&target)
            || seen.contains(reply.canonical_name())
        {
            return Err(DnsError::AliasLoop);
        }
        seen.try_push(question.name.clone())
            .map_err(|_| DnsError::Allocation)?;
        if reply.canonical_name() != &question.name {
            seen.try_push(reply.canonical_name().clone())
                .map_err(|_| DnsError::Allocation)?;
        }
        // Use the target verbatim as the next HTTPS QNAME. Never reapply an
        // origin port prefix or change the caller's HTTP/TLS authority.
        question.name = target;
        hops += 1;
    }
}

fn select_alias(reply: &DnsReply) -> Result<Option<ServiceBinding<'_>>, DnsError> {
    let aliases = || {
        reply.records().filter_map(|record| match record {
            DnsRecord::Https(binding) if binding.mode() == ServiceBindingMode::Alias => {
                Some(binding)
            }
            _ => None,
        })
    };
    let count = aliases().count();
    if count < 2 {
        return Ok(aliases().next());
    }
    Ok(aliases().nth(sample_record_index(count)?))
}

pub(crate) fn sample_record_index(count: usize) -> Result<usize, DnsError> {
    // Uniform sampling within this RRset without persistent preferences.
    let count = u32::try_from(count).map_err(|_| DnsError::Limit)?;
    if count == 0 {
        return Err(DnsError::Limit);
    }
    let limit = u32::MAX - u32::MAX % count;
    for _ in 0..16 {
        let mut bytes = [0; 4];
        fill_random(&mut bytes).map_err(|_| DnsError::Random)?;
        let draw = u32::from_ne_bytes(bytes);
        if draw < limit {
            return Ok((draw % count) as usize);
        }
    }
    Err(DnsError::Random)
}

pub(crate) fn answer_https_target(binding: ServiceBinding<'_>) -> Result<DnsName, DnsError> {
    let mut target = DnsName::empty();
    for label in binding.target_labels() {
        if !label
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(DnsError::InvalidName);
        }
        target.push_label(label)?;
    }
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{HEADER_LEN, MAX_NAME};

    fn answer(question: &DnsQuestion, records: &[&[u8]]) -> DnsReply {
        answer_with_ttl(question, records, 60)
    }

    fn answer_with_ttl(question: &DnsQuestion, records: &[&[u8]], ttl: u32) -> DnsReply {
        let mut message = [0; HEADER_LEN + MAX_NAME + 4];
        let size = question.encode(&mut message);
        message[2..4].copy_from_slice(&[0x81, 0x80]);
        message[6..8].copy_from_slice(&(records.len() as u16).to_be_bytes());
        let mut packet = Vector::new();
        packet.try_extend_from_slice(&message[..size]).unwrap();
        for record in records {
            packet.try_extend_from_slice(&[0xc0, 12]).unwrap();
            packet
                .try_extend_from_slice(&(question.record_type() as u16).to_be_bytes())
                .unwrap();
            packet.try_extend_from_slice(&[0, 1]).unwrap();
            packet.try_extend_from_slice(&ttl.to_be_bytes()).unwrap();
            packet
                .try_extend_from_slice(&(record.len() as u16).to_be_bytes())
                .unwrap();
            packet.try_extend_from_slice(record).unwrap();
        }
        DnsReply::parse(question, packet).unwrap()
    }

    #[test]
    fn https_alias_lifetime_counts_from_each_bounded_reply() {
        use core::cell::Cell;

        let mut question = DnsQuestion::new("origin.example", RecordType::Https).unwrap();
        let received = Cell::new(Duration::ZERO);
        let observation = find_answer(
            &mut question,
            &AtomicBool::new(false),
            || Some(received.get()),
            &|q| {
                let name = q.name().wire();
                let (second, ttl, record): (u64, u32, &[u8]) = match name {
                    b"\x06origin\x07example\0" => (1, 4, b"\0\0\x04edge\x07example\0"),
                    b"\x04edge\x07example\0" => (3, 0, b"\0\0\x05final\x07example\0"),
                    b"\x05final\x07example\0" => (4, 60, b"\0\x01\0"),
                    _ => panic!("unexpected HTTPS lookup"),
                };
                received.set(Duration::from_secs(second));
                Ok(answer_with_ttl(q, &[record], ttl))
            },
        )
        .unwrap();
        let DiscoveryAnswer::Reply(reply) = observation else {
            panic!("expected final service reply");
        };
        assert_eq!(reply.discovery_expires_at(), Some(Duration::from_secs(5)));
        assert_eq!(reply.canonical_name(), &DnsName::parse("final.example").unwrap());
    }

    #[test]
    fn address_reply_uses_the_bounded_worker_receipt_time() {
        let mut question = DnsQuestion::new("edge.example", RecordType::A).unwrap();
        let observation = find_answer(
            &mut question,
            &AtomicBool::new(false),
            || Some(Duration::from_secs(2)),
            &|q| Ok(answer_with_ttl(q, &[&[192, 0, 2, 9]], 1)),
        )
        .unwrap();
        let DiscoveryAnswer::Reply(reply) = observation else {
            panic!("expected address reply");
        };
        assert_eq!(reply.discovery_expires_at(), Some(Duration::from_secs(3)));
    }

    #[test]
    fn an_outstanding_aaaa_query_does_not_hold_up_a_or_https() {
        let (release, hold) = blocking_channel(1);
        let origin = Url::parse("https://www.example:8443/private").unwrap();
        let mut discovery =
            DnsDiscovery::start_with(&origin, None, move |question| match question.record_type() {
                RecordType::Https => {
                    assert_eq!(
                        question.name().wire(),
                        b"\x05_8443\x06_https\x03www\x07example\0"
                    );
                    Ok(answer(question, &[b"\0\x01\0"]))
                }
                RecordType::Aaaa => {
                    let _ = hold.recv();
                    Ok(answer(question, &[]))
                }
                RecordType::A => {
                    assert_eq!(question.name().wire(), b"\x03www\x07example\0");
                    Ok(answer(question, &[&[192, 0, 2, 3]]))
                }
            })
            .unwrap();
        // The sender has to be dropped before the batch on assertion failure
        // so the fixture cannot leave the worker blocked on its test barrier.
        let release = release;
        assert_eq!(discovery.status(), DnsDiscoveryStatus::Active);
        let first = discovery.next_answer().unwrap().unwrap();
        let second = discovery.next_answer().unwrap().unwrap();
        assert_ne!(first.question.record_type(), second.question.record_type());
        assert_ne!(first.question.record_type(), RecordType::Aaaa);
        assert_ne!(second.question.record_type(), RecordType::Aaaa);
        assert!(matches!(first.answer, Ok(DiscoveryAnswer::Reply(_))));
        assert!(matches!(second.answer, Ok(DiscoveryAnswer::Reply(_))));
        assert!(matches!(
            discovery.poll_answer().unwrap(),
            DnsDiscoveryPoll::Pending
        ));

        release.send(()).unwrap();
        let last = discovery.next_answer().unwrap().unwrap();
        assert_eq!(last.question.record_type(), RecordType::Aaaa);
        assert!(matches!(last.answer, Ok(DiscoveryAnswer::Reply(_))));
        assert!(matches!(
            discovery.poll_answer().unwrap(),
            DnsDiscoveryPoll::Finished
        ));
        assert_eq!(discovery.status(), DnsDiscoveryStatus::Exhausted);
        discovery.stop_and_join().unwrap();
        assert!(discovery.workers.iter().all(Option::is_none));
    }

    #[test]
    fn discovery_preserves_empty_success_and_name_not_found() {
        let origin = Url::parse("https://origin.example/").unwrap();
        let name = DnsName::parse("origin.example").unwrap();
        for missing_name in [false, true] {
            let mut discovery = DnsDiscovery::start_with(&origin, None, move |question| {
                let mut packet = crate::dns::tests::wire_reply_from_answers(question, &[]);
                if missing_name {
                    packet[3] = 0x83;
                }
                DnsReply::parse(question, packet)
            })
            .unwrap();

            let mut seen = [false; QUESTION_COUNT];
            while let Some(DnsObservation { question, answer }) = discovery.next_answer().unwrap() {
                assert_eq!(question.name(), &name);
                let index = match question.record_type() {
                    RecordType::Https => 0,
                    RecordType::Aaaa => 1,
                    RecordType::A => 2,
                };
                assert!(!seen[index]);
                seen[index] = true;
                let DiscoveryAnswer::Reply(reply) = answer.unwrap() else {
                    panic!("a negative result must remain an ordinary DNS reply");
                };
                assert_eq!(reply.is_nxdomain(), missing_name);
                assert!(reply.records().next().is_none());
            }
            assert_eq!(seen, [true; QUESTION_COUNT]);
            assert_eq!(discovery.status(), DnsDiscoveryStatus::Exhausted);
            discovery.stop_and_join().unwrap();
        }
    }

    /// Request identity comes from the synthetic caller, outside the DNS reply.
    struct RequestObservation<'a> {
        request_id: u64,
        observation: &'a DnsObservation,
    }

    impl<'a> RequestObservation<'a> {
        fn for_request(&self, request_id: u64) -> Option<&'a DnsObservation> {
            (self.request_id == request_id).then_some(self.observation)
        }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum DnsDisposition {
        EmptyAnswer,
        NameNotFound,
        RecordsPresent,
        ServiceUnavailable,
        LookupFailed,
    }

    fn dns_disposition(
        current_request: u64,
        captured: Option<RequestObservation<'_>>,
    ) -> Option<DnsDisposition> {
        let observation = captured?.for_request(current_request)?;
        Some(match &observation.answer {
            Ok(DiscoveryAnswer::Reply(reply)) if reply.is_nxdomain() => {
                DnsDisposition::NameNotFound
            }
            Ok(DiscoveryAnswer::Reply(reply)) if reply.records().next().is_none() => {
                DnsDisposition::EmptyAnswer
            }
            Ok(DiscoveryAnswer::Reply(_)) => DnsDisposition::RecordsPresent,
            Ok(DiscoveryAnswer::ServiceUnavailable) => DnsDisposition::ServiceUnavailable,
            Err(_) => DnsDisposition::LookupFailed,
        })
    }

    #[test]
    fn offline_dns_disposition_checks_request_identity_before_classifying_replies() {
        let request_id = 7;
        let question = DnsQuestion::new("origin.example", RecordType::A).unwrap();
        let empty = answer(&question, &[]);
        let mut wire = crate::dns::tests::wire_reply_from_answers(&question, &[]);
        wire[3] = 0x83; // NXDOMAIN on an otherwise ordinary empty reply.
        let missing = DnsReply::parse(&question, wire).unwrap();

        for (reply, expected) in [
            (empty, DnsDisposition::EmptyAnswer),
            (missing, DnsDisposition::NameNotFound),
        ] {
            let observation = DnsObservation {
                question: question.clone(),
                answer: Ok(DiscoveryAnswer::Reply(reply)),
            };
            let report = |current| {
                dns_disposition(current, Some(RequestObservation {
                    request_id,
                    observation: &observation,
                }))
            };
            assert_eq!(report(request_id), Some(expected));
            assert_eq!(report(request_id + 1), None);
            assert_eq!(report(request_id), Some(expected));
        }
    }

    #[test]
    fn offline_dns_disposition_distinguishes_other_matched_outcomes_from_absence() {
        let request_id = 8;
        let address = DnsQuestion::new("origin.example", RecordType::A).unwrap();
        let https = DnsQuestion::new("origin.example", RecordType::Https).unwrap();
        let positive = answer(&address, &[&[192, 0, 2, 9]]);
        let cases = [
            (
                address.clone(),
                Ok(DiscoveryAnswer::Reply(positive)),
                DnsDisposition::RecordsPresent,
            ),
            (address, Err(DnsError::DnsFailure(2)), DnsDisposition::LookupFailed),
            (
                https,
                Ok(DiscoveryAnswer::ServiceUnavailable),
                DnsDisposition::ServiceUnavailable,
            ),
        ];
        assert_eq!(dns_disposition(request_id, None), None);
        for (question, answer, expected) in cases {
            let observation = DnsObservation { question, answer };
            assert_eq!(
                dns_disposition(request_id, Some(RequestObservation {
                    request_id,
                    observation: &observation,
                })),
                Some(expected)
            );
        }
    }

    #[test]
    fn offline_dns_disposition_preserves_empty_aaaa_with_mixed_case_question() {
        let origin = Url::parse("https://OrIgIn.Example:8443/resource").unwrap();
        let name = DnsName::parse("ORIGIN.EXAMPLE.").unwrap();
        let https = DnsQuestion::new("_8443._https.origin.example", RecordType::Https).unwrap();
        let request_id = 9;

        for aaaa_failed in [false, true] {
            let mut discovery =
                DnsDiscovery::start_with(&origin, None, move |question| match question.record_type() {
                    RecordType::A => Ok(answer(question, &[&[192, 0, 2, 9]])),
                    RecordType::Https => Ok(answer(question, &[])),
                    RecordType::Aaaa => {
                        let mut packet = crate::dns::tests::wire_reply_from_answers(question, &[]);
                        let echo = b"\x06ORIgIn\x07eXaMpLe\0";
                        packet[HEADER_LEN..HEADER_LEN + echo.len()].copy_from_slice(echo);
                        if aaaa_failed {
                            packet[3] = 0x82; // SERVFAIL, distinct from the valid empty answer.
                        }
                        DnsReply::parse(question, packet)
                    }
                })
                .unwrap();
            let mut reported = [None; QUESTION_COUNT];
            while let Some(observation) = discovery.next_answer().unwrap() {
                let index = match observation.question.record_type() {
                    RecordType::Https => {
                        assert_eq!(observation.question, https);
                        0
                    }
                    RecordType::Aaaa => {
                        assert_eq!(observation.question.name(), &name);
                        assert_eq!(
                            matches!(&observation.answer, Err(DnsError::DnsFailure(2))),
                            aaaa_failed
                        );
                        1
                    }
                    RecordType::A => {
                        assert_eq!(observation.question.name(), &name);
                        2
                    }
                };
                assert!(reported[index].is_none());
                reported[index] = dns_disposition(request_id, Some(RequestObservation {
                    request_id,
                    observation: &observation,
                }));
            }
            let aaaa = if aaaa_failed {
                DnsDisposition::LookupFailed
            } else {
                DnsDisposition::EmptyAnswer
            };
            assert_eq!(
                reported,
                [
                    Some(DnsDisposition::EmptyAnswer),
                    Some(aaaa),
                    Some(DnsDisposition::RecordsPresent),
                ]
            );
            assert_eq!(discovery.status(), DnsDiscoveryStatus::Exhausted);
            discovery.stop_and_join().unwrap();
        }
        assert_eq!(origin.authority().as_str(), "origin.example:8443");
    }

    #[test]
    fn interleaved_request_reports_keep_pending_aaaa_separate() {
        use crate::dns::dns_operator_report_example::address_family_report;

        let a = DnsQuestion::new("origin.example", RecordType::A).unwrap();
        let aaaa = DnsQuestion::new("origin.example", RecordType::Aaaa).unwrap();
        let first_a = DnsObservation {
            question: a.clone(),
            answer: Ok(DiscoveryAnswer::Reply(answer(&a, &[&[192, 0, 2, 9]]))),
        };
        let first_aaaa = DnsObservation {
            question: aaaa.clone(),
            answer: Ok(DiscoveryAnswer::Reply(answer(&aaaa, &[]))),
        };
        let second_a = DnsObservation {
            question: a.clone(),
            answer: Ok(DiscoveryAnswer::Reply(answer(&a, &[]))),
        };
        let second_aaaa = DnsObservation {
            question: aaaa.clone(),
            answer: Err(DnsError::Quic(crate::QuicError::SocketTimeout)),
        };
        let arrivals = [
            RequestObservation { request_id: 11, observation: &first_a },
            RequestObservation { request_id: 12, observation: &second_aaaa },
            RequestObservation { request_id: 12, observation: &second_a },
            RequestObservation { request_id: 11, observation: &first_aaaa },
        ];

        let mut first = [None; 2];
        let mut second = [None; 2];
        for (step, captured) in arrivals.iter().enumerate() {
            for (request_id, results) in [(11, &mut first), (12, &mut second)] {
                if let Some(observation) = captured.for_request(request_id) {
                    let family = usize::from(observation.question.record_type() == RecordType::Aaaa);
                    results[family] = Some(observation);
                }
            }
            if step == 2 {
                assert_eq!(
                    address_family_report(a.name(), first[0], first[1], true).as_str(),
                    "dns-address-report|preferred-family=ipv6|a=records-present|aaaa=not-observed"
                );
                assert_eq!(
                    address_family_report(a.name(), second[0], second[1], false).as_str(),
                    "dns-address-report|preferred-family=ipv4|a=no-records|aaaa=transport-timeout"
                );
            }
        }
        assert_eq!(
            address_family_report(a.name(), first[0], first[1], true).as_str(),
            "dns-address-report|preferred-family=ipv6|a=records-present|aaaa=no-records"
        );
        assert_eq!(
            address_family_report(a.name(), second[0], second[1], false).as_str(),
            "dns-address-report|preferred-family=ipv4|a=no-records|aaaa=transport-timeout"
        );
    }

    #[test]
    fn discovery_reports_terminal_https_alias_alongside_address_answers() {
        use core::net::Ipv4Addr;

        let origin = Url::parse("https://origin.example:8443/resource").unwrap();
        let mut discovery =
            DnsDiscovery::start_with(&origin, None, |question| {
                match (question.record_type(), question.name().wire()) {
                    (RecordType::Https, b"\x05_8443\x06_https\x06origin\x07example\0") => {
                        Ok(answer(question, &[b"\0\0\x04edge\x07example\0"]))
                    }
                    (RecordType::Https, b"\x04edge\x07example\0") => {
                        Ok(answer(question, &[b"\0\0\0"]))
                    }
                    (RecordType::Aaaa, b"\x06origin\x07example\0") => Ok(answer(question, &[])),
                    (RecordType::A, b"\x06origin\x07example\0") => {
                        Ok(answer(question, &[&[192, 0, 2, 9]]))
                    }
                    _ => panic!("unexpected lookup after terminal HTTPS alias"),
                }
            })
            .unwrap();

        let mut reported = [false; QUESTION_COUNT];
        for _ in 0..QUESTION_COUNT {
            let DnsObservation { question, answer } = discovery.next_answer().unwrap().unwrap();
            let index = match (question.record_type(), answer.unwrap()) {
                (RecordType::Https, DiscoveryAnswer::ServiceUnavailable) => {
                    assert_eq!(question.name(), &DnsName::parse("edge.example").unwrap());
                    0
                }
                (RecordType::Aaaa, DiscoveryAnswer::Reply(reply)) => {
                    assert!(!reply.is_nxdomain());
                    assert!(reply.records().next().is_none());
                    1
                }
                (RecordType::A, DiscoveryAnswer::Reply(reply)) => {
                    let mut records = reply.records();
                    assert_eq!(
                        records.next(),
                        Some(DnsRecord::A(Ipv4Addr::new(192, 0, 2, 9)))
                    );
                    assert!(records.next().is_none());
                    2
                }
                _ => panic!("unexpected discovery outcome"),
            };
            assert!(!core::mem::replace(&mut reported[index], true));
        }
        assert!(discovery.next_answer().unwrap().is_none());
        discovery.stop_and_join().unwrap();
    }

    #[test]
    fn discovery_status_preserves_stop_request_while_answers_are_drained() {
        let origin = Url::parse("https://origin.example/").unwrap();
        let mut discovery =
            DnsDiscovery::start_with(&origin, None, |question| Ok(answer(question, &[]))).unwrap();

        assert_eq!(discovery.status(), DnsDiscoveryStatus::Active);
        discovery.request_stop();
        assert_eq!(discovery.status(), DnsDiscoveryStatus::StopRequested);

        for _ in 0..QUESTION_COUNT {
            assert!(discovery.next_answer().unwrap().is_some());
        }
        assert!(matches!(
            discovery.poll_answer().unwrap(),
            DnsDiscoveryPoll::Finished
        ));
        assert_eq!(discovery.status(), DnsDiscoveryStatus::StopRequested);
        discovery.stop_and_join().unwrap();
    }

    #[test]
    fn https_alias_replaces_the_qname_without_reapplying_the_origin_port() {
        let origin = Url::parse("https://www.example:8443/").unwrap();
        let mut question = DnsQuestion::for_https_origin(&origin).unwrap();
        let response = find_answer(&mut question, &AtomicBool::new(false), || None, &|q| {
            if q.name() == &DnsName::parse("_8443._https.www.example").unwrap() {
                // AliasMode takes precedence over ServiceMode in a mixed RRset.
                return Ok(answer(q, &[b"\0\x01\0", b"\0\0\x04edge\x07example\0"]));
            }
            assert_eq!(q.name(), &DnsName::parse("edge.example").unwrap());
            Ok(answer(q, &[b"\0\x01\0"]))
        })
        .unwrap();
        let DiscoveryAnswer::Reply(reply) = response else {
            panic!("expected binding")
        };
        assert_eq!(
            reply.canonical_name(),
            &DnsName::parse("edge.example").unwrap()
        );
        assert_eq!(question.name(), reply.canonical_name());
        assert_eq!(origin.authority(), "www.example:8443");
    }

    #[test]
    fn stops_at_root_alias_or_loop_without_an_extra_query() {
        let mut question = DnsQuestion::new("origin.example", RecordType::Https).unwrap();
        let stop = AtomicBool::new(false);
        assert!(matches!(
            find_answer(&mut question, &stop, || None, &|q| Ok(answer(q, &[b"\0\0\0"]))),
            Ok(DiscoveryAnswer::ServiceUnavailable)
        ));
        assert!(matches!(
            find_answer(&mut question, &stop, || None, &|q| {
                if q.name() == &DnsName::parse("origin.example").unwrap() {
                    Ok(answer(q, &[b"\0\0\x04edge\x07example\0"]))
                } else {
                    Ok(answer(q, &[b"\0\0\x06origin\x07example\0"]))
                }
            }),
            Err(DnsError::AliasLoop)
        ));
    }

    #[test]
    fn a_stop_request_blocks_following_the_next_alias() {
        let mut question = DnsQuestion::new("origin.example", RecordType::Https).unwrap();
        let stop = AtomicBool::new(false);
        assert!(matches!(
            find_answer(&mut question, &stop, || None, &|q| {
                assert_eq!(q.name(), &DnsName::parse("origin.example").unwrap());
                stop.store(true, Ordering::Release);
                Ok(answer(q, &[b"\0\0\x04edge\x07example\0"]))
            }),
            Err(DnsError::DiscoveryCancelled)
        ));
    }
}
