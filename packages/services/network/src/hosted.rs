#[path = "update_attempt.rs"]
pub mod update_attempt;

use std::fmt;
use std::io::{self, PipeReader, PipeWriter, Read};
use std::num::NonZeroU64;
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use crate::guest_dispatch::startup::{PacketLifecycle, PacketLifecycleSnapshot};

#[cfg(test)]
#[path = "socket_poll_fixture.rs"]
mod socket_poll_fixture;

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
#[path = "linux_receive.rs"]
mod linux_receive;

/// A de-identified line for a hosted observer's immutable lifecycle snapshot.
///
/// The caller supplies an observation from the current owner, or `None` when
/// one is unavailable. The report carries no route or completion authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketLifecycleReport(Option<PacketLifecycle>);

impl PacketLifecycleReport {
    pub const fn from_observation(observation: Option<PacketLifecycle>) -> Self {
        Self(observation)
    }
}

impl fmt::Display for PacketLifecycleReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (phase, pending) = match self.0 {
            Some(PacketLifecycle::Running { delivery_pending }) => {
                ("running", Some(delivery_pending))
            }
            Some(PacketLifecycle::Stopping { delivery_pending }) => {
                ("stopping", Some(delivery_pending))
            }
            Some(PacketLifecycle::AwaitingReleaseConfirmation) => {
                ("awaiting-launcher-confirmation", Some(false))
            }
            Some(PacketLifecycle::ReadyToReturn) => ("ready-to-return", Some(false)),
            None => ("unavailable", None),
        };
        let pending = match pending {
            Some(true) => "true",
            Some(false) => "false",
            None => "unknown",
        };
        write!(f, "phase={phase} pending_delivery={pending}")
    }
}

/// A hosted report of the packet lifecycle and its recorded stream obligations.
///
/// Supply a snapshot from the current owner or pass `None` if it is unavailable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketLifecycleSnapshotReport(Option<PacketLifecycleSnapshot>);

impl PacketLifecycleSnapshotReport {
    pub const fn from_observation(observation: Option<PacketLifecycleSnapshot>) -> Self {
        Self(observation)
    }
}

impl fmt::Display for PacketLifecycleSnapshotReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let phase =
            PacketLifecycleReport::from_observation(self.0.map(|snapshot| snapshot.lifecycle));
        match self.0 {
            Some(snapshot) => write!(
                f,
                "{phase} transport_drain_pending={} updater_retirement_reply_pending={}",
                snapshot.transport_drain_pending, snapshot.updater_retirement_reply_pending
            ),
            None => write!(
                f,
                "{phase} transport_drain_pending=unknown updater_retirement_reply_pending=unknown"
            ),
        }
    }
}

pub const BUFFER_BYTES: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    pub provider_generation: NonZeroU64,
    pub consumer_instance: NonZeroU64,
}

#[derive(Clone, Debug)]
pub struct Operation {
    endpoint: Arc<Binding>,
    pub attempt: NonZeroU64,
    pub stream: NonZeroU64,
    pub buffer: NonZeroU64,
}

impl Operation {
    pub fn binding(&self) -> Binding {
        *self.endpoint
    }

    fn matches(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.endpoint, &other.endpoint)
            && self.attempt == other.attempt
            && self.stream == other.stream
            && self.buffer == other.buffer
    }
}

#[derive(Clone, Debug)]
pub struct Retirement(Operation);

pub struct ReadResult {
    pub bytes: [u8; BUFFER_BYTES],
    pub outcome: io::Result<()>,
}

enum Custody {
    Reading(JoinHandle<ReadResult>),
    Drained(ReadResult),
    Quarantined,
}

struct Pending {
    key: Operation,
    fenced: bool,
    custody: Custody,
}

pub struct HostedEndpoint {
    identity: Arc<Binding>,
    last_attempt: u64,
    pending: Option<Pending>,
}

impl HostedEndpoint {
    /// Only admits private host pipes created here. Binding labels carry no
    /// external authority. Possession of this instance scopes all operations.
    pub fn private(binding: Binding) -> Self {
        Self {
            identity: Arc::new(binding),
            last_attempt: 0,
            pending: None,
        }
    }

    pub fn begin(
        &mut self,
        attempt: NonZeroU64,
        stream: NonZeroU64,
        buffer: NonZeroU64,
    ) -> io::Result<(Operation, PipeWriter)> {
        if self.pending.is_some() || attempt.get() <= self.last_attempt {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let (reader, writer) = io::pipe()?;
        let worker = thread::Builder::new().spawn(move || read_buffer(reader))?;
        let key = Operation {
            endpoint: self.identity.clone(),
            attempt,
            stream,
            buffer,
        };
        self.last_attempt = attempt.get();
        self.pending = Some(Pending {
            key: key.clone(),
            fenced: false,
            custody: Custody::Reading(worker),
        });
        Ok((key, writer))
    }

    pub fn fence(&mut self, key: &Operation) -> bool {
        let Some(pending) = self.pending.as_mut().filter(|p| p.key.matches(key)) else {
            return false;
        };
        pending.fenced = true;
        true
    }

    pub fn poll_retirement(&mut self, key: &Operation) -> Option<Retirement> {
        let pending = self
            .pending
            .as_mut()
            .filter(|p| p.fenced && p.key.matches(key))?;
        if let Custody::Reading(worker) = &pending.custody {
            if !worker.is_finished() {
                return None;
            }
            let Custody::Reading(worker) =
                std::mem::replace(&mut pending.custody, Custody::Quarantined)
            else {
                unreachable!()
            };
            pending.custody = Custody::Drained(worker.join().ok()?);
        }
        matches!(pending.custody, Custody::Drained(_)).then(|| Retirement(pending.key.clone()))
    }

    pub fn release(&mut self, ack: &Retirement) -> Option<ReadResult> {
        let pending = self.pending.as_ref()?;
        if !pending.key.matches(&ack.0) || !matches!(pending.custody, Custody::Drained(_)) {
            return None;
        }
        let Custody::Drained(result) = self.pending.take()?.custody else {
            unreachable!()
        };
        Some(result)
    }
}

/// A single hosted request owns its pipe endpoint and deadline across retries.
/// Attempt numbers are endpoint-local. They never leave this process.
pub struct HostedRequest {
    endpoint: HostedEndpoint,
    deadline: std::time::Instant,
    cancelled: bool,
}

impl HostedRequest {
    pub fn private(binding: Binding, deadline: std::time::Instant) -> Self {
        Self {
            endpoint: HostedEndpoint::private(binding),
            deadline,
            cancelled: false,
        }
    }

    /// Each successful submission owns a new anonymous pipe. A future native
    /// provider must separately establish a fresh circuit for each submission.
    pub fn begin(&mut self, buffer: NonZeroU64) -> io::Result<(Operation, PipeWriter)> {
        if std::time::Instant::now() >= self.deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if self.cancelled {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let next = self
            .endpoint
            .last_attempt
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or_else(|| io::Error::other("attempt counter exhausted"))?;
        self.endpoint.begin(next, next, buffer)
    }

    /// Terminal cancellation applies only to the matching pending operation.
    /// The peer must still finish its write or close the pipe before retirement.
    pub fn cancel(&mut self, key: &Operation) -> bool {
        if !self.endpoint.fence(key) {
            return false;
        }
        self.cancelled = true;
        true
    }

    /// Fencing and draining stay available after expiry. A still-running read
    /// retains its buffer until the original worker exits.
    pub fn fence(&mut self, key: &Operation) -> bool {
        self.endpoint.fence(key)
    }

    pub fn poll_retirement(&mut self, key: &Operation) -> Option<Retirement> {
        self.endpoint.poll_retirement(key)
    }

    pub fn release(&mut self, ack: &Retirement) -> Option<ReadResult> {
        let mut result = self.endpoint.release(ack)?;
        if std::time::Instant::now() >= self.deadline {
            result.bytes.fill(0);
            result.outcome = Err(io::ErrorKind::TimedOut.into());
        } else if self.cancelled {
            result.bytes.fill(0);
            result.outcome = Err(io::ErrorKind::Interrupted.into());
        }
        Some(result)
    }
}

fn read_buffer(mut reader: PipeReader) -> ReadResult {
    let mut bytes = [0; BUFFER_BYTES];
    let outcome = reader.read_exact(&mut bytes);
    ReadResult { bytes, outcome }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::time::{Duration, Instant};

    #[test]
    fn packet_lifecycle_report_has_stable_deidentified_values() {
        let cases = [
            (None, "phase=unavailable pending_delivery=unknown"),
            (
                Some(PacketLifecycle::Running {
                    delivery_pending: false,
                }),
                "phase=running pending_delivery=false",
            ),
            (
                Some(PacketLifecycle::Running {
                    delivery_pending: true,
                }),
                "phase=running pending_delivery=true",
            ),
            (
                Some(PacketLifecycle::Stopping {
                    delivery_pending: true,
                }),
                "phase=stopping pending_delivery=true",
            ),
            (
                Some(PacketLifecycle::Stopping {
                    delivery_pending: false,
                }),
                "phase=stopping pending_delivery=false",
            ),
            (
                Some(PacketLifecycle::AwaitingReleaseConfirmation),
                "phase=awaiting-launcher-confirmation pending_delivery=false",
            ),
            (
                Some(PacketLifecycle::ReadyToReturn),
                "phase=ready-to-return pending_delivery=false",
            ),
        ];
        for (observation, expected) in cases {
            assert_eq!(
                PacketLifecycleReport::from_observation(observation).to_string(),
                expected
            );
        }
    }

    #[test]
    fn packet_lifecycle_snapshot_report_preserves_independent_obligations() {
        let snapshot = |lifecycle, transport_drain_pending, updater_retirement_reply_pending| {
            Some(PacketLifecycleSnapshot {
                lifecycle,
                transport_drain_pending,
                updater_retirement_reply_pending,
            })
        };
        let cases = [
            (
                None,
                "phase=unavailable pending_delivery=unknown transport_drain_pending=unknown updater_retirement_reply_pending=unknown",
            ),
            (
                snapshot(
                    PacketLifecycle::Running { delivery_pending: true },
                    false,
                    false,
                ),
                "phase=running pending_delivery=true transport_drain_pending=false updater_retirement_reply_pending=false",
            ),
            (
                snapshot(
                    PacketLifecycle::Stopping { delivery_pending: false },
                    true,
                    false,
                ),
                "phase=stopping pending_delivery=false transport_drain_pending=true updater_retirement_reply_pending=false",
            ),
            (
                snapshot(
                    PacketLifecycle::Stopping { delivery_pending: false },
                    false,
                    true,
                ),
                "phase=stopping pending_delivery=false transport_drain_pending=false updater_retirement_reply_pending=true",
            ),
            (
                snapshot(PacketLifecycle::AwaitingReleaseConfirmation, false, false),
                "phase=awaiting-launcher-confirmation pending_delivery=false transport_drain_pending=false updater_retirement_reply_pending=false",
            ),
            (
                snapshot(PacketLifecycle::ReadyToReturn, false, false),
                "phase=ready-to-return pending_delivery=false transport_drain_pending=false updater_retirement_reply_pending=false",
            ),
        ];
        for (observation, expected) in cases {
            assert_eq!(
                PacketLifecycleSnapshotReport::from_observation(observation).to_string(),
                expected
            );
        }
    }

    #[test]
    fn packet_readout_uses_current_activation_with_identical_visible_configuration() {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Activation {
            Earlier,
            Successor,
        }

        struct Observation {
            configuration: &'static str,
            activation: Activation,
            snapshot: PacketLifecycleSnapshot,
        }

        // The hosted collector already knows which activation it selected.
        // Only the matched snapshot reaches the formatter.
        let report = |selected, owner: Option<&Observation>| {
            PacketLifecycleSnapshotReport::from_observation(
                owner
                    .filter(|owner| owner.activation == selected)
                    .map(|owner| owner.snapshot),
            )
        };

        let earlier = Observation {
            configuration: "packet route",
            activation: Activation::Earlier,
            snapshot: PacketLifecycleSnapshot {
                lifecycle: PacketLifecycle::ReadyToReturn,
                transport_drain_pending: false,
                updater_retirement_reply_pending: false,
            },
        };
        let mut successor = Observation {
            configuration: "packet route",
            activation: Activation::Successor,
            snapshot: PacketLifecycleSnapshot {
                lifecycle: PacketLifecycle::AwaitingReleaseConfirmation,
                transport_drain_pending: false,
                updater_retirement_reply_pending: false,
            },
        };
        assert_eq!(earlier.configuration, successor.configuration);

        let historical = report(Activation::Earlier, Some(&earlier));
        assert_eq!(
            report(Activation::Successor, Some(&earlier)).to_string(),
            "phase=unavailable pending_delivery=unknown transport_drain_pending=unknown updater_retirement_reply_pending=unknown",
        );
        assert_eq!(
            report(Activation::Successor, Some(&successor)).to_string(),
            "phase=awaiting-launcher-confirmation pending_delivery=false transport_drain_pending=false updater_retirement_reply_pending=false",
        );
        assert_eq!(
            historical.to_string(),
            "phase=ready-to-return pending_delivery=false transport_drain_pending=false updater_retirement_reply_pending=false",
        );

        // The successor's own confirmation changes its recorded phase.
        successor.snapshot.lifecycle = PacketLifecycle::ReadyToReturn;
        assert_eq!(report(Activation::Successor, Some(&successor)), historical);
        assert_eq!(
            report(Activation::Earlier, Some(&successor)),
            report(Activation::Earlier, None),
        );
    }

    fn id(n: u64) -> NonZeroU64 {
        NonZeroU64::new(n).unwrap()
    }
    fn drained(endpoint: &mut HostedEndpoint, key: &Operation) -> Retirement {
        let limit = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(ack) = endpoint.poll_retirement(key) {
                return ack;
            }
            assert!(Instant::now() < limit, "pipe worker did not finish");
            thread::yield_now();
        }
    }

    #[test]
    fn cancellation_after_drain_discards_result_and_closes_request() {
        let binding = Binding {
            provider_generation: id(1),
            consumer_instance: id(2),
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut request = HostedRequest::private(binding, deadline);
        let (first, peer) = request.begin(id(3)).unwrap();
        drop(peer);
        assert!(request.fence(&first));
        let previous = drained(&mut request.endpoint, &first);
        request.release(&previous).unwrap();

        let (next, mut peer) = request.begin(id(3)).unwrap();
        assert!(!request.cancel(&first));
        assert!(request.fence(&next));
        peer.write_all(&[42; BUFFER_BYTES]).unwrap();
        let ack = drained(&mut request.endpoint, &next);
        assert!(request.cancel(&next));
        assert!(request.release(&previous).is_none());
        let result = request.release(&ack).unwrap();
        assert_eq!(
            result.outcome.unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
        assert_eq!(result.bytes, [0; BUFFER_BYTES]);
        assert!(request.release(&ack).is_none());
        assert_eq!(
            request.begin(id(3)).unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
    }

    #[test]
    fn retries_share_deadline_and_require_retirement() {
        let mut request = HostedRequest::private(
            Binding {
                provider_generation: id(1),
                consumer_instance: id(2),
            },
            Instant::now() + Duration::from_secs(5),
        );
        let (first, writer) = request.begin(id(3)).unwrap();
        assert!(request.fence(&first));
        assert!(request.poll_retirement(&first).is_none());
        assert_eq!(
            request.begin(id(3)).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(writer);
        let ack = drained(&mut request.endpoint, &first);
        assert!(request.release(&ack).is_some());
        let (second, mut writer) = request.begin(id(3)).unwrap();
        assert_ne!(first.stream, second.stream);
        assert!(request.release(&ack).is_none());
        writer.write_all(&[7; BUFFER_BYTES]).unwrap();
        request.deadline = Instant::now(); // deterministic expiry in the fixture
        assert!(request.fence(&second));
        let ack = drained(&mut request.endpoint, &second);
        let result = request.release(&ack).unwrap();
        assert_eq!(result.outcome.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(result.bytes, [0; BUFFER_BYTES]);
        assert_eq!(
            request.begin(id(3)).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn retirement_requires_exact_pipe_drain_and_cannot_release_a_successor() {
        let binding = Binding {
            provider_generation: id(7),
            consumer_instance: id(2),
        };
        let mut endpoint = HostedEndpoint::private(binding);
        let (a, mut writer) = endpoint.begin(id(1), id(3), id(4)).unwrap();
        // Labels alone cannot substitute for possession of the admitted endpoint.
        let mut other = HostedEndpoint::private(binding);
        let (foreign, foreign_writer) = other.begin(id(1), id(3), id(4)).unwrap();
        assert!(!endpoint.fence(&foreign));
        drop(foreign_writer);
        assert!(other.fence(&foreign));
        let foreign_ack = drained(&mut other, &foreign);
        assert!(endpoint.release(&foreign_ack).is_none());
        assert!(other.release(&foreign_ack).is_some());
        let mut wrong = a.clone();
        wrong.stream = id(8);
        assert!(!endpoint.fence(&wrong));
        wrong = a.clone();
        wrong.buffer = id(9);
        assert!(!endpoint.fence(&wrong));
        writer.write_all(&[5]).unwrap();
        assert!(endpoint.fence(&a));
        assert!(endpoint.poll_retirement(&a).is_none());
        assert!(endpoint.begin(id(2), id(3), id(4)).is_err());
        writer.write_all(&[6; BUFFER_BYTES - 1]).unwrap();
        let ack = drained(&mut endpoint, &a);
        let result = endpoint.release(&ack).unwrap();
        result.outcome.unwrap();
        assert_eq!(result.bytes[0], 5);
        assert_eq!(result.bytes[1..], [6; BUFFER_BYTES - 1]);
        assert!(endpoint.begin(id(1), id(3), id(4)).is_err());
        let (b, writer) = endpoint.begin(id(2), id(3), id(4)).unwrap();
        assert!(!endpoint.fence(&a));
        assert!(endpoint.release(&ack).is_none());
        drop(writer);
        assert!(endpoint.poll_retirement(&b).is_none());
        assert!(endpoint.fence(&b));
        let ack_b = drained(&mut endpoint, &b);
        assert!(endpoint.release(&ack).is_none());
        assert_eq!(
            endpoint
                .release(&ack_b)
                .unwrap()
                .outcome
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}
