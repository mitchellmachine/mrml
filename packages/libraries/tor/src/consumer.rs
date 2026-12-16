use crate::wire::{RELAY_BODY_LEN, RelayMessage};
use crate::{CircuitTransport, Connect, Destination, Error, Isolation, OutboundStream};
use core::{cell::Cell, task::Poll};

/// Local reservation state for a [ConsumerSlot].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsumerSlotStatus {
    /// The slot has no reservation. A new request still needs a fresh
    /// circuit and must pass admission.
    Available,
    /// An allocation, stream, or drain still holds the reservation.
    Reserved,
    /// The reservation ended without confirmed drain. This slot cannot
    /// admit another request.
    Quarantined,
}

/// Drain evidence for the most recent reservation of a [ConsumerSlot].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsumerDrainStatus {
    /// The slot has yet to hand an owner to a stream.
    Idle,
    /// Allocation, an active stream, or retirement still holds the slot.
    Reserved,
    /// The previous owner confirmed drain. A new reservation clears this view.
    Confirmed,
    /// The reservation ended without confirmation and the slot is quarantined.
    Unconfirmed,
}

/// A local owner's authorization for one consumer and exit destination.
/// The provisioning adapter assigns the isolation label and keeps this slot
/// with the consumer across retries. This is not an installed Network grant.
pub struct ConsumerSlot<'a> {
    allowed: Destination<'a>,
    isolation: Isolation,
    state: Cell<ConsumerDrainStatus>,
}

impl<'a> ConsumerSlot<'a> {
    pub const fn new(allowed: Destination<'a>, isolation: Isolation) -> Self {
        Self {
            allowed,
            isolation,
            state: Cell::new(ConsumerDrainStatus::Idle),
        }
    }

    /// Observe the local reservation without attempting admission or polling
    /// the owner. This snapshot says nothing about owner availability.
    pub fn status(&self) -> ConsumerSlotStatus {
        match self.drain_status() {
            ConsumerDrainStatus::Idle | ConsumerDrainStatus::Confirmed => {
                ConsumerSlotStatus::Available
            }
            ConsumerDrainStatus::Reserved => ConsumerSlotStatus::Reserved,
            ConsumerDrainStatus::Unconfirmed => ConsumerSlotStatus::Quarantined,
        }
    }

    /// Read the local record without polling the owner or reserving the slot.
    /// Confirmation describes the previous reservation; fresh admission
    /// still requires a matching, authorized owner.
    pub fn drain_status(&self) -> ConsumerDrainStatus {
        self.state.get()
    }

    /// Check scope and reserve the one stream slot before asking the platform
    /// owner for a fresh authenticated circuit. There is no alternate path.
    /// An allocation error must leave no unacknowledged owner operation.
    pub fn connect<'s, 'r, C: CircuitTransport>(
        &'s self,
        request: Connect<'r, C::Time>,
        allocate: impl FnOnce(Connect<'r, C::Time>) -> Result<C, Error>,
    ) -> Result<OutboundStream<'r, OwnedCircuit<'s, C>>, Error> {
        if request.destination != self.allowed || request.isolation != self.isolation {
            return Err(Error::Unauthorized);
        }
        let previous = self.drain_status();
        if !matches!(
            previous,
            ConsumerDrainStatus::Idle | ConsumerDrainStatus::Confirmed
        ) {
            return Err(Error::Unavailable);
        }
        self.state.set(ConsumerDrainStatus::Reserved);
        let mut reservation = Reservation(Some(&self.state));
        match allocate(request) {
            Ok(inner) => Ok(OutboundStream::new(
                OwnedCircuit { inner, reservation },
                request,
            )),
            Err(error) => {
                reservation.release(previous);
                Err(error)
            }
        }
    }
}

struct Reservation<'a>(Option<&'a Cell<ConsumerDrainStatus>>);

impl Reservation<'_> {
    fn release(&mut self, status: ConsumerDrainStatus) {
        if let Some(slot) = self.0.take() {
            slot.set(status);
        }
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if let Some(slot) = self.0.take() {
            slot.set(ConsumerDrainStatus::Unconfirmed);
        }
    }
}

/// Affine circuit adapter held by the outbound stream. An authenticated drain
/// releases only this reservation and can do so at most once.
pub struct OwnedCircuit<'a, C> {
    inner: C,
    reservation: Reservation<'a>,
}

impl<C: CircuitTransport> CircuitTransport for OwnedCircuit<'_, C> {
    type Time = C::Time;

    fn authorizes(&self, request: &Connect<'_, Self::Time>) -> bool {
        self.inner.authorizes(request)
    }

    fn now(&mut self) -> Result<Self::Time, Error> {
        self.inner.now()
    }

    fn fill_entropy(&mut self, output: &mut [u8]) -> Result<(), Error> {
        self.inner.fill_entropy(output)
    }

    fn poll_send(
        &mut self,
        deadline: Self::Time,
        message: RelayMessage<'_>,
    ) -> Result<Poll<()>, Error> {
        self.inner.poll_send(deadline, message)
    }

    fn poll_receive(
        &mut self,
        deadline: Self::Time,
        body: &mut [u8; RELAY_BODY_LEN],
    ) -> Result<Poll<()>, Error> {
        self.inner.poll_receive(deadline, body)
    }

    fn fence(&mut self) {
        self.inner.fence();
    }

    fn poll_drain(&mut self) -> Result<Poll<()>, Error> {
        let drain = self.inner.poll_drain()?;
        if drain.is_ready() {
            self.reservation.release(ConsumerDrainStatus::Confirmed);
        }
        Ok(drain)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::admission::{OwnerAdmission, ScopedCircuitTransport, stream_request};
    use core::num::NonZeroU64;
    use mrml_network_lease::circuit::{CircuitRoute, CircuitScope};

    enum Reply<'a> {
        Echo(&'a Cell<Option<[u8; 4]>>),
        AtDeadline,
        Pending,
        OwnerStopping(&'a Cell<bool>, &'a Cell<Option<NonZeroU64>>),
        DataThenEof { data_sent: bool },
    }

    struct FixtureOwner<'a> {
        owner_scope: Option<(CircuitScope<'static, u64>, &'a Cell<Option<NonZeroU64>>)>,
        request: Connect<'static, u64>,
        now: &'a Cell<u64>,
        connected: bool,
        fenced: bool,
        reply: Reply<'a>,
        fence_calls: &'a Cell<usize>,
        drain_error: &'a Cell<bool>,
        drain_calls: &'a Cell<usize>,
    }

    impl ScopedCircuitTransport for FixtureOwner<'_> {
        fn authorizes_scope(&self, scope: &CircuitScope<'_, u64>) -> bool {
            self.owner_scope.is_some_and(|(expected, current)| {
                expected == *scope
                    && current.get() == Some(scope.binding.operation.provider_generation)
            })
        }
    }

    impl CircuitTransport for FixtureOwner<'_> {
        type Time = u64;

        fn authorizes(&self, request: &Connect<'_, u64>) -> bool {
            self.request == *request
        }

        fn now(&mut self) -> Result<u64, Error> {
            Ok(self.now.get())
        }

        fn fill_entropy(&mut self, output: &mut [u8]) -> Result<(), Error> {
            if let Some((scope, _)) = self.owner_scope {
                assert!(
                    self.authorizes_scope(&scope),
                    "entropy requested under a stale owner"
                );
            }
            output.copy_from_slice(&[0, 1]);
            Ok(())
        }

        fn poll_send(
            &mut self,
            deadline: u64,
            message: RelayMessage<'_>,
        ) -> Result<Poll<()>, Error> {
            assert!(!self.fenced);
            assert_eq!(deadline, self.request.deadline);
            if self.connected {
                if let Reply::Echo(mailbox) = self.reply {
                    assert_eq!((message.command, message.stream), (2, 1));
                    if mailbox.get().is_some() {
                        return Ok(Poll::Pending);
                    }
                    mailbox.set(Some(message.data.try_into().unwrap()));
                    return Ok(Poll::Ready(()));
                }
                assert_eq!(
                    (message.command, message.stream, message.data),
                    (2, 1, &b"request"[..])
                );
            } else {
                assert_eq!((message.command, message.stream), (1, 1));
            }
            Ok(Poll::Ready(()))
        }

        fn poll_receive(
            &mut self,
            deadline: u64,
            body: &mut [u8; RELAY_BODY_LEN],
        ) -> Result<Poll<()>, Error> {
            assert!(!self.fenced);
            assert_eq!(deadline, self.request.deadline);
            let echo;
            let (command, data): (u8, &[u8]) = if self.connected {
                match &mut self.reply {
                    Reply::AtDeadline => {
                        self.now.set(deadline);
                        (2, b"late reply")
                    }
                    Reply::Pending => return Ok(Poll::Pending),
                    Reply::OwnerStopping(stopping, _) => {
                        return if stopping.get() {
                            Err(Error::Cancelled)
                        } else {
                            Ok(Poll::Pending)
                        };
                    }
                    Reply::Echo(mailbox) => {
                        let Some(queued) = mailbox.take() else {
                            return Ok(Poll::Pending);
                        };
                        echo = queued;
                        (2, &echo)
                    }
                    Reply::DataThenEof { data_sent } if !*data_sent => {
                        *data_sent = true;
                        (2, b"reply")
                    }
                    Reply::DataThenEof { .. } => (3, &[6]),
                }
            } else {
                self.connected = true;
                (4, &[])
            };
            RelayMessage {
                command,
                stream: 1,
                data,
            }
            .encode(body)
            .unwrap();
            Ok(Poll::Ready(()))
        }

        fn fence(&mut self) {
            assert!(!self.fenced);
            self.fenced = true;
            self.fence_calls.set(self.fence_calls.get() + 1);
        }

        fn poll_drain(&mut self) -> Result<Poll<()>, Error> {
            assert!(self.fenced);
            let calls = self.drain_calls.get();
            self.drain_calls.set(calls + 1);
            if let Reply::OwnerStopping(_, drain_ack) = self.reply {
                let (scope, _) = self.owner_scope.expect("test circuit has a scope");
                return if drain_ack.get() == Some(scope.binding.circuit) {
                    Ok(Poll::Ready(()))
                } else {
                    Ok(Poll::Pending)
                };
            }
            if calls == 0 {
                Ok(Poll::Pending)
            } else if self.drain_error.get() {
                Err(Error::Transport)
            } else {
                if let Reply::Echo(mailbox) = self.reply {
                    mailbox.take();
                }
                Ok(Poll::Ready(()))
            }
        }
    }

    #[test]
    fn drain_snapshots_track_separate_owners_through_stop_and_restart() {
        use crate::ConsumerDrainStatus::{Confirmed, Idle, Reserved, Unconfirmed};
        use core::num::NonZeroU16;

        for fail_second in [false, true] {
            let destination = Destination::new("offline.example", NonZeroU16::MIN).unwrap();
            let requests = [1, 2].map(|id| Connect {
                destination,
                isolation: Isolation(NonZeroU64::new(id).unwrap()),
                deadline: 10 + id,
            });
            let slots = requests.map(|request| ConsumerSlot::new(destination, request.isolation));
            let snapshot = || [&slots[0], &slots[1]].map(ConsumerSlot::drain_status);
            let now = Cell::new(1);
            let fences = [Cell::new(0), Cell::new(0)];
            let drains = [Cell::new(0), Cell::new(0)];
            let drain_errors = [Cell::new(false), Cell::new(fail_second)];
            let allocate = |index: usize, request| FixtureOwner {
                owner_scope: None,
                request,
                now: &now,
                connected: false,
                fenced: false,
                reply: Reply::Pending,
                fence_calls: &fences[index],
                drain_error: &drain_errors[index],
                drain_calls: &drains[index],
            };

            assert_eq!(snapshot(), [Idle, Idle]);
            let [left, right] = [0, 1].map(|index| {
                let mut stream = slots[index]
                    .connect(requests[index], |request| {
                        assert_eq!(slots[index].drain_status(), Reserved);
                        Ok(allocate(index, request))
                    })
                    .unwrap();
                assert_eq!(stream.poll_open(), Ok(Poll::Pending));
                assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));
                stream
            });
            let mut left = left.retire_with(());
            let mut right = right.retire_with(());
            assert_eq!(snapshot(), [Reserved, Reserved]);
            assert_eq!((drains[0].get(), drains[1].get()), (0, 0));

            assert_eq!(left.poll_complete(), Ok(Poll::Pending));
            assert_eq!(right.poll_complete(), Ok(Poll::Pending));
            assert_eq!(left.poll_complete(), Ok(Poll::Ready(())));
            drop(left);
            assert_eq!(snapshot(), [Confirmed, Reserved]);
            assert_eq!(snapshot(), [Confirmed, Reserved]);
            assert_eq!((drains[0].get(), drains[1].get()), (2, 1));

            let outcome = if fail_second {
                assert_eq!(right.poll_complete(), Err(Error::Transport));
                Unconfirmed
            } else {
                assert_eq!(right.poll_complete(), Ok(Poll::Ready(())));
                Confirmed
            };
            drop(right);
            assert_eq!(snapshot(), [Confirmed, outcome]);

            // A declined allocation leaves the previous confirmation intact.
            assert!(matches!(
                slots[0].connect(requests[0], |_| Err::<FixtureOwner<'_>, _>(
                    Error::Unavailable
                )),
                Err(Error::Unavailable)
            ));
            assert_eq!(snapshot(), [Confirmed, outcome]);

            let next = slots[0]
                .connect(requests[0], |request| Ok(allocate(0, request)))
                .unwrap();
            assert_eq!(snapshot(), [Reserved, outcome]);
            drop(next);
            assert_eq!(snapshot(), [Unconfirmed, outcome]);
        }
    }

    #[test]
    fn reply_at_deadline_requires_exact_owner_drain_before_slot_reuse() {
        use core::num::{NonZeroU16, NonZeroU64};

        let request = Connect {
            destination: Destination::new("offline.example", NonZeroU16::MIN).unwrap(),
            isolation: Isolation(NonZeroU64::MIN),
            deadline: 5,
        };
        for drain_fails in [false, true] {
            let slot = ConsumerSlot::new(request.destination, request.isolation);
            let now = Cell::new(1);
            let drain_error = Cell::new(drain_fails);
            let fence_calls = Cell::new(0);
            let drain_calls = Cell::new(0);
            let allocate = |request| {
                Ok(FixtureOwner {
                    owner_scope: None,
                    request,
                    now: &now,
                    connected: false,
                    fenced: false,
                    reply: Reply::AtDeadline,
                    fence_calls: &fence_calls,
                    drain_error: &drain_error,
                    drain_calls: &drain_calls,
                })
            };
            let no_allocation = |_| -> Result<FixtureOwner<'_>, Error> {
                panic!("old circuit still owns the reservation")
            };
            let mut stream = slot.connect(request, allocate).unwrap();
            assert_eq!(stream.poll_open(), Ok(Poll::Pending));
            assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));
            let mut output = [0x5a; 16];
            assert_eq!(stream.poll_read(&mut output), Err(Error::Deadline));
            assert_eq!(output, [0x5a; 16]);
            assert_eq!(stream.poll_read(&mut output), Err(Error::Cancelled));

            assert_eq!(stream.poll_retire(), Ok(Poll::Pending));
            assert!(matches!(
                slot.connect(request, no_allocation),
                Err(Error::Unavailable)
            ));
            let expected = if drain_fails {
                Err(Error::Transport)
            } else {
                Ok(Poll::Ready(()))
            };
            assert_eq!(stream.poll_retire(), expected);

            // A terminal drain failure remains terminal even if the old owner
            // could now report Ready. A verified drain releases only once.
            drain_error.set(false);
            assert_eq!(stream.poll_retire(), expected);
            assert_eq!(drain_calls.get(), 2);
            drop(stream);
            if drain_fails {
                assert!(matches!(
                    slot.connect(request, no_allocation),
                    Err(Error::Unavailable)
                ));
            } else {
                assert!(slot.connect(request, allocate).is_ok());
            }
        }
    }

    #[test]
    fn stream_status_observes_lifecycle_without_driving_the_owner() {
        use crate::StreamStatus;
        use core::num::NonZeroU16;

        let request = Connect {
            destination: Destination::new("offline.example", NonZeroU16::MIN).unwrap(),
            isolation: Isolation(NonZeroU64::MIN),
            deadline: 5,
        };
        for fail_drain in [false, true] {
            let slot = ConsumerSlot::new(request.destination, request.isolation);
            assert!(matches!(
                slot.connect(request, |_| Err::<FixtureOwner<'_>, _>(Error::Unavailable)),
                Err(Error::Unavailable)
            ));

            let now = Cell::new(1);
            let fence_calls = Cell::new(0);
            let drain_calls = Cell::new(0);
            let drain_error = Cell::new(fail_drain);
            let mut stream = slot
                .connect(request, |request| {
                    Ok(FixtureOwner {
                        owner_scope: None,
                        request,
                        now: &now,
                        connected: false,
                        fenced: false,
                        reply: Reply::Pending,
                        fence_calls: &fence_calls,
                        drain_error: &drain_error,
                        drain_calls: &drain_calls,
                    })
                })
                .unwrap();
            assert_eq!(stream.status(), StreamStatus::Opening);
            assert_eq!(stream.poll_open(), Ok(Poll::Pending));
            assert_eq!(stream.status(), StreamStatus::Opening);
            assert_eq!(stream.status(), StreamStatus::Opening);
            assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));
            assert_eq!(stream.status(), StreamStatus::Open);
            assert_eq!(fence_calls.get(), 0);

            stream.cancel();
            assert_eq!(stream.status(), StreamStatus::Draining);
            assert_eq!(drain_calls.get(), 0);
            assert_eq!(stream.poll_retire(), Ok(Poll::Pending));
            assert_eq!(stream.status(), StreamStatus::Draining);
            assert_eq!(stream.status(), StreamStatus::Draining);
            assert_eq!(drain_calls.get(), 1);
            let (result, status) = if fail_drain {
                (Err(Error::Transport), StreamStatus::DrainFailed)
            } else {
                (Ok(Poll::Ready(())), StreamStatus::Retired)
            };
            assert_eq!(stream.poll_retire(), result);
            assert_eq!(stream.status(), status);
            assert_eq!(stream.status(), status);
            assert_eq!(fence_calls.get(), 1);
            assert_eq!(drain_calls.get(), 2);
        }
    }

    #[test]
    fn pending_reply_keeps_the_slot_until_authenticated_close() {
        use core::num::{NonZeroU16, NonZeroU64};

        let request = Connect {
            destination: Destination::new("offline.example", NonZeroU16::MIN).unwrap(),
            isolation: Isolation(NonZeroU64::MIN),
            deadline: 5,
        };
        enum Close {
            DropOpen,
            DropWhileDraining,
            Finish,
        }

        for close in [Close::DropOpen, Close::DropWhileDraining, Close::Finish] {
            let slot = ConsumerSlot::new(request.destination, request.isolation);
            let fence_calls = Cell::new(0);
            let drain_calls = Cell::new(0);
            let now = Cell::new(1);
            let drain_error = Cell::new(false);
            let allocate = |request| {
                Ok(FixtureOwner {
                    owner_scope: None,
                    request,
                    now: &now,
                    connected: false,
                    fenced: false,
                    reply: Reply::Pending,
                    fence_calls: &fence_calls,
                    drain_error: &drain_error,
                    drain_calls: &drain_calls,
                })
            };
            let refused = |_| -> Result<FixtureOwner<'_>, Error> {
                panic!("the undrained slot must refuse before allocation")
            };
            let mut stream = slot.connect(request, allocate).unwrap();
            assert_eq!(stream.poll_open(), Ok(Poll::Pending));
            assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));
            assert_eq!(stream.poll_write(b"request"), Ok(Poll::Ready(7)));
            let mut output = [0xa5; 16];
            assert_eq!(stream.poll_read(&mut output), Ok(Poll::Pending));
            assert_eq!(output, [0xa5; 16]);

            if !matches!(close, Close::DropOpen) {
                assert_eq!(stream.poll_retire(), Ok(Poll::Pending));
                assert_eq!(stream.poll_read(&mut output), Err(Error::Cancelled));
                assert_eq!(output, [0xa5; 16]);
                assert_eq!(stream.poll_write(b"late"), Err(Error::Cancelled));
                assert!(matches!(
                    slot.connect(request, refused),
                    Err(Error::Unavailable)
                ));
            }
            if matches!(close, Close::Finish) {
                assert_eq!(stream.poll_retire(), Ok(Poll::Ready(())));
                assert_eq!(stream.poll_retire(), Ok(Poll::Ready(())));
            }

            drop(stream);
            assert_eq!(fence_calls.get(), 1);
            match close {
                Close::DropOpen => assert_eq!(drain_calls.get(), 0),
                Close::DropWhileDraining => assert_eq!(drain_calls.get(), 1),
                Close::Finish => assert_eq!(drain_calls.get(), 2),
            }
            if matches!(close, Close::Finish) {
                assert!(slot.connect(request, allocate).is_ok());
            } else {
                assert!(matches!(
                    slot.connect(request, refused),
                    Err(Error::Unavailable)
                ));
            }
        }
    }

    #[test]
    fn cancel_while_waiting_for_connected_keeps_the_slot_until_drain() {
        use crate::{ConsumerDrainStatus, StreamStatus};
        use core::num::NonZeroU16;

        let request = Connect {
            destination: Destination::new("offline.example", NonZeroU16::MIN).unwrap(),
            isolation: Isolation(NonZeroU64::MIN),
            deadline: 5,
        };
        let slot = ConsumerSlot::new(request.destination, request.isolation);
        let now = Cell::new(1);
        let fence_calls = Cell::new(0);
        let drain_calls = Cell::new(0);
        let drain_error = Cell::new(false);
        let mut stream = slot
            .connect(request, |request| {
                Ok(FixtureOwner {
                    owner_scope: None,
                    request,
                    now: &now,
                    connected: false,
                    fenced: false,
                    reply: Reply::Pending,
                    fence_calls: &fence_calls,
                    drain_error: &drain_error,
                    drain_calls: &drain_calls,
                })
            })
            .unwrap();

        assert_eq!(stream.poll_open(), Ok(Poll::Pending));
        assert!(stream.observation().awaiting_connected);
        stream.cancel();
        stream.cancel();
        assert_eq!(stream.poll_open(), Err(Error::Cancelled));
        assert_eq!(stream.status(), StreamStatus::Draining);
        assert!(!stream.observation().awaiting_connected);
        assert_eq!(fence_calls.get(), 1);
        assert_eq!(drain_calls.get(), 0);

        assert_eq!(stream.poll_retire(), Ok(Poll::Pending));
        assert_eq!(slot.drain_status(), ConsumerDrainStatus::Reserved);
        assert_eq!(stream.poll_retire(), Ok(Poll::Ready(())));
        assert_eq!(slot.drain_status(), ConsumerDrainStatus::Confirmed);
        assert_eq!(fence_calls.get(), 1);
        assert_eq!(drain_calls.get(), 2);
    }

    #[test]
    fn local_cancel_discards_unread_data_and_keeps_the_slot_until_owner_drain() {
        let request = Connect {
            destination: Destination::new("offline.example", core::num::NonZeroU16::MIN).unwrap(),
            isolation: Isolation(NonZeroU64::MIN),
            deadline: 5,
        };
        let slot = ConsumerSlot::new(request.destination, request.isolation);
        let mailbox = Cell::new(None);
        let now = Cell::new(1);
        let fence_calls = Cell::new(0);
        let drain_calls = Cell::new(0);
        let drain_error = Cell::new(false);
        let allocate = |request| {
            Ok(FixtureOwner {
                owner_scope: None,
                request,
                now: &now,
                connected: false,
                fenced: false,
                reply: Reply::Echo(&mailbox),
                fence_calls: &fence_calls,
                drain_error: &drain_error,
                drain_calls: &drain_calls,
            })
        };
        let refused = |_| -> Result<FixtureOwner<'_>, Error> {
            panic!("the occupied slot must refuse before allocation")
        };
        let mut stream = slot.connect(request, allocate).unwrap();
        assert_eq!(stream.poll_open(), Ok(Poll::Pending));
        assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));
        assert_eq!(stream.poll_write(b"abcd"), Ok(Poll::Ready(4)));
        let mut output = [0xa5; 2];
        assert_eq!(stream.poll_read(&mut output), Ok(Poll::Ready(2)));
        assert_eq!(&output, b"ab");
        assert_eq!(mailbox.get(), None);

        // The stream still holds "cd". The owner holds a second, independent reply.
        assert_eq!(stream.poll_write(b"efgh"), Ok(Poll::Ready(4)));
        assert_eq!(stream.poll_write(b"full"), Ok(Poll::Pending));
        assert_eq!(mailbox.get(), Some(*b"efgh"));
        output.fill(0xa5);
        stream.cancel();
        stream.cancel();

        // This owner never sends END in echo mode. Local close is cancellation.
        assert_eq!(stream.poll_read(&mut output), Err(Error::Cancelled));
        assert_eq!(output, [0xa5; 2]);
        assert_eq!(stream.poll_write(b"late"), Err(Error::Cancelled));
        assert_eq!(fence_calls.get(), 1);
        assert_eq!(drain_calls.get(), 0);
        assert!(matches!(
            slot.connect(request, refused),
            Err(Error::Unavailable)
        ));

        assert_eq!(stream.poll_retire(), Ok(Poll::Pending));
        assert_eq!(mailbox.get(), Some(*b"efgh"));
        assert!(matches!(
            slot.connect(request, refused),
            Err(Error::Unavailable)
        ));
        assert_eq!(stream.poll_retire(), Ok(Poll::Ready(())));
        assert_eq!(mailbox.get(), None);

        // The old stream is still held. Its next retirement poll cannot free its successor.
        let mut successor = slot.connect(request, allocate).unwrap();
        assert_eq!(stream.poll_retire(), Ok(Poll::Ready(())));
        assert_eq!(drain_calls.get(), 2);
        assert_eq!(fence_calls.get(), 1);
        assert!(matches!(
            slot.connect(request, refused),
            Err(Error::Unavailable)
        ));
        assert_eq!(successor.poll_open(), Ok(Poll::Pending));
        assert_eq!(successor.poll_open(), Ok(Poll::Ready(())));
        assert_eq!(successor.poll_read(&mut output), Ok(Poll::Pending));
        assert_eq!(output, [0xa5; 2]);
        assert_eq!(successor.poll_retire(), Ok(Poll::Ready(())));
    }

    #[test]
    fn generic_consumer_keeps_reply_through_eof_and_expired_deadline() {
        use crate::RetirementStatus;
        use core::num::{NonZeroU16, NonZeroU64};

        let request = Connect {
            destination: Destination::new("offline.example", NonZeroU16::MIN).unwrap(),
            isolation: Isolation(NonZeroU64::MIN),
            deadline: 5,
        };
        let slot = ConsumerSlot::new(request.destination, request.isolation);
        let now = Cell::new(1);
        let drain_calls = Cell::new(0);
        let fence_calls = Cell::new(0);
        let drain_error = Cell::new(false);
        let mut stream = slot
            .connect(request, |request| {
                Ok(FixtureOwner {
                    owner_scope: None,
                    request,
                    now: &now,
                    connected: false,
                    fenced: false,
                    reply: Reply::DataThenEof { data_sent: false },
                    fence_calls: &fence_calls,
                    drain_error: &drain_error,
                    drain_calls: &drain_calls,
                })
            })
            .unwrap();
        assert_eq!(stream.poll_open(), Ok(Poll::Pending));
        assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));
        assert_eq!(stream.poll_write(b"request"), Ok(Poll::Ready(7)));
        let mut reply = [0; 5];
        assert_eq!(stream.poll_read(&mut reply), Ok(Poll::Ready(5)));
        let mut eof_scratch = [0xa5];
        assert_eq!(stream.poll_read(&mut eof_scratch), Ok(Poll::Ready(0)));
        assert_eq!(eof_scratch, [0xa5]);
        assert_eq!(fence_calls.get(), 1);
        assert_eq!(drain_calls.get(), 0);

        let mut retiring = stream.retire_with(reply);
        assert_eq!(retiring.status(), RetirementStatus::Pending);
        assert_eq!(drain_calls.get(), 0);
        assert_eq!(retiring.poll_complete(), Ok(Poll::Pending));
        assert_eq!(retiring.status(), RetirementStatus::Pending);
        assert_eq!(drain_calls.get(), 1);
        now.set(request.deadline + 1);
        assert!(matches!(
            slot.connect(request, |_| -> Result<FixtureOwner<'_>, Error> {
                panic!("the undrained slot must refuse before allocation")
            }),
            Err(Error::Unavailable)
        ));
        assert_eq!(retiring.poll_complete(), Ok(Poll::Ready(*b"reply")));
        assert_eq!(retiring.status(), RetirementStatus::Delivered);
        assert_eq!(retiring.poll_complete(), Err(Error::Cancelled));
        assert_eq!(retiring.status(), RetirementStatus::Delivered);
        assert_eq!(drain_calls.get(), 2);
        assert_eq!(fence_calls.get(), 1);
    }

    #[test]
    fn delivers_two_results_in_order_on_one_consumer_slot() {
        use crate::RetirementStatus;
        use core::num::NonZeroU16;

        let request = Connect {
            destination: Destination::new("offline.example", NonZeroU16::MIN).unwrap(),
            isolation: Isolation(NonZeroU64::MIN),
            deadline: 5,
        };
        let slot = ConsumerSlot::new(request.destination, request.isolation);
        let now = Cell::new(1);
        let drain_error = Cell::new(false);
        let mailboxes = [Cell::new(None), Cell::new(None)];
        let fences = [Cell::new(0), Cell::new(0)];
        let drains = [Cell::new(0), Cell::new(0)];
        let begin = |index: usize, request, body: &[u8; 4]| {
            let mut stream = slot
                .connect(request, |request| {
                    Ok(FixtureOwner {
                        owner_scope: None,
                        request,
                        now: &now,
                        connected: false,
                        fenced: false,
                        reply: Reply::Echo(&mailboxes[index]),
                        fence_calls: &fences[index],
                        drain_error: &drain_error,
                        drain_calls: &drains[index],
                    })
                })
                .unwrap();
            assert_eq!(stream.poll_open(), Ok(Poll::Pending));
            assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));
            assert_eq!(stream.poll_write(body), Ok(Poll::Ready(body.len())));
            let mut response = [0; 4];
            assert_eq!(stream.poll_read(&mut response), Ok(Poll::Ready(body.len())));
            let mut pending = stream.retire_with(Ok::<_, ()>(response));
            assert_eq!(pending.status(), RetirementStatus::Pending);
            assert_eq!(pending.poll_complete(), Ok(Poll::Pending));
            assert_eq!(pending.status(), RetirementStatus::Pending);
            pending
        };

        let mut first = begin(0, request, b"one!");
        let second_request = Connect {
            deadline: 8,
            ..request
        };
        assert!(matches!(
            slot.connect::<FixtureOwner<'_>>(second_request, |_| {
                panic!("the second request must not allocate before first drain")
            }),
            Err(Error::Unavailable)
        ));
        assert_eq!(first.poll_complete(), Ok(Poll::Ready(Ok(*b"one!"))));
        assert_eq!(first.status(), RetirementStatus::Delivered);

        let mut second = begin(1, second_request, b"two!");
        assert_eq!(first.status(), RetirementStatus::Delivered);
        assert_eq!(first.poll_complete(), Err(Error::Cancelled));
        assert_eq!(second.status(), RetirementStatus::Pending);
        assert_eq!((drains[0].get(), drains[1].get()), (2, 1));

        assert_eq!(second.poll_complete(), Ok(Poll::Ready(Ok(*b"two!"))));
        assert_eq!(second.status(), RetirementStatus::Delivered);
        assert_eq!(second.poll_complete(), Err(Error::Cancelled));
        assert_eq!((fences[0].get(), fences[1].get()), (1, 1));
        assert_eq!((drains[0].get(), drains[1].get()), (2, 2));
    }

    #[test]
    fn adapter_result_can_be_discarded_without_abandoning_drain() {
        use crate::RetirementStatus;
        use core::num::NonZeroU16;

        struct DropMarker<'a>(&'a Cell<bool>);
        impl Drop for DropMarker<'_> {
            fn drop(&mut self) {
                self.0.set(true);
            }
        }

        let request = Connect {
            destination: Destination::new("offline.example", NonZeroU16::MIN).unwrap(),
            isolation: Isolation(NonZeroU64::MIN),
            deadline: 5,
        };
        let slot = ConsumerSlot::new(request.destination, request.isolation);
        let now = Cell::new(1);
        let mailbox = Cell::new(None);
        let fences = Cell::new(0);
        let drains = Cell::new(0);
        let drain_error = Cell::new(false);
        let exchange = |request, bytes: &[u8; 4]| {
            let mut stream = slot
                .connect(request, |request| {
                    Ok(FixtureOwner {
                        owner_scope: None,
                        request,
                        now: &now,
                        connected: false,
                        fenced: false,
                        reply: Reply::Echo(&mailbox),
                        fence_calls: &fences,
                        drain_error: &drain_error,
                        drain_calls: &drains,
                    })
                })
                .unwrap();
            assert_eq!(stream.poll_open(), Ok(Poll::Pending));
            assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));
            assert_eq!(stream.poll_write(bytes), Ok(Poll::Ready(bytes.len())));
            let mut response = [0; 4];
            assert_eq!(
                stream.poll_read(&mut response),
                Ok(Poll::Ready(bytes.len()))
            );
            (stream, response)
        };
        let (first, response) = exchange(request, b"old!");
        assert_eq!(response, *b"old!");
        let dropped = Cell::new(false);
        let pending = first.retire_with((response, DropMarker(&dropped)));
        let mut pending = pending.discard_result();
        assert!(dropped.get());
        assert_eq!(pending.status(), RetirementStatus::Pending);
        assert_eq!((fences.get(), drains.get()), (1, 0));
        assert_eq!(pending.poll_complete(), Ok(Poll::Pending));

        let next_request = Connect {
            deadline: 8,
            ..request
        };
        let refuse_allocation = |_| -> Result<FixtureOwner<'_>, Error> {
            panic!("withdrawal did not release the old reservation")
        };
        assert!(matches!(
            slot.connect(next_request, refuse_allocation),
            Err(Error::Unavailable)
        ));
        assert_eq!(pending.poll_complete(), Ok(Poll::Ready(())));
        assert_eq!(pending.status(), RetirementStatus::Delivered);
        assert_eq!((fences.get(), drains.get()), (1, 2));

        drains.set(0);
        let (second, response) = exchange(next_request, b"new!");
        let mut next = second.retire_with(response);
        assert_eq!(pending.poll_complete(), Err(Error::Cancelled));
        assert_eq!(drains.get(), 0);
        assert_eq!(next.poll_complete(), Ok(Poll::Pending));
        assert_eq!(next.poll_complete(), Ok(Poll::Ready(*b"new!")));

        let mut completed = next.discard_result();
        assert_eq!(completed.status(), RetirementStatus::Delivered);
        assert_eq!(completed.poll_complete(), Err(Error::Cancelled));
        assert_eq!((fences.get(), drains.get()), (2, 2));
    }

    #[test]
    fn slot_status_distinguishes_pending_drain_from_quarantine() {
        use crate::ConsumerSlotStatus::{Available, Quarantined, Reserved};
        use core::num::NonZeroU16;

        let request = Connect {
            destination: Destination::new("offline.example", NonZeroU16::MIN).unwrap(),
            isolation: Isolation(NonZeroU64::MIN),
            deadline: 5,
        };
        for (confirm_drain, after_drop) in [(true, Available), (false, Quarantined)] {
            let slot = ConsumerSlot::new(request.destination, request.isolation);
            let now = Cell::new(1);
            let fence_calls = Cell::new(0);
            let drain_calls = Cell::new(0);
            let drain_error = Cell::new(false);
            assert_eq!(slot.status(), Available);
            let mut stream = slot
                .connect(request, |request| {
                    assert_eq!(slot.status(), Reserved);
                    Ok(FixtureOwner {
                        owner_scope: None,
                        request,
                        now: &now,
                        connected: false,
                        fenced: false,
                        reply: Reply::Pending,
                        fence_calls: &fence_calls,
                        drain_error: &drain_error,
                        drain_calls: &drain_calls,
                    })
                })
                .unwrap();
            assert_eq!(stream.poll_open(), Ok(Poll::Pending));
            assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));

            stream.cancel();
            assert_eq!(slot.status(), Reserved);
            assert_eq!(stream.poll_retire(), Ok(Poll::Pending));
            assert_eq!(slot.status(), Reserved);
            assert_eq!(drain_calls.get(), 1);

            if confirm_drain {
                assert_eq!(stream.poll_retire(), Ok(Poll::Ready(())));
                assert_eq!(slot.status(), Available);
            }
            drop(stream);
            assert_eq!(slot.status(), after_drop);
        }
    }

    #[test]
    fn failed_or_abandoned_retirement_discards_the_application_result() {
        use crate::RetirementStatus;
        use core::num::{NonZeroU16, NonZeroU64};

        struct TrackedResult<'a>(&'a Cell<usize>);
        impl Drop for TrackedResult<'_> {
            fn drop(&mut self) {
                self.0.set(self.0.get() + 1);
            }
        }

        let request = Connect {
            destination: Destination::new("offline.example", NonZeroU16::MIN).unwrap(),
            isolation: Isolation(NonZeroU64::MIN),
            deadline: 5,
        };
        for fail_drain in [false, true] {
            let slot = ConsumerSlot::new(request.destination, request.isolation);
            let now = Cell::new(1);
            let fence_calls = Cell::new(0);
            let drain_calls = Cell::new(0);
            let drain_error = Cell::new(fail_drain);
            let discarded = Cell::new(0);
            let mut stream = slot
                .connect(request, |request| {
                    Ok(FixtureOwner {
                        owner_scope: None,
                        request,
                        now: &now,
                        connected: false,
                        fenced: false,
                        reply: Reply::Pending,
                        fence_calls: &fence_calls,
                        drain_error: &drain_error,
                        drain_calls: &drain_calls,
                    })
                })
                .unwrap();
            assert_eq!(stream.poll_open(), Ok(Poll::Pending));
            assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));
            let mut retiring = stream.retire_with(TrackedResult(&discarded));
            assert_eq!(retiring.status(), RetirementStatus::Pending);
            assert_eq!(drain_calls.get(), 0);
            assert_eq!(fence_calls.get(), 1);
            assert!(matches!(retiring.poll_complete(), Ok(Poll::Pending)));
            assert_eq!(retiring.status(), RetirementStatus::Pending);
            assert_eq!(discarded.get(), 0);

            if fail_drain {
                assert!(matches!(retiring.poll_complete(), Err(Error::Transport)));
                assert_eq!(retiring.status(), RetirementStatus::Failed);
                assert_eq!(discarded.get(), 1);
                assert!(matches!(retiring.poll_complete(), Err(Error::Cancelled)));
                assert_eq!(retiring.status(), RetirementStatus::Failed);
            }
            drop(retiring);
            assert_eq!(discarded.get(), 1);
            assert_eq!(drain_calls.get(), if fail_drain { 2 } else { 1 });
            assert!(matches!(
                slot.connect(request, |_| -> Result<FixtureOwner<'_>, Error> {
                    panic!("the owner has not confirmed drain")
                }),
                Err(Error::Unavailable)
            ));
        }
    }

    pub(crate) fn fixture_scope() -> CircuitScope<'static, u64> {
        use core::num::{NonZeroU16, NonZeroU64};
        use mrml_network_lease::{
            StreamOperation,
            guest::{Binding, Peer},
        };

        let id = NonZeroU64::MIN;
        CircuitScope {
            route: CircuitRoute {
                requester: Peer::from_task_token((2 << 32) | 1).unwrap(),
                network: Peer::from_task_token((3 << 32) | 1).unwrap(),
                launcher: Peer::from_task_token((4 << 32) | 1).unwrap(),
                control_object: NonZeroU64::new(10).unwrap(),
                reply_object: NonZeroU64::new(11).unwrap(),
            },
            binding: Binding {
                circuit: id,
                operation: StreamOperation {
                    provider_generation: id,
                    stream: id,
                    operation: id,
                    scratch: id,
                },
            },
            host: "offline.example",
            port: NonZeroU16::new(443).unwrap(),
            isolation: id,
            deadline: 10,
        }
    }

    #[test]
    fn owner_proof_matches_all_fields_and_retires_only_its_circuit() {
        use core::num::{NonZeroU16, NonZeroU64};
        use mrml_network_lease::guest::Peer;

        let scope = fixture_scope();
        let request = stream_request(scope).unwrap();
        let slot = ConsumerSlot::new(request.destination, request.isolation);
        let now = Cell::new(2);
        let current = Cell::new(Some(scope.binding.operation.provider_generation));
        let fence_calls = Cell::new(0);
        let drain_calls = Cell::new(0);
        let unrelated_fence = Cell::new(0);
        let unrelated_drain = Cell::new(0);
        let drain_error = Cell::new(false);
        let owner = |scope: CircuitScope<'static, u64>, fence, drain| FixtureOwner {
            owner_scope: Some((scope, &current)),
            request: stream_request(scope).unwrap(),
            now: &now,
            connected: false,
            fenced: false,
            reply: Reply::DataThenEof { data_sent: false },
            fence_calls: fence,
            drain_error: &drain_error,
            drain_calls: drain,
        };
        let mut proof = OwnerAdmission::fixture(scope, 2, owner(scope, &fence_calls, &drain_calls));
        let other = NonZeroU64::new(99).unwrap();
        let check = |change: fn(&mut CircuitScope<'static, u64>)| {
            let mut mismatch = scope;
            change(&mut mismatch);
            mismatch
        };
        let mismatches = [
            check(|s| s.route.requester = Peer::from_task_token((2 << 32) | 2).unwrap()),
            check(|s| s.route.network = Peer::from_task_token((3 << 32) | 2).unwrap()),
            check(|s| s.route.launcher = Peer::from_task_token((4 << 32) | 2).unwrap()),
            check(|s| s.route.control_object = s.route.reply_object),
            check(|s| s.route.reply_object = s.route.control_object),
            check(|s| s.binding.operation.provider_generation = NonZeroU64::new(2).unwrap()),
            check(|s| s.binding.operation.stream = NonZeroU64::new(2).unwrap()),
            check(|s| s.binding.operation.operation = NonZeroU64::new(2).unwrap()),
            check(|s| s.binding.operation.scratch = NonZeroU64::new(2).unwrap()),
            check(|s| s.binding.circuit = NonZeroU64::new(2).unwrap()),
            check(|s| s.host = "OFFLINE.example"),
            check(|s| s.port = NonZeroU16::new(8443).unwrap()),
            check(|s| s.isolation = NonZeroU64::new(2).unwrap()),
            check(|s| s.deadline += 1),
        ];
        for mismatch in mismatches {
            assert!(matches!(
                slot.connect_owner(mismatch, Some(&mut proof)),
                Err(Error::Unauthorized)
            ));
        }
        assert_eq!(fence_calls.get(), 0);
        assert_eq!(drain_calls.get(), 0);
        assert!(matches!(
            slot.connect_owner::<FixtureOwner<'_>>(scope, None),
            Err(Error::Unavailable)
        ));
        let mut stream = slot.connect_owner(scope, Some(&mut proof)).unwrap();
        assert_eq!(stream.poll_open(), Ok(Poll::Pending));
        assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));
        assert_eq!(stream.poll_write(b"request"), Ok(Poll::Ready(7)));
        let mut reply = [0; 5];
        assert_eq!(stream.poll_read(&mut reply), Ok(Poll::Ready(5)));
        let mut unrelated = scope;
        unrelated.binding.circuit = other;
        unrelated.binding.operation.operation = other;
        let mut second = OwnerAdmission::fixture(
            unrelated,
            2,
            owner(unrelated, &unrelated_fence, &unrelated_drain),
        );
        // Scope is still owner-local while draining, even after its deadline.
        now.set(scope.deadline + 1);
        let mut retiring = stream.retire_with(reply);
        assert_eq!(retiring.poll_complete(), Ok(Poll::Pending));
        assert!(matches!(
            slot.connect_owner(unrelated, Some(&mut second)),
            Err(Error::Unavailable)
        ));
        assert_eq!(retiring.poll_complete(), Ok(Poll::Ready(*b"reply")));
        assert_eq!(retiring.poll_complete(), Err(Error::Cancelled));
        assert_eq!((fence_calls.get(), drain_calls.get()), (1, 2));
        assert_eq!((unrelated_fence.get(), unrelated_drain.get()), (0, 0));
        assert!(matches!(
            slot.connect_owner(scope, Some(&mut proof)),
            Err(Error::Unavailable)
        ));
    }

    #[test]
    fn owner_epoch_lost_after_claim_refuses_open_and_holds_the_slot_until_drain() {
        let scope = fixture_scope();
        let request = stream_request(scope).unwrap();
        let generation = scope.binding.operation.provider_generation;
        let successor_generation = NonZeroU64::new(generation.get() + 1).unwrap();
        let mut successor_scope = scope;
        successor_scope.binding.operation.provider_generation = successor_generation;
        successor_scope.binding.circuit = successor_generation;

        for unavailable_generation in [None, Some(successor_generation)] {
            let slot = ConsumerSlot::new(request.destination, request.isolation);
            let current = Cell::new(Some(generation));
            let now = Cell::new(2);
            let fence_calls = Cell::new(0);
            let drain_calls = Cell::new(0);
            let successor_fence = Cell::new(0);
            let successor_drain = Cell::new(0);
            let drain_error = Cell::new(false);
            let owner = |scope, fence, drain| FixtureOwner {
                owner_scope: Some((scope, &current)),
                request: stream_request(scope).unwrap(),
                now: &now,
                connected: false,
                fenced: false,
                reply: Reply::Pending,
                fence_calls: fence,
                drain_error: &drain_error,
                drain_calls: drain,
            };
            let mut proof =
                OwnerAdmission::fixture(scope, 2, owner(scope, &fence_calls, &drain_calls));
            let mut stream = slot.connect_owner(scope, Some(&mut proof)).unwrap();

            current.set(unavailable_generation);
            assert_eq!(stream.poll_open(), Err(Error::Unauthorized));
            assert_eq!(stream.poll_open(), Err(Error::Cancelled));
            assert_eq!((fence_calls.get(), drain_calls.get()), (1, 0));
            assert_eq!(stream.poll_retire(), Ok(Poll::Pending));

            current.set(Some(successor_generation));
            let mut successor = OwnerAdmission::fixture(
                successor_scope,
                2,
                owner(successor_scope, &successor_fence, &successor_drain),
            );
            assert!(matches!(
                slot.connect_owner(successor_scope, Some(&mut successor)),
                Err(Error::Unavailable)
            ));
            assert_eq!(stream.poll_retire(), Ok(Poll::Ready(())));
            assert_eq!((fence_calls.get(), drain_calls.get()), (1, 2));
            assert_eq!((successor_fence.get(), successor_drain.get()), (0, 0));
            assert!(matches!(
                slot.connect_owner(scope, Some(&mut proof)),
                Err(Error::Unavailable)
            ));
            let mut replacement = slot
                .connect_owner(successor_scope, Some(&mut successor))
                .unwrap();
            assert_eq!(replacement.poll_retire(), Ok(Poll::Pending));
            assert_eq!(replacement.poll_retire(), Ok(Poll::Ready(())));
        }
    }

    #[test]
    fn idle_owner_retirement_requires_fresh_admission_before_reopening() {
        let first = fixture_scope();
        let request = stream_request(first).unwrap();
        let slot = ConsumerSlot::new(request.destination, request.isolation);
        let mut arranged = first;
        arranged.binding.circuit = NonZeroU64::new(2).unwrap();
        arranged.binding.operation.operation = arranged.binding.circuit;
        let mut replacement = arranged;
        replacement.binding.circuit = NonZeroU64::new(3).unwrap();
        replacement.binding.operation.operation = replacement.binding.circuit;
        replacement.binding.operation.provider_generation = NonZeroU64::new(2).unwrap();
        replacement.route.control_object = NonZeroU64::new(20).unwrap();
        replacement.route.reply_object = NonZeroU64::new(21).unwrap();
        replacement.deadline += 1;

        let current = Cell::new(Some(first.binding.operation.provider_generation));
        let now = Cell::new(2);
        let mailboxes = [Cell::new(None), Cell::new(None), Cell::new(None)];
        let fences = [Cell::new(0), Cell::new(0), Cell::new(0)];
        let drains = [Cell::new(0), Cell::new(0), Cell::new(0)];
        let drain_error = Cell::new(false);
        let owner_proof = |scope, index: usize| {
            OwnerAdmission::fixture(
                scope,
                now.get(),
                FixtureOwner {
                    owner_scope: Some((scope, &current)),
                    request: stream_request(scope).unwrap(),
                    now: &now,
                    connected: false,
                    fenced: false,
                    reply: Reply::Echo(&mailboxes[index]),
                    fence_calls: &fences[index],
                    drain_error: &drain_error,
                    drain_calls: &drains[index],
                },
            )
        };
        fn exchange<C: CircuitTransport>(mut stream: OutboundStream<'_, C>, body: &[u8; 4]) {
            assert_eq!(stream.poll_open(), Ok(Poll::Pending));
            assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));
            assert_eq!(stream.poll_write(body), Ok(Poll::Ready(body.len())));
            let mut reply = [0; 4];
            assert_eq!(stream.poll_read(&mut reply), Ok(Poll::Ready(body.len())));
            let mut retiring = stream.retire_with(reply);
            assert_eq!(retiring.poll_complete(), Ok(Poll::Pending));
            assert_eq!(retiring.poll_complete(), Ok(Poll::Ready(*body)));
        }

        let mut initial = owner_proof(first, 0);
        exchange(
            slot.connect_owner(first, Some(&mut initial)).unwrap(),
            b"old!",
        );
        assert_eq!((fences[0].get(), drains[0].get()), (1, 2));

        // The slot is idle. The owner retires with an unclaimed arrangement.
        let mut retired = owner_proof(arranged, 1);
        current.set(None);
        assert!(matches!(
            slot.connect_owner::<FixtureOwner<'_>>(arranged, None),
            Err(Error::Unavailable)
        ));
        assert!(matches!(
            slot.connect_owner(arranged, Some(&mut retired)),
            Err(Error::Unauthorized)
        ));

        current.set(Some(replacement.binding.operation.provider_generation));
        let mut fresh = owner_proof(replacement, 2);
        let mut old_route = replacement;
        old_route.route = arranged.route;
        assert!(matches!(
            slot.connect_owner(old_route, Some(&mut fresh)),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            slot.connect_owner(arranged, Some(&mut retired)),
            Err(Error::Unauthorized)
        ));
        assert_eq!((fences[1].get(), drains[1].get()), (0, 0));

        let stream = slot.connect_owner(replacement, Some(&mut fresh)).unwrap();
        exchange(stream, b"new!");
        assert_eq!((fences[2].get(), drains[2].get()), (1, 2));
    }

    #[test]
    fn owner_shutdown_before_reply_waits_for_original_circuit_drain() {
        use crate::StreamStatus;

        let scope = fixture_scope();
        let request = stream_request(scope).unwrap();
        let slot = ConsumerSlot::new(request.destination, request.isolation);
        let now = Cell::new(2);
        let current = Cell::new(Some(scope.binding.operation.provider_generation));
        let stopping = Cell::new(false);
        let drain_ack = Cell::new(None);
        let fence_calls = Cell::new(0);
        let drain_calls = Cell::new(0);
        let drain_error = Cell::new(false);
        let mut proof = OwnerAdmission::fixture(
            scope,
            now.get(),
            FixtureOwner {
                owner_scope: Some((scope, &current)),
                request,
                now: &now,
                connected: false,
                fenced: false,
                reply: Reply::OwnerStopping(&stopping, &drain_ack),
                fence_calls: &fence_calls,
                drain_error: &drain_error,
                drain_calls: &drain_calls,
            },
        );
        let mut stream = slot.connect_owner(scope, Some(&mut proof)).unwrap();
        assert_eq!(stream.poll_open(), Ok(Poll::Pending));
        assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));
        assert_eq!(stream.poll_write(b"request"), Ok(Poll::Ready(7)));

        let mut output = [0xa5; 4];
        assert_eq!(stream.poll_read(&mut output), Ok(Poll::Pending));
        assert_eq!(output, [0xa5; 4]);
        assert_eq!(stream.status(), StreamStatus::Open);

        stopping.set(true);
        assert_eq!(stream.poll_read(&mut output), Err(Error::Cancelled));
        assert_eq!(output, [0xa5; 4]);
        assert_eq!(stream.status(), StreamStatus::Draining);
        assert!(!stream.observation().peer_eof);
        assert_eq!((fence_calls.get(), drain_calls.get()), (1, 0));
        assert_eq!(stream.poll_retire(), Ok(Poll::Pending));

        // The adapter has observed another circuit's completion, not this one's.
        drain_ack.set(NonZeroU64::new(scope.binding.circuit.get() + 1));
        assert_eq!(stream.poll_retire(), Ok(Poll::Pending));
        assert_eq!(stream.poll_read(&mut output), Err(Error::Cancelled));
        assert_eq!(output, [0xa5; 4]);

        drain_ack.set(Some(scope.binding.circuit));
        assert_eq!(stream.poll_retire(), Ok(Poll::Ready(())));
        assert_eq!(stream.status(), StreamStatus::Retired);
        assert_eq!((fence_calls.get(), drain_calls.get()), (1, 3));
    }

    #[test]
    fn owner_proof_refuses_revocation_and_expiry_without_reactivation() {
        let scope = fixture_scope();
        for (active, original_time, same_circuit, error) in [
            (false, 2, true, Error::Unauthorized),
            (true, 2, false, Error::Unauthorized),
            (true, 1, true, Error::Clock),
            (true, scope.deadline, true, Error::Deadline),
        ] {
            let request = stream_request(scope).unwrap();
            let slot = ConsumerSlot::new(request.destination, request.isolation);
            let now = Cell::new(original_time);
            let generation = scope.binding.operation.provider_generation;
            let current = Cell::new(active.then_some(generation));
            let fence_calls = Cell::new(0);
            let drain_calls = Cell::new(0);
            let drain_error = Cell::new(false);
            let mut held_scope = scope;
            if !same_circuit {
                held_scope.binding.circuit = core::num::NonZeroU64::new(2).unwrap();
            }
            let mut proof = OwnerAdmission::fixture(
                scope,
                2,
                FixtureOwner {
                    owner_scope: Some((held_scope, &current)),
                    request: stream_request(scope).unwrap(),
                    now: &now,
                    connected: false,
                    fenced: false,
                    reply: Reply::Pending,
                    fence_calls: &fence_calls,
                    drain_error: &drain_error,
                    drain_calls: &drain_calls,
                },
            );
            assert!(
                matches!(slot.connect_owner(scope, Some(&mut proof)), Err(actual) if actual == error)
            );
            current.set(Some(generation));
            now.set(2);
            assert!(
                matches!(slot.connect_owner(scope, Some(&mut proof)), Err(actual) if actual == error)
            );
            assert_eq!((fence_calls.get(), drain_calls.get()), (0, 0));
        }
    }
}
