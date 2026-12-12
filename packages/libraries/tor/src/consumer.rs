use crate::wire::{RELAY_BODY_LEN, RelayMessage};
use crate::{CircuitTransport, Connect, Destination, Error, Isolation, OutboundStream};
use core::{cell::Cell, task::Poll};

#[derive(Clone, Copy, Eq, PartialEq)]
enum Slot {
    Available,
    Owned,
    Quarantined,
}

/// A local owner's authorization for one consumer and exit destination.
/// The provisioning adapter assigns the isolation label and keeps this slot
/// with the consumer across retries. This is not an installed Network grant.
pub struct ConsumerSlot<'a> {
    allowed: Destination<'a>,
    isolation: Isolation,
    state: Cell<Slot>,
}

impl<'a> ConsumerSlot<'a> {
    pub const fn new(allowed: Destination<'a>, isolation: Isolation) -> Self {
        Self {
            allowed,
            isolation,
            state: Cell::new(Slot::Available),
        }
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
        if self.state.get() != Slot::Available {
            return Err(Error::Unavailable);
        }
        self.state.set(Slot::Owned);
        let mut reservation = Reservation(Some(&self.state));
        match allocate(request) {
            Ok(inner) => Ok(OutboundStream::new(
                OwnedCircuit { inner, reservation },
                request,
            )),
            Err(error) => {
                reservation.release();
                Err(error)
            }
        }
    }
}

struct Reservation<'a>(Option<&'a Cell<Slot>>);

impl Reservation<'_> {
    fn release(&mut self) {
        if let Some(slot) = self.0.take() {
            slot.set(Slot::Available);
        }
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if let Some(slot) = self.0.take() {
            slot.set(Slot::Quarantined);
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
            self.reservation.release();
        }
        Ok(drain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    enum Reply {
        AtDeadline,
        Pending,
        DataThenEof { data_sent: bool },
    }

    struct FixtureOwner<'a> {
        request: Connect<'static, u64>,
        now: &'a Cell<u64>,
        connected: bool,
        fenced: bool,
        reply: Reply,
        fence_calls: &'a Cell<usize>,
        drain_error: &'a Cell<bool>,
        drain_calls: &'a Cell<usize>,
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
            let (command, data): (u8, &[u8]) = if self.connected {
                match &mut self.reply {
                    Reply::AtDeadline => {
                        self.now.set(deadline);
                        (2, b"late reply")
                    }
                    Reply::Pending => return Ok(Poll::Pending),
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
            if calls == 0 {
                Ok(Poll::Pending)
            } else if self.drain_error.get() {
                Err(Error::Transport)
            } else {
                Ok(Poll::Ready(()))
            }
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
    fn generic_consumer_keeps_reply_through_eof_and_expired_deadline() {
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
        assert_eq!(retiring.poll_complete(), Ok(Poll::Pending));
        now.set(request.deadline + 1);
        assert!(matches!(
            slot.connect(request, |_| -> Result<FixtureOwner<'_>, Error> {
                panic!("the undrained slot must refuse before allocation")
            }),
            Err(Error::Unavailable)
        ));
        assert_eq!(retiring.poll_complete(), Ok(Poll::Ready(*b"reply")));
        assert_eq!(retiring.poll_complete(), Err(Error::Cancelled));
        assert_eq!(drain_calls.get(), 2);
        assert_eq!(fence_calls.get(), 1);
    }

    #[test]
    fn failed_or_abandoned_retirement_discards_the_application_result() {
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
            assert_eq!(fence_calls.get(), 1);
            assert!(matches!(retiring.poll_complete(), Ok(Poll::Pending)));
            assert_eq!(discarded.get(), 0);

            if fail_drain {
                assert!(matches!(retiring.poll_complete(), Err(Error::Transport)));
                assert_eq!(discarded.get(), 1);
                assert!(matches!(retiring.poll_complete(), Err(Error::Cancelled)));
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
}
