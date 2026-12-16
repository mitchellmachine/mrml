//! Socket-free caller cancellation, retirement, and successful continuation.
//! The synthetic owner stages one reply per circuit. The caller controls
//! reply readiness and drain acknowledgments independently.

#![no_std]
#![forbid(unsafe_code)]

use core::{
    cell::Cell,
    num::{NonZeroU16, NonZeroU64},
    task::Poll,
};
use mrml_tor::{
    CircuitTransport, Connect, ConsumerSlot, Destination, Error, Isolation, RetirementStatus,
    StreamStatus,
    wire::{RELAY_BODY_LEN, RelayMessage},
};

const BEGIN: u8 = 1;
const DATA: u8 = 2;
const CONNECTED: u8 = 4;

#[derive(Default)]
struct Signals {
    reply: Cell<Option<u16>>,
    fenced: Cell<Option<u16>>,
    drained: Cell<Option<u16>>,
}

struct MemoryOwner {
    requests: [Connect<'static, u64>; 2],
    now: u64,
    issued: usize,
    retired: usize,
}

impl MemoryOwner {
    fn allocate<'a>(
        &'a mut self,
        request: Connect<'_, u64>,
        signals: &'a Signals,
    ) -> Result<Circuit<'a>, Error> {
        if self.issued != self.retired {
            return Err(Error::Unavailable);
        }
        let expected = *self.requests.get(self.issued).ok_or(Error::Unavailable)?;
        if expected != request {
            return Err(Error::Unauthorized);
        }
        let id = [11, 12][self.issued];
        self.issued += 1;
        Ok(Circuit {
            owner: self,
            request: expected,
            signals,
            id,
            stage: Stage::Begin,
        })
    }
}

enum Stage {
    Begin,
    Connected,
    Open,
    Reply([u8; 4]),
    Fenced,
}

struct Circuit<'a> {
    owner: &'a mut MemoryOwner,
    request: Connect<'static, u64>,
    signals: &'a Signals,
    id: u16,
    stage: Stage,
}

impl CircuitTransport for Circuit<'_> {
    type Time = u64;

    fn authorizes(&self, request: &Connect<'_, u64>) -> bool {
        self.request == *request
    }

    fn now(&mut self) -> Result<u64, Error> {
        Ok(self.owner.now)
    }

    fn fill_entropy(&mut self, out: &mut [u8]) -> Result<(), Error> {
        let out: &mut [u8; 2] = out.try_into().map_err(|_| Error::Entropy)?;
        *out = self.id.to_be_bytes();
        Ok(())
    }

    fn poll_send(&mut self, deadline: u64, message: RelayMessage<'_>) -> Result<Poll<()>, Error> {
        assert_eq!(deadline, self.request.deadline);
        assert_eq!(message.stream, self.id);
        self.stage = match (&self.stage, message.command) {
            (Stage::Begin, BEGIN) => Stage::Connected,
            (Stage::Open, DATA) => {
                Stage::Reply(message.data.try_into().map_err(|_| Error::Protocol)?)
            }
            _ => return Err(Error::Protocol),
        };
        Ok(Poll::Ready(()))
    }

    fn poll_receive(
        &mut self,
        deadline: u64,
        out: &mut [u8; RELAY_BODY_LEN],
    ) -> Result<Poll<()>, Error> {
        assert_eq!(deadline, self.request.deadline);
        let (command, data): (u8, &[u8]) = match &self.stage {
            Stage::Connected => (CONNECTED, &[]),
            Stage::Reply(data) if self.signals.reply.get() == Some(self.id) => (DATA, data),
            Stage::Open | Stage::Reply(_) => return Ok(Poll::Pending),
            _ => return Err(Error::Protocol),
        };
        RelayMessage {
            command,
            stream: self.id,
            data,
        }
        .encode(out)
        .map_err(|_| Error::Protocol)?;
        self.stage = Stage::Open;
        Ok(Poll::Ready(()))
    }

    fn fence(&mut self) {
        self.stage = Stage::Fenced;
        self.signals.fenced.set(Some(self.id));
    }

    fn poll_drain(&mut self) -> Result<Poll<()>, Error> {
        assert!(matches!(self.stage, Stage::Fenced));
        if self.signals.drained.get() == Some(self.id) {
            self.owner.retired += 1;
            Ok(Poll::Ready(()))
        } else {
            Ok(Poll::Pending)
        }
    }
}

/// Cancel while waiting for a reply. Keep driving retirement on the original
/// stream, then borrow a fresh circuit from the same fixture owner and slot.
pub fn run() {
    let destination = Destination::new("cancel.example", NonZeroU16::new(443).unwrap()).unwrap();
    let first = Connect {
        destination,
        isolation: Isolation(NonZeroU64::MIN),
        deadline: 10,
    };
    let next = Connect {
        deadline: 20,
        ..first
    };
    let slot = ConsumerSlot::new(destination, first.isolation);
    let signals = Signals::default();
    let mut owner = MemoryOwner {
        requests: [first, next],
        now: 1,
        issued: 0,
        retired: 0,
    };

    {
        let mut stream = slot
            .connect(first, |request| owner.allocate(request, &signals))
            .unwrap();
        assert_eq!(stream.poll_open(), Ok(Poll::Pending));
        assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));
        assert_eq!(stream.poll_write(b"stop"), Ok(Poll::Ready(4)));
        let mut interested = [0; 4];
        assert_eq!(stream.poll_read(&mut interested), Ok(Poll::Pending));
        assert_eq!(interested, [0; 4]);

        stream.cancel();
        assert_eq!(signals.fenced.get(), Some(11));
        assert_eq!(stream.status(), StreamStatus::Draining);
        assert_eq!(stream.poll_retire(), Ok(Poll::Pending));
        signals.drained.set(Some(11));
        assert_eq!(stream.poll_retire(), Ok(Poll::Ready(())));
        assert_eq!(stream.status(), StreamStatus::Retired);
    }
    assert_eq!((owner.issued, owner.retired), (1, 1));

    owner.now = 11;
    let mut stream = slot
        .connect(next, |request| owner.allocate(request, &signals))
        .unwrap();
    assert_eq!(stream.poll_open(), Ok(Poll::Pending));
    assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));
    assert_eq!(stream.poll_write(b"next"), Ok(Poll::Ready(4)));
    signals.reply.set(Some(12));
    let mut response = [0; 4];
    assert_eq!(stream.poll_read(&mut response), Ok(Poll::Ready(4)));

    let mut retirement = stream.retire_with(response);
    assert_eq!(retirement.poll_complete(), Ok(Poll::Pending));
    assert_eq!(signals.fenced.get(), Some(12));
    signals.drained.set(Some(12));
    assert_eq!(retirement.poll_complete(), Ok(Poll::Ready(*b"next")));
    assert_eq!(retirement.status(), RetirementStatus::Delivered);
    drop(retirement);
    assert_eq!((owner.issued, owner.retired), (2, 2));
}

#[cfg(test)]
#[test]
fn cancelled_request_drains_before_the_same_owner_serves_the_next() {
    run();
}

#[cfg(test)]
#[test]
fn dropping_after_a_partial_read_keeps_the_slot_quarantined() {
    let request = Connect {
        destination: Destination::new("cancel.example", NonZeroU16::new(443).unwrap()).unwrap(),
        isolation: Isolation(NonZeroU64::MIN),
        deadline: 10,
    };
    let slot = ConsumerSlot::new(request.destination, request.isolation);
    let signals = Signals::default();
    let mut owner = MemoryOwner {
        requests: [request; 2],
        now: 1,
        issued: 0,
        retired: 0,
    };

    let mut stream = slot
        .connect(request, |request| owner.allocate(request, &signals))
        .unwrap();
    assert_eq!(stream.poll_open(), Ok(Poll::Pending));
    assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));
    assert_eq!(stream.poll_write(b"stop"), Ok(Poll::Ready(4)));
    signals.reply.set(Some(11));
    let mut scratch = [0; 2];
    assert_eq!(stream.poll_read(&mut scratch), Ok(Poll::Ready(2)));
    assert_eq!(&scratch, b"st");

    stream.cancel();
    assert_eq!(signals.fenced.get(), Some(11));
    scratch.copy_from_slice(b"ok");
    assert_eq!(stream.poll_retire(), Ok(Poll::Pending));
    drop(stream);

    assert_eq!(&scratch, b"ok");
    assert_eq!((owner.issued, owner.retired), (1, 0));
    assert!(matches!(
        slot.connect(request, |_| -> Result<Circuit<'_>, Error> {
            panic!("an abandoned slot must refuse before calling the allocator")
        }),
        Err(Error::Unavailable)
    ));
}

#[cfg(test)]
#[path = "../../../libraries/tor/examples/deferred_delivery.rs"]
mod deferred_delivery;

#[cfg(test)]
#[test]
fn completed_reply_can_be_withdrawn_until_the_caller_takes_it() {
    for drain_already_signaled in [false, true] {
        check_completed_reply_withdrawal(drain_already_signaled);
    }
}

#[cfg(test)]
fn check_completed_reply_withdrawal(drain_already_signaled: bool) {
    use deferred_delivery::DeferredDelivery;
    use mrml_tor::ConsumerSlotStatus::{Available, Reserved};

    struct DropMarker<'a>(&'a Cell<bool>);

    impl Drop for DropMarker<'_> {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }

    let destination = Destination::new("cancel.example", NonZeroU16::new(443).unwrap()).unwrap();
    let first = Connect {
        destination,
        isolation: Isolation(NonZeroU64::MIN),
        deadline: 10,
    };
    let next = Connect {
        deadline: 20,
        ..first
    };
    let slot = ConsumerSlot::new(destination, first.isolation);
    let signals = Signals::default();
    let mut owner = MemoryOwner {
        requests: [first, next],
        now: 1,
        issued: 0,
        retired: 0,
    };

    let dropped = Cell::new(false);
    for (request, id, expected) in [(first, 11, *b"done"), (next, 12, *b"next")] {
        let mut stream = slot
            .connect(request, |request| owner.allocate(request, &signals))
            .unwrap();
        assert_eq!(stream.poll_open(), Ok(Poll::Pending));
        assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));
        assert_eq!(
            stream.poll_write(&expected),
            Ok(Poll::Ready(expected.len()))
        );
        signals.reply.set(Some(id));
        let mut response = [0; 4];
        assert_eq!(
            stream.poll_read(&mut response),
            Ok(Poll::Ready(response.len()))
        );
        assert_eq!(response, expected);

        dropped.set(false);
        let mut delivery = DeferredDelivery::new(stream, (response, DropMarker(&dropped)));
        assert!(matches!(delivery.poll_complete(), Ok(Poll::Pending)));
        if id == 11 {
            if drain_already_signaled {
                signals.drained.set(Some(id));
            }
            assert_eq!(slot.status(), Reserved);
            assert!(!dropped.get());

            delivery.withdraw();
            assert!(dropped.get());
            assert_eq!(slot.status(), Reserved);
            assert_eq!(signals.fenced.get(), Some(id));
            if !drain_already_signaled {
                assert!(matches!(delivery.poll_complete(), Ok(Poll::Pending)));
                signals.drained.set(Some(id));
            }
            assert!(matches!(delivery.poll_complete(), Ok(Poll::Ready(None))));
        } else {
            signals.drained.set(Some(id));
            let Poll::Ready(Some(result)) = delivery.poll_complete().unwrap() else {
                panic!("the completed reply should belong to the caller");
            };
            assert_eq!(result.0, expected);
            delivery.withdraw();
            assert!(!dropped.get());
            assert!(matches!(delivery.poll_complete(), Err(Error::Cancelled)));
            drop(result);
            assert!(dropped.get());
        }
        assert_eq!(slot.status(), Available);
    }
    assert_eq!((owner.issued, owner.retired), (2, 2));
}

#[cfg(test)]
#[test]
fn late_queued_request_completes_while_the_busy_session_waits() {
    use deferred_delivery::{DeferredDelivery, NextAdmission, try_admit_next};
    use mrml_tor::ConsumerDrainStatus::{Confirmed, Idle, Reserved};

    let destination = Destination::new("cancel.example", NonZeroU16::new(443).unwrap()).unwrap();
    let [first, second] = [1, 2].map(|label| Connect {
        destination,
        isolation: Isolation(NonZeroU64::new(label).unwrap()),
        deadline: 10 + label,
    });
    let busy_slot = ConsumerSlot::new(destination, first.isolation);
    let queued_slot = ConsumerSlot::new(destination, second.isolation);
    let busy_signals = Signals::default();
    let queued_signals = Signals::default();
    let [mut busy_owner, mut queued_owner] = [first, second].map(|request| MemoryOwner {
        requests: [request; 2],
        now: 1,
        issued: 0,
        retired: 0,
    });

    let mut busy = busy_slot
        .connect(first, |request| busy_owner.allocate(request, &busy_signals))
        .unwrap();
    assert_eq!(busy.poll_open(), Ok(Poll::Pending));
    assert_eq!(busy.poll_open(), Ok(Poll::Ready(())));
    assert_eq!(busy.poll_write(b"busy"), Ok(Poll::Ready(4)));
    let mut busy_reply = [0xa5; 4];
    assert_eq!(busy.poll_read(&mut busy_reply), Ok(Poll::Pending));

    // The caller has one queue entry for the second slot.
    let mut queued = Some((second, *b"next"));
    assert_eq!(queued_slot.drain_status(), Idle);
    assert_eq!(queued_owner.issued, 0);
    let (request, _) = *queued.as_ref().unwrap();
    assert!(matches!(
        try_admit_next(&queued_slot, request, |request| -> Result<Circuit<'_>, Error> {
            assert!(request == second);
            Err(Error::Unavailable)
        }),
        Err(Error::Unavailable)
    ));
    assert!(queued.is_some());
    assert_eq!(queued_slot.drain_status(), Idle);
    assert_eq!(busy_slot.drain_status(), Reserved);
    assert_eq!(busy.poll_read(&mut busy_reply), Ok(Poll::Pending));
    assert_eq!(busy_reply, [0xa5; 4]);

    // A later provider opportunity starts only the queued session.
    let Ok(NextAdmission::Admitted(mut next)) =
        try_admit_next(&queued_slot, request, |request| {
            queued_owner.allocate(request, &queued_signals)
        })
    else {
        panic!("the queued request should claim its independent slot");
    };
    let (_, payload) = queued.take().unwrap();
    assert_eq!(next.poll_open(), Ok(Poll::Pending));
    assert_eq!(next.poll_open(), Ok(Poll::Ready(())));
    assert_eq!(next.poll_write(&payload), Ok(Poll::Ready(4)));
    queued_signals.reply.set(Some(11));
    let mut next_reply = [0; 4];
    assert_eq!(next.poll_read(&mut next_reply), Ok(Poll::Ready(4)));
    assert_eq!(next_reply, payload);
    let mut next_delivery = DeferredDelivery::new(next, next_reply);
    assert_eq!(next_delivery.poll_complete(), Ok(Poll::Pending));
    queued_signals.drained.set(Some(11));
    assert_eq!(next_delivery.poll_complete(), Ok(Poll::Ready(Some(*b"next"))));
    assert_eq!(queued_slot.drain_status(), Confirmed);
    assert_eq!(busy_slot.drain_status(), Reserved);
    assert_eq!(busy.poll_read(&mut busy_reply), Ok(Poll::Pending));
    assert_eq!(busy_reply, [0xa5; 4]);
    assert!(busy_signals.fenced.get().is_none());

    busy_signals.reply.set(Some(11));
    assert_eq!(busy.poll_read(&mut busy_reply), Ok(Poll::Ready(4)));
    let mut busy_delivery = DeferredDelivery::new(busy, busy_reply);
    assert_eq!(busy_delivery.poll_complete(), Ok(Poll::Pending));
    busy_signals.drained.set(Some(11));
    assert_eq!(busy_delivery.poll_complete(), Ok(Poll::Ready(Some(*b"busy"))));
    assert_eq!(busy_slot.drain_status(), Confirmed);
}

#[cfg(test)]
#[test]
fn withdrawn_queue_head_never_allocates_and_the_next_request_completes() {
    use deferred_delivery::{DeferredDelivery, NextAdmission, try_admit_next};
    use mrml_tor::ConsumerDrainStatus::{Confirmed, Idle, Reserved};

    let destination = Destination::new("cancel.example", NonZeroU16::new(443).unwrap()).unwrap();
    let [first, withdrawn, later] = [1, 2, 3].map(|label| Connect {
        destination,
        isolation: Isolation(NonZeroU64::new(label).unwrap()),
        deadline: 10 + label,
    });
    let busy_slot = ConsumerSlot::new(destination, first.isolation);
    let queued_slots = [withdrawn, later].map(|request| {
        ConsumerSlot::new(destination, request.isolation)
    });
    let busy_signals = Signals::default();
    let queued_signals = [(); 2].map(|_| Signals::default());
    let [mut busy_owner, mut withdrawn_owner, mut later_owner] =
        [first, withdrawn, later].map(|request| MemoryOwner {
            requests: [request; 2],
            now: 1,
            issued: 0,
            retired: 0,
        });

    let mut busy = busy_slot
        .connect(first, |request| busy_owner.allocate(request, &busy_signals))
        .unwrap();
    assert_eq!(busy.poll_open(), Ok(Poll::Pending));
    assert_eq!(busy.poll_open(), Ok(Poll::Ready(())));
    assert_eq!(busy.poll_write(b"busy"), Ok(Poll::Ready(4)));
    let mut busy_reply = [0xa5; 4];
    assert_eq!(busy.poll_read(&mut busy_reply), Ok(Poll::Pending));

    let mut queue = [Some((withdrawn, *b"skip")), Some((later, *b"next"))];
    let (removed, _) = queue[0].take().unwrap();
    assert!(removed == withdrawn);
    assert_eq!(queued_slots.each_ref().map(ConsumerSlot::drain_status), [Idle; 2]);

    let mut queued_owners = [&mut withdrawn_owner, &mut later_owner];
    let allocation_calls = [Cell::new(0), Cell::new(0)];
    let mut delivered = [None; 2];
    for (index, item) in queue.into_iter().enumerate() {
        let Some((request, payload)) = item else {
            continue;
        };
        let slot = &queued_slots[index];
        let signals = &queued_signals[index];
        let Ok(NextAdmission::Admitted(mut stream)) = try_admit_next(slot, request, |request| {
            let calls = &allocation_calls[index];
            calls.set(calls.get() + 1);
            queued_owners[index].allocate(request, signals)
        }) else {
            panic!("the remaining queue entry should claim its own slot");
        };
        assert_eq!(stream.poll_open(), Ok(Poll::Pending));
        assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));
        assert_eq!(stream.poll_write(&payload), Ok(Poll::Ready(4)));
        signals.reply.set(Some(11));
        let mut reply = [0; 4];
        assert_eq!(stream.poll_read(&mut reply), Ok(Poll::Ready(4)));
        let mut delivery = DeferredDelivery::new(stream, reply);
        assert_eq!(delivery.poll_complete(), Ok(Poll::Pending));
        signals.drained.set(Some(11));
        let Poll::Ready(result) = delivery.poll_complete().unwrap() else {
            panic!("the remaining owner confirmed drain");
        };
        delivered[index] = result;
    }
    assert_eq!(allocation_calls.each_ref().map(Cell::get), [0, 1]);
    assert_eq!(delivered, [None, Some(*b"next")]);
    assert_eq!(queued_slots.each_ref().map(ConsumerSlot::drain_status), [Idle, Confirmed]);
    assert_eq!((withdrawn_owner.issued, withdrawn_owner.retired), (0, 0));
    assert_eq!((later_owner.issued, later_owner.retired), (1, 1));
    assert_eq!(queued_signals[0].fenced.get(), None);
    assert_eq!(queued_signals[0].drained.get(), None);
    assert_eq!(busy_slot.drain_status(), Reserved);
    assert_eq!(busy.poll_read(&mut busy_reply), Ok(Poll::Pending));
    assert_eq!(busy_reply, [0xa5; 4]);

    busy_signals.reply.set(Some(11));
    assert_eq!(busy.poll_read(&mut busy_reply), Ok(Poll::Ready(4)));
    let mut busy_delivery = DeferredDelivery::new(busy, busy_reply);
    assert_eq!(busy_delivery.poll_complete(), Ok(Poll::Pending));
    busy_signals.drained.set(Some(11));
    assert_eq!(busy_delivery.poll_complete(), Ok(Poll::Ready(Some(*b"busy"))));
    assert_eq!(busy_slot.drain_status(), Confirmed);
}

#[cfg(test)]
#[test]
fn wrapper_distinguishes_drain_quarantine_and_fresh_provider_unavailability() {
    use deferred_delivery::{NextAdmission, try_admit_next};

    let destination = Destination::new("cancel.example", NonZeroU16::new(443).unwrap()).unwrap();
    let first = Connect {
        destination,
        isolation: Isolation(NonZeroU64::MIN),
        deadline: 10,
    };
    let next = Connect {
        deadline: 20,
        ..first
    };

    for confirm_drain in [true, false] {
        let slot = ConsumerSlot::new(destination, first.isolation);
        let signals = Signals::default();
        let mut owner = MemoryOwner {
            requests: [first, next],
            now: 1,
            issued: 0,
            retired: 0,
        };
        let mut original = slot
            .connect(first, |request| owner.allocate(request, &signals))
            .unwrap();
        original.cancel();
        assert_eq!(original.poll_retire(), Ok(Poll::Pending));
        let unexpected_allocation = |_| -> Result<Circuit<'_>, Error> {
            panic!("only an available slot should ask the provider")
        };
        assert!(matches!(
            try_admit_next(&slot, next, unexpected_allocation),
            Ok(NextAdmission::WaitForDrain)
        ));

        if !confirm_drain {
            drop(original);
            assert!(matches!(
                try_admit_next(&slot, next, unexpected_allocation),
                Ok(NextAdmission::Stop)
            ));
            continue;
        }

        signals.drained.set(Some(11));
        assert_eq!(original.poll_retire(), Ok(Poll::Ready(())));
        drop(original);

        let other_isolation = Connect {
            isolation: Isolation(NonZeroU64::new(2).unwrap()),
            ..next
        };
        assert!(matches!(
            try_admit_next(&slot, other_isolation, unexpected_allocation),
            Err(Error::Unauthorized)
        ));

        let provider_called = Cell::new(false);
        assert!(matches!(
            try_admit_next(&slot, next, |request| -> Result<Circuit<'_>, Error> {
                assert!(request == next);
                provider_called.set(true);
                Err(Error::Unavailable)
            }),
            Err(Error::Unavailable)
        ));
        assert!(provider_called.get());

        let Ok(NextAdmission::Admitted(mut successor)) =
            try_admit_next(&slot, next, |request| owner.allocate(request, &signals))
        else {
            panic!("the new circuit should be admitted by the available slot");
        };
        signals.drained.set(Some(12));
        assert_eq!(successor.poll_retire(), Ok(Poll::Ready(())));
        drop(successor);
        assert_eq!((owner.issued, owner.retired), (2, 2));
    }
}
