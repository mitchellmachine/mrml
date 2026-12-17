//! Bounded caller-owned scheduling over the existing in-memory circuit owner.
//!
//! Each lane owns at most one queued request, exchange, or retirement. A turn
//! advances each lane once. The caller chooses when to turn after Pending.

use core::{
    cell::Cell,
    mem,
    num::{NonZeroU16, NonZeroU64},
    task::Poll,
};
use mrml_tor::{
    Connect, ConsumerDrainStatus, ConsumerSlot, Destination, Error, Isolation, OutboundStream,
    OwnedCircuit, RetiringStream,
};

use super::{EchoExchange, FixtureOwner, Step};

type Reply = [u8; 4];
type FixtureCircuit<'a> = OwnedCircuit<'a, FixtureOwner<'a>>;
type Stream<'a> = OutboundStream<'static, FixtureCircuit<'a>>;

#[derive(Clone, Copy)]
struct Request {
    scope: Connect<'static, u64>,
    payload: &'static Reply,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Outcome {
    Expired,
    Withdrawn,
    Cancelled,
    Replied(Reply),
}

enum Lane<'a> {
    Idle,
    Queued(Request),
    Opening(Stream<'a>, &'static Reply),
    Exchange(Stream<'a>, EchoExchange<'static>, &'static Reply),
    Retiring(RetiringStream<'static, FixtureCircuit<'a>, Outcome>),
}

impl<'a> Lane<'a> {
    fn submit(&mut self, request: Request) -> Result<(), Request> {
        if matches!(self, Self::Idle) {
            *self = Self::Queued(request);
            Ok(())
        } else {
            Err(request)
        }
    }

    fn cancel(&mut self) -> Option<Outcome> {
        *self = match mem::replace(self, Self::Idle) {
            Self::Queued(_) => return Some(Outcome::Withdrawn),
            Self::Opening(stream, _) | Self::Exchange(stream, _, _) => {
                Self::Retiring(stream.retire_with(Outcome::Cancelled))
            }
            current => current,
        };
        None
    }

    fn advance(
        &mut self,
        slot: &'a ConsumerSlot<'static>,
        now: u64,
        allocate: impl FnOnce(Request) -> Result<FixtureOwner<'a>, Error>,
    ) -> Option<Outcome> {
        *self = match mem::replace(self, Self::Idle) {
            Self::Idle => Self::Idle,
            Self::Queued(request) if now >= request.scope.deadline => {
                return Some(Outcome::Expired);
            }
            Self::Queued(request) => match slot.connect(request.scope, |_| allocate(request)) {
                Ok(stream) => Self::Opening(stream, request.payload),
                Err(Error::Unavailable) => Self::Queued(request),
                Err(error) => panic!("unexpected fixture admission error: {error:?}"),
            },
            Self::Opening(mut stream, payload) => match stream.poll_open().unwrap() {
                Poll::Pending => Self::Opening(stream, payload),
                Poll::Ready(()) => Self::Exchange(stream, EchoExchange::new(payload), payload),
            },
            Self::Exchange(mut stream, mut exchange, payload) => {
                match exchange.poll(&mut stream, &mut [0]).unwrap() {
                    Poll::Pending => Self::Exchange(stream, exchange, payload),
                    Poll::Ready(()) => {
                        Self::Retiring(stream.retire_with(Outcome::Replied(*payload)))
                    }
                }
            }
            Self::Retiring(mut retirement) => match retirement.poll_complete().unwrap() {
                Poll::Pending => Self::Retiring(retirement),
                Poll::Ready(reply) => return Some(reply),
            },
        };
        None
    }
}

struct Scenario {
    slots: [ConsumerSlot<'static>; 2],
    available: [Cell<bool>; 2],
    ready: [Cell<bool>; 2],
    drained: [Cell<bool>; 2],
    attempts: [Cell<u8>; 2],
    allocations: [Cell<u8>; 2],
}

impl Scenario {
    fn new(requests: [Request; 2]) -> Self {
        Self {
            slots: requests.map(|request| {
                ConsumerSlot::new(request.scope.destination, request.scope.isolation)
            }),
            available: [Cell::new(true), Cell::new(false)],
            ready: [Cell::new(false), Cell::new(true)],
            drained: [Cell::new(false), Cell::new(false)],
            attempts: [Cell::new(0), Cell::new(0)],
            allocations: [Cell::new(0), Cell::new(0)],
        }
    }

    fn round<'a>(&'a self, lanes: &mut [Lane<'a>; 2], now: u64) -> [Option<Outcome>; 2] {
        core::array::from_fn(|index| {
            lanes[index].advance(&self.slots[index], now, |request| {
                self.attempts[index].set(self.attempts[index].get() + 1);
                if !self.available[index].get() {
                    return Err(Error::Unavailable);
                }
                self.allocations[index].set(self.allocations[index].get() + 1);
                Ok(FixtureOwner {
                    admitted: request.scope,
                    step: Step::Begin,
                    input: request.payload,
                    echoed: 0,
                    echo_ready: &self.ready[index],
                    drained: &self.drained[index],
                    close_offer: None,
                })
            })
        })
    }
}

fn requests(deadlines: [u64; 2]) -> [Request; 2] {
    let destination = Destination::new("echo.example", NonZeroU16::MIN).unwrap();
    [(1, b"slow", deadlines[0]), (2, b"fast", deadlines[1])].map(|(label, payload, deadline)| {
        Request {
            scope: Connect {
                destination,
                isolation: Isolation(NonZeroU64::new(label).unwrap()),
                deadline,
            },
            payload,
        }
    })
}

/// Run the local queue and retirement examples with deterministic input.
pub fn run() {
    run_two_requests();
    run_queued_exit();
}

fn run_two_requests() {
    use ConsumerDrainStatus::{Confirmed, Idle, Reserved};

    let requests = requests([11, 12]);
    let scenario = Scenario::new(requests);
    let mut lanes = [Lane::Idle, Lane::Idle];
    let round = |lanes: &mut _| scenario.round(lanes, 1);

    assert!(lanes[0].submit(requests[0]).is_ok());
    assert!(lanes[1].submit(requests[1]).is_ok());
    let Err(overflow) = lanes[0].submit(requests[1]) else {
        panic!("both lanes are occupied");
    };
    assert!(overflow.scope == requests[1].scope);
    assert_eq!(scenario.attempts.each_ref().map(Cell::get), [0, 0]);
    assert_eq!(
        scenario.slots.each_ref().map(ConsumerSlot::drain_status),
        [Idle; 2]
    );

    assert_eq!(lanes[1].cancel(), Some(Outcome::Withdrawn));
    assert_eq!(round(&mut lanes), [None; 2]);
    assert_eq!(scenario.attempts.each_ref().map(Cell::get), [1, 0]);
    assert_eq!(
        scenario.slots.each_ref().map(ConsumerSlot::drain_status),
        [Reserved, Idle]
    );

    // A fresh submission waits through one provider refusal with no owner.
    assert!(lanes[1].submit(requests[1]).is_ok());
    assert_eq!(round(&mut lanes), [None; 2]);
    assert_eq!(scenario.attempts.each_ref().map(Cell::get), [1, 1]);
    assert_eq!(scenario.allocations.each_ref().map(Cell::get), [1, 0]);
    assert!(matches!(lanes[1], Lane::Queued(_)));
    assert_eq!(scenario.slots[1].drain_status(), Idle);

    // One admission, two opening polls, one write, and four one-byte reads.
    scenario.available[1].set(true);
    for _ in 0..8 {
        assert_eq!(round(&mut lanes), [None; 2]);
    }
    assert!(matches!(lanes[0], Lane::Exchange(..)));
    assert!(matches!(lanes[1], Lane::Retiring(_)));
    assert!(lanes[1].submit(requests[1]).is_err());
    assert_eq!(lanes[1].cancel(), None);
    assert_eq!(round(&mut lanes), [None; 2]);
    scenario.drained[1].set(true);
    assert_eq!(
        scenario.slots.each_ref().map(ConsumerSlot::drain_status),
        [Reserved; 2]
    );
    assert_eq!(round(&mut lanes), [None, Some(Outcome::Replied(*b"fast"))]);
    assert_eq!(
        scenario.slots.each_ref().map(ConsumerSlot::drain_status),
        [Reserved, Confirmed]
    );
    assert_eq!(round(&mut lanes), [None; 2]);

    scenario.ready[0].set(true);
    for _ in 0..4 {
        assert_eq!(round(&mut lanes), [None; 2]);
    }
    assert!(matches!(lanes[0], Lane::Retiring(_)));
    scenario.drained[0].set(true);
    assert_eq!(round(&mut lanes), [Some(Outcome::Replied(*b"slow")), None]);
    assert_eq!(round(&mut lanes), [None; 2]);
    assert_eq!(
        scenario.slots.each_ref().map(ConsumerSlot::drain_status),
        [Confirmed; 2]
    );
    assert_eq!(scenario.attempts.each_ref().map(Cell::get), [1, 2]);
    assert_eq!(scenario.allocations.each_ref().map(Cell::get), [1, 1]);
}

fn run_queued_exit() {
    use ConsumerDrainStatus::{Confirmed, Idle, Reserved};
    use Outcome::{Cancelled, Expired, Replied, Withdrawn};

    let [slow, expiring] = requests([20, 3]);
    let scenario = Scenario::new([slow, expiring]);
    let mut lanes = [Lane::Idle, Lane::Idle];
    assert!(lanes[0].submit(slow).is_ok());
    for _ in 0..4 {
        assert_eq!(scenario.round(&mut lanes, 1), [None; 2]);
    }
    assert!(matches!(lanes[0], Lane::Exchange(..)));

    // The second owner is available, but this request reaches its queue deadline.
    scenario.available[1].set(true);
    assert!(lanes[1].submit(expiring).is_ok());
    assert_eq!(scenario.round(&mut lanes, 3), [None, Some(Expired)]);
    assert_eq!(scenario.attempts.each_ref().map(Cell::get), [1, 0]);
    assert_eq!(
        scenario.slots.each_ref().map(ConsumerSlot::drain_status),
        [Reserved, Idle]
    );
    assert_eq!(scenario.round(&mut lanes, 3), [None; 2]);

    let next = Request {
        scope: Connect {
            deadline: 10,
            ..expiring.scope
        },
        ..expiring
    };
    assert!(lanes[1].submit(next).is_ok());
    assert_eq!(lanes[1].cancel(), Some(Withdrawn));
    assert_eq!(scenario.round(&mut lanes, 3), [None; 2]);
    assert_eq!(scenario.attempts.each_ref().map(Cell::get), [1, 0]);
    assert_eq!(
        scenario.slots.each_ref().map(ConsumerSlot::drain_status),
        [Reserved, Idle]
    );

    // Cancellation of the stalled admitted request keeps its owner and slot.
    assert_eq!(lanes[0].cancel(), None);
    assert!(matches!(lanes[0], Lane::Retiring(_)));
    assert!(lanes[0].submit(slow).is_err());
    assert!(lanes[1].submit(next).is_ok());
    for _ in 0..8 {
        assert_eq!(scenario.round(&mut lanes, 3), [None; 2]);
    }
    scenario.drained[1].set(true);
    assert_eq!(
        scenario.round(&mut lanes, 3),
        [None, Some(Replied(*b"fast"))]
    );
    assert_eq!(
        scenario.slots.each_ref().map(ConsumerSlot::drain_status),
        [Reserved, Confirmed]
    );
    assert_eq!(scenario.round(&mut lanes, 3), [None; 2]);
    assert!(lanes[0].submit(slow).is_err());

    scenario.drained[0].set(true);
    assert_eq!(scenario.slots[0].drain_status(), Reserved);
    assert_eq!(scenario.round(&mut lanes, 3), [Some(Cancelled), None]);
    assert_eq!(scenario.round(&mut lanes, 3), [None; 2]);
    assert_eq!(
        scenario.slots.each_ref().map(ConsumerSlot::drain_status),
        [Confirmed; 2]
    );
    assert_eq!(scenario.attempts.each_ref().map(Cell::get), [1, 1]);
    assert_eq!(scenario.allocations.each_ref().map(Cell::get), [1, 1]);
}

#[cfg(test)]
#[test]
fn bounded_queue_preserves_independent_progress_and_owner_drain() {
    run_two_requests();
}

#[cfg(test)]
#[test]
fn queued_expiry_and_withdrawal_do_not_release_an_admitted_owner() {
    run_queued_exit();
}

#[cfg(test)]
mod waiting_queue {
    use super::*;
    use ConsumerDrainStatus::{Confirmed, Idle, Reserved};
    use Outcome::{Cancelled, Expired, Replied};

    fn request_for_slot(previous: Request, deadline: u64, payload: &'static Reply) -> Request {
        Request {
            scope: Connect {
                deadline,
                ..previous.scope
            },
            payload,
        }
    }

    // The caller orders these entries for slot zero. A lane keeps its current
    // entry through allocator refusal or retirement. Each turn considers only
    // the oldest waiting entry and then polls both lanes.
    fn turn<'a, const N: usize>(
        scenario: &'a Scenario,
        lanes: &mut [Lane<'a>; 2],
        waiting: &mut [Option<Request>; N],
        now: u64,
    ) -> (Option<Outcome>, [Option<Outcome>; 2]) {
        let mut queue_outcome = None;
        if let Some(head) = waiting.iter_mut().find(|entry| entry.is_some()) {
            if now >= head.as_ref().unwrap().scope.deadline {
                *head = None;
                queue_outcome = Some(Expired);
            } else if matches!(lanes[0], Lane::Idle) {
                assert!(lanes[0].submit(head.take().unwrap()).is_ok());
            }
        }
        (queue_outcome, scenario.round(lanes, now))
    }

    #[test]
    fn expired_head_preserves_drain_and_survivor_order() {
        let requests = requests([20, 20]);
        let scenario = Scenario::new(requests);
        scenario.available[1].set(true);
        let mut lanes = [Lane::Idle, Lane::Idle];
        for (lane, request) in lanes.iter_mut().zip(requests) {
            assert!(lane.submit(request).is_ok());
        }
        for _ in 0..3 {
            assert_eq!(scenario.round(&mut lanes, 1), [None; 2]);
        }
        for lane in &mut lanes {
            assert_eq!(lane.cancel(), None);
        }
        assert_eq!(
            scenario.slots.each_ref().map(ConsumerSlot::drain_status),
            [Reserved; 2]
        );

        let mut waiting = [
            Some(request_for_slot(requests[0], 3, b"skip")),
            Some(request_for_slot(requests[0], 10, b"next")),
            Some(request_for_slot(requests[0], 11, b"last")),
        ];
        assert_eq!(
            turn(&scenario, &mut lanes, &mut waiting, 3),
            (Some(Expired), [None; 2])
        );
        assert_eq!(
            scenario.slots.each_ref().map(ConsumerSlot::drain_status),
            [Reserved; 2]
        );
        assert_eq!(scenario.attempts.each_ref().map(Cell::get), [1, 1]);

        scenario.drained[1].set(true);
        assert_eq!(
            turn(&scenario, &mut lanes, &mut waiting, 3),
            (None, [None, Some(Cancelled)])
        );
        assert_eq!(
            scenario.slots.each_ref().map(ConsumerSlot::drain_status),
            [Reserved, Confirmed]
        );
        assert_eq!(
            waiting.map(|entry| entry.map(|request| request.payload)),
            [None, Some(b"next"), Some(b"last")]
        );
        assert_eq!(scenario.attempts.each_ref().map(Cell::get), [1, 1]);

        scenario.drained[0].set(true);
        assert_eq!(scenario.slots[0].drain_status(), Reserved);
        assert_eq!(
            turn(&scenario, &mut lanes, &mut waiting, 3),
            (None, [Some(Cancelled), None])
        );
        assert_eq!(scenario.slots[0].drain_status(), Confirmed);
        assert_eq!(scenario.attempts.each_ref().map(Cell::get), [1, 1]);

        scenario.ready[0].set(true);
        for (payload, attempts) in [(b"next", 2), (b"last", 3)] {
            scenario.drained[0].set(false);
            for _ in 0..8 {
                assert_eq!(
                    turn(&scenario, &mut lanes, &mut waiting, 3),
                    (None, [None; 2])
                );
            }
            assert_eq!(scenario.slots[0].drain_status(), Reserved);
            assert_eq!(scenario.attempts.each_ref().map(Cell::get), [attempts, 1]);
            assert_eq!(
                turn(&scenario, &mut lanes, &mut waiting, 3),
                (None, [None; 2])
            );
            scenario.drained[0].set(true);
            assert_eq!(
                turn(&scenario, &mut lanes, &mut waiting, 3),
                (None, [Some(Replied(*payload)), None])
            );
            assert_eq!(scenario.slots[0].drain_status(), Confirmed);
        }
        assert!(waiting.iter().all(Option::is_none));
        assert_eq!(scenario.allocations.each_ref().map(Cell::get), [3, 1]);
        assert_eq!(
            turn(&scenario, &mut lanes, &mut waiting, 3),
            (None, [None; 2])
        );
    }

    #[test]
    fn refused_head_expires_before_next_request_can_allocate() {
        let requests = requests([3, 20]);
        let scenario = Scenario::new(requests);
        scenario.available[0].set(false);
        let mut lanes = [Lane::Idle, Lane::Idle];
        let mut waiting = [
            Some(requests[0]),
            Some(request_for_slot(requests[0], 10, b"next")),
        ];

        assert_eq!(
            turn(&scenario, &mut lanes, &mut waiting, 2),
            (None, [None; 2])
        );
        assert!(matches!(lanes[0], Lane::Queued(_)));
        assert_eq!(scenario.slots[0].drain_status(), Idle);
        assert_eq!(scenario.attempts[0].get(), 1);
        assert_eq!(scenario.allocations[0].get(), 0);

        scenario.available[0].set(true);
        assert_eq!(
            turn(&scenario, &mut lanes, &mut waiting, 3),
            (None, [Some(Expired), None])
        );
        assert_eq!(scenario.attempts[0].get(), 1);
        assert_eq!(scenario.slots[0].drain_status(), Idle);
        assert_eq!(waiting[1].unwrap().payload, b"next");

        assert_eq!(
            turn(&scenario, &mut lanes, &mut waiting, 3),
            (None, [None; 2])
        );
        assert!(waiting.iter().all(Option::is_none));
        assert!(matches!(lanes[0], Lane::Opening(_, b"next")));
        assert_eq!(scenario.attempts[0].get(), 2);
        assert_eq!(scenario.allocations[0].get(), 1);
        assert_eq!(lanes[0].cancel(), None);
        scenario.drained[0].set(true);
        assert_eq!(
            turn(&scenario, &mut lanes, &mut waiting, 3),
            (None, [Some(Cancelled), None])
        );
        assert_eq!(scenario.slots[0].drain_status(), Confirmed);
    }

    fn withdraw_waiting<const N: usize>(
        waiting: &mut [Option<Request>; N],
        scope: Connect<'static, u64>,
    ) -> Option<Outcome> {
        let entry = waiting
            .iter_mut()
            .find(|entry| entry.as_ref().is_some_and(|request| request.scope == scope))?;
        entry.take().map(|_| Outcome::Withdrawn)
    }

    fn append_waiting<const N: usize>(
        waiting: &mut [Option<Request>; N],
        request: Request,
    ) -> Result<(), Request> {
        if waiting.iter().all(Option::is_some) {
            return Err(request);
        }
        let mut ordered = waiting
            .iter()
            .flatten()
            .copied()
            .chain(core::iter::once(request));
        *waiting = core::array::from_fn(|_| ordered.next());
        Ok(())
    }

    #[test]
    fn duplicate_middle_withdrawal_releases_only_one_queue_position() {
        let requests = requests([20, 20]);
        let scenario = Scenario::new(requests);
        scenario.available[1].set(true);
        scenario.ready[1].set(false);
        let mut lanes = [Lane::Idle, Lane::Idle];
        assert!(lanes[1].submit(requests[1]).is_ok());
        for _ in 0..4 {
            assert_eq!(scenario.round(&mut lanes, 1), [None; 2]);
        }
        assert!(matches!(lanes[1], Lane::Exchange(..)));

        let [first, middle, last, replacement, overflow] = [
            (10, b"head"),
            (11, b"skip"),
            (12, b"last"),
            (13, b"next"),
            (14, b"full"),
        ]
        .map(|(deadline, payload)| request_for_slot(requests[0], deadline, payload));
        let mut waiting = [Some(first), Some(middle), Some(last)];
        assert!(append_waiting(&mut waiting, replacement).is_err());

        assert_eq!(
            withdraw_waiting(&mut waiting, middle.scope),
            Some(Outcome::Withdrawn)
        );
        assert_eq!(
            waiting.map(|entry| entry.map(|request| request.payload)),
            [Some(b"head"), None, Some(b"last")]
        );
        assert!(append_waiting(&mut waiting, replacement).is_ok());
        assert_eq!(withdraw_waiting(&mut waiting, middle.scope), None);
        assert!(append_waiting(&mut waiting, overflow).is_err());
        assert_eq!(
            waiting.map(|entry| entry.map(|request| request.payload)),
            [Some(b"head"), Some(b"last"), Some(b"next")]
        );
        assert_eq!(
            scenario.slots.each_ref().map(ConsumerSlot::drain_status),
            [Idle, Reserved]
        );
        assert_eq!(scenario.attempts.each_ref().map(Cell::get), [0, 1]);

        scenario.ready[0].set(true);
        for (payload, attempts) in [(b"head", 1), (b"last", 2), (b"next", 3)] {
            scenario.drained[0].set(false);
            assert_eq!(
                turn(&scenario, &mut lanes, &mut waiting, 1),
                (None, [None; 2])
            );
            assert!(matches!(&lanes[0], Lane::Opening(_, admitted) if *admitted == payload));
            for _ in 0..7 {
                assert_eq!(
                    turn(&scenario, &mut lanes, &mut waiting, 1),
                    (None, [None; 2])
                );
            }
            assert_eq!(scenario.attempts.each_ref().map(Cell::get), [attempts, 1]);
            assert_eq!(
                scenario.slots.each_ref().map(ConsumerSlot::drain_status),
                [Reserved; 2]
            );
            scenario.drained[0].set(true);
            assert_eq!(
                turn(&scenario, &mut lanes, &mut waiting, 1),
                (None, [Some(Replied(*payload)), None])
            );
            assert_eq!(
                scenario.slots.each_ref().map(ConsumerSlot::drain_status),
                [Confirmed, Reserved]
            );
        }
        assert!(waiting.iter().all(Option::is_none));
        assert!(matches!(lanes[1], Lane::Exchange(..)));

        scenario.ready[1].set(true);
        for _ in 0..4 {
            assert_eq!(
                turn(&scenario, &mut lanes, &mut waiting, 1),
                (None, [None; 2])
            );
        }
        assert_eq!(scenario.slots[1].drain_status(), Reserved);
        scenario.drained[1].set(true);
        assert_eq!(
            turn(&scenario, &mut lanes, &mut waiting, 1),
            (None, [None, Some(Replied(*b"fast"))])
        );
        assert_eq!(
            scenario.slots.each_ref().map(ConsumerSlot::drain_status),
            [Confirmed; 2]
        );
        assert_eq!(scenario.allocations.each_ref().map(Cell::get), [3, 1]);
    }
}
