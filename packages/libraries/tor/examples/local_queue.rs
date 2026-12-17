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
