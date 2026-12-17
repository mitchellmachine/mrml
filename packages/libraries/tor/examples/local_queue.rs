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

enum Lane<'a> {
    Idle,
    Queued(Request),
    Opening(Stream<'a>, &'static Reply),
    Exchange(Stream<'a>, EchoExchange<'static>, &'static Reply),
    Retiring(RetiringStream<'static, FixtureCircuit<'a>, Reply>),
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

    fn withdraw(&mut self) -> Option<Request> {
        let Self::Queued(request) = *self else {
            return None;
        };
        *self = Self::Idle;
        Some(request)
    }

    fn advance(
        &mut self,
        slot: &'a ConsumerSlot<'static>,
        allocate: impl FnOnce(Request) -> Result<FixtureOwner<'a>, Error>,
    ) -> Option<Reply> {
        *self = match mem::replace(self, Self::Idle) {
            Self::Idle => Self::Idle,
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
                    Poll::Ready(()) => Self::Retiring(stream.retire_with(*payload)),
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

fn advance_round<'a>(
    lanes: &mut [Lane<'a>; 2],
    slots: &'a [ConsumerSlot<'static>; 2],
    mut allocate: impl FnMut(usize, Request) -> Result<FixtureOwner<'a>, Error>,
) -> [Option<Reply>; 2] {
    core::array::from_fn(|index| {
        lanes[index].advance(&slots[index], |request| allocate(index, request))
    })
}

/// Run two local requests with a two-lane limit and independent drain signals.
pub fn run() {
    use ConsumerDrainStatus::{Confirmed, Idle, Reserved};

    let destination = Destination::new("echo.example", NonZeroU16::MIN).unwrap();
    let requests = [(1, b"slow"), (2, b"fast")].map(|(label, payload)| Request {
        scope: Connect {
            destination,
            isolation: Isolation(NonZeroU64::new(label).unwrap()),
            deadline: 10 + label,
        },
        payload,
    });
    let slots = requests.map(|request| ConsumerSlot::new(destination, request.scope.isolation));
    let available = [Cell::new(true), Cell::new(false)];
    let ready = [Cell::new(false), Cell::new(true)];
    let drained = [Cell::new(false), Cell::new(false)];
    let attempts = [Cell::new(0), Cell::new(0)];
    let allocations = [Cell::new(0), Cell::new(0)];
    let mut lanes = [Lane::Idle, Lane::Idle];
    let round = |lanes: &mut _| {
        advance_round(lanes, &slots, |index, request| {
            attempts[index].set(attempts[index].get() + 1);
            if !available[index].get() {
                return Err(Error::Unavailable);
            }
            allocations[index].set(allocations[index].get() + 1);
            Ok(FixtureOwner {
                admitted: request.scope,
                step: Step::Begin,
                input: request.payload,
                echoed: 0,
                echo_ready: &ready[index],
                drained: &drained[index],
                close_offer: None,
            })
        })
    };

    assert!(lanes[0].submit(requests[0]).is_ok());
    assert!(lanes[1].submit(requests[1]).is_ok());
    let Err(overflow) = lanes[0].submit(requests[1]) else {
        panic!("both lanes are occupied");
    };
    assert!(overflow.scope == requests[1].scope);
    assert_eq!(attempts.each_ref().map(Cell::get), [0, 0]);
    assert_eq!(slots.each_ref().map(ConsumerSlot::drain_status), [Idle; 2]);

    let withdrawn = lanes[1].withdraw().unwrap();
    assert!(withdrawn.scope == requests[1].scope);
    assert_eq!(round(&mut lanes), [None; 2]);
    assert_eq!(attempts.each_ref().map(Cell::get), [1, 0]);
    assert_eq!(
        slots.each_ref().map(ConsumerSlot::drain_status),
        [Reserved, Idle]
    );

    // A fresh submission waits through one provider refusal with no owner.
    assert!(lanes[1].submit(withdrawn).is_ok());
    assert_eq!(round(&mut lanes), [None; 2]);
    assert_eq!(attempts.each_ref().map(Cell::get), [1, 1]);
    assert_eq!(allocations.each_ref().map(Cell::get), [1, 0]);
    assert!(matches!(lanes[1], Lane::Queued(_)));
    assert_eq!(slots[1].drain_status(), Idle);

    // One admission, two opening polls, one write, and four one-byte reads.
    available[1].set(true);
    for _ in 0..8 {
        assert_eq!(round(&mut lanes), [None; 2]);
    }
    assert!(matches!(lanes[0], Lane::Exchange(..)));
    assert!(matches!(lanes[1], Lane::Retiring(_)));
    assert!(lanes[1].submit(requests[1]).is_err());
    assert!(lanes[1].withdraw().is_none());
    assert_eq!(round(&mut lanes), [None; 2]);
    drained[1].set(true);
    assert_eq!(
        slots.each_ref().map(ConsumerSlot::drain_status),
        [Reserved; 2]
    );
    assert_eq!(round(&mut lanes), [None, Some(*b"fast")]);
    assert_eq!(
        slots.each_ref().map(ConsumerSlot::drain_status),
        [Reserved, Confirmed]
    );
    assert_eq!(round(&mut lanes), [None; 2]);

    ready[0].set(true);
    for _ in 0..4 {
        assert_eq!(round(&mut lanes), [None; 2]);
    }
    assert!(matches!(lanes[0], Lane::Retiring(_)));
    drained[0].set(true);
    assert_eq!(round(&mut lanes), [Some(*b"slow"), None]);
    assert_eq!(round(&mut lanes), [None; 2]);
    assert_eq!(
        slots.each_ref().map(ConsumerSlot::drain_status),
        [Confirmed; 2]
    );
    assert_eq!(attempts.each_ref().map(Cell::get), [1, 2]);
    assert_eq!(allocations.each_ref().map(Cell::get), [1, 1]);
}

#[cfg(test)]
#[test]
fn bounded_queue_preserves_independent_progress_and_owner_drain() {
    run();
}
