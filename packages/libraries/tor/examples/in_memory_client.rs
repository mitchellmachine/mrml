//! Socket-free client walkthrough for Windows, Linux, and no_std callers.
//!
//! [run] first inspects synthetic link bytes. It then starts a separate stream
//! with a private, scripted circuit owner. The framing result stays local to
//! the first example.

#![no_std]
#![forbid(unsafe_code)]

/// A bounded caller loop over separately owned streams.
pub mod consumer_loop;
mod echo_exchange;
/// A bounded hosted queue over independently owned fixture streams.
#[cfg(not(target_os = "none"))]
pub mod local_queue;

use core::{
    cell::Cell,
    num::{NonZeroU16, NonZeroU64},
    task::Poll,
};
use echo_exchange::EchoExchange;
use mrml_tor::{
    CircuitTransport, Connect, ConsumerSlot, ConsumerSlotStatus, Destination, Error,
    ExitAddressFamily, Isolation, RetirementStatus, StreamStatus,
    wire::{RELAY_BODY_LEN, RelayMessage, cell_feed::CellFeed, versions::Negotiated},
};

const STREAM: u16 = 7;
const PAYLOAD: &[u8] = b"ok";

/// Run the independent framing and stream examples with fixed local input.
pub fn run() {
    // A peer VERSIONS offer for v5 followed by one ordinary VPADDING cell.
    let link = Negotiated::from_initial(&[0, 0, 7, 0, 2, 0, 5]).unwrap();
    let padding = [0, 0, 0, 0, 128, 0, 1, 0];
    let mut bytes = [0; 8];
    let mut feed = CellFeed::new(&link, &mut bytes);
    feed.append(&padding[..4]).unwrap();
    assert!(feed.next_cell().unwrap().is_none());
    feed.append(&padding[4..]).unwrap();
    assert_eq!(feed.next_cell().unwrap().unwrap().encoded, padding);

    // The generic fixture owner admits the complete typed DNS destination.
    let destination = Destination::new("echo.example", NonZeroU16::new(443).unwrap())
        .unwrap()
        .with_exit_address_family(ExitAddressFamily::Ipv6Only)
        .unwrap();
    let isolation = Isolation(NonZeroU64::MIN);
    let request = Connect {
        destination,
        isolation,
        deadline: 10,
    };
    let slot = ConsumerSlot::new(destination, isolation);
    let echo_ready = Cell::new(true);
    let drained = Cell::new(false);
    let mut stream = slot
        .connect(request, |_| {
            Ok(FixtureOwner {
                admitted: request,
                step: Step::Begin,
                input: PAYLOAD,
                echoed: 0,
                echo_ready: &echo_ready,
                drained: &drained,
                close_offer: None,
            })
        })
        .unwrap();
    assert_eq!(stream.poll_open(), Ok(Poll::Pending));
    assert!(stream.observation().awaiting_connected);
    assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));

    // The active stream and its reservation are separate observations.
    let opened = stream.observation();
    assert_eq!(opened.status, StreamStatus::Open);
    assert_eq!(slot.status(), ConsumerSlotStatus::Reserved);

    let mut exchange = EchoExchange::new(PAYLOAD);
    let mut scratch = [0; 1];
    // One write and two short reads. The second read completes the echo.
    // Real callers resume pending operations through their scheduler.
    let result = (0..3)
        .find_map(|_| match exchange.poll(&mut stream, &mut scratch) {
            Ok(Poll::Pending) => None,
            Ok(Poll::Ready(())) => Some(Ok(PAYLOAD.len())),
            Err(error) => Some(Err(error)),
        })
        .unwrap_or(Err(Error::Transport));
    let mut retiring = stream.retire_with(result);
    assert_eq!(retiring.poll_complete(), Ok(Poll::Pending));
    drained.set(true);
    // The owner's signal is ready. Reading status leaves delivery and the
    // reservation pending until the caller polls the retirement handle.
    assert_eq!(retiring.status(), RetirementStatus::Pending);
    assert_eq!(slot.status(), ConsumerSlotStatus::Reserved);
    assert_eq!(retiring.poll_complete(), Ok(Poll::Ready(Ok(2))));
    assert_eq!(retiring.status(), RetirementStatus::Delivered);
    assert_eq!(slot.status(), ConsumerSlotStatus::Available);
}

/// Advance two separately owned reads when only one reply is ready.
///
/// A pending read leaves that stream open and leaves its scratch untouched.
/// Keep the pending handle and advance the other stream on its own readiness.
/// The caller resumes the first read when its owner has progress to report.
/// Each stream keeps its own reservation through retirement.
pub fn run_independent_reads() {
    let destination = Destination::new("echo.example", NonZeroU16::MIN).unwrap();
    let slow_request = Connect {
        destination,
        isolation: Isolation(NonZeroU64::MIN),
        deadline: 10,
    };
    let fast_request = Connect {
        isolation: Isolation(NonZeroU64::new(2).unwrap()),
        deadline: 12,
        ..slow_request
    };
    let slow_slot = ConsumerSlot::new(destination, slow_request.isolation);
    let fast_slot = ConsumerSlot::new(destination, fast_request.isolation);
    let inputs: [&[u8]; 2] = [b"slow", b"fast"];
    let ready = [Cell::new(false), Cell::new(true)];
    let drained = [Cell::new(false), Cell::new(false)];
    let allocate = |index: usize, admitted| FixtureOwner {
        admitted,
        step: Step::Begin,
        input: inputs[index],
        echoed: 0,
        echo_ready: &ready[index],
        drained: &drained[index],
        close_offer: None,
    };
    let mut slow = slow_slot
        .connect(slow_request, |request| Ok(allocate(0, request)))
        .unwrap();
    let mut fast = fast_slot
        .connect(fast_request, |request| Ok(allocate(1, request)))
        .unwrap();
    for stream in [&mut slow, &mut fast] {
        assert_eq!(stream.poll_open(), Ok(Poll::Pending));
        assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));
    }
    assert_eq!(slow.poll_write(inputs[0]), Ok(Poll::Ready(4)));
    assert_eq!(fast.poll_write(inputs[1]), Ok(Poll::Ready(4)));

    let mut slow_reply = [0x5a; 4];
    let mut fast_reply = [0; 4];
    assert_eq!(slow.poll_read(&mut slow_reply), Ok(Poll::Pending));
    assert_eq!(fast.poll_read(&mut fast_reply), Ok(Poll::Ready(4)));
    assert_eq!(&fast_reply, b"fast");
    assert_eq!(slow.poll_read(&mut slow_reply), Ok(Poll::Pending));
    assert_eq!(slow_reply, [0x5a; 4]);
    let observation = slow.observation();
    assert_eq!(observation.status, StreamStatus::Open);
    assert!(!observation.peer_eof);

    ready[0].set(true);
    assert_eq!(slow.poll_read(&mut slow_reply), Ok(Poll::Ready(4)));
    assert_eq!(&slow_reply, b"slow");

    let mut slow_retirement = slow.retire_with(slow_reply);
    let mut fast_retirement = fast.retire_with(fast_reply);
    drained[0].set(true);
    drained[1].set(true);
    assert_eq!(slow_retirement.poll_complete(), Ok(Poll::Ready(*b"slow")));
    assert_eq!(fast_retirement.poll_complete(), Ok(Poll::Ready(*b"fast")));
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Begin,
    Connected,
    Write,
    Echo(usize),
    EndAccepted,
    Fenced,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CloseOffer {
    Blocked,
    Ready,
    Accepted,
}

/// A fixed in-memory script for one synthetic circuit. Its clock, stream ID,
/// and drain signal are fixture data. An installed owner supplies the clock,
/// entropy, and authenticated retirement of the retained circuit.
struct FixtureOwner<'a> {
    admitted: Connect<'static, u64>,
    step: Step,
    input: &'a [u8],
    echoed: usize,
    echo_ready: &'a Cell<bool>,
    drained: &'a Cell<bool>,
    close_offer: Option<&'a Cell<CloseOffer>>,
}

impl CircuitTransport for FixtureOwner<'_> {
    type Time = u64;

    fn authorizes(&self, request: &Connect<'_, u64>) -> bool {
        self.admitted == *request
    }

    fn now(&mut self) -> Result<u64, Error> {
        Ok(1)
    }

    fn fill_entropy(&mut self, output: &mut [u8]) -> Result<(), Error> {
        let output: &mut [u8; 2] = output.try_into().map_err(|_| Error::Entropy)?;
        *output = STREAM.to_be_bytes();
        Ok(())
    }

    fn poll_send(&mut self, deadline: u64, message: RelayMessage<'_>) -> Result<Poll<()>, Error> {
        assert_eq!(deadline, self.admitted.deadline);
        assert_eq!(message.stream, STREAM);
        self.step = match (self.step, message.command) {
            (Step::Begin, 1) => Step::Connected,
            (Step::Write, 2) => {
                let end = self.echoed + message.data.len();
                if self.input.get(self.echoed..end) != Some(message.data) {
                    return Err(Error::Protocol);
                }
                Step::Echo(end)
            }
            (Step::Write, 3) if message.data == [1] => {
                let offer = self.close_offer.ok_or(Error::Protocol)?;
                match offer.get() {
                    CloseOffer::Blocked => return Ok(Poll::Pending),
                    CloseOffer::Ready => {
                        offer.set(CloseOffer::Accepted);
                        Step::EndAccepted
                    }
                    CloseOffer::Accepted => return Err(Error::Protocol),
                }
            }
            _ => return Err(Error::Protocol),
        };
        Ok(Poll::Ready(()))
    }

    fn poll_receive(
        &mut self,
        deadline: u64,
        output: &mut [u8; RELAY_BODY_LEN],
    ) -> Result<Poll<()>, Error> {
        assert_eq!(deadline, self.admitted.deadline);
        let (command, data, next): (u8, &[u8], _) = match self.step {
            Step::Connected => (4, &[], Step::Write),
            Step::Echo(end) if self.echo_ready.get() => {
                (2, &self.input[self.echoed..end], Step::Write)
            }
            Step::Echo(_) => return Ok(Poll::Pending),
            _ => return Err(Error::Protocol),
        };
        RelayMessage {
            command,
            stream: STREAM,
            data,
        }
        .encode(output)
        .map_err(|_| Error::Protocol)?;
        self.echoed += data.len();
        self.step = next;
        Ok(Poll::Ready(()))
    }

    fn fence(&mut self) {
        self.step = Step::Fenced;
    }

    fn poll_drain(&mut self) -> Result<Poll<()>, Error> {
        assert!(self.step == Step::Fenced);
        Ok(if self.drained.get() {
            Poll::Ready(())
        } else {
            Poll::Pending
        })
    }
}

/// Exercise one caller's slot while its allocator runs out of fresh circuits.
///
/// A refused allocation preserves the slot's previous drain record. The
/// caller keeps its own retry policy and drives an existing stream's drain
/// even when there is no capacity for a successor.
pub fn run_slot_exhaustion() {
    use mrml_tor::ConsumerDrainStatus::{Confirmed, Idle, Reserved};

    let destination = Destination::new("echo.example", NonZeroU16::MIN).unwrap();
    let request = Connect {
        destination,
        isolation: Isolation(NonZeroU64::MIN),
        deadline: 10,
    };
    let slot = ConsumerSlot::new(destination, request.isolation);
    let refusals = Cell::new(0);
    let refuse = |candidate| -> Result<FixtureOwner<'_>, Error> {
        assert!(candidate == request);
        assert_eq!(slot.drain_status(), Reserved);
        refusals.set(refusals.get() + 1);
        Err(Error::Unavailable)
    };

    assert_eq!(slot.drain_status(), Idle);
    assert!(matches!(slot.connect(request, refuse), Err(Error::Unavailable)));
    assert_eq!(refusals.get(), 1);
    assert_eq!(slot.drain_status(), Idle);

    let echo_ready = Cell::new(false);
    let drained = Cell::new(false);
    let mut stream = slot
        .connect(request, |admitted| {
            Ok(FixtureOwner {
                admitted,
                step: Step::Begin,
                input: PAYLOAD,
                echoed: 0,
                echo_ready: &echo_ready,
                drained: &drained,
                close_offer: None,
            })
        })
        .unwrap();
    assert_eq!(stream.poll_open(), Ok(Poll::Pending));
    assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));
    stream.cancel();
    assert_eq!(stream.poll_retire(), Ok(Poll::Pending));
    // This refusal comes from the slot. The allocator is still untouched.
    assert!(matches!(slot.connect(request, refuse), Err(Error::Unavailable)));
    assert_eq!(refusals.get(), 1);
    assert_eq!(slot.drain_status(), Reserved);

    drained.set(true);
    assert_eq!(stream.poll_retire(), Ok(Poll::Ready(())));
    drop(stream);
    assert_eq!(slot.drain_status(), Confirmed);
    // This refusal comes from the allocator and preserves the old confirmation.
    assert!(matches!(slot.connect(request, refuse), Err(Error::Unavailable)));
    assert_eq!(refusals.get(), 2);
    assert_eq!(slot.drain_status(), Confirmed);
    assert_eq!(slot.status(), ConsumerSlotStatus::Available);
}

#[cfg(test)]
mod tests {
    use super::*;
    use mrml_tor::{StreamObservation, wire::MAX_RELAY_DATA};

    #[test]
    fn small_echo_finishes_on_its_last_read() {
        run();
    }

    #[test]
    fn slot_exhaustion_preserves_idle_and_confirmed_drain_records() {
        run_slot_exhaustion();
    }

    #[test]
    fn retained_retired_stream_leaves_its_successor_reserved() {
        use mrml_tor::ConsumerDrainStatus::{Confirmed, Reserved};

        let destination = Destination::new("echo.example", NonZeroU16::MIN).unwrap();
        let first_request = Connect {
            destination,
            isolation: Isolation(NonZeroU64::MIN),
            deadline: 10,
        };
        let second_request = Connect {
            deadline: 20,
            ..first_request
        };
        let slot = ConsumerSlot::new(destination, first_request.isolation);
        let echo_ready = Cell::new(false);
        let drained = [Cell::new(false), Cell::new(false)];
        let allocate = |index: usize, admitted| {
            Ok(FixtureOwner {
                admitted,
                step: Step::Begin,
                input: PAYLOAD,
                echoed: 0,
                echo_ready: &echo_ready,
                drained: &drained[index],
                close_offer: None,
            })
        };

        let mut first = slot
            .connect(first_request, |admitted| allocate(0, admitted))
            .unwrap();
        assert_eq!(first.poll_open(), Ok(Poll::Pending));
        assert_eq!(first.poll_open(), Ok(Poll::Ready(())));
        first.cancel();
        assert_eq!(first.poll_retire(), Ok(Poll::Pending));
        assert_eq!(slot.drain_status(), Reserved);
        drained[0].set(true);
        assert_eq!(first.poll_retire(), Ok(Poll::Ready(())));
        assert_eq!(slot.drain_status(), Confirmed);

        let mut second = slot
            .connect(second_request, |admitted| allocate(1, admitted))
            .unwrap();
        assert_eq!(second.poll_open(), Ok(Poll::Pending));
        assert_eq!(second.poll_open(), Ok(Poll::Ready(())));
        assert_eq!(slot.drain_status(), Reserved);

        first.cancel();
        assert_eq!(first.poll_retire(), Ok(Poll::Ready(())));
        assert_eq!(slot.drain_status(), Reserved);
        drop(first);
        assert_eq!(slot.drain_status(), Reserved);
        assert_eq!(second.status(), StreamStatus::Open);

        second.cancel();
        assert_eq!(second.poll_retire(), Ok(Poll::Pending));
        assert_eq!(slot.drain_status(), Reserved);
        drained[1].set(true);
        assert_eq!(second.poll_retire(), Ok(Poll::Ready(())));
        assert_eq!(slot.drain_status(), Confirmed);
    }

    #[test]
    fn pending_read_leaves_other_stream_free_to_progress() {
        run_independent_reads();
    }

    #[test]
    fn zero_length_fixed_reply_leaves_the_ready_echo_for_a_nonempty_read() {
        use core::num::NonZeroUsize;
        use mrml_tor::{FixedReply, FixedReplyProgress};

        let destination = Destination::new("echo.example", NonZeroU16::MIN).unwrap();
        let request = Connect {
            destination,
            isolation: Isolation(NonZeroU64::MIN),
            deadline: 10,
        };
        let slot = ConsumerSlot::new(destination, request.isolation);
        let echo_ready = Cell::new(false);
        let drained = Cell::new(false);
        let mut stream = slot
            .connect(request, |admitted| {
                Ok(FixtureOwner {
                    admitted,
                    step: Step::Begin,
                    input: PAYLOAD,
                    echoed: 0,
                    echo_ready: &echo_ready,
                    drained: &drained,
                    close_offer: None,
                })
            })
            .unwrap();
        assert_eq!(stream.poll_open(), Ok(Poll::Pending));
        assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));
        assert_eq!(stream.poll_write(PAYLOAD), Ok(Poll::Ready(PAYLOAD.len())));

        let mut scratch = [0xa5; 4];
        for _ in 0..2 {
            assert_eq!(stream.poll_read(&mut scratch), Ok(Poll::Pending));
            assert_eq!(scratch, [0xa5; 4]);
        }

        {
            let mut empty = FixedReply::new(&mut stream, &mut []);
            let complete = Ok(Poll::Ready(FixedReplyProgress::Complete));
            assert_eq!(empty.progress(), FixedReplyProgress::Complete);
            assert_eq!(empty.poll_step(NonZeroUsize::MIN), complete);
            echo_ready.set(true);
            assert_eq!(empty.poll_step(NonZeroUsize::MIN), complete);
        }

        assert_eq!(stream.poll_read(&mut scratch), Ok(Poll::Ready(PAYLOAD.len())));
        assert_eq!(&scratch[..PAYLOAD.len()], PAYLOAD);
        assert_eq!(&scratch[PAYLOAD.len()..], &[0xa5; 2]);

        stream.cancel();
        drained.set(true);
        assert_eq!(stream.poll_retire(), Ok(Poll::Ready(())));
    }

    #[test]
    fn bounded_echo_finishes_on_final_bytes_before_owner_drain() {
        let mut input = [0x3d; MAX_RELAY_DATA + 1];
        input[MAX_RELAY_DATA] = 0x59;
        let destination = Destination::new("echo.example", NonZeroU16::MIN).unwrap();
        let request = Connect {
            destination,
            isolation: Isolation(NonZeroU64::MIN),
            deadline: 10,
        };
        let slot = ConsumerSlot::new(destination, request.isolation);
        let echo_ready = Cell::new(false);
        let drained = Cell::new(false);
        let mut stream = slot
            .connect(request, |admitted| {
                Ok(FixtureOwner {
                    admitted,
                    step: Step::Begin,
                    input: &input,
                    echoed: 0,
                    echo_ready: &echo_ready,
                    drained: &drained,
                    close_offer: None,
                })
            })
            .unwrap();
        assert_eq!(stream.poll_open(), Ok(Poll::Pending));
        assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));

        let open = StreamObservation {
            status: StreamStatus::Open,
            awaiting_connected: false,
            peer_eof: false,
        };
        assert_eq!(stream.observation(), open);
        assert_eq!(slot.status(), ConsumerSlotStatus::Reserved);

        let mut echo = EchoExchange::new(&input);
        let mut scratch = [0; 3];
        assert_eq!(echo.poll(&mut stream, &mut []), Err(Error::EmptyBuffer));
        assert_eq!(echo.poll(&mut stream, &mut scratch), Ok(Poll::Pending)); // First write
        assert_eq!(echo.poll(&mut stream, &mut []), Err(Error::EmptyBuffer));
        assert_eq!(echo.poll(&mut stream, &mut scratch), Ok(Poll::Pending)); // Owner waits
        assert_eq!(scratch, [0; 3]);
        assert_eq!(stream.observation(), open);
        echo_ready.set(true);
        assert_eq!(stream.observation(), open);
        assert_eq!(scratch, [0; 3]);

        for expected in input[..MAX_RELAY_DATA].chunks(scratch.len()) {
            assert_eq!(echo.poll(&mut stream, &mut scratch), Ok(Poll::Pending));
            assert_eq!(&scratch[..expected.len()], expected);
        }

        assert_eq!(echo.poll(&mut stream, &mut scratch), Ok(Poll::Pending)); // Remaining write
        assert_eq!(echo.poll(&mut stream, &mut scratch), Ok(Poll::Ready(())));
        assert_eq!(scratch[0], input[MAX_RELAY_DATA]);
        assert_eq!(echo.poll(&mut stream, &mut []), Ok(Poll::Ready(())));
        assert_eq!(stream.observation(), open);
        assert_eq!(slot.status(), ConsumerSlotStatus::Reserved);

        let mut retirement = stream.retire_with(input.len());
        assert_eq!(retirement.status(), RetirementStatus::Pending);
        assert_eq!(retirement.poll_complete(), Ok(Poll::Pending));
        drained.set(true);
        // The owner has acknowledged drain. Observation leaves the result
        // with the wrapper and the slot reserved until the caller polls.
        assert_eq!(retirement.status(), RetirementStatus::Pending);
        assert_eq!(slot.status(), ConsumerSlotStatus::Reserved);
        assert_eq!(retirement.poll_complete(), Ok(Poll::Ready(input.len())));
        assert_eq!(retirement.status(), RetirementStatus::Delivered);
        assert_eq!(slot.status(), ConsumerSlotStatus::Available);
    }
}
