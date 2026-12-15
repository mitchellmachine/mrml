//! Socket-free client walkthrough for Windows, Linux, and no_std callers.
//!
//! [run] first inspects synthetic link bytes. It then starts a separate stream
//! with a private, scripted circuit owner. The framing result stays local to
//! the first example.

#![no_std]
#![forbid(unsafe_code)]

mod echo_exchange;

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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Begin,
    Connected,
    Write,
    Echo(usize),
    Fenced,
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

#[cfg(test)]
mod tests {
    use super::*;
    use mrml_tor::{StreamObservation, wire::MAX_RELAY_DATA};

    #[test]
    fn small_echo_finishes_on_its_last_read() {
        run();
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
