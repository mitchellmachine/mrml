//! Socket-free client close on independently admitted streams.

use super::{END, QueuedEcho, ReplyPhase};
use crate::wire::{MAX_RELAY_DATA, RELAY_BODY_LEN, RelayMessage};
use crate::{
    CircuitTransport, Connect, ConsumerSlot, ConsumerSlotStatus, Destination, Error, Isolation,
    OutboundStream, StreamStatus,
};
use core::{
    cell::Cell,
    num::{NonZeroU16, NonZeroU64},
    task::Poll,
};

#[derive(Default)]
struct Signals {
    now: Cell<u64>,
    connected: Cell<bool>,
    entropy_calls: Cell<usize>,
    begin_calls: Cell<usize>,
    peer_finished: Cell<bool>,
    receive_calls: Cell<usize>,
    fenced: Cell<bool>,
    drain: Cell<bool>,
    send_ready: Cell<bool>,
    offers: Cell<usize>,
    accepted: Cell<bool>,
}

impl Signals {
    fn ready() -> Self {
        Self {
            now: Cell::new(1),
            connected: Cell::new(true),
            ..Self::default()
        }
    }

    fn owner(&self, admitted: Connect<'static, u64>) -> CloseOwner<'_> {
        CloseOwner {
            echo: QueuedEcho {
                admitted,
                phase: ReplyPhase::AwaitingBegin,
                queued: [0; MAX_RELAY_DATA],
                queued_len: 0,
                now: &self.now,
                connected_ready: &self.connected,
                entropy_calls: &self.entropy_calls,
                begin_calls: &self.begin_calls,
                peer_finished: &self.peer_finished,
                receive_calls: &self.receive_calls,
                fenced: &self.fenced,
                drain_acknowledged: &self.drain,
            },
            signals: self,
        }
    }
}

struct CloseOwner<'a> {
    echo: QueuedEcho<'a>,
    signals: &'a Signals,
}

impl CircuitTransport for CloseOwner<'_> {
    type Time = u64;

    fn authorizes(&self, request: &Connect<'_, u64>) -> bool {
        self.echo.authorizes(request)
    }

    fn now(&mut self) -> Result<u64, Error> {
        self.echo.now()
    }

    fn fill_entropy(&mut self, output: &mut [u8]) -> Result<(), Error> {
        self.echo.fill_entropy(output)
    }

    fn poll_send(&mut self, deadline: u64, message: RelayMessage<'_>) -> Result<Poll<()>, Error> {
        if message.command != END {
            return self.echo.poll_send(deadline, message);
        }
        assert!(!self.signals.fenced.get());
        assert!(matches!(self.echo.phase, ReplyPhase::Open));
        assert_eq!(deadline, self.echo.admitted.deadline);
        assert_eq!(message.stream, 7);
        assert_eq!(message.data, &[1]);
        self.signals.offers.set(self.signals.offers.get() + 1);
        if !self.signals.send_ready.get() {
            return Ok(Poll::Pending);
        }
        assert!(!self.signals.accepted.replace(true));
        Ok(Poll::Ready(()))
    }

    fn poll_receive(
        &mut self,
        deadline: u64,
        output: &mut [u8; RELAY_BODY_LEN],
    ) -> Result<Poll<()>, Error> {
        self.echo.poll_receive(deadline, output)
    }

    fn fence(&mut self) {
        self.echo.fence();
    }

    fn poll_drain(&mut self) -> Result<Poll<()>, Error> {
        assert!(self.signals.fenced.get());
        Ok(if self.signals.drain.get() {
            Poll::Ready(())
        } else {
            Poll::Pending
        })
    }
}

fn request(label: u64) -> Connect<'static, u64> {
    Connect {
        destination: Destination::new("ordered.example", NonZeroU16::new(443).unwrap()).unwrap(),
        isolation: Isolation(NonZeroU64::new(label).unwrap()),
        deadline: 10 + label,
    }
}

fn open(stream: &mut OutboundStream<'_, impl CircuitTransport<Time = u64>>) {
    assert_eq!(stream.poll_open(), Ok(Poll::Pending));
    assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));
}

#[test]
fn explicit_local_end_waits_for_owner_and_retires_only_its_stream() {
    let [left_request, right_request] = [request(1), request(2)];
    let left_slot = ConsumerSlot::new(left_request.destination, left_request.isolation);
    let right_slot = ConsumerSlot::new(right_request.destination, right_request.isolation);
    let [left_owner, right_owner] = [Signals::ready(), Signals::ready()];
    let mut left = left_slot
        .connect(left_request, |request| Ok(left_owner.owner(request)))
        .unwrap();
    let mut right = right_slot
        .connect(right_request, |request| Ok(right_owner.owner(request)))
        .unwrap();

    assert_eq!(left.poll_send_end(), Err(Error::NotOpen));
    assert_eq!(left_owner.offers.get(), 0);
    open(&mut left);
    open(&mut right);
    let mut left_reply = [0; 4];
    let mut right_reply = [0; 4];
    assert_eq!(left.poll_write(b"left"), Ok(Poll::Ready(4)));
    assert_eq!(left.poll_read(&mut left_reply), Ok(Poll::Ready(4)));
    assert_eq!(&left_reply, b"left");

    assert_eq!(left.poll_send_end(), Ok(Poll::Pending));
    assert_eq!(left.status(), StreamStatus::Draining);
    assert!(!left_owner.fenced.get());
    assert_eq!(left.poll_read(&mut left_reply), Err(Error::Cancelled));
    assert_eq!(left.poll_write(b"new"), Err(Error::Cancelled));
    assert_eq!(left_owner.offers.get(), 1);
    assert_eq!(&left_reply, b"left");
    assert_eq!(left_slot.status(), ConsumerSlotStatus::Reserved);

    assert_eq!(right.poll_write(b"more"), Ok(Poll::Ready(4)));
    assert_eq!(right.poll_read(&mut right_reply), Ok(Poll::Ready(4)));
    assert_eq!(&right_reply, b"more");

    left_owner.send_ready.set(true);
    assert_eq!(left.poll_send_end(), Ok(Poll::Ready(())));
    assert_eq!(left.poll_send_end(), Ok(Poll::Ready(())));
    assert!(left_owner.accepted.get());
    assert!(left_owner.fenced.get());
    assert_eq!(left_owner.offers.get(), 2);
    assert!(!left.observation().peer_eof);
    let mut retirement = left.retire_with(left_reply);
    assert_eq!(retirement.poll_complete(), Ok(Poll::Pending));
    assert_eq!(left_slot.status(), ConsumerSlotStatus::Reserved);
    left_owner.drain.set(true);
    assert_eq!(retirement.poll_complete(), Ok(Poll::Ready(*b"left")));
    assert_eq!(left_slot.status(), ConsumerSlotStatus::Available);
    assert_eq!(right_slot.status(), ConsumerSlotStatus::Reserved);

    right_owner.peer_finished.set(true);
    assert_eq!(right.poll_read(&mut right_reply), Ok(Poll::Ready(0)));
    assert_eq!(right.poll_send_end(), Err(Error::Cancelled));
    assert_eq!(right_owner.offers.get(), 0);
    assert_eq!(right.poll_retire(), Ok(Poll::Pending));
    right_owner.drain.set(true);
    assert_eq!(right.poll_retire(), Ok(Poll::Ready(())));
    assert_eq!(right_slot.status(), ConsumerSlotStatus::Available);
}

#[test]
fn abandoning_or_expiring_pending_end_preserves_original_drain() {
    for expire in [false, true] {
        let [left_request, right_request] = [request(1), request(2)];
        let left_slot = ConsumerSlot::new(left_request.destination, left_request.isolation);
        let right_slot = ConsumerSlot::new(right_request.destination, right_request.isolation);
        let [left_owner, right_owner] = [Signals::ready(), Signals::ready()];
        let mut left = left_slot
            .connect(left_request, |request| Ok(left_owner.owner(request)))
            .unwrap();
        let mut right = right_slot
            .connect(right_request, |request| Ok(right_owner.owner(request)))
            .unwrap();
        open(&mut left);
        open(&mut right);

        assert_eq!(left.poll_send_end(), Ok(Poll::Pending));
        left_owner.send_ready.set(true);
        if expire {
            left_owner.now.set(left_request.deadline);
            assert_eq!(left.poll_send_end(), Err(Error::Deadline));
        } else {
            left.cancel();
        }
        assert_eq!(left.poll_send_end(), Err(Error::Cancelled));
        assert_eq!(left_owner.offers.get(), 1);
        assert!(!left_owner.accepted.get());
        assert!(left_owner.fenced.get());
        assert_eq!(left.poll_retire(), Ok(Poll::Pending));

        let mut right_reply = [0; 4];
        assert_eq!(right.poll_write(b"open"), Ok(Poll::Ready(4)));
        assert_eq!(right.poll_read(&mut right_reply), Ok(Poll::Ready(4)));
        assert_eq!(&right_reply, b"open");
        assert_eq!(left_slot.status(), ConsumerSlotStatus::Reserved);

        left_owner.drain.set(true);
        assert_eq!(left.poll_retire(), Ok(Poll::Ready(())));
        assert_eq!(left_slot.status(), ConsumerSlotStatus::Available);

        right_owner.peer_finished.set(true);
        assert_eq!(right.poll_read(&mut right_reply), Ok(Poll::Ready(0)));
        right_owner.drain.set(true);
        assert_eq!(right.poll_retire(), Ok(Poll::Ready(())));
        assert_eq!(right_slot.status(), ConsumerSlotStatus::Available);
    }
}
