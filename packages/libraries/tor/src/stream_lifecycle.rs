//! In-memory bounded response ownership through an ordinary peer END.

use super::*;
use crate::ConsumerSlot;
use core::cell::Cell;

#[path = "stream_close_tests.rs"]
mod close_tests;

enum ReplyPhase {
    AwaitingBegin,
    ConnectedPending,
    Open,
    EndDelivered,
}

struct QueuedEcho<'a> {
    admitted: Connect<'static, u64>,
    phase: ReplyPhase,
    queued: [u8; MAX_RELAY_DATA],
    queued_len: usize,
    now: &'a Cell<u64>,
    connected_ready: &'a Cell<bool>,
    entropy_calls: &'a Cell<usize>,
    begin_calls: &'a Cell<usize>,
    peer_finished: &'a Cell<bool>,
    receive_calls: &'a Cell<usize>,
    fenced: &'a Cell<bool>,
    drain_acknowledged: &'a Cell<bool>,
}

impl CircuitTransport for QueuedEcho<'_> {
    type Time = u64;

    fn authorizes(&self, request: &Connect<'_, u64>) -> bool {
        self.admitted == *request
    }

    fn now(&mut self) -> Result<u64, Error> {
        Ok(self.now.get())
    }

    fn fill_entropy(&mut self, output: &mut [u8]) -> Result<(), Error> {
        self.entropy_calls.set(self.entropy_calls.get() + 1);
        output.copy_from_slice(&[0, 7]);
        Ok(())
    }

    fn poll_send(&mut self, deadline: u64, message: RelayMessage<'_>) -> Result<Poll<()>, Error> {
        assert!(!self.fenced.get());
        assert_eq!(deadline, self.admitted.deadline);
        assert_eq!(message.stream, 7);
        match (&self.phase, message.command) {
            (ReplyPhase::AwaitingBegin, BEGIN) => {
                assert_eq!(message.data, b"ordered.example:443\0");
                self.begin_calls.set(self.begin_calls.get() + 1);
                self.phase = ReplyPhase::ConnectedPending;
            }
            (ReplyPhase::Open, DATA) => {
                assert!(!self.peer_finished.get());
                if self.queued_len != 0 {
                    return Ok(Poll::Pending);
                }
                self.queued[..message.data.len()].copy_from_slice(message.data);
                self.queued_len = message.data.len();
            }
            _ => return Err(Error::Protocol),
        }
        Ok(Poll::Ready(()))
    }

    fn poll_receive(
        &mut self,
        deadline: u64,
        out: &mut [u8; RELAY_BODY_LEN],
    ) -> Result<Poll<()>, Error> {
        assert!(!self.fenced.get());
        assert_eq!(deadline, self.admitted.deadline);
        self.receive_calls.set(self.receive_calls.get() + 1);
        let (command, data): (u8, &[u8]) = match self.phase {
            ReplyPhase::ConnectedPending if !self.connected_ready.get() => {
                return Ok(Poll::Pending);
            }
            ReplyPhase::ConnectedPending => {
                self.phase = ReplyPhase::Open;
                (CONNECTED, &[])
            }
            ReplyPhase::Open if self.queued_len != 0 => {
                let len = core::mem::take(&mut self.queued_len);
                (DATA, &self.queued[..len])
            }
            ReplyPhase::Open if self.peer_finished.get() => {
                self.phase = ReplyPhase::EndDelivered;
                (END, &[END_DONE])
            }
            ReplyPhase::Open => return Ok(Poll::Pending),
            _ => return Err(Error::Protocol),
        };
        RelayMessage {
            command,
            stream: 7,
            data,
        }
        .encode(out)
        .map_err(|_| Error::Protocol)?;
        Ok(Poll::Ready(()))
    }

    fn fence(&mut self) {
        assert!(!self.fenced.replace(true));
    }

    fn poll_drain(&mut self) -> Result<Poll<()>, Error> {
        assert!(self.fenced.get());
        assert!(matches!(self.phase, ReplyPhase::EndDelivered));
        assert_eq!(self.queued_len, 0);
        Ok(if self.drain_acknowledged.get() {
            Poll::Ready(())
        } else {
            Poll::Pending
        })
    }
}

#[test]
fn paired_stream_delivers_residual_and_queued_data_before_clean_end() {
    let request = Connect {
        destination: Destination::new("ordered.example", NonZeroU16::new(443).unwrap()).unwrap(),
        isolation: Isolation(NonZeroU64::MIN),
        deadline: 10,
    };
    let slot = ConsumerSlot::new(request.destination, request.isolation);
    let now = Cell::new(1);
    let connected_ready = Cell::new(true);
    let entropy_calls = Cell::new(0);
    let begin_calls = Cell::new(0);
    let peer_finished = Cell::new(false);
    let receive_calls = Cell::new(0);
    let fenced = Cell::new(false);
    let drain_acknowledged = Cell::new(false);
    let mut stream = slot
        .connect(request, |admitted| {
            Ok(QueuedEcho {
                admitted,
                phase: ReplyPhase::AwaitingBegin,
                queued: [0; MAX_RELAY_DATA],
                queued_len: 0,
                now: &now,
                connected_ready: &connected_ready,
                entropy_calls: &entropy_calls,
                begin_calls: &begin_calls,
                peer_finished: &peer_finished,
                receive_calls: &receive_calls,
                fenced: &fenced,
                drain_acknowledged: &drain_acknowledged,
            })
        })
        .unwrap();
    assert_eq!(stream.poll_open(), Ok(Poll::Pending));
    assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));

    let mut out = [0xa5; 8];
    assert_eq!(stream.poll_read(&mut out), Ok(Poll::Pending));
    assert_eq!(out, [0xa5; 8]);
    let mut first = *b"alpha";
    assert_eq!(stream.poll_write(&first), Ok(Poll::Ready(5)));
    first.fill(b'#');
    assert_eq!(first, *b"#####");
    assert_eq!(stream.poll_write(b"bravo"), Ok(Poll::Pending));
    assert_eq!(stream.poll_read(&mut out[..2]), Ok(Poll::Ready(2)));
    assert_eq!(&out[..2], b"al");
    let after_first_delivery = receive_calls.get();

    // The owner now has room for the next DATA while the consumer still has
    // unread bytes from the first cell. Completion remains behind both.
    assert_eq!(stream.poll_write(b"bravo"), Ok(Poll::Ready(5)));
    peer_finished.set(true);
    // A zero-length read leaves both the local suffix and queued DATA in place.
    assert_eq!(stream.poll_read(&mut out[..0]), Err(Error::EmptyBuffer));
    assert_eq!(receive_calls.get(), after_first_delivery);
    assert_eq!(stream.poll_read(&mut out), Ok(Poll::Ready(3)));
    assert_eq!(&out[..3], b"pha");
    assert_eq!(receive_calls.get(), after_first_delivery);

    assert_eq!(stream.poll_read(&mut out[..1]), Ok(Poll::Ready(1)));
    assert_eq!(&out[..1], b"b");
    assert_eq!(receive_calls.get(), after_first_delivery + 1);
    assert_eq!(stream.poll_read(&mut out), Ok(Poll::Ready(4)));
    assert_eq!(&out[..4], b"ravo");
    assert_eq!(receive_calls.get(), after_first_delivery + 1);
    assert!(!fenced.get());

    out.fill(0xa5);
    // An empty buffer cannot consume the waiting END or report EOF.
    assert_eq!(stream.poll_read(&mut out[..0]), Err(Error::EmptyBuffer));
    assert_eq!(receive_calls.get(), after_first_delivery + 1);
    assert!(!stream.observation().peer_eof);
    assert_eq!(stream.poll_read(&mut out), Ok(Poll::Ready(0)));
    assert_eq!(out, [0xa5; 8]);
    assert_eq!(receive_calls.get(), after_first_delivery + 2);
    assert!(fenced.get());
    assert_eq!(stream.poll_write(b"closed"), Err(Error::Cancelled));
    assert_eq!(stream.poll_retire(), Ok(Poll::Pending));
    assert!(matches!(
        slot.connect(request, |_| -> Result<QueuedEcho<'_>, Error> {
            panic!("the finished stream still owns its slot until drain")
        }),
        Err(Error::Unavailable)
    ));
    drain_acknowledged.set(true);
    assert_eq!(stream.poll_retire(), Ok(Poll::Ready(())));
}

#[test]
fn closing_one_stream_leaves_the_other_open() {
    let destination = Destination::new("ordered.example", NonZeroU16::new(443).unwrap()).unwrap();
    let left_request = Connect {
        destination,
        isolation: Isolation(NonZeroU64::MIN),
        deadline: 10,
    };
    let right_request = Connect {
        isolation: Isolation(NonZeroU64::new(2).unwrap()),
        deadline: 12,
        ..left_request
    };
    let left_slot = ConsumerSlot::new(destination, left_request.isolation);
    let right_slot = ConsumerSlot::new(destination, right_request.isolation);

    let now = [Cell::new(1), Cell::new(1)];
    let connected_ready = [Cell::new(true), Cell::new(true)];
    let entropy_calls = [Cell::new(0), Cell::new(0)];
    let begin_calls = [Cell::new(0), Cell::new(0)];
    let peer_finished = [Cell::new(false), Cell::new(false)];
    let receive_calls = [Cell::new(0), Cell::new(0)];
    let fenced = [Cell::new(false), Cell::new(false)];
    let drain_acknowledged = [Cell::new(false), Cell::new(false)];
    let allocate = |index: usize, admitted| QueuedEcho {
        admitted,
        phase: ReplyPhase::AwaitingBegin,
        queued: [0; MAX_RELAY_DATA],
        queued_len: 0,
        now: &now[index],
        connected_ready: &connected_ready[index],
        entropy_calls: &entropy_calls[index],
        begin_calls: &begin_calls[index],
        peer_finished: &peer_finished[index],
        receive_calls: &receive_calls[index],
        fenced: &fenced[index],
        drain_acknowledged: &drain_acknowledged[index],
    };

    let mut left = left_slot
        .connect(left_request, |request| Ok(allocate(0, request)))
        .unwrap();
    let mut right = right_slot
        .connect(right_request, |request| Ok(allocate(1, request)))
        .unwrap();
    assert_eq!(left.poll_open(), Ok(Poll::Pending));
    assert_eq!(right.poll_open(), Ok(Poll::Pending));
    assert_eq!(left.poll_open(), Ok(Poll::Ready(())));
    assert_eq!(right.poll_open(), Ok(Poll::Ready(())));
    assert_eq!(left.poll_write(b"left"), Ok(Poll::Ready(4)));
    assert_eq!(right.poll_write(b"open"), Ok(Poll::Ready(4)));

    let mut left_reply = [0; 4];
    let mut right_reply = [0; 4];
    assert_eq!(left.poll_read(&mut left_reply), Ok(Poll::Ready(4)));
    assert_eq!(&left_reply, b"left");
    peer_finished[0].set(true);
    assert_eq!(left.poll_read(&mut left_reply), Ok(Poll::Ready(0)));
    assert!(left.observation().peer_eof);
    let mut left_retirement = left.retire_with(left_reply);
    assert_eq!(left_retirement.poll_complete(), Ok(Poll::Pending));

    assert_eq!(right.observation().status, StreamStatus::Open);
    assert_eq!(right.poll_read(&mut right_reply), Ok(Poll::Ready(4)));
    assert_eq!(&right_reply, b"open");
    drain_acknowledged[0].set(true);
    assert_eq!(left_retirement.poll_complete(), Ok(Poll::Ready(*b"left")));
    assert_eq!(left_slot.status(), crate::ConsumerSlotStatus::Available);
    assert_eq!(right_slot.status(), crate::ConsumerSlotStatus::Reserved);

    assert_eq!(right.poll_write(b"more"), Ok(Poll::Ready(4)));
    assert_eq!(right.poll_read(&mut right_reply), Ok(Poll::Ready(4)));
    assert_eq!(&right_reply, b"more");
    peer_finished[1].set(true);
    assert_eq!(right.poll_read(&mut right_reply), Ok(Poll::Ready(0)));
    let mut right_retirement = right.retire_with(right_reply);
    assert_eq!(right_retirement.poll_complete(), Ok(Poll::Pending));
    drain_acknowledged[1].set(true);
    assert_eq!(right_retirement.poll_complete(), Ok(Poll::Ready(*b"more")));
    assert_eq!(right_slot.status(), crate::ConsumerSlotStatus::Available);
}

#[test]
fn clean_eof_of_short_reply_does_not_block_a_complete_peer_reply() {
    let destination = Destination::new("ordered.example", NonZeroU16::new(443).unwrap()).unwrap();
    let requests = [1, 2].map(|label| Connect {
        destination,
        isolation: Isolation(NonZeroU64::new(label).unwrap()),
        deadline: 10 + label,
    });
    let slots = requests.map(|request| ConsumerSlot::new(destination, request.isolation));
    let now = [Cell::new(1), Cell::new(1)];
    let connected_ready = [Cell::new(true), Cell::new(true)];
    let entropy_calls = [Cell::new(0), Cell::new(0)];
    let begin_calls = [Cell::new(0), Cell::new(0)];
    let peer_finished = [Cell::new(false), Cell::new(false)];
    let receive_calls = [Cell::new(0), Cell::new(0)];
    let fenced = [Cell::new(false), Cell::new(false)];
    let drain_acknowledged = [Cell::new(false), Cell::new(false)];
    let [mut short, mut complete] = [0, 1].map(|index| {
        let mut stream = slots[index]
            .connect(requests[index], |admitted| {
                Ok(QueuedEcho {
                    admitted,
                    phase: ReplyPhase::AwaitingBegin,
                    queued: [0; MAX_RELAY_DATA],
                    queued_len: 0,
                    now: &now[index],
                    connected_ready: &connected_ready[index],
                    entropy_calls: &entropy_calls[index],
                    begin_calls: &begin_calls[index],
                    peer_finished: &peer_finished[index],
                    receive_calls: &receive_calls[index],
                    fenced: &fenced[index],
                    drain_acknowledged: &drain_acknowledged[index],
                })
            })
            .unwrap();
        assert_eq!(stream.poll_open(), Ok(Poll::Pending));
        assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));
        stream
    });

    // This application expects a four-byte reply on each stream.
    assert_eq!(short.poll_write(b"ok"), Ok(Poll::Ready(2)));
    assert_eq!(complete.poll_write(b"peer"), Ok(Poll::Ready(4)));
    peer_finished[0].set(true);
    let mut prefix = [0xa5; 4];
    assert_eq!(short.poll_read(&mut prefix), Ok(Poll::Ready(2)));
    assert_eq!(short.poll_read(&mut prefix[2..]), Ok(Poll::Ready(0)));
    assert_eq!(prefix, [b'o', b'k', 0xa5, 0xa5]);
    assert!(short.observation().peer_eof);

    // The short reply carries no application result into retirement.
    assert_eq!(short.poll_retire(), Ok(Poll::Pending));
    assert_eq!(slots[0].status(), crate::ConsumerSlotStatus::Reserved);
    assert_eq!(complete.observation().status, StreamStatus::Open);
    let mut reply = [0; 4];
    assert_eq!(complete.poll_read(&mut reply), Ok(Poll::Ready(4)));
    assert_eq!(reply, *b"peer");
    peer_finished[1].set(true);
    let mut eof_scratch = [0];
    assert_eq!(complete.poll_read(&mut eof_scratch), Ok(Poll::Ready(0)));
    let mut retirement = complete.retire_with(reply);
    assert_eq!(retirement.poll_complete(), Ok(Poll::Pending));

    // Completing the second drain releases only its own result and slot.
    drain_acknowledged[1].set(true);
    assert_eq!(retirement.poll_complete(), Ok(Poll::Ready(*b"peer")));
    assert_eq!(slots[1].status(), crate::ConsumerSlotStatus::Available);
    assert_eq!(short.poll_retire(), Ok(Poll::Pending));
    assert_eq!(slots[0].status(), crate::ConsumerSlotStatus::Reserved);

    drain_acknowledged[0].set(true);
    assert_eq!(short.poll_retire(), Ok(Poll::Ready(())));
    assert_eq!(slots[0].status(), crate::ConsumerSlotStatus::Available);
}

#[test]
fn waits_for_connected_without_reoffering_an_accepted_begin() {
    let request = Connect {
        destination: Destination::new("ordered.example", NonZeroU16::new(443).unwrap()).unwrap(),
        isolation: Isolation(NonZeroU64::MIN),
        deadline: 10,
    };
    let slot = ConsumerSlot::new(request.destination, request.isolation);
    let now = Cell::new(1);
    let connected_ready = Cell::new(false);
    let entropy_calls = Cell::new(0);
    let begin_calls = Cell::new(0);
    let peer_finished = Cell::new(false);
    let receive_calls = Cell::new(0);
    let fenced = Cell::new(false);
    let drain_acknowledged = Cell::new(false);
    let mut stream = slot
        .connect(request, |admitted| {
            Ok(QueuedEcho {
                admitted,
                phase: ReplyPhase::AwaitingBegin,
                queued: [0; MAX_RELAY_DATA],
                queued_len: 0,
                now: &now,
                connected_ready: &connected_ready,
                entropy_calls: &entropy_calls,
                begin_calls: &begin_calls,
                peer_finished: &peer_finished,
                receive_calls: &receive_calls,
                fenced: &fenced,
                drain_acknowledged: &drain_acknowledged,
            })
        })
        .unwrap();
    assert_eq!(stream.poll_open(), Ok(Poll::Pending));
    assert_eq!(begin_calls.get(), 1);
    assert_eq!(receive_calls.get(), 0);

    for tick in 2..=4 {
        now.set(tick);
        assert_eq!(stream.poll_open(), Ok(Poll::Pending));
        assert_eq!(stream.status(), StreamStatus::Opening);
        assert_eq!(receive_calls.get(), (tick - 1) as usize);
        assert_eq!((begin_calls.get(), entropy_calls.get()), (1, 1));
        assert!(!fenced.get());
    }
    assert_eq!(stream.poll_write(b"ping"), Err(Error::NotOpen));

    now.set(5);
    connected_ready.set(true);
    assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));
    assert_eq!(stream.status(), StreamStatus::Open);
    assert_eq!(receive_calls.get(), 4);
    assert_eq!((begin_calls.get(), entropy_calls.get()), (1, 1));
    assert_eq!(stream.poll_write(b"ping"), Ok(Poll::Ready(4)));
    let mut output = [0; 4];
    assert_eq!(stream.poll_read(&mut output), Ok(Poll::Ready(4)));
    assert_eq!(&output, b"ping");

    peer_finished.set(true);
    assert_eq!(stream.poll_read(&mut output), Ok(Poll::Ready(0)));
    let mut pending = stream.retire_with(output);
    assert_eq!(pending.poll_complete(), Ok(Poll::Pending));
    drain_acknowledged.set(true);
    assert_eq!(pending.poll_complete(), Ok(Poll::Ready(*b"ping")));
}

#[test]
fn observation_distinguishes_connected_wait_peer_eof_and_retirement() {
    let request = Connect {
        destination: Destination::new("ordered.example", NonZeroU16::new(443).unwrap()).unwrap(),
        isolation: Isolation(NonZeroU64::MIN),
        deadline: 10,
    };
    let slot = ConsumerSlot::new(request.destination, request.isolation);
    let now = Cell::new(1);
    let connected_ready = Cell::new(true);
    let entropy_calls = Cell::new(0);
    let begin_calls = Cell::new(0);
    let peer_finished = Cell::new(false);
    let receive_calls = Cell::new(0);
    let fenced = Cell::new(false);
    let drain_acknowledged = Cell::new(false);
    let mut stream = slot
        .connect(request, |admitted| {
            Ok(QueuedEcho {
                admitted,
                phase: ReplyPhase::AwaitingBegin,
                queued: [0; MAX_RELAY_DATA],
                queued_len: 0,
                now: &now,
                connected_ready: &connected_ready,
                entropy_calls: &entropy_calls,
                begin_calls: &begin_calls,
                peer_finished: &peer_finished,
                receive_calls: &receive_calls,
                fenced: &fenced,
                drain_acknowledged: &drain_acknowledged,
            })
        })
        .unwrap();
    let opening = StreamObservation {
        status: StreamStatus::Opening,
        awaiting_connected: false,
        peer_eof: false,
    };
    assert_eq!(stream.observation(), opening);
    assert_eq!(stream.poll_open(), Ok(Poll::Pending));
    assert_eq!(
        stream.observation(),
        StreamObservation {
            awaiting_connected: true,
            ..opening
        }
    );
    assert_eq!((begin_calls.get(), receive_calls.get()), (1, 0));

    assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));
    assert_eq!(
        stream.observation(),
        StreamObservation {
            status: StreamStatus::Open,
            ..opening
        }
    );

    peer_finished.set(true);
    let mut output = [0];
    assert_eq!(stream.poll_read(&mut output), Ok(Poll::Ready(0)));
    let peer_closed = StreamObservation {
        status: StreamStatus::Draining,
        peer_eof: true,
        ..opening
    };
    assert_eq!(stream.observation(), peer_closed);
    assert_eq!(stream.poll_retire(), Ok(Poll::Pending));
    assert_eq!(stream.observation(), peer_closed);

    drain_acknowledged.set(true);
    assert_eq!(stream.poll_retire(), Ok(Poll::Ready(())));
    assert_eq!(
        stream.observation(),
        StreamObservation {
            status: StreamStatus::Retired,
            ..peer_closed
        }
    );
    assert_eq!((begin_calls.get(), receive_calls.get()), (1, 2));
}

#[test]
fn fixed_reply_resumes_short_reads_and_reports_independent_eof() {
    use crate::{ConsumerSlotStatus, FixedReply, FixedReplyProgress};
    use core::num::NonZeroUsize;

    let destination = Destination::new("ordered.example", NonZeroU16::new(443).unwrap()).unwrap();
    let requests = [1, 2].map(|label| Connect {
        destination,
        isolation: Isolation(NonZeroU64::new(label).unwrap()),
        deadline: 10 + label,
    });
    let slots = requests.map(|request| ConsumerSlot::new(destination, request.isolation));
    let now = [Cell::new(1), Cell::new(1)];
    let connected_ready = [Cell::new(true), Cell::new(true)];
    let entropy_calls = [Cell::new(0), Cell::new(0)];
    let begin_calls = [Cell::new(0), Cell::new(0)];
    let peer_finished = [Cell::new(false), Cell::new(false)];
    let receive_calls = [Cell::new(0), Cell::new(0)];
    let fenced = [Cell::new(false), Cell::new(false)];
    let drain_acknowledged = [Cell::new(false), Cell::new(false)];

    let [mut full, mut short] = [0, 1].map(|index| {
        let mut stream = slots[index]
            .connect(requests[index], |admitted| {
                Ok(QueuedEcho {
                    admitted,
                    phase: ReplyPhase::AwaitingBegin,
                    queued: [0; MAX_RELAY_DATA],
                    queued_len: 0,
                    now: &now[index],
                    connected_ready: &connected_ready[index],
                    entropy_calls: &entropy_calls[index],
                    begin_calls: &begin_calls[index],
                    peer_finished: &peer_finished[index],
                    receive_calls: &receive_calls[index],
                    fenced: &fenced[index],
                    drain_acknowledged: &drain_acknowledged[index],
                })
            })
            .unwrap();
        assert_eq!(stream.poll_open(), Ok(Poll::Pending));
        assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));
        stream
    });
    // Queue each ordinary reply before the fixture peer signals END.
    assert_eq!(full.poll_write(b"done"), Ok(Poll::Ready(4)));
    assert_eq!(short.poll_write(b"ok"), Ok(Poll::Ready(2)));
    peer_finished[0].set(true);

    let mut full_buffer = [0; 4];
    let mut short_buffer = [0xa5; 4];
    let one = NonZeroUsize::MIN;
    let reading = |filled| FixedReplyProgress::Reading {
        filled,
        remaining: 4 - filled,
    };
    {
        let mut full_reader = FixedReply::new(&mut full, &mut full_buffer);
        let mut short_reader = FixedReply::new(&mut short, &mut short_buffer);
        assert_eq!(full_reader.progress(), reading(0));
        assert_eq!(short_reader.progress(), reading(0));
        for filled in 1..=2 {
            assert_eq!(full_reader.poll_step(one), Ok(Poll::Ready(reading(filled))));
            assert_eq!(
                short_reader.poll_step(one),
                Ok(Poll::Ready(reading(filled)))
            );
        }
        assert_eq!(short_reader.poll_step(one), Ok(Poll::Pending));
        assert_eq!(short_reader.progress(), reading(2));
        assert_eq!(full_reader.poll_step(one), Ok(Poll::Ready(reading(3))));

        peer_finished[1].set(true);
        let eof = FixedReplyProgress::EarlyEof {
            filled: 2,
            remaining: 2,
        };
        assert_eq!(short_reader.poll_step(one), Ok(Poll::Ready(eof)));
        let receives = receive_calls[1].get();
        assert_eq!(short_reader.progress(), eof);
        assert_eq!(short_reader.poll_step(one), Ok(Poll::Ready(eof)));
        assert_eq!(receive_calls[1].get(), receives);

        let complete = FixedReplyProgress::Complete;
        assert_eq!(full_reader.poll_step(one), Ok(Poll::Ready(complete)));
        let receives = receive_calls[0].get();
        assert_eq!(full_reader.progress(), complete);
        assert_eq!(full_reader.poll_step(one), Ok(Poll::Ready(complete)));
        assert_eq!(receive_calls[0].get(), receives);
    }
    assert_eq!(full_buffer, *b"done");
    assert_eq!(short_buffer, [b'o', b'k', 0xa5, 0xa5]);
    assert!(!full.observation().peer_eof);
    assert!(short.observation().peer_eof);
    assert_eq!(full.poll_read(&mut [0]), Ok(Poll::Ready(0)));
    assert_eq!(short.poll_retire(), Ok(Poll::Pending));
    let mut retirement = full.retire_with(full_buffer);
    assert_eq!(retirement.poll_complete(), Ok(Poll::Pending));

    drain_acknowledged[0].set(true);
    assert_eq!(retirement.poll_complete(), Ok(Poll::Ready(*b"done")));
    assert_eq!(slots[0].status(), ConsumerSlotStatus::Available);
    assert_eq!(slots[1].status(), ConsumerSlotStatus::Reserved);
    drain_acknowledged[1].set(true);
    assert_eq!(short.poll_retire(), Ok(Poll::Ready(())));
    assert_eq!(slots[1].status(), ConsumerSlotStatus::Available);
}
