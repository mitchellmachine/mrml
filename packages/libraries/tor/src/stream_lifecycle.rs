//! In-memory bounded response ownership through an ordinary peer END.

use super::*;
use crate::ConsumerSlot;
use core::cell::Cell;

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
