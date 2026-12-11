//! An opt-in, loopback-only circuit owner for the independent byte consumer.
//! Blocking fixture TLS stays on its worker. The public stream polls only
//! bounded mailboxes, and retirement waits for authenticated END and joins.
use super::{FIXED_CELL, ID, checked, ntor, open_fixture_channel, relay};
use core::{
    num::{NonZeroU16, NonZeroU64},
    task::Poll,
};
use mrml_crypto::{Sha256, ed25519_public, x25519_public};
use mrml_tor::wire::{MAX_RELAY_DATA, RELAY_BODY_LEN, RelayMessage};
use mrml_tor::{CircuitTransport, Connect, ConsumerSlot, Destination, Error, Isolation};
use std::sync::{
    Arc,
    mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TryRecvError, TrySendError},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[path = "../../../../libraries/tor/examples/echo_exchange.rs"]
mod echo_exchange;

// Only cleanup may continue beyond the application deadline. Failure to
// authenticate END or join within this additional window still fences the slot.
const CLEANUP_GRACE: Duration = Duration::from_secs(5);

enum Operation {
    Send {
        command: u8,
        stream: u16,
        data: Vec<u8>,
    },
    Receive,
    Retire,
}

struct HostedCircuit {
    admitted: Connect<'static, Instant>,
    operations: SyncSender<Operation>,
    received: Receiver<[u8; RELAY_BODY_LEN]>,
    worker: Option<JoinHandle<Result<(), Error>>>,
    peer: Option<Arc<relay::DuplexPeer>>,
    awaiting: bool,
    receive_requested: bool,
    fenced: bool,
    retiring: bool,
}

impl HostedCircuit {
    fn allocate(admitted: Connect<'static, Instant>) -> Result<Self, Error> {
        Self::allocate_with_peer(admitted, None)
    }

    fn allocate_with_peer(
        admitted: Connect<'static, Instant>,
        peer: Option<Arc<relay::DuplexPeer>>,
    ) -> Result<Self, Error> {
        let destination = admitted.destination;
        if destination.host() != relay::BYTE_DEST_HOST
            || destination.port().get() != relay::BYTE_DEST_PORT
        {
            return Err(Error::Unauthorized);
        }
        if Instant::now() >= admitted.deadline {
            return Err(Error::Deadline);
        }
        if peer.as_deref().is_some_and(|peer| !peer.claim()) {
            return Err(Error::Unauthorized);
        }
        let (operations, commands) = mpsc::sync_channel(1);
        let (send, received) = mpsc::sync_channel(1);
        let (ready, admission) = mpsc::sync_channel(1);
        let exit_peer = peer.clone();
        let worker =
            thread::spawn(move || run_circuit(admitted.deadline, commands, send, ready, exit_peer));
        // A fixture startup failure aborts this allocation. The slot's
        // unwind guard quarantines it instead of reporting a reusable owner.
        admission
            .recv_timeout(admitted.deadline.saturating_duration_since(Instant::now()))
            .expect("authenticated localhost circuit did not become ready");
        Ok(Self {
            admitted,
            operations,
            received,
            worker: Some(worker),
            peer,
            awaiting: false,
            receive_requested: false,
            fenced: false,
            retiring: false,
        })
    }

    fn enqueue(&self, message: Operation) -> Result<Poll<()>, Error> {
        match self.operations.try_send(message) {
            Ok(()) => Ok(Poll::Ready(())),
            Err(TrySendError::Full(_)) => Ok(Poll::Pending),
            Err(TrySendError::Disconnected(_)) => Err(Error::Transport),
        }
    }

    fn check_io(&self, deadline: Instant) -> Result<(), Error> {
        if deadline != self.admitted.deadline {
            return Err(Error::Unauthorized);
        }
        if self.fenced {
            return Err(Error::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(Error::Deadline);
        }
        Ok(())
    }
}

impl CircuitTransport for HostedCircuit {
    type Time = Instant;

    fn authorizes(&self, request: &Connect<'_, Instant>) -> bool {
        self.admitted == *request
    }
    fn now(&mut self) -> Result<Instant, Error> {
        Ok(Instant::now())
    }
    fn fill_entropy(&mut self, output: &mut [u8]) -> Result<(), Error> {
        mrml_runtime::fill_random(output).map_err(|_| Error::Entropy)
    }
    fn poll_send(
        &mut self,
        deadline: Instant,
        message: RelayMessage<'_>,
    ) -> Result<Poll<()>, Error> {
        self.check_io(deadline)?;
        if message.data.len() > MAX_RELAY_DATA {
            return Err(Error::Protocol);
        }
        if self.awaiting {
            return Ok(Poll::Pending);
        }
        let peer = self.peer.as_deref().filter(|_| message.command == 2);
        let count = message.data.len();
        if peer.is_some_and(|peer| !peer.reserve_incoming(count)) {
            return Ok(Poll::Pending);
        }
        let result = self.enqueue(Operation::Send {
            command: message.command,
            stream: message.stream,
            data: message.data.to_vec(),
        });
        if matches!(result, Ok(Poll::Ready(()))) {
            self.awaiting = self.peer.is_none() || message.command == 1;
        } else if let Some(peer) = peer {
            peer.release_incoming(count);
        }
        result
    }
    fn poll_receive(
        &mut self,
        deadline: Instant,
        body: &mut [u8; RELAY_BODY_LEN],
    ) -> Result<Poll<()>, Error> {
        self.check_io(deadline)?;
        if !self.receive_requested {
            let readable = self.awaiting
                || self
                    .peer
                    .as_deref()
                    .is_some_and(relay::DuplexPeer::has_application_output);
            if !readable {
                return Ok(Poll::Pending);
            }
            self.receive_requested = self.enqueue(Operation::Receive)?.is_ready();
        }
        match self.received.try_recv() {
            Ok(received) => {
                *body = received;
                self.awaiting = false;
                self.receive_requested = false;
                Ok(Poll::Ready(()))
            }
            Err(TryRecvError::Empty) => Ok(Poll::Pending),
            Err(TryRecvError::Disconnected) => Err(Error::Transport),
        }
    }
    fn fence(&mut self) {
        self.fenced = true;
    }
    fn poll_drain(&mut self) -> Result<Poll<()>, Error> {
        if !self.fenced {
            return Err(Error::Protocol);
        }
        let worker = self.worker.as_ref().ok_or(Error::Transport)?;
        if !worker.is_finished() {
            if !self.retiring {
                // The worker may be completing deadline-driven retirement
                // already. In that case its joined result is the receipt.
                self.retiring = match self.operations.try_send(Operation::Retire) {
                    Ok(()) | Err(TrySendError::Disconnected(_)) => true,
                    Err(TrySendError::Full(_)) => false,
                };
            }
            return Ok(Poll::Pending);
        }
        self.worker
            .take()
            .unwrap()
            .join()
            .map_err(|_| Error::Transport)??;
        // A completed receive may have left one reply in this private
        // mailbox. The joined worker can no longer put anything into it.
        let _ = self.received.try_recv();
        Ok(Poll::Ready(()))
    }
}

fn run_circuit(
    deadline: Instant,
    commands: Receiver<Operation>,
    send: SyncSender<[u8; RELAY_BODY_LEN]>,
    ready: SyncSender<()>,
    duplex_peer: Option<Arc<relay::DuplexPeer>>,
) -> Result<(), Error> {
    let dir = super::relay::loopback_fixture();
    let leaf = std::fs::read(dir.join("a.der")).map_err(|_| Error::Transport)?;
    let identity = ed25519_public(&ID);
    let (mut channel, mut peer) =
        open_fixture_channel("a", identity, 7199, Sha256::digest(&leaf), false)
            .map_err(|_| Error::Unauthorized)?;
    let (signals, [first_steps, middle_steps, exit_steps]) = relay::schedule();
    let second = relay::spawn_second_with_peer(
        middle_steps,
        exit_steps,
        relay::Outcome::Bytes,
        duplex_peer.clone(),
    );
    let onion_secret = ntor::fresh_scalar();
    let onion = x25519_public(onion_secret);
    let ticket = channel.reserve().ok_or(Error::Unavailable)?;
    let first_id = 0x8000_0000 | u32::try_from(ticket.sequence).unwrap();
    let (middle_port, middle_pin) = (second.port, second.pin);
    let first_worker = thread::spawn(move || {
        let mut request = [0; FIXED_CELL];
        let mut remaining = &mut request[..];
        while !remaining.is_empty() {
            let n = peer.read(remaining).unwrap();
            assert_ne!(n, 0);
            remaining = &mut remaining[n..];
        }
        assert_eq!(request[..4], first_id.to_be_bytes());
        assert_eq!(request[4], 10);
        let (reply, keys) = relay::relay_answer(ntor::NODE, &request[5..93], onion_secret);
        let mut frame = [0; FIXED_CELL];
        frame[..4].copy_from_slice(&first_id.to_be_bytes());
        frame[4] = 11;
        frame[5..71].copy_from_slice(&reply);
        peer.write_all(&frame).unwrap();
        relay::server(
            &mut peer,
            first_id,
            &keys.0,
            middle_port,
            middle_pin,
            first_steps,
        );
    });
    channel
        .check_first_hop(&ticket, onion, ntor::fresh_scalar())
        .map_err(|_| Error::Unauthorized)?;
    let mut io = channel
        .open_extension(&ticket, second, &signals)
        .map_err(|_| Error::Unauthorized)?;
    io.bound_hosted_io().map_err(|_| Error::Transport)?;
    if Instant::now() >= deadline {
        return Err(Error::Deadline);
    }
    ready.try_send(()).map_err(|_| Error::Transport)?;
    let cleanup_deadline = deadline.checked_add(CLEANUP_GRACE).ok_or(Error::Deadline)?;
    drive_stream(
        &mut io,
        deadline,
        cleanup_deadline,
        commands,
        send,
        duplex_peer.as_deref(),
    )?;
    io.stop();
    finish_circuit(channel, ticket, first_worker, cleanup_deadline)
}

fn drive_stream(
    io: &mut relay::CircuitIo<'_>,
    deadline: Instant,
    cleanup_deadline: Instant,
    commands: Receiver<Operation>,
    send: SyncSender<[u8; RELAY_BODY_LEN]>,
    duplex_peer: Option<&relay::DuplexPeer>,
) -> Result<(), Error> {
    let mut opened = None;
    let mut waiting = false;
    while Instant::now() < deadline {
        let operation =
            match commands.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(operation) if Instant::now() < deadline => operation,
                Ok(_) | Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => break,
            };
        match operation {
            Operation::Send {
                command,
                stream,
                data,
            } => {
                if waiting
                    || stream == 0
                    || !matches!((opened, command), (None, 1) | (Some(_), 2))
                    || opened.is_some_and(|id| id != stream)
                {
                    return Err(Error::Protocol);
                }
                io.send_message(RelayMessage {
                    command,
                    stream,
                    data: &data,
                })
                .map_err(|_| Error::Transport)?;
                opened = Some(stream);
                waiting = duplex_peer.is_none() || command == 1;
            }
            Operation::Receive => {
                if !waiting
                    && (opened.is_none()
                        || !duplex_peer.is_some_and(relay::DuplexPeer::has_application_output))
                {
                    return Err(Error::Protocol);
                }
                let body = io.receive_message().map_err(|_| Error::Transport)?;
                if Instant::now() < deadline {
                    send.try_send(body).map_err(|_| Error::Transport)?;
                }
                waiting = false;
            }
            Operation::Retire => break,
        }
    }
    if let Some(stream) = opened {
        retire_stream(io, stream, waiting, cleanup_deadline, duplex_peer)?;
    }
    Ok(())
}

fn retire_stream(
    io: &mut relay::CircuitIo<'_>,
    stream: u16,
    waiting: bool,
    deadline: Instant,
    duplex_peer: Option<&relay::DuplexPeer>,
) -> Result<(), Error> {
    if Instant::now() >= deadline {
        return Err(Error::Deadline);
    }
    if waiting {
        let body = io.receive_message().map_err(|_| Error::Transport)?;
        if RelayMessage::decode(&body)
            .map_err(|_| Error::Protocol)?
            .stream
            != stream
        {
            return Err(Error::Protocol);
        }
    }
    if Instant::now() >= deadline {
        return Err(Error::Deadline);
    }
    io.send_message(RelayMessage {
        command: 3,
        stream,
        data: &[1],
    })
    .map_err(|_| Error::Transport)?;
    if duplex_peer.is_some_and(|peer| !peer.wait_until_end_allowed(deadline)) {
        return Err(Error::Deadline);
    }
    let body = io.receive_message().map_err(|_| Error::Transport)?;
    let end = RelayMessage::decode(&body).map_err(|_| Error::Protocol)?;
    if (end.command, end.stream, end.data) != (3, stream, &[1][..]) {
        return Err(Error::Protocol);
    }
    if Instant::now() >= deadline {
        return Err(Error::Deadline);
    }
    Ok(())
}

fn finish_circuit(
    mut channel: checked::FixtureChannel,
    ticket: checked::Reservation,
    first_worker: JoinHandle<()>,
    deadline: Instant,
) -> Result<(), Error> {
    while !first_worker.is_finished() {
        if Instant::now() >= deadline {
            return Err(Error::Deadline);
        }
        thread::yield_now();
    }
    first_worker.join().map_err(|_| Error::Transport)?;
    while !channel
        .finish_retirement(&ticket)
        .map_err(|_| Error::Transport)?
    {
        if Instant::now() >= deadline {
            return Err(Error::Deadline);
        }
        thread::yield_now();
    }
    if Instant::now() >= deadline {
        return Err(Error::Deadline);
    }
    Ok(())
}

fn until_ready<T>(deadline: Instant, mut poll: impl FnMut() -> Result<Poll<T>, Error>) -> T {
    loop {
        assert!(
            Instant::now() < deadline,
            "localhost relay fixture deadline"
        );
        if let Poll::Ready(value) = poll().unwrap() {
            return value;
        }
        thread::yield_now();
    }
}

#[test]
#[ignore = "requires the disposable localhost TLS chains and process-local CA bundle"]
fn generic_consumer_exchanges_bytes_over_hosted_tor_fixture() {
    let destination = Destination::new(
        relay::BYTE_DEST_HOST,
        NonZeroU16::new(relay::BYTE_DEST_PORT).unwrap(),
    )
    .unwrap();
    let isolation = Isolation(NonZeroU64::new(47).unwrap());
    let slot = ConsumerSlot::new(destination, isolation);
    let deadline = Instant::now() + Duration::from_secs(15);
    let request = Connect {
        destination,
        isolation,
        deadline,
    };
    let mut stream = slot.connect(request, HostedCircuit::allocate).unwrap();
    until_ready(deadline, || stream.poll_open());
    let message = b"localhost generic Tor stream";
    assert_eq!(
        until_ready(deadline, || stream.poll_write(message)),
        message.len()
    );
    let mut received = [0; 64];
    let count = until_ready(deadline, || stream.poll_read(&mut received));
    assert_eq!(&received[..count], message);

    let discarded = b"drained without delivery";
    assert_eq!(
        until_ready(deadline, || stream.poll_write(discarded)),
        discarded.len()
    );
    stream.cancel();
    assert_eq!(stream.poll_read(&mut received), Err(Error::Cancelled));
    assert!(stream.poll_retire().unwrap().is_pending());
    assert!(matches!(
        slot.connect(request, HostedCircuit::allocate),
        Err(Error::Unavailable)
    ));
    until_ready(deadline, || stream.poll_retire());
    // A failed allocation without resources proves that the real drain
    // released the slot, without opening a second fixture circuit.
    let attempted = core::cell::Cell::new(false);
    assert!(matches!(
        slot.connect(request, |_| {
            attempted.set(true);
            Err::<HostedCircuit, _>(Error::Unavailable)
        }),
        Err(Error::Unavailable)
    ));
    assert!(attempted.get());
}

#[test]
#[ignore = "requires the disposable localhost TLS chains and process-local CA bundle"]
fn independently_isolated_consumers_keep_partial_io_and_retirement_separate() {
    use echo_exchange::EchoExchange;

    let destination = Destination::new(
        relay::BYTE_DEST_HOST,
        NonZeroU16::new(relay::BYTE_DEST_PORT).unwrap(),
    )
    .unwrap();
    let start = Instant::now();
    let first_request = Connect {
        destination,
        isolation: Isolation(NonZeroU64::new(51).unwrap()),
        deadline: start + Duration::from_secs(8),
    };
    let second_request = Connect {
        destination,
        isolation: Isolation(NonZeroU64::new(52).unwrap()),
        deadline: start + Duration::from_secs(25),
    };
    let first_slot = ConsumerSlot::new(destination, first_request.isolation);
    let second_slot = ConsumerSlot::new(destination, second_request.isolation);
    let mut first = first_slot
        .connect(first_request, HostedCircuit::allocate)
        .unwrap();
    let mut second = second_slot
        .connect(second_request, HostedCircuit::allocate)
        .unwrap();
    until_ready(first_request.deadline, || first.poll_open());
    until_ready(second_request.deadline, || second.poll_open());

    let input: [u8; MAX_RELAY_DATA + 37] = std::array::from_fn(|index| (index % 251) as u8);
    let accepted = until_ready(first_request.deadline, || first.poll_write(&input));
    assert_eq!(accepted, MAX_RELAY_DATA);
    assert_eq!(first.poll_write(&input[accepted..]), Ok(Poll::Pending));

    let mut scratch = [0; 17];
    let data = [0xd3; MAX_RELAY_DATA + 9];
    let mut other_exchange = EchoExchange::new(&data);
    until_ready(second_request.deadline, || {
        other_exchange.poll(&mut second, &mut scratch)
    });

    let mut received = 0;
    while received < accepted {
        let count = until_ready(first_request.deadline, || first.poll_read(&mut scratch));
        assert_eq!(count, scratch.len().min(accepted - received));
        assert_eq!(&scratch[..count], &input[received..received + count]);
        received += count;
    }
    let rest = &input[accepted..];
    assert_eq!(
        until_ready(first_request.deadline, || first.poll_write(rest)),
        rest.len()
    );
    // Leave this authenticated reply with the first owner and let the original
    // application deadline pass without shortening the sibling's deadline.
    while Instant::now() < first_request.deadline {
        thread::park_timeout(
            first_request
                .deadline
                .saturating_duration_since(Instant::now()),
        );
    }
    scratch.fill(0x5a);
    assert_eq!(first.poll_read(&mut scratch), Err(Error::Deadline));
    assert_eq!(scratch, [0x5a; 17]);
    assert_eq!(first.poll_write(b"expired"), Err(Error::Cancelled));
    assert!(matches!(
        first_slot.connect(first_request, HostedCircuit::allocate),
        Err(Error::Unavailable)
    ));
    until_ready(first_request.deadline + CLEANUP_GRACE, || {
        first.poll_retire()
    });

    let mut still_open = EchoExchange::new(b"second circuit survives first circuit expiry");
    until_ready(second_request.deadline, || {
        still_open.poll(&mut second, &mut scratch)
    });
    let discarded = b"cancelled reply";
    assert_eq!(
        until_ready(second_request.deadline, || second.poll_write(discarded)),
        discarded.len()
    );
    second.cancel();
    scratch.fill(0x7b);
    assert_eq!(second.poll_read(&mut scratch), Err(Error::Cancelled));
    assert_eq!(scratch, [0x7b; 17]);
    assert!(matches!(
        second_slot.connect(second_request, HostedCircuit::allocate),
        Err(Error::Unavailable)
    ));
    until_ready(second_request.deadline + CLEANUP_GRACE, || {
        second.poll_retire()
    });
}

#[test]
#[ignore = "requires the disposable localhost TLS chains and process-local CA bundle"]
fn duplex_consumer_keeps_directions_independent_until_authenticated_end() {
    let destination = Destination::new(
        relay::BYTE_DEST_HOST,
        NonZeroU16::new(relay::BYTE_DEST_PORT).unwrap(),
    )
    .unwrap();
    let isolation = Isolation(NonZeroU64::new(53).unwrap());
    let slot = ConsumerSlot::new(destination, isolation);
    let deadline = Instant::now() + Duration::from_secs(15);
    let request = Connect {
        destination,
        isolation,
        deadline,
    };
    let peer = Arc::new(relay::DuplexPeer::default());
    assert!(peer.queue_application_output(b"exit speaks first"));
    let mut stream = slot
        .connect(request, |request| {
            HostedCircuit::allocate_with_peer(request, Some(peer.clone()))
        })
        .unwrap();
    until_ready(deadline, || stream.poll_open());
    let other_request = Connect {
        isolation: Isolation(NonZeroU64::new(54).unwrap()),
        ..request
    };
    assert!(matches!(
        HostedCircuit::allocate_with_peer(other_request, Some(peer.clone())),
        Err(Error::Unauthorized)
    ));

    let mut scratch = [0x5a; 11];
    let mut inbound = Vec::new();
    while inbound.len() < b"exit speaks first".len() {
        let count = until_ready(deadline, || stream.poll_read(&mut scratch));
        inbound.extend_from_slice(&scratch[..count]);
    }
    assert_eq!(inbound, b"exit speaks first");
    scratch.fill(0x5a);
    assert_eq!(stream.poll_read(&mut scratch), Ok(Poll::Pending));
    assert_eq!(scratch, [0x5a; 11]);

    // The relay-cell cap produces short counted writes. Fill the independent
    // exit input queue while the read side still has nothing available.
    let outgoing: [u8; 2 * MAX_RELAY_DATA + 17] = std::array::from_fn(|index| (index % 251) as u8);
    let first = until_ready(deadline, || stream.poll_write(&outgoing));
    assert_eq!(first, MAX_RELAY_DATA);
    let second = until_ready(deadline, || stream.poll_write(&outgoing[first..]));
    assert_eq!(second, MAX_RELAY_DATA);
    assert_eq!(
        stream.poll_write(&outgoing[first + second..]),
        Ok(Poll::Pending)
    );
    assert_eq!(stream.poll_read(&mut scratch), Ok(Poll::Pending));

    let reply = b"independent bytes cross several exit fragments in the other direction";
    assert!(peer.queue_application_output(reply));
    inbound.clear();
    while inbound.len() < reply.len() {
        let count = until_ready(deadline, || stream.poll_read(&mut scratch));
        assert!(count <= scratch.len());
        inbound.extend_from_slice(&scratch[..count]);
    }
    assert_eq!(inbound, reply);
    let mut delivered = Vec::new();
    until_ready(deadline, || {
        delivered.extend(peer.take_application_input());
        Ok(if delivered.len() >= first + second {
            Poll::Ready(())
        } else {
            Poll::Pending
        })
    });
    assert_eq!(delivered, outgoing[..first + second]);
    assert_eq!(
        until_ready(deadline, || stream.poll_write(&outgoing[first + second..])),
        17
    );
    until_ready(deadline, || {
        delivered.extend(peer.take_application_input());
        Ok(if delivered.len() >= outgoing.len() {
            Poll::Ready(())
        } else {
            Poll::Pending
        })
    });
    assert_eq!(delivered, outgoing);
    assert_eq!(stream.poll_read(&mut scratch), Ok(Poll::Pending));
    assert!(peer.queue_application_output(b"queued but withheld on cancellation"));
    assert_eq!(
        until_ready(deadline, || stream.poll_read(&mut scratch[..1])),
        1
    );
    assert_eq!(scratch[0], b'q');

    stream.cancel();
    scratch.fill(0x7b);
    assert_eq!(stream.poll_read(&mut scratch), Err(Error::Cancelled));
    assert_eq!(scratch, [0x7b; 11]);
    assert_eq!(stream.poll_write(b"cancelled"), Err(Error::Cancelled));
    let retired_stream = until_ready(deadline, || {
        assert_eq!(stream.poll_retire(), Ok(Poll::Pending));
        Ok(peer.ended_stream().map_or(Poll::Pending, Poll::Ready))
    });
    assert_ne!(retired_stream, 0);
    assert!(!peer.has_application_output());
    assert!(!peer.queue_application_output(b"late bytes"));
    assert!(matches!(
        slot.connect(request, |_| -> Result<HostedCircuit, Error> {
            panic!("cannot allocate before authenticated END")
        }),
        Err(Error::Unavailable)
    ));
    peer.allow_end();
    until_ready(deadline, || stream.poll_retire());
    assert_eq!(peer.ended_stream(), Some(retired_stream));

    let allocated = core::cell::Cell::new(false);
    assert!(matches!(
        slot.connect(request, |_| {
            allocated.set(true);
            Err::<HostedCircuit, _>(Error::Unavailable)
        }),
        Err(Error::Unavailable)
    ));
    assert!(allocated.get());
}
