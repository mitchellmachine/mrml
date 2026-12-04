//! Hosted qualification for synchronous nonblocking syscalls on one owned
//! socket. Readiness registration and native circuit admission are separate.
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::num::NonZeroU64;
use std::task::Poll;
use std::time::Instant;

#[derive(Debug, Eq, PartialEq)]
struct Identity {
    circuit: NonZeroU64,
    stream: NonZeroU64,
    operation: NonZeroU64,
}

struct Operation {
    socket: TcpStream,
    identity: Identity,
    deadline: Instant,
}

impl Operation {
    fn new(socket: TcpStream, identity: Identity, deadline: Instant) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        Ok(Self { socket, identity, deadline })
    }

    fn poll_read(&mut self, out: &mut [u8]) -> Poll<io::Result<usize>> {
        if Instant::now() >= self.deadline {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        let result = self.socket.read(out);
        if Instant::now() >= self.deadline {
            if let Ok(count) = result {
                out[..count].fill(0);
            }
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        classify(result)
    }

    fn poll_write(&mut self, input: &[u8]) -> Poll<io::Result<usize>> {
        if Instant::now() >= self.deadline {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        let result = self.socket.write(input);
        if Instant::now() >= self.deadline {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        classify(result)
    }

    // A poll borrows the operation exclusively and borrows its buffer only
    // for the duration of a synchronous syscall. Dropping the sole socket
    // after the poll returns leaves no outstanding local buffer reference.
    fn retire(self) -> Identity {
        drop(self.socket);
        self.identity
    }
}

fn classify(result: io::Result<usize>) -> Poll<io::Result<usize>> {
    match result {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
        result => Poll::Ready(result),
    }
}

#[test]
fn owned_nonblocking_pair_reports_progress_and_retires_after_a_pending_read() {
    use std::net::{Ipv4Addr, TcpListener};
    use std::time::Duration;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let circuit = NonZeroU64::new(17).unwrap();
    let stream = NonZeroU64::new(3).unwrap();
    let operation = NonZeroU64::new(41).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut owner = Operation::new(socket, Identity { circuit, stream, operation }, deadline).unwrap();
    let mut scratch = [91; 8];
    assert!(owner.poll_read(&mut scratch).is_pending());
    assert_eq!(scratch, [91; 8]);
    assert!(matches!(owner.poll_write(b"q"), Poll::Ready(Ok(1))));
    let mut peer_bytes = [0; 1];
    peer.read_exact(&mut peer_bytes).unwrap();
    assert_eq!(&peer_bytes, b"q");
    peer.write_all(b"abc").unwrap();

    let mut received = 0;
    while received < 3 {
        match owner.poll_read(&mut scratch[received..]) {
            Poll::Ready(Ok(count)) => {
                assert!(count > 0);
                received += count;
            }
            Poll::Pending => std::thread::yield_now(),
            Poll::Ready(Err(error)) => panic!("read failed: {error}"),
        }
    }
    assert_eq!(&scratch, b"abc[[[[[");
    assert_eq!(owner.deadline, deadline);
    assert!(owner.poll_read(&mut scratch).is_pending());
    assert_eq!(owner.retire(), Identity { circuit, stream, operation });
    assert_eq!(peer.read(&mut peer_bytes).unwrap(), 0);
}

#[test]
fn expired_operation_refuses_to_transfer_in_either_direction() {
    use std::net::{Ipv4Addr, TcpListener};

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    let id = NonZeroU64::MIN;
    let mut owner = Operation::new(
        socket, Identity { circuit: id, stream: id, operation: id }, Instant::now(),
    ).unwrap();
    let mut scratch = [91; 1];
    for progress in [owner.poll_read(&mut scratch), owner.poll_write(b"q")] {
        assert!(matches!(progress, Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::TimedOut));
    }
    assert_eq!(scratch, [91]);
    assert_eq!(owner.retire(), Identity { circuit: id, stream: id, operation: id });
    peer.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
    assert_eq!(peer.read(&mut scratch).unwrap(), 0);
}

/// One privately owned socket and scratch buffer per worker. Data progresses
/// on a timer; cancellation wakes the wait through this worker's own channel.
struct TimedRead {
    cancel: std::sync::mpsc::Sender<()>,
    worker: std::thread::JoinHandle<ReadCompletion>,
}

struct ReadCompletion {
    identity: Identity,
    result: io::Result<usize>,
    scratch: [u8; 64],
    polls: usize,
    waits: usize,
}

const READ_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(10);

impl TimedRead {
    fn start(mut operation: Operation) -> io::Result<Self> {
        use std::sync::mpsc::{self, RecvTimeoutError, TryRecvError};
        let (cancel, wake) = mpsc::channel();
        let worker = std::thread::Builder::new().spawn(move || {
            let mut scratch = [0; 64];
            let mut polls = 0;
            let mut waits = 0;
            let result = loop {
                if wake.try_recv() != Err(TryRecvError::Empty) {
                    break Err(io::ErrorKind::Interrupted.into());
                }
                polls += 1;
                if let Poll::Ready(result) = operation.poll_read(&mut scratch) {
                    break result;
                }

                let remaining = operation.deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break Err(io::ErrorKind::TimedOut.into());
                }
                waits += 1;
                match wake.recv_timeout(remaining.min(READ_POLL_INTERVAL)) {
                    Err(RecvTimeoutError::Timeout) => {}
                    _ => break Err(io::ErrorKind::Interrupted.into()),
                }
            };
            if result.is_err() {
                scratch.fill(0);
            }
            let identity = operation.retire();
            ReadCompletion { identity, result, scratch, polls, waits }
        })?;
        Ok(Self { cancel, worker })
    }

    fn finish(self) -> std::thread::Result<ReadCompletion> {
        // Retain the sender while joining. Disconnection requests cancellation.
        self.worker.join()
    }

    fn cancel_and_join(self) -> std::thread::Result<ReadCompletion> {
        let _ = self.cancel.send(());
        let mut completed = self.worker.join()?;
        // Cancellation discards completion even when the read won the race.
        completed.scratch.fill(0);
        completed.result = Err(io::ErrorKind::Interrupted.into());
        Ok(completed)
    }
}

#[test]
fn timer_driver_reads_delayed_bytes_and_measures_idle_and_cancel() {
    use std::net::{Ipv4Addr, TcpListener};
    use std::time::Duration;

    fn pair(sequence: u64, budget: Duration) -> (TimedRead, TcpStream) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let id = NonZeroU64::new(sequence).unwrap();
        let operation = Operation::new(
            socket, Identity { circuit: id, stream: id, operation: id }, Instant::now() + budget,
        ).unwrap();
        (TimedRead::start(operation).unwrap(), peer)
    }

    let idle_time = Duration::from_millis(200);
    let start = Instant::now();
    let (idle, mut peer) = pair(1, idle_time);
    let completed = idle.finish().unwrap();
    let elapsed = start.elapsed();
    assert_eq!(completed.result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert!(elapsed >= idle_time);
    assert!(completed.polls <= 22);
    assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    eprintln!("hosted idle: {:?}, {} polls, {} waits", elapsed, completed.polls, completed.waits);

    let (delayed, mut peer) = pair(2, Duration::from_secs(5));
    std::thread::sleep(Duration::from_millis(35));
    peer.write_all(b"x").unwrap();
    let completed = delayed.finish().unwrap();
    assert_eq!(completed.result.unwrap(), 1);
    assert_eq!(completed.scratch[0], b'x');

    let (waiting, mut peer) = pair(3, Duration::from_secs(5));
    std::thread::sleep(Duration::from_millis(35));
    let start = Instant::now();
    let completed = waiting.cancel_and_join().unwrap();
    let elapsed = start.elapsed();
    assert_eq!(completed.identity.operation.get(), 3);
    assert_eq!(completed.result.unwrap_err().kind(), io::ErrorKind::Interrupted);
    assert_eq!(completed.scratch, [0; 64]);
    assert!(completed.waits > 0);
    assert!(elapsed < Duration::from_secs(1));
    assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    eprintln!("hosted cancel and join: {:?}, {} polls, {} waits", elapsed, completed.polls, completed.waits);
}
