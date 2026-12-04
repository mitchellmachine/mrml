//! Linux receive custody exercised only by the hosted Network tests.
use super::Operation;
use mrml_linux::cancellable_receive::{Cancel, Receive, ReceiveError, Retired, SCRATCH_BYTES};
use mrml_linux::{NativeTcpStream, monotonic_nanos};
use std::io;
use std::num::NonZeroU64;
use std::thread::{self, JoinHandle};

#[derive(Clone)]
struct Identity {
    circuit: NonZeroU64,
    operation: Operation,
}

impl PartialEq for Identity {
    fn eq(&self, other: &Self) -> bool {
        self.circuit == other.circuit && self.operation.matches(&other.operation)
    }
}

impl Eq for Identity {}

// The fixture supplies this value inside Network. There is no route, dial
// operation, or public constructor. The socket must have one exclusive owner,
// including no fork-only aliases of the cancellation descriptors.
struct AdmittedSocket {
    socket: NativeTcpStream,
    identity: Identity,
    deadline_nanos: u64,
}

#[derive(Debug, Eq, PartialEq)]
enum ReadFailure {
    Receive(ReceiveError),
    Worker,
}

struct ReadOwner<'buffer> {
    identity: Identity,
    deadline_nanos: u64,
    buffer: &'buffer mut [u8; SCRATCH_BYTES],
    cancel: Option<Cancel>,
    worker: Option<JoinHandle<Retired<Identity>>>,
}

impl<'buffer> ReadOwner<'buffer> {
    fn start(
        admitted: AdmittedSocket,
        buffer: &'buffer mut [u8; SCRATCH_BYTES],
    ) -> io::Result<Self> {
        let AdmittedSocket {
            socket,
            identity,
            deadline_nanos,
        } = admitted;
        let (receive, cancel) = Receive::new(socket, identity.clone(), deadline_nanos)
            .map_err(|error| io::Error::other(format!("receive setup: {error:?}")))?;
        let worker = thread::Builder::new().spawn(move || receive.run())?;
        Ok(Self {
            identity,
            deadline_nanos,
            buffer,
            cancel: Some(cancel),
            worker: Some(worker),
        })
    }

    fn cancel(&mut self, identity: &Identity) -> bool {
        if self.worker.is_none() || self.identity != *identity {
            return false;
        }
        if let Some(cancel) = self.cancel.take() {
            cancel.cancel();
        }
        true
    }

    // Only the owner can publish, after joining the exact operation. The
    // worker receives into its own scratch and never accesses the caller buffer.
    fn finish(&mut self, identity: &Identity) -> Option<Result<usize, ReadFailure>> {
        if self.identity != *identity {
            return None;
        }
        let retired = self.worker.take()?.join();
        let cancelled = self.cancel.take().is_none();
        Some((|| {
            let (result, scratch) = retired
                .ok()
                .and_then(|completion| completion.into_result(identity))
                .ok_or(ReadFailure::Worker)?;
            let count = result.map_err(ReadFailure::Receive)?;
            if cancelled {
                return Err(ReadFailure::Receive(ReceiveError::Cancelled));
            }
            let now = monotonic_nanos();
            if now == 0 {
                return Err(ReadFailure::Receive(ReceiveError::Clock));
            }
            if now >= self.deadline_nanos {
                return Err(ReadFailure::Receive(ReceiveError::Expired));
            }
            self.buffer[..count].copy_from_slice(&scratch[..count]);
            Ok(count)
        })())
    }
}

impl Drop for ReadOwner<'_> {
    fn drop(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            cancel.cancel();
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Binding;
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener, TcpStream};
    use std::sync::Arc;
    use std::time::Duration;

    fn id(value: u64) -> NonZeroU64 {
        NonZeroU64::new(value).unwrap()
    }

    fn admitted() -> (AdmittedSocket, TcpStream) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let socket =
            NativeTcpStream::connect([127, 0, 0, 1], listener.local_addr().unwrap().port())
                .unwrap();
        let (peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let identity = Identity {
            circuit: id(7),
            operation: Operation {
                endpoint: Arc::new(Binding {
                    provider_generation: id(11),
                    consumer_instance: id(13),
                }),
                attempt: id(17),
                stream: id(19),
                buffer: id(23),
            },
        };
        let deadline_nanos = monotonic_nanos() + 5_000_000_000;
        (
            AdmittedSocket {
                socket,
                identity,
                deadline_nanos,
            },
            peer,
        )
    }

    #[test]
    fn linux_owner_releases_exact_bytes_only_for_matching_retired_operation() {
        let (admitted, mut peer) = admitted();
        let identity = admitted.identity.clone();
        let mut buffer = [0x55; SCRATCH_BYTES];
        {
            let mut owner = ReadOwner::start(admitted, &mut buffer).unwrap();
            let mut other = identity.clone();
            other.circuit = id(29);
            assert!(!owner.cancel(&other));
            assert!(owner.finish(&other).is_none());
            other = identity.clone();
            other.operation.stream = id(29);
            assert!(owner.finish(&other).is_none());
            other = identity.clone();
            other.operation.attempt = id(29);
            assert!(owner.finish(&other).is_none());
            other = identity.clone();
            other.operation.endpoint = Arc::new(identity.operation.binding());
            assert!(owner.finish(&other).is_none());

            peer.write_all(b"x").unwrap();
            assert_eq!(owner.finish(&identity), Some(Ok(1)));
            assert!(owner.finish(&identity).is_none());
            assert!(!owner.cancel(&identity));
            assert_eq!(peer.read(&mut [0]).unwrap(), 0);
        }
        assert_eq!(buffer[0], b'x');
        assert!(buffer[1..].iter().all(|&byte| byte == 0x55));
    }

    #[test]
    fn linux_owner_cancellation_and_drop_drain_without_publishing() {
        for (data_before_cancel, abandon) in [(false, false), (true, false), (false, true)] {
            let (admitted, mut peer) = admitted();
            let identity = admitted.identity.clone();
            let mut buffer = [0x55; SCRATCH_BYTES];
            let mut owner = ReadOwner::start(admitted, &mut buffer).unwrap();
            if data_before_cancel {
                peer.write_all(b"x").unwrap();
                // Peer EOF observes descriptor retirement before owner cancellation.
                assert_eq!(peer.read(&mut [0]).unwrap(), 0);
            }
            if !abandon {
                assert!(owner.cancel(&identity));
                assert_eq!(
                    owner.finish(&identity),
                    Some(Err(ReadFailure::Receive(ReceiveError::Cancelled))),
                );
            }
            drop(owner);
            assert_eq!(peer.read(&mut [0]).unwrap(), 0);
            assert_eq!(buffer, [0x55; SCRATCH_BYTES]);
        }
    }
}
