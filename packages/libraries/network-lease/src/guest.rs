//! Client side of the Network updater IPC. The installed endpoint and the
//! expected sender come from trusted launch, while binding bytes only correlate
//! an already selected lease. There is no discovery or alternate transport.

use crate::{StreamOperation, UpdateStreamLease};
use core::num::NonZeroU64;
use core::task::Poll;

pub const VERSION: u8 = 1;
pub const HEADER_BYTES: usize = 12;
pub const MAX_IO_BYTES: usize = 1024;
pub const BOUND_HEADER_BYTES: usize = HEADER_BYTES + Binding::BYTES;
pub const FRAME_BYTES: usize = BOUND_HEADER_BYTES + MAX_IO_BYTES;
#[repr(u8)]
pub enum Status {
    Ready = 0,
    Pending = 1,
    Unavailable = 2,
    Refused = 3,
    Retired = 4,
}

pub const ACQUIRE_BOUND: u8 = 4;
pub const RETIRE: u8 = 5;

/// Correlation for the transport selected by the trusted control plane.
/// The owner keeps its deadline in its own monotonic clock domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    pub operation: StreamOperation,
    pub circuit: NonZeroU64,
}

impl Binding {
    pub const BYTES: usize = 40;

    pub fn encode(self) -> [u8; Self::BYTES] {
        let values = [
            self.operation.provider_generation.get(),
            self.operation.stream.get(),
            self.operation.operation.get(),
            self.operation.scratch.get(),
            self.circuit.get(),
        ];
        let mut bytes = [0; Self::BYTES];
        for (dest, value) in bytes.chunks_exact_mut(8).zip(values) {
            dest.copy_from_slice(&value.to_le_bytes());
        }
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let exact: &[u8; Self::BYTES] = bytes.try_into().ok()?;
        let &[generation, stream, operation, scratch, circuit] = exact.as_chunks::<8>().0 else {
            return None;
        };
        Some(Self {
            operation: StreamOperation {
                provider_generation: NonZeroU64::new(u64::from_le_bytes(generation))?,
                stream: NonZeroU64::new(u64::from_le_bytes(stream))?,
                operation: NonZeroU64::new(u64::from_le_bytes(operation))?,
                scratch: NonZeroU64::new(u64::from_le_bytes(scratch))?,
            },
            circuit: NonZeroU64::new(u64::from_le_bytes(circuit))?,
        })
    }
}

pub fn header(opcode: u8, sequence: u64, count: u16) -> [u8; HEADER_BYTES] {
    let mut frame = [0; HEADER_BYTES];
    frame[..2].copy_from_slice(&[VERSION, opcode]);
    frame[2..4].copy_from_slice(&count.to_le_bytes());
    frame[4..].copy_from_slice(&sequence.to_le_bytes());
    frame
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Peer(u64);

impl Peer {
    /// A task token identifies a peer. The installed route authenticates it.
    pub fn from_task_token(token: u64) -> Option<Self> {
        (token >> 32 != 0).then_some(Self(token))
    }

    pub fn task_token(self) -> u64 {
        self.0
    }
}

pub struct Delivery {
    pub sender: Peer,
    pub bytes: usize,
}

/// Implemented by the trusted launcher-supplied IPC adapter. It sends only
/// through the installed endpoint and reports a kernel-authenticated sender.
/// Each exchange is one bounded step. The Network owner alone interprets the
/// original deadline. An absent or uncertain reply closes the data path.
pub trait InstalledLink {
    fn exchange(&mut self, peer: Peer, request: &[u8], reply: &mut [u8]) -> Option<Delivery>;

    /// Notify owner-side custody when the client leaves without drain
    /// acknowledgment. This cannot acknowledge drain or release the selection.
    fn abandon(&mut self);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Unavailable,
    Refused,
    Retired,
    InvalidLength,
    UnexpectedPeer,
    Uncertain,
}

#[derive(Clone, Copy, PartialEq)]
enum State {
    Active,
    Retiring,
    Drained,
    Lost,
}

pub struct GuestStream<L: InstalledLink> {
    link: L,
    peer: Peer,
    binding: Binding,
    sequence: u64,
    state: State,
}

/// The trusted consumer supplies its installed route and expected binding.
/// Only an authenticated Ready reply to the exact bound acquire issues a lease.
pub fn acquire<L: InstalledLink, B>(
    link: L,
    peer: Peer,
    expected: Binding,
    binding: B,
) -> Result<UpdateStreamLease<GuestStream<L>, B>, Error> {
    let mut stream = GuestStream {
        link,
        peer,
        binding: expected,
        sequence: 0,
        state: State::Active,
    };
    let mut reply = [0; FRAME_BYTES];
    match stream.transfer(ACQUIRE_BOUND, 0, &[], &mut reply)? {
        Poll::Ready(0) => Ok(UpdateStreamLease {
            operation: expected.operation,
            stream,
            binding,
        }),
        _ => Err(Error::Uncertain),
    }
}

impl<L: InstalledLink, B> UpdateStreamLease<GuestStream<L>, B> {
    pub fn with_guest_stream<T>(&mut self, operation: impl FnOnce(&mut GuestStream<L>) -> T) -> T {
        operation(&mut self.stream)
    }
}

impl<L: InstalledLink> GuestStream<L> {
    /// The exact wire binding authenticated when acquiring this stream.
    pub fn binding(&self) -> Binding {
        self.binding
    }

    /// Stop local reads and writes. The owner still has to acknowledge drain.
    pub fn fence(&mut self) {
        if self.state == State::Active {
            self.state = State::Retiring;
        }
    }

    pub fn poll_read(&mut self, output: &mut [u8]) -> Result<Poll<usize>, Error> {
        let count = io_count(output.len())?;
        let mut reply = [0; FRAME_BYTES];
        let result = self.transfer(2, count, &[], &mut reply)?;
        if let Poll::Ready(bytes) = result {
            output[..bytes].copy_from_slice(&reply[BOUND_HEADER_BYTES..BOUND_HEADER_BYTES + bytes]);
        }
        Ok(result)
    }

    pub fn poll_write(&mut self, input: &[u8]) -> Result<Poll<usize>, Error> {
        let count = io_count(input.len())?;
        self.transfer(3, count, input, &mut [0; FRAME_BYTES])
    }

    /// Immediately fence normal client I/O. Ready reflects a delivered owner
    /// drain acknowledgment. Retirement remains pollable after expiry.
    pub fn poll_retire(&mut self) -> Result<Poll<()>, Error> {
        match self.state {
            State::Drained => return Ok(Poll::Ready(())),
            State::Lost => return Err(Error::Uncertain),
            State::Active | State::Retiring => self.fence(),
        }
        let result = self.exchange(RETIRE, 0, &[], &mut [0; FRAME_BYTES])?;
        if result.is_ready() {
            self.state = State::Drained;
        }
        Ok(result.map(|_| ()))
    }

    fn transfer(
        &mut self,
        opcode: u8,
        count: u16,
        input: &[u8],
        reply: &mut [u8; FRAME_BYTES],
    ) -> Result<Poll<usize>, Error> {
        if self.state != State::Active {
            return Err(Error::Retired);
        }
        let result = self.exchange(opcode, count, input, reply);
        if result.is_err() && self.state != State::Lost {
            self.state = State::Retiring;
        }
        result
    }

    fn exchange(
        &mut self,
        opcode: u8,
        count: u16,
        input: &[u8],
        reply: &mut [u8; FRAME_BYTES],
    ) -> Result<Poll<usize>, Error> {
        let Some(sequence) = self.sequence.checked_add(1) else {
            self.state = State::Lost;
            return Err(Error::Uncertain);
        };
        self.sequence = sequence;
        let mut request = [0; FRAME_BYTES];
        request[..HEADER_BYTES].copy_from_slice(&header(opcode, sequence, count));
        request[HEADER_BYTES..BOUND_HEADER_BYTES].copy_from_slice(&self.binding.encode());
        request[BOUND_HEADER_BYTES..BOUND_HEADER_BYTES + input.len()].copy_from_slice(input);
        let sent = &request[..BOUND_HEADER_BYTES + input.len()];
        let Some(received) = self.link.exchange(self.peer, sent, reply) else {
            self.state = State::Lost;
            return Err(Error::Uncertain);
        };
        if received.sender != self.peer {
            self.state = State::Lost;
            return Err(Error::UnexpectedPeer);
        }
        let Some(result) = reply
            .get(..received.bytes)
            .and_then(|frame| decode_reply(opcode, count, sequence, self.binding, frame))
        else {
            self.state = State::Lost;
            return Err(Error::Uncertain);
        };
        result
    }
}

impl<L: InstalledLink> Drop for GuestStream<L> {
    fn drop(&mut self) {
        if self.state != State::Drained {
            self.link.abandon();
        }
    }
}

fn io_count(count: usize) -> Result<u16, Error> {
    (1..=MAX_IO_BYTES)
        .contains(&count)
        .then_some(count as u16)
        .ok_or(Error::InvalidLength)
}

fn decode_reply(
    opcode: u8,
    asked: u16,
    sequence: u64,
    binding: Binding,
    frame: &[u8],
) -> Option<Result<Poll<usize>, Error>> {
    let ([version, status, low, high, echoed @ ..], payload) =
        frame.split_first_chunk::<HEADER_BYTES>()?;
    if *version != VERSION || u64::from_le_bytes(*echoed) != sequence {
        return None;
    }
    let (echoed_binding, payload) = payload.split_first_chunk::<{ Binding::BYTES }>()?;
    if Binding::decode(echoed_binding) != Some(binding) {
        return None;
    }
    let count = u16::from_le_bytes([*low, *high]);
    if *status == Status::Ready as u8 {
        let expected_payload = if opcode == 2 { usize::from(count) } else { 0 };
        return (count <= asked && payload.len() == expected_payload)
            .then_some(Ok(Poll::Ready(usize::from(count))));
    }
    if count != 0 || !payload.is_empty() {
        return None;
    }
    match *status {
        n if n == Status::Pending as u8 => Some(Ok(Poll::Pending)),
        n if n == Status::Unavailable as u8 => Some(Err(Error::Unavailable)),
        n if n == Status::Refused as u8 => Some(Err(Error::Refused)),
        n if n == Status::Retired as u8 => Some(Err(Error::Retired)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    struct ScriptedLink<'a> {
        binding: Binding,
        acknowledged_scratch: NonZeroU64,
        trailing_retirement_byte: bool,
        exchanges: u64,
        abandoned: &'a Cell<bool>,
    }

    impl InstalledLink for ScriptedLink<'_> {
        fn exchange(&mut self, peer: Peer, request: &[u8], reply: &mut [u8]) -> Option<Delivery> {
            self.exchanges += 1;
            let (opcode, asked, status) = match self.exchanges {
                1 => (ACQUIRE_BOUND, 0, Status::Ready),
                2 => (2, 1, Status::Pending),
                3 => (RETIRE, 0, Status::Pending),
                4 => (RETIRE, 0, Status::Ready),
                _ => panic!("fenced stream sent another request"),
            };
            assert_eq!(request.len(), BOUND_HEADER_BYTES);
            assert_eq!(&request[..HEADER_BYTES], &header(opcode, self.exchanges, asked));
            assert_eq!(&request[HEADER_BYTES..], &self.binding.encode());

            let mut acknowledged = self.binding;
            if self.exchanges == 4 {
                acknowledged.operation.scratch = self.acknowledged_scratch;
            }
            reply[..HEADER_BYTES].copy_from_slice(&header(status as u8, self.exchanges, 0));
            reply[HEADER_BYTES..BOUND_HEADER_BYTES].copy_from_slice(&acknowledged.encode());
            let mut bytes = BOUND_HEADER_BYTES;
            if self.exchanges == 4 && self.trailing_retirement_byte {
                reply[bytes] = 0x5a;
                bytes += 1;
            }
            Some(Delivery { sender: peer, bytes })
        }

        fn abandon(&mut self) {
            assert!(!self.abandoned.replace(true));
        }
    }

    #[test]
    fn retirement_requires_exact_scratch_and_empty_payload() {
        let id = NonZeroU64::MIN;
        let binding = Binding {
            operation: StreamOperation {
                provider_generation: id,
                stream: id,
                operation: id,
                scratch: id,
            },
            circuit: id,
        };
        let peer = Peer::from_task_token(8 << 32).unwrap();
        for (acknowledged_scratch, trailing_retirement_byte, retirement, abandoned) in [
            (id, false, Ok(Poll::Ready(())), false),
            (NonZeroU64::new(2).unwrap(), false, Err(Error::Uncertain), true),
            (id, true, Err(Error::Uncertain), true),
        ] {
            let abandoned_notice = Cell::new(false);
            let link = ScriptedLink {
                binding,
                acknowledged_scratch,
                trailing_retirement_byte,
                exchanges: 0,
                abandoned: &abandoned_notice,
            };
            let mut lease = acquire(link, peer, binding, ()).unwrap();
            let mut output = [0xa5];
            lease.with_guest_stream(|stream| {
                assert_eq!(stream.poll_read(&mut output), Ok(Poll::Pending));
                assert_eq!(stream.poll_retire(), Ok(Poll::Pending));
                assert_eq!(stream.poll_read(&mut output), Err(Error::Retired));
                assert_eq!(stream.poll_write(&[17]), Err(Error::Retired));
                assert_eq!(stream.poll_retire(), retirement);
                assert_eq!(stream.poll_retire(), retirement);
            });
            assert_eq!(output, [0xa5]);
            drop(lease);
            assert_eq!(abandoned_notice.get(), abandoned);
        }
    }
}
