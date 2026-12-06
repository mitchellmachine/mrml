//! Bounded updater IPC using the launcher-selected peer and Network lease.
//!
//! Version 1 frames start with a 12-byte header: version, opcode or status,
//! a little-endian u16 byte count, and a little-endian u64 sequence. A selected
//! session accepts sequences from one in order and retains them across calls.
//! Acquire (1) has count zero. Read (2) uses the count as its maximum. Write (3)
//! carries exactly that many bytes. Replies echo the sequence and return Ready
//! (0), Pending (1), Unavailable (2), Refused (3), or Retired (4). Only a
//! successful read appends bytes. A write's count acknowledges its accepted
//! prefix. After Pending, poll with the next sequence. An uncertain reply
//! fences the selection.
//!
//! Bound acquire (4) has count zero and carries only the preselected correlation
//! fields. Bound read, write, and retire (5) prefix their payload with the
//! same correlation. Replies echo it before any read bytes. A pending retire
//! keeps the selection fenced. Ready attests that Network observed drain. The
//! authenticated updater, reply route, and owner's clock stay outside frames.

pub mod driver;
pub mod packet;
pub mod projection;
pub mod startup;

use core::num::NonZeroU64;
use core::task::Poll;
use mrml_network_lease::guest::{
    ACQUIRE_BOUND, BOUND_HEADER_BYTES, Binding, FRAME_BYTES, HEADER_BYTES, RETIRE, Status, VERSION,
    header,
};

use crate::guest_update::{
    Admission, Error, Incarnation, IsolatedDuplex, Lease, MAX_IO_BYTES, Provider,
};

pub struct Receipt {
    pub sender: u64,
    pub bytes: usize,
}

/// The native implementation receives its sender from the kernel trap frame.
/// The reply route is installed by the launcher and remains outside the frame.
pub trait GuestIo {
    fn receive(&mut self, frame: &mut [u8]) -> Option<Receipt>;
    fn reply(&mut self, frame: &[u8]) -> bool;
}

#[derive(Debug, Eq, PartialEq)]
pub enum DispatchError {
    Receive,
    UnexpectedPeer,
    InvalidFrame,
    Expired,
    ReplyUncertain,
}

enum Request<'a> {
    Acquire(Option<Binding>),
    Read(Option<Binding>, usize),
    Write(Option<Binding>, &'a [u8]),
    Retire(Binding),
}

impl<'a> Request<'a> {
    fn decode(frame: &'a [u8]) -> Option<(u64, Self)> {
        let ([version, opcode, low, high, sequence @ ..], bytes) =
            frame.split_first_chunk::<HEADER_BYTES>()?;
        if *version != VERSION {
            return None;
        }
        let size = usize::from(u16::from_le_bytes([*low, *high]));
        let sequence = u64::from_le_bytes(*sequence);
        let request = match (*opcode, size, bytes) {
            (1, 0, []) => Self::Acquire(None),
            (2, 1..=MAX_IO_BYTES, []) => Self::Read(None, size),
            (2, 1..=MAX_IO_BYTES, bytes) => Self::Read(Some(Binding::decode(bytes)?), size),
            (3, 1..=MAX_IO_BYTES, bytes) if bytes.len() == size => Self::Write(None, bytes),
            (3, 1..=MAX_IO_BYTES, bytes) if bytes.len() == Binding::BYTES + size => {
                let (bound, payload) = bytes.split_at(Binding::BYTES);
                Self::Write(Some(Binding::decode(bound)?), payload)
            }
            (ACQUIRE_BOUND, 0, bytes) => Self::Acquire(Some(Binding::decode(bytes)?)),
            (RETIRE, 0, bytes) => Self::Retire(Binding::decode(bytes)?),
            _ => return None,
        };
        (sequence != 0).then_some((sequence, request))
    }

    fn binding(&self) -> Option<Binding> {
        match self {
            Self::Acquire(binding) | Self::Read(binding, _) | Self::Write(binding, _) => *binding,
            Self::Retire(binding) => Some(*binding),
        }
    }
}

type Outcome = Result<Poll<usize>, Error>;

/// One trusted selection. The lease and the request sequence stay in Network.
pub struct Selected<'a, T, D: IsolatedDuplex<T>, C> {
    provider: Provider<'a, T, D, C>,
    admission: Admission<'a>,
    lease: Option<Lease<'a, T>>,
    last_sequence: u64,
    retire_reply_pending: bool,
    binding: Option<Binding>,
}

impl<'a, T: Copy + Ord, D: IsolatedDuplex<T>, C: Fn() -> T> Selected<'a, T, D, C> {
    pub fn new(provider: Provider<'a, T, D, C>, admission: Admission<'a>) -> Self {
        Self {
            provider,
            admission,
            lease: None,
            last_sequence: 0,
            retire_reply_pending: false,
            binding: None,
        }
    }

    /// Attach operation labels supplied by the selected circuit owner. A
    /// request cannot provide this binding or change it after dispatch starts.
    pub fn with_binding(mut self, binding: Binding) -> Result<Self, Error> {
        if self.binding.is_some() || self.last_sequence != 0 {
            return Err(Error::Replay);
        }
        if binding.operation.provider_generation != self.provider.generation() {
            return Err(Error::StaleGeneration);
        }
        if binding.circuit != self.provider.selection().circuit {
            return Err(Error::WrongCircuit);
        }
        self.binding = Some(binding);
        Ok(self)
    }

    pub fn revoke(&mut self) {
        self.provider.revoke();
    }

    /// Called by the Network owner on timer and drain progress, independently of IPC.
    pub fn poll_retirement(&mut self) -> Result<Poll<()>, Error> {
        let _ = self.provider.check_deadline();
        self.provider.poll_drain()
    }
}

trait DispatchSelection {
    fn execute(
        &mut self,
        sender: Incarnation,
        sequence: u64,
        request: Request<'_>,
        output: &mut [u8],
    ) -> Outcome;
    fn retirement_reply_published(&mut self);
    fn check_deadline(&mut self) -> Result<(), Error>;
    fn revoke(&mut self);
}

impl<T: Copy + Ord, D: IsolatedDuplex<T>, C: Fn() -> T> DispatchSelection
    for Selected<'_, T, D, C>
{
    fn execute(
        &mut self,
        sender: Incarnation,
        sequence: u64,
        request: Request<'_>,
        output: &mut [u8],
    ) -> Outcome {
        if sender != self.provider.selection().updater {
            return Err(Error::WrongUpdater);
        }
        if self.binding != request.binding() {
            return Err(Error::StaleGeneration);
        }
        if !matches!(request, Request::Retire(_)) {
            self.provider.check_deadline()?;
        }
        if self.last_sequence.checked_add(1) != Some(sequence) {
            return Err(Error::Replay);
        }
        self.last_sequence = sequence;
        match request {
            Request::Acquire(_) => {
                self.lease = Some(self.provider.issue_selected(&self.admission, sender)?);
                Ok(Poll::Ready(0))
            }
            Request::Read(_, bytes) => self.provider.poll_read(
                self.lease.as_ref().ok_or(Error::MissingAdmission)?,
                sender,
                &mut output[..bytes],
            ),
            Request::Write(_, bytes) => self.provider.poll_write(
                self.lease.as_ref().ok_or(Error::MissingAdmission)?,
                sender,
                bytes,
            ),
            Request::Retire(_) => {
                self.lease.as_ref().ok_or(Error::MissingAdmission)?;
                self.retire_reply_pending = true;
                self.provider.revoke();
                self.provider.poll_drain().map(|state| state.map(|()| 0))
            }
        }
    }

    fn retirement_reply_published(&mut self) {
        self.retire_reply_pending = false;
    }

    fn check_deadline(&mut self) -> Result<(), Error> {
        self.provider.check_deadline()
    }

    fn revoke(&mut self) {
        Selected::revoke(self);
    }
}

pub struct Dispatcher<'a> {
    expected: u64,
    updater: Incarnation,
    selected: Option<&'a mut dyn DispatchSelection>,
}

impl<'a> Dispatcher<'a> {
    /// The kernel supplies the exact local updater task token in the launch ABI.
    pub fn from_launch(expected: u64) -> Option<Self> {
        let generation = NonZeroU64::new(expected >> 32)?;
        // Kernel task slots are zero-based. The provider uses nonzero objects.
        let object = NonZeroU64::new(u64::from(expected as u32) + 1)?;
        Some(Self {
            expected,
            updater: Incarnation { object, generation },
            selected: None,
        })
    }

    /// The adapter lends the previously admitted selection. Payload bytes
    /// can only match its correlation. The updater and deadline stay out of band.
    pub fn with_selection<T: Copy + Ord, D: IsolatedDuplex<T>, C: Fn() -> T>(
        mut self,
        selected: &'a mut Selected<'_, T, D, C>,
    ) -> Self {
        self.selected = Some(selected);
        self
    }

    pub fn serve_once(&mut self, io: &mut impl GuestIo) -> Result<(), DispatchError> {
        let mut input = [0; FRAME_BYTES];
        let received = io.receive(&mut input).ok_or(DispatchError::Receive)?;
        self.serve_delivered(io, received, &input)
    }

    fn serve_delivered(
        &mut self,
        io: &mut impl GuestIo,
        received: Receipt,
        input: &[u8],
    ) -> Result<(), DispatchError> {
        if received.sender != self.expected {
            return Err(DispatchError::UnexpectedPeer);
        }
        let (sequence, request) = input
            .get(..received.bytes)
            .and_then(Request::decode)
            .ok_or(DispatchError::InvalidFrame)?;

        let mut reply = [0; FRAME_BYTES];
        let is_read = matches!(request, Request::Read(_, _));
        let is_retire = matches!(request, Request::Retire(_));
        let payload_start = match request.binding() {
            Some(binding) => {
                reply[HEADER_BYTES..BOUND_HEADER_BYTES].copy_from_slice(&binding.encode());
                BOUND_HEADER_BYTES
            }
            None => HEADER_BYTES,
        };
        let (status, count) = match self.selected.as_mut() {
            None => (Status::Unavailable, 0),
            Some(selected) => {
                let result =
                    selected.execute(self.updater, sequence, request, &mut reply[payload_start..]);
                if !is_retire && result.is_ok() && selected.check_deadline().is_err() {
                    return Err(DispatchError::Expired);
                }
                match result {
                    Ok(Poll::Ready(count)) => (Status::Ready, count),
                    Ok(Poll::Pending) => (Status::Pending, 0),
                    Err(Error::Expired) => return Err(DispatchError::Expired),
                    Err(Error::Revoked | Error::Transport) => (Status::Retired, 0),
                    Err(_) => (Status::Refused, 0),
                }
            }
        };
        let retirement_complete = is_retire && matches!(status, Status::Ready);
        reply[..HEADER_BYTES].copy_from_slice(&header(status as u8, sequence, count as u16));
        let payload = if is_read { count } else { 0 };
        if !io.reply(&reply[..payload_start + payload]) {
            if let Some(selected) = self.selected.as_mut() {
                selected.revoke();
            }
            return Err(DispatchError::ReplyUncertain);
        }
        if retirement_complete {
            if let Some(selected) = self.selected.as_mut() {
                selected.retirement_reply_published();
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
