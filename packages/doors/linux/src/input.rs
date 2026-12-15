//! Bounded input values for the x86-64 Linux personality.

use core::{cell::RefCell, num::NonZeroUsize};

/// The nonnegative signed 64-bit byte count of one successful read.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReadByteCount(i64);

impl ReadByteCount {
    /// The number of bytes copied by the operation.
    pub const fn get(self) -> i64 {
        self.0
    }
}

/// The origin and signed byte displacement for an ordinary seek.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SeekFrom {
    /// Offset from the start of the source.
    Start(i64),
    /// Displacement from the current position.
    Current(i64),
    /// Displacement from the end of the source.
    End(i64),
}

/// Refusal to change a finite input's position.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SeekError {
    /// The caller selected sequential-only input.
    NotSeekable,
    /// The requested position precedes the start of the source.
    NegativePosition,
    /// The requested position exceeds the signed 64-bit offset range.
    PositionOverflow,
}

/// The position visible through an already-admitted finite input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InputPosition {
    /// The input permits sequential reads and exposes no seek offset.
    SequentialOnly,
    /// The input supports seeking.
    Seekable {
        /// The current nonnegative byte offset in the Linux signed 64-bit domain.
        offset: i64,
    },
}

impl InputPosition {
    /// Writes the copied seek offset as eight little-endian bytes for a hosted caller.
    ///
    /// Only the destination prefix changes on success. A sequential-only position,
    /// a negative offset, or a short destination returns `None` without writing.
    pub fn write_seek_offset_le(self, destination: &mut [u8]) -> Option<usize> {
        let Self::Seekable { offset } = self else {
            return None;
        };
        if offset < 0 {
            return None;
        }
        let bytes = offset.to_le_bytes();
        destination.get_mut(..bytes.len())?.copy_from_slice(&bytes);
        Some(bytes.len())
    }
}

/// One cursor over caller-supplied finite input.
pub struct FiniteInput<'a> {
    source: &'a [u8],
    position: i64,
    seekable: bool,
}

impl<'a> FiniteInput<'a> {
    /// Starts sequential-only input at the beginning of the supplied bytes.
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self {
            source: bytes,
            position: 0,
            seekable: false,
        }
    }

    /// Starts at zero on finite bytes the caller has already admitted for seeking.
    pub const fn new_seekable(bytes: &'a [u8]) -> Self {
        Self {
            source: bytes,
            position: 0,
            seekable: true,
        }
    }

    /// Observes the current seek position without advancing the cursor.
    pub const fn position(&self) -> InputPosition {
        if self.seekable {
            InputPosition::Seekable {
                offset: self.position,
            }
        } else {
            InputPosition::SequentialOnly
        }
    }

    /// Copies available bytes into the destination prefix and advances by that count.
    /// An empty destination or a position at or beyond EOF returns zero.
    pub fn read_into(&mut self, destination: &mut [u8]) -> ReadByteCount {
        let unread = self.source.get(self.position as usize..).unwrap_or(&[]);
        let count = copy_prefix(unread, destination);
        // A positive count can advance only as far as the end of this slice.
        self.position += count.get();
        count
    }

    /// Returns the new nonnegative offset in the signed 64-bit Linux domain.
    /// Seeking past EOF changes only the position. Any refusal preserves it.
    pub fn seek(&mut self, from: SeekFrom) -> Result<i64, SeekError> {
        if !self.seekable {
            return Err(SeekError::NotSeekable);
        }
        let (base, displacement) = match from {
            SeekFrom::Start(offset) => (0, offset),
            SeekFrom::Current(offset) => (self.position, offset),
            // A valid x86-64 byte slice occupies at most i64::MAX bytes.
            SeekFrom::End(offset) => (self.source.len() as i64, offset),
        };
        let next = base
            .checked_add(displacement)
            .ok_or(SeekError::PositionOverflow)?;
        if next < 0 {
            return Err(SeekError::NegativePosition);
        }
        self.position = next;
        Ok(next)
    }
}

/// Readiness supplied by the owner of a hosted input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsoleReadAvailability {
    /// A ready read may copy up to this many bytes.
    Ready(NonZeroUsize),
    /// No bytes are available for this attempt.
    WouldBlock,
}

/// Outcome of one request on a caller-owned hosted reader.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsoleRead {
    /// A positive count of bytes copied into the destination prefix.
    Progress(ReadByteCount),
    /// An empty destination did not request input.
    NoRequest,
    /// The caller should retry when input becomes available.
    WouldBlock,
    /// A ready read observed the end of input.
    Eof,
    /// The caller previously closed this reader.
    Closed,
}

/// Outcome of closing a hosted reader.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsoleReadClose {
    Closed,
    AlreadyClosed,
}

/// The local state of a hosted read side, without consulting input or wait.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsoleReadState {
    /// Active, without a `WouldBlock` result on the latest nonempty request.
    Open,
    /// The latest nonempty request returned `WouldBlock`.
    LastReadWouldBlock,
    /// A ready request observed the end of input.
    EofObserved,
    /// The caller explicitly closed this reader.
    Closed,
}

/// A read side borrowing an already admitted, caller-owned input.
pub struct ConsoleReadSession<'input, 'bytes> {
    input: &'input mut FiniteInput<'bytes>,
    state: ConsoleReadState,
}

impl<'input, 'bytes> ConsoleReadSession<'input, 'bytes> {
    pub const fn new(input: &'input mut FiniteInput<'bytes>) -> Self {
        Self {
            input,
            state: ConsoleReadState::Open,
        }
    }

    /// Copies local status without reading or changing the cursor.
    ///
    /// An empty request does not replace the prior nonempty outcome. A past
    /// `WouldBlock` does not predict availability on the next request.
    pub const fn status(&self) -> ConsoleReadState {
        self.state
    }

    /// Copies only the available prefix of a nonempty ready request.
    ///
    /// Closed readers always return `Closed`. Empty requests on other
    /// readers return `NoRequest`. Once a ready read observes EOF,
    /// subsequent nonempty requests return `Eof` regardless of readiness.
    /// Outcomes other than progress leave the destination and cursor intact.
    pub fn read_into(
        &mut self,
        destination: &mut [u8],
        availability: ConsoleReadAvailability,
    ) -> ConsoleRead {
        if matches!(self.state, ConsoleReadState::Closed) {
            return ConsoleRead::Closed;
        }
        if destination.is_empty() {
            return ConsoleRead::NoRequest;
        }
        if matches!(self.state, ConsoleReadState::EofObserved) {
            return ConsoleRead::Eof;
        }
        let ConsoleReadAvailability::Ready(available) = availability else {
            self.state = ConsoleReadState::LastReadWouldBlock;
            return ConsoleRead::WouldBlock;
        };
        let limit = available.get().min(destination.len());
        let count = self.input.read_into(&mut destination[..limit]);
        if count.get() == 0 {
            self.state = ConsoleReadState::EofObserved;
            ConsoleRead::Eof
        } else {
            self.state = ConsoleReadState::Open;
            ConsoleRead::Progress(count)
        }
    }

    /// Closes just this read side and preserves the caller's unread bytes.
    ///
    /// A subsequent close reports `AlreadyClosed`. The input becomes
    /// available to the caller after the session borrow ends. Closing
    /// does not read, seek, or obtain a process wait result.
    pub fn close(&mut self) -> ConsoleReadClose {
        if matches!(self.state, ConsoleReadState::Closed) {
            return ConsoleReadClose::AlreadyClosed;
        }
        self.state = ConsoleReadState::Closed;
        ConsoleReadClose::Closed
    }
}

/// A caller-owned hosted description with one cursor shared by borrowed aliases.
pub struct OpenInputDescription<'a> {
    input: RefCell<FiniteInput<'a>>,
}

impl<'a> OpenInputDescription<'a> {
    /// Takes ownership of an already-admitted input with its current cursor.
    pub const fn new(input: FiniteInput<'a>) -> Self {
        Self {
            input: RefCell::new(input),
        }
    }

    /// Lends access to this description for the duration of the borrow.
    pub const fn alias(&self) -> InputAlias<'_, 'a> {
        InputAlias { description: self }
    }
}

/// A single-threaded hosted alias borrowing its open input description.
pub struct InputAlias<'description, 'a> {
    description: &'description OpenInputDescription<'a>,
}

impl InputAlias<'_, '_> {
    /// Observes the position of this alias's description without advancing it.
    pub fn position(&self) -> InputPosition {
        self.description.input.borrow().position()
    }

    /// Reads and advances the cursor of the borrowed description.
    pub fn read_into(&self, destination: &mut [u8]) -> ReadByteCount {
        self.description.input.borrow_mut().read_into(destination)
    }

    /// Seeks on the borrowed description using its existing seek policy.
    pub fn seek(&self, from: SeekFrom) -> Result<i64, SeekError> {
        self.description.input.borrow_mut().seek(from)
    }
}

/// Reads from an explicit offset in caller-supplied seekable fixture bytes.
///
/// A negative offset returns None before writing. At or past the end of
/// the source, the count is zero. The caller establishes seekability.
pub fn read_at(source: &[u8], offset: i64, destination: &mut [u8]) -> Option<ReadByteCount> {
    let offset = usize::try_from(offset).ok()?;
    let unread = source.get(offset..).unwrap_or(&[]);
    Some(copy_prefix(unread, destination))
}

fn copy_prefix(source: &[u8], destination: &mut [u8]) -> ReadByteCount {
    let count = source.len().min(destination.len());
    destination[..count].copy_from_slice(&source[..count]);
    // A valid x86-64 byte slice occupies at most i64::MAX bytes.
    ReadByteCount(count as i64)
}
