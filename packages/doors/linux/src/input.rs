//! Bounded input values for the x86-64 Linux personality.

use core::cell::RefCell;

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
