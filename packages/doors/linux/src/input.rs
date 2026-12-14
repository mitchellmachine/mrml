//! Bounded input values for the x86-64 Linux personality.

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
