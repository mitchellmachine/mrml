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

/// One sequential cursor over caller-supplied finite input.
pub struct FiniteInput<'a> {
    unread: &'a [u8],
}

impl<'a> FiniteInput<'a> {
    /// Starts at the beginning of the supplied bytes.
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { unread: bytes }
    }

    /// Copies available bytes into the destination prefix and consumes them.
    /// An empty destination or exhausted input returns zero.
    pub fn read_into(&mut self, destination: &mut [u8]) -> ReadByteCount {
        let count = self.unread.len().min(destination.len());
        let (bytes, unread) = self.unread.split_at(count);
        destination[..count].copy_from_slice(bytes);
        self.unread = unread;
        // A valid x86-64 byte slice occupies at most i64::MAX bytes.
        ReadByteCount(count as i64)
    }
}
