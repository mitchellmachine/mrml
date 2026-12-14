//! Descriptor and write-result values for the x86-64 Linux personality.

/// A nonnegative descriptor number in the signed 32-bit C int domain.
/// A number alone does not identify an open descriptor or grant access.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DescriptorNumber(i32);

impl DescriptorNumber {
    /// The conventional descriptor number for standard output.
    pub const STDOUT: Self = Self(1);

    /// Accepts a nonnegative descriptor number without looking it up.
    pub const fn new(number: i32) -> Option<Self> {
        if number < 0 {
            return None;
        }
        Some(Self(number))
    }

    /// Returns the signed 32-bit number unchanged.
    pub const fn get(self) -> i32 {
        self.0
    }
}

/// A successful write's nonnegative byte count in the x86-64 Linux ssize_t domain.
/// The output owner supplies this count and checks it against the request.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WriteByteCount(i64);

impl WriteByteCount {
    /// Accepts a nonnegative count from an already classified outcome.
    pub const fn new(count: i64) -> Option<Self> {
        if count < 0 {
            return None;
        }
        Some(Self(count))
    }

    /// Returns the number of bytes for this write.
    pub const fn get(self) -> i64 {
        self.0
    }
}
