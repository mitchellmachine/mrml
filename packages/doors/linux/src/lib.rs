//! Completed process termination values for the x86-64 Linux personality.

#![no_std]
#![forbid(unsafe_code)]

/// A nonzero, normalized x86-64 Linux kernel signal number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignalNumber(u8);

impl SignalNumber {
    /// Accepts signal numbers from 1 through 64.
    pub const fn new(number: u8) -> Option<Self> {
        match number {
            1..=64 => Some(Self(number)),
            _ => None,
        }
    }

    /// Returns the normalized signal number.
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// Wait-facing values supplied by the Linux process lifecycle owner.
///
/// These values describe completed termination. The owner supplies the
/// already classified outcome and authenticates its delivery separately.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinuxTermination {
    /// The eight-bit status observed after a normal exit.
    Exited(u8),
    /// The signal that terminated the process.
    Signaled(SignalNumber),
}
