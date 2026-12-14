//! Supplied x86-64 Linux timespec values.

use core::time::Duration;

/// Normalized seconds and fractional nanoseconds as a Rust value.
/// The caller owns the time domain and interpretation of the value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Timespec {
    seconds: i64,
    nanoseconds: i64,
}

impl Timespec {
    /// Accepts signed seconds and a fractional field from 0 to 999,999,999.
    pub const fn new(seconds: i64, nanoseconds: i64) -> Option<Self> {
        if nanoseconds < 0 || nanoseconds >= 1_000_000_000 {
            return None;
        }
        Some(Self {
            seconds,
            nanoseconds,
        })
    }

    /// Returns the supplied pair in seconds and fractional nanoseconds.
    pub const fn parts(&self) -> (i64, i64) {
        (self.seconds, self.nanoseconds)
    }

    /// Converts a nonnegative value to a duration without rounding.
    pub const fn as_duration(&self) -> Option<Duration> {
        if self.seconds < 0 {
            return None;
        }
        Some(Duration::new(self.seconds as u64, self.nanoseconds as u32))
    }
}
