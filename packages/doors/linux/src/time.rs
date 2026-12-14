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
    const FIELD_BYTES: usize = 8;
    /// The width of the x86-64 little-endian value.
    pub const BYTE_LEN: usize = 2 * Self::FIELD_BYTES;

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

    /// Converts a duration whose whole seconds fit in a signed 64-bit field.
    pub const fn from_duration(duration: Duration) -> Option<Self> {
        let seconds = duration.as_secs();
        if seconds > i64::MAX as u64 {
            return None;
        }
        Self::new(seconds as i64, duration.subsec_nanos() as i64)
    }

    /// Converts a nonnegative value to a duration without rounding.
    pub const fn as_duration(&self) -> Option<Duration> {
        if self.seconds < 0 {
            return None;
        }
        Some(Duration::new(self.seconds as u64, self.nanoseconds as u32))
    }

    /// Encodes seconds followed by fractional nanoseconds as signed
    /// eight-byte little-endian fields.
    pub const fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut bytes = [0; Self::BYTE_LEN];
        let (seconds, nanoseconds) = bytes.split_at_mut(Self::FIELD_BYTES);
        seconds.copy_from_slice(&self.seconds.to_le_bytes());
        nanoseconds.copy_from_slice(&self.nanoseconds.to_le_bytes());
        bytes
    }

    /// Decodes two signed little-endian fields and checks normalization.
    pub const fn from_le_bytes(bytes: [u8; Self::BYTE_LEN]) -> Option<Self> {
        let (seconds, nanoseconds) = bytes.split_at(Self::FIELD_BYTES);
        let mut field = [0; Self::FIELD_BYTES];
        field.copy_from_slice(seconds);
        let seconds = i64::from_le_bytes(field);
        field.copy_from_slice(nanoseconds);
        Self::new(seconds, i64::from_le_bytes(field))
    }
}
