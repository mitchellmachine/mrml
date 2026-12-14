//! Supplied x86-64 Linux time values.

use core::time::Duration;

const FIELD_BYTES: usize = 8;
const VALUE_BYTES: usize = 2 * FIELD_BYTES;

/// Normalized seconds and fractional nanoseconds as a Rust value.
/// The caller owns the time domain and interpretation of the value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Timespec {
    seconds: i64,
    nanoseconds: i64,
}

impl Timespec {
    /// The width of the x86-64 little-endian value.
    pub const BYTE_LEN: usize = VALUE_BYTES;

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
        encode_fields(self.seconds, self.nanoseconds)
    }

    /// Decodes two signed little-endian fields and checks normalization.
    pub const fn from_le_bytes(bytes: [u8; Self::BYTE_LEN]) -> Option<Self> {
        let (seconds, nanoseconds) = decode_fields(bytes);
        Self::new(seconds, nanoseconds)
    }
}

/// Normalized x86-64 Linux seconds and fractional microseconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Timeval {
    seconds: i64,
    microseconds: i64,
}

impl Timeval {
    const MICROS_PER_SECOND: i64 = 1_000_000;
    const NANOS_PER_MICRO: i64 = 1_000;

    /// The width of the x86-64 little-endian value.
    pub const BYTE_LEN: usize = VALUE_BYTES;

    /// Normalizes the fraction to 0 through 999,999 microseconds.
    /// Returns `None` if the adjusted whole seconds exceed the signed field.
    pub const fn new(seconds: i64, microseconds: i64) -> Option<Self> {
        let carry = microseconds.div_euclid(Self::MICROS_PER_SECOND);
        let Some(seconds) = seconds.checked_add(carry) else {
            return None;
        };
        Some(Self {
            seconds,
            microseconds: microseconds.rem_euclid(Self::MICROS_PER_SECOND),
        })
    }

    /// Returns the normalized seconds and fractional microseconds.
    pub const fn parts(&self) -> (i64, i64) {
        (self.seconds, self.microseconds)
    }

    /// Converts exactly to seconds and fractional nanoseconds.
    pub const fn as_timespec(&self) -> Timespec {
        Timespec {
            seconds: self.seconds,
            nanoseconds: self.microseconds * Self::NANOS_PER_MICRO,
        }
    }

    /// Converts a timespec only when its fraction is an exact microsecond count.
    pub const fn from_timespec(value: Timespec) -> Option<Self> {
        let (seconds, nanoseconds) = value.parts();
        if nanoseconds % Self::NANOS_PER_MICRO != 0 {
            return None;
        }
        Self::new(seconds, nanoseconds / Self::NANOS_PER_MICRO)
    }

    /// Encodes signed seconds then fractional microseconds in little-endian order.
    pub const fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        encode_fields(self.seconds, self.microseconds)
    }

    /// Decodes the value only if its fractional field is normalized.
    pub const fn from_le_bytes(bytes: [u8; Self::BYTE_LEN]) -> Option<Self> {
        let (seconds, microseconds) = decode_fields(bytes);
        if microseconds < 0 || microseconds >= Self::MICROS_PER_SECOND {
            return None;
        }
        Some(Self {
            seconds,
            microseconds,
        })
    }
}

const fn encode_fields(seconds: i64, fraction: i64) -> [u8; VALUE_BYTES] {
    let mut bytes = [0; VALUE_BYTES];
    let (whole, fractional) = bytes.split_at_mut(FIELD_BYTES);
    whole.copy_from_slice(&seconds.to_le_bytes());
    fractional.copy_from_slice(&fraction.to_le_bytes());
    bytes
}

const fn decode_fields(bytes: [u8; VALUE_BYTES]) -> (i64, i64) {
    let (whole, fractional) = bytes.split_at(FIELD_BYTES);
    let mut field = [0; FIELD_BYTES];
    field.copy_from_slice(whole);
    let seconds = i64::from_le_bytes(field);
    field.copy_from_slice(fractional);
    (seconds, i64::from_le_bytes(field))
}
