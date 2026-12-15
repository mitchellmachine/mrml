//! Value contracts for the x86-64 Linux personality.

#![no_std]
#![forbid(unsafe_code)]

pub mod auxiliary;
pub mod console;
pub mod descriptor;
pub mod dirent;
pub mod directory;
pub mod input;
pub mod startup;
pub mod time;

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

/// The ordinary child status reported by an x86-64 Linux wait operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinuxWaitStatus {
    /// The child has finished.
    Terminated(LinuxTermination),
    /// The child stopped after receiving this signal.
    Stopped(SignalNumber),
    /// The stopped child resumed.
    Continued,
}

impl LinuxWaitStatus {
    /// Decodes the status word written for a reported child.
    ///
    /// The caller supplies an ordinary wait status, separate from the wait
    /// call's return value and any `waitid` information. Encodings outside
    /// this subset, including extended trace events, return `None`.
    /// A signal status may carry the core-dump bit, which is discarded.
    pub const fn from_raw(raw: i32) -> Option<Self> {
        if raw < 0 || raw > u16::MAX as i32 {
            return None;
        }
        if raw == 0xffff {
            return Some(Self::Continued);
        }

        let low = raw as u8;
        let high = (raw >> 8) as u8;
        match low {
            0 => Some(Self::Terminated(LinuxTermination::Exited(high))),
            0x7f => match SignalNumber::new(high) {
                Some(signal) => Some(Self::Stopped(signal)),
                None => None,
            },
            _ if high == 0 => match SignalNumber::new(low & 0x7f) {
                Some(signal) => Some(Self::Terminated(LinuxTermination::Signaled(signal))),
                None => None,
            },
            _ => None,
        }
    }
}
