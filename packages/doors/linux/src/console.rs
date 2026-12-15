//! Resumable console forwarding over caller-owned, in-memory input and output.

use core::ops::Range;

use crate::{descriptor::WriteByteCount, input::FiniteInput};

/// Progress from one hosted console drive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsoleDrive {
    /// The writer accepted this positive count from the pending prefix.
    Progress(WriteByteCount),
    /// The writer returned zero for a nonempty request. The pending bytes remain.
    WouldBlock,
    /// The input reached EOF with no output left to forward.
    Eof,
}

/// Refusal from the supplied hosted writer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsoleWriteError {
    Rejected,
    InvalidWriteCount,
    /// This hosted write side was explicitly finished.
    WriteFinished,
}

/// The supported x86-64 Linux errno values supplied by a hosted writer.
#[repr(i32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinuxWriteErrno {
    BadFileDescriptor = 9, // EBADF
    TryAgain = 11,         // EAGAIN
}

impl LinuxWriteErrno {
    pub const fn code(self) -> i32 {
        self as i32
    }
}

/// A classified writer refusal or a violation of the hosted count contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsoleWriteStatusError {
    Refused(LinuxWriteErrno),
    InvalidWriteCount,
    /// This hosted write side was explicitly finished.
    WriteFinished,
}

/// Outcome of finishing one hosted write side after its input reaches EOF.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsoleWriteFinish {
    /// The drained write side was finished by this call.
    Finished,
    /// A previous call finished the write side.
    AlreadyFinished,
    /// These unwritten bytes remain available for another drive or cancellation.
    PendingBytes(usize),
    /// A drive still needs to observe input EOF.
    AwaitingEof,
}

/// The local state of a hosted write side, without consulting its writer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsoleWriteState {
    /// Active, without a `WouldBlock` result on the latest drive.
    Open,
    /// The latest drive returned `WouldBlock` after accepting no bytes.
    LastDriveWouldBlock,
    /// A drive observed input EOF after draining output.
    EofObserved,
    /// The caller explicitly finished the write side.
    Finished,
}

/// A copy of the write state and the number of currently buffered bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConsoleWriteSnapshot {
    pub state: ConsoleWriteState,
    pub pending_bytes: usize,
}

/// A cursor and pending output held by one hosted caller.
pub struct ConsoleSession<'session, 'input> {
    input: &'session mut FiniteInput<'input>,
    scratch: &'session mut [u8],
    pending: Range<usize>,
    state: ConsoleWriteState,
}

impl<'session, 'input> ConsoleSession<'session, 'input> {
    /// Borrows a finite input and a nonempty scratch buffer.
    pub fn new(
        input: &'session mut FiniteInput<'input>,
        scratch: &'session mut [u8],
    ) -> Option<Self> {
        if scratch.is_empty() {
            return None;
        }
        Some(Self {
            input,
            scratch,
            pending: 0..0,
            state: ConsoleWriteState::Open,
        })
    }

    /// Copies local status without reading input or calling the writer.
    ///
    /// A past `WouldBlock` does not predict the next writer call. An explicit
    /// cancellation changes the buffered count without rewriting drive history.
    /// Refusals remain outcomes of their drives. Process wait is separate.
    pub fn status(&self) -> ConsoleWriteSnapshot {
        ConsoleWriteSnapshot {
            state: self.state,
            pending_bytes: self.pending_write_len(),
        }
    }

    /// Returns the number of buffered bytes that the writer has not accepted.
    ///
    /// Zero means no request is pending. The caller still drives the session
    /// to observe EOF.
    pub fn pending_write_len(&self) -> usize {
        self.pending.len()
    }

    /// Cancels the currently buffered write and returns its unwritten bytes.
    ///
    /// The returned view borrows caller-owned scratch until the next mutable use
    /// of this session. The caller may copy or discard it. Bytes already
    /// accepted by the writer stay in that sink. Cancellation does not rewind
    /// the input or invoke the writer. A later drive reads the next input bytes.
    ///
    /// Without pending bytes this returns `None`, including after EOF. The
    /// result describes only the pending write; wait status is separate.
    pub fn cancel_pending_write(&mut self) -> Option<&[u8]> {
        let pending = core::mem::take(&mut self.pending);
        if pending.is_empty() {
            return None;
        }
        Some(&self.scratch[pending])
    }

    /// Finishes this hosted write side once a drive has reported EOF.
    ///
    /// Pending bytes stay buffered, and this call does not read or invoke the
    /// writer. The caller can drain the pending bytes or cancel them explicitly
    /// and continue driving to EOF. Finishing does not observe process wait.
    pub fn finish_write(&mut self) -> ConsoleWriteFinish {
        match self.state {
            ConsoleWriteState::Finished => ConsoleWriteFinish::AlreadyFinished,
            ConsoleWriteState::EofObserved => {
                self.state = ConsoleWriteState::Finished;
                ConsoleWriteFinish::Finished
            }
            ConsoleWriteState::Open | ConsoleWriteState::LastDriveWouldBlock
                if !self.pending.is_empty() =>
            {
                ConsoleWriteFinish::PendingBytes(self.pending.len())
            }
            ConsoleWriteState::Open | ConsoleWriteState::LastDriveWouldBlock => {
                ConsoleWriteFinish::AwaitingEof
            }
        }
    }

    /// Reads only when no bytes are pending and offers at most one write.
    ///
    /// The caller supplies a writer for the same logical stream on each drive.
    /// Its return describes exactly the accepted prefix. A refusal must accept
    /// nothing. A zero count or refusal leaves the pending bytes available.
    /// EOF is stable until the write side is finished. At EOF or after finishing,
    /// the writer is never invoked. Wait status belongs to a
    /// separate lifecycle observer.
    pub fn drive(
        &mut self,
        write: impl FnOnce(&[u8]) -> Option<WriteByteCount>,
    ) -> Result<ConsoleDrive, ConsoleWriteError> {
        self.drive_result(
            |pending| write(pending).ok_or(ConsoleWriteError::Rejected),
            ConsoleWriteError::InvalidWriteCount,
            ConsoleWriteError::WriteFinished,
        )
    }

    /// Drives the same in-memory stream using an explicitly classified writer.
    ///
    /// An errno refusal accepts no bytes and leaves the pending suffix ready
    /// for retry. A successful zero count keeps the existing hosted
    /// `WouldBlock` result. No system errno or wait status is read or written.
    pub fn drive_with_status(
        &mut self,
        write: impl FnOnce(&[u8]) -> Result<WriteByteCount, LinuxWriteErrno>,
    ) -> Result<ConsoleDrive, ConsoleWriteStatusError> {
        self.drive_result(
            |pending| write(pending).map_err(ConsoleWriteStatusError::Refused),
            ConsoleWriteStatusError::InvalidWriteCount,
            ConsoleWriteStatusError::WriteFinished,
        )
    }

    fn drive_result<E>(
        &mut self,
        write: impl FnOnce(&[u8]) -> Result<WriteByteCount, E>,
        invalid_count: E,
        write_finished: E,
    ) -> Result<ConsoleDrive, E> {
        match self.state {
            ConsoleWriteState::Finished => return Err(write_finished),
            ConsoleWriteState::EofObserved => return Ok(ConsoleDrive::Eof),
            ConsoleWriteState::Open | ConsoleWriteState::LastDriveWouldBlock => {
                self.state = ConsoleWriteState::Open;
            }
        }
        if self.pending.is_empty() {
            // FiniteInput bounds this count to the supplied scratch slice.
            let read = self.input.read_into(self.scratch).get() as usize;
            if read == 0 {
                self.state = ConsoleWriteState::EofObserved;
                return Ok(ConsoleDrive::Eof);
            }
            self.pending = 0..read;
        }

        let pending = &self.scratch[self.pending.clone()];
        let count = write(pending)?;
        let Ok(written) = usize::try_from(count.get()) else {
            return Err(invalid_count);
        };
        if written > pending.len() {
            return Err(invalid_count);
        }
        if written == 0 {
            self.state = ConsoleWriteState::LastDriveWouldBlock;
            return Ok(ConsoleDrive::WouldBlock);
        }
        self.pending.start += written;
        Ok(ConsoleDrive::Progress(count))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosted_write_status_preserves_short_count_and_each_refused_suffix() {
        let mut left_input = FiniteInput::new(b"abc");
        let mut right_input = FiniteInput::new(b"xy");
        let mut left_scratch = [0; 3];
        let mut right_scratch = [0; 2];
        let mut left = ConsoleSession::new(&mut left_input, &mut left_scratch).unwrap();
        let mut right = ConsoleSession::new(&mut right_input, &mut right_scratch).unwrap();
        let mut left_output = [b'.'; 3];
        let mut right_output = [b'.'; 2];

        let one = WriteByteCount::new(1).unwrap();
        let two = WriteByteCount::new(2).unwrap();
        assert_eq!(
            left.drive_with_status(|bytes| {
                left_output[..1].copy_from_slice(&bytes[..1]);
                Ok(one)
            }),
            Ok(ConsoleDrive::Progress(one))
        );

        for errno in [
            LinuxWriteErrno::TryAgain,
            LinuxWriteErrno::BadFileDescriptor,
        ] {
            assert_eq!(
                left.drive_with_status(|bytes| {
                    assert_eq!(bytes, b"bc");
                    Err(errno)
                }),
                Err(ConsoleWriteStatusError::Refused(errno))
            );
        }
        assert_eq!(LinuxWriteErrno::TryAgain.code(), 11);
        assert_eq!(LinuxWriteErrno::BadFileDescriptor.code(), 9);
        assert_eq!(left_output, *b"a..");
        assert_eq!(right_output, *b"..");

        assert_eq!(
            right.drive_with_status(|bytes| {
                right_output.copy_from_slice(bytes);
                Ok(two)
            }),
            Ok(ConsoleDrive::Progress(two))
        );
        assert_eq!(
            left.drive_with_status(|bytes| {
                assert_eq!(bytes, b"bc");
                Ok(WriteByteCount::new(3).unwrap())
            }),
            Err(ConsoleWriteStatusError::InvalidWriteCount)
        );
        assert_eq!(
            left.drive_with_status(|bytes| {
                left_output[1..].copy_from_slice(bytes);
                Ok(two)
            }),
            Ok(ConsoleDrive::Progress(two))
        );
        assert_eq!(left_output, *b"abc");
        assert_eq!(right_output, *b"xy");
        assert_eq!(
            left.drive_with_status(|_| panic!("EOF offers no write")),
            Ok(ConsoleDrive::Eof)
        );
        assert_eq!(
            right.drive_with_status(|_| panic!("EOF offers no write")),
            Ok(ConsoleDrive::Eof)
        );
    }
}
