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
}

/// A cursor and pending output held by one hosted caller.
pub struct ConsoleSession<'session, 'input> {
    input: &'session mut FiniteInput<'input>,
    scratch: &'session mut [u8],
    pending: Range<usize>,
    eof: bool,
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
            eof: false,
        })
    }

    /// Reads only when no bytes are pending and offers at most one write.
    ///
    /// The caller supplies a writer for the same logical stream on each drive.
    /// Its return describes exactly the accepted prefix. A refusal must accept
    /// nothing. A zero count or refusal leaves the pending bytes available.
    /// EOF is stable and does not invoke the writer. Wait status belongs to a
    /// separate lifecycle observer.
    pub fn drive(
        &mut self,
        write: impl FnOnce(&[u8]) -> Option<WriteByteCount>,
    ) -> Result<ConsoleDrive, ConsoleWriteError> {
        self.drive_result(
            |pending| write(pending).ok_or(ConsoleWriteError::Rejected),
            ConsoleWriteError::InvalidWriteCount,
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
        )
    }

    fn drive_result<E>(
        &mut self,
        write: impl FnOnce(&[u8]) -> Result<WriteByteCount, E>,
        invalid_count: E,
    ) -> Result<ConsoleDrive, E> {
        if self.eof {
            return Ok(ConsoleDrive::Eof);
        }
        if self.pending.is_empty() {
            // FiniteInput bounds this count to the supplied scratch slice.
            let read = self.input.read_into(self.scratch).get() as usize;
            if read == 0 {
                self.eof = true;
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
