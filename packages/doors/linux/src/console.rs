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
        let count = write(pending).ok_or(ConsoleWriteError::Rejected)?;
        let written =
            usize::try_from(count.get()).map_err(|_| ConsoleWriteError::InvalidWriteCount)?;
        if written > pending.len() {
            return Err(ConsoleWriteError::InvalidWriteCount);
        }
        if written == 0 {
            return Ok(ConsoleDrive::WouldBlock);
        }
        self.pending.start += written;
        Ok(ConsoleDrive::Progress(count))
    }
}
