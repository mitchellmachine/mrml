//! Resumable console forwarding over caller-owned, in-memory input and output.

use core::ops::Range;

use crate::{
    LinuxTermination, LinuxWaitStatus,
    descriptor::WriteByteCount,
    input::{
        ConsoleRead, ConsoleReadAvailability, ConsoleReadClose, ConsoleReadSession,
        ConsoleReadState, FiniteInput,
    },
};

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

/// A read-only view of a hosted console's terminal lifecycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsoleTerminalState {
    /// The read side must close and the write side must finish draining.
    PendingDrain,
    /// Both sides retired and a terminating wait observation is still needed.
    AwaitingObservation,
    /// The first terminating observation owned by this console lifecycle.
    Completed(LinuxTermination),
}

/// Why a hosted console did not record another terminal observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsoleTerminalError {
    PendingDrain,
    MissingWait,
    NonterminalWait,
    AlreadyRecorded,
}

/// The local output discarded by consuming an unfinished hosted lifecycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConsoleCancellation {
    /// Bytes buffered for the writer that it had not accepted.
    pub discarded_pending_bytes: usize,
}

/// Owns both hosted console sides and the first locally observed completion.
///
/// The caller supplies the modeled wait status. The console's I/O state
/// gates recording and carries no process or native wait authority.
pub struct HostedConsoleLifecycle<'session, 'read_input, 'write_input> {
    reader: ConsoleReadSession<'session, 'read_input>,
    writer: ConsoleSession<'session, 'write_input>,
    completion: Option<LinuxTermination>,
}

impl<'session, 'read_input, 'write_input>
    HostedConsoleLifecycle<'session, 'read_input, 'write_input>
{
    /// Takes ownership of the two sides of one hosted console.
    pub fn new(
        reader: ConsoleReadSession<'session, 'read_input>,
        writer: ConsoleSession<'session, 'write_input>,
    ) -> Self {
        Self {
            reader,
            writer,
            completion: None,
        }
    }

    pub fn read_status(&self) -> ConsoleReadState {
        self.reader.status()
    }

    pub fn read_into(
        &mut self,
        destination: &mut [u8],
        availability: ConsoleReadAvailability,
    ) -> ConsoleRead {
        self.reader.read_into(destination, availability)
    }

    pub fn close_read(&mut self) -> ConsoleReadClose {
        self.reader.close()
    }

    pub fn write_status(&self) -> ConsoleWriteSnapshot {
        self.writer.status()
    }

    pub fn drive_write(
        &mut self,
        write: impl FnOnce(&[u8]) -> Option<WriteByteCount>,
    ) -> Result<ConsoleDrive, ConsoleWriteError> {
        self.writer.drive(write)
    }

    pub fn finish_write(&mut self) -> ConsoleWriteFinish {
        self.writer.finish_write()
    }

    /// Reads the session's state without consuming it or invoking an observer.
    pub fn terminal_status(&self) -> ConsoleTerminalState {
        if let Some(completion) = self.completion {
            ConsoleTerminalState::Completed(completion)
        } else if self.read_status() == ConsoleReadState::Closed
            && self.write_status().state == ConsoleWriteState::Finished
        {
            ConsoleTerminalState::AwaitingObservation
        } else {
            ConsoleTerminalState::PendingDrain
        }
    }

    /// Consumes a completed lifecycle, releasing both console borrows.
    ///
    /// The returned value is the first observed termination. If no result
    /// has been recorded, returns the intact lifecycle for further I/O or
    /// observation. This method does not drive I/O or invoke an observer.
    ///
    /// ```compile_fail,E0382
    /// use mrml_doors_linux::console::HostedConsoleLifecycle;
    ///
    /// fn reuse_completed(lifecycle: HostedConsoleLifecycle<'_, '_, '_>) {
    ///     let Ok(_completion) = lifecycle.into_completion() else { return };
    ///     let _ = lifecycle.terminal_status();
    /// }
    /// ```
    pub fn into_completion(self) -> Result<LinuxTermination, Self> {
        match self.completion {
            Some(termination) => Ok(termination),
            None => Err(self),
        }
    }

    /// Consumes an unrecorded lifecycle and discards its buffered output.
    ///
    /// Accepted output stays with the sink. Unread input stays unread. This
    /// releases both borrows without driving I/O or supplying a wait result.
    /// If completion was already recorded, returns the intact lifecycle.
    ///
    /// ```compile_fail,E0382
    /// use mrml_doors_linux::console::HostedConsoleLifecycle;
    ///
    /// fn reuse_cancelled(lifecycle: HostedConsoleLifecycle<'_, '_, '_>) {
    ///     let Ok(_cancellation) = lifecycle.cancel() else { return };
    ///     let _ = lifecycle.terminal_status();
    /// }
    /// ```
    pub fn cancel(self) -> Result<ConsoleCancellation, Self> {
        if self.completion.is_some() {
            return Err(self);
        }

        Ok(ConsoleCancellation {
            discarded_pending_bytes: self.writer.pending_write_len(),
        })
    }

    /// Calls the supplied observer only if the console is ready to record.
    ///
    /// A missing or nonterminal observation leaves the lifecycle ready for
    /// another observation. Once a result is recorded, reads return the same
    /// value and further recording attempts are refused before calling back.
    pub fn observe_terminal(
        &mut self,
        observe_wait: impl FnOnce() -> Option<LinuxWaitStatus>,
    ) -> Result<(), ConsoleTerminalError> {
        match self.terminal_status() {
            ConsoleTerminalState::PendingDrain => return Err(ConsoleTerminalError::PendingDrain),
            ConsoleTerminalState::Completed(_) => {
                return Err(ConsoleTerminalError::AlreadyRecorded);
            }
            ConsoleTerminalState::AwaitingObservation => {}
        }
        let status = observe_wait().ok_or(ConsoleTerminalError::MissingWait)?;
        let LinuxWaitStatus::Terminated(termination) = status else {
            return Err(ConsoleTerminalError::NonterminalWait);
        };
        self.completion = Some(termination);
        Ok(())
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

#[cfg(test)]
mod terminal_lifecycle_tests {
    use super::*;
    use crate::{SignalNumber, input::SeekFrom};

    #[test]
    fn pending_drain_and_repeat_reads_preserve_each_local_completion() {
        let mut left_input = FiniteInput::new(b"");
        let mut left_output = FiniteInput::new(b"xy");
        let mut left_scratch = [0; 2];
        let mut left = HostedConsoleLifecycle::new(
            ConsoleReadSession::new(&mut left_input),
            ConsoleSession::new(&mut left_output, &mut left_scratch).unwrap(),
        );
        let mut right_input = FiniteInput::new(b"");
        let mut right_output = FiniteInput::new(b"");
        let mut right_scratch = [0; 1];
        let mut right = HostedConsoleLifecycle::new(
            ConsoleReadSession::new(&mut right_input),
            ConsoleSession::new(&mut right_output, &mut right_scratch).unwrap(),
        );

        let exited = LinuxTermination::Exited(15);
        let signaled = LinuxTermination::Signaled(SignalNumber::new(15).unwrap());
        let mut accepted = [0; 2];
        assert_eq!(left.terminal_status(), ConsoleTerminalState::PendingDrain);
        assert_eq!(left.close_read(), ConsoleReadClose::Closed);
        assert_eq!(
            left.drive_write(|bytes| {
                accepted[0] = bytes[0];
                WriteByteCount::new(1)
            }),
            Ok(ConsoleDrive::Progress(WriteByteCount::new(1).unwrap()))
        );
        assert_eq!(left.finish_write(), ConsoleWriteFinish::PendingBytes(1));
        assert_eq!(left.terminal_status(), ConsoleTerminalState::PendingDrain);
        assert_eq!(
            left.observe_terminal(|| panic!("pending output must not call the observer")),
            Err(ConsoleTerminalError::PendingDrain)
        );

        assert_eq!(right.close_read(), ConsoleReadClose::Closed);
        assert_eq!(right.drive_write(|_| unreachable!()), Ok(ConsoleDrive::Eof));
        assert_eq!(right.finish_write(), ConsoleWriteFinish::Finished);
        assert_eq!(
            right.terminal_status(),
            ConsoleTerminalState::AwaitingObservation
        );
        right
            .observe_terminal(|| Some(LinuxWaitStatus::Terminated(signaled)))
            .unwrap();

        assert_eq!(
            left.drive_write(|bytes| {
                accepted[1] = bytes[0];
                WriteByteCount::new(1)
            }),
            Ok(ConsoleDrive::Progress(WriteByteCount::new(1).unwrap()))
        );
        assert_eq!(accepted, *b"xy");
        assert_eq!(left.drive_write(|_| unreachable!()), Ok(ConsoleDrive::Eof));
        assert_eq!(left.terminal_status(), ConsoleTerminalState::PendingDrain);
        assert_eq!(left.finish_write(), ConsoleWriteFinish::Finished);
        assert_eq!(
            left.terminal_status(),
            ConsoleTerminalState::AwaitingObservation
        );
        left.observe_terminal(|| Some(LinuxWaitStatus::Terminated(exited)))
            .unwrap();

        for _ in 0..2 {
            assert_eq!(
                left.terminal_status(),
                ConsoleTerminalState::Completed(exited)
            );
            assert_eq!(
                right.terminal_status(),
                ConsoleTerminalState::Completed(signaled)
            );
        }
        assert_eq!(
            left.observe_terminal(|| panic!("a completed session must not call the observer")),
            Err(ConsoleTerminalError::AlreadyRecorded)
        );
        assert_eq!(
            left.terminal_status(),
            ConsoleTerminalState::Completed(exited)
        );
        assert_eq!(
            right.terminal_status(),
            ConsoleTerminalState::Completed(signaled)
        );
    }

    #[test]
    fn cancelling_queued_output_returns_a_local_receipt_and_keeps_peer_completion() {
        let mut input = FiniteInput::new(b"");
        let mut output = FiniteInput::new(b"abc");
        let mut scratch = [0; 2];
        let mut console = HostedConsoleLifecycle::new(
            ConsoleReadSession::new(&mut input),
            ConsoleSession::new(&mut output, &mut scratch).unwrap(),
        );
        let mut accepted = [0];
        assert_eq!(
            console.drive_write(|bytes| {
                accepted[0] = bytes[0];
                WriteByteCount::new(1)
            }),
            Ok(ConsoleDrive::Progress(WriteByteCount::new(1).unwrap()))
        );
        assert_eq!(
            console.terminal_status(),
            ConsoleTerminalState::PendingDrain
        );
        assert_eq!(console.write_status().pending_bytes, 1);

        let mut peer_input = FiniteInput::new(b"");
        let mut peer_output = FiniteInput::new(b"");
        let mut peer_scratch = [0; 1];
        let mut peer = HostedConsoleLifecycle::new(
            ConsoleReadSession::new(&mut peer_input),
            ConsoleSession::new(&mut peer_output, &mut peer_scratch).unwrap(),
        );
        assert_eq!(peer.close_read(), ConsoleReadClose::Closed);
        assert_eq!(peer.drive_write(|_| unreachable!()), Ok(ConsoleDrive::Eof));
        assert_eq!(peer.finish_write(), ConsoleWriteFinish::Finished);
        let peer_exit = LinuxTermination::Exited(7);
        peer.observe_terminal(|| Some(LinuxWaitStatus::Terminated(peer_exit)))
            .unwrap();

        let receipt = match console.cancel() {
            Ok(receipt) => receipt,
            Err(_) => panic!("pending drain was not cancelled"),
        };
        assert_eq!(
            receipt,
            ConsoleCancellation {
                discarded_pending_bytes: 1
            }
        );
        assert!(accepted == *b"a");
        let mut unread = [0];
        assert_eq!(output.read_into(&mut unread).get(), 1);
        assert!(unread == *b"c");

        assert_eq!(
            peer.terminal_status(),
            ConsoleTerminalState::Completed(peer_exit)
        );
        let peer = match peer.cancel() {
            Err(peer) => peer,
            Ok(_) => panic!("cancellation replaced a recorded completion"),
        };
        assert_eq!(
            peer.terminal_status(),
            ConsoleTerminalState::Completed(peer_exit)
        );
    }

    #[test]
    fn dropping_a_completed_console_allows_fresh_use_of_its_backing() {
        let mut input = FiniteInput::new(b"");
        let mut output = FiniteInput::new_seekable(b"z");
        let mut scratch = [0; 1];
        let mut outcomes = [ConsoleTerminalState::PendingDrain; 2];

        for (index, outcome) in outcomes.iter_mut().enumerate() {
            output.seek(SeekFrom::Start(0)).unwrap();
            let mut console = HostedConsoleLifecycle::new(
                ConsoleReadSession::new(&mut input),
                ConsoleSession::new(&mut output, &mut scratch).unwrap(),
            );
            assert_eq!(
                console.terminal_status(),
                ConsoleTerminalState::PendingDrain
            );
            assert_eq!(console.write_status().pending_bytes, 0);
            assert_eq!(console.close_read(), ConsoleReadClose::Closed);
            assert_eq!(
                console.drive_write(|bytes| {
                    assert_eq!(bytes, b"z");
                    WriteByteCount::new(1)
                }),
                Ok(ConsoleDrive::Progress(WriteByteCount::new(1).unwrap()))
            );
            assert_eq!(
                console.drive_write(|_| unreachable!()),
                Ok(ConsoleDrive::Eof)
            );
            assert_eq!(console.finish_write(), ConsoleWriteFinish::Finished);
            let code = u8::try_from(index).unwrap();
            console
                .observe_terminal(|| {
                    Some(LinuxWaitStatus::Terminated(LinuxTermination::Exited(code)))
                })
                .unwrap();
            *outcome = console.terminal_status();
        }

        assert_eq!(
            outcomes,
            [
                ConsoleTerminalState::Completed(LinuxTermination::Exited(0)),
                ConsoleTerminalState::Completed(LinuxTermination::Exited(1)),
            ]
        );
    }
}
