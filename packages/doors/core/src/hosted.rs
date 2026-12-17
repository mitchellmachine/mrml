//! In-memory standard streams for an explicitly granted hosted session.

use core::num::NonZeroUsize;

use super::{
    ConsoleFixture, FixtureError, MAX_CONSOLE_BYTES, STD_OUTPUT_HANDLE, StdoutHandle,
    allocate_fixture_handle,
};
use mrml_doors_common::console_bytes;

pub const STD_ERROR_HANDLE: u32 = (-12_i32) as u32;

/// A session-local token for a caller-granted hosted stderr buffer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StderrHandle(u64);

/// Standard output and standard error remain separately typed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedStdHandle {
    Stdout(StdoutHandle),
    Stderr(StderrHandle),
}

/// A refusal from the hosted prefix writer.
///
/// Only a mismatched output token has a Windows error code in this model.
/// Other fixture failures retain their source without a guessed host error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedWriteStatusError {
    InvalidHandle,
    Fixture(FixtureError),
}

impl HostedWriteStatusError {
    /// Returns the documented Windows code for a classified refusal.
    pub const fn win32_code(self) -> Option<u32> {
        match self {
            Self::InvalidHandle => Some(6), // ERROR_INVALID_HANDLE
            Self::Fixture(_) => None,
        }
    }
}

/// A session-local token for an explicitly lent hosted input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StdinHandle(u64);

/// The result of one bounded hosted stdin read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StdinRead {
    /// A positive byte count copied into the destination prefix.
    Bytes(usize),
    /// The destination was empty; no input was consumed.
    EmptyRequest,
    /// A nonempty request found no bytes left in the lent input.
    Eof,
}

/// The current extent of a session's immutable hosted stdin grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StdinState {
    /// The number of bytes still available from the lent slice.
    BytesRemaining(NonZeroUsize),
    /// The grant has no bytes remaining.
    Eof,
}

struct StdinBuffer<'a> {
    handle: StdinHandle,
    bytes: &'a [u8],
    consumed: usize,
}

impl StdinBuffer<'_> {
    fn remaining(&self) -> &[u8] {
        &self.bytes[self.consumed..]
    }
}

struct StderrBuffer<'a> {
    handle: StderrHandle,
    output: &'a mut [u8],
    written: usize,
}

/// A hosted console backed by separately lent in-memory streams.
pub struct HostedConsole<'a> {
    console: ConsoleFixture<'a>,
    stdin: Option<StdinBuffer<'a>>,
    stderr: Option<StderrBuffer<'a>>,
    stdout_closed: bool,
    stderr_closed: bool,
}

impl<'a> HostedConsole<'a> {
    /// Each optional mutable slice is a separate grant, including an empty slice.
    pub fn new(
        stdout: Option<&'a mut [u8]>,
        stderr: Option<&'a mut [u8]>,
    ) -> Result<Self, FixtureError> {
        Self::with_fixture(ConsoleFixture::new(stdout)?, stderr)
    }

    pub(super) fn with_fixture(
        console: ConsoleFixture<'a>,
        stderr: Option<&'a mut [u8]>,
    ) -> Result<Self, FixtureError> {
        let stderr = match stderr {
            Some(output) => Some(StderrBuffer {
                handle: StderrHandle(allocate_fixture_handle()?),
                output,
                written: 0,
            }),
            None => None,
        };
        Ok(Self {
            console,
            stdin: None,
            stderr,
            stdout_closed: false,
            stderr_closed: false,
        })
    }

    /// Starts a hosted session with a separate immutable input grant.
    pub fn with_stdin(
        stdin: &'a [u8],
        stdout: Option<&'a mut [u8]>,
        stderr: Option<&'a mut [u8]>,
    ) -> Result<Self, FixtureError> {
        let mut session = Self::new(stdout, stderr)?;
        session.stdin = Some(StdinBuffer {
            handle: StdinHandle(allocate_fixture_handle()?),
            bytes: stdin,
            consumed: 0,
        });
        Ok(session)
    }

    /// Returns the hosted input token independently of standard-handle selectors.
    pub fn stdin_handle(&self) -> Result<StdinHandle, FixtureError> {
        self.console.require_running()?;
        self.stdin
            .as_ref()
            .map(|grant| grant.handle)
            .ok_or(FixtureError::ConsoleNotGranted)
    }

    /// Observes the finite input extent without reading or moving the cursor.
    ///
    /// This uses the same token and exit checks as [Self::read_stdin].
    /// EOF describes the lent slice, including a grant that was empty at startup.
    pub fn stdin_state(&self, handle: StdinHandle) -> Result<StdinState, FixtureError> {
        self.console.require_running()?;
        let stdin = self
            .stdin
            .as_ref()
            .filter(|grant| grant.handle == handle)
            .ok_or(FixtureError::InvalidHandle)?;
        Ok(match NonZeroUsize::new(stdin.remaining().len()) {
            Some(count) => StdinState::BytesRemaining(count),
            None => StdinState::Eof,
        })
    }

    /// Copies from the input grant without affecting either output stream.
    pub fn read_stdin(
        &mut self,
        handle: StdinHandle,
        destination: &mut [u8],
    ) -> Result<StdinRead, FixtureError> {
        self.console.require_running()?;
        let stdin = self
            .stdin
            .as_mut()
            .filter(|grant| grant.handle == handle)
            .ok_or(FixtureError::InvalidHandle)?;
        if destination.is_empty() {
            return Ok(StdinRead::EmptyRequest);
        }
        let remaining = stdin.remaining();
        let count = remaining.len().min(destination.len());
        if count == 0 {
            return Ok(StdinRead::Eof);
        }
        destination[..count].copy_from_slice(&remaining[..count]);
        stdin.consumed += count;
        Ok(StdinRead::Bytes(count))
    }

    /// Closes this session's current hosted stdin token, discarding unread input.
    ///
    /// A closed token cannot be read or closed again. This leaves both outputs
    /// and the modeled process state intact.
    pub fn close_stdin(&mut self, handle: StdinHandle) -> Result<(), FixtureError> {
        self.console.require_running()?;
        self.stdin
            .take_if(|grant| grant.handle == handle)
            .ok_or(FixtureError::InvalidHandle)?;
        Ok(())
    }

    /// Resolves a selector only within this hosted session's grants.
    pub fn get_std_handle(&self, selector: u32) -> Result<HostedStdHandle, FixtureError> {
        self.console.require_running()?;
        match selector {
            STD_OUTPUT_HANDLE if self.stdout_closed => Err(FixtureError::ConsoleNotGranted),
            STD_ERROR_HANDLE if self.stderr_closed => Err(FixtureError::ConsoleNotGranted),
            STD_ERROR_HANDLE => self
                .stderr
                .as_ref()
                .map(|grant| HostedStdHandle::Stderr(grant.handle))
                .ok_or(FixtureError::UnsupportedSelector),
            _ => self
                .console
                .get_std_handle(selector)
                .map(HostedStdHandle::Stdout),
        }
    }

    /// Closes the selected hosted output token while retaining its captured bytes.
    ///
    /// The other stream remains usable. A closed or foreign token is invalid.
    pub fn close_output(&mut self, handle: HostedStdHandle) -> Result<(), FixtureError> {
        self.console.require_running()?;
        let selector = match handle {
            HostedStdHandle::Stdout(_) => STD_OUTPUT_HANDLE,
            HostedStdHandle::Stderr(_) => STD_ERROR_HANDLE,
        };
        if self.get_std_handle(selector) != Ok(handle) {
            return Err(FixtureError::InvalidHandle);
        }
        match handle {
            HostedStdHandle::Stdout(_) => self.stdout_closed = true,
            HostedStdHandle::Stderr(_) => self.stderr_closed = true,
        }
        Ok(())
    }

    /// Writes only the prefix that fits in the selected stream's current budget.
    pub fn write_prefix(
        &mut self,
        handle: HostedStdHandle,
        bytes: &[u8],
    ) -> Result<usize, FixtureError> {
        self.console.require_running()?;
        match handle {
            HostedStdHandle::Stdout(_) if self.stdout_closed => Err(FixtureError::InvalidHandle),
            HostedStdHandle::Stdout(stdout) => self.console.write_stdout_prefix(stdout, bytes),
            HostedStdHandle::Stderr(_) if self.stderr_closed => Err(FixtureError::InvalidHandle),
            HostedStdHandle::Stderr(handle) => {
                let stderr = self
                    .stderr
                    .as_mut()
                    .filter(|grant| grant.handle == handle)
                    .ok_or(FixtureError::InvalidHandle)?;
                let budget = stderr.output.len().min(MAX_CONSOLE_BYTES);
                let accepted = bytes.len().min(budget - stderr.written);
                stderr.written = console_bytes::append(
                    stderr.output,
                    stderr.written,
                    budget,
                    &bytes[..accepted],
                )
                .ok_or(FixtureError::OutputLimit)?;
                Ok(accepted)
            }
        }
    }

    /// Reports the accepted prefix count as a DWORD or classifies the refusal.
    ///
    /// Short and zero counts remain successful hosted writes. The call neither
    /// updates last-error state nor changes the modeled process exit.
    pub fn write_prefix_with_status(
        &mut self,
        handle: HostedStdHandle,
        bytes: &[u8],
    ) -> Result<u32, HostedWriteStatusError> {
        // Both streams bound accepted bytes to MAX_CONSOLE_BYTES.
        self.write_prefix(handle, bytes)
            .map(|count| count as u32)
            .map_err(|error| match error {
                FixtureError::InvalidHandle => HostedWriteStatusError::InvalidHandle,
                other => HostedWriteStatusError::Fixture(other),
            })
    }

    /// The accepted stdout prefix.
    pub fn stdout(&self) -> &[u8] {
        self.console.output()
    }

    /// The accepted stderr prefix, if a separate buffer was granted.
    pub fn stderr(&self) -> Option<&[u8]> {
        self.stderr
            .as_ref()
            .map(|grant| &grant.output[..grant.written])
    }

    pub(super) fn process(&self) -> &ConsoleFixture<'a> {
        &self.console
    }

    pub(super) fn write_stdout(&mut self, bytes: &[u8]) -> Result<usize, FixtureError> {
        let handle = self.console.get_std_handle(STD_OUTPUT_HANDLE)?;
        if self.stdout_closed {
            return Err(FixtureError::ConsoleNotGranted);
        }
        self.console.write_file(handle, bytes)
    }

    pub(super) fn take_output_captures(&mut self) -> (&'a [u8], Option<&'a [u8]>) {
        let stdout = match self.console.output.take() {
            Some(buffer) => &buffer[..self.console.written],
            None => &[],
        };
        let stderr = self
            .stderr
            .take()
            .map(|grant| &grant.output[..grant.written]);
        (stdout, stderr)
    }

    pub fn exit_process(&mut self, status: u32) -> Result<(), FixtureError> {
        self.console.exit_process(status)
    }

    pub fn exit_status(&self) -> Option<u32> {
        self.console.exit_status()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ExitRecord {
        instance_id: u64,
        status: u32,
    }

    /// Borrows one caller-owned slot independently of the console and its streams.
    struct ExitReceipt<'slot> {
        slot: &'slot mut Option<ExitRecord>,
    }

    impl ExitReceipt<'_> {
        fn observe(&self, instance_id: u64) -> Option<u32> {
            self.slot
                .as_ref()
                .filter(|record| record.instance_id == instance_id)
                .map(|record| record.status)
        }
    }

    impl Drop for ExitReceipt<'_> {
        fn drop(&mut self) {
            *self.slot = None;
        }
    }

    impl HostedConsole<'_> {
        // Bind only a successful exit of this live fixture to the caller's slot.
        fn exit_with_receipt<'slot>(
            &mut self,
            status: u32,
            slot: &'slot mut Option<ExitRecord>,
        ) -> Result<ExitReceipt<'slot>, FixtureError> {
            self.exit_process(status)?;
            *slot = Some(ExitRecord {
                instance_id: self.console.instance_id,
                status,
            });
            Ok(ExitReceipt { slot })
        }
    }

    #[test]
    fn exit_receipt_outlives_console_and_clears_its_slot() {
        let mut slot = None;
        let mut stdout = [b'.'; 2];
        let mut byte = [b'.'];
        let mut input = *b"ab";

        let (old_identity, receipt) = {
            let mut original = HostedConsole::with_stdin(&input, Some(&mut stdout), None).unwrap();
            let identity = original.console.instance_id;
            let stdin = original.stdin_handle().unwrap();
            let output = original.get_std_handle(STD_OUTPUT_HANDLE).unwrap();
            assert_eq!(
                original.read_stdin(stdin, &mut byte),
                Ok(StdinRead::Bytes(1))
            );
            assert_eq!(byte, *b"a");
            assert_eq!(original.write_prefix(output, &byte), Ok(1));

            let receipt = original.exit_with_receipt(259, &mut slot).unwrap();
            assert_eq!(original.stdin_state(stdin), Err(FixtureError::Exited));
            assert_eq!(
                original.write_prefix(output, b"x"),
                Err(FixtureError::Exited)
            );
            assert_eq!(original.stdout(), b"a");
            (identity, receipt)
        };

        input.copy_from_slice(b"xy");
        let mut replacement = HostedConsole::with_stdin(&input, Some(&mut stdout), None).unwrap();
        let replacement_identity = replacement.console.instance_id;
        let stdin = replacement.stdin_handle().unwrap();
        let output = replacement.get_std_handle(STD_OUTPUT_HANDLE).unwrap();
        assert_eq!(replacement.exit_status(), None);
        assert!(replacement.stdout().is_empty());

        assert_eq!(receipt.observe(0), None);
        assert_eq!(receipt.observe(replacement_identity), None);
        assert_eq!(receipt.observe(old_identity), Some(259));
        assert_eq!(
            replacement.read_stdin(stdin, &mut byte),
            Ok(StdinRead::Bytes(1))
        );
        assert_eq!(byte, *b"x");
        assert_eq!(replacement.write_prefix(output, &byte), Ok(1));
        assert_eq!(replacement.stdout(), b"x");
        assert_eq!(receipt.observe(old_identity), Some(259));

        drop(receipt);
        assert!(slot.is_none());
        {
            let replacement_receipt = replacement.exit_with_receipt(0, &mut slot).unwrap();
            assert_eq!(replacement_receipt.observe(old_identity), None);
            assert_eq!(replacement_receipt.observe(replacement_identity), Some(0));
        }
        assert!(slot.is_none());
    }

    #[test]
    fn exit_receipt_cannot_be_issued_after_the_fixture_exits() {
        let mut console = HostedConsole::new(None, None).unwrap();
        let mut slot = None;
        assert_eq!(console.exit_process(37), Ok(()));
        assert!(matches!(
            console.exit_with_receipt(0, &mut slot),
            Err(FixtureError::Exited)
        ));
        assert_eq!(console.exit_status(), Some(37));
        assert!(slot.is_none());
    }

    #[test]
    fn hosted_stdin_state_tracks_short_reads_without_consuming() {
        let mut console = HostedConsole::with_stdin(b"abc", None, None).unwrap();
        let token = console.stdin_handle().unwrap();
        let mut buffer = [b'.'; 4];

        let initial = console.stdin_state(token).unwrap();
        assert_eq!(
            initial,
            StdinState::BytesRemaining(NonZeroUsize::new(3).unwrap())
        );
        assert_eq!(
            console.read_stdin(token, &mut []),
            Ok(StdinRead::EmptyRequest)
        );
        assert_eq!(console.stdin_state(token), Ok(initial));

        assert_eq!(
            console.read_stdin(token, &mut buffer[..2]),
            Ok(StdinRead::Bytes(2))
        );
        assert_eq!(
            console.stdin_state(token),
            Ok(StdinState::BytesRemaining(NonZeroUsize::MIN))
        );
        assert_eq!(
            console.read_stdin(token, &mut buffer[2..]),
            Ok(StdinRead::Bytes(1))
        );
        assert_eq!(buffer, *b"abc.");
        assert_eq!(console.stdin_state(token), Ok(StdinState::Eof));
        assert_eq!(console.read_stdin(token, &mut buffer), Ok(StdinRead::Eof));
        assert_eq!(console.stdin_state(token), Ok(StdinState::Eof));
        assert_eq!(buffer, *b"abc.");
        assert_eq!(console.exit_status(), None);
    }

    #[test]
    fn both_output_close_orders_preserve_captures_and_modeled_exit() {
        for (order, exit) in [
            ([STD_OUTPUT_HANDLE, STD_ERROR_HANDLE], 6),
            ([STD_ERROR_HANDLE, STD_OUTPUT_HANDLE], 0x8000_0006),
        ] {
            let mut stdout = [b'.'; 3];
            let mut stderr = [b'.'; 3];
            let mut peer_stdout = [b'.'; 3];
            let mut peer_stderr = [b'.'; 3];
            let mut owner = HostedConsole::new(Some(&mut stdout), Some(&mut stderr)).unwrap();
            let mut peer =
                HostedConsole::new(Some(&mut peer_stdout), Some(&mut peer_stderr)).unwrap();
            let stdout = owner.get_std_handle(STD_OUTPUT_HANDLE).unwrap();
            let stderr = owner.get_std_handle(STD_ERROR_HANDLE).unwrap();
            let peer_out = peer.get_std_handle(STD_OUTPUT_HANDLE).unwrap();
            let peer_err = peer.get_std_handle(STD_ERROR_HANDLE).unwrap();
            assert_eq!(owner.write_prefix_with_status(stdout, b"o"), Ok(1));
            assert_eq!(owner.write_prefix_with_status(stderr, b"e"), Ok(1));
            assert_eq!(peer.write_prefix_with_status(peer_out, b"p"), Ok(1));
            assert_eq!(peer.write_prefix_with_status(peer_err, b"q"), Ok(1));

            for selector in order {
                let token = owner.get_std_handle(selector).unwrap();
                assert_eq!(owner.close_output(token), Ok(()));
                let refused = owner.write_prefix_with_status(token, b"x").unwrap_err();
                assert_eq!(refused, HostedWriteStatusError::InvalidHandle);
                assert_eq!(refused.win32_code(), Some(6));
                assert_eq!(peer.close_output(token), Err(FixtureError::InvalidHandle));
                let refused = peer.write_prefix_with_status(token, b"x").unwrap_err();
                assert_eq!(refused, HostedWriteStatusError::InvalidHandle);
            }

            assert_eq!(owner.stdout(), b"o");
            assert_eq!(owner.stderr(), Some(&b"e"[..]));
            assert_eq!(owner.exit_status(), None);
            assert_eq!(peer.stdout(), b"p");
            assert_eq!(peer.stderr(), Some(&b"q"[..]));
            assert_eq!(owner.exit_process(exit), Ok(()));
            assert_eq!(owner.exit_status(), Some(exit));
            assert_eq!(owner.stdout(), b"o");
            assert_eq!(owner.stderr(), Some(&b"e"[..]));
            assert_eq!(peer.exit_status(), None);
            assert_eq!(peer.write_prefix_with_status(peer_out, b"r"), Ok(1));
            assert_eq!(peer.write_prefix_with_status(peer_err, b"s"), Ok(1));
            assert_eq!(peer.stdout(), b"pr");
            assert_eq!(peer.stderr(), Some(&b"qs"[..]));
        }
    }

    #[test]
    fn closing_either_output_preserves_capture_and_the_other_grants() {
        for selector in [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            let mut stdout = [b'.'; 2];
            let mut stderr = [b'.'; 2];
            let mut peer_stdout = [b'.'; 1];
            let mut peer_stderr = [b'.'; 1];
            {
                let mut owner = HostedConsole::new(Some(&mut stdout), Some(&mut stderr)).unwrap();
                let mut peer =
                    HostedConsole::new(Some(&mut peer_stdout), Some(&mut peer_stderr)).unwrap();
                let other_selector = if selector == STD_OUTPUT_HANDLE {
                    STD_ERROR_HANDLE
                } else {
                    STD_OUTPUT_HANDLE
                };
                let closed = owner.get_std_handle(selector).unwrap();
                let live = owner.get_std_handle(other_selector).unwrap();
                let peer_output = peer.get_std_handle(selector).unwrap();
                assert_eq!(owner.write_prefix(closed, b"a"), Ok(1));
                assert_eq!(owner.write_prefix(live, b"b"), Ok(1));
                assert_eq!(
                    owner.close_output(peer_output),
                    Err(FixtureError::InvalidHandle)
                );
                assert_eq!(owner.close_output(closed), Ok(()));
                assert_eq!(owner.close_output(closed), Err(FixtureError::InvalidHandle));
                assert_eq!(
                    owner.write_prefix(closed, b""),
                    Err(FixtureError::InvalidHandle)
                );
                assert_eq!(
                    owner.write_prefix(closed, b"x"),
                    Err(FixtureError::InvalidHandle)
                );
                assert_eq!(
                    owner.get_std_handle(selector),
                    Err(FixtureError::ConsoleNotGranted)
                );
                assert_eq!(owner.get_std_handle(other_selector), Ok(live));
                assert_eq!(peer.close_output(closed), Err(FixtureError::InvalidHandle));
                assert_eq!(peer.write_prefix(peer_output, b"p"), Ok(1));
                assert_eq!(owner.write_prefix(live, b"c"), Ok(1));
                assert_eq!(owner.exit_status(), None);
                assert_eq!(peer.exit_status(), None);
                if selector == STD_OUTPUT_HANDLE {
                    assert_eq!(owner.stdout(), b"a");
                    assert_eq!(owner.stderr(), Some(&b"bc"[..]));
                } else {
                    assert_eq!(owner.stdout(), b"bc");
                    assert_eq!(owner.stderr(), Some(&b"a"[..]));
                }
                assert_eq!(owner.exit_process(0x8000_0006), Ok(()));
                assert_eq!(owner.close_output(live), Err(FixtureError::Exited));
                assert_eq!(owner.get_std_handle(selector), Err(FixtureError::Exited));
                assert_eq!(owner.write_prefix(closed, b"x"), Err(FixtureError::Exited));
                assert_eq!(owner.exit_status(), Some(0x8000_0006));
                assert_eq!(peer.exit_status(), None);
            }
            if selector == STD_OUTPUT_HANDLE {
                assert_eq!(stdout, *b"a.");
                assert_eq!(stderr, *b"bc");
                assert_eq!(peer_stdout, *b"p");
                assert_eq!(peer_stderr, *b".");
            } else {
                assert_eq!(stdout, *b"bc");
                assert_eq!(stderr, *b"a.");
                assert_eq!(peer_stdout, *b".");
                assert_eq!(peer_stderr, *b"p");
            }
        }
    }

    #[test]
    fn explicitly_granted_empty_output_can_close_without_issuing_a_new_token() {
        let mut stdout = [];
        let mut console = HostedConsole::new(Some(&mut stdout), None).unwrap();
        let output = console.get_std_handle(STD_OUTPUT_HANDLE).unwrap();
        assert_eq!(console.write_prefix(output, b"x"), Ok(0));
        assert_eq!(console.close_output(output), Ok(()));
        assert_eq!(
            console.get_std_handle(STD_OUTPUT_HANDLE),
            Err(FixtureError::ConsoleNotGranted)
        );
        assert_eq!(
            console.get_std_handle(STD_ERROR_HANDLE),
            Err(FixtureError::UnsupportedSelector)
        );
        assert!(console.stdout().is_empty());
    }

    #[test]
    fn hosted_write_status_preserves_short_counts_and_peer_streams() {
        let mut left_stdout = [0; 2];
        let mut right_stdout = [0; 3];
        let mut right_stderr = [0; 1];
        let mut left = HostedConsole::new(Some(&mut left_stdout), None).unwrap();
        let mut right =
            HostedConsole::new(Some(&mut right_stdout), Some(&mut right_stderr)).unwrap();
        let left_output = left.get_std_handle(STD_OUTPUT_HANDLE).unwrap();
        let right_output = right.get_std_handle(STD_OUTPUT_HANDLE).unwrap();
        let right_error = right.get_std_handle(STD_ERROR_HANDLE).unwrap();

        assert_eq!(left.write_prefix_with_status(left_output, b"abc"), Ok(2));
        assert_eq!(left.write_prefix_with_status(left_output, b"c"), Ok(0));
        assert_eq!(right.write_prefix_with_status(right_output, b"x"), Ok(1));
        let refused = right
            .write_prefix_with_status(left_output, b"bad")
            .unwrap_err();
        assert_eq!(refused, HostedWriteStatusError::InvalidHandle);
        assert_eq!(refused.win32_code(), Some(6));
        assert_eq!(left.stdout(), b"ab");
        assert_eq!(right.stdout(), b"x");
        assert_eq!(right.stderr(), Some(&[][..]));
        assert_eq!(right.write_prefix_with_status(right_error, b"e"), Ok(1));
        assert_eq!(right.write_prefix_with_status(right_output, b"yz"), Ok(2));
        assert_eq!(right.stdout(), b"xyz");
        assert_eq!(right.stderr(), Some(&b"e"[..]));
    }

    #[test]
    fn hosted_write_refusal_does_not_replace_the_modeled_exit_dword() {
        let mut peer_stdout = [0; 1];
        let peer = HostedConsole::new(Some(&mut peer_stdout), None).unwrap();
        let foreign = peer.get_std_handle(STD_OUTPUT_HANDLE).unwrap();

        for exit in [6, 0x8000_0006] {
            let mut stdout = [0; 1];
            let mut session = HostedConsole::new(Some(&mut stdout), None).unwrap();
            let output = session.get_std_handle(STD_OUTPUT_HANDLE).unwrap();
            let refused = session.write_prefix_with_status(foreign, b"n").unwrap_err();
            assert_eq!(refused.win32_code(), Some(6));
            assert_eq!(session.exit_status(), None);
            assert_eq!(session.write_prefix_with_status(output, b"y"), Ok(1));
            session.exit_process(exit).unwrap();
            let exited = session.write_prefix_with_status(output, b"n").unwrap_err();
            assert_eq!(
                exited,
                HostedWriteStatusError::Fixture(FixtureError::Exited)
            );
            assert_eq!(exited.win32_code(), None);
            assert_eq!(session.exit_status(), Some(exit));
            assert_eq!(session.stdout(), b"y");
        }
        assert!(peer.stdout().is_empty());
    }

    #[test]
    fn separate_hosted_grants_keep_independent_remaining_capacity() {
        let mut stdout = [b'.'; 3];
        let mut stderr = [b'.'; 2];
        let mut console = HostedConsole::new(Some(&mut stdout), Some(&mut stderr)).unwrap();
        let output = console.get_std_handle(STD_OUTPUT_HANDLE).unwrap();
        let error = console.get_std_handle(STD_ERROR_HANDLE).unwrap();

        assert_eq!(console.write_prefix(error, b"warn"), Ok(2));
        assert_eq!(console.write_prefix(error, b"rn"), Ok(0));
        assert!(console.stdout().is_empty());
        assert_eq!(console.write_prefix(output, b"alpha"), Ok(3));
        assert_eq!(console.write_prefix(output, b"ha"), Ok(0));
        assert_eq!(console.stdout(), b"alp");
        assert_eq!(console.stderr(), Some(&b"wa"[..]));
    }

    #[test]
    fn absent_and_explicitly_empty_stderr_are_distinct() {
        let mut stdout = [0; 1];
        let mut absent = HostedConsole::new(Some(&mut stdout), None).unwrap();
        assert_eq!(
            absent.get_std_handle(STD_ERROR_HANDLE),
            Err(FixtureError::UnsupportedSelector)
        );
        assert_eq!(absent.stderr(), None);
        let stdout = absent.get_std_handle(STD_OUTPUT_HANDLE).unwrap();
        assert_eq!(absent.write_prefix(stdout, b"x"), Ok(1));

        let mut no_space = [];
        let mut granted = HostedConsole::new(None, Some(&mut no_space)).unwrap();
        assert_eq!(
            granted.get_std_handle(STD_OUTPUT_HANDLE),
            Err(FixtureError::ConsoleNotGranted)
        );
        let stderr = granted.get_std_handle(STD_ERROR_HANDLE).unwrap();
        assert_eq!(granted.stderr(), Some(&[][..]));
        assert_eq!(granted.write_prefix(stderr, b"x"), Ok(0));
    }

    #[test]
    fn stderr_tokens_are_bound_to_their_session_and_exit() {
        let mut first_bytes = [0; 2];
        let mut second_bytes = [0; 2];
        let mut first = HostedConsole::new(None, Some(&mut first_bytes)).unwrap();
        let mut second = HostedConsole::new(None, Some(&mut second_bytes)).unwrap();
        let first_error = first.get_std_handle(STD_ERROR_HANDLE).unwrap();
        let second_error = second.get_std_handle(STD_ERROR_HANDLE).unwrap();

        assert_ne!(first_error, second_error);
        assert_eq!(
            second.write_prefix(first_error, b"x"),
            Err(FixtureError::InvalidHandle)
        );
        assert_eq!(second.stderr(), Some(&[][..]));
        assert_eq!(first.write_prefix(first_error, b"a"), Ok(1));
        assert_eq!(first.exit_process(37), Ok(()));
        assert_eq!(
            first.get_std_handle(STD_ERROR_HANDLE),
            Err(FixtureError::Exited)
        );
        assert_eq!(
            first.write_prefix(first_error, b""),
            Err(FixtureError::Exited)
        );
        assert_eq!(second.write_prefix(second_error, b"bc"), Ok(2));
        assert_eq!(first.stderr(), Some(&b"a"[..]));
        assert_eq!(second.stderr(), Some(&b"bc"[..]));
    }

    #[test]
    fn stderr_writes_respect_fixture_ceiling() {
        let mut storage = [b'.'; MAX_CONSOLE_BYTES + 1];
        let payload = [b'x'; MAX_CONSOLE_BYTES + 1];
        let mut console = HostedConsole::new(None, Some(&mut storage)).unwrap();
        let stderr = console.get_std_handle(STD_ERROR_HANDLE).unwrap();
        assert_eq!(
            console.write_prefix(stderr, &payload),
            Ok(MAX_CONSOLE_BYTES)
        );
        assert_eq!(console.write_prefix(stderr, b"x"), Ok(0));
        assert_eq!(console.stderr().unwrap().len(), MAX_CONSOLE_BYTES);
        assert_eq!(storage[MAX_CONSOLE_BYTES], b'.');
    }

    #[test]
    fn hosted_stdin_resumes_and_reaches_eof_independent_of_outputs() {
        let mut stdout = [0; 4];
        let mut stderr = [0; 2];
        let mut console =
            HostedConsole::with_stdin(b"abcde", Some(&mut stdout), Some(&mut stderr)).unwrap();
        let input = console.stdin_handle().unwrap();
        let output = console.get_std_handle(STD_OUTPUT_HANDLE).unwrap();
        let error = console.get_std_handle(STD_ERROR_HANDLE).unwrap();
        let mut first = [b'.'; 2];
        let mut tail = [b'.'; 4];

        assert_eq!(
            console.read_stdin(input, &mut []),
            Ok(StdinRead::EmptyRequest)
        );
        assert_eq!(
            console.read_stdin(input, &mut first),
            Ok(StdinRead::Bytes(2))
        );
        assert_eq!(first, *b"ab");
        assert_eq!(console.write_prefix(error, b"warn"), Ok(2));
        assert_eq!(console.write_prefix(output, &first), Ok(2));
        assert_eq!(
            console.read_stdin(input, &mut tail),
            Ok(StdinRead::Bytes(3))
        );
        assert_eq!(tail, *b"cde.");
        assert_eq!(console.read_stdin(input, &mut tail), Ok(StdinRead::Eof));
        assert_eq!(console.read_stdin(input, &mut tail), Ok(StdinRead::Eof));
        assert_eq!(tail, *b"cde.");
        assert_eq!(
            console.read_stdin(input, &mut []),
            Ok(StdinRead::EmptyRequest)
        );

        assert_eq!(console.write_prefix(output, &tail[..3]), Ok(2));
        assert_eq!(console.stdout(), b"abcd");
        assert_eq!(console.stderr(), Some(&b"wa"[..]));
    }

    #[test]
    fn absent_and_empty_hosted_stdin_preserve_selector_refusal() {
        let absent = HostedConsole::new(None, None).unwrap();
        assert_eq!(absent.stdin_handle(), Err(FixtureError::ConsoleNotGranted));
        let selector = (-10_i32) as u32;
        assert_eq!(
            absent.get_std_handle(selector),
            Err(FixtureError::UnsupportedSelector)
        );

        let mut empty = HostedConsole::with_stdin(b"", None, None).unwrap();
        let input = empty.stdin_handle().unwrap();
        assert_eq!(
            empty.get_std_handle(selector),
            Err(FixtureError::UnsupportedSelector)
        );
        let mut destination = [b'.'];
        assert_eq!(
            empty.read_stdin(input, &mut destination),
            Ok(StdinRead::Eof)
        );
        assert_eq!(destination, [b'.']);
    }

    #[test]
    fn hosted_stdin_close_is_distinct_from_empty_request_and_eof() {
        let mut console = HostedConsole::with_stdin(b"", None, None).unwrap();
        let token = console.stdin_handle().unwrap();
        let mut destination = [b'.'];

        assert_eq!(
            console.read_stdin(token, &mut []),
            Ok(StdinRead::EmptyRequest)
        );
        assert_eq!(
            console.read_stdin(token, &mut destination),
            Ok(StdinRead::Eof)
        );
        assert_eq!(console.close_stdin(token), Ok(()));
        assert_eq!(console.stdin_handle(), Err(FixtureError::ConsoleNotGranted));
        assert_eq!(
            console.read_stdin(token, &mut []),
            Err(FixtureError::InvalidHandle)
        );
        assert_eq!(
            console.read_stdin(token, &mut destination),
            Err(FixtureError::InvalidHandle)
        );
        assert_eq!(destination, [b'.']);
        assert_eq!(console.close_stdin(token), Err(FixtureError::InvalidHandle));
        assert_eq!(console.exit_status(), None);
    }

    #[test]
    fn closed_stdin_token_cannot_change_peer_input_or_either_outputs() {
        let mut first_stdout = [0; 1];
        let mut first_stderr = [0; 1];
        let mut peer_stdout = [0; 1];
        let mut peer_stderr = [0; 1];
        let mut first =
            HostedConsole::with_stdin(b"ab", Some(&mut first_stdout), Some(&mut first_stderr))
                .unwrap();
        let mut peer =
            HostedConsole::with_stdin(b"xy", Some(&mut peer_stdout), Some(&mut peer_stderr))
                .unwrap();
        let closed = first.stdin_handle().unwrap();
        let active = peer.stdin_handle().unwrap();

        first.close_stdin(closed).unwrap();
        let mut destination = [b'.'; 2];
        assert_eq!(peer.close_stdin(closed), Err(FixtureError::InvalidHandle));
        assert_eq!(
            peer.read_stdin(closed, &mut destination),
            Err(FixtureError::InvalidHandle)
        );
        assert_eq!(destination, *b"..");
        assert_eq!(peer.stdin_handle(), Ok(active));
        assert_eq!(
            peer.read_stdin(active, &mut destination),
            Ok(StdinRead::Bytes(2))
        );
        assert_eq!(destination, *b"xy");

        let first_out = first.get_std_handle(STD_OUTPUT_HANDLE).unwrap();
        let first_err = first.get_std_handle(STD_ERROR_HANDLE).unwrap();
        let peer_out = peer.get_std_handle(STD_OUTPUT_HANDLE).unwrap();
        let peer_err = peer.get_std_handle(STD_ERROR_HANDLE).unwrap();
        assert_eq!(first.write_prefix(first_out, b"L"), Ok(1));
        assert_eq!(first.write_prefix(first_err, b"l"), Ok(1));
        assert_eq!(peer.write_prefix(peer_out, b"R"), Ok(1));
        assert_eq!(peer.write_prefix(peer_err, b"r"), Ok(1));
        assert_eq!(first.stdout(), b"L");
        assert_eq!(first.stderr(), Some(&b"l"[..]));
        assert_eq!(peer.stdout(), b"R");
        assert_eq!(peer.stderr(), Some(&b"r"[..]));
    }

    #[test]
    fn hosted_stdin_close_refuses_foreign_tokens_and_exited_sessions() {
        let mut first = HostedConsole::with_stdin(b"abc", None, None).unwrap();
        let mut second = HostedConsole::with_stdin(b"xy", None, None).unwrap();
        let first_input = first.stdin_handle().unwrap();
        let second_input = second.stdin_handle().unwrap();
        let mut destination = [b'.'];

        assert_eq!(
            first.close_stdin(second_input),
            Err(FixtureError::InvalidHandle)
        );
        assert_eq!(
            first.read_stdin(first_input, &mut destination),
            Ok(StdinRead::Bytes(1))
        );
        assert_eq!(destination, [b'a']);
        assert_eq!(first.close_stdin(first_input), Ok(()));
        assert_eq!(
            first.read_stdin(first_input, &mut destination),
            Err(FixtureError::InvalidHandle)
        );
        assert_eq!(destination, [b'a']);
        assert_eq!(
            second.read_stdin(second_input, &mut destination),
            Ok(StdinRead::Bytes(1))
        );
        assert_eq!(destination, [b'x']);
        assert_eq!(second.exit_process(0xDEAD_BEEF), Ok(()));
        assert_eq!(second.close_stdin(second_input), Err(FixtureError::Exited));
        assert_eq!(second.exit_status(), Some(0xDEAD_BEEF));
    }

    #[test]
    fn hosted_stdin_tokens_require_their_session_and_running_state() {
        let mut first = HostedConsole::with_stdin(b"ab", None, None).unwrap();
        let mut second = HostedConsole::with_stdin(b"xy", None, None).unwrap();
        let input = first.stdin_handle().unwrap();
        let second_input = second.stdin_handle().unwrap();
        let mut destination = [b'.'];

        assert_eq!(
            second.read_stdin(input, &mut destination),
            Err(FixtureError::InvalidHandle)
        );
        assert_eq!(destination, [b'.']);
        assert_eq!(first.exit_process(37), Ok(()));
        assert_eq!(
            first.read_stdin(input, &mut destination),
            Err(FixtureError::Exited)
        );
        assert_eq!(destination, [b'.']);
        assert_eq!(
            second.read_stdin(second_input, &mut destination),
            Ok(StdinRead::Bytes(1))
        );
        assert_eq!(destination, [b'x']);
    }
}
