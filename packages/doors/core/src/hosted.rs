//! In-memory standard streams for an explicitly granted hosted session.

use super::{
    ConsoleFixture, FixtureError, MAX_CONSOLE_BYTES, StdoutHandle, allocate_fixture_handle,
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

struct StdinBuffer<'a> {
    handle: StdinHandle,
    bytes: &'a [u8],
    consumed: usize,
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
}

impl<'a> HostedConsole<'a> {
    /// Each optional mutable slice is a separate grant, including an empty slice.
    pub fn new(
        stdout: Option<&'a mut [u8]>,
        stderr: Option<&'a mut [u8]>,
    ) -> Result<Self, FixtureError> {
        let console = ConsoleFixture::new(stdout)?;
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
        let remaining = &stdin.bytes[stdin.consumed..];
        let count = remaining.len().min(destination.len());
        if count == 0 {
            return Ok(StdinRead::Eof);
        }
        destination[..count].copy_from_slice(&remaining[..count]);
        stdin.consumed += count;
        Ok(StdinRead::Bytes(count))
    }

    /// Resolves a selector only within this hosted session's grants.
    pub fn get_std_handle(&self, selector: u32) -> Result<HostedStdHandle, FixtureError> {
        if selector != STD_ERROR_HANDLE {
            return self
                .console
                .get_std_handle(selector)
                .map(HostedStdHandle::Stdout);
        }
        self.console.require_running()?;
        let stderr = self
            .stderr
            .as_ref()
            .ok_or(FixtureError::UnsupportedSelector)?;
        Ok(HostedStdHandle::Stderr(stderr.handle))
    }

    /// Writes only the prefix that fits in the selected stream's current budget.
    pub fn write_prefix(
        &mut self,
        handle: HostedStdHandle,
        bytes: &[u8],
    ) -> Result<usize, FixtureError> {
        match handle {
            HostedStdHandle::Stdout(stdout) => self.console.write_stdout_prefix(stdout, bytes),
            HostedStdHandle::Stderr(handle) => {
                self.console.require_running()?;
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
    use crate::STD_OUTPUT_HANDLE;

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
