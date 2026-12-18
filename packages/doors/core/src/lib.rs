//! Guest-local console and exit semantics for the initial Windows fixture.

#![no_std]
#![forbid(unsafe_code)]

use command_line::{CommandLineError, ConsoleCommandLine};
use core::sync::atomic::{AtomicU64, Ordering};

pub mod command_line;
pub mod current_directory;
pub mod hosted;
pub mod nt_sync;
pub mod x64;

pub use console_bytes::MAX_CONSOLE_BYTES;
pub use mrml_doors_common::{console_bytes, launch_layout};
pub const STD_OUTPUT_HANDLE: u32 = (-11_i32) as u32;

// Startup parsers keep the input below the DWORD count limit.
fn copy_terminated_utf16(value: &[u16], destination: &mut [u16]) -> Result<u32, u32> {
    let required = value.len() + 1;
    let Some(prefix) = destination.get_mut(..required) else {
        return Err(required as u32);
    };
    let (text, terminator) = prefix.split_at_mut(value.len());
    text.copy_from_slice(value);
    terminator[0] = 0;
    Ok(value.len() as u32)
}

/// Value-only events staged for the Doors application result collector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GuestResultEvent<'a> {
    Stdout(&'a [u8]),
    Exit(u32),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsoleImport {
    GetStdHandle,
    WriteFile,
    ExitProcess,
}

/// Resolves named imports to the fixture's typed operations. The caller must
/// obtain these names from a validated PE import table before mapping an image.
pub fn resolve_named_import(module: &[u8], name: &[u8]) -> Option<ConsoleImport> {
    if !module.eq_ignore_ascii_case(b"kernel32.dll") {
        return None;
    }
    match name {
        b"GetStdHandle" => Some(ConsoleImport::GetStdHandle),
        b"WriteFile" => Some(ConsoleImport::WriteFile),
        b"ExitProcess" => Some(ConsoleImport::ExitProcess),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StdoutHandle(u64);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FixtureError {
    InstanceIdsExhausted,
    UnsupportedSelector,
    ConsoleNotGranted,
    InvalidHandle,
    OutputLimit,
    Exited,
}

/// Errors at the synthetic startup boundary, before any console operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FixtureStartError {
    CommandLine(CommandLineError),
    Fixture(FixtureError),
}

// Console and process-query tokens share one namespace above the DWORD range.
// A process identifier can never select a handle.
static NEXT_FIXTURE_HANDLE: AtomicU64 = AtomicU64::new(u32::MAX as u64 + 1);

fn allocate_fixture_handle() -> Result<u64, FixtureError> {
    NEXT_FIXTURE_HANDLE
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
        .map_err(|_| FixtureError::InstanceIdsExhausted)
}

/// Output-code-page metadata supplied to a synthetic console session.
#[derive(Clone, Copy)]
#[repr(u32)]
pub enum ConsoleOutputCodePage {
    Utf8 = 65001,
}

/// A disposable instance using an optional caller-granted output buffer.
/// The owner's buffer length and the fixture ceiling both limit total output.
pub struct ConsoleFixture<'a> {
    instance_id: u64,
    command_line: Option<ConsoleCommandLine>,
    output_code_page: Option<ConsoleOutputCodePage>,
    output: Option<&'a mut [u8]>,
    written: usize,
    exit_status: Option<u32>,
}

impl<'a> ConsoleFixture<'a> {
    pub fn new(output: Option<&'a mut [u8]>) -> Result<Self, FixtureError> {
        Self::start(output, None)
    }

    /// Validates and retains synthetic startup arguments before creating an instance.
    /// The caller supplies any output grant separately.
    pub fn with_command_line(
        output: Option<&'a mut [u8]>,
        terminated: &[u16],
    ) -> Result<Self, FixtureStartError> {
        let command_line =
            ConsoleCommandLine::parse(terminated).map_err(FixtureStartError::CommandLine)?;
        Self::start(output, Some(command_line)).map_err(FixtureStartError::Fixture)
    }

    /// Supplies read-only output-code-page metadata to this fixture session.
    /// The caller supplies any stdout buffer grant independently.
    pub fn with_output_code_page(mut self, code_page: ConsoleOutputCodePage) -> Self {
        self.output_code_page = Some(code_page);
        self
    }

    /// The immutable synthetic startup input, if it was supplied.
    pub fn command_line(&self) -> Option<&ConsoleCommandLine> {
        self.command_line.as_ref()
    }

    fn start(
        output: Option<&'a mut [u8]>,
        command_line: Option<ConsoleCommandLine>,
    ) -> Result<Self, FixtureError> {
        let instance_id = allocate_fixture_handle()?;
        Ok(Self {
            instance_id,
            command_line,
            output_code_page: None,
            output,
            written: 0,
            exit_status: None,
        })
    }

    pub fn get_std_handle(&self, selector: u32) -> Result<StdoutHandle, FixtureError> {
        self.require_running()?;
        if selector != STD_OUTPUT_HANDLE {
            return Err(FixtureError::UnsupportedSelector);
        }
        self.output
            .as_ref()
            .ok_or(FixtureError::ConsoleNotGranted)?;
        Ok(StdoutHandle(self.instance_id))
    }

    /// Appends a synchronous write in full or refuses it without changing output.
    pub fn write_file(
        &mut self,
        handle: StdoutHandle,
        bytes: &[u8],
    ) -> Result<usize, FixtureError> {
        self.require_running()?;
        if handle.0 != self.instance_id {
            return Err(FixtureError::InvalidHandle);
        }
        let output = self
            .output
            .as_deref_mut()
            .ok_or(FixtureError::ConsoleNotGranted)?;
        self.written = console_bytes::append(output, self.written, MAX_CONSOLE_BYTES, bytes)
            .ok_or(FixtureError::OutputLimit)?;
        Ok(bytes.len())
    }

    /// Writes the portion that fits in the existing stdout grant.
    ///
    /// Hosted callers can advance by the returned count and retain the suffix.
    /// At capacity this reports zero progress, including for nonempty input.
    /// It uses the same handle and running-state checks as `write_file`.
    pub fn write_stdout_prefix(
        &mut self,
        handle: StdoutHandle,
        bytes: &[u8],
    ) -> Result<usize, FixtureError> {
        let budget = self
            .output
            .as_ref()
            .map_or(0, |output| output.len().min(MAX_CONSOLE_BYTES));
        let accepted = bytes.len().min(budget - self.written);
        self.write_file(handle, &bytes[..accepted])
    }

    pub fn output(&self) -> &[u8] {
        self.output
            .as_deref()
            .map_or(&[], |bytes| &bytes[..self.written])
    }

    pub fn exit_process(&mut self, status: u32) -> Result<(), FixtureError> {
        self.require_running()?;
        self.exit_status = Some(status);
        Ok(())
    }

    pub fn exit_status(&self) -> Option<u32> {
        self.exit_status
    }

    fn require_running(&self) -> Result<(), FixtureError> {
        self.exit_status
            .map_or(Ok(()), |_| Err(FixtureError::Exited))
    }
}

pub mod hosted_startup;
pub mod startup_session;

#[cfg(test)]
mod tests;
