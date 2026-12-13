//! Guest-local console and exit semantics for the initial Windows fixture.

#![no_std]
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU64, Ordering};

pub mod command_line;
pub mod x64;

pub const STD_OUTPUT_HANDLE: u32 = (-11_i32) as u32;
pub const MAX_CONSOLE_BYTES: usize = 4096;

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

// IDs distinguish lifetimes inside this guest-local fixture model. They carry
// no host authority and are never sent across a capability boundary.
static NEXT_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);

/// A disposable instance using an optional caller-granted output buffer.
/// The owner's buffer length and the fixture ceiling both limit total output.
pub struct ConsoleFixture<'a> {
    instance_id: u64,
    output: Option<&'a mut [u8]>,
    written: usize,
    exit_status: Option<u32>,
}

impl<'a> ConsoleFixture<'a> {
    pub fn new(output: Option<&'a mut [u8]>) -> Result<Self, FixtureError> {
        let instance_id = NEXT_INSTANCE_ID
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| FixtureError::InstanceIdsExhausted)?;
        Ok(Self {
            instance_id,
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
        let end = self
            .written
            .checked_add(bytes.len())
            .filter(|end| *end <= output.len().min(MAX_CONSOLE_BYTES))
            .ok_or(FixtureError::OutputLimit)?;
        output[self.written..end].copy_from_slice(bytes);
        self.written = end;
        Ok(bytes.len())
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

#[cfg(test)]
mod tests;
