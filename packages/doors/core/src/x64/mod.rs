//! Checked dispatch for the three Windows x64 console fixture imports.

use core::ops::Range;

use super::{
    ConsoleFixture, ConsoleImport, FixtureError, GuestResultEvent, MAX_CONSOLE_BYTES, StdoutHandle,
};

const STACK_PREFIX: usize = 8 + 32;
const STACK_WITH_FIFTH: usize = STACK_PREFIX + 8;
const INVALID_HANDLE_VALUE: u64 = u64::MAX;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallFrame {
    pub rcx: u64,
    pub rdx: u64,
    pub r8: u64,
    pub r9: u64,
    /// Guest stack pointer at the callee's entry, including the return slot.
    pub rsp: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallOutcome<'a> {
    Returned { rax: u64, stdout: Option<&'a [u8]> },
    Terminated(u32),
}

impl<'a> CallOutcome<'a> {
    pub const fn event(self) -> Option<GuestResultEvent<'a>> {
        match self {
            Self::Returned {
                stdout: Some(bytes),
                ..
            } => Some(GuestResultEvent::Stdout(bytes)),
            Self::Returned { stdout: None, .. } => None,
            Self::Terminated(code) => Some(GuestResultEvent::Exit(code)),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RefusalReason {
    InvalidStack,
    InvalidInput,
    InvalidBytesWritten,
    OverlappingOutput,
    OverlappedIo,
    Fixture(FixtureError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallRefusal {
    pub reason: RefusalReason,
    /// A Windows failure return when the fixture can safely return.
    /// A missing value requires the dispatcher to stop the call.
    pub rax: Option<u64>,
}

impl CallRefusal {
    const fn write_failed(reason: RefusalReason) -> Self {
        Self {
            reason,
            rax: Some(0),
        }
    }

    const fn invalid_stack() -> Self {
        Self {
            reason: RefusalReason::InvalidStack,
            rax: None,
        }
    }
}

#[derive(Clone, Copy)]
struct GuestSpan {
    start: u64,
    end: u64,
}

impl GuestSpan {
    fn new(start: u64, len: usize) -> Option<Self> {
        if start == 0 || len == 0 {
            return None;
        }
        let end = start.checked_add(u64::try_from(len).ok()?)?;
        Some(Self { start, end })
    }

    fn offsets(self, inner: Self) -> Option<Range<usize>> {
        if inner.start < self.start || inner.end > self.end {
            return None;
        }
        Some(
            usize::try_from(inner.start - self.start).ok()?
                ..usize::try_from(inner.end - self.start).ok()?,
        )
    }

    const fn overlaps(self, other: Self) -> bool {
        self.start < other.end && other.start < self.end
    }
}

/// A checked borrow of the fixture's initial return and home slots.
/// Zero in the return slot is an offline placeholder.
#[derive(Debug, Eq, PartialEq)]
pub struct InitialEntryStack<'a> {
    window: Range<u64>,
    prefix: Range<u64>,
    bytes: &'a [u8; STACK_PREFIX],
}

impl InitialEntryStack<'_> {
    pub fn window(&self) -> Range<u64> {
        self.window.clone()
    }

    pub fn prefix(&self) -> Range<u64> {
        self.prefix.clone()
    }

    pub fn bytes(&self) -> &[u8] {
        self.bytes
    }
}

/// Two disjoint, disposable byte slices supplied by the fixture caller.
/// The writable window contains the active stack. An optional readonly
/// window can supply input from the admitted image.
pub struct ConsoleGuestBytes<'a> {
    writable_span: GuestSpan,
    writable: &'a mut [u8],
    readonly: Option<(GuestSpan, &'a [u8])>,
}

impl<'a> ConsoleGuestBytes<'a> {
    pub fn new(
        writable_base: u64,
        writable: &'a mut [u8],
        readonly: Option<(u64, &'a [u8])>,
    ) -> Option<Self> {
        let writable_span = GuestSpan::new(writable_base, writable.len())?;
        let readonly = match readonly {
            Some((base, bytes)) => {
                let span = GuestSpan::new(base, bytes.len())?;
                if span.overlaps(writable_span) {
                    return None;
                }
                Some((span, bytes))
            }
            None => None,
        };
        Some(Self {
            writable_span,
            writable,
            readonly,
        })
    }

    /// Describes the return slot and four home slots for initial fixture entry.
    /// The upper bound is aligned down to a 16-byte caller stack boundary.
    /// The returned guest range covers only the ABI prefix. The caller owns
    /// runtime stack capacity, return-slot contents and transfer of control.
    pub fn entry_stack_prefix(&self) -> Option<Range<u64>> {
        let end = self.writable_span.end & !15;
        let rsp = end.checked_sub(STACK_PREFIX as u64)?;
        let span = self.call_stack(rsp, STACK_PREFIX)?;
        Some(span.start..span.end)
    }

    /// Checks just the bounded ABI prefix of a proposed initial stack.
    /// The fixture starts with zero placeholders in the return and home slots.
    pub fn initial_entry_stack(&self) -> Option<InitialEntryStack<'_>> {
        let prefix = self.entry_stack_prefix()?;
        let bytes: &[u8; STACK_PREFIX] = self
            .read(GuestSpan {
                start: prefix.start,
                end: prefix.end,
            })?
            .try_into()
            .ok()?;
        if *bytes != [0; STACK_PREFIX] {
            return None;
        }
        Some(InitialEntryStack {
            window: self.writable_span.start..self.writable_span.end,
            prefix,
            bytes,
        })
    }

    fn call_stack(&self, rsp: u64, len: usize) -> Option<GuestSpan> {
        GuestSpan::new(rsp, len)
            .filter(|span| span.start % 16 == 8 && self.writable_span.offsets(*span).is_some())
    }

    fn read(&self, requested: GuestSpan) -> Option<&[u8]> {
        if let Some(offsets) = self.writable_span.offsets(requested) {
            return self.writable.get(offsets);
        }
        let (span, bytes) = self.readonly?;
        bytes.get(span.offsets(requested)?)
    }
}

/// Guest-local ABI state for one disposable fixture instance. The raw HANDLE
/// token can select only the typed handle already issued to this instance.
pub struct ConsoleX64<'a> {
    console: ConsoleFixture<'a>,
    stdout: Option<StdoutHandle>,
}

impl<'a> ConsoleX64<'a> {
    pub const fn new(console: ConsoleFixture<'a>) -> Self {
        Self {
            console,
            stdout: None,
        }
    }

    /// The caller selects an already admitted import and captures its callee
    /// frame. This method neither changes the frame nor calls host Win32.
    pub fn dispatch(
        &mut self,
        operation: ConsoleImport,
        frame: CallFrame,
        memory: &mut ConsoleGuestBytes<'_>,
    ) -> Result<CallOutcome<'_>, CallRefusal> {
        self.console
            .require_running()
            .map_err(|error| CallRefusal {
                reason: RefusalReason::Fixture(error),
                rax: None,
            })?;

        let stack_len = if operation == ConsoleImport::WriteFile {
            STACK_WITH_FIFTH
        } else {
            STACK_PREFIX
        };
        let stack = memory
            .call_stack(frame.rsp, stack_len)
            .ok_or_else(CallRefusal::invalid_stack)?;
        match operation {
            ConsoleImport::GetStdHandle => self.get_std_handle(frame.rcx as u32),
            ConsoleImport::WriteFile => self.write_file(frame, memory, stack),
            ConsoleImport::ExitProcess => {
                let code = frame.rcx as u32;
                self.console
                    .exit_process(code)
                    .map_err(|error| CallRefusal {
                        reason: RefusalReason::Fixture(error),
                        rax: None,
                    })?;
                Ok(CallOutcome::Terminated(code))
            }
        }
    }

    fn get_std_handle(&mut self, selector: u32) -> Result<CallOutcome<'_>, CallRefusal> {
        let handle = self
            .console
            .get_std_handle(selector)
            .map_err(|error| CallRefusal {
                reason: RefusalReason::Fixture(error),
                rax: match error {
                    FixtureError::UnsupportedSelector => Some(INVALID_HANDLE_VALUE),
                    FixtureError::ConsoleNotGranted => Some(0),
                    _ => None,
                },
            })?;
        self.stdout = Some(handle);
        Ok(CallOutcome::Returned {
            rax: handle.0,
            stdout: None,
        })
    }

    fn write_file(
        &mut self,
        frame: CallFrame,
        memory: &mut ConsoleGuestBytes<'_>,
        stack: GuestSpan,
    ) -> Result<CallOutcome<'_>, CallRefusal> {
        let handle = self
            .stdout
            .filter(|handle| handle.0 == frame.rcx)
            .ok_or_else(|| {
                CallRefusal::write_failed(RefusalReason::Fixture(FixtureError::InvalidHandle))
            })?;
        let fifth = memory
            .read(stack)
            .and_then(|bytes| bytes.last_chunk::<8>())
            .ok_or_else(CallRefusal::invalid_stack)?;
        if u64::from_le_bytes(*fifth) != 0 {
            return Err(CallRefusal::write_failed(RefusalReason::OverlappedIo));
        }

        let count = frame.r8 as u32 as usize;
        if count > MAX_CONSOLE_BYTES {
            return Err(CallRefusal::write_failed(RefusalReason::Fixture(
                FixtureError::OutputLimit,
            )));
        }
        let out_span = GuestSpan::new(frame.r9, size_of::<u32>())
            .ok_or_else(|| CallRefusal::write_failed(RefusalReason::InvalidBytesWritten))?;
        let out = memory
            .writable_span
            .offsets(out_span)
            .ok_or_else(|| CallRefusal::write_failed(RefusalReason::InvalidBytesWritten))?;
        if out_span.overlaps(stack) {
            return Err(CallRefusal::write_failed(RefusalReason::OverlappingOutput));
        }

        let source = if count == 0 {
            &[]
        } else {
            let input = GuestSpan::new(frame.rdx, count)
                .ok_or_else(|| CallRefusal::write_failed(RefusalReason::InvalidInput))?;
            if out_span.overlaps(input) {
                return Err(CallRefusal::write_failed(RefusalReason::OverlappingOutput));
            }
            memory
                .read(input)
                .ok_or_else(|| CallRefusal::write_failed(RefusalReason::InvalidInput))?
        };

        let start = self.console.output().len();
        let written = self
            .console
            .write_file(handle, source)
            .map_err(|error| CallRefusal::write_failed(RefusalReason::Fixture(error)))?;

        // Both spans and all admission checks were resolved before touching
        // either buffer. The fixture writes all requested bytes or none.
        memory.writable[out].copy_from_slice(&(written as u32).to_le_bytes());
        let stdout = (written != 0).then(|| &self.console.output()[start..start + written]);
        Ok(CallOutcome::Returned { rax: 1, stdout })
    }
}

#[cfg(test)]
mod tests;
