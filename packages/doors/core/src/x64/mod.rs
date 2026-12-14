//! Checked dispatch for the three Windows x64 console fixture imports.

use core::{num::NonZeroU32, ops::Range};

use crate::{command_line::ProcessAnsiCodePage, launch_layout::ApplicationLaunchLayout};

use super::{
    ConsoleFixture, ConsoleImport, FixtureError, GuestResultEvent, MAX_CONSOLE_BYTES, StdoutHandle,
    allocate_fixture_handle,
};

const STACK_PREFIX: usize = 8 + 32;
const STACK_WITH_FIFTH: usize = STACK_PREFIX + 8;
const INVALID_HANDLE_VALUE: u64 = u64::MAX;
const STILL_ACTIVE: u32 = 259;
const STARTUP_INFO_W_SIZE: usize = 104;
const STARTUP_INFO_W_ALIGN: u64 = 8;
const GUEST_USER_END: u64 = 1 << 47;
const ENABLE_PROCESSED_OUTPUT: u32 = 0x0001;
const ENABLE_WRAP_AT_EOL_OUTPUT: u32 = 0x0002;
const FIXTURE_OUTPUT_MODE: u32 = ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT;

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
    /// A completed call with no modeled return register value.
    ReturnedVoid,
    Terminated(u32),
}

impl<'a> CallOutcome<'a> {
    pub const fn event(self) -> Option<GuestResultEvent<'a>> {
        match self {
            Self::Returned {
                stdout: Some(bytes),
                ..
            } => Some(GuestResultEvent::Stdout(bytes)),
            Self::Returned { stdout: None, .. } | Self::ReturnedVoid => None,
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
    NotConsoleScreenBuffer,
    ConsoleModeNotGranted,
    ConsoleOutputCodePageNotGranted,
    CommandLineUnavailable,
    CommandLineAlreadyBound,
    InvalidCommandLineWindow,
    InvalidModeOutput,
    InvalidExitCodeOutput,
    ProcessIdUnavailable,
    ThreadIdUnavailable,
    ModuleNameUnsupported,
    InvalidMainImageView,
    ModuleHandleUnsupported,
    ModuleFileNameUnavailable,
    InsufficientModuleFileNameCapacity,
    InvalidModuleFileNameOutput,
    StartupInfoUnavailable,
    InvalidStartupInfoOutput,
    ReservedConsoleParameter,
    InvalidUtf16,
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

    const fn fixture_write_failed(error: FixtureError) -> Self {
        Self::write_failed(RefusalReason::Fixture(error))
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

    /// Checks the exact offline launch stack range and borrowed read-only window.
    pub fn matches_launch_view(&self, layout: &ApplicationLaunchLayout, readonly: &[u8]) -> bool {
        self.writable_span.start == layout.stack.start
            && self.writable_span.end == layout.stack.end
            && self.readonly.is_some_and(|(span, bytes)| {
                span.start == layout.image.start && core::ptr::eq(bytes, readonly)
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

    fn output_dword(
        &self,
        address: u64,
        stack: GuestSpan,
        invalid: RefusalReason,
    ) -> Result<(GuestSpan, Range<usize>), CallRefusal> {
        self.output_span(address, size_of::<u32>(), stack, invalid)
    }

    fn output_span(
        &self,
        address: u64,
        len: usize,
        stack: GuestSpan,
        invalid: RefusalReason,
    ) -> Result<(GuestSpan, Range<usize>), CallRefusal> {
        let span =
            GuestSpan::new(address, len).ok_or_else(|| CallRefusal::write_failed(invalid))?;
        let offsets = self
            .writable_span
            .offsets(span)
            .ok_or_else(|| CallRefusal::write_failed(invalid))?;
        if span.overlaps(stack) {
            return Err(CallRefusal::write_failed(RefusalReason::OverlappingOutput));
        }
        Ok((span, offsets))
    }

    /// Copies an admitted UTF-16 prefix into the checked writable fixture window.
    pub fn write_utf16_prefix(
        &mut self,
        rsp: u64,
        address: u64,
        units: &[u16],
    ) -> Result<(), CallRefusal> {
        let stack = self
            .call_stack(rsp, STACK_PREFIX)
            .ok_or_else(CallRefusal::invalid_stack)?;
        let (_, output) = self.output_span(
            address,
            size_of_val(units),
            stack,
            RefusalReason::InvalidModuleFileNameOutput,
        )?;
        for (bytes, unit) in self.writable[output]
            .as_chunks_mut::<2>()
            .0
            .iter_mut()
            .zip(units)
        {
            *bytes = unit.to_le_bytes();
        }
        Ok(())
    }

    fn read(&self, requested: GuestSpan) -> Option<&[u8]> {
        if let Some(offsets) = self.writable_span.offsets(requested) {
            return self.writable.get(offsets);
        }
        self.readonly_bytes(requested)
    }

    fn readonly_bytes(&self, requested: GuestSpan) -> Option<&'a [u8]> {
        let (span, bytes) = self.readonly?;
        bytes.get(span.offsets(requested)?)
    }
}

#[derive(Clone, Copy)]
enum WriteFormat {
    Bytes,
    Utf16,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ConsoleOutput {
    Stream,
    ScreenBuffer,
    ReadableScreenBuffer,
}

#[derive(Clone, Copy)]
struct ProcessQueryHandle(u64);

/// Guest-local ABI state for one disposable fixture instance. The raw HANDLE
/// token can select only the typed handle already issued to this instance.
pub struct ConsoleX64<'a> {
    console: ConsoleFixture<'a>,
    command_line: Option<(GuestSpan, &'a [u8])>,
    ansi_command_line: Option<(GuestSpan, &'a [u8])>,
    stdout: Option<StdoutHandle>,
    process_id: Option<NonZeroU32>,
    current_thread_id: Option<NonZeroU32>,
    last_error: u32,
    unset_startup_info: bool,
    process_query: Option<ProcessQueryHandle>,
    output: ConsoleOutput,
}

impl<'a> ConsoleX64<'a> {
    pub const fn new(console: ConsoleFixture<'a>) -> Self {
        Self {
            console,
            command_line: None,
            ansi_command_line: None,
            stdout: None,
            process_id: None,
            current_thread_id: None,
            last_error: 0,
            unset_startup_info: false,
            process_query: None,
            output: ConsoleOutput::Stream,
        }
    }

    /// Starts a synthetic fixture with caller-supplied process identity metadata.
    pub const fn with_process_id(console: ConsoleFixture<'a>, process_id: NonZeroU32) -> Self {
        Self {
            process_id: Some(process_id),
            ..Self::new(console)
        }
    }

    /// Starts a one-thread synthetic fixture with caller-supplied identifiers.
    pub const fn with_process_and_thread_ids(
        console: ConsoleFixture<'a>,
        process_id: NonZeroU32,
        current_thread_id: NonZeroU32,
    ) -> Self {
        Self {
            current_thread_id: Some(current_thread_id),
            ..Self::with_process_id(console, process_id)
        }
    }

    /// Models a synthetic screen buffer using the supplied fixture stdout grant.
    pub const fn with_screen_buffer(console: ConsoleFixture<'a>) -> Self {
        Self {
            output: ConsoleOutput::ScreenBuffer,
            ..Self::new(console)
        }
    }

    /// Opts the synthetic screen-buffer fixture into read-only mode queries.
    /// The wrapped fixture must still receive a separate stdout grant.
    pub const fn with_readable_screen_buffer(console: ConsoleFixture<'a>) -> Self {
        Self {
            output: ConsoleOutput::ReadableScreenBuffer,
            ..Self::new(console)
        }
    }

    /// Supplies explicit startup metadata with all optional fields unset.
    pub const fn with_unset_startup_info(mut self) -> Self {
        self.unset_startup_info = true;
        self
    }

    /// Supplies the local harness with a read-only query token for this fixture.
    /// The token is independent of stdout and remains usable by the synthetic
    /// observer after the fixture exits.
    pub fn grant_current_process_query(&mut self) -> Result<u64, FixtureError> {
        self.console.require_running()?;
        if let Some(handle) = self.process_query {
            return Ok(handle.0);
        }
        let handle = ProcessQueryHandle(allocate_fixture_handle()?);
        self.process_query = Some(handle);
        Ok(handle.0)
    }

    /// The caller selects an already admitted import and captures its callee
    /// frame. This method neither changes the frame nor calls host Win32.
    pub fn dispatch(
        &mut self,
        operation: ConsoleImport,
        frame: CallFrame,
        memory: &mut ConsoleGuestBytes<'_>,
    ) -> Result<CallOutcome<'_>, CallRefusal> {
        self.require_running()?;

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
            ConsoleImport::WriteFile => {
                self.synchronous_write(frame, memory, stack, WriteFormat::Bytes)
            }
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

    /// Exercises the synchronous WriteConsoleW ABI on a synthetic screen buffer.
    /// The PE import resolver still admits only its original profile.
    pub fn write_console_w(
        &mut self,
        frame: CallFrame,
        memory: &mut ConsoleGuestBytes<'_>,
    ) -> Result<CallOutcome<'_>, CallRefusal> {
        self.require_running()?;
        let stack = memory
            .call_stack(frame.rsp, STACK_WITH_FIFTH)
            .ok_or_else(CallRefusal::invalid_stack)?;
        if self.output == ConsoleOutput::Stream {
            return Err(CallRefusal::write_failed(
                RefusalReason::NotConsoleScreenBuffer,
            ));
        }
        self.synchronous_write(frame, memory, stack, WriteFormat::Utf16)
    }

    /// Queries the synthetic screen buffer's fixed output flags via an issued
    /// stdout handle. Only the guest's checked DWORD destination is written.
    pub fn get_console_mode(
        &self,
        frame: CallFrame,
        memory: &mut ConsoleGuestBytes<'_>,
    ) -> Result<CallOutcome<'static>, CallRefusal> {
        self.require_running()?;
        let stack = memory
            .call_stack(frame.rsp, STACK_PREFIX)
            .ok_or_else(CallRefusal::invalid_stack)?;
        self.stdout_handle(frame.rcx)?;
        match self.output {
            ConsoleOutput::Stream => {
                return Err(CallRefusal::write_failed(
                    RefusalReason::NotConsoleScreenBuffer,
                ));
            }
            ConsoleOutput::ScreenBuffer => {
                return Err(CallRefusal::write_failed(
                    RefusalReason::ConsoleModeNotGranted,
                ));
            }
            ConsoleOutput::ReadableScreenBuffer => {}
        }
        let (_, output) = memory.output_dword(frame.rdx, stack, RefusalReason::InvalidModeOutput)?;
        memory.writable[output].copy_from_slice(&FIXTURE_OUTPUT_MODE.to_le_bytes());
        Ok(CallOutcome::Returned { rax: 1, stdout: None })
    }

    /// Returns the synthetic session's granted output code page in EAX.
    /// The call has no arguments or guest-memory outputs.
    pub fn get_console_output_cp(
        &self,
        frame: CallFrame,
        memory: &ConsoleGuestBytes<'_>,
    ) -> Result<CallOutcome<'static>, CallRefusal> {
        self.require_running()?;
        memory
            .call_stack(frame.rsp, STACK_PREFIX)
            .ok_or_else(CallRefusal::invalid_stack)?;
        let page = self.console.output_code_page.ok_or(CallRefusal {
            reason: RefusalReason::ConsoleOutputCodePageNotGranted,
            rax: Some(0),
        })?;
        Ok(CallOutcome::Returned {
            rax: u64::from(page as u32),
            stdout: None,
        })
    }

    /// Binds the exact startup bytes to one aligned, read-only guest range.
    /// The caller supplies the backing and retains responsibility for its layout.
    pub fn bind_process_command_line(
        &mut self,
        memory: &ConsoleGuestBytes<'a>,
        address: u64,
    ) -> Result<(), RefusalReason> {
        self.console.require_running().map_err(RefusalReason::Fixture)?;
        if self.command_line.is_some() {
            return Err(RefusalReason::CommandLineAlreadyBound);
        }
        let units = self
            .console
            .command_line()
            .ok_or(RefusalReason::CommandLineUnavailable)?
            .raw_units();
        let (span, bytes) = Self::command_line_window(
            memory,
            address,
            size_of_val(units),
            2,
            self.ansi_command_line,
        )?;
        if !units
            .iter()
            .zip(bytes.as_chunks::<2>().0)
            .all(|(unit, encoded)| unit.to_le_bytes() == *encoded)
        {
            return Err(RefusalReason::InvalidCommandLineWindow);
        }
        self.command_line = Some((span, bytes));
        Ok(())
    }

    /// Binds the separately provisioned bytes for one explicit process ANSI page.
    /// Console session metadata cannot supply this selection.
    pub fn bind_process_ansi_command_line(
        &mut self,
        memory: &ConsoleGuestBytes<'a>,
        address: u64,
        page: ProcessAnsiCodePage,
    ) -> Result<(), RefusalReason> {
        self.console.require_running().map_err(RefusalReason::Fixture)?;
        if self.ansi_command_line.is_some() {
            return Err(RefusalReason::CommandLineAlreadyBound);
        }
        let encoded = self
            .console
            .command_line()
            .ok_or(RefusalReason::CommandLineUnavailable)?
            .encode_process_ansi(page)
            .map_err(|_| RefusalReason::InvalidCommandLineWindow)?;
        let (span, bytes) =
            Self::command_line_window(memory, address, encoded.bytes().len(), 1, self.command_line)?;
        if bytes != encoded.bytes() {
            return Err(RefusalReason::InvalidCommandLineWindow);
        }
        self.ansi_command_line = Some((span, bytes));
        Ok(())
    }

    fn command_line_window(
        memory: &ConsoleGuestBytes<'a>,
        address: u64,
        len: usize,
        alignment: u64,
        other: Option<(GuestSpan, &'a [u8])>,
    ) -> Result<(GuestSpan, &'a [u8]), RefusalReason> {
        let span = GuestSpan::new(address, len)
            .filter(|span| span.start % alignment == 0 && span.end <= GUEST_USER_END)
            .filter(|span| !other.is_some_and(|(other, _)| span.overlaps(other)))
            .ok_or(RefusalReason::InvalidCommandLineWindow)?;
        let bytes = memory
            .readonly_bytes(span)
            .ok_or(RefusalReason::InvalidCommandLineWindow)?;
        Ok((span, bytes))
    }

    /// Returns the bound process string's guest address in RAX.
    /// The zero-argument call requires the current view to retain the binding.
    pub fn get_command_line_w(
        &self,
        frame: CallFrame,
        memory: &ConsoleGuestBytes<'_>,
    ) -> Result<CallOutcome<'static>, CallRefusal> {
        self.get_bound_command_line(frame, memory, self.command_line)
    }

    /// Returns the bound process ANSI string's guest address in RAX.
    pub fn get_command_line_a(
        &self,
        frame: CallFrame,
        memory: &ConsoleGuestBytes<'_>,
    ) -> Result<CallOutcome<'static>, CallRefusal> {
        self.get_bound_command_line(frame, memory, self.ansi_command_line)
    }

    fn get_bound_command_line(
        &self,
        frame: CallFrame,
        memory: &ConsoleGuestBytes<'_>,
        binding: Option<(GuestSpan, &[u8])>,
    ) -> Result<CallOutcome<'static>, CallRefusal> {
        self.require_running()?;
        memory
            .call_stack(frame.rsp, STACK_PREFIX)
            .ok_or_else(CallRefusal::invalid_stack)?;
        let (span, bound) = binding.ok_or(CallRefusal {
            reason: RefusalReason::CommandLineUnavailable,
            rax: None,
        })?;
        // Compare borrowed slice identity. Only the guest address leaves this call.
        if !memory
            .readonly_bytes(span)
            .is_some_and(|bytes| core::ptr::eq(bytes, bound))
        {
            return Err(CallRefusal {
                reason: RefusalReason::InvalidCommandLineWindow,
                rax: None,
            });
        }
        Ok(CallOutcome::Returned {
            rax: span.start,
            stdout: None,
        })
    }

    /// Returns the current synthetic process identifier as a DWORD in EAX.
    pub fn get_current_process_id(
        &self,
        frame: CallFrame,
        memory: &ConsoleGuestBytes<'_>,
    ) -> Result<CallOutcome<'static>, CallRefusal> {
        self.require_running()?;
        memory
            .call_stack(frame.rsp, STACK_PREFIX)
            .ok_or_else(CallRefusal::invalid_stack)?;
        let id = self.process_id.ok_or(CallRefusal {
            reason: RefusalReason::ProcessIdUnavailable,
            rax: None,
        })?;
        Ok(CallOutcome::Returned {
            rax: u64::from(id.get()),
            stdout: None,
        })
    }

    /// Returns the configured thread identifier for this running fixture in EAX.
    pub fn get_current_thread_id(
        &self,
        frame: CallFrame,
        memory: &ConsoleGuestBytes<'_>,
    ) -> Result<CallOutcome<'static>, CallRefusal> {
        self.require_running()?;
        memory
            .call_stack(frame.rsp, STACK_PREFIX)
            .ok_or_else(CallRefusal::invalid_stack)?;
        let id = self.current_thread_id.ok_or(CallRefusal {
            reason: RefusalReason::ThreadIdUnavailable,
            rax: None,
        })?;
        Ok(CallOutcome::Returned {
            rax: u64::from(id.get()),
            stdout: None,
        })
    }

    /// Checks the fixture lifetime and frame for a read-only ABI query.
    pub fn check_read_only_call(
        &self,
        frame: CallFrame,
        memory: &ConsoleGuestBytes<'_>,
    ) -> Result<(), CallRefusal> {
        self.require_running()?;
        memory
            .call_stack(frame.rsp, STACK_PREFIX)
            .ok_or_else(CallRefusal::invalid_stack)?;
        Ok(())
    }

    /// Writes the value-only x64 STARTUPINFOW record into the fixture window.
    /// The PE resolver does not admit this call.
    pub fn get_startup_info_w(
        &self,
        frame: CallFrame,
        memory: &mut ConsoleGuestBytes<'_>,
    ) -> Result<CallOutcome<'static>, CallRefusal> {
        self.require_running()?;
        let stack = memory
            .call_stack(frame.rsp, STACK_PREFIX)
            .ok_or_else(CallRefusal::invalid_stack)?;
        if !self.unset_startup_info {
            return Err(CallRefusal {
                reason: RefusalReason::StartupInfoUnavailable,
                rax: None,
            });
        }
        if frame.rcx % STARTUP_INFO_W_ALIGN != 0 {
            return Err(CallRefusal {
                reason: RefusalReason::InvalidStartupInfoOutput,
                rax: None,
            });
        }
        let (_, output) = memory
            .output_span(
                frame.rcx,
                STARTUP_INFO_W_SIZE,
                stack,
                RefusalReason::InvalidStartupInfoOutput,
            )
            .map_err(|refusal| CallRefusal {
                rax: None,
                ..refusal
            })?;

        // cb is the only populated field. The rest includes the ABI padding.
        let mut record = [0; STARTUP_INFO_W_SIZE];
        record[0..4].copy_from_slice(&(STARTUP_INFO_W_SIZE as u32).to_le_bytes());
        memory.writable[output].copy_from_slice(&record);
        Ok(CallOutcome::ReturnedVoid)
    }

    /// Reads the last-error value of the running synthetic thread.
    pub fn get_last_error(
        &self,
        frame: CallFrame,
        memory: &ConsoleGuestBytes<'_>,
    ) -> Result<CallOutcome<'static>, CallRefusal> {
        self.check_read_only_call(frame, memory)?;
        Ok(CallOutcome::Returned {
            rax: u64::from(self.last_error),
            stdout: None,
        })
    }

    /// Sets the last-error value of the running synthetic thread from ECX.
    pub fn set_last_error(
        &mut self,
        frame: CallFrame,
        memory: &ConsoleGuestBytes<'_>,
    ) -> Result<CallOutcome<'static>, CallRefusal> {
        self.require_running()?;
        memory
            .call_stack(frame.rsp, STACK_PREFIX)
            .ok_or_else(CallRefusal::invalid_stack)?;
        self.last_error = frame.rcx as u32;
        Ok(CallOutcome::ReturnedVoid)
    }

    /// Reads the identifier through an issued query token, including for a
    /// terminated fixture retained by the harness.
    pub fn get_process_id(
        &self,
        frame: CallFrame,
        memory: &ConsoleGuestBytes<'_>,
    ) -> Result<CallOutcome<'static>, CallRefusal> {
        memory
            .call_stack(frame.rsp, STACK_PREFIX)
            .ok_or_else(CallRefusal::invalid_stack)?;
        self.require_process_query(frame.rcx)
            .map_err(CallRefusal::fixture_write_failed)?;
        let id = self
            .process_id
            .ok_or_else(|| CallRefusal::write_failed(RefusalReason::ProcessIdUnavailable))?;
        Ok(CallOutcome::Returned {
            rax: u64::from(id.get()),
            stdout: None,
        })
    }

    /// Observes one synthetic process through the existing local query token.
    /// A retained fixture may be inspected after ExitProcess by the harness.
    pub fn get_exit_code_process(
        &self,
        frame: CallFrame,
        memory: &mut ConsoleGuestBytes<'_>,
    ) -> Result<CallOutcome<'static>, CallRefusal> {
        let stack = memory
            .call_stack(frame.rsp, STACK_PREFIX)
            .ok_or_else(CallRefusal::invalid_stack)?;
        let status = self
            .process_exit_status(frame.rcx)
            .map_err(CallRefusal::fixture_write_failed)?;
        let (_, output) = memory.output_dword(frame.rdx, stack, RefusalReason::InvalidExitCodeOutput)?;
        memory.writable[output].copy_from_slice(&status.unwrap_or(STILL_ACTIVE).to_le_bytes());
        Ok(CallOutcome::Returned { rax: 1, stdout: None })
    }

    fn process_exit_status(&self, token: u64) -> Result<Option<u32>, FixtureError> {
        self.require_process_query(token)?;
        Ok(self.console.exit_status())
    }

    fn require_process_query(&self, token: u64) -> Result<(), FixtureError> {
        self.process_query
            .filter(|handle| handle.0 == token)
            .map(|_| ())
            .ok_or(FixtureError::InvalidHandle)
    }

    fn stdout_handle(&self, token: u64) -> Result<StdoutHandle, CallRefusal> {
        self.stdout
            .filter(|handle| handle.0 == token)
            .ok_or_else(|| CallRefusal::fixture_write_failed(FixtureError::InvalidHandle))
    }

    fn require_running(&self) -> Result<(), CallRefusal> {
        self.console.require_running().map_err(|error| CallRefusal {
            reason: RefusalReason::Fixture(error),
            rax: None,
        })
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

    fn synchronous_write(
        &mut self,
        frame: CallFrame,
        memory: &mut ConsoleGuestBytes<'_>,
        stack: GuestSpan,
        format: WriteFormat,
    ) -> Result<CallOutcome<'_>, CallRefusal> {
        let handle = self.stdout_handle(frame.rcx)?;
        let fifth = memory
            .read(stack)
            .and_then(|bytes| bytes.last_chunk::<8>())
            .ok_or_else(CallRefusal::invalid_stack)?;
        if u64::from_le_bytes(*fifth) != 0 {
            return Err(CallRefusal::write_failed(match format {
                WriteFormat::Bytes => RefusalReason::OverlappedIo,
                WriteFormat::Utf16 => RefusalReason::ReservedConsoleParameter,
            }));
        }

        let count = frame.r8 as u32 as usize;
        if count > MAX_CONSOLE_BYTES {
            return Err(CallRefusal::write_failed(RefusalReason::Fixture(
                FixtureError::OutputLimit,
            )));
        }
        let (out_span, out) =
            memory.output_dword(frame.r9, stack, RefusalReason::InvalidBytesWritten)?;

        let input_bytes = match format {
            WriteFormat::Bytes => count,
            WriteFormat::Utf16 => count * size_of::<u16>(),
        };
        let source = if input_bytes == 0 {
            &[]
        } else {
            let input = GuestSpan::new(frame.rdx, input_bytes)
                .ok_or_else(|| CallRefusal::write_failed(RefusalReason::InvalidInput))?;
            if out_span.overlaps(input) {
                return Err(CallRefusal::write_failed(RefusalReason::OverlappingOutput));
            }
            memory
                .read(input)
                .ok_or_else(|| CallRefusal::write_failed(RefusalReason::InvalidInput))?
        };

        let start = self.console.output().len();
        let written = match format {
            WriteFormat::Bytes => self
                .console
                .write_file(handle, source)
                .map_err(CallRefusal::fixture_write_failed)?,
            WriteFormat::Utf16 => self.append_console_text(handle, source)?,
        };

        // The count reports bytes for WriteFile and UTF-16 units for
        // WriteConsoleW. The event carries only the emitted transport bytes.
        let reported = match format {
            WriteFormat::Bytes => written,
            WriteFormat::Utf16 => count,
        };
        memory.writable[out].copy_from_slice(&(reported as u32).to_le_bytes());
        let stdout = (written != 0).then(|| &self.console.output()[start..start + written]);
        Ok(CallOutcome::Returned { rax: 1, stdout })
    }

    fn append_console_text(
        &mut self,
        handle: StdoutHandle,
        utf16: &[u8],
    ) -> Result<usize, CallRefusal> {
        let mut text = [0; MAX_CONSOLE_BYTES];
        let mut scratch = [0; 4];
        let mut written = 0;
        let units = utf16
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_le_bytes);
        for decoded in char::decode_utf16(units) {
            let scalar = decoded
                .map_err(|_| CallRefusal::write_failed(RefusalReason::InvalidUtf16))?;
            let encoded = scalar.encode_utf8(&mut scratch).as_bytes();
            let end = written + encoded.len();
            let Some(destination) = text.get_mut(written..end) else {
                return Err(CallRefusal::fixture_write_failed(FixtureError::OutputLimit));
            };
            destination.copy_from_slice(encoded);
            written = end;
        }
        self.console
            .write_file(handle, &text[..written])
            .map_err(CallRefusal::fixture_write_failed)
    }
}

#[cfg(test)]
mod tests;
