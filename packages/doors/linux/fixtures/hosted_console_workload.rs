//! Run hosted console, startup, and wait observations.

#![forbid(unsafe_code)]

mod hosted_console_workflow;
mod hosted_line_buffer;

use core::num::NonZeroUsize;
use hosted_console_workflow::{HostedWorkflow, WorkflowResult};
use hosted_line_buffer::{LineBuffer, LineStep};
use mrml_doors_common::console_bytes::append;
use mrml_doors_linux::{
    LinuxTermination, LinuxWaitStatus,
    auxiliary::{AuxiliaryEntry, AuxiliaryVector},
    console::{
        ConsoleDrive, ConsoleSession, ConsoleTerminalError, ConsoleTerminalState,
        ConsoleWriteFinish, ConsoleWriteSnapshot, ConsoleWriteState, HostedConsoleLifecycle,
    },
    descriptor::WriteByteCount,
    input::{
        ConsoleRead, ConsoleReadAvailability, ConsoleReadClose, ConsoleReadSession,
        ConsoleReadState, FiniteInput, InputPosition, SeekFrom,
    },
    startup::{
        HostedStartupRequest, StartupArgumentTable, StartupMetadataCopyError, StartupMetadataLayout,
    },
};

struct BufferedOutput<'a> {
    storage: &'a mut [u8],
    occupied: usize,
}

impl BufferedOutput<'_> {
    fn offer(&mut self, pending: &[u8], limit: usize) -> Option<WriteByteCount> {
        let prefix = &pending[..pending.len().min(limit)];
        let budget = self.storage.len();
        let end = append(self.storage, self.occupied, budget, prefix)?;
        let count = WriteByteCount::from_prefix_growth(
            pending.len() as u64,
            self.occupied as u64,
            end as u64,
        )?;
        self.occupied = end;
        Some(count)
    }

    fn offer_available(&mut self, pending: &[u8]) -> Option<WriteByteCount> {
        self.offer(pending, self.storage.len() - self.occupied)
    }

    fn drain_into(&mut self, destination: &mut [u8]) -> usize {
        let count = destination.len().min(self.occupied);
        destination[..count].copy_from_slice(&self.storage[..count]);
        self.storage.copy_within(count..self.occupied, 0);
        self.occupied -= count;
        count
    }

    fn bytes(&self) -> &[u8] {
        &self.storage[..self.occupied]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReadInterest {
    Idle,
    Armed,
    Ready,
    Eof,
}

#[derive(Debug, Eq, PartialEq)]
enum ReadyRead {
    Pending,
    Bytes(usize),
    Eof,
}

/// One caller owns both the queue and the writer's finish transition.
struct ReadyOutput<'a> {
    queue: BufferedOutput<'a>,
    interest: ReadInterest,
    finished: bool,
}

impl<'a> ReadyOutput<'a> {
    fn new(storage: &'a mut [u8]) -> Self {
        Self {
            queue: BufferedOutput {
                storage,
                occupied: 0,
            },
            interest: ReadInterest::Idle,
            finished: false,
        }
    }

    fn arm_read(&mut self) {
        if self.interest == ReadInterest::Idle {
            self.interest = ReadInterest::Armed;
            self.mark_readable();
        }
    }

    fn offer_available(&mut self, bytes: &[u8]) -> Option<WriteByteCount> {
        if self.finished {
            return None;
        }
        let count = self.queue.offer_available(bytes)?;
        self.mark_readable();
        Some(count)
    }

    fn finish_with(&mut self, finish: impl FnOnce() -> ConsoleWriteFinish) -> ConsoleWriteFinish {
        let result = finish();
        if result == ConsoleWriteFinish::Finished {
            self.finished = true;
            self.mark_readable();
        }
        result
    }

    fn read_ready(&mut self, destination: &mut [u8]) -> ReadyRead {
        if destination.is_empty() || self.interest != ReadInterest::Ready {
            return ReadyRead::Pending;
        }
        let count = self.queue.drain_into(destination);
        if count == 0 {
            debug_assert!(self.finished);
            self.interest = ReadInterest::Eof;
            ReadyRead::Eof
        } else {
            self.interest = ReadInterest::Idle;
            ReadyRead::Bytes(count)
        }
    }

    fn mark_readable(&mut self) {
        if self.interest == ReadInterest::Armed && (self.finished || self.queue.occupied != 0) {
            self.interest = ReadInterest::Ready;
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ViewRegistration {
    stream: usize,
    generation: u64,
}

#[derive(Debug, Eq, PartialEq)]
enum DispatchTurn {
    Discarded(ViewRegistration),
    Read(ViewRegistration, ReadyRead),
}

/// A fixture view owns the two queues and the lifetime of their registrations.
/// Notices are local to this owner and contain no snapshot of bytes or EOF.
struct HostedOutputView<'a> {
    sinks: [ReadyOutput<'a>; 2],
    active: [Option<ViewRegistration>; 2],
    pending: [Option<ViewRegistration>; 2],
    generation: u64,
}

impl<'a> HostedOutputView<'a> {
    fn new(sinks: [ReadyOutput<'a>; 2]) -> Self {
        Self {
            sinks,
            active: [None; 2],
            pending: [None; 2],
            generation: 0,
        }
    }

    fn arm(&mut self, stream: usize) {
        self.generation = self
            .generation
            .checked_add(1)
            .expect("view generations exhausted");
        self.active[stream] = Some(ViewRegistration {
            stream,
            generation: self.generation,
        });
        self.sinks[stream].arm_read();
    }

    fn disconnect(&mut self, stream: usize) {
        // The next registration can still observe queued bytes or producer finish.
        self.active[stream] = None;
    }

    fn ready_notice(&self, stream: usize) -> Option<ViewRegistration> {
        if self.sinks[stream].interest == ReadInterest::Ready {
            self.active[stream]
        } else {
            None
        }
    }

    fn queue_ready(&mut self, stream: usize) {
        let Some(notice) = self.ready_notice(stream) else {
            return;
        };
        if self
            .pending
            .iter()
            .flatten()
            .any(|queued| queued.stream == stream)
        {
            return;
        }
        let slot = self
            .pending
            .iter_mut()
            .find(|slot| slot.is_none())
            .expect("view keeps at most one notice per stream");
        *slot = Some(notice);
    }

    fn take_notice(&mut self) -> Option<ViewRegistration> {
        let notice = self.pending[0].take()?;
        self.pending[0] = self.pending[1].take();
        Some(notice)
    }

    fn dispatch_turn(&mut self, destinations: &mut [&mut [u8]; 2]) -> Option<DispatchTurn> {
        let notice = self.take_notice()?;
        Some(self.dispatch_notice(notice, destinations))
    }

    fn dispatch_notice(
        &mut self,
        notice: ViewRegistration,
        destinations: &mut [&mut [u8]; 2],
    ) -> DispatchTurn {
        let stream = notice.stream;
        if let Some(read) = self.dispatch(notice, destinations[stream]) {
            DispatchTurn::Read(notice, read)
        } else {
            // A replacement can already be ready. Queue it behind the peer.
            self.queue_ready(stream);
            DispatchTurn::Discarded(notice)
        }
    }

    fn dispatch(
        &mut self,
        notice: ViewRegistration,
        destination: &mut [u8],
    ) -> Option<ReadyRead> {
        let stream = notice.stream;
        if self.active[stream] != Some(notice) {
            return None;
        }
        let read = self.sinks[stream].read_ready(destination);
        if read != ReadyRead::Pending {
            self.disconnect(stream);
        }
        Some(read)
    }
}

fn with_notice_relay(
    consume: impl FnOnce(
        std::sync::mpsc::SyncSender<ViewRegistration>,
        std::sync::mpsc::Receiver<ViewRegistration>,
    ) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    use std::{sync::mpsc::sync_channel, thread};

    thread::scope(|threads| {
        let (submit, submitted) = sync_channel::<ViewRegistration>(0);
        let (deliver, delivered) = sync_channel(1);
        let relay = threads.spawn(move || {
            for notice in submitted {
                if deliver.send(notice).is_err() {
                    break;
                }
            }
        });

        let result = consume(submit, delivered);
        relay.join().map_err(|_| "hosted notice relay panicked")?;
        result
    })
}

#[cfg(not(test))]
struct Transfer {
    initially_offered: usize,
    initially_accepted: usize,
    pending_at_pause: usize,
    resumed: usize,
}

#[cfg(not(test))]
fn forward_with_pause(
    input: &mut FiniteInput<'_>,
    scratch: &mut [u8],
    output: &mut BufferedOutput<'_>,
) -> Result<Transfer, &'static str> {
    let mut session = ConsoleSession::new(input, scratch).ok_or("empty console scratch")?;
    let first = session
        .drive(|pending| output.offer(pending, 2))
        .map_err(|_| "first write was rejected")?;
    let ConsoleDrive::Progress(first_count) = first else {
        return Err("expected a short write");
    };
    let initially_accepted = first_count.get() as usize;
    let pending_at_pause = session.pending_write_len();
    if pending_at_pause == 0 {
        return Err("first write drained the entire request");
    }

    let paused = session
        .drive(|pending| output.offer(pending, 0))
        .map_err(|_| "paused writer rejected the pending bytes")?;
    if paused != ConsoleDrive::WouldBlock || session.pending_write_len() != pending_at_pause {
        return Err("pause did not retain the unwritten suffix");
    }

    let before_resume = output.occupied;
    let suffix = session
        .cancel_pending_write()
        .ok_or("paused write had no suffix to cancel")?;
    if suffix.len() != pending_at_pause {
        return Err("cancellation returned the wrong suffix length");
    }
    output
        .offer(suffix, suffix.len())
        .ok_or("ready writer rejected the cancelled suffix")?;
    if output.occupied - before_resume != pending_at_pause {
        return Err("ready writer did not accept the cancelled suffix");
    }

    drain_and_finish(&mut session, output)?;

    Ok(Transfer {
        initially_offered: initially_accepted + pending_at_pause,
        initially_accepted,
        pending_at_pause,
        resumed: output.occupied - before_resume,
    })
}

fn drain_and_finish(
    session: &mut ConsoleSession<'_, '_>,
    output: &mut BufferedOutput<'_>,
) -> Result<(), &'static str> {
    loop {
        let mut offered = false;
        let result = session
            .drive(|pending| {
                offered = true;
                output.offer(pending, pending.len())
            })
            .map_err(|_| "ready writer rejected the pending bytes")?;
        match result {
            ConsoleDrive::Progress(_) => {}
            ConsoleDrive::WouldBlock => return Err("ready writer made no progress"),
            ConsoleDrive::Eof if !offered => break,
            ConsoleDrive::Eof => return Err("EOF offered bytes to the writer"),
        }
    }

    if session.status()
        != (ConsoleWriteSnapshot {
            state: ConsoleWriteState::EofObserved,
            pending_bytes: 0,
        })
    {
        return Err("drained writer did not report observed EOF");
    }

    if session.finish_write() != ConsoleWriteFinish::Finished {
        return Err("could not finish the drained console write side");
    }

    Ok(())
}

#[cfg(not(test))]
fn offset_bytes(snapshot: InputPosition) -> Result<[u8; 8], &'static str> {
    let mut bytes = [0; 8];
    snapshot
        .write_seek_offset_le(&mut bytes)
        .ok_or("no seekable input offset")?;
    Ok(bytes)
}

#[cfg(not(test))]
fn run_workload(
    observe_wait: impl FnOnce() -> Option<LinuxWaitStatus>,
) -> Result<(), &'static str> {
    let mut input = FiniteInput::new_seekable(b"#hello\n");
    input
        .seek(SeekFrom::Start(1))
        .map_err(|_| "initial seek failed")?;
    let snapshot = input.position();

    let mut scratch = [0; 4];
    let mut storage = [0; 6];
    let mut output = BufferedOutput {
        storage: &mut storage,
        occupied: 0,
    };
    let transfer = forward_with_pause(&mut input, &mut scratch, &mut output)?;
    let snapshot = offset_bytes(snapshot)?;
    let current = offset_bytes(input.position())?;

    let Some(LinuxWaitStatus::Terminated(LinuxTermination::Exited(code))) = observe_wait() else {
        return Err("lifecycle observer did not supply a normal exit");
    };
    if code != 0 {
        return Err("lifecycle observer reported an unsuccessful exit");
    }

    let text = core::str::from_utf8(output.bytes()).map_err(|_| "output is not UTF-8")?;
    println!(
        "short write: {}/{} bytes",
        transfer.initially_accepted, transfer.initially_offered
    );
    println!("would block: {} bytes pending", transfer.pending_at_pause);
    println!("resumed: {} bytes", transfer.resumed);
    println!("snapshot: {snapshot:02x?}");
    println!("EOF: {} bytes, position {current:02x?}", output.occupied);
    println!("console: {text:?}");
    println!("wait: exited {code}");
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TerminalResult {
    read: ConsoleReadState,
    write: ConsoleWriteSnapshot,
    wait: LinuxTermination,
}

fn terminal_error_message(error: ConsoleTerminalError) -> &'static str {
    match error {
        ConsoleTerminalError::PendingDrain => {
            "terminal result requires both console sides to close"
        }
        ConsoleTerminalError::MissingWait => "terminal result requires a wait observation",
        ConsoleTerminalError::NonterminalWait => {
            "terminal result requires a terminating wait observation"
        }
        ConsoleTerminalError::AlreadyRecorded => "terminal result was already observed",
    }
}

enum CloseOrder {
    ReadFirst,
    WriteFirst,
}

fn run_duplex(
    order: CloseOrder,
    observe_wait: impl FnOnce() -> Option<LinuxWaitStatus>,
) -> Result<TerminalResult, &'static str> {
    let mut read_input = FiniteInput::new_seekable(b"abc");
    let mut write_input = FiniteInput::new(b"XYZ");
    let mut scratch = [0; 3];
    let mut storage = [b'.'; 4];
    let mut output = BufferedOutput {
        storage: &mut storage,
        occupied: 0,
    };
    let mut writer =
        ConsoleSession::new(&mut write_input, &mut scratch).ok_or("empty duplex write scratch")?;
    let one = ConsoleReadAvailability::Ready(NonZeroUsize::MIN);
    let ready = ConsoleReadAvailability::Ready(NonZeroUsize::new(3).unwrap());
    let mut read_bytes = *b"...";
    {
        let mut reader = ConsoleReadSession::new(&mut read_input);
        let open_write = ConsoleWriteSnapshot {
            state: ConsoleWriteState::Open,
            pending_bytes: 0,
        };
        if reader.status() != ConsoleReadState::Open || writer.status() != open_write {
            return Err("initial duplex status was not open");
        }
        if !matches!(
            reader.read_into(&mut read_bytes, one),
            ConsoleRead::Progress(count) if count.get() == 1
        ) || read_bytes != *b"a.."
        {
            return Err("initial duplex read did not make short progress");
        }
        let initial_write = writer
            .drive(|bytes| output.offer(bytes, 1))
            .map_err(|_| "initial duplex writer rejected output")?;
        if !matches!(initial_write, ConsoleDrive::Progress(count) if count.get() == 1)
            || output.bytes() != b"X"
        {
            return Err("initial duplex write did not make short progress");
        }
        if reader.read_into(&mut read_bytes[1..], ConsoleReadAvailability::WouldBlock)
            != ConsoleRead::WouldBlock
            || read_bytes != *b"a.."
        {
            return Err("temporarily unavailable duplex input changed data");
        }
        let paused_write = writer
            .drive(|bytes| output.offer(bytes, 0))
            .map_err(|_| "paused duplex writer rejected output")?;
        if paused_write != ConsoleDrive::WouldBlock
            || writer.pending_write_len() != 2
            || output.bytes() != b"X"
        {
            return Err("duplex backpressure changed pending output");
        }
        let paused = ConsoleWriteSnapshot {
            state: ConsoleWriteState::LastDriveWouldBlock,
            pending_bytes: 2,
        };
        if reader.status() != ConsoleReadState::LastReadWouldBlock || writer.status() != paused {
            return Err("duplex status did not retain the past pause");
        }
        if matches!(order, CloseOrder::ReadFirst)
            && (reader.close() != ConsoleReadClose::Closed
                || reader.status() != ConsoleReadState::Closed
                || writer.status() != paused)
        {
            return Err("closing input changed the observed pending output");
        }

        let resumed_write = writer
            .drive(|bytes| output.offer(bytes, bytes.len()))
            .map_err(|_| "resumed duplex writer rejected output")?;
        if !matches!(resumed_write, ConsoleDrive::Progress(count) if count.get() == 2)
            || writer.status() != open_write
            || output.bytes() != b"XYZ"
        {
            return Err("duplex retry did not clear the observed pause and pending bytes");
        }
        drain_and_finish(&mut writer, &mut output)?;
        let finished = ConsoleWriteSnapshot {
            state: ConsoleWriteState::Finished,
            pending_bytes: 0,
        };
        if writer.status() != finished {
            return Err("duplex write side did not report a drained finish");
        }
        if output.bytes() != b"XYZ" {
            return Err("duplex writer lost pending output during closure");
        }

        if matches!(order, CloseOrder::WriteFirst) {
            if reader.status() != ConsoleReadState::LastReadWouldBlock {
                return Err("finishing output changed the read observation");
            }
            if !matches!(
                reader.read_into(&mut read_bytes[1..], one),
                ConsoleRead::Progress(count) if count.get() == 1
            ) || read_bytes != *b"ab."
                || reader.status() != ConsoleReadState::Open
            {
                return Err("read side failed to advance after write finish");
            }
            if reader.close() != ConsoleReadClose::Closed {
                return Err("could not close the duplex read side after write finish");
            }
        }
    }

    let expected_offset = match order {
        CloseOrder::ReadFirst => 1,
        CloseOrder::WriteFirst => 2,
    };
    if read_input.position()
        != (InputPosition::Seekable {
            offset: expected_offset,
        })
    {
        return Err("duplex reader did not retain its owned cursor");
    }
    read_input
        .seek(SeekFrom::Start(1))
        .map_err(|_| "could not reposition the caller's duplex input")?;
    let mut lifecycle =
        HostedConsoleLifecycle::new(ConsoleReadSession::new(&mut read_input), writer);
    let mut replay = *b"...";
    if lifecycle.read_status() != ConsoleReadState::Open
        || !matches!(
            lifecycle.read_into(&mut replay, ready),
            ConsoleRead::Progress(count) if count.get() == 2
        )
        || replay != *b"bc."
        || lifecycle.read_status() != ConsoleReadState::Open
        || lifecycle.read_into(&mut replay[2..], ready) != ConsoleRead::Eof
        || lifecycle.read_status() != ConsoleReadState::EofObserved
        || lifecycle.close_read() != ConsoleReadClose::Closed
        || lifecycle.read_status() != ConsoleReadState::Closed
    {
        return Err("reopened duplex input did not read and close at its own EOF");
    }

    lifecycle
        .observe_terminal(observe_wait)
        .map_err(terminal_error_message)?;
    let ConsoleTerminalState::Completed(wait) = lifecycle.terminal_status() else {
        return Err("terminal lifecycle did not retain its observation");
    };
    Ok(TerminalResult {
        read: lifecycle.read_status(),
        write: lifecycle.write_status(),
        wait,
    })
}

#[cfg(not(test))]
fn print_duplex() -> Result<(), &'static str> {
    for (order, label, exit) in [
        (CloseOrder::ReadFirst, "read-first", 7),
        (CloseOrder::WriteFirst, "write-first", 9),
    ] {
        let result = run_duplex(order, || LinuxWaitStatus::from_raw(exit << 8))?;
        let LinuxTermination::Exited(code) = result.wait else {
            return Err("duplex lifecycle observer did not supply a normal exit");
        };
        println!(
            "Duplex {label}: short read/write, paused, peer advanced, reopened bc, wait exited {code}"
        );
    }
    Ok(())
}

#[cfg(not(test))]
fn print_terminal_summary(wait: Option<LinuxWaitStatus>) -> Result<(), &'static str> {
    let result = run_duplex(CloseOrder::ReadFirst, || wait)?;
    let (kind, value) = match result.wait {
        LinuxTermination::Exited(code) => ("exited", code),
        LinuxTermination::Signaled(signal) => ("signaled", signal.get()),
    };
    println!(
        "Terminal result: read {:?}, write {:?}, pending {}, wait {kind} {value}",
        result.read, result.write.state, result.write.pending_bytes
    );
    Ok(())
}

#[derive(Debug, Eq, PartialEq)]
struct StartupSummary {
    arguments: usize,
    environment: usize,
    directory_bytes: usize,
    table_bytes: usize,
}

fn read_startup_summary(
    request: &HostedStartupRequest,
    arguments: &[&[u8]],
    environment: &[&[u8]],
    directory: &[u8],
    window: &[u8],
) -> Result<StartupSummary, &'static str> {
    if !request.arguments().eq(arguments.iter().copied())
        || !request.environment().eq(environment.iter().copied())
        || request.current_directory() != directory
    {
        return Err("startup snapshot did not preserve its original bytes");
    }

    let table = request
        .argument_table(window, 0)
        .ok_or("startup argument table did not fit")?;
    let summary = StartupSummary {
        arguments: table.argv().len() / StartupArgumentTable::WORD_BYTES,
        environment: table.envp().len() / StartupArgumentTable::WORD_BYTES,
        directory_bytes: request.current_directory().len(),
        table_bytes: table.prefix().len(),
    };
    if summary.arguments != arguments.len() || summary.environment != environment.len() {
        return Err("startup argument table disagreed with the snapshot counts");
    }
    Ok(summary)
}

fn run_startup_sessions() -> Result<[StartupSummary; 2], &'static str> {
    let first_arguments: &[&[u8]] = &[b"fixture", b""];
    let first_environment: &[&[u8]] = &[b"MODE=\x80"];
    let first_directory = b"/one/\x81";
    let second_arguments: &[&[u8]] = &[b"\xfd"];
    let second_environment: &[&[u8]] = &[b"Mode=", b"EMPTY=", b"MODE=\xfe=two"];
    let second_directory = b"/work/two/\x82";

    let first = HostedStartupRequest::new(first_arguments, first_environment, first_directory)
        .map_err(|_| "first startup request was refused")?;
    let second = HostedStartupRequest::new(second_arguments, second_environment, second_directory)
        .map_err(|_| "second startup request was refused")?;
    let window = [0x5a; 56];
    let read_first = || {
        read_startup_summary(
            &first,
            first_arguments,
            first_environment,
            first_directory,
            &window,
        )
    };
    let read_second = || {
        read_startup_summary(
            &second,
            second_arguments,
            second_environment,
            second_directory,
            &window,
        )
    };

    let first_summary = read_first()?;
    let second_summary = read_second()?;
    let tight_window = &window[..first_summary.table_bytes];
    if first.argument_table(tight_window, 0).is_none()
        || second.argument_table(tight_window, 0).is_some()
    {
        return Err("startup table capacity did not follow each request's counts");
    }
    if read_second()? != second_summary || read_first()? != first_summary {
        return Err("reordered startup reads did not preserve each summary");
    }
    Ok([first_summary, second_summary])
}

#[cfg(not(test))]
fn print_startup_sessions() -> Result<(), &'static str> {
    for (index, summary) in run_startup_sessions()?.iter().enumerate() {
        println!(
            "Startup {}: arguments {}, environment {}, directory bytes {}, table bytes {}",
            index + 1,
            summary.arguments,
            summary.environment,
            summary.directory_bytes,
            summary.table_bytes,
        );
    }
    Ok(())
}

fn check_startup_metadata_copy<const N: usize>(
    window: &mut [u8; N],
    request: &HostedStartupRequest,
    auxiliary: &AuxiliaryVector<'_>,
    marker: u8,
) -> Result<(usize, usize), &'static str> {
    let layout = |start| {
        StartupMetadataLayout::in_slice(
            window,
            start,
            request.arguments().len(),
            request.environment().len(),
            auxiliary,
        )
        .ok_or("hosted metadata fixture does not fit")
    };
    let source = layout(0)?;
    let overlapping = layout(16)?;
    let destination = layout(96)?;
    let source_range = source.extent();
    let target_range = destination.extent();

    // Use opaque marker bytes, independent of the request's argument strings.
    for (index, byte) in window[source_range].iter_mut().enumerate() {
        *byte = marker.wrapping_add(index as u8);
    }
    let before = *window;
    if source.copy_within(window, &overlapping) != Err(StartupMetadataCopyError::OverlappingExtents)
        || *window != before
    {
        return Err("overlapping metadata copy was not refused without changes");
    }
    if source.copy_within(&mut window[..target_range.end - 1], &destination)
        != Err(StartupMetadataCopyError::ShortWindow)
        || *window != before
    {
        return Err("short metadata copy was not refused without changes");
    }

    source
        .copy_within(&mut window[..target_range.end], &destination)
        .map_err(|_| "metadata retry did not fit its exact local window")?;
    let expected = source
        .view(&before)
        .ok_or("source metadata view was absent")?;
    if destination.view(window) != Some(expected)
        || window[..target_range.start] != before[..target_range.start]
        || window[target_range.end..] != before[target_range.end..]
    {
        return Err("metadata copy did not preserve bytes and window bounds");
    }
    Ok((expected.0.len(), expected.1.len()))
}

fn check_startup_copy_session_switches() -> Result<(), &'static str> {
    let requests = [
        HostedStartupRequest::new(&[b"\xff"], &[b"MODE=\x80"], b"/one"),
        HostedStartupRequest::new(&[b"\xfe"], &[b"MODE=\x81"], b"/two"),
    ];
    let auxiliary =
        AuxiliaryVector::new(&[AuxiliaryEntry::Null]).ok_or("auxiliary fixture was invalid")?;
    // These are different, opaque caller records with the same planned shape.
    let records: [[u8; 56]; 2] = [
        core::array::from_fn(|index| 0xff - index as u8),
        core::array::from_fn(|index| 0x80 + index as u8),
    ];
    let mut windows = [[0x51; 128], [0x62; 128]];
    let plan = |index: usize, start| {
        let request = requests[index]
            .as_ref()
            .map_err(|_| "startup session request was invalid")?;
        StartupMetadataLayout::in_slice(
            &windows[index],
            start,
            request.arguments().len(),
            request.environment().len(),
            &auxiliary,
        )
        .ok_or("startup session layout did not fit")
    };
    let layouts = [(plan(0, 0)?, plan(0, 64)?), (plan(1, 0)?, plan(1, 64)?)];

    for (index, (source, _)) in layouts.iter().enumerate() {
        if source.extent().len() != records[index].len() {
            return Err("startup session record had the wrong size");
        }
        windows[index][source.extent()].copy_from_slice(&records[index]);
    }

    let mismatched = StartupMetadataLayout::in_slice(&windows[0], 64, 2, 0, &auxiliary)
        .ok_or("mismatched startup layout did not fit")?;
    let before = windows;
    let (first_source, first_destination) = layouts[0];
    if first_source.copy_within(&mut windows[0], &mismatched)
        != Err(StartupMetadataCopyError::LayoutMismatch)
        || windows != before
    {
        return Err("different slot counts did not leave both session windows intact");
    }
    if StartupMetadataLayout::in_slice(&[], 0, 0, 0, &auxiliary).is_some()
        || first_source.copy_within(&mut windows[0][..0], &first_destination)
            != Err(StartupMetadataCopyError::ShortWindow)
        || windows != before
    {
        return Err("empty window did not leave both session windows intact");
    }

    let mut expected = before;
    for index in [0, 1, 0] {
        let (source, destination) = layouts[index];
        let target = destination.extent();
        // Clear the selected destination so returning to it requires a real copy.
        windows[index][target.clone()].fill(0);
        source
            .copy_within(&mut windows[index][..target.end], &destination)
            .map_err(|_| "startup session copy did not fit its exact window")?;
        expected[index][target].copy_from_slice(&records[index]);
        if windows != expected {
            return Err("startup session copy changed bytes outside its own destination");
        }
    }
    Ok(())
}

fn run_startup_metadata_copy() -> Result<[(usize, usize); 2], &'static str> {
    check_startup_copy_session_switches()?;
    let first = HostedStartupRequest::new(&[b"\xff", b""], &[b"MODE=\x80"], b"/one")
        .map_err(|_| "populated startup request was refused")?;
    let empty = HostedStartupRequest::new(&[], &[], b"/two")
        .map_err(|_| "empty startup request was refused")?;
    let populated_aux = AuxiliaryVector::new(&[AuxiliaryEntry::PageSize4KiB, AuxiliaryEntry::Null])
        .ok_or("populated auxiliary fixture was invalid")?;
    let empty_aux = AuxiliaryVector::new(&[AuxiliaryEntry::Null])
        .ok_or("empty auxiliary fixture was invalid")?;
    let mut first_window = [0x53; 181];
    let mut second_window = [0x64; 141];

    let populated = check_startup_metadata_copy(&mut first_window, &first, &populated_aux, 0xff)?;
    let retained = first_window;
    let second = check_startup_metadata_copy(&mut second_window, &empty, &empty_aux, 0x80)?;
    if first_window != retained {
        return Err("peer metadata copy changed the first session's window");
    }
    Ok([populated, second])
}

#[cfg(not(test))]
fn print_startup_metadata_copy() -> Result<(), &'static str> {
    for (index, (arguments, auxiliary)) in run_startup_metadata_copy()?.iter().enumerate() {
        println!(
            "Startup metadata {}: argument bytes {}, auxiliary bytes {}",
            index + 1,
            arguments,
            auxiliary
        );
    }
    Ok(())
}

#[derive(Debug, Eq, PartialEq)]
struct WorkflowSummary {
    startup_bytes: usize,
    output_bytes: usize,
    result: WorkflowResult,
}

fn read_workflow_input(
    console: &mut HostedConsoleLifecycle<'_, '_, '_>,
    read: &mut [u8; 2],
    expected: &[u8],
) -> Result<(), &'static str> {
    let ready = ConsoleReadAvailability::Ready(NonZeroUsize::new(read.len()).unwrap());
    if !matches!(
        console.read_into(read, ready),
        ConsoleRead::Progress(count) if count.get() as usize == expected.len()
    ) || &read[..expected.len()] != expected
        || console.close_read() != ConsoleReadClose::Closed
    {
        return Err("hosted workflow did not read and close its own input");
    }
    Ok(())
}

fn run_startup_to_result() -> Result<[WorkflowSummary; 2], &'static str> {
    let first_request = HostedStartupRequest::new(&[b"tool", b"\xff"], &[b"MODE=\x80"], b"/one")
        .map_err(|_| "first startup request was refused")?;
    let peer_request = HostedStartupRequest::new(&[b"\xfe"], &[], b"/two")
        .map_err(|_| "peer startup request was refused")?;

    let mut first_input = FiniteInput::new(b"in");
    let mut first_output = FiniteInput::new(b"abc");
    let mut first_scratch = [0x53; 4];
    let first_console = HostedConsoleLifecycle::new(
        ConsoleReadSession::new(&mut first_input),
        ConsoleSession::new(&mut first_output, &mut first_scratch[..3]).unwrap(),
    );
    let mut first = HostedWorkflow::prepare(&first_request, &[0; 48], first_console)
        .map_err(|_| "first startup table did not fit")?;
    let mut peer_input = FiniteInput::new(b"q");
    let mut peer_output = FiniteInput::new(b"xyz");
    let mut peer_scratch = [0x64; 3];
    let peer_console = HostedConsoleLifecycle::new(
        ConsoleReadSession::new(&mut peer_input),
        ConsoleSession::new(&mut peer_output, &mut peer_scratch[..2]).unwrap(),
    );
    let mut peer = HostedWorkflow::prepare(&peer_request, &[0; 32], peer_console)
        .map_err(|_| "peer startup table did not fit")?;

    read_workflow_input(&mut first.console, &mut [0; 2], b"in")?;
    read_workflow_input(&mut peer.console, &mut [0; 2], b"q")?;

    let mut first_storage = [b'.'; 4];
    let mut first_sink = BufferedOutput {
        storage: &mut first_storage,
        occupied: 0,
    };
    let first_startup_bytes = first.table.prefix().len();
    let peer_before = (peer.console.terminal_status(), peer.console.write_status());
    let first_writes = core::cell::Cell::new(0);
    let first_result = first
        .finish(
            NonZeroUsize::new(4).unwrap(),
            |bytes| {
                let call = first_writes.get();
                first_writes.set(call + 1);
                let limit = [1, 0, 2].get(call).copied()?;
                first_sink.offer(bytes, limit)
            },
            || {
                if first_writes.get() == 3 {
                    LinuxWaitStatus::from_raw(7 << 8)
                } else {
                    None
                }
            },
        )
        .map_err(|_| "first hosted workflow did not complete after retry")?;
    if (peer.console.terminal_status(), peer.console.write_status()) != peer_before
        || first_sink.bytes() != b"abc"
        || first_sink.storage[3] != b'.'
        || first_scratch[3] != 0x53
    {
        return Err("first hosted workflow changed peer state or copied the wrong output");
    }

    let mut peer_storage = [b'.'; 4];
    let mut peer_sink = BufferedOutput {
        storage: &mut peer_storage,
        occupied: 0,
    };
    let peer_startup_bytes = peer.table.prefix().len();
    let mut peer_writes = 0;
    let peer_result = peer
        .finish(
            NonZeroUsize::new(2).unwrap(),
            |bytes| {
                let limit = [1, 0].get(peer_writes).copied()?;
                peer_writes += 1;
                peer_sink.offer(bytes, limit)
            },
            || panic!("budget cancellation must not invoke wait"),
        )
        .map_err(|_| "peer hosted workflow did not cancel at its budget")?;
    let mut unread = [0];
    if peer_writes != 2
        || peer_sink.bytes() != b"x"
        || peer_sink.storage[1..] != *b"..."
        || peer_scratch[2] != 0x64
        || peer_output.read_into(&mut unread).get() != 1
        || unread != *b"z"
        || first_input.read_into(&mut unread).get() != 0
        || peer_input.read_into(&mut unread).get() != 0
        || !first_request.arguments().eq([&b"tool"[..], &b"\xff"[..]])
        || !peer_request.arguments().eq([&b"\xfe"[..]])
    {
        return Err("hosted workflow did not preserve the caller's independent backing");
    }

    Ok([
        WorkflowSummary {
            startup_bytes: first_startup_bytes,
            output_bytes: first_sink.occupied,
            result: first_result,
        },
        WorkflowSummary {
            startup_bytes: peer_startup_bytes,
            output_bytes: peer_sink.occupied,
            result: peer_result,
        },
    ])
}

#[cfg(not(test))]
fn print_startup_to_result() -> Result<(), &'static str> {
    for (index, summary) in run_startup_to_result()?.into_iter().enumerate() {
        let session = index + 1;
        let WorkflowSummary {
            startup_bytes,
            output_bytes,
            result,
        } = summary;
        match result {
            WorkflowResult::Completed(LinuxTermination::Exited(code)) => println!(
                "Hosted workflow {session}: startup bytes {startup_bytes}, output bytes {output_bytes}, exited {code}"
            ),
            WorkflowResult::Completed(LinuxTermination::Signaled(signal)) => println!(
                "Hosted workflow {session}: startup bytes {startup_bytes}, output bytes {output_bytes}, signaled {}",
                signal.get()
            ),
            WorkflowResult::Cancelled(receipt) => println!(
                "Hosted workflow {session}: startup bytes {startup_bytes}, output bytes {output_bytes}, cancelled pending bytes {}",
                receipt.discarded_pending_bytes
            ),
        }
    }
    Ok(())
}

#[derive(Debug, Eq, PartialEq)]
struct WorkerIo {
    stdin: [u8; 3],
    stdout: [u8; 3],
    stderr: [u8; 1],
    completion: LinuxTermination,
}

fn read_worker_input(reader: &mut ConsoleReadSession<'_, '_>) -> Result<[u8; 3], &'static str> {
    let one = ConsoleReadAvailability::Ready(NonZeroUsize::MIN);
    let two = ConsoleReadAvailability::Ready(NonZeroUsize::new(2).unwrap());
    let mut input = *b"....";

    if reader.read_into(&mut input[..0], one) != ConsoleRead::NoRequest || input != *b"...." {
        return Err("empty stdin request changed the input buffer");
    }
    if !matches!(reader.read_into(&mut input, one), ConsoleRead::Progress(n) if n.get() == 1)
        || reader.read_into(&mut input[1..], ConsoleReadAvailability::WouldBlock)
            != ConsoleRead::WouldBlock
        || input != *b"a..."
    {
        return Err("stdin did not retain its unread bytes during the pause");
    }
    if !matches!(reader.read_into(&mut input[1..], two), ConsoleRead::Progress(n) if n.get() == 2)
        || reader.read_into(&mut input[3..], one) != ConsoleRead::Eof
        || input != *b"abc."
    {
        return Err("stdin did not resume through its own EOF");
    }
    Ok([input[0], input[1], input[2]])
}

fn run_worker_io(
    observe_wait: impl FnOnce() -> Option<LinuxWaitStatus>,
) -> Result<WorkerIo, &'static str> {
    let mut admitted = FiniteInput::new(b"abc");
    let mut reader = ConsoleReadSession::new(&mut admitted);
    let stdin = read_worker_input(&mut reader)?;

    // The hosted worker echoes the bytes it read and supplies a separate diagnostic.
    let mut echo = FiniteInput::new(&stdin);
    let mut scratch = [0; 3];
    let writer = ConsoleSession::new(&mut echo, &mut scratch).unwrap();
    let mut console = HostedConsoleLifecycle::new(reader, writer);
    if console.close_read() != ConsoleReadClose::Closed {
        return Err("worker stdin was already closed");
    }

    let mut capture = *b"....";
    let mut stdout = BufferedOutput {
        storage: &mut capture[1..3],
        occupied: 0,
    };
    let mut received = *b"....";
    let initial = console.drive_write(|bytes| stdout.offer_available(bytes));
    if !matches!(initial, Ok(ConsoleDrive::Progress(n)) if n.get() == 2)
        || stdout.drain_into(&mut received[..0]) != 0
        || received != *b"...."
        || console.drive_write(|bytes| stdout.offer_available(bytes))
            != Ok(ConsoleDrive::WouldBlock)
        || stdout.bytes() != b"ab"
        || console.write_status().pending_bytes != 1
        || console.observe_terminal(|| panic!("pending output must not observe exit"))
            != Err(ConsoleTerminalError::PendingDrain)
    {
        return Err("full stdout sink did not preserve its capture and pending suffix");
    }

    let mut diagnostics = FiniteInput::new(b"!");
    let mut diagnostic_scratch = [0; 1];
    let mut diagnostic_writer =
        ConsoleSession::new(&mut diagnostics, &mut diagnostic_scratch).unwrap();
    let mut diagnostic_storage = [b'.'; 1];
    let mut stderr = BufferedOutput {
        storage: &mut diagnostic_storage,
        occupied: 0,
    };
    drain_and_finish(&mut diagnostic_writer, &mut stderr)?;
    if stderr.bytes() != b"!"
        || stdout.bytes() != b"ab"
        || console.write_status().pending_bytes != 1
    {
        return Err("stderr changed stdout while stdout was blocked");
    }

    if stdout.drain_into(&mut received[..1]) != 1 {
        return Err("stdout did not free one byte of capacity");
    }
    let resumed = console.drive_write(|bytes| stdout.offer_available(bytes));
    if !matches!(resumed, Ok(ConsoleDrive::Progress(n)) if n.get() == 1)
        || console.drive_write(|_| panic!("EOF must not offer output")) != Ok(ConsoleDrive::Eof)
        || console.finish_write() != ConsoleWriteFinish::Finished
        || console.terminal_status() != ConsoleTerminalState::AwaitingObservation
    {
        return Err("stdout did not resume and finish after freeing capacity");
    }

    let ready = ConsoleReadAvailability::Ready(NonZeroUsize::new(3).unwrap());
    let mut final_output = FiniteInput::new(stdout.bytes());
    let mut consumer = ConsoleReadSession::new(&mut final_output);
    if !matches!(consumer.read_into(&mut received[1..], ready), ConsoleRead::Progress(n) if n.get() == 2)
        || consumer.read_into(&mut received[3..], ready) != ConsoleRead::Eof
        || received != *b"abc."
        || capture[0] != b'.'
        || capture[3] != b'.'
    {
        return Err("stdout consumer did not receive the exact bytes and final EOF");
    }

    console
        .observe_terminal(observe_wait)
        .map_err(terminal_error_message)?;
    if console.observe_terminal(|| panic!("completion must not observe exit again"))
        != Err(ConsoleTerminalError::AlreadyRecorded)
    {
        return Err("worker exit was not recorded exactly once");
    }
    let completion = console
        .into_completion()
        .map_err(|_| "worker exit was missing")?;
    Ok(WorkerIo {
        stdin,
        stdout: [received[0], received[1], received[2]],
        stderr: diagnostic_storage,
        completion,
    })
}

#[cfg(not(test))]
fn print_worker_io() -> Result<(), &'static str> {
    let result = run_worker_io(|| LinuxWaitStatus::from_raw(7 << 8))?;
    let LinuxTermination::Exited(code) = result.completion else {
        return Err("worker did not report a normal hosted exit");
    };
    fn text(bytes: &[u8]) -> Result<&str, &'static str> {
        core::str::from_utf8(bytes).map_err(|_| "worker fixture text was not UTF-8")
    }
    println!(
        "Worker stdin: {} (EOF)\nWorker stdout: {} (EOF)\nWorker stderr: {}\nWorker exit: {code}",
        text(&result.stdin)?,
        text(&result.stdout)?,
        text(&result.stderr)?,
    );
    Ok(())
}

#[derive(Debug, Eq, PartialEq)]
struct WorkerLines {
    replies: [[u8; 5]; 2],
    diagnostics: [u8; 2],
    completed: usize,
    trailing_bytes: usize,
    completion: LinuxTermination,
}

fn run_worker_lines(
    input: &[u8],
    scripted_reply_count: usize,
    observe_wait: impl FnOnce() -> Option<LinuxWaitStatus>,
) -> Result<WorkerLines, &'static str> {
    const REQUESTS: [[u8; 4]; 2] = [*b"ping", *b"help"];
    const REPLIES: [[u8; 5]; 2] = [*b"pong\n", *b"okay\n"];
    let scripted_replies = REPLIES
        .get(..scripted_reply_count)
        .ok_or("worker reply script exceeds the fixture capacity")?;
    let mut requests = FiniteInput::new(input);
    let mut replies = FiniteInput::new(scripted_replies.as_flattened());
    // One write window holds exactly one scripted reply.
    let mut reply_scratch = [0; 5];
    let mut console = HostedConsoleLifecycle::new(
        ConsoleReadSession::new(&mut requests),
        ConsoleSession::new(&mut replies, &mut reply_scratch).unwrap(),
    );
    let mut events = FiniteInput::new(&b"12"[..scripted_reply_count]);
    let mut event_scratch = [0; 1];
    let mut event_writer = ConsoleSession::new(&mut events, &mut event_scratch).unwrap();

    // Allow a four-byte command followed by the longest supported newline.
    let mut line_storage = [0; 6];
    let mut line = LineBuffer::new(&mut line_storage).unwrap();
    let mut reply_storage = [0; 3];
    let mut stdout = BufferedOutput {
        storage: &mut reply_storage,
        occupied: 0,
    };
    let mut diagnostics = [0; 2];
    let mut stderr = BufferedOutput {
        storage: &mut diagnostics,
        occupied: 0,
    };
    let mut received = [[0; 5]; 2];
    let ready = ConsoleReadAvailability::Ready(NonZeroUsize::MIN);

    let mut completed = 0;
    let trailing_bytes = loop {
        match line.advance(|bytes| console.read_into(bytes, ready)) {
            LineStep::Partial(_) => continue,
            LineStep::Eof(count) => break count,
            LineStep::Complete(_) => {}
            _ => return Err("worker could not read the next request"),
        }
        let Some(reply) = scripted_replies.get(completed) else {
            return Err("worker received an unexpected complete request");
        };
        let frame = line.buffered();
        let body = frame
            .strip_suffix(b"\r\n")
            .or_else(|| frame.strip_suffix(b"\n"));
        if body != Some(REQUESTS[completed].as_slice()) {
            return Err("worker received the wrong request");
        }
        let destination = &mut received[completed];

        let first = console.drive_write(|pending| {
            if pending != reply {
                return None;
            }
            stdout.offer_available(pending)
        });
        if !matches!(first, Ok(ConsoleDrive::Progress(count)) if count.get() == 3)
            || console.drive_write(|pending| stdout.offer_available(pending))
                != Ok(ConsoleDrive::WouldBlock)
            || console.write_status().pending_bytes != 2
            || stdout.bytes() != &reply[..3]
        {
            return Err("worker did not retain the unwritten reply behind the full sink");
        }
        if !matches!(event_writer.drive(|pending| stderr.offer_available(pending)),
            Ok(ConsoleDrive::Progress(count)) if count.get() == 1)
            || stdout.bytes() != &reply[..3]
            || console.write_status().pending_bytes != 2
        {
            return Err("worker diagnostic disturbed the pending reply");
        }

        if stdout.drain_into(&mut destination[..3]) != 3
            || !matches!(console.drive_write(|pending| stdout.offer_available(pending)),
                Ok(ConsoleDrive::Progress(count)) if count.get() == 2)
            || stdout.drain_into(&mut destination[3..]) != 2
            || destination != reply
            || console.observe_terminal(|| panic!("a reply must not observe terminal status"))
                != Err(ConsoleTerminalError::PendingDrain)
        {
            return Err("worker did not drain one exact reply and keep the session open");
        }
        completed += 1;
        line.clear();
    };

    if completed != scripted_replies.len()
        || console.close_read() != ConsoleReadClose::Closed
        || console.drive_write(|_| None) != Ok(ConsoleDrive::Eof)
        || console.finish_write() != ConsoleWriteFinish::Finished
    {
        return Err("worker did not close input and output at the end of the protocol");
    }
    drain_and_finish(&mut event_writer, &mut stderr)?;
    if stderr.bytes() != &b"12"[..completed] {
        return Err("worker diagnostic capture did not match the completed requests");
    }
    console
        .observe_terminal(observe_wait)
        .map_err(terminal_error_message)?;
    if console.observe_terminal(|| panic!("completion has already been observed"))
        != Err(ConsoleTerminalError::AlreadyRecorded)
    {
        return Err("worker did not retain its first terminal observation");
    }
    let completion = console
        .into_completion()
        .map_err(|_| "worker exit was missing")?;
    Ok(WorkerLines {
        replies: received,
        diagnostics,
        completed,
        trailing_bytes,
        completion,
    })
}

#[cfg(not(test))]
fn print_worker_lines(input: &[u8], scripted_reply_count: usize) -> Result<(), &'static str> {
    let result = run_worker_lines(input, scripted_reply_count, || {
        LinuxWaitStatus::from_raw(7 << 8)
    })?;
    let LinuxTermination::Exited(code) = result.completion else {
        return Err("worker did not report a normal hosted exit");
    };
    for (index, reply) in result.replies[..result.completed].iter().enumerate() {
        let body = reply.strip_suffix(b"\n").ok_or("reply is missing LF")?;
        let text = core::str::from_utf8(body).map_err(|_| "reply fixture text was not UTF-8")?;
        println!("Reply {}: {text}", index + 1);
    }
    if result.trailing_bytes != 0 {
        println!("Incomplete request at EOF: {} bytes", result.trailing_bytes);
    }
    let diagnostics = core::str::from_utf8(&result.diagnostics[..result.completed])
        .map_err(|_| "diagnostic text was not UTF-8")?;
    println!("Worker stderr: {diagnostics}\nWorker exit: {code}");
    Ok(())
}

#[cfg(not(test))]
fn print_fair_view() -> Result<(), &'static str> {
    let mut input = FiniteInput::new(b"");
    let mut stdout = FiniteInput::new(b"abcdef");
    let mut stderr = FiniteInput::new(b"12345");
    let mut stdout_scratch = [0; 4];
    let mut stderr_scratch = [0; 4];
    let mut job = HostedConsoleLifecycle::new(
        ConsoleReadSession::new(&mut input),
        ConsoleSession::new(&mut stdout, &mut stdout_scratch).unwrap(),
    );
    let mut diagnostics = ConsoleSession::new(&mut stderr, &mut stderr_scratch).unwrap();
    assert_eq!(job.close_read(), ConsoleReadClose::Closed);

    let [mut out_storage, mut err_storage] = [[0; 2]; 2];
    let mut view = HostedOutputView::new([
        ReadyOutput::new(&mut out_storage),
        ReadyOutput::new(&mut err_storage),
    ]);
    let mut received = [[b'.'; 7]; 2];
    let mut totals = [0; 2];
    let mut finished = [false; 2];

    for round in 1..=6 {
        for stream in 0..view.sinks.len() {
            view.arm(stream);
            view.queue_ready(stream);
        }
        let leading = usize::from(round == 2);
        let mut blocked = "none";
        for channel in [leading, 1 - leading] {
            if finished[channel] {
                continue;
            }
            let sink = &mut view.sinks[channel];
            let mut drive = || {
                if channel == 0 {
                    job.drive_write(|pending| sink.offer_available(pending))
                } else {
                    diagnostics.drive(|pending| sink.offer_available(pending))
                }
                .map_err(|_| "hosted writer refused its pending bytes")
            };
            let mut result = drive()?;
            if round <= 3 && channel == leading {
                assert!(matches!(result, ConsoleDrive::Progress(_)));
                result = drive()?;
            }
            match result {
                ConsoleDrive::Progress(_) => {}
                ConsoleDrive::WouldBlock => {
                    assert_eq!(blocked, "none");
                    blocked = ["stdout", "stderr"][channel];
                }
                ConsoleDrive::Eof => {
                    let finish = if channel == 0 {
                        sink.finish_with(|| job.finish_write())
                    } else {
                        sink.finish_with(|| diagnostics.finish_write())
                    };
                    assert_eq!(finish, ConsoleWriteFinish::Finished);
                    finished[channel] = true;
                }
            }
            view.queue_ready(channel);
        }
        assert_eq!(
            blocked,
            ["stdout", "stderr", "stdout", "none", "none", "none"][round - 1]
        );

        // The caller refreshes once per turn, including when the peer exits.
        let reason = if round == 2 {
            assert_eq!(job.terminal_status(), ConsoleTerminalState::PendingDrain);
            let peer = run_worker_io(|| LinuxWaitStatus::from_raw(19 << 8))?;
            assert_eq!((&peer.stdout, &peer.stderr), (b"abc", b"!"));
            let LinuxTermination::Exited(peer_exit) = peer.completion else {
                return Err("expected a normal hosted peer exit");
            };
            assert_eq!(peer_exit, 19);
            println!(
                "job=peer event=complete stdout_bytes={} stderr_bytes={} exit={peer_exit}",
                peer.stdout.len(),
                peer.stderr.len()
            );
            assert_eq!(job.terminal_status(), ConsoleTerminalState::PendingDrain);
            "peer-exit"
        } else {
            "output"
        };

        let mut read = [0; 2];
        for _ in 0..received.len() {
            let [stdout, stderr] = &mut received;
            let [out_offset, err_offset] = totals;
            let turn = view.dispatch_turn(&mut [
                &mut stdout[out_offset..out_offset + 1],
                &mut stderr[err_offset..err_offset + 1],
            ]);
            match turn {
                Some(DispatchTurn::Read(notice, ReadyRead::Bytes(count))) => {
                    read[notice.stream] += count;
                    totals[notice.stream] += count;
                }
                None => break,
                _ => {}
            }
        }
        assert_eq!(read, [1, usize::from(round < 6)]);
        let [stdout_read, stderr_read] = read;
        let [stdout_total, stderr_total] = totals;
        println!(
            "view={round} refresh={reason} blocked={blocked} stdout_read={stdout_read} stderr_read={stderr_read} stdout_total={stdout_total} stderr_total={stderr_total}"
        );
    }

    assert_eq!(finished, [true, true]);
    for stream in 0..view.sinks.len() {
        if view.sinks[stream].interest != ReadInterest::Eof {
            view.arm(stream);
            view.queue_ready(stream);
        }
    }
    while let Some(turn) = view.dispatch_turn(&mut [&mut [0], &mut [0]]) {
        if !matches!(turn, DispatchTurn::Read(_, ReadyRead::Eof)) {
            return Err("expected only EOF after the last view refresh");
        }
    }
    assert!(
        view.sinks
            .iter()
            .all(|sink| sink.interest == ReadInterest::Eof)
    );
    assert_eq!(received, [*b"abcdef.", *b"12345.."]);
    assert_eq!(totals, [6, 5]);
    job.observe_terminal(|| LinuxWaitStatus::from_raw(7 << 8))
        .map_err(terminal_error_message)?;
    let completion = job
        .into_completion()
        .map_err(|_| "hosted exit was missing")?;
    let LinuxTermination::Exited(exit) = completion else {
        return Err("expected a normal hosted exit");
    };
    let [stdout_bytes, stderr_bytes] = totals;
    println!(
        "job=long event=complete stdout_bytes={stdout_bytes} stderr_bytes={stderr_bytes} exit={exit}"
    );
    Ok(())
}

#[cfg(not(test))]
fn print_event_view() -> Result<(), &'static str> {
    let mut stdout = FiniteInput::new(b"abc");
    let mut stderr = FiniteInput::new(b"xy");
    let [mut out_scratch, mut err_scratch] = [[0; 3]; 2];
    let mut writers = [
        ConsoleSession::new(&mut stdout, &mut out_scratch).unwrap(),
        ConsoleSession::new(&mut stderr, &mut err_scratch).unwrap(),
    ];
    let [mut out_storage, mut err_storage] = [[0; 2]; 2];
    let mut view = HostedOutputView::new([
        ReadyOutput::new(&mut out_storage),
        ReadyOutput::new(&mut err_storage),
    ]);
    const STREAMS: [&str; 2] = ["stdout", "stderr"];
    let mut captured = [[b'.'; 4]; 2];
    let mut lengths = [0; 2];
    let mut finished = [false; 2];
    let mut eof = [false; 2];
    let mut discarded = false;

    with_notice_relay(|submit, delivered| {
        println!("event=start");
        for (stream, writer) in writers.iter_mut().enumerate() {
            view.arm(stream);
            if !matches!(
                writer.drive(|pending| view.sinks[stream].offer_available(pending)),
                Ok(ConsoleDrive::Progress(count)) if count.get() == 2
            ) {
                return Err("hosted writer did not fill its initial output window");
            }
            view.queue_ready(stream);
        }

        // Submission rendezvous moves the old notice before the view changes.
        let old = view.take_notice().ok_or("initial stdout notice missing")?;
        submit.send(old).map_err(|_| "hosted relay closed")?;
        view.disconnect(0);
        println!(
            "event=disconnect stream=stdout generation={}",
            old.generation
        );
        view.arm(0);
        view.queue_ready(0);
        let current = view
            .ready_notice(0)
            .ok_or("replacement stdout notice missing")?;
        println!(
            "event=reconnect stream=stdout generation={}",
            current.generation
        );

        while !eof.iter().all(|&closed| closed) {
            let notice = delivered
                .recv()
                .map_err(|_| "notice delivery closed early")?;
            let stream = notice.stream;
            let name = STREAMS[stream];
            let [mut out_byte, mut err_byte] = [[0]; 2];
            match view.dispatch_notice(notice, &mut [&mut out_byte, &mut err_byte]) {
                DispatchTurn::Discarded(stale) if stale == old && !discarded => {
                    discarded = true;
                    println!(
                        "event=discard stream={name} generation={}",
                        stale.generation
                    );
                }
                DispatchTurn::Read(_, ReadyRead::Bytes(1)) => {
                    let byte = [out_byte[0], err_byte[0]][stream];
                    let slot = captured[stream]
                        .get_mut(lengths[stream])
                        .ok_or("hosted capture exceeded its bound")?;
                    *slot = byte;
                    lengths[stream] += 1;
                    println!("event=read stream={name} byte={byte:02x}");

                    // The read released capacity. Only this writer may advance.
                    if !finished[stream] {
                        let writer = &mut writers[stream];
                        match writer.drive(|pending| view.sinks[stream].offer_available(pending)) {
                            Ok(ConsoleDrive::Progress(_)) => {}
                            Ok(ConsoleDrive::Eof) => {
                                if view.sinks[stream].finish_with(|| writer.finish_write())
                                    != ConsoleWriteFinish::Finished
                                {
                                    return Err("hosted writer could not finish");
                                }
                                finished[stream] = true;
                            }
                            _ => return Err("hosted writer could not advance after a read"),
                        }
                    }
                    view.arm(stream);
                    view.queue_ready(stream);
                }
                DispatchTurn::Read(_, ReadyRead::Eof) => {
                    eof[stream] = true;
                    println!("event=eof stream={name}");
                }
                _ => return Err("unexpected hosted view dispatch"),
            }

            if !eof.iter().all(|&closed| closed) {
                let next = view.take_notice().ok_or("hosted view ran out of notices")?;
                submit.send(next).map_err(|_| "hosted relay closed")?;
            }
        }

        if !discarded || captured != [*b"abc.", *b"xy.."] || view.take_notice().is_some() {
            return Err("hosted view did not drain the exact output");
        }
        drop(submit);
        if delivered.recv().is_ok() {
            return Err("notice remained after both streams reached EOF");
        }
        Ok(())
    })?;
    let [stdout, stderr] = lengths;
    println!("event=shutdown stdout_bytes={stdout} stderr_bytes={stderr}");
    Ok(())
}

#[cfg(not(test))]
fn main() -> Result<(), &'static str> {
    const USAGE: &str = concat!(
        "usage: hosted_console_workload ",
        "[--duplex | --startup-sessions | --startup-copy | --startup-to-result | --worker-io | --fair-view | --event-view | --worker-lines [--partial-eof | --mixed-newlines] | --terminal-summary [--signal]]"
    );

    let mut args = std::env::args_os().skip(1);
    if let Some(mode) = args.next() {
        if mode == "--duplex" && args.next().is_none() {
            return print_duplex();
        }
        if mode == "--startup-sessions" && args.next().is_none() {
            return print_startup_sessions();
        }
        if mode == "--startup-copy" && args.next().is_none() {
            return print_startup_metadata_copy();
        }
        if mode == "--startup-to-result" && args.next().is_none() {
            return print_startup_to_result();
        }
        if mode == "--worker-io" && args.next().is_none() {
            return print_worker_io();
        }
        if mode == "--fair-view" && args.next().is_none() {
            return print_fair_view();
        }
        if mode == "--event-view" && args.next().is_none() {
            return print_event_view();
        }
        if mode == "--worker-lines" {
            let (input, reply_count) = match args.next() {
                None => (&b"ping\nhelp\n"[..], 2),
                Some(option) if option == "--partial-eof" && args.next().is_none() => {
                    (&b"ping\nhelp"[..], 1)
                }
                Some(option) if option == "--mixed-newlines" && args.next().is_none() => {
                    (&b"ping\nhelp\r\n"[..], 2)
                }
                _ => return Err(USAGE),
            };
            return print_worker_lines(input, reply_count);
        }
        if mode == "--terminal-summary" {
            let raw_wait = match args.next() {
                None => 7 << 8,
                Some(option) if option == "--signal" && args.next().is_none() => 15,
                _ => return Err(USAGE),
            };
            return print_terminal_summary(LinuxWaitStatus::from_raw(raw_wait));
        }
        return Err(USAGE);
    }

    run_workload(|| LinuxWaitStatus::from_raw(0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    #[test]
    fn armed_sinks_keep_ready_bytes_and_finished_eof_separate() {
        let mut input = FiniteInput::new(b"");
        let mut stdout = FiniteInput::new(b"ab");
        let mut stderr = FiniteInput::new(b"!");
        let mut stdout_scratch = [0; 2];
        let mut stderr_scratch = [0; 1];
        let mut job = HostedConsoleLifecycle::new(
            ConsoleReadSession::new(&mut input),
            ConsoleSession::new(&mut stdout, &mut stdout_scratch).unwrap(),
        );
        let mut diagnostics = ConsoleSession::new(&mut stderr, &mut stderr_scratch).unwrap();
        assert_eq!(job.close_read(), ConsoleReadClose::Closed);

        let mut stdout_storage = [0; 2];
        let mut stderr_storage = [0; 1];
        let mut out = ReadyOutput::new(&mut stdout_storage);
        let mut err = ReadyOutput::new(&mut stderr_storage);
        let mut captures = [[b'.'; 3]; 2];

        out.arm_read();
        assert_eq!(out.read_ready(&mut captures[0][..1]), ReadyRead::Pending);
        assert!(matches!(
            job.drive_write(|pending| out.offer_available(pending)),
            Ok(ConsoleDrive::Progress(count)) if count.get() == 2
        ));
        assert!(matches!(
            diagnostics.drive(|pending| err.offer_available(pending)),
            Ok(ConsoleDrive::Progress(count)) if count.get() == 1
        ));
        assert_eq!(err.read_ready(&mut captures[1][..1]), ReadyRead::Pending);
        err.arm_read();

        assert_eq!(out.read_ready(&mut []), ReadyRead::Pending);
        assert_eq!(out.read_ready(&mut captures[0][..1]), ReadyRead::Bytes(1));
        assert_eq!(err.read_ready(&mut captures[1][..1]), ReadyRead::Bytes(1));
        assert_eq!(captures, [*b"a..", *b"!.."]);
        assert_eq!(out.read_ready(&mut captures[0][1..2]), ReadyRead::Pending);
        assert_eq!(job.terminal_status(), ConsoleTerminalState::PendingDrain);

        err.arm_read();
        assert_eq!(err.read_ready(&mut captures[1][1..2]), ReadyRead::Pending);
        assert_eq!(diagnostics.drive(|_| None), Ok(ConsoleDrive::Eof));
        assert_eq!(
            err.finish_with(|| diagnostics.finish_write()),
            ConsoleWriteFinish::Finished
        );
        assert_eq!(err.read_ready(&mut captures[1][1..2]), ReadyRead::Eof);
        err.arm_read();
        assert_eq!(err.read_ready(&mut captures[1][1..2]), ReadyRead::Pending);

        assert_eq!(job.drive_write(|_| None), Ok(ConsoleDrive::Eof));
        assert_eq!(
            out.finish_with(|| job.finish_write()),
            ConsoleWriteFinish::Finished
        );
        out.arm_read();
        assert_eq!(out.read_ready(&mut captures[0][1..2]), ReadyRead::Bytes(1));
        out.arm_read();
        assert_eq!(out.read_ready(&mut captures[0][2..]), ReadyRead::Eof);
        assert_eq!(captures, [*b"ab.", *b"!.."]);
        out.arm_read();
        assert_eq!(out.read_ready(&mut captures[0][2..]), ReadyRead::Pending);
        assert_eq!(
            job.terminal_status(),
            ConsoleTerminalState::AwaitingObservation
        );
        assert_eq!(
            job.observe_terminal(|| LinuxWaitStatus::from_raw(19 << 8)),
            Ok(())
        );
        assert_eq!(
            job.terminal_status(),
            ConsoleTerminalState::Completed(LinuxTermination::Exited(19))
        );
    }

    #[test]
    fn view_rejects_old_ready_and_eof_notices_after_rearm_and_disconnect() {
        let mut input = FiniteInput::new(b"");
        let mut stdout = FiniteInput::new(b"x");
        let mut peer = FiniteInput::new(b"y");
        let mut stdout_scratch = [0; 1];
        let mut peer_scratch = [0; 1];
        let mut job = HostedConsoleLifecycle::new(
            ConsoleReadSession::new(&mut input),
            ConsoleSession::new(&mut stdout, &mut stdout_scratch).unwrap(),
        );
        let mut peer = ConsoleSession::new(&mut peer, &mut peer_scratch).unwrap();
        assert_eq!(job.close_read(), ConsoleReadClose::Closed);
        let [mut stdout_storage, mut peer_storage] = [[0; 1]; 2];
        let mut view = HostedOutputView::new([
            ReadyOutput::new(&mut stdout_storage),
            ReadyOutput::new(&mut peer_storage),
        ]);
        let mut visible = [b'.'; 2];

        view.arm(0);
        assert!(matches!(
            job.drive_write(|bytes| view.sinks[0].offer_available(bytes)),
            Ok(ConsoleDrive::Progress(count)) if count.get() == 1
        ));
        let old_ready = view.ready_notice(0).unwrap();
        view.arm(0);
        let replacement = view.ready_notice(0).unwrap();
        assert_ne!(old_ready, replacement);
        assert_eq!(view.dispatch(old_ready, &mut visible[..1]), None);
        assert_eq!(visible, *b"..");
        assert_eq!(
            view.dispatch(replacement, &mut visible[..1]),
            Some(ReadyRead::Bytes(1))
        );
        assert_eq!(visible, *b"x.");

        view.arm(0);
        assert_eq!(job.drive_write(|_| None), Ok(ConsoleDrive::Eof));
        assert_eq!(
            view.sinks[0].finish_with(|| job.finish_write()),
            ConsoleWriteFinish::Finished
        );
        let old_eof = view.ready_notice(0).unwrap();
        view.disconnect(0);
        assert_eq!(view.ready_notice(0), None);
        assert_eq!(view.dispatch(old_eof, &mut visible[..1]), None);
        view.arm(0);
        assert_eq!(view.dispatch(old_eof, &mut visible[..1]), None);
        assert_eq!(visible, *b"x.");
        let current_eof = view.ready_notice(0).unwrap();

        view.arm(1);
        assert!(matches!(
            peer.drive(|bytes| view.sinks[1].offer_available(bytes)),
            Ok(ConsoleDrive::Progress(count)) if count.get() == 1
        ));
        let peer_notice = view.ready_notice(1).unwrap();
        assert_eq!(
            view.dispatch(peer_notice, &mut visible[1..]),
            Some(ReadyRead::Bytes(1))
        );
        assert_eq!(view.ready_notice(0), Some(current_eof));
        assert_eq!(
            view.dispatch(current_eof, &mut visible[..1]),
            Some(ReadyRead::Eof)
        );
        assert_eq!(view.dispatch(current_eof, &mut visible[..1]), None);
        assert_eq!(visible, *b"xy");
        assert_eq!(
            job.terminal_status(),
            ConsoleTerminalState::AwaitingObservation
        );
        job.observe_terminal(|| LinuxWaitStatus::from_raw(19 << 8))
            .unwrap();
        assert_eq!(
            job.terminal_status(),
            ConsoleTerminalState::Completed(LinuxTermination::Exited(19))
        );
    }

    #[test]
    fn view_queue_discards_disconnected_eof_before_dispatching_peer() {
        let [mut first_input, mut peer_input] = [FiniteInput::new(b""), FiniteInput::new(b"")];
        let mut first_output = FiniteInput::new(b"a");
        let mut peer_output = FiniteInput::new(b"xy");
        let mut first_scratch = [0; 1];
        let mut peer_scratch = [0; 2];
        let mut first = HostedConsoleLifecycle::new(
            ConsoleReadSession::new(&mut first_input),
            ConsoleSession::new(&mut first_output, &mut first_scratch).unwrap(),
        );
        let mut peer = HostedConsoleLifecycle::new(
            ConsoleReadSession::new(&mut peer_input),
            ConsoleSession::new(&mut peer_output, &mut peer_scratch).unwrap(),
        );
        assert_eq!(first.close_read(), ConsoleReadClose::Closed);
        assert_eq!(peer.close_read(), ConsoleReadClose::Closed);
        let [mut first_storage, mut peer_storage] = [[0; 2]; 2];
        let mut view = HostedOutputView::new([
            ReadyOutput::new(&mut first_storage),
            ReadyOutput::new(&mut peer_storage),
        ]);
        let mut first_visible = *b"..";
        let mut peer_visible = *b"...";

        view.arm(0);
        assert!(matches!(
            first.drive_write(|bytes| view.sinks[0].offer_available(bytes)),
            Ok(ConsoleDrive::Progress(count)) if count.get() == 1
        ));
        view.queue_ready(0);
        let first_notice = view.ready_notice(0).unwrap();
        assert_eq!(
            view.dispatch_turn(&mut [&mut first_visible[..1], &mut peer_visible[..1]]),
            Some(DispatchTurn::Read(first_notice, ReadyRead::Bytes(1)))
        );

        view.arm(0);
        assert_eq!(first.drive_write(|_| None), Ok(ConsoleDrive::Eof));
        assert_eq!(
            view.sinks[0].finish_with(|| first.finish_write()),
            ConsoleWriteFinish::Finished
        );
        view.queue_ready(0);
        let stale_eof = view.ready_notice(0).unwrap();
        view.disconnect(0);
        view.arm(0);
        view.queue_ready(0);
        let current_eof = view.ready_notice(0).unwrap();
        assert_ne!(stale_eof, current_eof);

        view.arm(1);
        assert!(matches!(
            peer.drive_write(|bytes| view.sinks[1].offer_available(bytes)),
            Ok(ConsoleDrive::Progress(count)) if count.get() == 2
        ));
        view.queue_ready(1);
        view.queue_ready(1);
        let peer_notice = view.ready_notice(1).unwrap();

        assert_eq!(
            view.dispatch_turn(&mut [&mut first_visible[1..], &mut peer_visible[..1]]),
            Some(DispatchTurn::Discarded(stale_eof))
        );
        assert_eq!((first_visible, peer_visible), (*b"a.", *b"..."));
        assert_eq!(
            view.dispatch_turn(&mut [&mut first_visible[1..], &mut peer_visible[..1]]),
            Some(DispatchTurn::Read(peer_notice, ReadyRead::Bytes(1)))
        );
        assert_eq!((first_visible, peer_visible), (*b"a.", *b"x.."));
        assert_eq!(
            view.dispatch_turn(&mut [&mut first_visible[1..], &mut peer_visible[1..2]]),
            Some(DispatchTurn::Read(current_eof, ReadyRead::Eof))
        );

        view.arm(1);
        view.queue_ready(1);
        let peer_tail = view.ready_notice(1).unwrap();
        assert_eq!(
            view.dispatch_turn(&mut [&mut first_visible[1..], &mut peer_visible[1..2]]),
            Some(DispatchTurn::Read(peer_tail, ReadyRead::Bytes(1)))
        );
        assert_eq!(
            view.dispatch_turn(&mut [&mut first_visible, &mut peer_visible]),
            None
        );
        assert_eq!((first_visible, peer_visible), (*b"a.", *b"xy."));
        assert_eq!(
            first.terminal_status(),
            ConsoleTerminalState::AwaitingObservation
        );
        assert_eq!(peer.terminal_status(), ConsoleTerminalState::PendingDrain);
    }

    #[test]
    fn view_queue_requeues_partial_stream_behind_ready_peer() {
        let mut out = FiniteInput::new(b"abc");
        let mut err = FiniteInput::new(b"xy");
        let [mut out_scratch, mut err_scratch] = [[0; 3]; 2];
        let mut writers = [
            ConsoleSession::new(&mut out, &mut out_scratch).unwrap(),
            ConsoleSession::new(&mut err, &mut err_scratch).unwrap(),
        ];
        let [mut out_storage, mut err_storage] = [[0; 2]; 2];
        let mut view = HostedOutputView::new([
            ReadyOutput::new(&mut out_storage),
            ReadyOutput::new(&mut err_storage),
        ]);
        let mut captured = [[b'.'; 4]; 2];

        for (stream, writer) in writers.iter_mut().enumerate() {
            view.arm(stream);
            assert!(matches!(
                writer.drive(|bytes| view.sinks[stream].offer_available(bytes)),
                Ok(ConsoleDrive::Progress(count)) if count.get() == 2
            ));
            view.queue_ready(stream);
        }
        assert_eq!(
            writers[0].drive(|bytes| view.sinks[0].offer_available(bytes)),
            Ok(ConsoleDrive::WouldBlock)
        );

        let first = view.ready_notice(0).unwrap();
        let peer = view.ready_notice(1).unwrap();
        let [out, err] = &mut captured;
        assert_eq!(
            view.dispatch_turn(&mut [&mut out[..1], &mut err[..1]]),
            Some(DispatchTurn::Read(first, ReadyRead::Bytes(1)))
        );
        assert_eq!((*out, *err), (*b"a...", *b"...."));
        view.arm(0);
        view.queue_ready(0);
        assert_eq!(
            view.dispatch_turn(&mut [&mut out[1..2], &mut err[..1]]),
            Some(DispatchTurn::Read(peer, ReadyRead::Bytes(1)))
        );
        assert_eq!((*out, *err), (*b"a...", *b"x..."));

        assert!(matches!(
            writers[0].drive(|bytes| view.sinks[0].offer_available(bytes)),
            Ok(ConsoleDrive::Progress(count)) if count.get() == 1
        ));
        for (stream, writer) in writers.iter_mut().enumerate() {
            assert_eq!(writer.drive(|_| None), Ok(ConsoleDrive::Eof));
            assert_eq!(
                view.sinks[stream].finish_with(|| writer.finish_write()),
                ConsoleWriteFinish::Finished
            );
        }
        view.arm(1);
        view.queue_ready(1);

        let mut lengths = [1, 1];
        for stream in [0, 1, 0] {
            let notice = view.ready_notice(stream).unwrap();
            let [out_at, err_at] = lengths;
            assert_eq!(
                view.dispatch_turn(&mut [
                    &mut out[out_at..out_at + 1],
                    &mut err[err_at..err_at + 1],
                ]),
                Some(DispatchTurn::Read(notice, ReadyRead::Bytes(1)))
            );
            lengths[stream] += 1;
            view.arm(stream);
            view.queue_ready(stream);
        }
        assert_eq!(lengths, [3, 2]);
        assert_eq!((*out, *err), (*b"abc.", *b"xy.."));

        for stream in [1, 0] {
            let notice = view.ready_notice(stream).unwrap();
            assert_eq!(
                view.dispatch_turn(&mut [&mut out[3..], &mut err[2..3]]),
                Some(DispatchTurn::Read(notice, ReadyRead::Eof))
            );
        }
        assert_eq!((*out, *err), (*b"abc.", *b"xy.."));
        assert_eq!(view.dispatch_turn(&mut [out, err]), None);
    }

    #[test]
    fn hosted_notice_relay_survives_reconnect_and_shuts_down_in_order() {
        let mut out = FiniteInput::new(b"a");
        let mut err = FiniteInput::new(b"xy");
        let [mut out_scratch, mut err_scratch] = [[0; 2]; 2];
        let mut writers = [
            ConsoleSession::new(&mut out, &mut out_scratch).unwrap(),
            ConsoleSession::new(&mut err, &mut err_scratch).unwrap(),
        ];
        let [mut out_storage, mut err_storage] = [[0; 2]; 2];
        let mut view = HostedOutputView::new([
            ReadyOutput::new(&mut out_storage),
            ReadyOutput::new(&mut err_storage),
        ]);
        let [mut out, mut err] = [[b'.'; 3]; 2];
        for (stream, writer) in writers.iter_mut().enumerate() {
            view.arm(stream);
            assert!(matches!(
                writer.drive(|bytes| view.sinks[stream].offer_available(bytes)),
                Ok(ConsoleDrive::Progress(count)) if count.get() == [1, 2][stream]
            ));
            view.queue_ready(stream);
        }

        with_notice_relay(|submit, delivered| {
            // The rendezvous puts the old notice in flight before disconnect.
            let old = view.take_notice().unwrap();
            submit.send(old).unwrap();
            view.disconnect(0);
            view.arm(0);
            view.queue_ready(0);
            let current = view.ready_notice(0).unwrap();
            assert_ne!(old, current);

            let peer = view.take_notice().unwrap();
            assert_eq!(peer.stream, 1);
            submit.send(peer).unwrap();
            let notice = delivered.recv().unwrap();
            assert_eq!(
                view.dispatch_notice(notice, &mut [&mut out[..1], &mut err[..1]]),
                DispatchTurn::Discarded(old)
            );
            assert_eq!((out, err), (*b"...", *b"..."));

            submit.send(view.take_notice().unwrap()).unwrap();
            let notice = delivered.recv().unwrap();
            assert_eq!(
                view.dispatch_notice(notice, &mut [&mut out[..1], &mut err[..1]]),
                DispatchTurn::Read(peer, ReadyRead::Bytes(1))
            );
            assert_eq!((out, err), (*b"...", *b"x.."));
            let notice = delivered.recv().unwrap();
            assert_eq!(
                view.dispatch_notice(notice, &mut [&mut out[..1], &mut err[1..2]]),
                DispatchTurn::Read(current, ReadyRead::Bytes(1))
            );

            for (stream, writer) in writers.iter_mut().enumerate() {
                assert_eq!(writer.drive(|_| None), Ok(ConsoleDrive::Eof));
                assert_eq!(
                    view.sinks[stream].finish_with(|| writer.finish_write()),
                    ConsoleWriteFinish::Finished
                );
                view.arm(stream);
                view.queue_ready(stream);
            }
            // Deliver both finish notices in order. The peer still has data.
            for outcome in [ReadyRead::Eof, ReadyRead::Bytes(1)] {
                let notice = view.take_notice().unwrap();
                submit.send(notice).unwrap();
                assert_eq!(
                    view.dispatch_notice(
                        delivered.recv().unwrap(),
                        &mut [&mut out[1..2], &mut err[1..2]],
                    ),
                    DispatchTurn::Read(notice, outcome)
                );
            }
            assert_eq!((out, err), (*b"a..", *b"xy."));

            view.arm(1);
            view.queue_ready(1);
            let peer_eof = view.take_notice().unwrap();
            submit.send(peer_eof).unwrap();
            assert_eq!(
                view.dispatch_notice(
                    delivered.recv().unwrap(),
                    &mut [&mut out[1..], &mut err[2..]],
                ),
                DispatchTurn::Read(peer_eof, ReadyRead::Eof)
            );
            assert_eq!((out, err), (*b"a..", *b"xy."));
            assert_eq!(view.take_notice(), None);
            drop(submit);
            assert!(delivered.recv().is_err());
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn hosted_notice_relay_joins_after_consumer_error_with_pending_delivery() {
        let [mut out_storage, mut err_storage] = [[0; 1]; 2];
        let mut view = HostedOutputView::new([
            ReadyOutput::new(&mut out_storage),
            ReadyOutput::new(&mut err_storage),
        ]);
        for (stream, bytes) in [b"a", b"b"].into_iter().enumerate() {
            view.arm(stream);
            let accepted = view.sinks[stream].offer_available(bytes).unwrap();
            assert_eq!(accepted.get(), 1);
            view.queue_ready(stream);
        }

        let result = with_notice_relay(|submit, _delivered| {
            submit.send(view.take_notice().unwrap()).unwrap();
            // The relay can accept the second submission only after the first
            // occupies the sole delivery slot. Leave both notices unread.
            submit.send(view.take_notice().unwrap()).unwrap();
            Err("hosted consumer stopped")
        });
        // Returning the original error means the relay joined after the
        // callback dropped its sole submission and delivery endpoints.
        assert_eq!(result, Err("hosted consumer stopped"));
        assert_eq!(view.take_notice(), None);
    }

    #[test]
    fn hosted_notice_relay_recovers_view_owned_tails_after_consumer_error() {
        let mut stdout = FiniteInput::new(b"abc");
        let mut stderr = FiniteInput::new(b"xy");
        let [mut out_scratch, mut err_scratch] = [[0; 3]; 2];
        let mut writers = [
            ConsoleSession::new(&mut stdout, &mut out_scratch).unwrap(),
            ConsoleSession::new(&mut stderr, &mut err_scratch).unwrap(),
        ];
        let [mut out_storage, mut err_storage] = [[0; 3]; 2];
        let mut view = HostedOutputView::new([
            ReadyOutput::new(&mut out_storage),
            ReadyOutput::new(&mut err_storage),
        ]);
        let [mut out, mut err] = [[b'.'; 4]; 2];
        for (stream, writer) in writers.iter_mut().enumerate() {
            view.arm(stream);
            assert!(matches!(
                writer.drive(|bytes| view.sinks[stream].offer_available(bytes)),
                Ok(ConsoleDrive::Progress(count)) if count.get() == [3, 2][stream]
            ));
            assert_eq!(writer.drive(|_| None), Ok(ConsoleDrive::Eof));
            assert_eq!(
                view.sinks[stream].finish_with(|| writer.finish_write()),
                ConsoleWriteFinish::Finished
            );
            view.queue_ready(stream);
        }

        let first = view.ready_notice(0).unwrap();
        let stopped = with_notice_relay(|submit, delivered| {
            assert_eq!(view.take_notice(), Some(first));
            submit.send(first).unwrap();
            assert_eq!(
                view.dispatch_notice(
                    delivered.recv().unwrap(),
                    &mut [&mut out[..1], &mut err[..1]],
                ),
                DispatchTurn::Read(first, ReadyRead::Bytes(1))
            );

            view.arm(0);
            view.queue_ready(0);
            for stream in [1, 0] {
                let queued = view.take_notice().unwrap();
                assert_eq!(view.ready_notice(stream), Some(queued));
                submit.send(queued).unwrap();
            }
            // The pending notices are discarded when this callback returns.
            Err("hosted view interrupted")
        });
        assert_eq!(stopped, Err("hosted view interrupted"));
        assert_eq!((out, err), (*b"a...", *b"...."));
        assert_eq!(view.take_notice(), None);

        let old = [
            first,
            view.ready_notice(0).unwrap(),
            view.ready_notice(1).unwrap(),
        ];
        for stream in 0..2 {
            view.disconnect(stream);
            view.arm(stream);
            view.queue_ready(stream);
        }

        let mut lengths = [1, 0];
        with_notice_relay(|submit, delivered| {
            for (stream, expected) in [
                (0, ReadyRead::Bytes(1)),
                (1, ReadyRead::Bytes(1)),
                (0, ReadyRead::Bytes(1)),
                (1, ReadyRead::Bytes(1)),
                (0, ReadyRead::Eof),
                (1, ReadyRead::Eof),
            ] {
                let queued = view.take_notice().unwrap();
                assert_eq!(view.ready_notice(stream), Some(queued));
                submit.send(queued).unwrap();
                let notice = delivered.recv().unwrap();
                assert_eq!(notice, queued);
                assert!(!old.contains(&notice));

                let progressed = expected == ReadyRead::Bytes(1);
                let [out_at, err_at] = lengths;
                assert_eq!(
                    view.dispatch_notice(
                        notice,
                        &mut [&mut out[out_at..out_at + 1], &mut err[err_at..err_at + 1]],
                    ),
                    DispatchTurn::Read(notice, expected)
                );
                if progressed {
                    lengths[stream] += 1;
                    view.arm(stream);
                    view.queue_ready(stream);
                }
            }
            assert_eq!(view.take_notice(), None);
            drop(submit);
            assert!(delivered.recv().is_err());
            Ok(())
        })
        .unwrap();
        assert_eq!(lengths, [3, 2]);
        assert_eq!((out, err), (*b"abc.", *b"xy.."));
    }

    #[test]
    fn worker_lines_drains_both_replies_before_taking_exit() {
        let calls = Cell::new(0);
        let result = run_worker_lines(b"ping\nhelp\n", 2, || {
            calls.set(calls.get() + 1);
            LinuxWaitStatus::from_raw(7 << 8)
        })
        .unwrap();

        assert_eq!(
            result,
            WorkerLines {
                replies: [*b"pong\n", *b"okay\n"],
                diagnostics: *b"12",
                completed: 2,
                trailing_bytes: 0,
                completion: LinuxTermination::Exited(7),
            }
        );
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn worker_lines_drains_mixed_newlines_and_takes_one_exit() {
        let calls = Cell::new(0);
        let result = run_worker_lines(b"ping\nhelp\r\n", 2, || {
            calls.set(calls.get() + 1);
            LinuxWaitStatus::from_raw(7 << 8)
        })
        .unwrap();

        assert_eq!(
            result,
            WorkerLines {
                replies: [*b"pong\n", *b"okay\n"],
                diagnostics: *b"12",
                completed: 2,
                trailing_bytes: 0,
                completion: LinuxTermination::Exited(7),
            }
        );
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn hosted_text_delivers_complete_split_utf8_records_before_partial_eof() {
        let complete = b"\xc3\xa9\n\xe7\x8c\xab\r\n";
        let mut input = FiniteInput::new(b"\xc3\xa9\n\xe7\x8c\xab\r\n\xc3\xa9");
        let mut echo = FiniteInput::new(complete);
        let mut scratch = [0; 1];
        let mut console = HostedConsoleLifecycle::new(
            ConsoleReadSession::new(&mut input),
            ConsoleSession::new(&mut echo, &mut scratch).unwrap(),
        );
        let mut line_storage = [0; 5];
        let mut line = LineBuffer::new(&mut line_storage).unwrap();
        let ready = ConsoleReadAvailability::Ready(NonZeroUsize::MIN);
        let mut received = [b'.'; 10];
        let mut capture = BufferedOutput {
            storage: &mut received[1..9],
            occupied: 0,
        };

        assert_eq!(
            line.advance(|bytes| console.read_into(bytes, ready)),
            LineStep::Partial(1)
        );
        assert_eq!(
            line.advance(|bytes| console.read_into(bytes, ConsoleReadAvailability::WouldBlock)),
            LineStep::WouldBlock(1)
        );
        assert_eq!(line.buffered(), b"\xc3");
        assert!(capture.bytes().is_empty());

        for (framed, text) in [(3, "\u{00e9}\n"), (5, "\u{732b}\r\n")] {
            let boundary = loop {
                match line.advance(|bytes| console.read_into(bytes, ready)) {
                    LineStep::Partial(_) => {}
                    boundary => break boundary,
                }
            };
            assert_eq!(boundary, LineStep::Complete(framed));
            assert_eq!(core::str::from_utf8(line.buffered()), Ok(text));
            for byte in text.bytes() {
                assert_eq!(
                    console.drive_write(|pending| {
                        assert_eq!(pending, &[byte]);
                        capture.offer_available(pending)
                    }),
                    Ok(ConsoleDrive::Progress(WriteByteCount::new(1).unwrap()))
                );
            }
            line.clear();
        }

        assert_eq!(
            line.advance(|bytes| console.read_into(bytes, ready)),
            LineStep::Partial(1)
        );
        assert_eq!(
            line.advance(|bytes| console.read_into(bytes, ready)),
            LineStep::Partial(2)
        );
        assert_eq!(
            line.advance(|bytes| console.read_into(bytes, ready)),
            LineStep::Eof(2)
        );
        assert_eq!(line.buffered(), b"\xc3\xa9");
        assert_eq!(capture.bytes(), complete);
        assert_eq!(received, *b".\xc3\xa9\n\xe7\x8c\xab\r\n.");
        assert_eq!(
            console.terminal_status(),
            ConsoleTerminalState::PendingDrain
        );
        assert_eq!(console.close_read(), ConsoleReadClose::Closed);
        assert_eq!(
            console.drive_write(|_| panic!("partial EOF must not produce a reply")),
            Ok(ConsoleDrive::Eof)
        );
        assert_eq!(console.finish_write(), ConsoleWriteFinish::Finished);
        assert_eq!(
            console.observe_terminal(|| LinuxWaitStatus::from_raw(7 << 8)),
            Ok(())
        );
        assert_eq!(
            console
                .into_completion()
                .unwrap_or_else(|_| panic!("hosted exit was not delivered")),
            LinuxTermination::Exited(7)
        );
    }

    #[test]
    fn worker_lines_reports_bare_cr_as_part_of_an_incomplete_request() {
        let result =
            run_worker_lines(b"ping\nhelp\r", 1, || LinuxWaitStatus::from_raw(7 << 8)).unwrap();
        assert_eq!(
            result,
            WorkerLines {
                replies: [*b"pong\n", [0; 5]],
                diagnostics: *b"1\0",
                completed: 1,
                trailing_bytes: 5,
                completion: LinuxTermination::Exited(7),
            }
        );
    }

    #[test]
    fn worker_lines_reports_an_incomplete_request_without_replying() {
        for (input, replies, diagnostics, count) in [
            (&b"ping\nhelp"[..], [*b"pong\n", [0; 5]], *b"1\0", 1),
            (
                &b"ping\nhelp\nping"[..],
                [*b"pong\n", *b"okay\n"],
                *b"12",
                2,
            ),
        ] {
            let calls = Cell::new(0);
            let result = run_worker_lines(input, count, || {
                calls.set(calls.get() + 1);
                LinuxWaitStatus::from_raw(7 << 8)
            })
            .unwrap();

            assert_eq!(
                result,
                WorkerLines {
                    replies,
                    diagnostics,
                    completed: count,
                    trailing_bytes: 4,
                    completion: LinuxTermination::Exited(7),
                }
            );
            assert_eq!(calls.get(), 1);
        }
    }

    #[test]
    fn worker_io_drains_bounded_streams_before_taking_exit() {
        let calls = Cell::new(0);
        let result = run_worker_io(|| {
            calls.set(calls.get() + 1);
            LinuxWaitStatus::from_raw(7 << 8)
        })
        .unwrap();

        assert_eq!(
            result,
            WorkerIo {
                stdin: *b"abc",
                stdout: *b"abc",
                stderr: *b"!",
                completion: LinuxTermination::Exited(7),
            }
        );
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn hosted_jobs_drain_two_full_sinks_in_reverse_order() {
        let bytes = [b"ab", b"XY"];
        let exits = [7, 19];
        let [mut left_in, mut right_in] = [FiniteInput::new(b""), FiniteInput::new(b"")];
        let [mut left_out, mut right_out] = bytes.map(|output| FiniteInput::new(output));
        let [mut left_scratch, mut right_scratch] = [[0; 2]; 2];
        let mut jobs = [
            HostedConsoleLifecycle::new(
                ConsoleReadSession::new(&mut left_in),
                ConsoleSession::new(&mut left_out, &mut left_scratch).unwrap(),
            ),
            HostedConsoleLifecycle::new(
                ConsoleReadSession::new(&mut right_in),
                ConsoleSession::new(&mut right_out, &mut right_scratch).unwrap(),
            ),
        ];
        let [mut left_sink, mut right_sink] = [[0; 1]; 2];
        let mut sinks = [
            BufferedOutput {
                storage: &mut left_sink,
                occupied: 0,
            },
            BufferedOutput {
                storage: &mut right_sink,
                occupied: 0,
            },
        ];
        let one = ConsoleDrive::Progress(WriteByteCount::new(1).unwrap());
        let mut offers = [0; 2];
        let waits = [Cell::new(0), Cell::new(0)];
        let observe = |index: usize| {
            waits[index].set(waits[index].get() + 1);
            LinuxWaitStatus::from_raw(i32::from(exits[index]) << 8)
        };

        for index in [0, 1] {
            assert_eq!(jobs[index].close_read(), ConsoleReadClose::Closed);
            assert_eq!(
                jobs[index].drive_write(|pending| {
                    offers[index] += 1;
                    assert_eq!(pending, bytes[index]);
                    sinks[index].offer_available(pending)
                }),
                Ok(one)
            );
        }
        let blocked = ConsoleWriteSnapshot {
            state: ConsoleWriteState::LastDriveWouldBlock,
            pending_bytes: 1,
        };
        for index in [0, 1] {
            assert_eq!(
                jobs[index].drive_write(|pending| {
                    offers[index] += 1;
                    assert_eq!(pending, &bytes[index][1..]);
                    sinks[index].offer_available(pending)
                }),
                Ok(ConsoleDrive::WouldBlock)
            );
            assert_eq!(jobs[index].write_status(), blocked);
            assert_eq!(
                jobs[index].observe_terminal(|| observe(index)),
                Err(ConsoleTerminalError::PendingDrain)
            );
        }
        assert_eq!(waits.each_ref().map(Cell::get), [0, 0]);

        let mut received = [[b'.'; 3]; 2];
        for index in [1, 0] {
            assert_eq!(sinks[index].drain_into(&mut received[index][..1]), 1);
            assert_eq!(
                jobs[index].drive_write(|pending| {
                    offers[index] += 1;
                    assert_eq!(pending, &bytes[index][1..]);
                    sinks[index].offer_available(pending)
                }),
                Ok(one)
            );
            assert_eq!(sinks[index].drain_into(&mut received[index][1..]), 1);
            assert_eq!(
                jobs[index].drive_write(|_| panic!("drained job offered another byte")),
                Ok(ConsoleDrive::Eof)
            );
            assert_eq!(jobs[index].finish_write(), ConsoleWriteFinish::Finished);
            assert_eq!(jobs[index].observe_terminal(|| observe(index)), Ok(()));

            if index == 1 {
                assert_eq!(offers, [2, 3]);
                assert_eq!(waits.each_ref().map(Cell::get), [0, 1]);
                assert_eq!(jobs[0].write_status(), blocked);
                assert_eq!(
                    jobs[0].terminal_status(),
                    ConsoleTerminalState::PendingDrain
                );
                assert_eq!(sinks[0].bytes(), b"a");
                assert_eq!(
                    jobs[0].drive_write(|pending| {
                        offers[0] += 1;
                        assert_eq!(pending, b"b");
                        sinks[0].offer_available(pending)
                    }),
                    Ok(ConsoleDrive::WouldBlock)
                );
                assert_eq!(jobs[0].write_status(), blocked);
            }
        }
        assert_eq!(received, [*b"ab.", *b"XY."]);
        assert_eq!(offers, [4, 3]);
        assert_eq!(waits.each_ref().map(Cell::get), [1, 1]);
        for (job, exit) in jobs.into_iter().zip(exits) {
            assert_eq!(
                job.into_completion()
                    .unwrap_or_else(|_| panic!("job completion missing")),
                LinuxTermination::Exited(exit)
            );
        }
    }

    #[test]
    fn hosted_utf8_output_resumes_after_a_full_sink_mid_character() {
        let expected = b"\xe7\x8c\xab\n";
        let mut stdin = FiniteInput::new(b"");
        let mut output = FiniteInput::new(expected);
        let mut scratch = [0; 4];
        let mut console = HostedConsoleLifecycle::new(
            ConsoleReadSession::new(&mut stdin),
            ConsoleSession::new(&mut output, &mut scratch).unwrap(),
        );
        assert_eq!(console.close_read(), ConsoleReadClose::Closed);
        let wait_calls = Cell::new(0);
        let observe_wait = || {
            wait_calls.set(wait_calls.get() + 1);
            LinuxWaitStatus::from_raw(7 << 8)
        };

        let mut sink_storage = [0; 1];
        let mut sink = BufferedOutput {
            storage: &mut sink_storage,
            occupied: 0,
        };
        let mut reconstructed = [b'.'; 6];
        let one = ConsoleDrive::Progress(WriteByteCount::new(1).unwrap());
        assert_eq!(
            console.drive_write(|pending| {
                assert_eq!(pending, expected);
                sink.offer_available(pending)
            }),
            Ok(one)
        );
        assert_eq!(sink.bytes(), b"\xe7");
        assert_eq!(
            console.drive_write(|pending| {
                assert_eq!(pending, &expected[1..]);
                sink.offer_available(pending)
            }),
            Ok(ConsoleDrive::WouldBlock)
        );
        assert_eq!(sink.bytes(), b"\xe7");
        assert_eq!(console.write_status().pending_bytes, 3);
        assert_eq!(
            console.observe_terminal(&observe_wait),
            Err(ConsoleTerminalError::PendingDrain)
        );
        assert_eq!(wait_calls.get(), 0);

        for offset in 0..expected.len() {
            if offset != 0 {
                assert_eq!(
                    console.drive_write(|pending| {
                        assert_eq!(pending, &expected[offset..]);
                        sink.offer_available(pending)
                    }),
                    Ok(one)
                );
            }
            assert_eq!(
                sink.drain_into(&mut reconstructed[1 + offset..2 + offset]),
                1
            );
        }
        assert_eq!(&reconstructed, b".\xe7\x8c\xab\n.");
        assert_eq!(core::str::from_utf8(&reconstructed[1..5]), Ok("\u{732b}\n"));
        assert!(sink.bytes().is_empty());
        assert_eq!(console.write_status().pending_bytes, 0);
        assert_eq!(
            console.drive_write(|_| panic!("drained output must not be offered twice")),
            Ok(ConsoleDrive::Eof)
        );
        assert_eq!(console.finish_write(), ConsoleWriteFinish::Finished);
        assert_eq!(console.observe_terminal(&observe_wait), Ok(()));
        assert_eq!(
            console.observe_terminal(observe_wait),
            Err(ConsoleTerminalError::AlreadyRecorded)
        );
        assert_eq!(wait_calls.get(), 1);
        assert_eq!(
            console
                .into_completion()
                .unwrap_or_else(|_| panic!("hosted exit was not delivered")),
            LinuxTermination::Exited(7)
        );
    }

    #[test]
    fn hosted_jobs_keep_streams_and_exits_separate_in_both_orders() {
        let one = ConsoleDrive::Progress(WriteByteCount::new(1).unwrap());
        let two = ConsoleDrive::Progress(WriteByteCount::new(2).unwrap());
        let ready = ConsoleReadAvailability::Ready(NonZeroUsize::MIN);
        let exits = [7, 19];

        for order in [[0, 1], [1, 0]] {
            let [mut left_in, mut right_in] = [FiniteInput::new(b""), FiniteInput::new(b"")];
            let [mut left_out, mut right_out] = [FiniteInput::new(b"ab"), FiniteInput::new(b"XY")];
            let [mut left_scratch, mut right_scratch] = [[0; 2]; 2];
            let mut jobs = [
                HostedConsoleLifecycle::new(
                    ConsoleReadSession::new(&mut left_in),
                    ConsoleSession::new(&mut left_out, &mut left_scratch).unwrap(),
                ),
                HostedConsoleLifecycle::new(
                    ConsoleReadSession::new(&mut right_in),
                    ConsoleSession::new(&mut right_out, &mut right_scratch).unwrap(),
                ),
            ];
            for job in &mut jobs {
                let mut input_guard = [b'.'];
                assert_eq!(job.read_into(&mut input_guard, ready), ConsoleRead::Eof);
                assert_eq!(input_guard, [b'.']);
                assert_eq!(job.close_read(), ConsoleReadClose::Closed);
            }

            let mut left_sink = [0; 1];
            let mut right_sink = [0; 2];
            let mut stdout = [
                BufferedOutput {
                    storage: &mut left_sink,
                    occupied: 0,
                },
                BufferedOutput {
                    storage: &mut right_sink,
                    occupied: 0,
                },
            ];
            assert_eq!(
                jobs[0].drive_write(|pending| stdout[0].offer_available(pending)),
                Ok(one)
            );
            assert_eq!(
                jobs[0].drive_write(|pending| stdout[0].offer_available(pending)),
                Ok(ConsoleDrive::WouldBlock)
            );
            let blocked = jobs[0].write_status();
            assert_eq!(blocked.pending_bytes, 1);
            assert_eq!(
                jobs[1].drive_write(|pending| stdout[1].offer_available(pending)),
                Ok(two)
            );

            let [mut left_error, mut right_error] =
                [FiniteInput::new(b"!"), FiniteInput::new(b"?")];
            let [mut left_err_scratch, mut right_err_scratch] = [[0; 1]; 2];
            let [mut left_err_sink, mut right_err_sink] = [[0; 1]; 2];
            let mut stderr = [
                BufferedOutput {
                    storage: &mut left_err_sink,
                    occupied: 0,
                },
                BufferedOutput {
                    storage: &mut right_err_sink,
                    occupied: 0,
                },
            ];
            drain_and_finish(
                &mut ConsoleSession::new(&mut left_error, &mut left_err_scratch).unwrap(),
                &mut stderr[0],
            )
            .unwrap();
            drain_and_finish(
                &mut ConsoleSession::new(&mut right_error, &mut right_err_scratch).unwrap(),
                &mut stderr[1],
            )
            .unwrap();
            assert_eq!(jobs[0].write_status(), blocked);
            assert_eq!(stdout[0].bytes(), b"a");
            assert_eq!(stdout[1].bytes(), b"XY");
            assert!(
                jobs.iter()
                    .all(|job| job.terminal_status() == ConsoleTerminalState::PendingDrain)
            );

            let mut stdout_readers = [[b'.'; 3]; 2];
            let mut stderr_readers = [[b'.'; 2]; 2];
            for index in order {
                let peer = 1 - index;
                let peer_before = (jobs[peer].write_status(), jobs[peer].terminal_status());
                let destination = &mut stdout_readers[index];
                if index == 0 {
                    assert_eq!(stdout[0].drain_into(&mut destination[..1]), 1);
                    assert_eq!(
                        jobs[0].drive_write(|pending| {
                            assert_eq!(pending, b"b");
                            stdout[0].offer_available(pending)
                        }),
                        Ok(one)
                    );
                    assert_eq!(stdout[0].drain_into(&mut destination[1..]), 1);
                } else {
                    assert_eq!(stdout[1].drain_into(destination), 2);
                }
                assert_eq!(stdout[index].drain_into(&mut [0]), 0);
                assert_eq!(stderr[index].drain_into(&mut stderr_readers[index]), 1);
                assert_eq!(stderr[index].drain_into(&mut [0]), 0);
                assert_eq!(
                    jobs[index].drive_write(|_| panic!("drained job offered output again")),
                    Ok(ConsoleDrive::Eof)
                );
                assert_eq!(jobs[index].finish_write(), ConsoleWriteFinish::Finished);
                assert_eq!(
                    jobs[index].observe_terminal(|| LinuxWaitStatus::from_raw(
                        i32::from(exits[index]) << 8
                    )),
                    Ok(())
                );
                assert_eq!(
                    jobs[index].terminal_status(),
                    ConsoleTerminalState::Completed(LinuxTermination::Exited(exits[index]))
                );
                assert_eq!(
                    (jobs[peer].write_status(), jobs[peer].terminal_status()),
                    peer_before
                );
            }

            assert_eq!(stdout_readers, [*b"ab.", *b"XY."]);
            assert_eq!(stderr_readers, [*b"!.", *b"?."]);
            for (job, exit) in jobs.into_iter().zip(exits) {
                assert_eq!(
                    job.into_completion()
                        .unwrap_or_else(|_| panic!("job was not completed")),
                    LinuxTermination::Exited(exit)
                );
            }
        }
    }

    #[test]
    fn startup_to_result_completes_after_retry_and_cancels_only_its_peer() {
        assert_eq!(
            run_startup_to_result().unwrap(),
            [
                WorkflowSummary {
                    startup_bytes: 48,
                    output_bytes: 3,
                    result: WorkflowResult::Completed(LinuxTermination::Exited(7)),
                },
                WorkflowSummary {
                    startup_bytes: 32,
                    output_bytes: 1,
                    result: WorkflowResult::Cancelled(
                        mrml_doors_linux::console::ConsoleCancellation {
                            discarded_pending_bytes: 1
                        },
                    ),
                },
            ]
        );
    }

    #[test]
    fn terminal_result_observes_wait_only_after_both_directions_close() {
        let mut input = FiniteInput::new(b"");
        let mut output = FiniteInput::new(b"");
        let mut scratch = [0; 1];
        let mut lifecycle = HostedConsoleLifecycle::new(
            ConsoleReadSession::new(&mut input),
            ConsoleSession::new(&mut output, &mut scratch).unwrap(),
        );
        let calls = Cell::new(0);
        let observe_wait = || {
            calls.set(calls.get() + 1);
            LinuxWaitStatus::from_raw(37 << 8)
        };

        assert_eq!(
            lifecycle.observe_terminal(&observe_wait),
            Err(ConsoleTerminalError::PendingDrain)
        );
        assert_eq!(
            lifecycle.read_into(&mut [0], ConsoleReadAvailability::Ready(NonZeroUsize::MIN)),
            ConsoleRead::Eof
        );
        assert_eq!(lifecycle.read_status(), ConsoleReadState::EofObserved);
        assert_eq!(
            lifecycle.observe_terminal(&observe_wait),
            Err(ConsoleTerminalError::PendingDrain)
        );
        assert_eq!(lifecycle.close_read(), ConsoleReadClose::Closed);
        assert_eq!(
            lifecycle.observe_terminal(&observe_wait),
            Err(ConsoleTerminalError::PendingDrain)
        );
        assert_eq!(
            lifecycle.drive_write(|_| panic!("no output at EOF")),
            Ok(ConsoleDrive::Eof)
        );
        assert_eq!(
            lifecycle.observe_terminal(&observe_wait),
            Err(ConsoleTerminalError::PendingDrain)
        );
        assert_eq!(calls.get(), 0);
        assert_eq!(lifecycle.finish_write(), ConsoleWriteFinish::Finished);
        assert_eq!(
            lifecycle.observe_terminal(|| None),
            Err(ConsoleTerminalError::MissingWait)
        );
        assert_eq!(
            lifecycle.observe_terminal(|| Some(LinuxWaitStatus::Continued)),
            Err(ConsoleTerminalError::NonterminalWait)
        );
        assert_eq!(
            lifecycle.terminal_status(),
            ConsoleTerminalState::AwaitingObservation
        );
        assert_eq!(lifecycle.observe_terminal(observe_wait), Ok(()));
        assert_eq!(
            lifecycle.terminal_status(),
            ConsoleTerminalState::Completed(LinuxTermination::Exited(37))
        );
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn terminal_result_keeps_the_observed_signal_distinct_from_an_exit_code() {
        let signaled =
            run_duplex(CloseOrder::WriteFirst, || LinuxWaitStatus::from_raw(15)).unwrap();
        let exited = run_duplex(CloseOrder::WriteFirst, || {
            LinuxWaitStatus::from_raw(15 << 8)
        })
        .unwrap();

        assert_eq!(signaled.read, ConsoleReadState::Closed);
        assert_eq!(signaled.write.state, ConsoleWriteState::Finished);
        assert_eq!(signaled.write.pending_bytes, 0);
        assert_eq!(signaled.read, exited.read);
        assert_eq!(signaled.write, exited.write);
        assert_eq!(exited.wait, LinuxTermination::Exited(15));
        assert!(matches!(signaled.wait, LinuxTermination::Signaled(signal) if signal.get() == 15));
    }

    #[test]
    fn second_observer_cannot_replace_either_terminal_outcome() {
        let calls = Cell::new(0);
        for (first, conflict) in [(15, 15 << 8), (15 << 8, 15)] {
            let mut input = FiniteInput::new(b"");
            let mut output = FiniteInput::new(b"");
            let mut scratch = [0; 1];
            let mut lifecycle = HostedConsoleLifecycle::new(
                ConsoleReadSession::new(&mut input),
                ConsoleSession::new(&mut output, &mut scratch).unwrap(),
            );
            assert_eq!(lifecycle.close_read(), ConsoleReadClose::Closed);
            assert_eq!(
                lifecycle.drive_write(|_| panic!("no output at EOF")),
                Ok(ConsoleDrive::Eof)
            );
            assert_eq!(lifecycle.finish_write(), ConsoleWriteFinish::Finished);

            lifecycle
                .observe_terminal(|| LinuxWaitStatus::from_raw(first))
                .unwrap();
            let recorded = lifecycle.terminal_status();
            assert!(matches!(recorded, ConsoleTerminalState::Completed(_)));
            assert_eq!(
                lifecycle.observe_terminal(|| {
                    calls.set(calls.get() + 1);
                    LinuxWaitStatus::from_raw(conflict)
                }),
                Err(ConsoleTerminalError::AlreadyRecorded)
            );
            assert_eq!(lifecycle.terminal_status(), recorded);
        }
        assert_eq!(calls.get(), 0);
    }

    #[test]
    fn startup_session_reads_reorder_without_exposing_shared_contents() {
        assert_eq!(
            run_startup_sessions().unwrap(),
            [
                StartupSummary {
                    arguments: 2,
                    environment: 1,
                    directory_bytes: 6,
                    table_bytes: 48,
                },
                StartupSummary {
                    arguments: 1,
                    environment: 3,
                    directory_bytes: 11,
                    table_bytes: 56,
                },
            ]
        );
    }

    #[test]
    fn startup_summary_withholds_contents_at_equal_shape() {
        let window = [0x5a; 48];
        let cases = [
            ([b"one".as_slice(), b""], [b"MODE=".as_slice()], b"/one"),
            (
                [b"two".as_slice(), b"other argument"],
                [b"PEER=value".as_slice()],
                b"/two",
            ),
        ];
        let expected = StartupSummary {
            arguments: 2,
            environment: 1,
            directory_bytes: 4,
            table_bytes: 48,
        };

        for (arguments, environment, directory) in cases {
            let request = HostedStartupRequest::new(&arguments, &environment, directory).unwrap();
            assert_eq!(
                read_startup_summary(&request, &arguments, &environment, directory, &window)
                    .unwrap(),
                expected
            );
        }
    }

    #[test]
    fn startup_metadata_copies_round_trip_separate_local_windows() {
        assert_eq!(run_startup_metadata_copy().unwrap(), [(48, 32), (24, 16)]);
    }

    #[test]
    fn first_terminal_observations_stay_local_to_two_console_sessions() {
        let first_startup =
            HostedStartupRequest::new(&[b"\xff"], &[b"MODE=\x80"], b"/one").unwrap();
        let peer_startup = HostedStartupRequest::new(&[b"\xfe"], &[b"MODE=\x81"], b"/two").unwrap();
        let auxiliary = AuxiliaryVector::new(&[AuxiliaryEntry::Null]).unwrap();
        let mut first_window = [0x53; 157];
        let mut peer_window = [0x64; 157];
        check_startup_metadata_copy(&mut first_window, &first_startup, &auxiliary, 0xff).unwrap();
        check_startup_metadata_copy(&mut peer_window, &peer_startup, &auxiliary, 0x80).unwrap();
        let startup_before = (first_window, peer_window);

        let mut first_input = FiniteInput::new(b"");
        let mut first_output = FiniteInput::new(b"ab");
        let mut first_buffer = [0; 2];
        let mut first = HostedConsoleLifecycle::new(
            ConsoleReadSession::new(&mut first_input),
            ConsoleSession::new(&mut first_output, &mut first_buffer).unwrap(),
        );
        let mut peer_input = FiniteInput::new(b"");
        let mut peer_output = FiniteInput::new(b"x");
        let mut peer_buffer = [0; 1];
        let mut peer = HostedConsoleLifecycle::new(
            ConsoleReadSession::new(&mut peer_input),
            ConsoleSession::new(&mut peer_output, &mut peer_buffer).unwrap(),
        );
        assert_eq!(
            peer.drive_write(|_| WriteByteCount::new(0)),
            Ok(ConsoleDrive::WouldBlock)
        );
        let peer_before = (
            peer.read_status(),
            peer.write_status(),
            peer.terminal_status(),
        );

        let mut storage = [0; 2];
        let mut sink = BufferedOutput {
            storage: &mut storage,
            occupied: 0,
        };
        assert_eq!(first.close_read(), ConsoleReadClose::Closed);
        assert_eq!(
            first.drive_write(|bytes| sink.offer(bytes, 1)),
            Ok(ConsoleDrive::Progress(WriteByteCount::new(1).unwrap()))
        );
        assert_eq!(first.finish_write(), ConsoleWriteFinish::PendingBytes(1));
        assert_eq!(first.terminal_status(), ConsoleTerminalState::PendingDrain);
        assert_eq!(
            first.observe_terminal(|| panic!("pending output cannot invoke wait")),
            Err(ConsoleTerminalError::PendingDrain)
        );
        assert_eq!(
            first.drive_write(|bytes| sink.offer(bytes, bytes.len())),
            Ok(ConsoleDrive::Progress(WriteByteCount::new(1).unwrap()))
        );
        assert_eq!(first.drive_write(|_| unreachable!()), Ok(ConsoleDrive::Eof));
        assert!(sink.bytes() == b"ab");
        assert_eq!(first.finish_write(), ConsoleWriteFinish::Finished);
        assert_eq!(
            first.terminal_status(),
            ConsoleTerminalState::AwaitingObservation
        );
        let exited = || LinuxWaitStatus::from_raw(15 << 8);
        let signaled = || LinuxWaitStatus::from_raw(15);
        first.observe_terminal(exited).unwrap();
        let first_result = ConsoleTerminalState::Completed(LinuxTermination::Exited(15));
        assert_eq!(first.terminal_status(), first_result);
        assert_eq!(first.terminal_status(), first_result);
        assert_eq!(
            (
                peer.read_status(),
                peer.write_status(),
                peer.terminal_status()
            ),
            peer_before
        );

        assert_eq!(peer.close_read(), ConsoleReadClose::Closed);
        assert_eq!(
            peer.drive_write(|bytes| {
                assert!(bytes == b"x");
                WriteByteCount::new(1)
            }),
            Ok(ConsoleDrive::Progress(WriteByteCount::new(1).unwrap()))
        );
        assert_eq!(peer.drive_write(|_| unreachable!()), Ok(ConsoleDrive::Eof));
        assert_eq!(peer.finish_write(), ConsoleWriteFinish::Finished);
        peer.observe_terminal(signaled).unwrap();
        let peer_result = peer.terminal_status();
        assert!(
            matches!(peer_result, ConsoleTerminalState::Completed(LinuxTermination::Signaled(signal)) if signal.get() == 15)
        );
        assert_eq!(
            first.observe_terminal(signaled),
            Err(ConsoleTerminalError::AlreadyRecorded)
        );
        assert_eq!(
            peer.observe_terminal(exited),
            Err(ConsoleTerminalError::AlreadyRecorded)
        );
        assert_eq!(first.terminal_status(), first_result);
        assert_eq!(peer.terminal_status(), peer_result);

        assert!((first_window, peer_window) == startup_before);
        assert!(first_startup.arguments().eq([&b"\xff"[..]]));
        assert!(first_startup.environment().eq([&b"MODE=\x80"[..]]));
        assert!(first_startup.current_directory() == b"/one");
        assert!(peer_startup.arguments().eq([&b"\xfe"[..]]));
        assert!(peer_startup.environment().eq([&b"MODE=\x81"[..]]));
        assert!(peer_startup.current_directory() == b"/two");
    }

    #[test]
    fn closed_directions_do_not_turn_continued_wait_into_termination() {
        for order in [CloseOrder::ReadFirst, CloseOrder::WriteFirst] {
            assert_eq!(
                run_duplex(order, || Some(LinuxWaitStatus::Continued)),
                Err("terminal result requires a terminating wait observation")
            );
        }
    }
}
