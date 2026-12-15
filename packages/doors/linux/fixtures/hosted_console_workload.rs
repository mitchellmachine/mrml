//! Run a hosted console transfer, position snapshot, and wait observation.

#![forbid(unsafe_code)]

use core::num::NonZeroUsize;
use mrml_doors_common::console_bytes::append;
use mrml_doors_linux::{
    LinuxTermination, LinuxWaitStatus,
    console::{
        ConsoleDrive, ConsoleSession, ConsoleWriteFinish, ConsoleWriteSnapshot, ConsoleWriteState,
    },
    descriptor::WriteByteCount,
    input::{
        ConsoleRead, ConsoleReadAvailability, ConsoleReadClose, ConsoleReadSession,
        ConsoleReadState, FiniteInput, InputPosition, SeekFrom,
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

    fn bytes(&self) -> &[u8] {
        &self.storage[..self.occupied]
    }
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

#[derive(Debug, Eq, PartialEq)]
struct TerminalResult {
    read: ConsoleReadState,
    write: ConsoleWriteSnapshot,
    wait: LinuxTermination,
}

fn collect_terminal_result(
    reader: &ConsoleReadSession<'_, '_>,
    writer: &ConsoleSession<'_, '_>,
    observe_wait: impl FnOnce() -> LinuxWaitStatus,
) -> Result<TerminalResult, &'static str> {
    let read = reader.status();
    if read != ConsoleReadState::Closed {
        return Err("terminal result requires a closed read side");
    }
    let write = writer.status();
    if write.state != ConsoleWriteState::Finished {
        return Err("terminal result requires a finished write side");
    }
    let LinuxWaitStatus::Terminated(wait) = observe_wait() else {
        return Err("terminal result requires a terminating wait observation");
    };
    Ok(TerminalResult { read, write, wait })
}

enum CloseOrder {
    ReadFirst,
    WriteFirst,
}

fn run_duplex(
    order: CloseOrder,
    observe_wait: impl FnOnce() -> LinuxWaitStatus,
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
    let mut reopened = ConsoleReadSession::new(&mut read_input);
    let mut replay = *b"...";
    if reopened.status() != ConsoleReadState::Open
        || !matches!(
            reopened.read_into(&mut replay, ready),
            ConsoleRead::Progress(count) if count.get() == 2
        )
        || replay != *b"bc."
        || reopened.status() != ConsoleReadState::Open
        || reopened.read_into(&mut replay[2..], ready) != ConsoleRead::Eof
        || reopened.status() != ConsoleReadState::EofObserved
        || reopened.close() != ConsoleReadClose::Closed
        || reopened.status() != ConsoleReadState::Closed
    {
        return Err("reopened duplex input did not read and close at its own EOF");
    }

    collect_terminal_result(&reopened, &writer, observe_wait)
}

#[cfg(not(test))]
fn print_duplex() -> Result<(), &'static str> {
    for (order, label, exit) in [
        (CloseOrder::ReadFirst, "read-first", 7),
        (CloseOrder::WriteFirst, "write-first", 9),
    ] {
        let result = run_duplex(order, || LinuxWaitStatus::from_raw(exit << 8).unwrap())?;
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
fn print_terminal_summary() -> Result<(), &'static str> {
    let result = run_duplex(CloseOrder::ReadFirst, || {
        LinuxWaitStatus::from_raw(7 << 8).unwrap()
    })?;
    let LinuxTermination::Exited(code) = result.wait else {
        return Err("terminal summary example expected a normal exit");
    };
    println!(
        "Terminal result: read {:?}, write {:?}, pending {}, wait exited {code}",
        result.read, result.write.state, result.write.pending_bytes
    );
    Ok(())
}

#[cfg(not(test))]
fn main() -> Result<(), &'static str> {
    let mut args = std::env::args_os().skip(1);
    if let Some(mode) = args.next() {
        if mode == "--duplex" && args.next().is_none() {
            return print_duplex();
        }
        if mode == "--terminal-summary" && args.next().is_none() {
            return print_terminal_summary();
        }
        return Err("usage: hosted_console_workload [--duplex | --terminal-summary]");
    }

    run_workload(|| LinuxWaitStatus::from_raw(0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    #[test]
    fn terminal_result_observes_wait_only_after_both_directions_close() {
        let mut input = FiniteInput::new(b"");
        let mut output = FiniteInput::new(b"");
        let mut scratch = [0; 1];
        let mut reader = ConsoleReadSession::new(&mut input);
        let mut writer = ConsoleSession::new(&mut output, &mut scratch).unwrap();
        let calls = Cell::new(0);
        let observe_wait = || {
            calls.set(calls.get() + 1);
            LinuxWaitStatus::from_raw(37 << 8).unwrap()
        };

        assert_eq!(
            collect_terminal_result(&reader, &writer, &observe_wait),
            Err("terminal result requires a closed read side")
        );
        assert_eq!(reader.close(), ConsoleReadClose::Closed);
        assert_eq!(
            collect_terminal_result(&reader, &writer, &observe_wait),
            Err("terminal result requires a finished write side")
        );
        assert_eq!(calls.get(), 0);

        assert_eq!(
            writer.drive(|_| panic!("no output at EOF")),
            Ok(ConsoleDrive::Eof)
        );
        assert_eq!(writer.finish_write(), ConsoleWriteFinish::Finished);
        assert_eq!(
            collect_terminal_result(&reader, &writer, observe_wait),
            Ok(TerminalResult {
                read: ConsoleReadState::Closed,
                write: ConsoleWriteSnapshot {
                    state: ConsoleWriteState::Finished,
                    pending_bytes: 0,
                },
                wait: LinuxTermination::Exited(37),
            })
        );
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn closed_directions_do_not_turn_continued_wait_into_termination() {
        for order in [CloseOrder::ReadFirst, CloseOrder::WriteFirst] {
            assert_eq!(
                run_duplex(order, || LinuxWaitStatus::Continued),
                Err("terminal result requires a terminating wait observation")
            );
        }
    }
}
