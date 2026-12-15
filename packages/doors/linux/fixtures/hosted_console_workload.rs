//! Run a hosted console transfer, position snapshot, and wait observation.

#![forbid(unsafe_code)]

use mrml_doors_common::console_bytes::append;
use mrml_doors_linux::{
    LinuxTermination, LinuxWaitStatus,
    console::{ConsoleDrive, ConsoleSession},
    descriptor::WriteByteCount,
    input::{FiniteInput, InputPosition, SeekFrom},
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

struct Transfer {
    initially_offered: usize,
    initially_accepted: usize,
    pending_at_pause: usize,
    resumed: usize,
}

fn forward_with_pause(
    input: &mut FiniteInput<'_>,
    scratch: &mut [u8],
    output: &mut BufferedOutput<'_>,
) -> Result<Transfer, &'static str> {
    let mut session = ConsoleSession::new(input, scratch).ok_or("empty console scratch")?;
    let mut initially_offered = 0;
    let first = session
        .drive(|pending| {
            initially_offered = pending.len();
            output.offer(pending, 2)
        })
        .map_err(|_| "first write was rejected")?;
    let ConsoleDrive::Progress(first_count) = first else {
        return Err("expected a short write");
    };
    let initially_accepted = first_count.get() as usize;
    let pending_at_pause = initially_offered - initially_accepted;
    if pending_at_pause == 0 {
        return Err("first write drained the entire request");
    }

    let mut offered_at_pause = 0;
    let paused = session
        .drive(|pending| {
            offered_at_pause = pending.len();
            output.offer(pending, 0)
        })
        .map_err(|_| "paused writer rejected the pending bytes")?;
    if paused != ConsoleDrive::WouldBlock || offered_at_pause != pending_at_pause {
        return Err("pause did not retain the unwritten suffix");
    }

    let before_resume = output.occupied;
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

    Ok(Transfer {
        initially_offered,
        initially_accepted,
        pending_at_pause,
        resumed: output.occupied - before_resume,
    })
}

fn offset_bytes(snapshot: InputPosition) -> Result<[u8; 8], &'static str> {
    let mut bytes = [0; 8];
    snapshot
        .write_seek_offset_le(&mut bytes)
        .ok_or("no seekable input offset")?;
    Ok(bytes)
}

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

fn main() -> Result<(), &'static str> {
    run_workload(|| LinuxWaitStatus::from_raw(0))
}
