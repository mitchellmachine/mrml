//! Run a finite Linux input and output example over private, in-memory bytes.

#![forbid(unsafe_code)]

mod hosted_line_buffer;

use core::num::NonZeroUsize;
use hosted_line_buffer::{LineBuffer, LineStep};
use mrml_doors_common::console_bytes::append;
use mrml_doors_linux::{
    LinuxTermination, LinuxWaitStatus,
    descriptor::WriteByteCount,
    input::{
        ConsoleRead, ConsoleReadAvailability, ConsoleReadClose, ConsoleReadSession, FiniteInput,
        read_at,
    },
};

#[derive(Debug, Eq, PartialEq)]
struct Counts {
    sequential: i64,
    empty: i64,
    positional: i64,
    accepted_output: i64,
    resumed: i64,
    eof: i64,
}

fn run_example() -> Option<Counts> {
    let source = b"abcde";
    let mut cursor = FiniteInput::new(source);
    let mut first = [b'.'; 3];
    let sequential = cursor.read_into(&mut first).get();
    let empty = cursor.read_into(&mut []).get();

    let mut preview = [b'.'; 2];
    let positional = read_at(source, 4, &mut preview)?.get();

    let request = first.get(..usize::try_from(sequential).ok()?)?;
    let accepted = request.get(..2)?;
    let mut sink = *b"old.....";
    let occupied = append(&mut sink, 3, 5, accepted)?;
    let output = WriteByteCount::from_prefix_growth(request.len() as u64, 3, occupied as u64)?;

    let mut tail = [b'.'; 3];
    let resumed = cursor.read_into(&mut tail).get();
    let eof = cursor.read_into(&mut tail).get();

    if preview != *b"e." || sink != *b"oldab..." || tail != *b"de." {
        return None;
    }

    Some(Counts {
        sequential,
        empty,
        positional,
        accepted_output: output.get(),
        resumed,
        eof,
    })
}

fn run_read_lifecycle(
    observe_wait: impl FnOnce() -> LinuxWaitStatus,
) -> Result<LinuxWaitStatus, &'static str> {
    let mut input = FiniteInput::new(b"abc");
    let mut session = ConsoleReadSession::new(&mut input);
    let mut output = *b"....";
    let one = ConsoleReadAvailability::Ready(NonZeroUsize::MIN);
    let ready = ConsoleReadAvailability::Ready(NonZeroUsize::new(4).unwrap());
    let blocked = ConsoleReadAvailability::WouldBlock;

    if !matches!(
        session.read_into(&mut output[..3], one),
        ConsoleRead::Progress(count) if count.get() == 1
    ) || output != *b"a..."
    {
        return Err("expected one byte from the ready input window");
    }
    if session.read_into(&mut output[1..3], blocked) != ConsoleRead::WouldBlock
        || output != *b"a..."
    {
        return Err("unavailable input changed the destination");
    }
    if !matches!(
        session.read_into(&mut output[1..], ready),
        ConsoleRead::Progress(count) if count.get() == 2
    ) || output != *b"abc."
    {
        return Err("resumed read did not copy the remaining input");
    }
    if session.read_into(&mut output[3..], ready) != ConsoleRead::Eof
        || session.read_into(&mut output[3..], blocked) != ConsoleRead::Eof
        || output != *b"abc."
    {
        return Err("terminal EOF was not stable");
    }
    if session.close() != ConsoleReadClose::Closed
        || session.close() != ConsoleReadClose::AlreadyClosed
        || session.read_into(&mut output[3..], ready) != ConsoleRead::Closed
        || output != *b"abc."
    {
        return Err("close changed the destination or reopened the reader");
    }
    Ok(observe_wait())
}

#[cfg(not(test))]
fn print_read_lifecycle() -> Result<(), &'static str> {
    let wait = run_read_lifecycle(|| LinuxWaitStatus::from_raw(7 << 8).unwrap())?;
    let LinuxWaitStatus::Terminated(LinuxTermination::Exited(code)) = wait else {
        return Err("read lifecycle example did not observe a normal modeled exit");
    };
    println!("Read lifecycle: short 1, would block, resumed 2, EOF, closed, wait exited {code}");
    Ok(())
}

#[cfg(not(test))]
fn print_line_example(capacity: usize) -> Result<(), &'static str> {
    let mut storage = [0; 8];
    let mut line = storage
        .get_mut(..capacity)
        .and_then(LineBuffer::new)
        .ok_or("line buffer capacity must be between 1 and 8")?;
    let mut source = FiniteInput::new(b"red\nblue");
    let mut reader = ConsoleReadSession::new(&mut source);
    let ready = ConsoleReadAvailability::Ready(NonZeroUsize::MIN);
    let mut paused = false;
    loop {
        match line.advance(|bytes| reader.read_into(bytes, ready)) {
            LineStep::Partial(count) if !paused => {
                if line
                    .advance(|bytes| reader.read_into(bytes, ConsoleReadAvailability::WouldBlock))
                    != LineStep::WouldBlock(count)
                {
                    return Err("the unavailable input changed the partial line");
                }
                println!("line input: paused (buffered byte count {count})");
                paused = true;
            }
            LineStep::Partial(_) => {}
            LineStep::Complete(count) => {
                println!("line input: complete (byte count {count})");
                line.clear();
            }
            LineStep::Full(count) => {
                println!("line input: buffer full (byte count {count})");
                line.clear();
            }
            LineStep::Eof(trailing) => {
                println!("line input: EOF (trailing byte count {trailing})");
                return Ok(());
            }
            LineStep::WouldBlock(_) | LineStep::Closed(_) => {
                return Err("the ready line input could not advance");
            }
        }
    }
}

#[cfg(not(test))]
fn main() -> Result<(), &'static str> {
    let mut args = std::env::args_os().skip(1);
    if let Some(mode) = args.next() {
        if mode == "--read-lifecycle" && args.next().is_none() {
            return print_read_lifecycle();
        }
        if mode == "--line-buffer" {
            let capacity = args
                .next()
                .and_then(|argument| argument.to_str()?.parse().ok())
                .ok_or("line buffer capacity must be between 1 and 8")?;
            if args.next().is_none() {
                return print_line_example(capacity);
            }
        }
        return Err("usage: hosted_io_example [--read-lifecycle | --line-buffer N]");
    }

    let counts = run_example().ok_or("Hosted I/O example produced unexpected bytes")?;
    println!(
        "Byte counts (sequential {}, empty {}, positional {}, accepted output {}, resumed {}, EOF {})",
        counts.sequential,
        counts.empty,
        counts.positional,
        counts.accepted_output,
        counts.resumed,
        counts.eof,
    );
    Ok(())
}

#[test]
fn interleaved_reads_and_output_keep_independent_counts() {
    assert_eq!(
        run_example(),
        Some(Counts {
            sequential: 3,
            empty: 0,
            positional: 1,
            accepted_output: 2,
            resumed: 2,
            eof: 0,
        })
    );
}

#[test]
fn drains_short_writes_and_forwards_only_the_final_short_read() {
    const INPUT: &[u8] = b"abcd\n";
    let mut input = FiniteInput::new(INPUT);
    let mut buffer = [b'.'; 4];
    let mut sink = [b'.'; 8];
    let mut occupied = 0;
    let mut read_counts = [-1; 3];
    let mut write_counts = [-1; 3];
    let mut write_index = 0;

    for read in &mut read_counts {
        *read = input.read_into(&mut buffer).get();
        if *read == 0 {
            break;
        }
        let mut pending = &buffer[..usize::try_from(*read).unwrap()];

        // The modeled stdout sink accepts at most two bytes per write.
        while !pending.is_empty() {
            let before = occupied;
            let accepted = pending.len().min(2);
            occupied = append(&mut sink, before, INPUT.len(), &pending[..accepted]).unwrap();
            let count = WriteByteCount::from_prefix_growth(
                pending.len() as u64,
                before as u64,
                occupied as u64,
            )
            .unwrap()
            .get();
            assert!(count > 0);
            write_counts[write_index] = count;
            write_index += 1;
            pending = &pending[usize::try_from(count).unwrap()..];
        }
    }

    assert_eq!(read_counts, [4, 1, 0]);
    assert_eq!(write_counts, [2, 2, 1]);
    assert_eq!(&buffer, b"\nbcd");
    assert_eq!(occupied, INPUT.len());
    assert_eq!(&sink, b"abcd\n...");
}

#[test]
fn reads_to_eof_and_observes_clean_exit_after_a_buffered_write() {
    use mrml_doors_linux::{LinuxTermination, LinuxWaitStatus};

    let mut input = FiniteInput::new(b"ok\n");
    let mut buffer = [b'.'; 4];
    let mut sink = [b'.'; 5];

    let read = input.read_into(&mut buffer).get();
    assert_eq!(read, 3);
    let requested = &buffer[..usize::try_from(read).unwrap()];
    let written_end = append(&mut sink, 0, 3, requested).unwrap();
    let written =
        WriteByteCount::from_prefix_growth(requested.len() as u64, 0, written_end as u64).unwrap();
    assert_eq!(written.get(), 3);

    assert_eq!(input.read_into(&mut buffer).get(), 0);
    assert_eq!(&buffer, b"ok\n.");

    // The hosted lifecycle supplies its normal-exit status independently.
    let status = LinuxWaitStatus::from_raw(0);
    assert_eq!(
        status,
        Some(LinuxWaitStatus::Terminated(LinuxTermination::Exited(0)))
    );
    assert_eq!(&sink, b"ok\n..");
}

#[test]
fn hosted_read_lifecycle_resumes_and_observes_supplied_wait() {
    let result = run_read_lifecycle(|| LinuxWaitStatus::from_raw(23 << 8).unwrap());
    assert_eq!(
        result,
        Ok(LinuxWaitStatus::Terminated(LinuxTermination::Exited(23)))
    );
}

#[test]
fn empty_read_request_is_distinct_from_temporary_unavailability_and_eof() {
    let mut input = FiniteInput::new(b"");
    let mut session = ConsoleReadSession::new(&mut input);
    let ready = ConsoleReadAvailability::Ready(NonZeroUsize::MIN);
    let blocked = ConsoleReadAvailability::WouldBlock;
    let mut destination = [b'.'; 2];

    assert_eq!(session.read_into(&mut [], ready), ConsoleRead::NoRequest);
    assert_eq!(
        session.read_into(&mut destination, blocked),
        ConsoleRead::WouldBlock
    );
    assert_eq!(session.read_into(&mut destination, ready), ConsoleRead::Eof);
    assert_eq!(session.read_into(&mut [], ready), ConsoleRead::NoRequest);
    assert_eq!(
        session.read_into(&mut destination, blocked),
        ConsoleRead::Eof
    );
    assert_eq!(session.close(), ConsoleReadClose::Closed);
    assert_eq!(session.read_into(&mut [], ready), ConsoleRead::Closed);
    assert_eq!(session.close(), ConsoleReadClose::AlreadyClosed);
    assert_eq!(&destination, b"..");
}

#[test]
fn closing_a_reader_preserves_unread_input_and_independent_peer_progress() {
    let mut input = FiniteInput::new(b"abc");
    let mut peer_input = FiniteInput::new(b"XY");
    let mut peer = ConsoleReadSession::new(&mut peer_input);
    let ready = ConsoleReadAvailability::Ready(NonZeroUsize::MIN);
    let mut destination = [b'.'; 3];
    let mut peer_destination = [b'.'; 3];

    {
        let mut session = ConsoleReadSession::new(&mut input);
        assert!(matches!(
            session.read_into(&mut destination, ready),
            ConsoleRead::Progress(count) if count.get() == 1
        ));
        assert_eq!(session.close(), ConsoleReadClose::Closed);
        assert!(matches!(
            peer.read_into(&mut peer_destination, ready),
            ConsoleRead::Progress(count) if count.get() == 1
        ));
        assert_eq!(session.close(), ConsoleReadClose::AlreadyClosed);
        assert_eq!(
            session.read_into(&mut destination, ready),
            ConsoleRead::Closed
        );
    }
    assert_eq!(&destination, b"a..");
    assert_eq!(&peer_destination, b"X..");

    let mut replacement = ConsoleReadSession::new(&mut input);
    let ready = ConsoleReadAvailability::Ready(NonZeroUsize::new(3).unwrap());
    assert!(matches!(
        replacement.read_into(&mut destination, ready),
        ConsoleRead::Progress(count) if count.get() == 2
    ));
    assert!(matches!(
        peer.read_into(&mut peer_destination[1..], ready),
        ConsoleRead::Progress(count) if count.get() == 1
    ));
    assert_eq!(&destination, b"bc.");
    assert_eq!(&peer_destination, b"XY.");
}

#[test]
fn fresh_reader_observes_repositioned_input_after_prior_eof() {
    use mrml_doors_linux::input::{InputPosition, SeekFrom};

    let mut input = FiniteInput::new_seekable(b"abcd");
    let ready = ConsoleReadAvailability::Ready(NonZeroUsize::new(4).unwrap());
    let mut destination = *b".....";
    {
        let mut original = ConsoleReadSession::new(&mut input);
        assert!(matches!(
            original.read_into(&mut destination, ready),
            ConsoleRead::Progress(count) if count.get() == 4
        ));
        assert_eq!(
            original.read_into(&mut destination, ready),
            ConsoleRead::Eof
        );
        assert_eq!(original.close(), ConsoleReadClose::Closed);
    }
    assert_eq!(&destination, b"abcd.");
    assert_eq!(input.position(), InputPosition::Seekable { offset: 4 });
    assert_eq!(input.seek(SeekFrom::Start(1)), Ok(1));

    let mut destination = *b"...";
    {
        let mut replacement = ConsoleReadSession::new(&mut input);
        let one = ConsoleReadAvailability::Ready(NonZeroUsize::MIN);
        assert!(matches!(
            replacement.read_into(&mut destination, one),
            ConsoleRead::Progress(count) if count.get() == 1
        ));
        assert_eq!(&destination, b"b..");
        assert_eq!(replacement.close(), ConsoleReadClose::Closed);
    }
    assert_eq!(input.position(), InputPosition::Seekable { offset: 2 });
}

#[test]
fn bounded_line_retains_partial_bytes_and_stops_at_lf() {
    let mut storage = [0; 2];
    let mut line = LineBuffer::new(&mut storage).unwrap();
    let mut source = FiniteInput::new(b"a\nb");
    let mut reader = ConsoleReadSession::new(&mut source);
    let ready = ConsoleReadAvailability::Ready(NonZeroUsize::MIN);

    assert_eq!(
        line.advance(|bytes| reader.read_into(bytes, ready)),
        LineStep::Partial(1)
    );
    assert_eq!(
        line.advance(|bytes| reader.read_into(bytes, ConsoleReadAvailability::WouldBlock)),
        LineStep::WouldBlock(1)
    );
    assert!(line.buffered() == b"a");
    assert_eq!(
        line.advance(|bytes| reader.read_into(bytes, ready)),
        LineStep::Complete(2)
    );
    assert_eq!(
        line.advance(|bytes| reader.read_into(bytes, ready)),
        LineStep::Complete(2)
    );
    assert!(line.buffered() == b"a\n");
    line.clear();
    assert_eq!(
        line.advance(|bytes| reader.read_into(bytes, ready)),
        LineStep::Partial(1)
    );
    assert_eq!(
        line.advance(|bytes| reader.read_into(bytes, ready)),
        LineStep::Eof(1)
    );
    assert_eq!(
        line.advance(|bytes| reader.read_into(bytes, ready)),
        LineStep::Eof(1)
    );
    assert!(line.buffered() == b"b");
}

#[test]
fn bounded_line_waits_for_lf_after_cr_and_preserves_both_bytes() {
    let mut storage = [0; 3];
    let mut line = LineBuffer::new(&mut storage).unwrap();
    let mut source = FiniteInput::new(b"x\r\n");
    let mut reader = ConsoleReadSession::new(&mut source);
    let ready = ConsoleReadAvailability::Ready(NonZeroUsize::MIN);
    assert_eq!(
        line.advance(|bytes| reader.read_into(bytes, ready)),
        LineStep::Partial(1)
    );
    assert_eq!(
        line.advance(|bytes| reader.read_into(bytes, ready)),
        LineStep::Partial(2)
    );
    assert_eq!(
        line.advance(|bytes| reader.read_into(bytes, ConsoleReadAvailability::WouldBlock)),
        LineStep::WouldBlock(2)
    );
    assert_eq!(line.buffered(), b"x\r");
    assert_eq!(
        line.advance(|bytes| reader.read_into(bytes, ready)),
        LineStep::Complete(3)
    );
    assert_eq!(line.buffered(), b"x\r\n");
    line.clear();
    assert_eq!(
        line.advance(|bytes| reader.read_into(bytes, ready)),
        LineStep::Eof(0)
    );
}

#[test]
fn full_line_buffer_leaves_the_delimiter_for_the_next_chunk() {
    let mut storage = [0; 2];
    let mut line = LineBuffer::new(&mut storage).unwrap();
    let mut source = FiniteInput::new(b"xy\nz");
    let mut reader = ConsoleReadSession::new(&mut source);
    let ready = ConsoleReadAvailability::Ready(NonZeroUsize::MIN);

    assert_eq!(
        line.advance(|bytes| reader.read_into(bytes, ready)),
        LineStep::Partial(1)
    );
    assert_eq!(
        line.advance(|bytes| reader.read_into(bytes, ready)),
        LineStep::Full(2)
    );
    assert_eq!(
        line.advance(|bytes| reader.read_into(bytes, ready)),
        LineStep::Full(2)
    );
    assert!(line.buffered() == b"xy");
    line.clear();
    assert_eq!(
        line.advance(|bytes| reader.read_into(bytes, ready)),
        LineStep::Complete(1)
    );
    assert!(line.buffered() == b"\n");
    line.clear();
    assert_eq!(
        line.advance(|bytes| reader.read_into(bytes, ready)),
        LineStep::Partial(1)
    );
    assert_eq!(
        line.advance(|bytes| reader.read_into(bytes, ready)),
        LineStep::Eof(1)
    );
    assert!(line.buffered() == b"z");
}

#[test]
fn bounded_line_rejects_zero_capacity_and_keeps_empty_eof_distinct() {
    assert!(LineBuffer::new(&mut []).is_none());
    let mut storage = [0; 1];
    let mut line = LineBuffer::new(&mut storage).unwrap();
    let mut source = FiniteInput::new(b"");
    let mut reader = ConsoleReadSession::new(&mut source);
    let ready = ConsoleReadAvailability::Ready(NonZeroUsize::MIN);

    assert_eq!(
        line.advance(|bytes| reader.read_into(bytes, ready)),
        LineStep::Eof(0)
    );
    assert_eq!(reader.close(), ConsoleReadClose::Closed);
    assert_eq!(
        line.advance(|bytes| reader.read_into(bytes, ready)),
        LineStep::Closed(0)
    );
    assert!(line.buffered().is_empty());
}

#[test]
fn empty_text_io_preserves_reader_state_and_peer_progress() {
    use mrml_doors_linux::input::ConsoleReadState;

    let mut input = FiniteInput::new(b"ab");
    let mut peer_input = FiniteInput::new(b"xy");
    let mut first = ConsoleReadSession::new(&mut input);
    let mut peer = ConsoleReadSession::new(&mut peer_input);
    let ready = ConsoleReadAvailability::Ready(NonZeroUsize::new(2).unwrap());

    let mut first_text = [b'.'; 2];
    assert!(matches!(
        first.read_into(&mut first_text[..1], ready),
        ConsoleRead::Progress(count) if count.get() == 1
    ));
    let mut out = *b"...";
    let budget = out.len();
    let occupied = append(&mut out, 0, budget, &first_text[..1]).unwrap();
    assert_eq!(
        first.read_into(&mut first_text, ConsoleReadAvailability::WouldBlock),
        ConsoleRead::WouldBlock
    );

    assert_eq!(
        first.read_into(&mut first_text[..0], ready),
        ConsoleRead::NoRequest
    );
    let after_empty = append(&mut out, occupied, budget, b"").unwrap();
    assert_eq!(
        WriteByteCount::from_prefix_growth(0, occupied as u64, after_empty as u64)
            .unwrap()
            .get(),
        0
    );

    let mut peer_text = [0; 2];
    assert!(matches!(
        peer.read_into(&mut peer_text, ready),
        ConsoleRead::Progress(count) if count.get() == 2
    ));
    let mut peer_out = *b"???";
    assert_eq!(append(&mut peer_out, 0, 3, &peer_text), Some(2));
    assert_eq!(peer_out, *b"xy?");

    assert_eq!(first.status(), ConsoleReadState::LastReadWouldBlock);
    assert_eq!(out, *b"a..");
    assert_eq!(first_text, *b"a.");
    assert!(matches!(
        first.read_into(&mut first_text, ready),
        ConsoleRead::Progress(count) if count.get() == 1
    ));
    assert_eq!(first.status(), ConsoleReadState::Open);
    assert_eq!(first_text, *b"b.");
    assert_eq!(
        append(&mut out, after_empty, budget, &first_text[..1]),
        Some(2)
    );
    assert_eq!(out, *b"ab.");
    assert_eq!(peer_out, *b"xy?");
}
