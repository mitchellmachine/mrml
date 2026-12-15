//! Run a finite Linux input and output example over private, in-memory bytes.

#![forbid(unsafe_code)]

use mrml_doors_common::console_bytes::append;
use mrml_doors_linux::{
    descriptor::WriteByteCount,
    input::{FiniteInput, read_at},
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

#[cfg(not(test))]
fn main() -> Result<(), &'static str> {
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
