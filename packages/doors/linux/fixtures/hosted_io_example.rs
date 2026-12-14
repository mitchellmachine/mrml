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
