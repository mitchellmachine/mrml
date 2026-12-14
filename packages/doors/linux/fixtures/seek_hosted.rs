//! Hosted controls for seeking within a caller-owned finite input.

#![forbid(unsafe_code)]

use mrml_doors_linux::input::{FiniteInput, SeekError, SeekFrom};

#[test]
fn seek_from_start_current_and_end_changes_the_next_read() {
    let mut input = FiniteInput::new_seekable(b"abcde");
    let mut pair = [b'.'; 2];
    assert_eq!(input.seek(SeekFrom::Start(1)), Ok(1));
    assert_eq!(input.read_into(&mut pair).get(), 2);
    assert_eq!(&pair, b"bc");

    let mut byte = [b'.'; 1];
    assert_eq!(input.seek(SeekFrom::Current(-1)), Ok(2));
    assert_eq!(input.read_into(&mut byte).get(), 1);
    assert_eq!(&byte, b"c");
    assert_eq!(input.seek(SeekFrom::End(-1)), Ok(4));
    assert_eq!(input.read_into(&mut byte).get(), 1);
    assert_eq!(&byte, b"e");
}

#[test]
fn failed_seek_preserves_the_cursor() {
    let mut input = FiniteInput::new_seekable(b"abcde");
    assert_eq!(input.seek(SeekFrom::Start(2)), Ok(2));
    assert_eq!(
        input.seek(SeekFrom::Current(-3)),
        Err(SeekError::NegativePosition)
    );
    assert_eq!(input.seek(SeekFrom::Current(0)), Ok(2));
    assert_eq!(
        input.seek(SeekFrom::End(i64::MAX)),
        Err(SeekError::PositionOverflow)
    );
    assert_eq!(input.seek(SeekFrom::Current(0)), Ok(2));

    let mut byte = [b'.'; 1];
    assert_eq!(input.read_into(&mut byte).get(), 1);
    assert_eq!(&byte, b"c");
}

#[test]
fn seek_beyond_eof_preserves_the_offset_after_an_empty_read() {
    let mut input = FiniteInput::new_seekable(b"abc");
    let mut byte = [b'.'; 1];
    assert_eq!(input.seek(SeekFrom::End(1)), Ok(4));
    assert_eq!(input.read_into(&mut byte).get(), 0);
    assert_eq!(&byte, b".");
    assert_eq!(input.seek(SeekFrom::Current(0)), Ok(4));

    assert_eq!(input.seek(SeekFrom::Start(i64::MAX)), Ok(i64::MAX));
    assert_eq!(input.read_into(&mut byte).get(), 0);
    assert_eq!(input.seek(SeekFrom::Current(0)), Ok(i64::MAX));
    assert_eq!(input.seek(SeekFrom::Start(0)), Ok(0));
    assert_eq!(input.read_into(&mut byte).get(), 1);
    assert_eq!(&byte, b"a");
}

#[test]
fn sequential_input_refuses_seek_and_keeps_reading_in_order() {
    let mut input = FiniteInput::new(b"abc");
    let mut byte = [b'.'; 1];
    assert_eq!(input.read_into(&mut byte).get(), 1);
    assert_eq!(&byte, b"a");
    assert_eq!(input.seek(SeekFrom::Start(0)), Err(SeekError::NotSeekable));
    assert_eq!(input.read_into(&mut byte).get(), 1);
    assert_eq!(&byte, b"b");
}
