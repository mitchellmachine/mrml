//! Hosted encoding of copied Linux x86-64 input positions.

#![forbid(unsafe_code)]

use mrml_doors_linux::input::{FiniteInput, InputPosition, OpenInputDescription, SeekFrom};

#[test]
fn copied_position_keeps_its_bytes_after_the_shared_cursor_moves() {
    let description = OpenInputDescription::new(FiniteInput::new_seekable(b"abcde"));
    let reader = description.alias();
    let observer = description.alias();
    let offset = 0x0102_0304_0506_0708;
    assert_eq!(reader.seek(SeekFrom::Start(offset)), Ok(offset));
    let snapshot = observer.position();

    assert_eq!(reader.seek(SeekFrom::Start(3)), Ok(3));
    let mut output = [0xcc; 10];
    assert_eq!(snapshot.write_seek_offset_le(&mut output), Some(8));
    assert_eq!(output, [8, 7, 6, 5, 4, 3, 2, 1, 0xcc, 0xcc]);
    assert_eq!(observer.position(), InputPosition::Seekable { offset: 3 });

    let mut next = [b'.'; 1];
    assert_eq!(reader.read_into(&mut next).get(), 1);
    assert_eq!(next, *b"d");
}

#[test]
fn short_position_buffer_leaves_bytes_and_cursor_ready_for_retry() {
    let description = OpenInputDescription::new(FiniteInput::new_seekable(b"abcde"));
    let alias = description.alias();
    let mut read = [b'.'; 2];
    assert_eq!(alias.read_into(&mut read).get(), 2);
    assert_eq!(read, *b"ab");
    let snapshot = alias.position();

    let mut short = [0xcc; 7];
    assert_eq!(snapshot.write_seek_offset_le(&mut short), None);
    assert_eq!(short, [0xcc; 7]);
    assert_eq!(alias.position(), snapshot);

    let mut retry = [0xcc; 8];
    assert_eq!(snapshot.write_seek_offset_le(&mut retry), Some(8));
    assert_eq!(retry, [2, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(alias.position(), snapshot);
}

#[test]
fn absent_seek_offset_preserves_output_and_differs_from_offset_zero() {
    let sequential = OpenInputDescription::new(FiniteInput::new(b"abc"));
    let mut output = [0xcc; 8];
    assert_eq!(
        sequential
            .alias()
            .position()
            .write_seek_offset_le(&mut output),
        None
    );
    assert_eq!(output, [0xcc; 8]);

    let negative = InputPosition::Seekable { offset: -1 };
    assert_eq!(negative.write_seek_offset_le(&mut output), None);
    assert_eq!(output, [0xcc; 8]);

    let seekable = OpenInputDescription::new(FiniteInput::new_seekable(b"abc"));
    assert_eq!(
        seekable
            .alias()
            .position()
            .write_seek_offset_le(&mut output),
        Some(8)
    );
    assert_eq!(output, [0; 8]);
}
