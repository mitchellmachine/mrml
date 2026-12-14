//! Hosted in-memory controls for positional Linux reads.

#![forbid(unsafe_code)]

use mrml_doors_linux::input::{FiniteInput, read_at};

#[test]
fn positional_read_leaves_sequential_cursor_in_place() {
    let backing = b"abcde";
    let mut sequential = FiniteInput::new(backing);
    let mut first = [b'.'; 1];
    assert_eq!(sequential.read_into(&mut first).get(), 1);
    assert_eq!(&first, b"a");

    let mut tail = [b'.'; 3];
    assert_eq!(read_at(backing, 3, &mut tail).unwrap().get(), 2);
    assert_eq!(&tail, b"de.");

    let mut next = [b'.'; 2];
    assert_eq!(sequential.read_into(&mut next).get(), 2);
    assert_eq!(&next, b"bc");
}

#[test]
fn positional_empty_reads_preserve_destination() {
    let backing = b"abc";
    let mut destination = [b'.'; 2];
    for offset in [3, 5, i64::MAX] {
        assert_eq!(read_at(backing, offset, &mut destination).unwrap().get(), 0);
        assert_eq!(&destination, b"..");
    }

    assert_eq!(read_at(backing, 1, &mut []).unwrap().get(), 0);
}

#[test]
fn negative_offset_leaves_destination_untouched() {
    let mut destination = [b'.'; 2];
    assert_eq!(read_at(b"abc", -1, &mut destination), None);
    assert_eq!(&destination, b"..");
}
