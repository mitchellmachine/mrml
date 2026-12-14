//! Hosted in-memory controls for a finite sequential Linux input.

#![forbid(unsafe_code)]

use mrml_doors_linux::input::FiniteInput;

#[test]
fn sequential_read_copies_prefix_and_stops_at_eof() {
    let mut input = FiniteInput::new(b"ab\ncd");

    let mut first = [b'.'; 2];
    assert_eq!(input.read_into(&mut first).get(), 2);
    assert_eq!(&first, b"ab");

    let mut remainder = [b'.'; 4];
    assert_eq!(input.read_into(&mut remainder).get(), 3);
    assert_eq!(&remainder, b"\ncd.");

    let mut exhausted = [b'.'; 3];
    assert_eq!(input.read_into(&mut exhausted).get(), 0);
    assert_eq!(&exhausted, b"...");
}

#[test]
fn empty_read_preserves_pending_input() {
    let mut input = FiniteInput::new(b"xy");
    assert_eq!(input.read_into(&mut []).get(), 0);

    let mut bytes = [b'.'; 2];
    assert_eq!(input.read_into(&mut bytes).get(), 2);
    assert_eq!(&bytes, b"xy");
}
