//! Hosted in-memory coverage for the Linux write-progress handoff.

#![forbid(unsafe_code)]

use mrml_doors_common::console_bytes::append;
use mrml_doors_linux::descriptor::WriteByteCount;

/// The caller owns the prefix and selects the accepted part of the request.
fn append_accepted_write(
    storage: &mut [u8],
    occupied: &mut usize,
    budget: usize,
    request: &[u8],
    accepted: usize,
) -> Option<WriteByteCount> {
    let bytes = request.get(..accepted)?;
    let before = *occupied;
    let planned_end = before.checked_add(bytes.len())?;
    let count = WriteByteCount::from_prefix_growth(
        request.len() as u64,
        before as u64,
        planned_end as u64,
    )?;

    // Common appends the entire selected slice or leaves storage unchanged.
    *occupied = append(storage, before, budget, bytes)?;
    Some(count)
}

#[test]
fn short_then_zero_write_reports_only_new_prefix_bytes() {
    const REQUEST: &[u8] = b"wxyz";

    let mut storage = *b"old.....";
    let mut written = 3;
    let budget = 5;

    // The fixture's sink accepts only the prefix that fits its remaining budget.
    let accepted = budget - written;
    let count =
        append_accepted_write(&mut storage, &mut written, budget, REQUEST, accepted).unwrap();

    assert_eq!(written, 5);
    assert_eq!(count.get(), 2);
    assert_eq!(&storage, b"oldwx...");

    let snapshot = storage;
    let count = append_accepted_write(&mut storage, &mut written, budget, &[], 0).unwrap();

    assert_eq!(written, 5);
    assert_eq!(count.get(), 0);
    assert_eq!(storage, snapshot);
}
