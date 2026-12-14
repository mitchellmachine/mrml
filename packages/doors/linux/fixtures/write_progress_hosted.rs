//! Hosted in-memory coverage for the Linux write-progress handoff.

#![forbid(unsafe_code)]

use mrml_doors_common::console_bytes::append;
use mrml_doors_linux::descriptor::WriteByteCount;

#[test]
fn short_then_zero_write_reports_only_new_prefix_bytes() {
    const REQUEST: &[u8] = b"wxyz";

    let mut storage = *b"old.....";
    let before = 3;
    let budget = 5;

    // The fixture's sink accepts only the prefix that fits its remaining budget.
    let accepted = budget - before;
    let after = append(&mut storage, before, budget, &REQUEST[..accepted]).unwrap();
    let count =
        WriteByteCount::from_prefix_growth(REQUEST.len() as u64, before as u64, after as u64)
            .unwrap();

    assert_eq!(after, 5);
    assert_eq!(count.get(), 2);
    assert_eq!(&storage, b"oldwx...");

    let snapshot = storage;
    let end = append(&mut storage, after, budget, &[]).unwrap();
    let count = WriteByteCount::from_prefix_growth(0, after as u64, end as u64).unwrap();

    assert_eq!(end, after);
    assert_eq!(count.get(), 0);
    assert_eq!(storage, snapshot);
}
