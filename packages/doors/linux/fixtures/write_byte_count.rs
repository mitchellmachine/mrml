//! Compile to metadata to check the successful Linux write count.

#![no_std]
#![forbid(unsafe_code)]

use core::mem::{align_of, size_of};
use mrml_doors_linux::descriptor::WriteByteCount;

const _: () = {
    assert!(size_of::<WriteByteCount>() == 8);
    assert!(align_of::<WriteByteCount>() == 8);

    assert_round_trip(0);
    assert_round_trip(16);
    assert_round_trip(300);
};

const fn assert_round_trip(count: i64) {
    let Some(written) = WriteByteCount::new(count) else {
        panic!("expected a representable successful count");
    };
    assert!(written.get() == count);
}

const _: () = {
    // An eight-byte prefix already exists before these independent examples.
    assert_progress(17, 8, 25, 17);
    assert_progress(20, 8, 25, 17);
    assert_progress(0, 8, 8, 0);

    assert!(WriteByteCount::from_prefix_growth(17, 8, 7).is_none());
    assert!(WriteByteCount::from_prefix_growth(16, 8, 25).is_none());
    assert!(WriteByteCount::from_prefix_growth(u64::MAX, 0, i64::MAX as u64 + 1).is_none());
};

const fn assert_progress(requested: u64, before: u64, after: u64, expected: i64) {
    let Some(count) = WriteByteCount::from_prefix_growth(requested, before, after) else {
        panic!("expected representable write progress");
    };
    assert!(count.get() == expected);
}
