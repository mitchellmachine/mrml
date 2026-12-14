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
