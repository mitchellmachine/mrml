//! Compile to metadata to check positive and maximum timespec byte values.

#![no_std]
#![forbid(unsafe_code)]

use core::time::Duration;
use mrml_doors_linux::time::Timespec;

const _: () = {
    let Some(value) = Timespec::from_duration(Duration::new(3, 250_000_000)) else {
        panic!("expected a representable duration");
    };
    let bytes = value.to_le_bytes();
    assert!(matches!(
        bytes,
        [3, 0, 0, 0, 0, 0, 0, 0, 0x80, 0xb2, 0xe6, 0x0e, 0, 0, 0, 0]
    ));
    let Some(decoded) = Timespec::from_le_bytes(bytes) else {
        panic!("expected a normalized positive value");
    };
    let Some(duration) = decoded.as_duration() else {
        panic!("expected the decoded duration");
    };
    assert!(duration.as_secs() == 3 && duration.subsec_nanos() == 250_000_000);
};

const _: () = {
    let Some(value) = Timespec::from_duration(Duration::new(i64::MAX as u64, 999_999_999)) else {
        panic!("expected the largest representable duration");
    };
    let bytes = value.to_le_bytes();
    assert!(matches!(
        bytes,
        [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f, 0xff, 0xc9, 0x9a, 0x3b, 0, 0, 0, 0
        ]
    ));
    let Some(decoded) = Timespec::from_le_bytes(bytes) else {
        panic!("expected the maximum normalized value");
    };
    let Some(duration) = decoded.as_duration() else {
        panic!("expected the maximum decoded duration");
    };
    assert!(duration.as_secs() == i64::MAX as u64 && duration.subsec_nanos() == 999_999_999);
};
