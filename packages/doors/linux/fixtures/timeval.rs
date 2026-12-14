//! Compile to metadata to check exact Linux timeval values.

#![no_std]
#![forbid(unsafe_code)]

use mrml_doors_linux::time::{Timespec, Timeval};

const _: () = {
    let Some(value) = Timeval::new(2, 1_234_567) else {
        panic!("expected normalized timeval");
    };
    let (seconds, microseconds) = value.parts();
    assert!(seconds == 3 && microseconds == 234_567);
    let (seconds, nanoseconds) = value.as_timespec().parts();
    assert!(seconds == 3 && nanoseconds == 234_567_000);
    let Some(exact) = Timeval::from_timespec(value.as_timespec()) else {
        panic!("expected exact conversion from timespec");
    };
    let bytes = exact.to_le_bytes();
    assert!(matches!(
        bytes,
        [3, 0, 0, 0, 0, 0, 0, 0, 0x47, 0x94, 0x03, 0, 0, 0, 0, 0]
    ));
    let Some(decoded) = Timeval::from_le_bytes(bytes) else {
        panic!("expected normalized little-endian timeval");
    };
    let (seconds, microseconds) = decoded.parts();
    assert!(seconds == 3 && microseconds == 234_567);
};

const _: () = {
    let Some(value) = Timeval::new(i64::MAX, 999_999) else {
        panic!("expected the largest normalized timeval");
    };
    let bytes = value.to_le_bytes();
    assert!(matches!(
        bytes,
        [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f, 0x3f, 0x42, 0x0f, 0, 0, 0, 0, 0
        ]
    ));
    let Some(decoded) = Timeval::from_le_bytes(bytes) else {
        panic!("expected maximum normalized little-endian timeval");
    };
    let (seconds, nanoseconds) = decoded.as_timespec().parts();
    assert!(seconds == i64::MAX && nanoseconds == 999_999_000);
    assert!(Timeval::new(i64::MAX, 1_000_000).is_none());
};

const _: () = {
    let Some(value) = Timespec::new(3, 234_567_001) else {
        panic!("expected a valid timespec with one extra nanosecond");
    };
    assert!(Timeval::from_timespec(value).is_none());
};
