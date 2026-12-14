//! Compile to metadata to check supplied Linux timespec conversions.

#![no_std]
#![forbid(unsafe_code)]

use mrml_doors_linux::time::Timespec;

const _: () = {
    let Some(value) = Timespec::new(0, 0) else {
        panic!("expected a zero timespec");
    };
    let Some(duration) = value.as_duration() else {
        panic!("expected a zero duration");
    };
    assert!(duration.as_secs() == 0 && duration.subsec_nanos() == 0);
};

const _: () = {
    let Some(value) = Timespec::new(3, 250_000_000) else {
        panic!("expected a normalized timespec");
    };
    let Some(duration) = value.as_duration() else {
        panic!("expected a positive duration");
    };
    assert!(duration.as_secs() == 3 && duration.subsec_nanos() == 250_000_000);
};

const _: () = {
    let Some(value) = Timespec::new(-1, 500_000_000) else {
        panic!("expected a negative value with a normalized fractional field");
    };
    let (seconds, nanoseconds) = value.parts();
    assert!(seconds == -1 && nanoseconds == 500_000_000);
    assert!(value.as_duration().is_none());
    assert!(Timespec::new(0, -1).is_none());
    assert!(Timespec::new(0, 1_000_000_000).is_none());
};
