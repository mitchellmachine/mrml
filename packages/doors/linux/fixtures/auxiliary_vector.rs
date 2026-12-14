//! Compile to metadata to check the scalar auxiliary-vector contract.

#![no_std]
#![forbid(unsafe_code)]

use core::num::NonZeroU32;
use mrml_doors_linux::auxiliary::{AuxiliaryEntry, AuxiliaryVector};

const TICKS: NonZeroU32 = match NonZeroU32::new(100) {
    Some(ticks) => ticks,
    None => panic!("fixture clock frequency must be positive"),
};
const CLOCK: AuxiliaryEntry = AuxiliaryEntry::ClockTicksPerSecond(TICKS);
const PAGE: AuxiliaryEntry = AuxiliaryEntry::PageSize4KiB;
const NULL: AuxiliaryEntry = AuxiliaryEntry::Null;

const EMPTY: AuxiliaryVector<'_> = match AuxiliaryVector::new(&[NULL]) {
    Some(vector) => vector,
    None => panic!("a terminator-only vector is valid for this subset"),
};
const FORWARD: AuxiliaryVector<'_> = match AuxiliaryVector::new(&[PAGE, CLOCK, NULL]) {
    Some(vector) => vector,
    None => panic!("the scalar entries fit in input order"),
};
const REVERSE: AuxiliaryVector<'_> = match AuxiliaryVector::new(&[CLOCK, PAGE, NULL]) {
    Some(vector) => vector,
    None => panic!("the scalar entries may appear in either order"),
};

const _: () = {
    assert!(EMPTY.entries().len() == 1 && EMPTY.byte_len() == 16);
    assert!(FORWARD.entries().len() == AuxiliaryVector::MAX_ENTRIES);
    assert!(FORWARD.byte_len() == 48);
    assert!(matches!(
        FORWARD.entries(),
        [AuxiliaryEntry::PageSize4KiB, AuxiliaryEntry::ClockTicksPerSecond(ticks), AuxiliaryEntry::Null]
        if ticks.get() == 100
    ));
    assert!(matches!(
        REVERSE.entries(),
        [
            AuxiliaryEntry::ClockTicksPerSecond(_),
            AuxiliaryEntry::PageSize4KiB,
            AuxiliaryEntry::Null
        ]
    ));
    assert!(AuxiliaryVector::new(&[]).is_none());
    assert!(AuxiliaryVector::new(&[PAGE, CLOCK]).is_none());
    assert!(AuxiliaryVector::new(&[NULL, PAGE, NULL]).is_none());
    assert!(AuxiliaryVector::new(&[PAGE, PAGE, NULL]).is_none());
    assert!(AuxiliaryVector::new(&[CLOCK, CLOCK, NULL]).is_none());
    assert!(AuxiliaryVector::new(&[PAGE, CLOCK, PAGE, NULL]).is_none());
};
