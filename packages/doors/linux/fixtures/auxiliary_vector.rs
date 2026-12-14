//! Compile to metadata to check the scalar auxiliary-vector contract.

#![no_std]
#![forbid(unsafe_code)]

use core::num::{NonZeroU16, NonZeroU32};
use mrml_doors_linux::auxiliary::{AuxiliaryEntry, AuxiliaryVector};
use mrml_doors_linux::startup::StartupMetadataLayout;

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
    assert!(FORWARD.entries().len() == 3);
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

// Scalar facts supplied by a synthetic loader-metadata fixture.
const HEADER_COUNT: NonZeroU16 = match NonZeroU16::new(7) {
    Some(count) => count,
    None => panic!("fixture program-header count must be positive"),
};
const HEADER_WIDTH: AuxiliaryEntry = AuxiliaryEntry::ProgramHeaderEntryWidth(56);
const HEADERS: AuxiliaryEntry = AuxiliaryEntry::ProgramHeaderCount(HEADER_COUNT);

const _: () = {
    let Some(headers) = AuxiliaryVector::new(&[HEADERS, HEADER_WIDTH, NULL]) else {
        panic!("the two program-header scalars must fit without the other optional entries");
    };
    assert!(headers.byte_len() == 48);

    let Some(vector) = AuxiliaryVector::new(&[CLOCK, HEADER_WIDTH, PAGE, HEADERS, NULL]) else {
        panic!("the program-header pair must compose with the other scalars");
    };
    assert!(vector.entries().len() == AuxiliaryVector::MAX_ENTRIES);
    assert!(matches!(
        vector.entries(),
        [
            AuxiliaryEntry::ClockTicksPerSecond(_),
            AuxiliaryEntry::ProgramHeaderEntryWidth(56),
            AuxiliaryEntry::PageSize4KiB,
            AuxiliaryEntry::ProgramHeaderCount(count),
            AuxiliaryEntry::Null
        ] if count.get() == 7
    ));
    assert!(vector.byte_len() == 80);

    let Some(layout) = StartupMetadataLayout::in_slice(&[0; 136], 16, 1, 1, &vector) else {
        panic!("the scalar vector must immediately follow the argument prefix");
    };
    assert!(layout.arguments().prefix().start == 16 && layout.arguments().prefix().end == 56);
    assert!(layout.auxiliary().start == 56 && layout.auxiliary().end == 136);
    assert!(layout.extent().start == 16 && layout.extent().end == 136);

    assert!(AuxiliaryVector::new(&[HEADER_WIDTH, NULL]).is_none());
    assert!(AuxiliaryVector::new(&[HEADERS, NULL]).is_none());
    assert!(AuxiliaryVector::new(&[HEADER_WIDTH, HEADERS, HEADERS, NULL]).is_none());
    assert!(
        AuxiliaryVector::new(&[AuxiliaryEntry::ProgramHeaderEntryWidth(32), HEADERS, NULL])
            .is_none()
    );
    assert!(
        AuxiliaryVector::new(&[
            HEADER_WIDTH,
            AuxiliaryEntry::ProgramHeaderCount(NonZeroU16::MAX),
            NULL
        ])
        .is_none()
    );
};
