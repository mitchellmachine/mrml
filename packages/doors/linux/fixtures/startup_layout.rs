//! Compile to metadata to check two composed Linux startup layouts.

#![no_std]
#![forbid(unsafe_code)]

use core::num::NonZeroU32;
use mrml_doors_linux::auxiliary::{AuxiliaryEntry, AuxiliaryVector};
use mrml_doors_linux::startup::StartupMetadataLayout;

const PAGE: AuxiliaryEntry = AuxiliaryEntry::PageSize4KiB;
const NULL: AuxiliaryEntry = AuxiliaryEntry::Null;
const TICKS: AuxiliaryEntry = match NonZeroU32::new(100) {
    Some(ticks) => AuxiliaryEntry::ClockTicksPerSecond(ticks),
    None => panic!("fixture clock frequency must be positive"),
};

const _: () = {
    let Some(aux) = AuxiliaryVector::new(&[PAGE, NULL]) else {
        panic!("expected a page size and terminator");
    };
    let Some(layout) = StartupMetadataLayout::in_slice(&[0; 64], 0, 1, 0, &aux) else {
        panic!("the two blocks must exactly fit the slice");
    };
    let arguments = layout.arguments();
    assert!(arguments.argv().start == 8 && arguments.argv().end == 16);
    assert!(arguments.envp().start == 24 && arguments.envp().end == 24);
    assert!(arguments.prefix().start == 0 && arguments.prefix().end == 32);
    assert!(layout.auxiliary().start == 32 && layout.auxiliary().end == 64);
    assert!(layout.extent().start == 0 && layout.extent().end == 64);
};

const _: () = {
    let Some(aux) = AuxiliaryVector::new(&[PAGE, TICKS, NULL]) else {
        panic!("expected both scalars and their terminator");
    };
    let Some(layout) = StartupMetadataLayout::in_slice(&[0; 128], 16, 2, 2, &aux) else {
        panic!("the combined description must fit from the aligned entry");
    };
    let arguments = layout.arguments();
    assert!(arguments.argv().start == 24 && arguments.argv().end == 40);
    assert!(arguments.envp().start == 48 && arguments.envp().end == 64);
    assert!(arguments.prefix().start == 16 && arguments.prefix().end == 72);
    assert!(layout.auxiliary().start == 72 && layout.auxiliary().end == 120);
    assert!(layout.extent().start == 16 && layout.extent().end == 120);
};
