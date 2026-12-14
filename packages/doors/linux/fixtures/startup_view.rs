//! Compile to metadata to check borrowed views of caller-owned marker bytes.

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

// Marker bytes make each reported offset observable without encoding a stack.
const WINDOW: [u8; 128] = {
    let mut bytes = [0; 128];
    let mut offset = 0;
    while offset < bytes.len() {
        bytes[offset] = offset as u8;
        offset += 1;
    }
    bytes
};

const _: () = {
    let Some(aux) = AuxiliaryVector::new(&[PAGE, TICKS, NULL]) else {
        panic!("expected a valid scalar vector");
    };
    let Some(layout) = StartupMetadataLayout::in_slice(&WINDOW, 16, 2, 2, &aux) else {
        panic!("expected populated tables to fit");
    };
    let Some((argument_bytes, auxiliary_bytes)) = layout.view(&WINDOW) else {
        panic!("expected both blocks in the original window");
    };
    assert!(layout.arguments().argv().start == 24 && layout.arguments().argv().end == 40);
    assert!(layout.arguments().envp().start == 48 && layout.arguments().envp().end == 64);
    assert!(layout.arguments().prefix().start == 16 && layout.arguments().prefix().end == 72);
    assert!(layout.auxiliary().start == 72 && layout.auxiliary().end == 120);
    assert!(argument_bytes.len() == 56 && argument_bytes[0] == 16 && argument_bytes[55] == 71);
    assert!(auxiliary_bytes.len() == 48 && auxiliary_bytes[0] == 72 && auxiliary_bytes[47] == 119);
    assert!(layout.view(&[0; 119]).is_none());
};

const _: () = {
    let Some(aux) = AuxiliaryVector::new(&[PAGE, NULL]) else {
        panic!("expected a page size and terminator");
    };
    let Some(layout) = StartupMetadataLayout::in_slice(&WINDOW, 0, 1, 0, &aux) else {
        panic!("expected a prefix with an empty environment");
    };
    let Some((argument_bytes, auxiliary_bytes)) = layout.view(&WINDOW) else {
        panic!("expected both blocks even with an empty environment");
    };
    assert!(layout.arguments().argv().start == 8 && layout.arguments().argv().end == 16);
    assert!(layout.arguments().envp().start == 24 && layout.arguments().envp().end == 24);
    assert!(layout.arguments().prefix().start == 0 && layout.arguments().prefix().end == 32);
    assert!(layout.auxiliary().start == 32 && layout.auxiliary().end == 64);
    assert!(argument_bytes.len() == 32 && argument_bytes[0] == 0 && argument_bytes[31] == 31);
    assert!(auxiliary_bytes.len() == 32 && auxiliary_bytes[0] == 32 && auxiliary_bytes[31] == 63);
};
