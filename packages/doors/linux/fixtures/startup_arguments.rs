//! Compile to metadata to check startup argument-table boundaries.

#![no_std]
#![forbid(unsafe_code)]

use mrml_doors_linux::startup::StartupArgumentTable;

const EMPTY: StartupArgumentTable = match StartupArgumentTable::in_slice(&[0; 24], 0, 0, 0) {
    Some(layout) => layout,
    None => panic!("empty argument and environment tables must fit in three words"),
};

const ONE: StartupArgumentTable = match StartupArgumentTable::in_slice(&[0; 32], 0, 1, 0) {
    Some(layout) => layout,
    None => panic!("one argument and no environment entries must fit in four words"),
};

const MULTI: StartupArgumentTable = match StartupArgumentTable::in_slice(&[0; 72], 16, 2, 2) {
    Some(layout) => layout,
    None => panic!("the seven-word prefix must fit from the aligned offset"),
};

const _: () = {
    assert!(StartupArgumentTable::ENTRY_ALIGNMENT == 16);
    assert!(StartupArgumentTable::WORD_BYTES == 8);

    assert!(EMPTY.prefix().start == 0 && EMPTY.prefix().end == 24);
    assert!(EMPTY.argv().start == 8 && EMPTY.argv().end == 8);
    assert!(EMPTY.envp().start == 16 && EMPTY.envp().end == 16);

    assert!(ONE.prefix().start == 0 && ONE.prefix().end == 32);
    assert!(ONE.argv().start == 8 && ONE.argv().end == 16);
    assert!(ONE.envp().start == 24 && ONE.envp().end == 24);

    assert!(MULTI.prefix().start == 16 && MULTI.prefix().end == 72);
    assert!(MULTI.argv().start == 24 && MULTI.argv().end == 40);
    assert!(MULTI.envp().start == 48 && MULTI.envp().end == 64);
    assert!(MULTI.prefix().end % StartupArgumentTable::ENTRY_ALIGNMENT == 8);

    assert!(StartupArgumentTable::in_slice(&[0; 71], 16, 2, 2).is_none());
    assert!(StartupArgumentTable::in_slice(&[0; 72], 8, 2, 2).is_none());
    assert!(StartupArgumentTable::in_slice(&[0; 72], 80, 0, 0).is_none());
    assert!(StartupArgumentTable::in_slice(&[0; 72], 0, usize::MAX, 0).is_none());
    assert!(StartupArgumentTable::in_slice(&[0; 72], 0, 0, usize::MAX).is_none());
};
