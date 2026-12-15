//! Opt-in object-only fixture for the freestanding MRML target.
#![no_std]

#[cfg(not(all(target_arch = "x86_64", target_os = "none", not(test))))]
compile_error!("compile this fixture as a library object for x86_64-unknown-none");

mod picker_read_fixture;

use picker_read_fixture::{ADMITTED_ROWS, EXPECTED, EXPECTED_BYTES, SENTINEL, run};

/// Compare the same fabricated outcomes and output bytes as the hosted fixture.
/// This function is retained for object inspection and has no boot entry.
#[unsafe(no_mangle)]
pub fn gigafs_native_picker_fixture_matches() -> bool {
    let mut outputs = [SENTINEL; 4];
    let observed = run(&ADMITTED_ROWS, &mut outputs);
    observed == EXPECTED && outputs == EXPECTED_BYTES
}
