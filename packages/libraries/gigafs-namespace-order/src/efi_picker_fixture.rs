//! Explicit compile-only EFI fixture. The workspace does not register this entry.
#![no_std]
#![no_main]

#[cfg(not(all(target_arch = "x86_64", target_os = "uefi", not(test))))]
compile_error!("compile this fixture as a standalone x86_64-unknown-uefi binary");

mod picker_read_fixture;

use core::ffi::c_void;
use core::panic::PanicInfo;
use mrml_gigafs_namespace_order::collect_after;
use picker_read_fixture::{ADMITTED_ROWS, EXPECTED, EXPECTED_BYTES, Row, SENTINEL, run};

const EFI_SUCCESS: usize = 0;
const EFI_ABORTED: usize = (1usize << (usize::BITS - 1)) | 21;

fn collect_folder(row: Row<'_>) -> Option<Row<'_>> {
    // Each fabricated parent contributes one row. Never compare equal names
    // across parents as if they belonged to the same directory.
    let slots = [Some(row)];
    let mut scratch = [None];
    if collect_after(&slots, 1, None, &mut scratch, |row| row.name, || {}) != Some(1) {
        return None;
    }
    scratch[0].copied()
}

#[unsafe(export_name = "efi_main")]
pub extern "efiapi" fn fixture_entry(_image: *mut c_void, _system_table: *mut c_void) -> usize {
    let [left, right] = ADMITTED_ROWS;
    let (Some(left), Some(right)) = (collect_folder(left), collect_folder(right)) else {
        return EFI_ABORTED;
    };

    let mut outputs = [SENTINEL; 4];
    let observations = run(&[left, right], &mut outputs);
    if observations == EXPECTED && outputs == EXPECTED_BYTES {
        EFI_SUCCESS
    } else {
        EFI_ABORTED
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
