//! Standalone Windows reference fixture. Linked without CRT startup.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::panic::PanicInfo;
use core::ptr::{null_mut, without_provenance_mut};

const STD_OUTPUT_HANDLE: u32 = (-11_i32) as u32;
const OUTPUT: &[u8; 25] = b"MRML PE console fixture\r\n";

#[link(name = "kernel32", kind = "raw-dylib")]
// SAFETY: These are the documented kernel32 signatures for Windows x64.
unsafe extern "system" {
    safe fn GetStdHandle(selector: u32) -> *mut c_void;
    fn WriteFile(
        handle: *mut c_void,
        buffer: *const u8,
        bytes_to_write: u32,
        bytes_written: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    safe fn ExitProcess(status: u32) -> !;
}

// SAFETY: The standalone linker invocation reserves this name as its sole entry.
#[unsafe(no_mangle)]
extern "system" fn fixture_entry() -> ! {
    let stdout = GetStdHandle(STD_OUTPUT_HANDLE);
    if stdout.is_null() || stdout == without_provenance_mut(usize::MAX) {
        ExitProcess(1);
    }
    let mut written = 0;
    let count = OUTPUT.len() as u32;
    // SAFETY: The reference launcher supplies a synchronous stdout pipe. The buffers stay live
    // for the call, and the input length matches the static byte string.
    let result = unsafe { WriteFile(stdout, OUTPUT.as_ptr(), count, &mut written, null_mut()) };
    if result == 0 || written != count {
        ExitProcess(2);
    }
    ExitProcess(37)
}

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    ExitProcess(3)
}
