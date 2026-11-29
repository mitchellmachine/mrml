//! Signed two-VM diagnostic only. The runner owns both endpoints and resumes
//! exactly one vCPU per phase. The fixed mailbox is inside the one shared page.
use core::arch::asm;

const MAILBOX: *mut u8 = 0xffff_8001_400f_0400 as *mut u8;

pub fn receive<const N: usize>() -> [u8; N] {
    const { assert!(N <= 128) };
    let mut bytes = [0; N];
    for (i, byte) in bytes.iter_mut().enumerate() {
        // SAFETY: exact mapped test page, fixed offset and static maximum.
        *byte = unsafe { MAILBOX.add(i).read_volatile() };
    }
    bytes
}

pub fn publish(bytes: &[u8]) {
    assert!(bytes.len() <= 128);
    for (i, &byte) in bytes.iter().enumerate() {
        // SAFETY: exact writable mapped test page. No peer vCPU runs concurrently.
        unsafe { MAILBOX.add(i).write_volatile(byte) };
    }
}

pub fn yield_to_runner() {
    // SAFETY: intercepted HLT at a phase boundary in a diagnostic VM only.
    unsafe { asm!("hlt", options(nostack)) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop()
    }
}
