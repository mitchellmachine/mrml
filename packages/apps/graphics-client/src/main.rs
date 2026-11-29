//! System entry shim for the memory-safe one-call client. The guest launcher
//! installs an attenuated SIGNAL handle and an exact local transport peer.
#![no_std]
#![no_main]
mod draw;
use core::arch::naked_asm;
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text$a")]
extern "C" fn efi_main() -> ! {
    naked_asm!("and rsp, -16", "mov rdi, r13", "mov rsi, r14", "call {entry}", "ud2", entry=sym entry)
}
extern "sysv64" fn entry(endpoint: u64, provider: u64) -> ! {
    if draw::run(endpoint, provider) {
        mrml_task_ipc::exit()
    }
    mrml_task_ipc::fault()
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    mrml_task_ipc::fault()
}
