//! Network CPL3 entry. Launch supplies the reply route and exact local updater.
#![no_std]
#![no_main]

use core::arch::naked_asm;
use mrml_network::guest_dispatch::{GuestIo, Receipt, startup};
use mrml_task_ipc as ipc;

#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text$a")]
extern "C" fn efi_main() -> ! {
    naked_asm!(
        "and rsp, -16",
        "mov rdi, r13",
        "mov rsi, r14",
        "call {entry}",
        "ud2",
        entry = sym entry,
    )
}

extern "sysv64" fn entry(reply: u64, updater: u64) -> ! {
    if reply >> 32 != 0 {
        // This ABI supplies a route and a peer, but no owned launch handoff.
        let mut io = TaskIo { reply, updater };
        if startup::serve_uninstalled(updater, &mut io).is_ok() {
            ipc::exit();
        }
    }
    ipc::fault()
}

struct TaskIo {
    reply: u64,
    updater: u64,
}

impl GuestIo for TaskIo {
    fn receive(&mut self, frame: &mut [u8]) -> Option<Receipt> {
        let delivered = ipc::receive(frame)?;
        Some(Receipt {
            sender: delivered.sender,
            bytes: delivered.bytes,
        })
    }

    fn reply(&mut self, frame: &[u8]) -> bool {
        ipc::send(self.reply, self.updater, frame)
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    ipc::fault()
}
