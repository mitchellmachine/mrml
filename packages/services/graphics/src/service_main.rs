//! One-shot CPL3 Graphics service. Only launch supplies the image write grant,
//! reply endpoint, local transport peer and target identity.
#![no_std]
#![no_main]

use core::arch::naked_asm;
use mrml_graphics::guest_service::{GuestRenderIo, Receipt, serve_once};
use mrml_interface_graphics_render_v1::{REQUEST_BYTES, RESPONSE_BYTES};
use mrml_kernel::{Rights, TaskId};
use mrml_task_ipc as ipc;

#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text$a")]
extern "C" fn efi_main() -> ! {
    naked_asm!("and rsp, -16", "mov rdi, r12", "mov rsi, r13", "mov rdx, r14", "mov rcx, r15",
        "call {entry}", "ud2", entry = sym entry)
}

extern "sysv64" fn entry(write: u64, reply: u64, sender: u64, object: u64) -> ! {
    if write >> 32 != 0 && reply >> 32 != 0 && sender >> 32 != 0 && object != 0 {
        let mut io = TaskIo {
            write,
            reply,
            sender,
            object,
        };
        if serve_once(&mut io, TaskId::from_token(sender)).is_ok() {
            ipc::exit()
        }
    }
    ipc::fault()
}

struct TaskIo {
    write: u64,
    reply: u64,
    sender: u64,
    object: u64,
}
impl GuestRenderIo for TaskIo {
    fn receive(&mut self, frame: &mut [u8; REQUEST_BYTES]) -> Option<Receipt> {
        let received = ipc::receive(frame)?;
        Some(Receipt {
            sender: TaskId::from_token(received.sender),
            bytes: received.bytes,
            capabilities: 0,
        })
    }
    fn authorize_target_write(&mut self) -> bool {
        ipc::authorize_exact(self.write, self.object, Rights::WRITE.bits())
    }
    fn write_target(&mut self, offset: usize, bytes: &[u8]) -> bool {
        ipc::write_buffer(self.write, offset, bytes)
    }
    fn reply(&mut self, frame: &[u8; RESPONSE_BYTES]) -> bool {
        ipc::send(self.reply, self.sender, frame)
    }
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    ipc::fault()
}
