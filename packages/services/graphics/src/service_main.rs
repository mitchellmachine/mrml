//! One-shot CPL3 Graphics service image. The supervisor supplies the target
//! write capability, reply endpoint, expected sender task and target object.
//! Normal execution requires a kernel-installed MRML syscall gate.
#![no_std]
#![no_main]

use core::arch::{asm, naked_asm};
use mrml_graphics::guest_service::{GuestRenderIo, Receipt, serve_once};
use mrml_interface_graphics_render_v1::{REQUEST_BYTES, RESPONSE_BYTES};
use mrml_kernel::{Rights, TaskId};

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
        let _ = serve_once(&mut io, TaskId::from_token(sender));
    }
    exit()
}

struct TaskIo {
    write: u64,
    reply: u64,
    sender: u64,
    object: u64,
}

/// Buffered syscall completion returns status, byte count, capability count and sender.
fn call(op: u64, a: u64, b: u64, c: u64, n: u64) -> (u64, u64, u64, u64) {
    let (status, length, caps, sender);
    // SAFETY: private callers provide live buffers for the exact declared bounds
    // through the synchronous MRML syscall gate. No capability array is offered.
    unsafe {
        asm!("int 0x80", inlateout("rax") op => status, in("rdi") a, in("rsi") b,
            inlateout("rdx") c => length, inlateout("r10") n => caps,
            inlateout("r8") 0u64 => sender, inlateout("r9") 0u64 => _, options(nostack))
    }
    (status, length, caps, sender)
}

impl GuestRenderIo for TaskIo {
    fn receive(&mut self, frame: &mut [u8; REQUEST_BYTES]) -> Option<Receipt> {
        let (status, length, count, sender) =
            call(5, frame.as_mut_ptr() as u64, frame.len() as u64, 0, 0);
        (status == 0).then_some(Receipt {
            sender: TaskId::from_token(sender),
            bytes: length as usize,
            capabilities: count as usize,
        })
    }
    fn authorize_target_write(&mut self) -> bool {
        call(
            6,
            self.write,
            self.object,
            u64::from(Rights::WRITE.bits()),
            0,
        )
        .0 == 0
    }
    fn write_target(&mut self, offset: usize, bytes: &[u8]) -> bool {
        call(
            8,
            self.write,
            offset as u64,
            bytes.as_ptr() as u64,
            bytes.len() as u64,
        )
        .0 == 0
    }
    fn reply(&mut self, frame: &[u8; RESPONSE_BYTES]) -> bool {
        call(
            4,
            self.reply,
            self.sender,
            frame.as_ptr() as u64,
            frame.len() as u64,
        )
        .0 == 0
    }
}

fn exit() -> ! {
    call(3, 0, 0, 0, 0);
    // SAFETY: an unexpected return terminates this userspace task with a fault.
    unsafe { asm!("ud2", options(noreturn, nomem, nostack)) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    exit()
}
