//! Diagnostic provider VM. Only the fixed command/completion bytes cross its
//! queue. The private target and renderer execute entirely inside this VM.
#![no_std]
#![no_main]
mod mailbox;
use core::arch::asm;
use mrml_graphics::guest_service::{GuestRenderIo, Receipt, STRIDE, TARGET_BYTES, serve_once};
use mrml_interface_graphics_render_v1::{REQUEST_BYTES, RESPONSE_BYTES};
use mrml_kernel::TaskId;

const CLIENT: TaskId = TaskId::from_token((1u64 << 32) | 1);
const SENDER: u16 = 0x50b;
const WRITE_GRANT: u16 = 0x50c;

fn port_value(port: u16) -> u32 {
    let value: u32;
    // SAFETY: the explicit VM fixture intercepts these two read-only ports.
    unsafe { asm!("in eax, dx", in("dx") port, out("eax") value, options(nostack)) }
    value
}

struct Io {
    target: [u8; TARGET_BYTES],
}

impl GuestRenderIo for Io {
    fn receive(&mut self, frame: &mut [u8]) -> Option<Receipt> {
        let slot = port_value(SENDER);
        frame
            .get_mut(..REQUEST_BYTES)?
            .copy_from_slice(&mailbox::receive::<REQUEST_BYTES>());
        Some(Receipt {
            sender: TaskId::from_token((1u64 << 32) | u64::from(slot)),
            bytes: REQUEST_BYTES,
            capabilities: 0,
        })
    }
    fn authorize_target_write(&mut self) -> bool {
        port_value(WRITE_GRANT) == 1
    }
    fn write_target(&mut self, offset: usize, bytes: &[u8]) -> bool {
        if !self.authorize_target_write() {
            return false;
        }
        let Some(end) = offset.checked_add(bytes.len()) else {
            return false;
        };
        let Some(row) = self.target.get_mut(offset..end) else {
            return false;
        };
        row.copy_from_slice(bytes);
        true
    }
    fn reply(&mut self, frame: &[u8]) -> bool {
        if frame.len() != RESPONSE_BYTES {
            return false;
        }
        mailbox::publish(frame);
        true
    }
}

#[unsafe(no_mangle)]
extern "efiapi" fn efi_main() -> ! {
    let mut io = Io {
        target: [7; TARGET_BYTES],
    };
    for _ in 0..2 {
        serve_once(&mut io, CLIENT).unwrap();
        for row in io.target.chunks_exact(STRIDE) {
            assert_eq!(&row[..4], &[7; 4]);
            assert_eq!(&row[4..12], &[0x12, 0xab, 0x34, 255, 0x12, 0xab, 0x34, 255]);
            assert_eq!(&row[12..], &[7; 4]);
        }
        mailbox::yield_to_runner();
    }
    panic!()
}
