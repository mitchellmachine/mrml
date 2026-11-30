#![no_std]
#![no_main]

//! Disposable hosted decoder image. The fixture supplies only reports from
//! its already validated, boot-selected endpoint; no controller access.
use core::arch::asm;
use mrml_input_usb_keyboard::{BootKeyStream, BootKeyboard};

const PAGE: *mut u8 = 0xffff_8001_400f_0000 as *mut u8;
const RECORD: usize = 16;

// Keep a genuine absolute function pointer in the diagnostic image so PE
// loading at the fixture-selected high-half address has a relocation.
static YIELD_TO_MONITOR: fn() = pause;

#[unsafe(no_mangle)]
extern "efiapi" fn efi_main() -> ! {
    let mut stream = BootKeyStream::new(BootKeyboard::bind(3, 1, 1, true).unwrap());
    loop {
        // The host submits input only while this fixture vCPU is halted.
        let request: [u8; RECORD] = core::array::from_fn(|offset| {
            // SAFETY: this offset is bounded to the mapped fixture record.
            unsafe { PAGE.add(offset).read_volatile() }
        });
        let mut reply = [0; RECORD];
        reply[0] = 0x52;
        if request[1..8] == [0; 7] {
            match request[0] {
                1 => match stream.ingest(&request[8..]) {
                    Ok(None) => reply[0] = 0x51,
                    Ok(Some(press)) => {
                        reply[0] = 0x51;
                        reply[1] = 1;
                        reply[2] = press.usage;
                        reply[3] = press.modifiers;
                    }
                    Err(_) => {}
                },
                2 if request[8..] == [0; 8] => {
                    stream.reset();
                    reply[0] = 0x51;
                }
                _ => stream.reset(),
            }
        } else {
            stream.reset();
        }
        for (offset, byte) in reply.into_iter().enumerate() {
            // SAFETY: the reply remains inside the same diagnostic record.
            unsafe { PAGE.add(offset).write_volatile(byte) };
        }
        (*core::hint::black_box(&YIELD_TO_MONITOR))();
    }
}

fn pause() {
    // SAFETY: the fixture monitors HLT and resumes at the next instruction.
    unsafe { asm!("hlt", options(nostack)) };
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        (*core::hint::black_box(&YIELD_TO_MONITOR))();
    }
}
