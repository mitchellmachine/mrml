#![no_std]
#![no_main]

//! Only the KVM fixture can grant and mediate this test guest's i8042 ports.
use core::arch::asm;
use mrml_input_ps2_broker::{
    InputByte, Ps2Broker,
    controller::{ClaimedController, StreamingController},
    discovery::KeyboardDiscovery,
};
use mrml_input_ps2_keyboard::{KeyboardEvent, Ps2Keyboard, WireFormat};

const MAILBOX: *mut u8 = 0xffff_8001_400f_0000 as *mut u8;
// The fixture maps the PE high-half; retain a real pointer relocation.
static PAUSE: fn() = pause;

struct PortClaim;

impl ClaimedController for PortClaim {
    type Error = ();
    fn next_stream_byte(&mut self) -> Result<Option<(u8, u8)>, ()> {
        let status = read_port(0x64);
        if status & 1 == 0 {
            return Ok(None);
        }
        Ok(Some((status, read_port(0x60))))
    }
}

fn read_port(port: u16) -> u8 {
    let value;
    // SAFETY: the test VMM traps all port accesses; only byte input on the
    // exact claimed status and data ports can obtain a QEMU fixture reply.
    unsafe { asm!("in al, dx", in("dx") port, out("al") value, options(nomem, nostack)) };
    value
}

#[unsafe(no_mangle)]
extern "efiapi" fn efi_main() -> ! {
    let mut broker = Ps2Broker::<4>::default();
    let mut claim = PortClaim;
    let mut source =
        StreamingController::bind(KeyboardDiscovery::AcpiPnpKeyboard, &mut claim).unwrap();
    let mut decoder = Ps2Keyboard::new(WireFormat::TranslatedSet1);
    let mut retired = false;
    loop {
        // SAFETY: the KVM fixture maps exactly this dedicated writable NX
        // page and changes the command only while the only vCPU is stopped.
        let command = unsafe { MAILBOX.read_volatile() };
        let mut reply = [0; 4];
        if !retired && command == 1 {
            if broker.poll(&mut source).is_ok() && broker.next_mouse().is_none() {
                reply[0] = 0x51;
                while let Some(input) = broker.next_keyboard() {
                    match input {
                        InputByte::Gap => {
                            retired = true;
                            break;
                        }
                        InputByte::Data(byte) => match decoder.push(byte) {
                            Some(KeyboardEvent::Key {
                                scan,
                                extended,
                                pressed,
                            }) if reply[1] == 0 => {
                                reply[1..].copy_from_slice(&[
                                    scan,
                                    u8::from(extended),
                                    u8::from(pressed),
                                ]);
                            }
                            Some(_) => {
                                retired = true;
                                break;
                            }
                            None => {}
                        },
                    }
                }
            } else {
                retired = true;
            }
        } else {
            retired = true;
        }
        if retired {
            decoder.reset();
            reply = [0x52, 0, 0, 0];
        }
        for (offset, byte) in reply.into_iter().enumerate() {
            // SAFETY: the reply fits the first four bytes of this mailbox.
            unsafe { MAILBOX.add(offset).write_volatile(byte) };
        }
        (*core::hint::black_box(&PAUSE))();
    }
}

fn pause() {
    // SAFETY: the test monitor intercepts HLT before changing the mailbox.
    unsafe { asm!("hlt", options(nostack)) };
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        (*core::hint::black_box(&PAUSE))();
    }
}
