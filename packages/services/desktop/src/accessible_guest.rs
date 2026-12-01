//! Development-only desktop microVM. All port instructions are intercepted
//! by the disposable monitor. There is no host device mapping or firmware call.
#![no_std]
#![no_main]

use core::{arch::asm, num::NonZeroU64};
use mrml_desktop::{Control, Desktop, Key, RouteError, TerminalRoute, seat, workspace};
use mrml_terminal_probe::CliShell;

// The only bytes offered for scanout lie in this dedicated signed RW/NX
// region. A nonzero header makes it part of the verified file image.
#[repr(C, align(4096))]
struct VideoRegion {
    tag: [u8; 8],
    pixels: [u8; workspace::FRAME_BYTES],
}
#[used]
// SAFETY: the diagnostic owns a unique PE section. The loader and VMM
// verify its exact signed extent; no other resource shares its pages.
#[unsafe(link_section = ".mrmlvid")]
static mut VIDEO: VideoRegion = VideoRegion {
    tag: workspace::VIDEO_TAG,
    pixels: [0; workspace::FRAME_BYTES],
};

struct Shell {
    live: Option<CliShell>,
    last: u64,
}
impl TerminalRoute for Shell {
    fn launch_terminal(&mut self) -> Result<NonZeroU64, RouteError> {
        if self.live.is_some() {
            return Err(RouteError::Unavailable);
        }
        self.last = self.last.checked_add(1).ok_or(RouteError::Unavailable)?;
        self.live = Some(CliShell::new());
        NonZeroU64::new(self.last).ok_or(RouteError::Unavailable)
    }
    fn send_key(&mut self, id: NonZeroU64, key: Key) -> Result<(), RouteError> {
        if id.get() != self.last {
            return Err(RouteError::Retired);
        }
        self.live.as_mut().ok_or(RouteError::Retired)?.key(key);
        Ok(())
    }
    fn retire_terminal(&mut self, id: NonZeroU64) -> Result<(), RouteError> {
        if id.get() != self.last || self.live.take().is_none() {
            return Err(RouteError::Retired);
        }
        Ok(())
    }
}

fn request() -> u32 {
    let value: u32;
    // SAFETY: this fixed, intercepted virtual port conveys one value and
    // touches no memory. Only this diagnostic image uses this contract.
    unsafe { asm!("in eax, dx", in("dx") 0x506u16, out("eax") value, options(nostack)) };
    value
}
fn send(word: u32) {
    // SAFETY: the fixed VMM port takes scalar data only.
    unsafe { asm!("out dx, eax", in("dx") 0x507u16, in("eax") word, options(nostack)) };
}
fn reply(bytes: &[u8]) {
    send(bytes.len() as u32);
    for chunk in bytes.chunks(4) {
        let mut padded = [0; 4];
        padded[..chunk.len()].copy_from_slice(chunk);
        send(u32::from_le_bytes(padded));
    }
}

#[unsafe(no_mangle)]
extern "efiapi" fn efi_main() -> ! {
    let mut desktop = Desktop::new(
        (workspace::WIDTH * 2) as u16,
        (workspace::HEIGHT * 2) as u16,
    )
    .unwrap();
    let mut shell = Shell {
        live: None,
        last: 0,
    };
    let mut revision: u32 = 1;
    let mut reader = mrml_desktop::semantics::Reader::default();
    let mut events =
        mrml_desktop::semantics::event_batch(&mut reader, desktop.public_snapshot(None), revision);
    loop {
        let command = request();
        let expected = request();
        let [op, arg, modifiers, reserved] = command.to_le_bytes();
        if reserved != 0 || expected != revision {
            send(u32::MAX);
            continue;
        }
        match (op, arg, modifiers) {
            (1, 0, 0) => reply(desktop.public_snapshot(shell.live.as_ref()).bytes()),
            (5, 0, 0) => reply(&events),
            (2, 0, 0) => {
                // SAFETY: one vCPU owns this private static for the lifetime
                // of the render call. The monitor snapshots only after the
                // explicit completion exit; no mutable borrow spans that exit.
                let pixels = unsafe { &mut *core::ptr::addr_of_mut!(VIDEO.pixels) };
                if workspace::render(&desktop, shell.live.as_ref(), pixels).is_ok() {
                    reply(&revision.to_le_bytes());
                } else {
                    send(u32::MAX);
                }
            }
            (3 | 4 | 6 | 7, _, _) if revision < u32::MAX => {
                let accepted = if op == 3 {
                    seat::usb_keyboard(mrml_input_usb_keyboard::KeyPress {
                        usage: arg,
                        modifiers,
                    })
                    .is_some_and(|event| desktop.event(event, &mut shell).is_ok())
                } else {
                    modifiers == 0
                        && Control::from_slot(arg).is_some_and(|control| {
                            let instance =
                                if matches!(control, Control::Terminal | Control::CloseTerminal) {
                                    shell.last
                                } else {
                                    0
                                };
                            if op == 7 {
                                desktop.nodes().any(|node| node.control == control)
                                    && desktop.activate(control, &mut shell).is_ok()
                            } else {
                                desktop.focus_node(control, instance)
                            }
                        })
                };
                if accepted {
                    revision += 1;
                    events = mrml_desktop::semantics::event_batch(
                        &mut reader,
                        desktop.public_snapshot(shell.live.as_ref()),
                        revision,
                    );
                    reply(&revision.to_le_bytes());
                } else {
                    send(u32::MAX);
                }
            }
            _ => send(u32::MAX),
        }
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        // SAFETY: HLT leaves this disposable guest in a terminal failure.
        unsafe { asm!("hlt", options(nostack)) };
    }
}
