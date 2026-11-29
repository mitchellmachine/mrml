//! Signed, device-free VM diagnostic. The monitor consumes fixed port exits
//! as test observations. This binary is never installed as a firmware app.
#![no_std]
#![no_main]

use core::{arch::asm, hint::black_box};
use mrml_graphics::{Color, ImageMut, Rect, SurfaceFormat, copy, fill, increment_u32};

#[unsafe(no_mangle)]
extern "efiapi" fn efi_main() -> ! {
    let mut bytes = [0; 8];
    fill(&mut bytes, black_box(238)).unwrap();
    copy(black_box(&[12, 13, 14, 15]), &mut bytes[1..5]).unwrap();
    report_bytes(&bytes);

    let mut pixels = [0; 32];
    let mut target = ImageMut::new(&mut pixels, 4, 2, 16, SurfaceFormat::Rgba8Srgb).unwrap();
    let black = Color {
        red: 0,
        green: 0,
        blue: 0,
    };
    target
        .replace_opaque(
            Rect {
                x: 0,
                y: 0,
                width: 4,
                height: 2,
            },
            black,
        )
        .unwrap();
    target
        .replace_opaque(
            Rect {
                x: 1,
                y: 0,
                width: 2,
                height: 2,
            },
            Color {
                red: black_box(255),
                ..black
            },
        )
        .unwrap();
    report_bytes(&pixels);

    let mut result = [0; 4];
    increment_u32(black_box(&[0, 1, 41, u32::MAX]), &mut result).unwrap();
    for value in result {
        report(value);
    }
    use mrml_graphics::compute::{WordOp, WordProgram};
    let ops = [
        WordOp::Input,
        WordOp::Constant(2),
        WordOp::Multiply(0, 1),
        WordOp::Lane,
        WordOp::Xor(2, 3),
    ];
    WordProgram::new(black_box(&ops))
        .unwrap()
        .dispatch(
            [1, 2, 1],
            [2, 1, 1],
            black_box(&[7, 0, u32::MAX, 25]),
            &mut result,
            20,
        )
        .unwrap();
    for value in result {
        report(value);
    }
    report(u32::from_le_bytes(*b"DONE"));
    stop()
}

fn report_bytes(bytes: &[u8]) {
    for word in bytes.chunks_exact(4) {
        report(u32::from_le_bytes(word.try_into().unwrap()));
    }
}

fn report(value: u32) {
    // SAFETY: the diagnostic VMM intercepts this single unmapped port and
    // checks the value. No I/O is forwarded to host hardware.
    unsafe { asm!("out dx, eax", in("dx") 0x505u16, in("eax") value, options(nomem, nostack)) };
}

fn stop() -> ! {
    loop {
        // SAFETY: HLT ends this diagnostic vCPU turn. The fixture never resumes
        // a halted guest. An early halt cannot satisfy the expected output.
        unsafe { asm!("hlt", options(nomem, nostack)) };
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    stop()
}
