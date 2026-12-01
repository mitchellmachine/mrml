//! Signed, device-free VM diagnostic. The monitor consumes fixed port exits
//! as test observations. This binary is never installed as a firmware app.
#![no_std]
#![no_main]

use core::{arch::asm, hint::black_box};
use mrml_graphics::{Color, ImageMut, Rect, SurfaceFormat, increment_u32};

#[unsafe(no_mangle)]
extern "efiapi" fn efi_main() -> ! {
    use mrml_graphics::transfer::{Usage, with_transfer_pool};
    let mut arena = [[0xcc; 8]; 2];
    let mut bytes = [0; 8];
    with_transfer_pool(&mut arena, 16, |pool| {
        let a = pool
            .allocate(
                8,
                Usage {
                    upload: true,
                    transfer_source: true,
                    ..Usage::default()
                },
            )
            .unwrap();
        let b = pool
            .allocate(
                8,
                Usage {
                    readback: true,
                    transfer_destination: true,
                    ..Usage::default()
                },
            )
            .unwrap();
        pool.upload(a, 0, black_box(&[10, 11, 12, 13, 14, 15, 16, 17]))
            .unwrap();
        pool.fill(b, 0, 8, black_box(238)).unwrap();
        pool.copy(a, 2, b, 1, 4).unwrap();
        pool.readback(b, 0, &mut bytes).unwrap();
        pool.retire(a).unwrap();
        pool.retire(b).unwrap();
        assert_eq!(pool.allocated_bytes(), 0);
    })
    .unwrap();
    assert_eq!(arena, [[0; 8]; 2]);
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

    let mut padded = [0x5e; 24];
    let mut bgra = ImageMut::new(&mut padded, 2, 2, 12, SurfaceFormat::Bgra8Srgb).unwrap();
    let stripe = Rect {
        x: 1,
        y: 0,
        width: 1,
        height: 2,
    };
    let color = Color {
        red: black_box(0x12),
        green: 0x34,
        blue: 0x56,
    };
    bgra.replace_opaque(stripe, color).unwrap();
    assert!(
        bgra.replace_opaque(
            Rect {
                x: 0,
                width: 3,
                ..stripe
            },
            black
        )
        .is_err()
    );
    report_bytes(&padded);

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
    use mrml_graphics::matvec::{
        Matrix, Matvec, Shape,
        latency::{Backend, Selector},
    };
    let mut weights = [0xff; 34];
    weights[..2].copy_from_slice(&0x3800u16.to_le_bytes());
    let matrix = Matrix::new(
        Shape {
            rows: 1,
            columns: 32,
        },
        black_box(&weights),
    )
    .unwrap();
    let command = Matvec::new(matrix, black_box(&[3.0; 32])).unwrap();
    let mut dot = [0.0];
    let decision = Selector::default()
        .begin(None)
        .dispatch(command, &mut dot, None, None)
        .unwrap();
    assert_eq!(decision.backend, Backend::Cpu);
    assert_eq!(dot, [-48.0]);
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
