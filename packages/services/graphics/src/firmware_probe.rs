//! Disposable device-free receiver. Only synthetic test inputs fit this protocol.
#![no_std]
#![no_main]

use core::arch::asm;
#[path = "../../../libraries/crypto/src/sha256.rs"]
mod sha256;
use sha256::Sha256;
#[path = "firmware_stream_probe.rs"]
mod stream;
#[path = "firmware_validation.rs"]
mod validation;

struct SyntheticProfile {
    manifest: &'static [u8],
    runtime: &'static str,
    companion: &'static str,
}

static PROFILE: SyntheticProfile = SyntheticProfile {
    manifest: b"synthetic-v1\ngsp_ga10x.bin\nucodes_ga10x.bin\n",
    runtime: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    companion: "a665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3",
};

fn take<'a>(frame: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (item, rest) = frame.split_at_checked(len)?;
    *frame = rest;
    Some(item)
}

fn receive(mut frame: &[u8]) -> Option<[u8; 4]> {
    if take(&mut frame, 4)? != b"NFW1" {
        return None;
    }
    let vendor = u16::from_le_bytes(take(&mut frame, 2)?.try_into().ok()?);
    let device = u16::from_le_bytes(take(&mut frame, 2)?.try_into().ok()?);
    let class = u32::from_le_bytes(take(&mut frame, 4)?.try_into().ok()?);
    // Each role has a one-byte fixture length. Empty or truncated roles cannot commit.
    let lengths = take(&mut frame, 3)?;
    let record = take(&mut frame, lengths[0] as usize)?;
    let runtime = take(&mut frame, lengths[1] as usize)?;
    let companion = take(&mut frame, lengths[2] as usize)?;
    if frame != b"DONE" {
        return None;
    }
    // Materialize the pinned, read-only references so the signed PE carries real
    // base relocations for the monitor's high-half virtual load address.
    let profile = core::hint::black_box(&PROFILE);
    Some(
        if !validation::valid_manifest((vendor, device, class), record, profile.manifest) {
            *b"MFT!"
        } else if !validation::valid_image(runtime, 3, profile.runtime) {
            *b"GSP!"
        } else if !validation::valid_image(companion, 3, profile.companion) {
            *b"UCD!"
        } else {
            *b"PAIR"
        },
    )
}

fn input() -> u32 {
    let word;
    // SAFETY: the diagnostic monitor completes only this fixed, intercepted input.
    unsafe { asm!("in eax, dx", in("dx") 0x519u16, out("eax") word, options(nomem, nostack)) };
    word
}

#[unsafe(no_mangle)]
extern "efiapi" fn efi_main() -> ! {
    let command = input();
    let result = if command == u32::from_le_bytes(*b"STR1") {
        stream::receive()
    } else {
        small_delivery(command as usize)
    };
    report(result)
}

fn small_delivery(size: usize) -> [u8; 4] {
    let mut storage = [0u8; 128];
    storage
        .get_mut(..size)
        .and_then(|frame| {
            for chunk in frame.chunks_mut(4) {
                chunk.copy_from_slice(&input().to_le_bytes()[..chunk.len()]);
            }
            receive(frame)
        })
        .unwrap_or(*b"SIZE")
}

fn report(result: [u8; 4]) -> ! {
    // SAFETY: intercepted output sends one result to the diagnostic monitor.
    unsafe {
        asm!("out dx, eax", in("dx") 0x51au16, in("eax") u32::from_le_bytes(result), options(nomem, nostack))
    };
    halt()
}

fn halt() -> ! {
    loop {
        // SAFETY: HLT ends this disposable guest's execution.
        unsafe { asm!("hlt", options(nomem, nostack)) };
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    halt()
}
