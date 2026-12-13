//! Signed KVM diagnostic transport. One stopped guest owns the fixed input window.
use super::{Sha256, input, validation};
use core::sync::atomic::{AtomicU8, Ordering};

#[path = "firmware_image_stream.rs"]
mod image_stream;
use image_stream::{ImageStream, MAX_CHUNK as WINDOW};
use validation::matches_digest;

// SAFETY: unique initialized data-only PE section. The monitor verifies its
// size, contents, permissions and exact guest backing before its first copy.
#[unsafe(link_section = ".fwinput")]
static INPUT: [AtomicU8; WINDOW] = [const { AtomicU8::new(0xa7) }; WINDOW];

const RECORD: &[u8] = b"synthetic-stream-v1\ngsp_ga10x.bin\nucodes_ga10x.bin\n";
const RUNTIME_HASH: &str = "c94a28fc70833b646963b943c1c61edfef80b6be1e6c3e7f29ab945e7355261e";
const COMPANION_HASH: &str = "8b44fb46b4145ea58c6b079e548a8dfef17be959be69946d6f3b0666e9d4214f";

pub(super) fn receive() -> [u8; 4] {
    let mut header = [0u8; 8 + RECORD.len()];
    if input() as usize != header.len() {
        return *b"MFT!";
    }
    for dest in header.chunks_mut(4) {
        dest.copy_from_slice(&input().to_le_bytes()[..dest.len()]);
    }
    let target = (
        u16::from_le_bytes(header[..2].try_into().unwrap()),
        u16::from_le_bytes(header[2..4].try_into().unwrap()),
        u32::from_le_bytes(header[4..8].try_into().unwrap()),
    );
    if !validation::valid_manifest(target, &header[8..], RECORD) {
        return *b"MFT!";
    }
    for (role, size, pin, reject) in [
        (1, 18_278_552, RUNTIME_HASH, *b"GSP!"),
        (2, 56_128_512, COMPANION_HASH, *b"UCD!"),
    ] {
        let mut image = ImageStream::new(size, pin);
        for offset in (0..size).step_by(WINDOW) {
            let len = (size - offset).min(WINDOW);
            // Fixed order makes the expected role, offset and length independent
            // of the sender. An unexpected transfer ends this guest's delivery.
            if input() != (role << 24) | len as u32 {
                return reject;
            }
            let mut snapshot = [0; 256];
            for part in INPUT[..len].chunks(snapshot.len()) {
                for (out, byte) in snapshot.iter_mut().zip(part) {
                    *out = byte.load(Ordering::Relaxed);
                }
                if !image.push(&snapshot[..part.len()]) {
                    return reject;
                }
            }
        }
        if !image.finish() {
            return reject;
        }
    }
    if input() == u32::from_le_bytes(*b"DONE") {
        *b"PAIR"
    } else {
        *b"SIZE"
    }
}
