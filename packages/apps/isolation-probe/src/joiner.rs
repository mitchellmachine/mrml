//! Eight columns of the original Zipformer joiner's MatMulInteger node.
//! The preceding activation quantizer and the following float stages are
//! outside this primitive. Its signed weight zero point is zero in this model.
use core::hint::black_box;
use mrml_crypto::Sha256;
const INPUT: &[u8; 5635] = include_bytes!(env!("MRML_ZIPFORMER_JOINER_FIXTURE"));
const DIGEST: [u8; 32] = [
    0x1a, 0xab, 0x03, 0x8b, 0x72, 0x26, 0x62, 0x81, 0xde, 0x5a, 0xe8, 0x8c, 0xcb, 0xba, 0xfb, 0x25,
    0xf0, 0xf7, 0xe6, 0x55, 0x95, 0xae, 0x74, 0x05, 0x90, 0x83, 0xe7, 0x0c, 0x34, 0x38, 0x89, 0x1f,
];
const REFERENCE: [[i32; 8]; 3] = [
    [0; 8],
    [5636, -8173, -8046, 3394, -3934, -14699, -25643, -27407],
    [-9265, 759, 764, -37763, 14551, 2125, -46795, 2231],
];

fn project(weights: &[[u8; 8]; 512], activation: &[u8; 512], zero: u8) -> [i32; 8] {
    let mut columns = [0i32; 8];
    for (row, &byte) in weights.iter().zip(activation) {
        let centered = i32::from(byte) - i32::from(zero);
        for (sum, &weight) in columns.iter_mut().zip(row) {
            *sum += centered * i32::from(weight as i8);
        }
    }
    columns
}
pub(super) extern "sysv64" fn matches() -> bool {
    let bytes = black_box(INPUT);
    if Sha256::digest(bytes) != DIGEST {
        return false;
    }
    let (raw, trials) = bytes.split_at(512 * 8);
    let Ok(weights) = raw.as_chunks::<8>().0.try_into() else {
        return false;
    };
    for (trial, reference) in trials.chunks_exact(513).zip(REFERENCE) {
        let Ok(activation) = (&trial[1..]).try_into() else {
            return false;
        };
        if project(weights, activation, trial[0]) != reference {
            return false;
        }
    }
    true
}
