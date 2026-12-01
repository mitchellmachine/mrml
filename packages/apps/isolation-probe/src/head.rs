//! Device-free native slice of the tied Q8_0 output head. All operand bytes are
//! in the signed image's read-only data. This fixed-input lab needs no heap.
use core::hint::black_box;
use mrml_crypto::Sha256;

const INPUT: &[u8; 9720] = include_bytes!(env!("MRML_SMOLLM_HEAD_FIXTURE"));
const DIGEST: [u8; 32] = [
    0x12, 0x37, 0x7c, 0xa5, 0x0e, 0x3e, 0xd5, 0x61, 0xbd, 0xe3, 0xd9, 0x28, 0xae, 0x5a, 0x3f, 0xcf,
    0x56, 0xc9, 0xad, 0x3f, 0x6c, 0x0d, 0x2c, 0xf3, 0xc9, 0x86, 0x4d, 0xa4, 0xfb, 0x73, 0x5c, 0xba,
];
const ROW_BYTES: usize = 30 * 34;
const WIDTH: usize = 960;
// Independent Transformers logits at vocabulary IDs 57 and 22806 for the
// 33-token prefill and subsequent cached token. These are IEEE FP32 bits.
const ORACLE: [[u32; 2]; 2] = [[1099154303, 1084581244], [1077209602, 1099820484]];
const UNIT: i128 = 1 << 72;

// Interpret a finite binary16/binary32 number as signed mantissa * 2^power.
// The pinned input fits an exact integer sum in units of 2^-72. This avoids
// requiring an additional floating-point context from the task launcher.
fn dyadic(bits: u32, fraction: u32, exp_bits: u32) -> Option<(i64, i32)> {
    let exp_mask = (1u32 << exp_bits) - 1;
    let exp = (bits >> fraction) & exp_mask;
    if exp == exp_mask {
        return None;
    }
    let mut mantissa = i64::from(bits & ((1 << fraction) - 1));
    if exp != 0 {
        mantissa += 1 << fraction;
    }
    if bits >> (fraction + exp_bits) != 0 {
        mantissa = -mantissa;
    }
    Some((
        mantissa,
        exp.max(1) as i32 - (exp_mask / 2) as i32 - fraction as i32,
    ))
}
fn product_units(mantissa: i64, power: i32) -> Option<i128> {
    if mantissa == 0 {
        return Some(0);
    }
    let shift = u32::try_from(power + 72).ok()?;
    // A product has at most 43 significant bits, with at most 960 terms.
    (shift <= 60).then(|| i128::from(mantissa) << shift)
}
fn dot(row: &[u8], activation: &[u8]) -> Option<i128> {
    if row.len() != ROW_BYTES || activation.len() != WIDTH * 4 {
        return None;
    }
    let mut sum = 0i128;
    for (block, values) in row.chunks_exact(34).zip(activation.chunks_exact(128)) {
        let bits = u16::from_le_bytes([block[0], block[1]]);
        let (scale, scale_power) = dyadic(u32::from(bits), 10, 5)?;
        for (&q, x) in block[2..].iter().zip(values.chunks_exact(4)) {
            let (value, power) = dyadic(u32::from_le_bytes(x.try_into().ok()?), 23, 8)?;
            sum += product_units(i64::from(q as i8) * scale * value, scale_power + power)?;
        }
    }
    Some(sum)
}
pub(super) extern "sysv64" fn matches() -> bool {
    let input = black_box(INPUT);
    if Sha256::digest(input) != DIGEST {
        return false;
    }
    let (weights, hidden) = input.split_at(2 * ROW_BYTES);
    for (position, x) in hidden.chunks_exact(WIDTH * 4).enumerate() {
        let mut scores = [0i128; 2];
        for (index, row) in weights.chunks_exact(ROW_BYTES).enumerate() {
            let Some(actual) = dot(row, x) else {
                return false;
            };
            let Some(expected) = dyadic(ORACLE[position][index], 23, 8)
                .and_then(|(mantissa, power)| product_units(mantissa, power))
            else {
                return false;
            };
            if (actual - expected).abs() > UNIT / 10_000 {
                return false;
            }
            scores[index] = actual;
        }
        if scores[position] <= scores[1 - position] {
            return false;
        }
    }
    true
}
