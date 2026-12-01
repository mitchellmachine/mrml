//! Batch-one CPU evaluation of the single pinned English Zipformer joiner.
//! Tensor offsets are specific to this exact unmodified ONNX serialization.
use crate::extent::{Backing, Error, Identity, Reader};
pub const INPUTS: usize = 512;
pub const OUTPUTS: usize = 500;
pub const MODEL: Identity = Identity {
    bytes: 259335,
    sha256: [
        0xd9, 0x44, 0x20, 0x8d, 0x66, 0x0d, 0x67, 0xc8, 0xd7, 0x2c, 0xd2, 0xac, 0xae, 0xac, 0x97,
        0x1f, 0xa5, 0xce, 0xb8, 0xc8, 0x0e, 0x76, 0xc1, 0x96, 0x81, 0x48, 0x84, 0x6f, 0xed, 0xd6,
        0xe2, 0x97,
    ],
};
const BIAS: u64 = 822;
const SCALE: u64 = 2828;
const ZERO: u64 = 2866;
const WEIGHTS: u64 = 2948;

// Evaluate tanh through exp(-2*abs(x)), reducing the exponential's argument
// to [-1.25,0] for its double-precision Taylor series and squaring back.
// At |x| >= 10 the correctly rounded FP32 result already has magnitude 1.
fn tanh(x: f32) -> f32 {
    let a = x.abs();
    if a >= 10.0 {
        return 1.0f32.copysign(x);
    }
    if a < 0.0001 {
        return x;
    }
    let arg = -f64::from(a) / 8.0;
    let mut term = 1.0;
    let mut exp = 1.0;
    for n in 1..=19 {
        term *= arg / f64::from(n);
        exp += term;
    }
    for _ in 0..4 {
        exp *= exp;
    }
    (((1.0 - exp) / (1.0 + exp)) as f32).copysign(x)
}
fn nearest_even(v: f32) -> i32 {
    let trunc = v as i32;
    let frac = (v - trunc as f32).abs();
    if frac > 0.5 || (frac == 0.5 && trunc % 2 != 0) {
        trunc + if v < 0.0 { -1 } else { 1 }
    } else {
        trunc
    }
}
#[derive(Debug, PartialEq, Eq)]
pub enum JoinerError {
    Model,
    Input,
    Read(Error),
}
impl From<Error> for JoinerError {
    fn from(e: Error) -> Self {
        Self::Read(e)
    }
}

/// Output is returned only after the complete graph succeeds. The original
/// [512,500] signed weight initializer is consumed one row at a time.
pub fn evaluate<S: Backing>(
    reader: &mut Reader<'_, S>,
    encoder: &[f32; INPUTS],
    decoder: &[f32; INPUTS],
) -> Result<[f32; OUTPUTS], JoinerError> {
    if reader.identity() != MODEL {
        return Err(JoinerError::Model);
    }
    let mut active = [0.0; INPUTS];
    let (mut lo, mut hi) = (0.0f32, 0.0f32);
    for ((value, &enc), &dec) in active.iter_mut().zip(encoder).zip(decoder) {
        if !enc.is_finite() || !dec.is_finite() {
            return Err(JoinerError::Input);
        }
        *value = tanh(enc + dec);
        lo = lo.min(*value);
        hi = hi.max(*value);
    }
    let step = if hi == lo { 1.0 } else { (hi - lo) / 255.0 };
    if step == 0.0 {
        return Err(JoinerError::Input);
    }
    let zero = nearest_even(-lo / step).clamp(0, 255);
    let mut scalar = [0; 4];
    reader.read_exact(SCALE, &mut scalar)?;
    let multiplier = step * f32::from_le_bytes(scalar);
    let mut weight_zero = [0];
    reader.read_exact(ZERO, &mut weight_zero)?;
    let mut sums = [0i32; OUTPUTS];
    let mut row = [0u8; OUTPUTS];
    for (i, x) in active.into_iter().enumerate() {
        let q = (nearest_even(x / step) + zero).clamp(0, 255) - zero;
        reader.read_exact(WEIGHTS + (i * OUTPUTS) as u64, &mut row)?;
        for (sum, &weight) in sums.iter_mut().zip(&row) {
            *sum += q * (i32::from(weight as i8) - i32::from(weight_zero[0] as i8));
        }
    }
    let mut bias = [0u8; OUTPUTS * 4];
    reader.read_exact(BIAS, &mut bias)?;
    Ok(core::array::from_fn(|i| {
        sums[i] as f32 * multiplier + f32::from_le_bytes(bias[i * 4..i * 4 + 4].try_into().unwrap())
    }))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ties_and_saturation() {
        for (x, want) in [(-1.5, -2), (-0.5, 0), (0.5, 0), (1.5, 2), (2.5, 2)] {
            assert_eq!(nearest_even(x), want)
        }
        assert_eq!(tanh(0.0), 0.0);
        assert_eq!(tanh(-16.0), -1.0);
        assert!((tanh(1.0) - 0.7615942).abs() < 1e-7);
    }
}
