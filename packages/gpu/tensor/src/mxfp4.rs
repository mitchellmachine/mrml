//! Read-only MXFP4 interchange for GGUF type 39 (OCP MX v1.0).
//! The on-disk 16 packed bytes each contain weights i and i + 16.
pub const BLOCK_VALUES: usize = 32;
pub const BLOCK_BYTES: usize = 17;

const MAGNITUDE: [f32; 8] = [0.0, 0.5, 1.0, 1.5, 2.0, 3.0, 4.0, 6.0];

#[inline]
fn fp4(nibble: u8) -> f32 {
    let magnitude = MAGNITUDE[usize::from(nibble & 7)];
    if nibble & 8 == 0 {
        magnitude
    } else {
        -magnitude
    }
}

#[inline]
fn scale(exponent: u8) -> Option<f32> {
    match exponent {
        255 => None,                        // E8M0 reserves this byte for NaN.
        0 => Some(f32::from_bits(1 << 22)), // 2^-127 as binary32 subnormal.
        x => Some(f32::from_bits(u32::from(x) << 23)),
    }
}

/// Decode exactly one block. Refuse non-finite inference weights.
pub fn decode_block(block: &[u8; BLOCK_BYTES]) -> Option<[f32; BLOCK_VALUES]> {
    let scale = scale(block[0])?;
    let out = core::array::from_fn(|i| {
        let byte = block[1 + i % 16];
        fp4(if i < 16 { byte } else { byte >> 4 }) * scale
    });
    out.iter().all(|x| x.is_finite()).then_some(out)
}

/// Evaluate one already-selected expert row into ordinary binary32 arithmetic.
/// No quantization of activations, weight repacking or shared-exponent arithmetic.
pub fn dot_row(weights: &[u8], values: &[f32]) -> Option<f32> {
    if values.is_empty()
        || weights.len() % BLOCK_BYTES != 0
        || values.len() % BLOCK_VALUES != 0
        || weights.len() / BLOCK_BYTES != values.len() / BLOCK_VALUES
    {
        return None;
    }
    let mut sum = 0.0;
    for (bytes, x) in weights
        .chunks_exact(BLOCK_BYTES)
        .zip(values.chunks_exact(BLOCK_VALUES))
    {
        let multiplier = scale(bytes[0])?;
        let mut partial = 0.0;
        for (i, &byte) in bytes[1..].iter().enumerate() {
            let low = fp4(byte);
            let high = fp4(byte >> 4);
            if bytes[0] >= 253
                && (!(low * multiplier).is_finite() || !(high * multiplier).is_finite())
            {
                return None;
            }
            partial += low * x[i] + high * x[i + 16];
        }
        sum += partial * multiplier;
    }
    sum.is_finite().then_some(sum)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_all_fp4_encodings_and_the_two_packed_halves() {
        let mut block = [0; BLOCK_BYTES];
        block[0] = 128;
        for (i, byte) in block[1..].iter_mut().enumerate() {
            *byte = (i as u8) | ((15 - i as u8) << 4);
        }
        let w = decode_block(&block).unwrap();
        assert_eq!(&w[..8], &[0.0, 1.0, 2.0, 3.0, 4.0, 6.0, 8.0, 12.0]);
        assert_eq!(
            &w[16..24],
            &[-12.0, -8.0, -6.0, -4.0, -3.0, -2.0, -1.0, -0.0]
        );
        let activation = core::array::from_fn::<_, 32, _>(|i| i as f32);
        let expected: f32 = w.iter().zip(activation).map(|(w, x)| w * x).sum();
        assert_eq!(dot_row(&block, &activation), Some(expected));
    }

    #[test]
    fn handles_the_smallest_scale_and_refuses_nan_overflow_or_tail() {
        let mut block = [0x22; BLOCK_BYTES];
        block[0] = 0;
        assert_eq!(decode_block(&block).unwrap()[0].to_bits(), 1 << 22);
        block[0] = 255;
        assert!(decode_block(&block).is_none());
        assert!(dot_row(&block, &[1.0; 32]).is_none());
        block = [0x77; BLOCK_BYTES];
        block[0] = 254;
        assert!(decode_block(&block).is_none());
        assert!(dot_row(&block, &[0.0; 32]).is_none());
        assert!(dot_row(&block[..16], &[1.0; 32]).is_none());
        assert!(dot_row(&block, &[1.0; 31]).is_none());
    }
}
