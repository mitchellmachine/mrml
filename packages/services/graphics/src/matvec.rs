//! Bounded service-private Q8_0 matvec on previously resolved views.
use crate::{Error, MAX_BYTES, MAX_INVOCATIONS, check_count};

pub mod latency;
#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Shape {
    pub rows: usize,
    pub columns: usize,
}

#[derive(Clone, Copy)]
pub struct Matrix<'w> {
    shape: Shape,
    bytes: &'w [u8],
}

impl<'w> Matrix<'w> {
    /// One little-endian binary16 scale and 32 signed bytes per block.
    pub fn new(shape: Shape, bytes: &'w [u8]) -> Result<Self, Error> {
        check_count(shape.rows, MAX_INVOCATIONS)?;
        check_count(shape.columns, MAX_BYTES / 4)?;
        if !shape.columns.is_multiple_of(32) {
            return Err(Error::LengthMismatch);
        }
        let size = shape
            .rows
            .checked_mul(shape.columns / 32)
            .and_then(|n| n.checked_mul(34))
            .ok_or(Error::Limit)?;
        check_count(size, MAX_BYTES)?;
        if bytes.len() != size {
            return Err(Error::LengthMismatch);
        }
        if bytes.chunks_exact(34).any(|block| block[1] & 0x7c == 0x7c) {
            return Err(Error::InvalidOperand);
        }
        Ok(Self { shape, bytes })
    }

    pub fn shape(self) -> Shape {
        self.shape
    }
    pub fn weights(self) -> &'w [u8] {
        self.bytes
    }
}

#[derive(Clone, Copy)]
pub struct Matvec<'a> {
    matrix: Matrix<'a>,
    input: &'a [f32],
}

impl<'a> Matvec<'a> {
    pub fn new(matrix: Matrix<'a>, input: &'a [f32]) -> Result<Self, Error> {
        if input.len() != matrix.shape.columns {
            return Err(Error::LengthMismatch);
        }
        if !input.iter().all(|x| x.is_finite()) {
            return Err(Error::InvalidOperand);
        }
        Ok(Self { matrix, input })
    }

    pub fn matrix(self) -> Matrix<'a> {
        self.matrix
    }
    pub fn input(self) -> &'a [f32] {
        self.input
    }

    fn scalar(self, scratch: &mut [f32]) {
        let stride = self.matrix.shape.columns / 32 * 34;
        for (row, out) in self.matrix.bytes.chunks_exact(stride).zip(scratch) {
            let mut sum = 0.0;
            for (block, x) in row.chunks_exact(34).zip(self.input.chunks_exact(32)) {
                let bits = u16::from_le_bytes([block[0], block[1]]);
                let exp = (bits >> 10) & 31;
                let fraction = u32::from(bits & 1023);
                let magnitude = if exp == 0 {
                    fraction as f32 * (1.0 / 16_777_216.0)
                } else {
                    f32::from_bits(((u32::from(exp) + 112) << 23) | (fraction << 13))
                };
                let scale = if bits & 0x8000 == 0 {
                    magnitude
                } else {
                    -magnitude
                };
                for (&q, &v) in block[2..].iter().zip(x) {
                    sum += (q as i8 as f32 * scale) * v;
                }
            }
            *out = sum;
        }
    }
}
