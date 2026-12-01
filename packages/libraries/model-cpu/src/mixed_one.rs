//! Fixed, offline numerical diagnostic for the complete original Zipformer joiner.
//! The application supplies a previously acquired read facet and a borrowed
//! reference vector. This module has no acquisition or transport interface.
use crate::{
    extent::{Backing, Digest, Error, PAGE_BYTES, Reader},
    joiner::{self, JoinerError, OUTPUTS, OperatorWorkspace},
};
use mrml_crypto::Sha256;

pub const ORACLE_BYTES: usize = OUTPUTS * 4;
// SHA-256 of bytes 2000..4000 in the pinned six-case ONNX Runtime oracle.
const ORACLE_HASH: Digest = [
    0x5e, 0x96, 0xf6, 0x03, 0xbe, 0xa5, 0xc4, 0x13, 0x7e, 0x7e, 0x1d, 0xf2, 0xbe, 0x6b, 0xf5, 0x22,
    0x9c, 0x7e, 0x2d, 0x49, 0x23, 0xbf, 0x6e, 0xd8, 0x9b, 0xe5, 0x16, 0x33, 0xf9, 0xc3, 0x90, 0x7f,
];

pub struct Inputs<'a> {
    pub model: &'a mut dyn Backing,
    pub oracle: &'a [u8; ORACLE_BYTES],
}

pub struct Workspace {
    page: [u8; PAGE_BYTES],
    index: [Digest; 4],
    operator: OperatorWorkspace,
    output: [f32; OUTPUTS],
}

impl Workspace {
    pub const fn zeroed() -> Self {
        Self {
            page: [0; PAGE_BYTES],
            index: [[0; 32]; 4],
            operator: OperatorWorkspace::zeroed(),
            output: [0.0; OUTPUTS],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Comparison {
    pub max_abs: f64,
    pub mean_squared_error: f64,
    pub top: usize,
    pub oracle_top: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CheckError {
    MissingHandoff,
    OracleIdentity,
    ModelRead(Error),
    Operator(JoinerError),
    Nonfinite,
    OutsideTolerance,
}

/// Executes the app diagnostic and releases all private work before returning.
/// A cache hit still checks the backing's liveness through the verified reader.
pub fn run(
    inputs: Option<&mut Inputs<'_>>,
    work: &mut Workspace,
) -> Result<Comparison, CheckError> {
    let inputs = inputs.ok_or(CheckError::MissingHandoff)?;
    if Sha256::digest(inputs.oracle) != ORACLE_HASH {
        return Err(CheckError::OracleIdentity);
    }
    let mut reader = Reader::open(
        &mut *inputs.model,
        joiner::MODEL,
        &mut work.index,
        &mut work.page,
    )
    .map_err(CheckError::ModelRead)?;
    let result = joiner::evaluate_into(
        &mut reader,
        |i| {
            let i = i as i32;
            (
                ((i * 14) % 31 - 15) as f32 / 16.0,
                ((i * 7) % 19 - 9) as f32 / 16.0,
            )
        },
        &mut work.operator,
        &mut work.output,
    )
    .map_err(CheckError::Operator)
    .and_then(|()| compare(&work.output, inputs.oracle));
    work.operator.clear();
    work.output.fill(0.0);
    result
}

fn compare(output: &[f32; OUTPUTS], oracle: &[u8; ORACLE_BYTES]) -> Result<Comparison, CheckError> {
    let mut max_abs = 0.0_f64;
    let mut sum = 0.0;
    let mut top = 0;
    let mut oracle_top = 0;
    let mut highest = f32::NEG_INFINITY;
    for (i, (&value, bytes)) in output.iter().zip(oracle.chunks_exact(4)).enumerate() {
        let target = f32::from_le_bytes(bytes.try_into().unwrap());
        if !value.is_finite() || !target.is_finite() {
            return Err(CheckError::Nonfinite);
        }
        let diff = f64::from(value) - f64::from(target);
        max_abs = max_abs.max(diff.abs());
        sum += diff * diff;
        if value > output[top] {
            top = i;
        }
        if target > highest {
            highest = target;
            oracle_top = i;
        }
    }
    let mean_squared_error = sum / OUTPUTS as f64;
    if max_abs > 0.0001
        || mean_squared_error > 0.00002_f64 * 0.00002
        || top != 314
        || oracle_top != 314
    {
        return Err(CheckError::OutsideTolerance);
    }
    Ok(Comparison {
        max_abs,
        mean_squared_error,
        top,
        oracle_top,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_handoff_and_unknown_oracle_are_distinct() {
        let mut workspace = Workspace::zeroed();
        assert_eq!(run(None, &mut workspace), Err(CheckError::MissingHandoff));
        let mut model = &[][..];
        let mut inputs = Inputs {
            model: &mut model,
            oracle: &[0; ORACLE_BYTES],
        };
        assert_eq!(
            run(Some(&mut inputs), &mut workspace),
            Err(CheckError::OracleIdentity)
        );
    }

    #[test]
    fn an_error_in_any_logit_counts_even_when_the_top_is_right() {
        let mut target = [0; ORACLE_BYTES];
        target[314 * 4..315 * 4].copy_from_slice(&1f32.to_le_bytes());
        let mut output = [0.0; OUTPUTS];
        output[314] = 1.0;
        assert!(compare(&output, &target).is_ok());
        output[499] = 0.001;
        assert_eq!(compare(&output, &target), Err(CheckError::OutsideTolerance));
        output.fill(0.00003);
        output[314] = 1.0;
        assert_eq!(compare(&output, &target), Err(CheckError::OutsideTolerance));
    }
}
