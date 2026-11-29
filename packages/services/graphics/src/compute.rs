//! Private CPU reference for straight-line, element-wise integer computation.
//! An admitted service supplies the typed expression and its resource budget.
//! This module never loads wire modules or accepts compiler metadata as proof.
use crate::{Error, MAX_INVOCATIONS, check_count};

pub const MAX_STEPS: usize = 32;

/// Each instruction produces one u32. An operand is the zero-based position
/// of an earlier instruction. The final value is the output for this lane.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WordOp {
    Input,
    Lane,
    Constant(u32),
    Add(u8, u8),
    Multiply(u8, u8),
    Xor(u8, u8),
    Select {
        condition: u8,
        nonzero: u8,
        zero: u8,
    },
}

pub struct WordProgram<'a> {
    ops: &'a [WordOp],
}

impl<'a> WordProgram<'a> {
    pub fn new(ops: &'a [WordOp]) -> Result<Self, Error> {
        check_count(ops.len(), MAX_STEPS)?;
        for (position, op) in ops.iter().enumerate() {
            let earlier = |operand: u8| usize::from(operand) < position;
            let valid = match *op {
                WordOp::Input | WordOp::Lane | WordOp::Constant(_) => true,
                WordOp::Add(a, b) | WordOp::Multiply(a, b) | WordOp::Xor(a, b) => {
                    earlier(a) && earlier(b)
                }
                WordOp::Select {
                    condition,
                    nonzero,
                    zero,
                } => earlier(condition) && earlier(nonzero) && earlier(zero),
            };
            if !valid {
                return Err(Error::InvalidOperand);
            }
        }
        Ok(Self { ops })
    }

    /// Dispatch over a flat, disjoint input/output binding. A flattened lane
    /// index varies fastest along X and references only its own input element.
    /// All dimensions, full footprints and the cumulative instruction limit
    /// are checked before the first store. No jumps, recursion or side effects.
    pub fn dispatch(
        &self,
        groups: [u32; 3],
        local: [u32; 3],
        input: &[u32],
        output: &mut [u32],
        step_budget: usize,
    ) -> Result<(), Error> {
        let mut count = 1usize;
        for dimension in groups.into_iter().chain(local) {
            check_count(dimension as usize, MAX_INVOCATIONS)?;
            count = count.checked_mul(dimension as usize).ok_or(Error::Limit)?;
            check_count(count, MAX_INVOCATIONS)?;
        }
        if input.len() != count || output.len() != count {
            return Err(Error::LengthMismatch);
        }
        if count * self.ops.len() > step_budget {
            return Err(Error::Limit);
        }
        for (lane, (&value, result)) in input.iter().zip(output).enumerate() {
            let mut values = [0u32; MAX_STEPS];
            for (slot, op) in self.ops.iter().enumerate() {
                let get = |i: u8| values[usize::from(i)];
                values[slot] = match *op {
                    WordOp::Input => value,
                    WordOp::Lane => lane as u32,
                    WordOp::Constant(c) => c,
                    WordOp::Add(a, b) => get(a).wrapping_add(get(b)),
                    WordOp::Multiply(a, b) => get(a).wrapping_mul(get(b)),
                    WordOp::Xor(a, b) => get(a) ^ get(b),
                    WordOp::Select {
                        condition,
                        nonzero,
                        zero,
                    } => {
                        if get(condition) != 0 {
                            get(nonzero)
                        } else {
                            get(zero)
                        }
                    }
                };
            }
            *result = values[self.ops.len() - 1];
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_multidimensional_lanes_and_defined_wraparound() {
        use WordOp::*;
        let ops = [
            Input,
            Lane,
            Constant(2),
            Multiply(0, 2),
            Add(3, 1),
            Xor(4, 2),
            Select {
                condition: 1,
                nonzero: 5,
                zero: 0,
            },
        ];
        let program = WordProgram::new(&ops).unwrap();
        let mut out = [9; 4];
        program
            .dispatch([1, 2, 1], [2, 1, 1], &[7, 0, u32::MAX, 25], &mut out, 28)
            .unwrap();
        assert_eq!(out, [7, 3, 2, 55]);
    }
    #[test]
    fn rejects_forward_self_and_out_of_range_before_dispatch() {
        use WordOp::*;
        for bad in [
            Add(0, 1),
            Multiply(255, 0),
            Xor(2, 0),
            Select {
                condition: 0,
                nonzero: 0,
                zero: 1,
            },
        ] {
            assert!(matches!(
                WordProgram::new(&[Input, bad]),
                Err(Error::InvalidOperand)
            ));
        }
        assert!(matches!(WordProgram::new(&[]), Err(Error::Empty)));
        assert!(matches!(
            WordProgram::new(&[Lane; MAX_STEPS + 1]),
            Err(Error::Limit)
        ));
    }
    #[test]
    fn rejects_zero_oversized_and_overbudget_dispatch_without_writes() {
        use WordOp::*;
        let program = WordProgram::new(&[Input, Constant(1), Add(0, 1)]).unwrap();
        let mut out = [9; 4];
        for (groups, local, budget) in [
            ([0, 1, 1], [1; 3], 100),
            ([1; 3], [u32::MAX, 2, 2], 100),
            ([1024, 2, 1], [1; 3], usize::MAX),
            ([1; 3], [5, 1, 1], 100),
            ([1; 3], [2, 2, 1], 11),
        ] {
            assert!(
                program
                    .dispatch(groups, local, &[0; 4], &mut out, budget)
                    .is_err()
            );
            assert_eq!(out, [9; 4]);
        }
    }
}
