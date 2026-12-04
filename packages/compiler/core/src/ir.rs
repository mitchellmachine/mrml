use crate::expression::{
    MAX_CALL_ARGUMENTS, ascribe_integer, cast_integer, evaluate_binary, invert_integer,
    negate_signed_magnitude,
};
use crate::{
    BinaryOperator, ConstEvalError, ConstantResolver, ExprId, ExprKind, ExpressionTree,
    IntegerType, Span, UnaryOperator,
};

const MAX_LOWERING_DEPTH: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Instruction<'source> {
    PushInteger(u128),
    PushBoolean(bool),
    PushCharacter(char),
    PushTypedInteger(u128, IntegerType),
    LoadConstant(&'source str),
    LoadTypeLayout(crate::TypeLayoutQuery<'source>),
    CallConstant(&'source str, usize),
    Unary(UnaryOperator),
    NegateUnsuffixedLiteral,
    BooleanNot,
    SignedLiteralNegate(crate::IntegerType, u8),
    Cast(crate::IntegerType, u8),
    AscribeInteger(crate::IntegerType, u8),
    Binary(BinaryOperator),
    NormalizeBool,
    Pop,
    BranchIfFalse(usize),
    BranchIfTrue(usize),
    JumpIfFalse(usize),
    Jump(usize),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IrErrorKind {
    MissingExpression,
    InvalidExpressionTree,
    TooManyInstructions,
    NestingLimitExceeded,
    UnsupportedCall,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IrError {
    pub kind: IrErrorKind,
    pub span: Span,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecutionError {
    UnknownConstant,
    StackOverflow,
    StackUnderflow,
    InvalidBranch,
    InvalidFinalStack,
    BooleanOperandTypeMismatch,
    IntegerResultTypeMismatch,
    Arithmetic(ConstEvalError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IrProgram<'source, const MAX_INSTRUCTIONS: usize> {
    instructions: [Option<Instruction<'source>>; MAX_INSTRUCTIONS],
    instruction_count: usize,
    pointer_bits: u8,
}

// A nonnegative shift can be evaluated before its Rust integer type is known.
#[derive(Clone, Copy)]
struct RightShiftBounds {
    operand_bits: u8,
    distance: u8,
}

impl RightShiftBounds {
    fn merge(self, other: Self) -> Self {
        Self {
            operand_bits: self.operand_bits.max(other.operand_bits),
            distance: self.distance.max(other.distance),
        }
    }

    fn check(self, width: u8, signed: bool) -> Result<(), ConstEvalError> {
        if self.distance >= width {
            return Err(ConstEvalError::InvalidShift);
        }
        if self.operand_bits > width - u8::from(signed) {
            return Err(ConstEvalError::Overflow);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum StackType {
    Untyped,
    // The stack value holds a magnitude until a signed operand type is known.
    NegatedLiteral,
    UntypedRightShift(RightShiftBounds),
    Boolean,
    Character,
    Integer(IntegerType),
}

impl StackType {
    fn integer(self) -> Option<IntegerType> {
        match self {
            Self::Integer(ty) => Some(ty),
            Self::Untyped
            | Self::NegatedLiteral
            | Self::UntypedRightShift(_)
            | Self::Boolean
            | Self::Character => None,
        }
    }
}

#[derive(Clone, Copy)]
struct StackValue {
    bits: u128,
    ty: StackType,
}

impl StackValue {
    fn right_shift_bounds(self) -> Option<RightShiftBounds> {
        match self.ty {
            StackType::UntypedRightShift(bounds) => Some(bounds),
            _ => None,
        }
    }

    fn check_right_shift_bounds(
        self,
        ty: IntegerType,
        pointer_bits: u8,
    ) -> Result<(), ConstEvalError> {
        if let Some(bounds) = self.right_shift_bounds() {
            bounds.check(
                ty.bits(pointer_bits).ok_or(ConstEvalError::InvalidCast)?,
                ty.is_signed(),
            )?;
        }
        Ok(())
    }

    fn bits_without_type(self) -> Result<u128, ConstEvalError> {
        if let Some(bounds) = self.right_shift_bounds() {
            bounds.check(32, true)?;
        }
        self.bits_without_shift_check()
    }

    fn bits_without_shift_check(self) -> Result<u128, ConstEvalError> {
        if matches!(self.ty, StackType::NegatedLiteral) && self.bits != 0 {
            return Err(ConstEvalError::Overflow);
        }
        Ok(self.bits)
    }
}

impl From<u128> for StackValue {
    fn from(bits: u128) -> Self {
        Self {
            bits,
            ty: StackType::Untyped,
        }
    }
}

impl From<bool> for StackValue {
    fn from(value: bool) -> Self {
        Self {
            bits: u128::from(value),
            ty: StackType::Boolean,
        }
    }
}

impl From<char> for StackValue {
    fn from(value: char) -> Self {
        Self {
            bits: u128::from(value),
            ty: StackType::Character,
        }
    }
}

impl<'source, const MAX_INSTRUCTIONS: usize> IrProgram<'source, MAX_INSTRUCTIONS> {
    pub fn instructions(&self) -> &[Option<Instruction<'source>>] {
        &self.instructions[..self.instruction_count]
    }

    pub const fn len(&self) -> usize {
        self.instruction_count
    }

    pub const fn is_empty(&self) -> bool {
        self.instruction_count == 0
    }

    pub fn execute<R: ConstantResolver, const MAX_STACK: usize>(
        &self,
        resolver: &R,
    ) -> Result<u128, ExecutionError> {
        self.execute_with_expected_integer::<R, MAX_STACK>(resolver, None)
    }

    pub(crate) fn execute_with_expected_integer<R: ConstantResolver, const MAX_STACK: usize>(
        &self,
        resolver: &R,
        expected_type: Option<IntegerType>,
    ) -> Result<u128, ExecutionError> {
        self.execute_integer_result::<R, MAX_STACK>(resolver, expected_type, false)
    }

    pub(crate) fn execute_with_declared_integer<R: ConstantResolver, const MAX_STACK: usize>(
        &self,
        resolver: &R,
        declared_type: IntegerType,
    ) -> Result<u128, ExecutionError> {
        self.execute_integer_result::<R, MAX_STACK>(resolver, Some(declared_type), true)
    }

    fn execute_integer_result<R: ConstantResolver, const MAX_STACK: usize>(
        &self,
        resolver: &R,
        expected_type: Option<IntegerType>,
        require_result_type: bool,
    ) -> Result<u128, ExecutionError> {
        for instruction in self.instructions().iter().flatten() {
            if let Instruction::LoadTypeLayout(query) = instruction
                && query.value(resolver, self.pointer_bits).is_none()
            {
                return Err(ExecutionError::UnknownConstant);
            }
        }
        let mut stack = [StackValue::from(0u128); MAX_STACK];
        let mut stack_len = 0usize;
        let mut program_counter = 0usize;
        while program_counter < self.instruction_count {
            let instruction =
                self.instructions[program_counter].ok_or(ExecutionError::InvalidBranch)?;
            match instruction {
                Instruction::PushInteger(value) => push(&mut stack, &mut stack_len, value)?,
                Instruction::PushBoolean(value) => push(&mut stack, &mut stack_len, value)?,
                Instruction::PushCharacter(value) => push(&mut stack, &mut stack_len, value)?,
                Instruction::PushTypedInteger(bits, ty) => {
                    push(
                        &mut stack,
                        &mut stack_len,
                        StackValue {
                            bits,
                            ty: StackType::Integer(ty),
                        },
                    )?;
                }
                Instruction::LoadTypeLayout(query) => {
                    let bits = query
                        .value(resolver, self.pointer_bits)
                        .ok_or(ExecutionError::UnknownConstant)?;
                    push(
                        &mut stack,
                        &mut stack_len,
                        StackValue { bits, ty: StackType::Integer(IntegerType::Usize) },
                    )?;
                }
                Instruction::LoadConstant(name) => {
                    let bits = resolver
                        .resolve(name)
                        .ok_or(ExecutionError::UnknownConstant)?;
                    let ty = match resolver.resolve_type(name) {
                        Some(ty) => StackType::Integer(ty),
                        None if resolver.resolves_bool(name) => StackType::Boolean,
                        None => StackType::Untyped,
                    };
                    push(&mut stack, &mut stack_len, StackValue { bits, ty })?;
                }
                Instruction::CallConstant(name, argument_count) => {
                    if argument_count > MAX_CALL_ARGUMENTS {
                        return Err(ExecutionError::InvalidFinalStack);
                    }
                    let mut arguments = [0u128; MAX_CALL_ARGUMENTS];
                    for index in (0..argument_count).rev() {
                        let value = pop_typed(&stack, &mut stack_len)?;
                        arguments[index] = if value.right_shift_bounds().is_some()
                            && let Some(ty) =
                                resolver.resolve_call_parameter_type(name, argument_count, index)
                        {
                            integer_operand(value, ty, self.pointer_bits)
                        } else {
                            value.bits_without_type()
                        }
                        .map_err(ExecutionError::Arithmetic)?;
                    }
                    let bits = resolver
                        .resolve_call(name, &arguments[..argument_count])
                        .ok_or(ExecutionError::UnknownConstant)?;
                    let ty = match resolver.resolve_call_type(name, argument_count) {
                        Some(ty) => StackType::Integer(ty),
                        None if resolver.call_resolves_bool(name, argument_count) => {
                            StackType::Boolean
                        }
                        None => StackType::Untyped,
                    };
                    push(&mut stack, &mut stack_len, StackValue { bits, ty })?;
                }
                Instruction::Unary(operator) => {
                    let value = pop_typed(&stack, &mut stack_len)?;
                    if matches!(value.ty, StackType::Character) {
                        return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast));
                    }
                    let bits = value
                        .bits_without_shift_check()
                        .map_err(ExecutionError::Arithmetic)?;
                    let untyped = value
                        .right_shift_bounds()
                        .map_or(StackType::Untyped, StackType::UntypedRightShift);
                    let result = match operator {
                        UnaryOperator::Negate => {
                            if let Some(ty) = value.ty.integer() {
                                if !ty.is_signed() {
                                    return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast));
                                }
                                evaluate_stack_binary(
                                    BinaryOperator::Subtract,
                                    StackValue { bits: 0, ty: value.ty },
                                    value,
                                    self.pointer_bits,
                                )
                                .map_err(ExecutionError::Arithmetic)?
                            } else if matches!(value.ty, StackType::Boolean) {
                                return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast));
                            } else {
                                StackValue {
                                    bits: 0u128.checked_sub(bits).ok_or(
                                        ExecutionError::Arithmetic(ConstEvalError::Overflow),
                                    )?,
                                    ty: untyped,
                                }
                            }
                        }
                        UnaryOperator::Not if matches!(value.ty, StackType::Boolean) => {
                            StackValue::from(bits == 0)
                        }
                        UnaryOperator::Not => {
                            let ty = value.ty.integer();
                            StackValue {
                                bits: invert_integer(bits, ty, self.pointer_bits)
                                    .map_err(ExecutionError::Arithmetic)?,
                                ty: ty.map_or(untyped, StackType::Integer),
                            }
                        }
                        UnaryOperator::Dereference
                        | UnaryOperator::AddressOf
                        | UnaryOperator::AddressOfMut => {
                            return Err(ExecutionError::Arithmetic(
                                ConstEvalError::InvalidExpressionTree,
                            ));
                        }
                    };
                    push(&mut stack, &mut stack_len, result)?;
                }
                Instruction::NegateUnsuffixedLiteral => {
                    let magnitude = pop(&stack, &mut stack_len)?;
                    push(
                        &mut stack,
                        &mut stack_len,
                        StackValue {
                            bits: magnitude,
                            ty: StackType::NegatedLiteral,
                        },
                    )?;
                }
                Instruction::BooleanNot => {
                    let value = pop_boolean(&stack, &mut stack_len)?;
                    push(&mut stack, &mut stack_len, !value)?;
                }
                Instruction::SignedLiteralNegate(target, pointer_bits) => {
                    let magnitude = pop(&stack, &mut stack_len)?;
                    let bits = negate_signed_magnitude(magnitude, target, pointer_bits)
                        .map_err(ExecutionError::Arithmetic)?;
                    push(
                        &mut stack,
                        &mut stack_len,
                        StackValue {
                            bits,
                            ty: StackType::Integer(target),
                        },
                    )?;
                }
                Instruction::Cast(target, pointer_bits) => {
                    let value = pop_typed(&stack, &mut stack_len)?;
                    let source_bits = match value.ty.integer() {
                        Some(source) => cast_integer(value.bits, source, pointer_bits),
                        None => value.bits_without_type(),
                    }
                    .map_err(ExecutionError::Arithmetic)?;
                    let bits = cast_integer(source_bits, target, pointer_bits)
                        .map_err(ExecutionError::Arithmetic)?;
                    push(
                        &mut stack,
                        &mut stack_len,
                        StackValue {
                            bits,
                            ty: StackType::Integer(target),
                        },
                    )?;
                }
                Instruction::AscribeInteger(target, pointer_bits) => {
                    let value = pop_typed(&stack, &mut stack_len)?;
                    value
                        .check_right_shift_bounds(target, pointer_bits)
                        .map_err(ExecutionError::Arithmetic)?;
                    let bits = ascribe_integer(
                        value
                            .bits_without_shift_check()
                            .map_err(ExecutionError::Arithmetic)?,
                        target,
                        pointer_bits,
                    )
                    .map_err(ExecutionError::Arithmetic)?;
                    push(
                        &mut stack,
                        &mut stack_len,
                        StackValue {
                            bits,
                            ty: StackType::Integer(target),
                        },
                    )?;
                }
                Instruction::Binary(operator) => {
                    let right = pop_typed(&stack, &mut stack_len)?;
                    let left = pop_typed(&stack, &mut stack_len)?;
                    let value = evaluate_stack_binary(operator, left, right, self.pointer_bits)
                        .map_err(ExecutionError::Arithmetic)?;
                    push(&mut stack, &mut stack_len, value)?;
                }
                Instruction::NormalizeBool => {
                    let value = pop_boolean(&stack, &mut stack_len)?;
                    push(&mut stack, &mut stack_len, value)?;
                }
                Instruction::Pop => {
                    pop(&stack, &mut stack_len)?;
                }
                Instruction::BranchIfFalse(target) => {
                    let value = pop_boolean(&stack, &mut stack_len)?;
                    if !value {
                        validate_branch(program_counter, target, self.instruction_count)?;
                        push(&mut stack, &mut stack_len, false)?;
                        program_counter = target;
                        continue;
                    }
                }
                Instruction::BranchIfTrue(target) => {
                    let value = pop_boolean(&stack, &mut stack_len)?;
                    if value {
                        validate_branch(program_counter, target, self.instruction_count)?;
                        push(&mut stack, &mut stack_len, true)?;
                        program_counter = target;
                        continue;
                    }
                }
                Instruction::JumpIfFalse(target) => {
                    let value = pop_boolean(&stack, &mut stack_len)?;
                    if !value {
                        validate_branch(program_counter, target, self.instruction_count)?;
                        program_counter = target;
                        continue;
                    }
                }
                Instruction::Jump(target) => {
                    validate_branch(program_counter, target, self.instruction_count)?;
                    program_counter = target;
                    continue;
                }
            }
            program_counter += 1;
        }
        if stack_len != 1 {
            return Err(ExecutionError::InvalidFinalStack);
        }
        let result = stack[0];
        if require_result_type
            && let Some(expected) = expected_type
            && (matches!(result.ty, StackType::Boolean | StackType::Character)
                || result.ty.integer().is_some_and(|actual| actual != expected))
        {
            return Err(ExecutionError::IntegerResultTypeMismatch);
        }
        match (result.ty, expected_type) {
            (StackType::NegatedLiteral | StackType::UntypedRightShift(_), Some(ty)) => {
                integer_operand(result, ty, self.pointer_bits)
            }
            _ => result.bits_without_type(),
        }
        .map_err(ExecutionError::Arithmetic)
    }
}

fn integer_operand(
    value: StackValue,
    ty: IntegerType,
    pointer_bits: u8,
) -> Result<u128, ConstEvalError> {
    match value.ty {
        StackType::Integer(actual) if actual == ty => cast_integer(value.bits, ty, pointer_bits),
        StackType::Untyped | StackType::UntypedRightShift(_) => {
            value.check_right_shift_bounds(ty, pointer_bits)?;
            ascribe_integer(value.bits, ty, pointer_bits)
        }
        StackType::NegatedLiteral => negate_signed_magnitude(value.bits, ty, pointer_bits),
        _ => Err(ConstEvalError::InvalidCast),
    }
}

fn uses_checked_integer_arithmetic(operator: BinaryOperator) -> bool {
    matches!(
        operator,
        BinaryOperator::Add
            | BinaryOperator::Subtract
            | BinaryOperator::Multiply
            | BinaryOperator::Divide
            | BinaryOperator::Remainder
    )
}

fn evaluate_stack_right_shift(
    left: StackValue,
    right: StackValue,
    pointer_bits: u8,
) -> Result<StackValue, ConstEvalError> {
    let distance = match right.ty {
        StackType::Integer(ty) => integer_operand(right, ty, pointer_bits)?,
        StackType::Boolean | StackType::Character => return Err(ConstEvalError::InvalidCast),
        StackType::NegatedLiteral if right.bits != 0 => return Err(ConstEvalError::InvalidShift),
        _ => right.bits_without_type()?,
    };
    let distance = u8::try_from(distance)
        .ok()
        .filter(|&distance| u32::from(distance) < u128::BITS)
        .ok_or(ConstEvalError::InvalidShift)?;

    let ty = match left.ty {
        StackType::Integer(ty) => Some(ty),
        StackType::NegatedLiteral => Some(IntegerType::I32),
        StackType::Untyped | StackType::UntypedRightShift(_) => None,
        StackType::Boolean | StackType::Character => return Err(ConstEvalError::InvalidCast),
    };
    if let Some(ty) = ty {
        if distance >= ty.bits(pointer_bits).ok_or(ConstEvalError::InvalidCast)? {
            return Err(ConstEvalError::InvalidShift);
        }
        let left = integer_operand(left, ty, pointer_bits)?;
        let bits = if ty.is_signed() {
            ((left as i128) >> distance) as u128
        } else {
            left >> distance
        };
        return Ok(StackValue {
            bits,
            ty: StackType::Integer(ty),
        });
    }

    let current = RightShiftBounds {
        operand_bits: (u128::BITS - left.bits.leading_zeros()) as u8,
        distance,
    };
    let bounds = left
        .right_shift_bounds()
        .map_or(current, |prior| prior.merge(current));
    Ok(StackValue {
        bits: left.bits >> distance,
        ty: StackType::UntypedRightShift(bounds),
    })
}

fn evaluate_stack_binary(
    operator: BinaryOperator,
    left: StackValue,
    right: StackValue,
    pointer_bits: u8,
) -> Result<StackValue, ConstEvalError> {
    let comparison = matches!(
        operator,
        BinaryOperator::Equal
            | BinaryOperator::NotEqual
            | BinaryOperator::Less
            | BinaryOperator::LessEqual
            | BinaryOperator::Greater
            | BinaryOperator::GreaterEqual
    );
    match (left.ty, right.ty) {
        (StackType::Character, StackType::Character) if comparison => {}
        (StackType::Character, _) | (_, StackType::Character) => {
            return Err(ConstEvalError::InvalidCast);
        }
        _ => {}
    }
    if operator == BinaryOperator::ShiftRight {
        return evaluate_stack_right_shift(left, right, pointer_bits);
    }

    let operand_type = left.ty.integer().or(right.ty.integer());
    let signed_default = matches!(
        (left.ty, right.ty),
        (StackType::NegatedLiteral, _) | (_, StackType::NegatedLiteral)
    )
    .then_some(IntegerType::I32);
    if uses_checked_integer_arithmetic(operator) {
        let arithmetic_default = signed_default
            .filter(|_| matches!(operator, BinaryOperator::Divide | BinaryOperator::Remainder));
        if let Some(ty) = operand_type.or(arithmetic_default) {
            let left = integer_operand(left, ty, pointer_bits)?;
            let right = integer_operand(right, ty, pointer_bits)?;
            let bits = if ty.is_signed() {
                let left = left as i128;
                let right = right as i128;
                match operator {
                    BinaryOperator::Add => left.checked_add(right),
                    BinaryOperator::Subtract => left.checked_sub(right),
                    BinaryOperator::Multiply => left.checked_mul(right),
                    BinaryOperator::Divide | BinaryOperator::Remainder if right == 0 => {
                        return Err(ConstEvalError::DivisionByZero);
                    }
                    BinaryOperator::Divide => left.checked_div(right),
                    BinaryOperator::Remainder => {
                        if right == -1 {
                            let width = ty.bits(pointer_bits).ok_or(ConstEvalError::InvalidCast)?;
                            // The quotient overflows at this width even when the remainder is zero.
                            if left == i128::MIN >> (128 - width) {
                                return Err(ConstEvalError::Overflow);
                            }
                        }
                        left.checked_rem(right)
                    }
                    _ => return Err(ConstEvalError::InvalidCast),
                }
                .ok_or(ConstEvalError::Overflow)? as u128
            } else {
                evaluate_binary(operator, left, right)?
            };
            return Ok(StackValue {
                bits: ascribe_integer(bits, ty, pointer_bits)?,
                ty: StackType::Integer(ty),
            });
        }
        if matches!(left.ty, StackType::Boolean) || matches!(right.ty, StackType::Boolean) {
            return Err(ConstEvalError::InvalidCast);
        }
    }
    let bitwise = matches!(
        operator,
        BinaryOperator::BitAnd | BinaryOperator::BitOr | BinaryOperator::BitXor
    );
    let shift_bounds = if uses_checked_integer_arithmetic(operator) || bitwise {
        match (left.right_shift_bounds(), right.right_shift_bounds()) {
            (Some(left), Some(right)) => Some(left.merge(right)),
            (left, right) => left.or(right),
        }
    } else if operator == BinaryOperator::ShiftLeft {
        left.right_shift_bounds()
    } else {
        None
    };
    if let Some(bounds) = shift_bounds {
        let left_bits = left.bits_without_shift_check()?;
        let right_bits = if operator == BinaryOperator::ShiftLeft {
            right.bits_without_type()?
        } else {
            right.bits_without_shift_check()?
        };
        let bits = evaluate_binary(operator, left_bits, right_bits)?;
        if bitwise && let Some(ty) = operand_type {
            bounds.check(
                ty.bits(pointer_bits).ok_or(ConstEvalError::InvalidCast)?,
                ty.is_signed(),
            )?;
            return Ok(StackValue {
                bits: cast_integer(bits, ty, pointer_bits)?,
                ty: StackType::Integer(ty),
            });
        }
        return Ok(StackValue {
            bits,
            ty: StackType::UntypedRightShift(bounds),
        });
    }
    let bits = if comparison && let Some(ty) = operand_type.or(signed_default) {
        // Bias sign-extended signed values for the unsigned comparison evaluator.
        let bias = if ty.is_signed() { 1u128 << 127 } else { 0 };
        evaluate_binary(
            operator,
            integer_operand(left, ty, pointer_bits)? ^ bias,
            integer_operand(right, ty, pointer_bits)? ^ bias,
        )
    } else {
        evaluate_binary(
            operator,
            left.bits_without_type()?,
            right.bits_without_type()?,
        )
    }?;
    let boolean_bitwise = bitwise
        && matches!(
            (left.ty, right.ty),
            (StackType::Boolean, StackType::Boolean)
        );
    Ok(if comparison || boolean_bitwise {
        StackValue::from(bits != 0)
    } else {
        StackValue::from(bits)
    })
}

fn validate_branch(current: usize, target: usize, length: usize) -> Result<(), ExecutionError> {
    if target <= current || target > length {
        Err(ExecutionError::InvalidBranch)
    } else {
        Ok(())
    }
}

fn push<const MAX_STACK: usize>(
    stack: &mut [StackValue; MAX_STACK],
    length: &mut usize,
    value: impl Into<StackValue>,
) -> Result<(), ExecutionError> {
    let slot = stack
        .get_mut(*length)
        .ok_or(ExecutionError::StackOverflow)?;
    *slot = value.into();
    *length += 1;
    Ok(())
}

fn pop<const MAX_STACK: usize>(
    stack: &[StackValue; MAX_STACK],
    length: &mut usize,
) -> Result<u128, ExecutionError> {
    pop_typed(stack, length)?
        .bits_without_type()
        .map_err(ExecutionError::Arithmetic)
}

fn pop_boolean<const MAX_STACK: usize>(
    stack: &[StackValue; MAX_STACK],
    length: &mut usize,
) -> Result<bool, ExecutionError> {
    let value = pop_typed(stack, length)?;
    match value.ty {
        StackType::Boolean | StackType::Untyped => Ok(value.bits != 0),
        _ => Err(ExecutionError::BooleanOperandTypeMismatch),
    }
}

fn pop_typed<const MAX_STACK: usize>(
    stack: &[StackValue; MAX_STACK],
    length: &mut usize,
) -> Result<StackValue, ExecutionError> {
    *length = length
        .checked_sub(1)
        .ok_or(ExecutionError::StackUnderflow)?;
    Ok(stack[*length])
}

fn literal_integer_type(
    suffix: Option<&str>,
    expected_type: Option<IntegerType>,
) -> Option<IntegerType> {
    match suffix {
        Some(suffix) => IntegerType::from_name(suffix),
        None => expected_type,
    }
}

struct Lowerer<'tree, 'source, const MAX_NODES: usize, const MAX_INSTRUCTIONS: usize> {
    tree: &'tree ExpressionTree<'source, MAX_NODES>,
    pointer_bits: u8,
    program: IrProgram<'source, MAX_INSTRUCTIONS>,
}

impl<'source, const MAX_NODES: usize, const MAX_INSTRUCTIONS: usize>
    Lowerer<'_, 'source, MAX_NODES, MAX_INSTRUCTIONS>
{
    fn push(&mut self, instruction: Instruction<'source>, span: Span) -> Result<usize, IrError> {
        if self.program.instruction_count == MAX_INSTRUCTIONS {
            return Err(IrError {
                kind: IrErrorKind::TooManyInstructions,
                span,
            });
        }
        let index = self.program.instruction_count;
        self.program.instructions[index] = Some(instruction);
        self.program.instruction_count += 1;
        Ok(index)
    }

    fn patch(&mut self, index: usize, instruction: Instruction<'source>) {
        self.program.instructions[index] = Some(instruction);
    }

    fn lower(&mut self, id: ExprId, depth: usize) -> Result<(), IrError> {
        self.lower_with_expected_integer(id, depth, None, false)
    }

    fn lower_with_expected_integer(
        &mut self,
        id: ExprId,
        depth: usize,
        expected_type: Option<IntegerType>,
        type_literals: bool,
    ) -> Result<(), IrError> {
        let expression = self.tree.expression(id).ok_or(IrError {
            kind: IrErrorKind::MissingExpression,
            span: Span { start: 0, end: 0 },
        })?;
        if depth == MAX_LOWERING_DEPTH {
            return Err(IrError {
                kind: IrErrorKind::NestingLimitExceeded,
                span: expression.span,
            });
        }
        let literal_context = expected_type.filter(|_| type_literals);
        match expression.kind {
            ExprKind::Unit | ExprKind::DefaultValue => {
                self.push(Instruction::PushInteger(0), expression.span)?;
            }
            ExprKind::String(_) | ExprKind::ByteString(_) | ExprKind::CString(_) => {
                return Err(IrError {
                    kind: IrErrorKind::InvalidExpressionTree,
                    span: expression.span,
                });
            }
            ExprKind::Closure { .. } => {
                return Err(IrError {
                    kind: IrErrorKind::InvalidExpressionTree,
                    span: expression.span,
                });
            }
            ExprKind::ClosureParameter { .. } => {
                return Err(IrError {
                    kind: IrErrorKind::InvalidExpressionTree,
                    span: expression.span,
                });
            }
            ExprKind::IntegerAssociatedConstant {
                integer_type,
                constant,
            } => {
                let value = constant
                    .value(integer_type, self.pointer_bits)
                    .ok_or(IrError {
                        kind: IrErrorKind::InvalidExpressionTree,
                        span: expression.span,
                    })?;
                let ty = constant.result_type(integer_type);
                self.push(Instruction::PushTypedInteger(value, ty), expression.span)?;
            }
            ExprKind::TypeLayout { query } => {
                self.push(Instruction::LoadTypeLayout(query), query.operand_span)?;
            }
            ExprKind::DerivedEnumClone { .. }
            | ExprKind::Array { .. }
            | ExprKind::ArrayRepeat { .. }
            | ExprKind::Tuple { .. }
            | ExprKind::TupleField { .. } => {
                return Err(IrError {
                    kind: IrErrorKind::InvalidExpressionTree,
                    span: expression.span,
                });
            }
            ExprKind::RangeIndex { .. }
            | ExprKind::SliceLen { .. }
            | ExprKind::SliceIsEmpty { .. }
            | ExprKind::StrAsBytes { .. }
            | ExprKind::CStrToBytes { .. }
            | ExprKind::StrIsCharBoundary { .. }
            | ExprKind::ReferenceAsPointer { .. }
            | ExprKind::RawPointerIsNull { .. }
            | ExprKind::RawPointerIsAligned { .. }
            | ExprKind::RawPointerAddress { .. }
            | ExprKind::RawPointerMutability { .. }
            | ExprKind::RawPointerPointeeCast { .. }
            | ExprKind::RawPointerAsReference { .. }
            | ExprKind::RawPointerWithAddress { .. }
            | ExprKind::RawPointerWithMetadata { .. }
            | ExprKind::RawPointerWrite { .. }
            | ExprKind::RawPointerWriteBytes { .. }
            | ExprKind::RawPointerCopy { .. }
            | ExprKind::RawPointerSwap { .. }
            | ExprKind::RawPointerOffset { .. }
            | ExprKind::RawPointerDifference { .. }
            | ExprKind::RawPointerAlignOffset { .. }
            | ExprKind::RawPointerMask { .. }
            | ExprKind::RawPointerIsAlignedTo { .. }
            | ExprKind::RawPointerDrop { .. }
            | ExprKind::UnsignedIntegerPredicate { .. }
            | ExprKind::SignedIntegerPredicate { .. }
            | ExprKind::AsciiPredicate { .. }
            | ExprKind::WrappingArithmetic { .. }
            | ExprKind::SaturatingArithmetic { .. }
            | ExprKind::IntegerRotate { .. }
            | ExprKind::IntegerFunnelShift { .. }
            | ExprKind::IntegerSignCast { .. }
            | ExprKind::IntegerWidthCast { .. }
            | ExprKind::UncheckedIntegerOperation { .. }
            | ExprKind::CheckedIntegerOption { .. }
            | ExprKind::IntegerOptionUnwrapOr { .. }
            | ExprKind::IntegerOptionPredicate { .. }
            | ExprKind::IntegerOptionMapOr { .. }
            | ExprKind::IntegerOptionMapOrElse { .. }
            | ExprKind::IntegerOptionMapOrDefault { .. }
            | ExprKind::IntegerOptionMap { .. }
            | ExprKind::IntegerOptionAndThen { .. }
            | ExprKind::IntegerOptionOrElse { .. }
            | ExprKind::IntegerOptionOr { .. }
            | ExprKind::IntegerOptionXor { .. }
            | ExprKind::IntegerOptionAnd { .. }
            | ExprKind::IntegerOptionThenSome { .. }
            | ExprKind::IntegerOptionThen { .. }
            | ExprKind::IntegerOptionInspect { .. }
            | ExprKind::IntegerOptionFilter { .. }
            | ExprKind::IntegerClampMagnitude { .. }
            | ExprKind::IntegerEndianFrom { .. }
            | ExprKind::IntegerFromBytes { .. }
            | ExprKind::IntegerToBytes { .. }
            | ExprKind::IntegerWrappingShift { .. }
            | ExprKind::IntegerWrappingPower { .. }
            | ExprKind::IntegerBitTransform { .. }
            | ExprKind::IntegerUnsignedAbsolute { .. }
            | ExprKind::IntegerPairTransform { .. }
            | ExprKind::IntegerClamp { .. }
            | ExprKind::IntegerBitCount { .. }
            | ExprKind::IntegerLogarithm { .. } => {
                return Err(IrError {
                    kind: IrErrorKind::InvalidExpressionTree,
                    span: expression.span,
                });
            }
            ExprKind::Index { base, index } => {
                let index_expression = self.tree.expression(index).ok_or(IrError {
                    kind: IrErrorKind::MissingExpression,
                    span: expression.span,
                })?;
                let ExprKind::Integer(index_literal) = index_expression.kind else {
                    return Err(IrError {
                        kind: IrErrorKind::InvalidExpressionTree,
                        span: index_expression.span,
                    });
                };
                let index = usize::try_from(index_literal.value).map_err(|_| IrError {
                    kind: IrErrorKind::InvalidExpressionTree,
                    span: index_expression.span,
                })?;
                self.lower_array_element(base, index, depth + 1)?;
            }
            ExprKind::Integer(literal) => {
                let instruction = match literal_integer_type(literal.suffix, literal_context) {
                    Some(ty) => {
                        ascribe_integer(literal.value, ty, self.pointer_bits).map_err(|_| {
                            IrError {
                                kind: IrErrorKind::InvalidExpressionTree,
                                span: expression.span,
                            }
                        })?;
                        Instruction::PushTypedInteger(literal.value, ty)
                    }
                    None => Instruction::PushInteger(literal.value),
                };
                self.push(instruction, expression.span)?;
            }
            ExprKind::Bool(value) => {
                self.push(Instruction::PushBoolean(value), expression.span)?;
            }
            ExprKind::Char(value) => {
                let value = char::from_u32(value).ok_or(IrError {
                    kind: IrErrorKind::InvalidExpressionTree,
                    span: expression.span,
                })?;
                self.push(Instruction::PushCharacter(value), expression.span)?;
            }
            ExprKind::ByteChar(value) => {
                self.push(
                    Instruction::PushTypedInteger(u128::from(value), IntegerType::U8),
                    expression.span,
                )?;
            }
            ExprKind::Identifier(name) => {
                self.push(Instruction::LoadConstant(name), expression.span)?;
            }
            ExprKind::Call {
                callee,
                arguments,
                argument_count,
            } => {
                for argument in arguments[..argument_count].iter() {
                    self.lower(
                        argument.ok_or(IrError {
                            kind: IrErrorKind::MissingExpression,
                            span: expression.span,
                        })?,
                        depth + 1,
                    )?;
                }
                self.push(
                    Instruction::CallConstant(callee, argument_count),
                    expression.span,
                )?;
            }
            ExprKind::Cast { operand, target } => {
                let crate::CastType::Integer(target) = target else {
                    return Err(IrError {
                        kind: IrErrorKind::InvalidExpressionTree,
                        span: expression.span,
                    });
                };
                if matches!(
                    self.tree.expression(operand).map(|operand| operand.kind),
                    Some(ExprKind::Integer(_))
                        | Some(ExprKind::Unary {
                            operator: UnaryOperator::Negate,
                            ..
                        })
                ) {
                    self.lower_with_expected_integer(operand, depth + 1, Some(target), true)?;
                } else {
                    self.lower(operand, depth + 1)?;
                }
                self.push(
                    Instruction::Cast(target, self.pointer_bits),
                    expression.span,
                )?;
            }
            ExprKind::Ascribe { operand, target } => {
                self.lower(operand, depth + 1)?;
                match target {
                    crate::ScalarType::Integer(target) => {
                        self.push(
                            Instruction::AscribeInteger(target, self.pointer_bits),
                            expression.span,
                        )?;
                    }
                    crate::ScalarType::Bool => {
                        self.push(Instruction::NormalizeBool, expression.span)?;
                    }
                    crate::ScalarType::Never
                    | crate::ScalarType::Char
                    | crate::ScalarType::Unit
                    | crate::ScalarType::Array { .. }
                    | crate::ScalarType::Tuple { .. }
                    | crate::ScalarType::RawPointer { .. }
                    | crate::ScalarType::Reference { .. }
                    | crate::ScalarType::ArrayReference { .. }
                    | crate::ScalarType::SliceReference { .. }
                    | crate::ScalarType::StrReference { .. } => {}
                }
            }
            ExprKind::Unary { operator, operand } => {
                let operand_expression = self.tree.expression(operand).ok_or(IrError {
                    kind: IrErrorKind::MissingExpression,
                    span: expression.span,
                })?;
                if operator == UnaryOperator::Negate
                    && let ExprKind::Integer(literal) = operand_expression.kind
                    && let Some(target) = literal_integer_type(literal.suffix, literal_context)
                    && (literal.suffix.is_none() || target.is_signed())
                {
                    if depth + 1 == MAX_LOWERING_DEPTH {
                        return Err(IrError {
                            kind: IrErrorKind::NestingLimitExceeded,
                            span: operand_expression.span,
                        });
                    }
                    // A signed minimum has a magnitude one greater than its type's maximum.
                    self.push(
                        Instruction::PushInteger(literal.value),
                        operand_expression.span,
                    )?;
                    self.push(
                        Instruction::SignedLiteralNegate(target, self.pointer_bits),
                        expression.span,
                    )?;
                    return Ok(());
                }
                if operator == UnaryOperator::Not
                    && matches!(operand_expression.kind, ExprKind::Char(_))
                {
                    return Err(IrError {
                        kind: IrErrorKind::InvalidExpressionTree,
                        span: operand_expression.span,
                    });
                }
                self.lower(operand, depth + 1)?;
                let instruction = match (operator, operand_expression.kind) {
                    (UnaryOperator::Negate, ExprKind::Integer(literal))
                        if literal.suffix.is_none() =>
                    {
                        Instruction::NegateUnsuffixedLiteral
                    }
                    (UnaryOperator::Not, _)
                        if self.tree.is_boolean_expression(operand, depth + 1) =>
                    {
                        Instruction::BooleanNot
                    }
                    _ => Instruction::Unary(operator),
                };
                self.push(instruction, expression.span)?;
            }
            ExprKind::Binary {
                operator,
                left,
                right,
            } if matches!(
                operator,
                BinaryOperator::LogicalAnd | BinaryOperator::LogicalOr
            ) =>
            {
                self.lower(left, depth + 1)?;
                let branch = self.push(
                    if operator == BinaryOperator::LogicalAnd {
                        Instruction::BranchIfFalse(0)
                    } else {
                        Instruction::BranchIfTrue(0)
                    },
                    expression.span,
                )?;
                self.lower(right, depth + 1)?;
                self.push(Instruction::NormalizeBool, expression.span)?;
                let target = self.program.instruction_count;
                self.patch(
                    branch,
                    if operator == BinaryOperator::LogicalAnd {
                        Instruction::BranchIfFalse(target)
                    } else {
                        Instruction::BranchIfTrue(target)
                    },
                );
            }
            ExprKind::Binary {
                operator,
                left,
                right,
            } => {
                let operand_type =
                    expected_type.filter(|_| uses_checked_integer_arithmetic(operator));
                let left_type = if operator == BinaryOperator::ShiftRight {
                    expected_type
                } else {
                    operand_type
                };
                self.lower_with_expected_integer(left, depth + 1, left_type, true)?;
                self.lower_with_expected_integer(right, depth + 1, operand_type, true)?;
                self.push(Instruction::Binary(operator), expression.span)?;
            }
            ExprKind::If {
                condition,
                then_branch,
                else_branch,
            }
            | ExprKind::LoopBreakIf {
                condition,
                then_branch,
                else_branch,
            } => {
                self.lower(condition, depth + 1)?;
                let false_branch = self.push(Instruction::JumpIfFalse(0), expression.span)?;
                self.lower_with_expected_integer(
                    then_branch,
                    depth + 1,
                    expected_type,
                    type_literals,
                )?;
                let end_branch = self.push(Instruction::Jump(0), expression.span)?;
                let else_target = self.program.instruction_count;
                self.patch(false_branch, Instruction::JumpIfFalse(else_target));
                self.lower_with_expected_integer(
                    else_branch,
                    depth + 1,
                    expected_type,
                    type_literals,
                )?;
                let end_target = self.program.instruction_count;
                self.patch(end_branch, Instruction::Jump(end_target));
            }
            ExprKind::Return { operand }
            | ExprKind::LoopBreak { operand }
            | ExprKind::InlineConst { operand }
            | ExprKind::UnsafeBlock { operand } => {
                self.lower_with_expected_integer(operand, depth + 1, expected_type, type_literals)?;
            }
            ExprKind::Sequence { first, then } => {
                self.lower(first, depth + 1)?;
                self.push(Instruction::Pop, expression.span)?;
                self.lower_with_expected_integer(then, depth + 1, expected_type, type_literals)?;
            }
        }
        Ok(())
    }

    fn lower_array_element(
        &mut self,
        id: ExprId,
        index: usize,
        depth: usize,
    ) -> Result<(), IrError> {
        let expression = self.tree.expression(id).ok_or(IrError {
            kind: IrErrorKind::MissingExpression,
            span: Span { start: 0, end: 0 },
        })?;
        if depth == MAX_LOWERING_DEPTH {
            return Err(IrError {
                kind: IrErrorKind::NestingLimitExceeded,
                span: expression.span,
            });
        }
        match expression.kind {
            ExprKind::DefaultValue => {
                self.push(Instruction::PushInteger(0), expression.span)?;
            }
            ExprKind::Array {
                elements,
                element_count,
            } => {
                if index >= element_count {
                    return Err(IrError {
                        kind: IrErrorKind::InvalidExpressionTree,
                        span: expression.span,
                    });
                }
                for (element_index, element) in elements[..element_count].iter().enumerate() {
                    let element = element.ok_or(IrError {
                        kind: IrErrorKind::InvalidExpressionTree,
                        span: expression.span,
                    })?;
                    self.lower(element, depth + 1)?;
                    if element_index != index {
                        self.push(Instruction::Pop, expression.span)?;
                    }
                }
            }
            ExprKind::ArrayRepeat { element, count } => {
                if index >= count {
                    return Err(IrError {
                        kind: IrErrorKind::InvalidExpressionTree,
                        span: expression.span,
                    });
                }
                self.lower(element, depth + 1)?;
            }
            ExprKind::IntegerToBytes { base, order } => {
                let integer_type = match self.tree.expression(base).map(|base| base.kind) {
                    Some(ExprKind::Integer(literal)) => {
                        literal.suffix.and_then(crate::IntegerType::from_name)
                    }
                    Some(ExprKind::Cast {
                        target: crate::expression::CastType::Integer(integer_type),
                        ..
                    })
                    | Some(ExprKind::Ascribe {
                        target: crate::expression::ScalarType::Integer(integer_type),
                        ..
                    }) => Some(integer_type),
                    Some(ExprKind::Unary { operand, .. }) => {
                        match self.tree.expression(operand).map(|operand| operand.kind) {
                            Some(ExprKind::Integer(literal)) => {
                                literal.suffix.and_then(crate::IntegerType::from_name)
                            }
                            _ => None,
                        }
                    }
                    _ => None,
                }
                .ok_or(IrError {
                    kind: IrErrorKind::InvalidExpressionTree,
                    span: expression.span,
                })?;
                let bits = integer_type.bits(self.pointer_bits).ok_or(IrError {
                    kind: IrErrorKind::InvalidExpressionTree,
                    span: expression.span,
                })?;
                let count = usize::from(bits / 8);
                if index >= count {
                    return Err(IrError {
                        kind: IrErrorKind::InvalidExpressionTree,
                        span: expression.span,
                    });
                }
                self.lower(base, depth + 1)?;
                let byte_index = if order == crate::expression::IntegerByteOrder::Big {
                    count - index - 1
                } else {
                    index
                };
                if byte_index != 0 {
                    self.push(
                        Instruction::PushInteger((byte_index * 8) as u128),
                        expression.span,
                    )?;
                    self.push(
                        Instruction::Binary(BinaryOperator::ShiftRight),
                        expression.span,
                    )?;
                }
                self.push(Instruction::PushInteger(0xff), expression.span)?;
                self.push(Instruction::Binary(BinaryOperator::BitAnd), expression.span)?;
            }
            ExprKind::If {
                condition,
                then_branch,
                else_branch,
            }
            | ExprKind::LoopBreakIf {
                condition,
                then_branch,
                else_branch,
            } => {
                self.lower(condition, depth + 1)?;
                let false_branch = self.push(Instruction::JumpIfFalse(0), expression.span)?;
                self.lower_array_element(then_branch, index, depth + 1)?;
                let end_branch = self.push(Instruction::Jump(0), expression.span)?;
                let else_start = self.program.instruction_count;
                self.patch(false_branch, Instruction::JumpIfFalse(else_start));
                self.lower_array_element(else_branch, index, depth + 1)?;
                let end = self.program.instruction_count;
                self.patch(end_branch, Instruction::Jump(end));
            }
            ExprKind::InlineConst { operand }
            | ExprKind::LoopBreak { operand }
            | ExprKind::Return { operand } => {
                self.lower_array_element(operand, index, depth + 1)?;
            }
            ExprKind::Sequence { first, then } => {
                self.lower(first, depth + 1)?;
                self.push(Instruction::Pop, expression.span)?;
                self.lower_array_element(then, index, depth + 1)?;
            }
            _ => {
                return Err(IrError {
                    kind: IrErrorKind::InvalidExpressionTree,
                    span: expression.span,
                });
            }
        }
        Ok(())
    }
}

pub fn lower_expression<'source, const MAX_INSTRUCTIONS: usize, const MAX_NODES: usize>(
    tree: &ExpressionTree<'source, MAX_NODES>,
) -> Result<IrProgram<'source, MAX_INSTRUCTIONS>, IrError> {
    lower_expression_with_pointer_bits(tree, 64)
}

pub fn lower_expression_with_pointer_bits<
    'source,
    const MAX_INSTRUCTIONS: usize,
    const MAX_NODES: usize,
>(
    tree: &ExpressionTree<'source, MAX_NODES>,
    pointer_bits: u8,
) -> Result<IrProgram<'source, MAX_INSTRUCTIONS>, IrError> {
    lower_expression_with_expected_integer(tree, pointer_bits, None)
}

pub(crate) fn lower_expression_with_expected_integer<
    'source,
    const MAX_INSTRUCTIONS: usize,
    const MAX_NODES: usize,
>(
    tree: &ExpressionTree<'source, MAX_NODES>,
    pointer_bits: u8,
    expected_type: Option<IntegerType>,
) -> Result<IrProgram<'source, MAX_INSTRUCTIONS>, IrError> {
    let mut lowerer = Lowerer {
        tree,
        pointer_bits,
        program: IrProgram {
            instructions: [None; MAX_INSTRUCTIONS],
            instruction_count: 0,
            pointer_bits,
        },
    };
    lowerer.lower_with_expected_integer(tree.root(), 0, expected_type, false)?;
    Ok(lowerer.program)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ExpressionParser, NoConstants};

    fn execute(source: &str) -> Result<u128, ExecutionError> {
        let tree = ExpressionParser::<64>::new(source).parse().unwrap();
        let program = lower_expression::<96, 64>(&tree).unwrap();
        program.execute::<_, 32>(&NoConstants)
    }

    #[test]
    fn lowered_ir_matches_ast_evaluation() {
        for source in [
            "2 + 3 * 4",
            "(2 + 3) * 4",
            "8 >> 2 + 1",
            "7 & 3 == 3",
            "1 < 2 && 3 < 4",
            "0 || 9",
        ] {
            let tree = ExpressionParser::<64>::new(source).parse().unwrap();
            let expected = tree.evaluate(&NoConstants).unwrap();
            let program = lower_expression::<96, 64>(&tree).unwrap();
            assert_eq!(program.execute::<_, 32>(&NoConstants), Ok(expected));
        }
    }

    #[test]
    fn branches_preserve_short_circuit_behavior() {
        assert_eq!(execute("0 && UNKNOWN"), Ok(0));
        assert_eq!(execute("1 || UNKNOWN"), Ok(1));
        assert_eq!(
            execute("1 && UNKNOWN"),
            Err(ExecutionError::UnknownConstant)
        );
        assert_eq!(execute("false && UNKNOWN"), Ok(0));
        assert_eq!(execute("true || UNKNOWN"), Ok(1));
    }

    #[test]
    fn boolean_bitwise_ops_evaluate_both_operands() {
        assert_eq!(
            execute("false & UNKNOWN"),
            Err(ExecutionError::UnknownConstant)
        );
        assert_eq!(
            execute("true | UNKNOWN"),
            Err(ExecutionError::UnknownConstant)
        );
        assert_eq!(
            execute("false ^ UNKNOWN"),
            Err(ExecutionError::UnknownConstant)
        );
    }

    #[test]
    fn branches_preserve_lazy_if_expression_behavior() {
        assert_eq!(execute("if true { 42 } else { UNKNOWN }"), Ok(42));
        assert_eq!(execute("if false { UNKNOWN } else { 7 }"), Ok(7));
        assert_eq!(execute("if 3 > 2 { 8 } else { 9 }"), Ok(8));
    }

    #[test]
    fn array_indexes_evaluate_selected_arm_elements_in_source_order() {
        assert_eq!(
            execute("[1 / 0, 42][1]"),
            Err(ExecutionError::Arithmetic(ConstEvalError::DivisionByZero))
        );
        assert_eq!(
            execute("(if true { [13, 42] } else { [1 / 0, 0] })[1]"),
            Ok(42)
        );
    }

    #[test]
    fn sequence_instruction_discards_only_completed_statement_values() {
        assert_eq!(execute("const { 20 + 22; 7 }"), Ok(7));
        assert_eq!(
            execute("const { 1 / 0; 7 }"),
            Err(ExecutionError::Arithmetic(ConstEvalError::DivisionByZero))
        );
        let tree = ExpressionParser::<16>::new("const { 1; 2 }")
            .parse()
            .unwrap();
        let program = lower_expression::<16, 16>(&tree).unwrap();
        assert!(
            program
                .instructions()
                .iter()
                .any(|instruction| matches!(instruction, Some(Instruction::Pop)))
        );
    }

    #[test]
    fn constant_call_instruction_preserves_argument_order() {
        struct Resolver;
        impl ConstantResolver for Resolver {
            fn resolve(&self, _: &str) -> Option<u128> {
                None
            }

            fn resolve_call(&self, name: &str, arguments: &[u128]) -> Option<u128> {
                (name == "combine" && arguments == [4, 2]).then_some(42)
            }
        }
        let tree = ExpressionParser::<16>::new("const { combine(4, 2) }")
            .parse()
            .unwrap();
        let program = lower_expression::<16, 16>(&tree).unwrap();
        assert_eq!(program.execute::<_, 8>(&Resolver), Ok(42));
        assert!(matches!(
            program.instructions()[2],
            Some(Instruction::CallConstant("combine", 2))
        ));
    }

    #[test]
    fn comparisons_use_signed_constant_types_and_target_pointer_width() {
        struct Resolver;
        impl ConstantResolver for Resolver {
            fn resolve(&self, name: &str) -> Option<u128> {
                (name == "OFFSET").then_some(u128::from(u32::MAX))
            }

            fn resolve_type(&self, name: &str) -> Option<IntegerType> {
                (name == "OFFSET").then_some(IntegerType::Isize)
            }
        }

        for source in [
            "OFFSET < 0isize",
            "OFFSET == -1isize",
            "-1isize < 0isize",
            "i64::MIN < 0i64",
        ] {
            let tree = ExpressionParser::<16>::new(source).parse().unwrap();
            let program = lower_expression_with_pointer_bits::<32, 16>(&tree, 32).unwrap();
            assert_eq!(program.execute::<_, 16>(&Resolver), Ok(1), "{source}");
        }
        let tree = ExpressionParser::<16>::new("OFFSET > 0isize")
            .parse()
            .unwrap();
        let program = lower_expression_with_pointer_bits::<32, 16>(&tree, 64).unwrap();
        assert_eq!(program.execute::<_, 16>(&Resolver), Ok(1));
        assert_eq!(execute("0xffu8 > 0u8"), Ok(1));
    }

    #[test]
    fn unsigned_comparisons_check_inferred_operand_ranges() {
        for (source, expected) in [
            ("0u8 < 255", 1),
            ("255 > 0u8", 1),
            ("255 == u8::MAX", 1),
            ("0u8 == 0", 1),
            ("u16::MAX > u16::MAX", 0),
            ("1u128 < u128::MAX", 1),
            ("u128::MAX > 1", 1),
            ("i8::MIN < -1", 1),
        ] {
            assert_eq!(execute(source), Ok(expected), "{source}");
        }

        for (source, error) in [
            ("0u8 < 256", ConstEvalError::Overflow),
            ("256 > 0u8", ConstEvalError::Overflow),
            ("0u8 == 256", ConstEvalError::Overflow),
            ("256 == 0u8", ConstEvalError::Overflow),
            ("1u8 == 1u16", ConstEvalError::InvalidCast),
            ("-0 == 0u8", ConstEvalError::InvalidCast),
        ] {
            assert_eq!(
                execute(source),
                Err(ExecutionError::Arithmetic(error)),
                "{source}"
            );
        }

        let tree = ExpressionParser::<16>::new("0usize < 4294967296")
            .parse()
            .unwrap();
        let narrow = lower_expression_with_pointer_bits::<32, 16>(&tree, 32).unwrap();
        let wide = lower_expression_with_pointer_bits::<32, 16>(&tree, 64).unwrap();
        assert_eq!(
            narrow.execute::<_, 16>(&NoConstants),
            Err(ExecutionError::Arithmetic(ConstEvalError::Overflow))
        );
        assert_eq!(wide.execute::<_, 16>(&NoConstants), Ok(1));
    }

    #[test]
    fn untyped_comparisons_with_negative_literals_default_to_i32() {
        for (source, expected) in [
            ("-2 < -1", 1),
            ("-2 < 1", 1),
            ("-2147483648 < 0", 1),
            ("2147483647 > -1", 1),
            ("-0 >= 0", 1),
            ("-1 >= 0", 0),
            ("-2147483649i64 < -1", 1),
        ] {
            assert_eq!(execute(source), Ok(expected), "{source}");
        }

        for (source, error) in [
            ("-2147483649 < 0", ConstEvalError::Overflow),
            ("2147483648 > -1", ConstEvalError::Overflow),
            ("-1 < true", ConstEvalError::InvalidCast),
            ("-0 == 0u16", ConstEvalError::InvalidCast),
        ] {
            assert_eq!(
                execute(source),
                Err(ExecutionError::Arithmetic(error)),
                "{source}"
            );
        }
    }

    #[test]
    fn integer_casts_use_source_signedness_and_pointer_width() {
        for (source, expected) in [
            ("i8::MIN as i16", -128i128 as u128),
            ("i8::MIN as u16", 65_408),
            ("i8::MIN as u8", 128),
            ("u8::MAX as i16", 255),
            ("(-6i8) as i32", -6i128 as u128),
            ("true as u8", 1),
        ] {
            assert_eq!(execute(source), Ok(expected), "{source}");
        }

        let tree = ExpressionParser::<16>::new("isize::MIN as i128")
            .parse()
            .unwrap();
        for (pointer_bits, expected) in [(32, i32::MIN as i128), (64, i64::MIN as i128)] {
            let program =
                lower_expression_with_pointer_bits::<32, 16>(&tree, pointer_bits).unwrap();
            assert_eq!(program.execute::<_, 16>(&NoConstants), Ok(expected as u128));
        }
    }

    #[test]
    fn direct_unsuffixed_cast_literals_use_the_target_type() {
        for (source, expected) in [
            ("(-128) as i8", -128i128 as u128),
            ("(-2147483649) as i64", -2147483649i128 as u128),
            ("255 as u8", 255),
            ("256u16 as u8", 0),
            ("(-129i16) as i8", 127),
            ("(-7i8) as u8", 249),
        ] {
            assert_eq!(execute(source), Ok(expected), "{source}");
        }
    }

    #[test]
    fn direct_cast_literals_reject_invalid_inferred_values() {
        for (source, expected) in [
            ("(-129) as i8", ConstEvalError::Overflow),
            ("(-7) as u8", ConstEvalError::InvalidCast),
            ("(-0) as u8", ConstEvalError::InvalidCast),
        ] {
            assert_eq!(execute(source), Err(ExecutionError::Arithmetic(expected)));
        }

        let tree = ExpressionParser::<16>::new("256 as u8").parse().unwrap();
        let Err(error) = lower_expression::<32, 16>(&tree) else {
            panic!("out-of-range cast literal accepted");
        };
        assert_eq!(error.kind, IrErrorKind::InvalidExpressionTree);
        assert_eq!(error.span, Span { start: 0, end: 3 });
    }

    #[test]
    fn constant_inversion_preserves_the_operand_width() {
        struct Resolver;
        impl ConstantResolver for Resolver {
            fn resolve(&self, name: &str) -> Option<u128> {
                (name == "MASK").then_some(15)
            }

            fn resolve_type(&self, name: &str) -> Option<IntegerType> {
                (name == "MASK").then_some(IntegerType::U8)
            }
        }

        for (source, expected) in [
            ("(!0u8) as u16", 255),
            ("(!MASK) as u16", 240),
            ("(!(15 as u8)) as u16", 240),
            ("(!b'\\0') as u16", 255),
            ("(!127i8) as i16", -128i128 as u128),
            ("!false", 1),
        ] {
            let tree = ExpressionParser::<16>::new(source).parse().unwrap();
            let program = lower_expression::<32, 16>(&tree).unwrap();
            assert_eq!(tree.evaluate(&Resolver), Ok(expected), "{source}");
            assert_eq!(
                program.execute::<_, 16>(&Resolver),
                Ok(expected),
                "{source}"
            );
        }
        assert_eq!(execute("!u16::MAX"), Ok(0));
        assert_eq!(execute("(!u8::BITS) as u64"), Ok(4_294_967_287));

        let pointer = ExpressionParser::<16>::new("(!0usize) as u128")
            .parse()
            .unwrap();
        for (bits, expected) in [(32, u128::from(u32::MAX)), (64, u128::from(u64::MAX))] {
            let program = lower_expression_with_pointer_bits::<32, 16>(&pointer, bits).unwrap();
            assert_eq!(program.execute::<_, 16>(&NoConstants), Ok(expected));
        }

        for (source, expected) in [
            ("!256u8", ConstEvalError::Overflow),
            ("!'x'", ConstEvalError::InvalidExpressionTree),
        ] {
            let tree = ExpressionParser::<16>::new(source).parse().unwrap();
            assert_eq!(tree.evaluate(&NoConstants), Err(expected), "{source}");
            let error = lower_expression::<32, 16>(&tree).unwrap_err();
            assert_eq!(error.kind, IrErrorKind::InvalidExpressionTree, "{source}");
        }
    }

    #[test]
    fn constant_negation_retains_resolved_boolean_types() {
        struct Resolver(bool);
        impl ConstantResolver for Resolver {
            fn resolve(&self, name: &str) -> Option<u128> {
                self.resolves_bool(name).then_some(u128::from(self.0))
            }

            fn resolves_bool(&self, name: &str) -> bool {
                name == "READY"
            }

            fn resolve_call(&self, name: &str, arguments: &[u128]) -> Option<u128> {
                self.call_resolves_bool(name, arguments.len())
                    .then_some(u128::from(self.0))
            }

            fn call_resolves_bool(&self, name: &str, argument_count: usize) -> bool {
                name == "ready" && argument_count == 0
            }
        }

        for value in [false, true] {
            for (source, expected) in [
                ("!READY", !value),
                ("!!READY", value),
                ("(!ready()) as u8", !value),
                ("!(if true { READY } else { false })", !value),
                ("!(if false { READY } else { true })", false),
                ("!(READY | false)", !value),
            ] {
                let tree = ExpressionParser::<32>::new(source).parse().unwrap();
                let program = lower_expression::<32, 32>(&tree).unwrap();
                let resolver = Resolver(value);
                let expected = u128::from(expected);
                assert_eq!(tree.evaluate(&resolver), Ok(expected), "{source}");
                assert_eq!(
                    program.execute::<_, 16>(&resolver),
                    Ok(expected),
                    "{source}"
                );
            }
        }
    }

    #[test]
    fn constant_right_shift_uses_the_left_integer_type() {
        for (source, expected) in [
            ("-8 >> 2", Ok(-2i128 as u128)),
            ("-8i32 >> 2", Ok(-2i128 as u128)),
            ("-128i8 >> 7u16", Ok(-1i128 as u128)),
            ("i128::MIN >> 127u16", Ok(-1i128 as u128)),
            ("-8i32 >> -0", Ok(-8i128 as u128)),
            ("u8::MAX >> 7u128", Ok(1)),
            ("(-8i8 >> 2) + 1", Ok(-1i128 as u128)),
            ("1i8 >> 8", Err(ConstEvalError::InvalidShift)),
            ("-8i8 >> -1", Err(ConstEvalError::InvalidShift)),
            ("-8i8 >> -1i8", Err(ConstEvalError::InvalidShift)),
            ("-8 >> 32", Err(ConstEvalError::InvalidShift)),
            ("1u8 >> 4294967296u128", Err(ConstEvalError::InvalidShift)),
            ("1i8 >> true", Err(ConstEvalError::InvalidCast)),
        ] {
            assert_eq!(
                execute(source),
                expected.map_err(ExecutionError::Arithmetic),
                "{source}"
            );
        }

        let tree = ExpressionParser::<16>::new("1isize >> 32").parse().unwrap();
        let narrow = lower_expression_with_pointer_bits::<32, 16>(&tree, 32).unwrap();
        let wide = lower_expression_with_pointer_bits::<32, 16>(&tree, 64).unwrap();
        assert_eq!(
            narrow.execute::<_, 16>(&NoConstants),
            Err(ExecutionError::Arithmetic(ConstEvalError::InvalidShift))
        );
        assert_eq!(wide.execute::<_, 16>(&NoConstants), Ok(0));

        for (source, expected) in [
            ("-8 >> 2u16", Ok(-2i128 as u128)),
            ("1 >> 8", Err(ConstEvalError::InvalidShift)),
        ] {
            let tree = ExpressionParser::<16>::new(source).parse().unwrap();
            let program =
                lower_expression_with_expected_integer::<32, 16>(&tree, 64, Some(IntegerType::I8))
                    .unwrap();
            assert_eq!(
                program.execute::<_, 16>(&NoConstants),
                expected.map_err(ExecutionError::Arithmetic),
                "{source}"
            );
        }
    }

    #[test]
    fn positive_right_shift_checks_bounds_after_integer_inference() {
        for (source, expected) in [
            ("1 >> 31", Ok(0)),
            ("4294967296 >> 32 == 1u64", Ok(1)),
            ("1u64 == 4294967296 >> 32", Ok(1)),
            ("((4294967296 >> 32) + 1) == 2u64", Ok(1)),
            ("(if true { 4294967296 >> 32 } else { 0 }) == 1u64", Ok(1)),
            ("(4294967296 >> 31) >> 1 == 1u64", Ok(1)),
            ("((1 >> 32) << 2) == 0u64", Ok(1)),
            ("(!(1 >> 32) & 255u64) == 255u64", Ok(1)),
            ("1 >> 32", Err(ConstEvalError::InvalidShift)),
            ("1 >> 32u64", Err(ConstEvalError::InvalidShift)),
            ("2147483648 >> 31", Err(ConstEvalError::Overflow)),
            ("1 >> 8 == 0u8", Err(ConstEvalError::InvalidShift)),
            ("256 >> 7 == 2u8", Err(ConstEvalError::Overflow)),
            ("(1 >> 32) as u64", Err(ConstEvalError::InvalidShift)),
            ("(1 >> 32) + 1 == 1", Err(ConstEvalError::InvalidShift)),
            (
                "((1 >> 8) + (256 >> 7)) == 2u8",
                Err(ConstEvalError::InvalidShift),
            ),
            ("((1 >> 8) >> 1) == 0u8", Err(ConstEvalError::InvalidShift)),
        ] {
            let tree = ExpressionParser::<32>::new(source).parse().unwrap();
            for pointer_bits in [32, 64] {
                let program =
                    lower_expression_with_pointer_bits::<64, 32>(&tree, pointer_bits).unwrap();
                assert_eq!(
                    program.execute::<_, 16>(&NoConstants),
                    expected.map_err(ExecutionError::Arithmetic),
                    "{source} on {pointer_bits}-bit target"
                );
            }
        }
    }

    #[test]
    fn positive_right_shift_uses_resolved_integer_declarations() {
        struct Resolver;

        impl ConstantResolver for Resolver {
            fn resolve(&self, name: &str) -> Option<u128> {
                (name == "EXPECTED").then_some(1)
            }

            fn resolve_type(&self, name: &str) -> Option<IntegerType> {
                (name == "EXPECTED").then_some(IntegerType::U64)
            }

            fn resolve_call(&self, name: &str, arguments: &[u128]) -> Option<u128> {
                match (name, arguments) {
                    ("expected", []) => Some(1),
                    ("identity", [value]) => Some(*value),
                    _ => None,
                }
            }

            fn resolve_call_type(&self, name: &str, argument_count: usize) -> Option<IntegerType> {
                matches!((name, argument_count), ("expected", 0) | ("identity", 1))
                    .then_some(IntegerType::U64)
            }

            fn resolve_call_parameter_type(
                &self,
                name: &str,
                argument_count: usize,
                parameter_index: usize,
            ) -> Option<IntegerType> {
                (name == "identity" && argument_count == 1 && parameter_index == 0)
                    .then_some(IntegerType::U64)
            }
        }

        for source in [
            "4294967296 >> 32 == EXPECTED",
            "expected() == 4294967296 >> 32",
            "identity(4294967296 >> 32)",
        ] {
            let tree = ExpressionParser::<32>::new(source).parse().unwrap();
            let program = lower_expression::<64, 32>(&tree).unwrap();
            assert_eq!(program.execute::<_, 16>(&Resolver), Ok(1), "{source}");
        }
    }

    #[test]
    fn typed_division_preserves_signedness_and_checks_operand_width() {
        for (source, expected) in [
            ("-7i8 / 3", -2i128 as u128),
            ("7 / -3i16", -2i128 as u128),
            ("-7i32 / -3", 2),
            ("i8::MIN / 1", -128i128 as u128),
            ("i128::MIN / 1", i128::MIN as u128),
            ("255u8 / 5", 51),
        ] {
            assert_eq!(execute(source), Ok(expected), "{source}");
        }

        for (source, error) in [
            ("i8::MIN / -1", ConstEvalError::Overflow),
            ("i128::MIN / -1", ConstEvalError::Overflow),
            ("-7i8 / 0", ConstEvalError::DivisionByZero),
            ("7u8 / 0", ConstEvalError::DivisionByZero),
            ("7u8 / 256", ConstEvalError::Overflow),
            ("7i8 / 3i16", ConstEvalError::InvalidCast),
        ] {
            assert_eq!(
                execute(source),
                Err(ExecutionError::Arithmetic(error)),
                "{source}"
            );
        }

        let tree = ExpressionParser::<16>::new("(-2147483648isize) / -1")
            .parse()
            .unwrap();
        let narrow = lower_expression_with_pointer_bits::<32, 16>(&tree, 32).unwrap();
        let wide = lower_expression_with_pointer_bits::<32, 16>(&tree, 64).unwrap();
        assert_eq!(
            narrow.execute::<_, 16>(&NoConstants),
            Err(ExecutionError::Arithmetic(ConstEvalError::Overflow))
        );
        assert_eq!(wide.execute::<_, 16>(&NoConstants), Ok(2147483648));
    }

    #[test]
    fn typed_remainder_uses_the_dividend_sign_and_checks_operand_width() {
        for (source, expected) in [
            ("-7i8 % 3", -1i128 as u128),
            ("7 % -3i16", 1),
            ("-7i32 % -3", -1i128 as u128),
            ("i8::MIN % 3", -2i128 as u128),
            ("i128::MIN % 3", -2i128 as u128),
            ("-6i8 % 3", 0),
            ("255u8 % 8", 7),
        ] {
            assert_eq!(execute(source), Ok(expected), "{source}");
        }

        for (source, error) in [
            ("i8::MIN % -1", ConstEvalError::Overflow),
            ("i128::MIN % -1", ConstEvalError::Overflow),
            ("-7i8 % 0", ConstEvalError::DivisionByZero),
            ("7u8 % 0", ConstEvalError::DivisionByZero),
            ("7u8 % 256", ConstEvalError::Overflow),
            ("7i8 % -129", ConstEvalError::Overflow),
            ("7i8 % 3i16", ConstEvalError::InvalidCast),
        ] {
            assert_eq!(
                execute(source),
                Err(ExecutionError::Arithmetic(error)),
                "{source}"
            );
        }

        let tree = ExpressionParser::<16>::new("(-2147483648isize) % -1")
            .parse()
            .unwrap();
        let narrow = lower_expression_with_pointer_bits::<32, 16>(&tree, 32).unwrap();
        let wide = lower_expression_with_pointer_bits::<32, 16>(&tree, 64).unwrap();
        assert_eq!(
            narrow.execute::<_, 16>(&NoConstants),
            Err(ExecutionError::Arithmetic(ConstEvalError::Overflow))
        );
        assert_eq!(wide.execute::<_, 16>(&NoConstants), Ok(0));
    }

    #[test]
    fn division_with_untyped_negative_literals_defaults_to_fixed_i32() {
        for (source, expected) in [
            ("-7 / 3", Ok(-2i128 as u128)),
            ("7 / -3", Ok(-2i128 as u128)),
            ("-7 / -3", Ok(2)),
            ("-1 / 3", Ok(0)),
            ("-0 / 3", Ok(0)),
            ("-2147483648 / 1", Ok(i32::MIN as i128 as u128)),
            ("2147483647 / -1", Ok(-2147483647i128 as u128)),
            ("(-25 / 3) / 2", Ok(-4i128 as u128)),
            ("-2147483649i64 / -1", Ok(2147483649)),
            ("65536 / 8 == 8192u32", Ok(1)),
            ("-2147483648 / -1", Err(ConstEvalError::Overflow)),
            ("-2147483649 / 3", Err(ConstEvalError::Overflow)),
            ("2147483648 / -2", Err(ConstEvalError::Overflow)),
            ("-7 / 0", Err(ConstEvalError::DivisionByZero)),
            ("7 / -0", Err(ConstEvalError::DivisionByZero)),
            ("0u8 / -0", Err(ConstEvalError::InvalidCast)),
        ] {
            let tree = ExpressionParser::<32>::new(source).parse().unwrap();
            for pointer_bits in [32, 64] {
                let program =
                    lower_expression_with_pointer_bits::<64, 32>(&tree, pointer_bits).unwrap();
                assert_eq!(
                    program.execute::<_, 16>(&NoConstants),
                    expected.map_err(ExecutionError::Arithmetic),
                    "{source} on {pointer_bits}-bit target"
                );
            }
        }
    }

    #[test]
    fn remainder_with_untyped_negative_literals_defaults_to_fixed_i32() {
        for (source, expected) in [
            ("-7 % 3", Ok(-1i128 as u128)),
            ("7 % -3", Ok(1)),
            ("-7 % -3", Ok(-1i128 as u128)),
            ("-6 % 3", Ok(0)),
            ("-0 % 3", Ok(0)),
            ("-2147483648 % 3", Ok(-2i128 as u128)),
            ("2147483647 % -2", Ok(1)),
            ("(-7 % 3) % 2", Ok(-1i128 as u128)),
            ("-2147483649i64 % -3", Ok(0)),
            ("65536 % 7 == 2u32", Ok(1)),
            ("-2147483648 % -1", Err(ConstEvalError::Overflow)),
            ("-2147483649 % 3", Err(ConstEvalError::Overflow)),
            ("2147483648 % -2", Err(ConstEvalError::Overflow)),
            ("-7 % 0", Err(ConstEvalError::DivisionByZero)),
            ("7 % -0", Err(ConstEvalError::DivisionByZero)),
            ("0u8 % -0", Err(ConstEvalError::InvalidCast)),
        ] {
            let tree = ExpressionParser::<32>::new(source).parse().unwrap();
            for pointer_bits in [32, 64] {
                let program =
                    lower_expression_with_pointer_bits::<64, 32>(&tree, pointer_bits).unwrap();
                assert_eq!(
                    program.execute::<_, 16>(&NoConstants),
                    expected.map_err(ExecutionError::Arithmetic),
                    "{source} on {pointer_bits}-bit target"
                );
            }
        }
    }

    #[test]
    fn declared_integer_types_reach_nested_checked_arithmetic() {
        for (source, ty, expected) in [
            ("(-6 + -4) * -2 + 22", IntegerType::I32, Ok(42)),
            ("-7 / 3", IntegerType::I8, Ok(-2i128 as u128)),
            ("-7 % 3", IntegerType::I8, Ok(-1i128 as u128)),
            ("(-128 + 4) - 4", IntegerType::I8, Ok((-128i128) as u128)),
            (
                "if 300u16 == 300 { -32760 + -8 } else { 0 }",
                IntegerType::I16,
                Ok((-32768i128) as u128),
            ),
            ("((255 + 1) - 1) as u8", IntegerType::U8, Ok(255)),
            (
                "(255 + 1) - 1",
                IntegerType::U8,
                Err(ExecutionError::Arithmetic(ConstEvalError::Overflow)),
            ),
            (
                "(126 + 2) - 1",
                IntegerType::I8,
                Err(ExecutionError::Arithmetic(ConstEvalError::Overflow)),
            ),
            (
                "(16 * 16) - 1",
                IntegerType::U8,
                Err(ExecutionError::Arithmetic(ConstEvalError::Overflow)),
            ),
        ] {
            let tree = ExpressionParser::<32>::new(source).parse().unwrap();
            let program =
                lower_expression_with_expected_integer::<64, 32>(&tree, 64, Some(ty)).unwrap();
            assert_eq!(program.execute::<_, 16>(&NoConstants), expected, "{source}");
        }

        let tree = ExpressionParser::<16>::new("(2147483647 + 1) - 1")
            .parse()
            .unwrap();
        let ty = Some(IntegerType::Isize);
        let narrow = lower_expression_with_expected_integer::<32, 16>(&tree, 32, ty).unwrap();
        let wide = lower_expression_with_expected_integer::<32, 16>(&tree, 64, ty).unwrap();
        assert_eq!(
            narrow.execute::<_, 16>(&NoConstants),
            Err(ExecutionError::Arithmetic(ConstEvalError::Overflow))
        );
        assert_eq!(wide.execute::<_, 16>(&NoConstants), Ok(2147483647));
    }

    #[test]
    fn typed_constant_results_resolve_unsuffixed_negative_literals() {
        for (source, ty, expected) in [
            ("-128", IntegerType::I8, Ok((-128i128) as u128)),
            ("-32768", IntegerType::I16, Ok((-32768i128) as u128)),
            (
                "if true { -2147483648 } else { 0 }",
                IntegerType::I32,
                Ok(i32::MIN as i128 as u128),
            ),
            (
                "-170141183460469231731687303715884105728",
                IntegerType::I128,
                Ok(i128::MIN as u128),
            ),
            (
                "-170141183460469231731687303715884105729",
                IntegerType::I128,
                Err(ExecutionError::Arithmetic(ConstEvalError::Overflow)),
            ),
            (
                "-9223372036854775808",
                IntegerType::I64,
                Ok(i64::MIN as i128 as u128),
            ),
            (
                "-129",
                IntegerType::I8,
                Err(ExecutionError::Arithmetic(ConstEvalError::Overflow)),
            ),
            (
                "-0",
                IntegerType::U8,
                Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast)),
            ),
        ] {
            let tree = ExpressionParser::<16>::new(source).parse().unwrap();
            let program = lower_expression::<32, 16>(&tree).unwrap();
            assert_eq!(
                program.execute_with_expected_integer::<_, 16>(&NoConstants, Some(ty)),
                expected,
                "{source}"
            );
        }

        let tree = ExpressionParser::<16>::new("-2147483649").parse().unwrap();
        let narrow = lower_expression_with_pointer_bits::<32, 16>(&tree, 32).unwrap();
        let wide = lower_expression_with_pointer_bits::<32, 16>(&tree, 64).unwrap();
        assert_eq!(
            narrow.execute_with_expected_integer::<_, 16>(&NoConstants, Some(IntegerType::Isize)),
            Err(ExecutionError::Arithmetic(ConstEvalError::Overflow))
        );
        assert_eq!(
            wide.execute_with_expected_integer::<_, 16>(&NoConstants, Some(IntegerType::Isize)),
            Ok((-2147483649i128) as u128)
        );
    }

    #[test]
    fn unsuffixed_negative_literals_use_the_other_integer_operand_type() {
        for (source, expected) in [
            ("-6i32 == -6", 1),
            ("-128 == i8::MIN", 1),
            ("-7 < -6i16 && -3i16 < -2", 1),
            ("-6 + 8i16", 2),
            ("7i16 - -6", 13),
            ("3i8 * -2", (-6i128) as u128),
            ("-0 == 0i8", 1),
            ("-0", 0),
        ] {
            assert_eq!(execute(source), Ok(expected), "{source}");
        }
        for source in ["0u8 == -1", "-0 == 0u8", "0u8 + -0"] {
            assert_eq!(
                execute(source),
                Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast)),
                "{source}"
            );
        }
        for source in ["-6", "1i8 + -129", "-128 + -1i8"] {
            assert_eq!(
                execute(source),
                Err(ExecutionError::Arithmetic(ConstEvalError::Overflow)),
                "{source}"
            );
        }

        let tree = ExpressionParser::<16>::new("0isize > -2147483649")
            .parse()
            .unwrap();
        let narrow = lower_expression_with_pointer_bits::<32, 16>(&tree, 32).unwrap();
        let wide = lower_expression_with_pointer_bits::<32, 16>(&tree, 64).unwrap();
        assert_eq!(
            narrow.execute::<_, 16>(&NoConstants),
            Err(ExecutionError::Arithmetic(ConstEvalError::Overflow))
        );
        assert_eq!(wide.execute::<_, 16>(&NoConstants), Ok(1));
    }

    #[test]
    fn typed_integer_arithmetic_checks_and_preserves_width() {
        for (source, expected) in [
            ("(-1i8 + 2i8) as i16", 1),
            ("1i16 - 2i16", (-1i128) as u128),
            ("(-3i16 * 2i16) as i32", (-6i128) as u128),
            ("(! (1u8 + 1)) as u16", 253),
            ("i8::MIN + 1", (-127i128) as u128),
            ("-128i8 + 1i8", (-127i128) as u128),
            ("20 + 22", 42),
        ] {
            assert_eq!(execute(source), Ok(expected), "{source}");
        }
        for source in [
            "(255u8 + 1) as u16",
            "(127i8 + 1i8) as i16",
            "0u8 - 1u8",
            "(-128i8) * (-1i8)",
            "-129i8",
        ] {
            assert_eq!(
                execute(source),
                Err(ExecutionError::Arithmetic(ConstEvalError::Overflow)),
                "{source}"
            );
        }
        assert_eq!(
            execute("1u8 + 1u16"),
            Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast))
        );

        let tree = ExpressionParser::<16>::new("(256u8 as u16) + 0")
            .parse()
            .unwrap();
        let error = lower_expression::<32, 16>(&tree).unwrap_err();
        assert_eq!(error.kind, IrErrorKind::InvalidExpressionTree);
        assert_eq!(error.span, Span { start: 1, end: 6 });

        let tree = ExpressionParser::<16>::new("(0xffff_ffffusize + 1usize) as u128")
            .parse()
            .unwrap();
        let narrow = lower_expression_with_pointer_bits::<32, 16>(&tree, 32).unwrap();
        let wide = lower_expression_with_pointer_bits::<32, 16>(&tree, 64).unwrap();
        assert_eq!(
            narrow.execute::<_, 16>(&NoConstants),
            Err(ExecutionError::Arithmetic(ConstEvalError::Overflow))
        );
        assert_eq!(wide.execute::<_, 16>(&NoConstants), Ok(0x1_0000_0000));
    }

    #[test]
    fn cast_instruction_uses_explicit_target_pointer_width() {
        let tree = ExpressionParser::<8>::new("0xffff_ffff_ffff_ffffu64 as usize")
            .parse()
            .unwrap();
        let program = lower_expression_with_pointer_bits::<8, 8>(&tree, 32).unwrap();
        assert_eq!(
            program.execute::<_, 4>(&NoConstants),
            Ok(u128::from(u32::MAX))
        );
        assert!(matches!(
            program.instructions()[1],
            Some(Instruction::Cast(crate::IntegerType::Usize, 32))
        ));
    }

    #[test]
    fn lowering_enforces_instruction_capacity() {
        let tree = ExpressionParser::<16>::new("1 + 2 * 3").parse().unwrap();
        let error = lower_expression::<4, 16>(&tree).unwrap_err();
        assert_eq!(error.kind, IrErrorKind::TooManyInstructions);
    }

    #[test]
    fn execution_enforces_stack_capacity_and_arithmetic_checks() {
        let tree = ExpressionParser::<16>::new("1 + 2").parse().unwrap();
        let program = lower_expression::<8, 16>(&tree).unwrap();
        assert_eq!(
            program.execute::<_, 1>(&NoConstants),
            Err(ExecutionError::StackOverflow)
        );
        assert_eq!(
            execute("1 / 0"),
            Err(ExecutionError::Arithmetic(ConstEvalError::DivisionByZero))
        );
    }

    #[test]
    fn exposes_auditable_instruction_stream() {
        let tree = ExpressionParser::<8>::new("VALUE + 1").parse().unwrap();
        let program = lower_expression::<8, 8>(&tree).unwrap();
        assert_eq!(
            program.instructions(),
            &[
                Some(Instruction::LoadConstant("VALUE")),
                Some(Instruction::PushInteger(1)),
                Some(Instruction::Binary(BinaryOperator::Add)),
            ]
        );
    }
}
