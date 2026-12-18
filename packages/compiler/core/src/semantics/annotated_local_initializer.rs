use super::{
    infer_scalar_literal_type, resolve_local_signature_scalar_type, LocalScalarTypeResolution,
    ScalarConstantType,
};
use crate::{ExpressionParser, Function, FunctionAbi, Module, Span};

/// Finds a proven scalar initializer mismatch in an ordinary free function.
/// Bodies outside the typed local parser's bounds remain with their existing diagnostic owner.
pub(super) fn annotated_local_initializer_mismatch<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    function: &Function<'_, PARAMETERS>,
) -> Option<Span> {
    if function.is_generic()
        || function.constant
        || function.unsafe_function
        || function.naked
        || function.abi != FunctionAbi::Rust
    {
        return None;
    }

    let body = function.parse_body::<1>().ok()?;
    for local in body.locals().iter().flatten().filter(|local| local.initialized) {
        let Some(annotation) = local.ty else { continue };
        let LocalScalarTypeResolution::Resolved(name) =
            resolve_local_signature_scalar_type(module, annotation, true)
        else {
            continue;
        };
        let Some(expected) = ScalarConstantType::from_name(name) else { continue };

        let Ok(initializer) = ExpressionParser::<1>::new(local.initializer).parse() else {
            continue;
        };
        let Some(operand) = initializer.expression(initializer.root()) else { continue };
        let Some(actual) = infer_scalar_literal_type(operand.kind) else { continue };
        if !matches!(actual, ScalarConstantType::Integer(None)) && actual.common_type(expected).is_none() {
            let start = function.body_expression_span.start + local.initializer_span.start;
            return Some(Span { start: start + operand.span.start, end: start + operand.span.end });
        }
    }
    None
}

pub(super) fn two_literal_initializers_mismatch<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    function: &Function<'_, PARAMETERS>,
) -> Option<Span> {
    two_local_mismatches(module, function).0
}

pub(super) fn copied_local_tail_mismatch<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    function: &Function<'_, PARAMETERS>,
) -> Option<Span> {
    two_local_mismatches(module, function).1
}

fn two_local_mismatches<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    function: &Function<'_, PARAMETERS>,
) -> (Option<Span>, Option<Span>) {
    let check = || {
        if function.is_generic()
            || function.constant
            || function.unsafe_function
            || function.naked
            || function.abi != FunctionAbi::Rust
            || module.members().any(|(_, member)| matches!(member, crate::parser::ModuleMember::Import(_)))
        {
            return None;
        }

        let body = function.parse_body::<2>().ok()?;
        let [Some(crate::BodyStatement::Local(first)), Some(crate::BodyStatement::Local(second))] =
            body.statements()
        else { return None };
        let first = body.locals().get(*first)?.as_ref()?;
        let second = body.locals().get(*second)?.as_ref()?;
        if body.tail_diverges || first.name == second.name {
            return None;
        }

        let mut mismatch = None;
        let u8_type = ScalarConstantType::Integer(Some(crate::IntegerType::U8));
        let mut first_is_immutable_u8 = false;
        let mut copied_u8 = false;
        for (index, local) in [first, second].into_iter().enumerate() {
            if !local.initialized
                || crate::parser::flat_type_name(local.name) != Some((local.name, false))
                || local.name == "_"
                || function.parameters().iter().flatten().any(|parameter| parameter.name == local.name)
                || module.value_item(local.name).is_some()
                || module.binding_conflicts_with_value(local.name)
            {
                return None;
            }
            let LocalScalarTypeResolution::Resolved(name) =
                resolve_local_signature_scalar_type(module, local.ty?, true)
            else { return None };
            let expected = ScalarConstantType::from_name(name)?;
            let initializer = local.parse_initializer::<1>().ok()?;
            let operand = initializer.expression(initializer.root())?;
            let actual = match operand.kind {
                crate::ExprKind::Identifier(name)
                    if index == 1 && first_is_immutable_u8 && !local.mutable && name == first.name =>
                {
                    copied_u8 = expected == u8_type;
                    u8_type
                }
                kind => infer_scalar_literal_type(kind)?,
            };
            if index == 0 {
                first_is_immutable_u8 = !local.mutable && expected == u8_type && actual == u8_type;
            }
            if matches!(actual, ScalarConstantType::Integer(None)) {
                return None;
            }
            if actual.common_type(expected).is_none() {
                let offset = function.body_expression_span.start + local.initializer_span.start;
                mismatch.get_or_insert(Span {
                    start: offset + operand.span.start,
                    end: offset + operand.span.end,
                });
            }
        }
        let tail_mismatch = (|| {
            if mismatch.is_some() || !copied_u8 || body.tail_expression != second.name {
                return None;
            }
            let LocalScalarTypeResolution::Resolved(return_type) =
                resolve_local_signature_scalar_type(module, function.return_type?, true)
            else { return None };
            let expected = ScalarConstantType::from_name(return_type)?;
            if expected == u8_type {
                return None;
            }
            let offset = function.body_expression_span.start;
            Some(Span { start: offset + body.tail_span.start, end: offset + body.tail_span.end })
        })();
        Some((mismatch, tail_mismatch))
    };
    check().unwrap_or((None, None))
}

pub(super) fn u8_binary_local_initializer_mismatch<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    function: &Function<'_, PARAMETERS>,
    compare_parameters: bool,
) -> Option<Span> {
    if function.is_generic()
        || function.constant
        || function.unsafe_function
        || function.naked
        || function.abi != FunctionAbi::Rust
        || module.members().any(|(_, member)| matches!(member, crate::parser::ModuleMember::Import(_)))
    {
        return None;
    }

    // A sole top-level local has no earlier statement that could shadow its parameter.
    let body = function.parse_body::<1>().ok()?;
    let [Some(crate::BodyStatement::Local(index))] = body.statements() else { return None };
    let local = body.locals().get(*index)?.as_ref()?;
    if !local.initialized {
        return None;
    }
    let LocalScalarTypeResolution::Resolved(name) =
        resolve_local_signature_scalar_type(module, local.ty?, true)
    else { return None };
    let expected = ScalarConstantType::from_name(name)?;
    let initializer = local.parse_initializer::<3>().ok()?;
    let expression = initializer.expression(initializer.root())?;
    let crate::ExprKind::Binary { operator, .. } = expression.kind else { return None };
    let actual = match operator {
        crate::BinaryOperator::Less
        | crate::BinaryOperator::LessEqual
        | crate::BinaryOperator::Greater
        | crate::BinaryOperator::GreaterEqual
        | crate::BinaryOperator::Equal
        | crate::BinaryOperator::NotEqual => ScalarConstantType::Bool,
        crate::BinaryOperator::Add | crate::BinaryOperator::Subtract | crate::BinaryOperator::Multiply => {
            ScalarConstantType::Integer(Some(crate::IntegerType::U8))
        }
        _ => return None,
    };
    if expected == actual {
        return None;
    }

    let span = if compare_parameters {
        if local.mutable
            || !super::is_u8_parameter_less_than(module, function, &initializer, expression.kind)
        {
            return None;
        }
        expression.span
    } else {
        super::u8_parameter_literal_binary_span(module, function, &initializer, operator)?
    };
    let offset = function.body_expression_span.start + local.initializer_span.start;
    Some(Span { start: offset + span.start, end: offset + span.end })
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ScalarLocalReturn {
    LiteralTail,
    ParameterCopyTail,
    ExplicitLiteral,
}

pub(super) fn scalar_local_return_mismatch<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    function: &Function<'_, PARAMETERS>,
    form: ScalarLocalReturn,
) -> Option<Span> {
    if function.is_generic()
        || function.constant
        || function.unsafe_function
        || function.naked
        || function.abi != FunctionAbi::Rust
        || module.members().any(|(_, member)| matches!(member, crate::parser::ModuleMember::Import(_)))
    {
        return None;
    }
    let body = function.parse_body::<1>().ok()?;
    let (index, value, value_span) = match (form, body.statements()) {
        (
            ScalarLocalReturn::ExplicitLiteral,
            [Some(crate::BodyStatement::Local(local)), Some(crate::BodyStatement::Return(ret))],
        ) if body.tail_diverges && body.tail_expression.is_empty() => {
            let returned = body.returns().get(*ret)?.as_ref()?;
            (*local, returned.value, returned.value_span)
        }
        (
            ScalarLocalReturn::LiteralTail | ScalarLocalReturn::ParameterCopyTail,
            [Some(crate::BodyStatement::Local(local))],
        ) if !body.tail_diverges => (*local, body.tail_expression, body.tail_span),
        _ => return None,
    };
    let local = body.locals().get(index)?.as_ref()?;
    if !local.initialized || module.binding_conflicts_with_value(local.name) {
        return None;
    }
    if form == ScalarLocalReturn::ExplicitLiteral
        && (local.mutable
            || local.name == "_"
            || crate::parser::flat_type_name(local.name) != Some((local.name, false))
            || function.parameters().iter().flatten().any(|parameter| parameter.name == local.name)
            || module.value_item(local.name).is_some())
    {
        return None;
    }

    let expression = ExpressionParser::<1>::new(value).parse().ok()?;
    let crate::ExprKind::Identifier(name) = expression.expression(expression.root())?.kind else { return None };
    if name != local.name || value != name {
        return None;
    }
    let LocalScalarTypeResolution::Resolved(local_type) =
        resolve_local_signature_scalar_type(module, local.ty?, true)
    else { return None };
    let LocalScalarTypeResolution::Resolved(return_type) =
        resolve_local_signature_scalar_type(module, function.return_type?, true)
    else { return None };
    let initializer = local.parse_initializer::<1>().ok()?;
    let operand = initializer.expression(initializer.root())?.kind;
    let actual = if form == ScalarLocalReturn::ParameterCopyTail {
        if local.mutable || local.name == "_"
            || crate::parser::flat_type_name(local.name) != Some((local.name, false))
            || function.parameters().iter().flatten().any(|parameter| parameter.name == local.name)
            || module.value_item(local.name).is_some()
            || !super::is_unambiguous_u8_parameter(module, function, operand)
        {
            return None;
        }
        ScalarConstantType::Integer(Some(crate::IntegerType::U8))
    } else {
        infer_scalar_literal_type(operand)?
    };
    if ScalarConstantType::from_name(local_type) != Some(actual) || local_type == return_type {
        return None;
    }

    let offset = function.body_expression_span.start;
    Some(Span { start: offset + value_span.start, end: offset + value_span.end })
}

pub(super) fn boolean_local_not_tail_mismatch<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    function: &Function<'_, PARAMETERS>,
) -> Option<Span> {
    if function.is_generic()
        || function.constant
        || function.unsafe_function
        || function.naked
        || function.abi != FunctionAbi::Rust
        || module.members().any(|(_, member)| matches!(member, crate::parser::ModuleMember::Import(_)))
    {
        return None;
    }
    let LocalScalarTypeResolution::Resolved(return_type) =
        resolve_local_signature_scalar_type(module, function.return_type?, true)
    else { return None };
    if return_type == "bool" {
        return None;
    }

    // A sole declaration before the tail excludes intervening mutation and rebinding.
    let body = function.parse_body::<1>().ok()?;
    let [Some(crate::BodyStatement::Local(index))] = body.statements() else { return None };
    let local = body.locals().get(*index)?.as_ref()?;
    if body.tail_diverges
        || !local.initialized
        || local.mutable
        || local.name == "_"
        || crate::parser::flat_type_name(local.name) != Some((local.name, false))
        || function.parameters().iter().flatten().any(|parameter| parameter.name == local.name)
        || module.value_item(local.name).is_some()
        || module.binding_conflicts_with_value(local.name)
        || !matches!(
            resolve_local_signature_scalar_type(module, local.ty?, true),
            LocalScalarTypeResolution::Resolved("bool")
        )
    {
        return None;
    }
    let initializer = local.parse_initializer::<1>().ok()?;
    if infer_scalar_literal_type(initializer.expression(initializer.root())?.kind)
        != Some(ScalarConstantType::Bool)
    {
        return None;
    }

    let tail = body.parse_tail::<2>().ok()?;
    let expression = tail.expression(tail.root())?;
    let crate::ExprKind::Unary { operator: crate::UnaryOperator::Not, operand } = expression.kind
    else { return None };
    let operand = tail.expression(operand)?;
    if !matches!(operand.kind, crate::ExprKind::Identifier(name) if name == local.name)
        || body.tail_expression.get(operand.span.start..operand.span.end) != Some(local.name)
    {
        return None;
    }
    let offset = function.body_expression_span.start + body.tail_span.start;
    Some(Span { start: offset + expression.span.start, end: offset + expression.span.end })
}

pub(super) fn parameter_initializer_mismatch<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    function: &Function<'_, PARAMETERS>,
    direct_parameter: bool,
) -> Option<Span> {
    if function.is_generic()
        || function.constant
        || function.unsafe_function
        || function.naked
        || function.abi != FunctionAbi::Rust
        || module.members().any(|(_, member)| matches!(member, crate::parser::ModuleMember::Import(_)))
    {
        return None;
    }
    let body = function.parse_body::<1>().ok()?;
    let [Some(crate::BodyStatement::Local(index))] = body.statements() else { return None };
    let local = body.locals().get(*index)?.as_ref()?;
    if local.mutable || !local.initialized {
        return None;
    }
    let LocalScalarTypeResolution::Resolved(expected) =
        resolve_local_signature_scalar_type(module, local.ty?, true)
    else { return None };
    let initializer = local.parse_initializer::<2>().ok()?;
    let expression = initializer.expression(initializer.root())?;
    let actual = if direct_parameter
        && super::is_unambiguous_u8_parameter(module, function, expression.kind)
    {
        "u8"
    } else if direct_parameter
        && super::is_unambiguous_parameter_of_type(module, function, expression.kind, "u16")
    {
        "u16"
    } else if if direct_parameter {
        super::is_unambiguous_bool_parameter(module, function, expression.kind)
    } else {
        super::is_boolean_parameter_negation(module, function, &initializer, expression.kind)
    } {
        "bool"
    } else {
        return None;
    };
    if expected == actual {
        return None;
    }
    let offset = function.body_expression_span.start + local.initializer_span.start;
    Some(Span { start: offset + expression.span.start, end: offset + expression.span.end })
}

pub(super) fn scalar_call_initializer_mismatch<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    function: &Function<'_, PARAMETERS>,
    negated: bool,
) -> Option<Span> {
    if function.is_generic() || function.constant || function.unsafe_function
        || function.naked || function.abi != FunctionAbi::Rust
    {
        return None;
    }
    let body = function.parse_body::<1>().ok()?;
    let [Some(crate::BodyStatement::Local(index))] = body.statements() else { return None };
    let local = body.locals().get(*index)?.as_ref()?;
    if local.mutable || !local.initialized {
        return None;
    }
    let LocalScalarTypeResolution::Resolved(expected) =
        resolve_local_signature_scalar_type(module, local.ty?, true)
    else { return None };
    let initializer = local.parse_initializer::<2>().ok()?;
    let expression = initializer.expression(initializer.root())?;
    let actual = if negated {
        let crate::ExprKind::Unary { operator: crate::UnaryOperator::Not, operand } = expression.kind
        else { return None };
        let operand = initializer.expression(operand)?;
        let source = local.initializer.get(operand.span.start..operand.span.end)?;
        if super::local_call_arity::zero_argument_scalar_return_type(
            module, function, source, operand.kind,
        )? != "bool" {
            return None;
        }
        "bool"
    } else {
        super::local_call_arity::zero_argument_scalar_return_type(
            module, function, local.initializer, expression.kind,
        )?
    };
    if expected == actual {
        return None;
    }
    let offset = function.body_expression_span.start + local.initializer_span.start;
    Some(Span { start: offset + expression.span.start, end: offset + expression.span.end })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Item, Parser};

    #[test]
    fn checks_the_result_of_a_resolved_zero_argument_initializer() {
        for (source, mismatch) in [
            ("fn step() -> u8 { 1u8 } fn helper() -> u8 { let received: u8 = step(); 0u8 }", false),
            ("fn step() -> u8 { 1u8 } fn helper() -> u8 { let received: bool = step(); 0u8 }", true),
            ("fn step() -> u8 { 1u8 } fn helper() -> u8 { let received: bool = missing(); 0u8 }", false),
            ("fn step() -> u8 { 1u8 } fn helper() -> u8 { let mut received: bool = step(); 0u8 }", false),
        ] {
            let module = Parser::new(source).parse_module::<4, 2>().unwrap();
            let Some(Item::Function(function)) = module.value_item("helper") else {
                panic!("expected helper function");
            };
            let span = scalar_call_initializer_mismatch(&module, function, false);
            assert_eq!(span.map(|span| &source[span.start..span.end]), mismatch.then_some("step()"));
        }
    }

    fn mismatch(source: &str) -> Option<Span> {
        let module = Parser::new(source).parse_module::<4, 2>().unwrap();
        let Some(Item::Function(function)) = module.value_item("helper") else {
            panic!("expected helper function");
        };
        annotated_local_initializer_mismatch(&module, function)
    }

    #[test]
    fn compares_two_typed_u8_parameters_in_an_immutable_initializer() {
        let valid = "fn helper(left: u8, right: u8) -> u8 { let compared: bool = left < right; 0u8 }";
        let invalid = "fn helper(left: u8, right: u8) -> u8 { let compared: u8 = left < right; 0u8 }";
        let check = |source| {
            let module = Parser::new(source).parse_module::<4, 2>().unwrap();
            let Some(Item::Function(function)) = module.value_item("helper") else {
                panic!("expected helper function");
            };
            u8_binary_local_initializer_mismatch(&module, function, true)
        };
        assert_eq!(check(valid), None);
        let span = check(invalid).unwrap();
        assert_eq!(&invalid[span.start..span.end], "left < right");
        for source in [
            "fn helper(left: u8, right: u8) -> u8 { let compared: u8 = left < missing; 0u8 }",
            "fn helper(left: u8, right: bool) -> u8 { let compared: u8 = left < right; 0u8 }",
            "fn helper(left: u8, right: u8) -> u8 { let mut compared: u8 = left < right; 0u8 }",
        ] {
            assert_eq!(check(source), None);
        }
    }

    #[test]
    fn checks_the_annotated_literal_at_its_original_span() {
        assert_eq!(mismatch("fn helper() -> bool { let v: bool = true; v }"), None);
        let source = concat!(
            "#[mrml_abi::export(version = 1)] pub fn answer(value: u64) -> u64 { value }\n",
            "pub fn helper() -> bool { let v: bool = 1u8; v }\n",
        );
        assert_eq!(mismatch(source), Some(Span { start: 116, end: 119 }));
        assert_eq!(&source[116..119], "1u8");
    }

    #[test]
    fn defers_nonliterals_and_unsupported_body_shapes() {
        for source in [
            "fn helper(input: bool) -> bool { let v: bool = input; v }",
            "fn helper() -> bool { let v = 1u8; true }",
            "fn helper() -> bool { let (a, b): (bool, bool) = (true, false); a }",
            "fn helper() -> bool { let v: bool = 1u8; let w: bool = true; w }",
        ] {
            assert_eq!(mismatch(source), None);
        }
    }
}
