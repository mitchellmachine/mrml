use super::{
    infer_scalar_literal_type, resolve_local_signature_scalar_type, LocalScalarTypeResolution,
    ScalarConstantType, SemanticError, SemanticErrorKind,
};
use crate::parser::ModuleMember;
use crate::{ExprKind, Function, FunctionAbi, Item, Lexer, Module, Span, TokenKind};

// Run after module-level binding validation and before selecting a body for emission.
pub(crate) fn check_direct_local_calls<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
) -> Result<(), SemanticError> {
    let mut argument_mismatch = None;
    for item in module.items().iter().flatten() {
        let Item::Function(caller) = item else { continue };
        if !has_scalar_signature(module, caller) {
            continue;
        }
        if let Some(error) = direct_call_mismatch(module, caller) {
            if matches!(error.kind, SemanticErrorKind::DirectLocalCallArityMismatch { .. }) {
                return Err(error);
            }
            argument_mismatch.get_or_insert(error);
        }
    }
    if let Some(error) = argument_mismatch {
        return Err(error);
    }
    for item in module.items().iter().flatten() {
        let Item::Function(caller) = item else { continue };
        if has_scalar_signature(module, caller) {
            if let Some(error) = copied_parameter_argument_mismatch(module, caller) {
                return Err(error);
            }
        }
    }
    Ok(())
}

fn copied_parameter_argument_mismatch<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    caller: &Function<'_, PARAMETERS>,
) -> Option<SemanticError> {
    if module.members().any(|(_, member)| matches!(member, ModuleMember::Import(_))) {
        return None;
    }
    let body = caller.parse_body::<1>().ok()?;
    let [Some(crate::BodyStatement::Local(index))] = body.statements() else { return None };
    let local = body.locals().get(*index)?.as_ref()?;
    if body.tail_diverges || !local.initialized || local.mutable
        || local.name == "_"
        || crate::parser::flat_type_name(local.name) != Some((local.name, false))
        || caller.parameters().iter().flatten().any(|parameter| parameter.name == local.name)
        || module.value_item(local.name).is_some()
        || module.binding_conflicts_with_value(local.name)
        || local.ty.is_some_and(|ty| {
            !matches!(
                resolve_local_signature_scalar_type(module, ty, true),
                LocalScalarTypeResolution::Resolved("u8")
            )
        })
    {
        return None;
    }
    let initializer = local.parse_initializer::<1>().ok()?;
    let source = initializer.expression(initializer.root())?;
    if !super::is_unambiguous_u8_parameter(module, caller, source.kind) {
        return None;
    }
    let tail = body.parse_tail::<3>().ok()?;
    let expression = tail.expression(tail.root())?;
    let ExprKind::Call { callee, arguments, argument_count } = expression.kind
    else { return None };
    if callee == local.name {
        return None;
    }
    let callee = resolve_bare_scalar_callee(module, caller, body.tail_expression, callee)?;
    if callee.parameter_count() != argument_count {
        return None;
    }
    let actual = ScalarConstantType::Integer(Some(crate::IntegerType::U8));
    let mut parameters = callee.parameters().iter().flatten();
    let (argument_index, parameter) = match argument_count {
        1 => (0, parameters.next()?),
        2 => {
            let first = tail.expression(arguments[0]?)?;
            let ExprKind::Integer(literal) = first.kind else { return None };
            if literal.suffix != Some("u8") || literal.value > u128::from(u8::MAX)
                || !matches!(
                    resolve_local_signature_scalar_type(module, parameters.next()?.ty, true),
                    LocalScalarTypeResolution::Resolved("u8")
                )
            {
                return None;
            }
            (1, parameters.next()?)
        }
        _ => return None,
    };
    let argument = tail.expression(arguments[argument_index]?)?;
    if !matches!(argument.kind, ExprKind::Identifier(name) if name == local.name)
        || body.tail_expression.get(argument.span.start..argument.span.end) != Some(local.name)
    {
        return None;
    }

    let LocalScalarTypeResolution::Resolved(expected) =
        resolve_local_signature_scalar_type(module, parameter.ty, true)
    else { return None };
    let expected = ScalarConstantType::from_name(expected)?;
    if actual.common_type(expected).is_some() {
        return None;
    }
    let offset = caller.body_expression_span.start + body.tail_span.start;
    Some(SemanticError {
        kind: SemanticErrorKind::DirectLocalCallArgumentTypeMismatch,
        span: Span { start: offset + argument.span.start, end: offset + argument.span.end },
    })
}

pub(super) fn constant_argument_mismatch<
    const ITEMS: usize,
    const PARAMETERS: usize,
    const CONSTANTS: usize,
>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    caller: &Function<'_, PARAMETERS>,
    constants: &super::ConstantTable<'_, CONSTANTS>,
) -> Option<SemanticError> {
    if !has_scalar_signature(module, caller)
        || module.members().any(|(_, member)| matches!(member, ModuleMember::Import(_)))
    {
        return None;
    }

    // A complete bare call has no local declaration that could shadow the argument.
    let body = caller.parse_body_expression::<3>().ok()?;
    let ExprKind::Call { callee, arguments, argument_count } = body.expression(body.root())?.kind
    else { return None };
    let function = resolve_bare_scalar_callee(module, caller, caller.body_expression, callee)?;
    if function.parameter_count() != argument_count {
        return None;
    }

    let parameters = function.parameters().iter().flatten();
    let argument_index = match argument_count {
        1 => 0,
        2 => {
            let first = body.expression(arguments[0]?)?;
            let second = body.expression(arguments[1]?)?;
            let (literal, literal_index, constant_index) = match (first.kind, second.kind) {
                (ExprKind::Integer(literal), ExprKind::Identifier(_)) => (literal, 0, 1),
                (ExprKind::Identifier(_), ExprKind::Integer(literal)) => (literal, 1, 0),
                _ => return None,
            };
            if literal.suffix != Some("u8") || literal.value > u128::from(u8::MAX)
                || !matches!(
                    resolve_local_signature_scalar_type(module, parameters.clone().nth(literal_index)?.ty, true),
                    LocalScalarTypeResolution::Resolved("u8")
                )
            {
                return None;
            }
            constant_index
        }
        _ => return None,
    };
    let argument = body.expression(arguments[argument_index]?)?;
    let ExprKind::Identifier(name) = argument.kind else { return None };
    if caller.body_expression.get(argument.span.start..argument.span.end) != Some(name) {
        return None;
    }
    let actual = match super::checked_scalar_constant_type(module, caller, constants, name)? {
        "u8" => ScalarConstantType::Integer(Some(crate::IntegerType::U8)),
        "u16" if argument_count == 1 => ScalarConstantType::Integer(Some(crate::IntegerType::U16)),
        "i16" if argument_count == 1 => ScalarConstantType::Integer(Some(crate::IntegerType::I16)),
        "bool" if argument_count == 1 => ScalarConstantType::Bool,
        _ => return None,
    };

    let parameter = parameters.clone().nth(argument_index)?;
    let LocalScalarTypeResolution::Resolved(expected) =
        resolve_local_signature_scalar_type(module, parameter.ty, true)
    else { return None };
    if actual.common_type(ScalarConstantType::from_name(expected)?).is_some() {
        return None;
    }
    let offset = caller.body_expression_span.start;
    Some(SemanticError {
        kind: SemanticErrorKind::DirectLocalCallArgumentTypeMismatch,
        span: Span { start: offset + argument.span.start, end: offset + argument.span.end },
    })
}

fn direct_call_mismatch<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    caller: &Function<'_, PARAMETERS>,
) -> Option<SemanticError> {
    let body = caller.parse_body_expression::<32>().ok()?;
    call_mismatch(module, caller, caller.body_expression, caller.body_expression_span.start, &body)
}

pub(super) fn discarded_scalar_call_argument_mismatch<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    caller: &Function<'_, PARAMETERS>,
) -> Option<SemanticError> {
    if !has_scalar_signature(module, caller)
        || !matches!(
            resolve_local_signature_scalar_type(module, caller.return_type?, true),
            LocalScalarTypeResolution::Resolved("u8")
        )
    {
        return None;
    }

    let body = caller.parse_body::<1>().ok()?;
    let [Some(crate::BodyStatement::Expression(index))] = body.statements() else { return None };
    let statement = body.expression_statements().get(*index)?.as_ref()?;
    if body.tail_diverges || statement.unsafe_context || statement.terminal {
        return None;
    }
    let tail = body.parse_tail::<1>().ok()?;
    let ExprKind::Integer(literal) = tail.expression(tail.root())?.kind else { return None };
    if literal.suffix != Some("u8") || literal.value > u128::from(u8::MAX) {
        return None;
    }

    let call = statement.parse::<2>().ok()?;
    let ExprKind::Call { arguments, argument_count: 1, .. } =
        call.expression(call.root())?.kind
    else { return None };
    let operand = call.expression(arguments[0]?)?;
    if !matches!(operand.kind, ExprKind::Bool(_))
        && !matches!(
            operand.kind,
            ExprKind::Integer(literal)
                if literal.suffix == Some("u8") && literal.value <= u128::from(u8::MAX)
        )
    {
        return None;
    }

    call_mismatch(
        module,
        caller,
        statement.expression,
        caller.body_expression_span.start + statement.span.start,
        &call,
    )
    .filter(|error| error.kind == SemanticErrorKind::DirectLocalCallArgumentTypeMismatch)
}

fn call_mismatch<const ITEMS: usize, const PARAMETERS: usize, const NODES: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    caller: &Function<'_, PARAMETERS>,
    source: &str,
    offset: usize,
    body: &crate::ExpressionTree<'_, NODES>,
) -> Option<SemanticError> {
    let expression = body.expression(body.root())?;
    let ExprKind::Call { callee, arguments, argument_count } = expression.kind else { return None };

    let function = resolve_bare_scalar_callee(module, caller, source, callee)?;

    let original_span = |span: Span| Span {
        start: offset + span.start,
        end: offset + span.end,
    };
    let expected = function.parameter_count();
    if expected != argument_count {
        return Some(SemanticError {
            kind: SemanticErrorKind::DirectLocalCallArityMismatch {
                expected,
                actual: argument_count,
            },
            span: original_span(expression.span),
        });
    }

    for (argument, parameter) in arguments[..argument_count]
        .iter()
        .flatten()
        .zip(function.parameters().iter().flatten())
    {
        let Some(operand) = body.expression(*argument) else { continue };
        let binding_operand = match operand.kind {
            ExprKind::Unary { operator: crate::UnaryOperator::Not, operand: inner }
            | ExprKind::Cast { target: crate::CastType::Integer(crate::IntegerType::U8), operand: inner } => {
                let Some(inner) = body.expression(inner) else { continue };
                if !matches!(inner.kind, ExprKind::Identifier(_)) {
                    continue;
                }
                inner
            }
            _ => operand,
        };
        let parameter_type = |candidate: &crate::Expr<'_>| {
            let ExprKind::Identifier(name) = candidate.kind else { return None };
            if source.get(candidate.span.start..candidate.span.end) != Some(name)
                || crate::parser::flat_type_name(name) != Some((name, false))
                || module.value_item(name).is_some()
                || module.binding_conflicts_with_value(name)
                || module.members().any(|(_, member)| {
                    matches!(member, ModuleMember::Import(import) if import.name == name)
                })
            {
                return None;
            }
            let mut bindings =
                caller.parameters().iter().flatten().filter(|binding| binding.name == name);
            let binding = bindings.next()?;
            if bindings.next().is_some() {
                return None;
            }
            match resolve_local_signature_scalar_type(module, binding.ty, false) {
                LocalScalarTypeResolution::Resolved(ty) => Some(ty),
                LocalScalarTypeResolution::Unresolved => None,
            }
        };
        let actual = if matches!(binding_operand.kind, ExprKind::Identifier(_)) {
            let Some(binding_type) = parameter_type(binding_operand) else { continue };
            match (operand.kind, binding_type) {
                (ExprKind::Cast { .. }, "u16") => {
                    ScalarConstantType::Integer(Some(crate::IntegerType::U8))
                }
                (ExprKind::Cast { .. }, _) => continue,
                (_, "bool") => ScalarConstantType::Bool,
                (_, "u8") => {
                    ScalarConstantType::Integer(Some(crate::IntegerType::U8))
                }
                _ => continue,
            }
        } else if let ExprKind::Binary { operator: crate::BinaryOperator::Add, left, right } =
            operand.kind
        {
            let (Some(left), Some(right)) = (
                body.expression(left).and_then(&parameter_type).and_then(crate::IntegerType::from_name),
                body.expression(right).and_then(&parameter_type).and_then(crate::IntegerType::from_name),
            ) else { continue };
            let Ok(Some(result)) =
                crate::expression::unify_integer_operand_types(Some(left), Some(right))
            else { continue };
            ScalarConstantType::Integer(Some(result))
        } else if super::is_u8_parameter_less_than(module, caller, body, operand.kind) {
            ScalarConstantType::Bool
        } else if matches!(operand.kind, ExprKind::Call { .. }) {
            let Some(source) = source.get(operand.span.start..operand.span.end)
            else { continue };
            let Some(name) = zero_argument_scalar_return_type(module, caller, source, operand.kind)
            else { continue };
            let Some(actual) = ScalarConstantType::from_name(name) else { continue };
            actual
        } else {
            let Some(actual) = infer_scalar_literal_type(operand.kind) else { continue };
            actual
        };
        if matches!(actual, ScalarConstantType::Integer(None)) {
            continue;
        }
        let LocalScalarTypeResolution::Resolved(name) =
            resolve_local_signature_scalar_type(module, parameter.ty, true)
        else {
            continue;
        };
        let Some(expected) = ScalarConstantType::from_name(name) else { continue };
        if actual.common_type(expected).is_none() {
            return Some(SemanticError {
                kind: SemanticErrorKind::DirectLocalCallArgumentTypeMismatch,
                span: original_span(operand.span),
            });
        }
    }
    None
}

pub(super) fn zero_argument_scalar_return_type<'source, const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'source, ITEMS, PARAMETERS>,
    caller: &Function<'source, PARAMETERS>,
    source: &str,
    expression: ExprKind<'_>,
) -> Option<&'source str> {
    let ExprKind::Call { callee, argument_count: 0, .. } = expression else { return None };
    let callee = resolve_bare_scalar_callee(module, caller, source, callee)?;
    if callee.parameter_count() != 0 {
        return None;
    }
    let LocalScalarTypeResolution::Resolved(actual) =
        resolve_local_signature_scalar_type(module, callee.return_type?, true)
    else { return None };
    Some(actual)
}

pub(super) fn one_u8_argument_return_mismatch<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    caller: &Function<'_, PARAMETERS>,
) -> Option<SemanticError> {
    if !has_scalar_signature(module, caller) {
        return None;
    }
    let source = caller.body_expression;
    let body = caller.parse_body_expression::<2>().ok()?;
    let expression = body.expression(body.root())?;
    let ExprKind::Call { callee, arguments, argument_count: 1 } = expression.kind else {
        return None;
    };
    let argument = body.expression(arguments[0]?)?;
    let ExprKind::Identifier(name) = argument.kind else { return None };
    if source.get(argument.span.start..argument.span.end) != Some(name)
        || !super::is_unambiguous_u8_parameter(module, caller, argument.kind)
    {
        return None;
    }
    let callee = resolve_bare_scalar_callee(module, caller, source, callee)?;
    if callee.parameter_count() != 1 {
        return None;
    }
    let parameter = callee.parameters().iter().flatten().next()?;
    if !matches!(
        resolve_local_signature_scalar_type(module, parameter.ty, false),
        LocalScalarTypeResolution::Resolved("u8")
    ) {
        return None;
    }

    let LocalScalarTypeResolution::Resolved(actual) =
        resolve_local_signature_scalar_type(module, callee.return_type?, true)
    else { return None };
    let LocalScalarTypeResolution::Resolved(expected) =
        resolve_local_signature_scalar_type(module, caller.return_type?, true)
    else { return None };
    if actual == expected {
        return None;
    }
    let offset = caller.body_expression_span.start;
    Some(SemanticError {
        kind: SemanticErrorKind::ScalarCallReturnTypeMismatch,
        span: Span {
            start: offset.checked_add(expression.span.start)?,
            end: offset.checked_add(expression.span.end)?,
        },
    })
}

fn resolve_bare_scalar_callee<'module, 'source, const ITEMS: usize, const PARAMETERS: usize>(
    module: &'module Module<'source, ITEMS, PARAMETERS>,
    caller: &Function<'source, PARAMETERS>,
    source: &str,
    callee: &str,
) -> Option<&'module Function<'source, PARAMETERS>> {
    // Require an original bare callee followed by an opening parenthesis.
    let mut tokens = Lexer::new(source);
    let token = tokens.next_token().ok()??;
    if token.kind != TokenKind::Identifier
        || token.text != callee
        || tokens.next_token().ok()??.kind != TokenKind::OpenParen
    {
        return None;
    }
    let name = token.text;
    if caller.parameters().iter().flatten().any(|parameter| parameter.name == name)
        || module.members().any(|(_, member)| {
            matches!(member, ModuleMember::Import(import) if import.name == name)
        })
        || module.binding_conflicts_with_value(name)
    {
        return None;
    }
    let Item::Function(function) = module.value_item(name)? else { return None };
    if !has_scalar_signature(module, function) {
        return None;
    }

    Some(function)
}

fn has_scalar_signature<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    function: &Function<'_, PARAMETERS>,
) -> bool {
    let is_scalar = |ty| {
        matches!(
            resolve_local_signature_scalar_type(module, ty, true),
            LocalScalarTypeResolution::Resolved(_)
        )
    };
    !function.is_generic()
        && !function.constant
        && !function.unsafe_function
        && !function.naked
        && function.abi == FunctionAbi::Rust
        && function.return_type.is_some_and(is_scalar)
        && function.parameters().iter().flatten().all(|parameter| is_scalar(parameter.ty))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Parser;

    const VALID: &str = concat!(
        "#[mrml_abi::export(version = 1)] pub fn answer(value: u64) -> u64 { value }\n",
        "fn step(value: i32) -> i32 { value }\n",
        "pub fn helper() -> i32 { step(1i32) }\n",
    );
    const INVALID: &str = concat!(
        "#[mrml_abi::export(version = 1)] pub fn answer(value: u64) -> u64 { value }\n",
        "fn step(value: i32) -> i32 { value }\n",
        "pub fn helper() -> i32 { step() }\n",
    );

    #[test]
    fn checks_plain_local_call_arity_in_an_unselected_function() {
        let module = Parser::new(VALID).parse_module::<4, 2>().unwrap();
        assert_eq!(check_direct_local_calls(&module), Ok(()));

        let module = Parser::new(INVALID).parse_module::<4, 2>().unwrap();
        assert_eq!(
            check_direct_local_calls(&module),
            Err(SemanticError {
                span: Span { start: 138, end: 144 },
                kind: SemanticErrorKind::DirectLocalCallArityMismatch { expected: 1, actual: 0 },
            }),
        );
        assert_eq!(&INVALID[138..144], "step()");
    }

    #[test]
    fn defers_a_parameter_with_the_same_name_as_a_module_function() {
        let source = concat!(
            "fn step(value: i32) -> i32 { value }\n",
            "fn helper(step: i32) -> i32 { step() }\n",
        );
        let module = Parser::new(source).parse_module::<4, 2>().unwrap();
        assert_eq!(check_direct_local_calls(&module), Ok(()));
    }

    #[test]
    fn defers_an_import_with_an_unavailable_target() {
        let source = concat!(
            "use self::missing as step;\n",
            "fn other(value: i32) -> i32 { value }\n",
            "fn helper() -> i32 { step() }\n",
        );
        let module = Parser::new(source).parse_module::<4, 2>().unwrap();
        assert!(module.members().any(|(_, member)| {
            matches!(member, ModuleMember::Import(alias) if alias.name == "step")
        }));
        assert_eq!(check_direct_local_calls(&module), Ok(()));
    }

    #[test]
    fn counts_only_parameters_of_the_named_local_function() {
        let source = concat!(
            "fn other(value: i32, extra: i32) -> i32 { value }\n",
            "fn step(value: i32) -> i32 { value }\n",
            "fn helper() -> i32 { step(1i32) }\n",
        );
        let module = Parser::new(source).parse_module::<4, 2>().unwrap();
        assert_eq!(check_direct_local_calls(&module), Ok(()));
    }

    #[test]
    fn checks_known_literal_arguments_and_defers_unknown_types() {
        let source = "fn step(value: i32) -> i32 { value } fn helper() -> i32 { step(true) }";
        let module = Parser::new(source).parse_module::<4, 2>().unwrap();
        let error = check_direct_local_calls(&module).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::DirectLocalCallArgumentTypeMismatch);
        assert_eq!(&source[error.span.start..error.span.end], "true");

        for source in [
            "fn step(value: i32) -> i32 { value } fn helper() -> i32 { step(1) }",
            "fn step(value: i32) -> i32 { value } fn helper(value: i32) -> i32 { step(value) }",
        ] {
            let module = Parser::new(source).parse_module::<4, 2>().unwrap();
            assert_eq!(check_direct_local_calls(&module), Ok(()));
        }
    }

    #[test]
    fn checks_explicit_u8_cast_arguments_of_bound_u16_parameters() {
        let valid = "fn step(input: u8) -> u8 { 1u8 } fn helper(value: u16) -> u8 { step(value as u8) }";
        let invalid = "fn step(input: bool) -> u8 { 1u8 } fn helper(value: u16) -> u8 { step(value as u8) }";
        for source in [
            valid,
            "fn step(input: bool) -> u8 { 1u8 } fn helper(value: u16) -> u8 { step(missing as u8) }",
            "fn step(input: bool) -> u8 { 1u8 } fn helper(value: u8) -> u8 { step(value as u8) }",
        ] {
            let module = Parser::new(source).parse_module::<4, 2>().unwrap();
            assert_eq!(check_direct_local_calls(&module), Ok(()));
        }
        let module = Parser::new(invalid).parse_module::<4, 2>().unwrap();
        let error = check_direct_local_calls(&module).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::DirectLocalCallArgumentTypeMismatch);
        assert_eq!(&invalid[error.span.start..error.span.end], "value as u8");
    }

    #[test]
    fn arity_refusal_precedes_an_earlier_argument_type_mismatch() {
        let source = concat!(
            "fn step(value: i32) -> i32 { value }\n",
            "fn wrong_type() -> i32 { step(true) }\n",
            "fn wrong_count() -> i32 { step() }\n",
        );
        let module = Parser::new(source).parse_module::<4, 2>().unwrap();
        let error = check_direct_local_calls(&module).unwrap_err();
        assert_eq!(
            error.kind,
            SemanticErrorKind::DirectLocalCallArityMismatch { expected: 1, actual: 0 },
        );
        assert_eq!(&source[error.span.start..error.span.end], "step()");
    }
}
