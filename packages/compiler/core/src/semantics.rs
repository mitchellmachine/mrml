mod annotated_local_initializer;
mod byte_record_layout;
mod immutable_scalar_reassignment;
mod local_call_arity;

include!("semantics/implementation.rs");
include!("semantics/tests.rs");

pub(crate) use byte_record_layout::CheckedByteRecordLayout;
pub(crate) use local_call_arity::check_direct_local_calls;

pub(crate) fn check_unselected_annotated_local_initializers<
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    module: &Module<'_, MAX_ITEMS, MAX_PARAMETERS>,
    selected: &crate::Function<'_, MAX_PARAMETERS>,
) -> Result<(), SemanticError> {
    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        if core::ptr::eq(function, selected) {
            continue;
        }
        if let Some(span) =
            annotated_local_initializer::annotated_local_initializer_mismatch(module, function)
        {
            return Err(SemanticError {
                kind: SemanticErrorKind::AnnotatedLocalInitializerTypeMismatch,
                span,
            });
        }
    }
    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        if core::ptr::eq(function, selected) {
            continue;
        }
        if let Some(span) =
            annotated_local_initializer::two_literal_initializers_mismatch(module, function)
        {
            return Err(SemanticError {
                kind: SemanticErrorKind::AnnotatedLocalInitializerTypeMismatch,
                span,
            });
        }
    }
    // Preserve literal and parameter-literal diagnostic precedence across the module.
    for compare_parameters in [false, true] {
        for item in module.items().iter().flatten() {
            let Item::Function(function) = item else { continue };
            if core::ptr::eq(function, selected) {
                continue;
            }
            if let Some(span) = annotated_local_initializer::u8_binary_local_initializer_mismatch(
                module, function, compare_parameters,
            ) {
                return Err(SemanticError {
                    kind: SemanticErrorKind::AnnotatedLocalInitializerTypeMismatch,
                    span,
                });
            }
        }
    }
    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        if core::ptr::eq(function, selected) {
            continue;
        }
        if let Some(span) = annotated_local_initializer::scalar_call_initializer_mismatch(module, function, false) {
            return Err(SemanticError {
                kind: SemanticErrorKind::AnnotatedLocalInitializerTypeMismatch,
                span,
            });
        }
    }
    for direct_parameter in [false, true] {
        for item in module.items().iter().flatten() {
            let Item::Function(function) = item else { continue };
            if core::ptr::eq(function, selected) {
                continue;
            }
            if let Some(span) = annotated_local_initializer::parameter_initializer_mismatch(
                module, function, direct_parameter,
            ) {
                return Err(SemanticError {
                    kind: SemanticErrorKind::AnnotatedLocalInitializerTypeMismatch,
                    span,
                });
            }
        }
    }
    Ok(())
}

pub(crate) fn check_selected_mutable_local_constant_names<
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
    const MAX_CONSTANTS: usize,
>(
    module: &Module<'_, MAX_ITEMS, MAX_PARAMETERS>,
    selected: &crate::Function<'_, MAX_PARAMETERS>,
    constants: &ConstantTable<'_, MAX_CONSTANTS>,
) -> Result<(), SemanticError> {
    let Ok(body) = selected.parse_body::<MAX_PARAMETERS>() else { return Ok(()) };
    for statement in body.statements().iter().flatten() {
        let crate::BodyStatement::Local(index) = *statement else { continue };
        let Some(local) = body.locals().get(index).and_then(Option::as_ref) else { continue };
        if local.mutable
            && !selected.parameters().iter().flatten().any(|parameter| parameter.name == local.name)
            && crate::parser::flat_type_name(local.name) == Some((local.name, false))
            && let Some(name) = module.value_name(local.name)
            && checked_scalar_constant_type(module, selected, constants, name).is_some()
        {
            let offset = selected.body_expression_span.start;
            return Err(SemanticError {
                kind: SemanticErrorKind::MutableBindingShadowsConstant,
                span: crate::Span {
                    start: offset + local.name_span.start,
                    end: offset + local.name_span.end,
                },
            });
        }
    }
    Ok(())
}

pub(crate) fn check_scalar_reassignments_outside_parameter_return<
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
    const MAX_CONSTANTS: usize,
>(
    module: &Module<'_, MAX_ITEMS, MAX_PARAMETERS>,
    selected: &crate::Function<'_, MAX_PARAMETERS>,
    constants: &ConstantTable<'_, MAX_CONSTANTS>,
) -> Result<(), SemanticError> {
    // A complete body that just reads a parameter cannot reach another body.
    let Ok(body) = selected.parse_body_expression::<1>() else { return Ok(()) };
    let Some(expression) = body.expression(body.root()) else { return Ok(()) };
    let crate::ExprKind::Identifier(name) = expression.kind else { return Ok(()) };
    if !selected.parameters().iter().flatten().any(|parameter| parameter.name == name) {
        return Ok(());
    }

    let mut type_mismatch = None;
    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        if core::ptr::eq(function, selected) {
            continue;
        }
        if let Some(error) =
            immutable_scalar_reassignment::check_scalar_reassignments(module, function)
        {
            if error.kind == SemanticErrorKind::ImmutableLocalReassignment {
                return Err(error);
            }
            type_mismatch.get_or_insert(error);
        }
    }
    if let Some(error) = type_mismatch {
        return Err(error);
    }
    check_unbound_scalar_return_names(module, selected)?;
    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        if core::ptr::eq(function, selected) {
            continue;
        }
        if let Some(span) = annotated_local_initializer::scalar_local_return_mismatch(module, function, annotated_local_initializer::ScalarLocalReturn::LiteralTail) {
            return Err(SemanticError {
                kind: SemanticErrorKind::ScalarLocalReturnTypeMismatch,
                span,
            });
        }
    }
    check_scalar_constant_return_types(module, selected, constants)?;
    check_boolean_not_return_types(module, selected)?;
    check_flat_conditional_return_types(module, selected)?;
    check_u8_binary_return_types(
        module,
        selected,
        crate::BinaryOperator::Less,
        "bool",
        SemanticErrorKind::PrimitiveComparisonReturnTypeMismatch,
    )?;
    check_u8_binary_return_types(
        module,
        selected,
        crate::BinaryOperator::Add,
        "u8",
        SemanticErrorKind::PrimitiveAdditionReturnTypeMismatch,
    )?;
    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        if core::ptr::eq(function, selected) {
            continue;
        }
        if let Some(span) = annotated_local_initializer::copied_local_tail_mismatch(module, function) {
            return Err(SemanticError {
                kind: SemanticErrorKind::ScalarLocalReturnTypeMismatch,
                span,
            });
        }
    }
    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        if core::ptr::eq(function, selected) {
            continue;
        }
        if let Some(span) = annotated_local_initializer::boolean_local_not_tail_mismatch(module, function) {
            return Err(SemanticError {
                kind: SemanticErrorKind::BooleanNotReturnTypeMismatch,
                span,
            });
        }
    }
    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        if core::ptr::eq(function, selected) {
            continue;
        }
        if let Some(span) = annotated_local_initializer::scalar_local_return_mismatch(module, function, annotated_local_initializer::ScalarLocalReturn::ParameterCopyTail) {
            return Err(SemanticError {
                kind: SemanticErrorKind::ScalarLocalReturnTypeMismatch,
                span,
            });
        }
    }
    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        if core::ptr::eq(function, selected)
            || function.is_generic()
            || function.constant
            || function.unsafe_function
            || function.naked
            || function.abi != crate::FunctionAbi::Rust
        {
            continue;
        }
        let Some(return_type) = function.return_type else { continue };
        let LocalScalarTypeResolution::Resolved(expected) =
            resolve_local_signature_scalar_type(module, return_type, true)
        else { continue };
        let Ok(body) = function.parse_body_expression::<1>() else { continue };
        let Some(expression) = body.expression(body.root()) else { continue };
        let Some(actual) = local_call_arity::zero_argument_scalar_return_type(
            module, function, function.body_expression, expression.kind,
        ) else { continue };
        if actual != expected {
            let offset = function.body_expression_span.start;
            return Err(SemanticError {
                kind: SemanticErrorKind::ScalarCallReturnTypeMismatch,
                span: crate::Span {
                    start: offset + expression.span.start,
                    end: offset + expression.span.end,
                },
            });
        }
    }
    check_u8_parameter_comparison_return_types(module, selected)?;
    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        if core::ptr::eq(function, selected) {
            continue;
        }
        if let Some(span) = annotated_local_initializer::scalar_local_return_mismatch(
            module,
            function,
            annotated_local_initializer::ScalarLocalReturn::ExplicitLiteral,
        ) {
            return Err(SemanticError {
                kind: SemanticErrorKind::ScalarLocalReturnTypeMismatch,
                span,
            });
        }
    }
    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        if core::ptr::eq(function, selected) {
            continue;
        }
        if let Some(error) = local_call_arity::discarded_scalar_call_argument_mismatch(module, function) {
            return Err(error);
        }
    }
    check_scalar_constant_initializers(module, selected, constants, false)?;
    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        if core::ptr::eq(function, selected) {
            continue;
        }
        if let Some(error) = local_call_arity::constant_argument_mismatch(module, function, constants) {
            return Err(error);
        }
    }
    check_scalar_constant_initializers(module, selected, constants, true)?;
    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        if core::ptr::eq(function, selected) {
            continue;
        }
        if let Some(span) =
            annotated_local_initializer::scalar_call_initializer_mismatch(module, function, true)
        {
            return Err(SemanticError {
                kind: SemanticErrorKind::AnnotatedLocalInitializerTypeMismatch,
                span,
            });
        }
    }
    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        if core::ptr::eq(function, selected) {
            continue;
        }
        if let Some(error) =
            immutable_scalar_reassignment::check_delayed_scalar_initialization(module, function)
        {
            return Err(error);
        }
    }
    check_explicit_character_cast_operands(module, selected)?;
    check_explicit_fixed_array_index_operands(module, selected)?;
    check_resolved_integer_binary_operands(module, selected, false)?;
    check_boolean_logical_operands(module, selected)?;
    check_boolean_negation_operands(module, selected)?;
    check_resolved_integer_binary_operands(module, selected, true)?;
    check_boolean_right_shift_operands(module, selected)?;
    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        if core::ptr::eq(function, selected) {
            continue;
        }
        if let Some(error) = local_call_arity::one_u8_argument_return_mismatch(module, function) {
            return Err(error);
        }
    }
    Ok(())
}

fn check_explicit_character_cast_operands<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    selected: &crate::Function<'_, PARAMETERS>,
) -> Result<(), SemanticError> {
    if module.members().any(|(_, member)| matches!(member, crate::parser::ModuleMember::Import(_))) {
        return Ok(());
    }
    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        if core::ptr::eq(function, selected)
            || function.is_generic()
            || function.constant
            || function.unsafe_function
            || function.naked
            || function.abi != crate::FunctionAbi::Rust
        {
            continue;
        }
        let Some(return_type) = function.return_type else { continue };
        if !matches!(
            resolve_local_signature_scalar_type(module, return_type, true),
            LocalScalarTypeResolution::Resolved("char")
        )
        {
            continue;
        }
        let Ok(body) = function.parse_body::<1>() else { continue };
        let [Some(crate::BodyStatement::Return(index))] = body.statements() else { continue };
        if !body.tail_diverges || !body.tail_expression.is_empty() {
            continue;
        }
        let Some(returned) = body.returns().get(*index).and_then(Option::as_ref) else { continue };
        let Ok(tree) = returned.parse_value::<2>() else { continue };
        let Some(cast) = tree.expression(tree.root()) else { continue };
        let crate::ExprKind::Cast { operand, target: crate::CastType::Char } = cast.kind else { continue };
        let Some(operand) = tree.expression(operand) else { continue };
        let crate::ExprKind::Identifier(name) = operand.kind else { continue };
        if returned.value.get(operand.span.start..operand.span.end) != Some(name)
            || crate::parser::flat_type_name(name) != Some((name, false))
            || module.value_item(name).is_some()
            || module.binding_conflicts_with_value(name)
        {
            continue;
        }
        let mut bindings = function.parameters().iter().flatten().filter(|binding| binding.name == name);
        let Some(binding) = bindings.next() else { continue };
        if bindings.next().is_some() {
            continue;
        }
        let source = match resolve_local_signature_scalar_type(module, binding.ty, true) {
            LocalScalarTypeResolution::Resolved("bool") => crate::ScalarType::Bool,
            LocalScalarTypeResolution::Resolved("char") => crate::ScalarType::Char,
            LocalScalarTypeResolution::Resolved("u8") => crate::ScalarType::Integer(crate::IntegerType::U8),
            _ => continue,
        };
        if !crate::expression::allows_typed_char_cast(source) {
            let Some(offset) = function.body_expression_span.start.checked_add(returned.value_span.start) else {
                continue;
            };
            let (Some(start), Some(end)) = (
                offset.checked_add(cast.span.start),
                offset.checked_add(cast.span.end),
            ) else {
                continue;
            };
            return Err(SemanticError {
                kind: SemanticErrorKind::InvalidCharacterCastOperand,
                span: crate::Span { start, end },
            });
        }
    }
    Ok(())
}

fn check_explicit_fixed_array_index_operands<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    selected: &crate::Function<'_, PARAMETERS>,
) -> Result<(), SemanticError> {
    if module.members().any(|(_, member)| matches!(member, crate::parser::ModuleMember::Import(_))) {
        return Ok(());
    }
    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        if core::ptr::eq(function, selected)
            || function.is_generic()
            || function.constant
            || function.unsafe_function
            || function.naked
            || function.abi != crate::FunctionAbi::Rust
        {
            continue;
        }
        let Some(return_type) = function.return_type else { continue };
        if !matches!(
            resolve_local_signature_scalar_type(module, return_type, true),
            LocalScalarTypeResolution::Resolved("usize")
        )
        {
            continue;
        }
        let Ok(body) = function.parse_body::<1>() else { continue };
        let [Some(crate::BodyStatement::Return(return_index))] = body.statements() else { continue };
        if !body.tail_diverges || !body.tail_expression.is_empty() {
            continue;
        }
        let Some(returned) = body.returns().get(*return_index).and_then(Option::as_ref) else { continue };
        let Ok(tree) = returned.parse_value::<6>() else { continue };
        let Some(expression) = tree.expression(tree.root()) else { continue };
        let crate::ExprKind::Index { base, index: operand } = expression.kind else { continue };
        let Some(base) = tree.expression(base) else { continue };
        let crate::ExprKind::Array { elements, element_count: 3 } = base.kind else { continue };
        // The leading usize literal fixes the element type of the two remaining literals.
        if !elements.iter().take(3).enumerate().all(|(position, element)| {
            let Some(element) = element.and_then(|id| tree.expression(id)) else { return false };
            let crate::ExprKind::Integer(literal) = element.kind else { return false };
            literal.suffix == (if position == 0 { Some("usize") } else { None })
                && literal.value <= u128::from(u16::MAX)
        }) {
            continue;
        }
        let Some(operand) = tree.expression(operand) else { continue };
        let crate::ExprKind::Identifier(name) = operand.kind else { continue };
        if returned.value.get(operand.span.start..operand.span.end) != Some(name)
            || crate::parser::flat_type_name(name) != Some((name, false))
            || module.value_item(name).is_some()
            || module.binding_conflicts_with_value(name)
        {
            continue;
        }
        let mut bindings = function.parameters().iter().flatten().filter(|binding| binding.name == name);
        let Some(binding) = bindings.next() else { continue };
        if bindings.next().is_some() {
            continue;
        }
        let source = match resolve_local_signature_scalar_type(module, binding.ty, true) {
            LocalScalarTypeResolution::Resolved("bool") => crate::ScalarType::Bool,
            LocalScalarTypeResolution::Resolved("u64") => crate::ScalarType::Integer(crate::IntegerType::U64),
            LocalScalarTypeResolution::Resolved("usize") => crate::ScalarType::Integer(crate::IntegerType::Usize),
            _ => continue,
        };
        if !crate::expression::allows_typed_builtin_index(source) {
            let Some(offset) = function.body_expression_span.start.checked_add(returned.value_span.start) else {
                continue;
            };
            let (Some(start), Some(end)) = (
                offset.checked_add(operand.span.start),
                offset.checked_add(operand.span.end),
            ) else {
                continue;
            };
            return Err(SemanticError {
                kind: SemanticErrorKind::InvalidBuiltinArrayIndexOperand,
                span: crate::Span { start, end },
            });
        }
    }
    Ok(())
}

fn check_resolved_integer_binary_operands<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    selected: &crate::Function<'_, PARAMETERS>,
    addition: bool,
) -> Result<(), SemanticError> {
    if module.members().any(|(_, member)| matches!(member, crate::parser::ModuleMember::Import(_))) {
        return Ok(());
    }
    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        if core::ptr::eq(function, selected)
            || function.is_generic()
            || function.constant
            || function.unsafe_function
            || function.naked
            || function.abi != crate::FunctionAbi::Rust
        {
            continue;
        }
        let Some(result) = function.return_type else { continue };
        let expected = if addition { "u8" } else { "bool" };
        if !matches!(
            resolve_local_signature_scalar_type(module, result, false),
            LocalScalarTypeResolution::Resolved(actual) if actual == expected
        ) {
            continue;
        }
        let Ok(body) = function.parse_body_expression::<3>() else { continue };
        let Some(expression) = body.expression(body.root()) else { continue };
        let crate::ExprKind::Binary { operator, left, right } = expression.kind else { continue };
        let mismatch = match (addition, operator) {
            (true, crate::BinaryOperator::Add) => SemanticErrorKind::AdditionIntegerOperandTypeMismatch,
            (false, crate::BinaryOperator::Less | crate::BinaryOperator::Equal | crate::BinaryOperator::NotEqual) =>
                SemanticErrorKind::OrderedIntegerOperandTypeMismatch,
            _ => continue,
        };
        let parameter_type = |id| {
            let operand = body.expression(id)?;
            let crate::ExprKind::Identifier(name) = operand.kind else { return None };
            if function.body_expression.get(operand.span.start..operand.span.end) != Some(name)
                || crate::parser::flat_type_name(name) != Some((name, false))
                || module.value_item(name).is_some()
                || module.binding_conflicts_with_value(name)
            {
                return None;
            }
            let mut bindings = function.parameters().iter().flatten().filter(|binding| binding.name == name);
            let binding = bindings.next()?;
            if bindings.next().is_some() { return None; }
            let LocalScalarTypeResolution::Resolved(ty) =
                resolve_local_signature_scalar_type(module, binding.ty, false)
            else { return None };
            Some((crate::IntegerType::from_name(ty)?, operand.span))
        };
        let (Some((left, _)), Some((right, right_span))) =
            (parameter_type(left), parameter_type(right))
        else { continue };
        if crate::expression::unify_integer_operand_types(Some(left), Some(right)).is_err() {
            let offset = function.body_expression_span.start;
            let (Some(start), Some(end)) = (
                offset.checked_add(right_span.start),
                offset.checked_add(right_span.end),
            ) else { continue };
            return Err(SemanticError {
                kind: mismatch,
                span: crate::Span { start, end },
            });
        }
    }
    Ok(())
}

fn check_boolean_logical_operands<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    selected: &crate::Function<'_, PARAMETERS>,
) -> Result<(), SemanticError> {
    if module.members().any(|(_, member)| matches!(member, crate::parser::ModuleMember::Import(_))) {
        return Ok(());
    }
    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        if core::ptr::eq(function, selected)
            || function.is_generic()
            || function.constant
            || function.unsafe_function
            || function.naked
            || function.abi != crate::FunctionAbi::Rust
        {
            continue;
        }
        let Some(result) = function.return_type else { continue };
        if !matches!(
            resolve_local_signature_scalar_type(module, result, false),
            LocalScalarTypeResolution::Resolved("bool")
        ) {
            continue;
        }
        let Ok(body) = function.parse_body_expression::<3>() else { continue };
        let Some(expression) = body.expression(body.root()) else { continue };
        let crate::ExprKind::Binary { operator: crate::BinaryOperator::LogicalAnd | crate::BinaryOperator::LogicalOr, left, right } =
            expression.kind
        else { continue };
        let parameter_type = |id| {
            let operand = body.expression(id)?;
            let crate::ExprKind::Identifier(name) = operand.kind else { return None };
            if function.body_expression.get(operand.span.start..operand.span.end) != Some(name)
                || crate::parser::flat_type_name(name) != Some((name, false))
                || module.value_item(name).is_some()
                || module.binding_conflicts_with_value(name)
            {
                return None;
            }
            let mut bindings = function.parameters().iter().flatten().filter(|binding| binding.name == name);
            let binding = bindings.next()?;
            if bindings.next().is_some() { return None; }
            let LocalScalarTypeResolution::Resolved(ty) =
                resolve_local_signature_scalar_type(module, binding.ty, false)
            else { return None };
            let ty = if ty == "bool" {
                crate::ScalarType::Bool
            } else {
                crate::ScalarType::Integer(crate::IntegerType::from_name(ty)?)
            };
            Some((ty, operand.span))
        };
        let (Some(left), Some(right)) = (parameter_type(left), parameter_type(right))
        else { continue };
        if let Some((_, operand_span)) = [left, right]
            .into_iter()
            .find(|(ty, _)| !crate::expression::allows_logical_operand(*ty))
        {
            let offset = function.body_expression_span.start;
            let (Some(start), Some(end)) = (
                offset.checked_add(operand_span.start),
                offset.checked_add(operand_span.end),
            ) else { continue };
            return Err(SemanticError {
                kind: SemanticErrorKind::LogicalOperandTypeMismatch,
                span: crate::Span { start, end },
            });
        }
    }
    Ok(())
}

fn check_boolean_negation_operands<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    selected: &crate::Function<'_, PARAMETERS>,
) -> Result<(), SemanticError> {
    if module.members().any(|(_, member)| matches!(member, crate::parser::ModuleMember::Import(_))) {
        return Ok(());
    }
    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        if core::ptr::eq(function, selected)
            || function.is_generic()
            || function.constant
            || function.unsafe_function
            || function.naked
            || function.abi != crate::FunctionAbi::Rust
        {
            continue;
        }
        let Some(result) = function.return_type else { continue };
        if !matches!(
            resolve_local_signature_scalar_type(module, result, false),
            LocalScalarTypeResolution::Resolved("i8")
        ) {
            continue;
        }
        let Ok(body) = function.parse_body_expression::<2>() else { continue };
        let Some(expression) = body.expression(body.root()) else { continue };
        let crate::ExprKind::Unary { operator: crate::UnaryOperator::Negate, operand } =
            expression.kind
        else { continue };
        let Some(operand) = body.expression(operand) else { continue };
        let crate::ExprKind::Identifier(name) = operand.kind else { continue };
        if function.body_expression.get(operand.span.start..operand.span.end) != Some(name)
            || !is_unambiguous_bool_parameter(module, function, operand.kind)
        {
            continue;
        }
        let offset = function.body_expression_span.start;
        let (Some(start), Some(end)) = (
            offset.checked_add(operand.span.start),
            offset.checked_add(operand.span.end),
        ) else { continue };
        return Err(SemanticError {
            kind: SemanticErrorKind::BooleanArithmeticNegationOperand,
            span: crate::Span { start, end },
        });
    }
    Ok(())
}

fn check_boolean_right_shift_operands<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    selected: &crate::Function<'_, PARAMETERS>,
) -> Result<(), SemanticError> {
    if module.members().any(|(_, member)| matches!(member, crate::parser::ModuleMember::Import(_))) {
        return Ok(());
    }
    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        if core::ptr::eq(function, selected)
            || function.is_generic()
            || function.constant
            || function.unsafe_function
            || function.naked
            || function.abi != crate::FunctionAbi::Rust
        {
            continue;
        }
        let Some(result) = function.return_type else { continue };
        let LocalScalarTypeResolution::Resolved(result_type) =
            resolve_local_signature_scalar_type(module, result, false)
        else { continue };
        if crate::IntegerType::from_name(result_type).is_none() {
            continue;
        }
        let Ok(body) = function.parse_body_expression::<3>() else { continue };
        let Some(expression) = body.expression(body.root()) else { continue };
        let crate::ExprKind::Binary { operator: crate::BinaryOperator::ShiftRight, left, right } =
            expression.kind
        else { continue };
        let (Some(left), Some(right)) = (body.expression(left), body.expression(right))
        else { continue };
        let (crate::ExprKind::Identifier(value), crate::ExprKind::Identifier(count)) =
            (left.kind, right.kind)
        else { continue };
        if function.body_expression.get(left.span.start..left.span.end) != Some(value)
            || function.body_expression.get(right.span.start..right.span.end) != Some(count)
            || !is_unambiguous_parameter_of_type(module, function, left.kind, result_type)
            || !is_unambiguous_bool_parameter(module, function, right.kind)
        {
            continue;
        }
        let offset = function.body_expression_span.start;
        let (Some(start), Some(end)) = (
            offset.checked_add(right.span.start),
            offset.checked_add(right.span.end),
        ) else { continue };
        return Err(SemanticError {
            kind: SemanticErrorKind::BooleanRightShiftOperand,
            span: crate::Span { start, end },
        });
    }
    Ok(())
}

fn check_scalar_constant_initializers<
    const ITEMS: usize,
    const PARAMETERS: usize,
    const CONSTANTS: usize,
>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    selected: &crate::Function<'_, PARAMETERS>,
    constants: &ConstantTable<'_, CONSTANTS>,
    compare_constant: bool,
) -> Result<(), SemanticError> {
    if module.members().any(|(_, member)| matches!(member, crate::parser::ModuleMember::Import(_))) {
        return Ok(());
    }

    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        if core::ptr::eq(function, selected)
            || function.is_generic()
            || function.constant
            || function.unsafe_function
            || function.naked
            || function.abi != crate::FunctionAbi::Rust
        {
            continue;
        }
        let Ok(body) = function.parse_body::<1>() else { continue };
        let [Some(crate::BodyStatement::Local(index))] = body.statements() else { continue };
        let Some(local) = body.locals().get(*index).and_then(Option::as_ref) else { continue };
        if !local.initialized
            || local.mutable
            || local.name == "_"
            || crate::parser::flat_type_name(local.name) != Some((local.name, false))
            || function.parameters().iter().flatten().any(|parameter| parameter.name == local.name)
            || module.value_item(local.name).is_some()
            || module.binding_conflicts_with_value(local.name)
        {
            continue;
        }
        let Some(annotation) = local.ty else { continue };
        let LocalScalarTypeResolution::Resolved(expected) =
            resolve_local_signature_scalar_type(module, annotation, true)
        else { continue };

        let Ok(initializer) = local.parse_initializer::<3>() else { continue };
        let Some(expression) = initializer.expression(initializer.root()) else { continue };
        let actual = match (compare_constant, expression.kind) {
            (false, crate::ExprKind::Identifier(name)) if local.initializer == name => {
                let Some(actual) = checked_scalar_constant_type(module, function, constants, name)
                else { continue };
                actual
            }
            (
                true,
                crate::ExprKind::Binary { operator: crate::BinaryOperator::Less, left, right },
            ) => {
                let (Some(left), Some(right)) = (initializer.expression(left), initializer.expression(right))
                else { continue };
                let checked_name_type = |name, span: crate::Span| {
                    if local.initializer.get(span.start..span.end) != Some(name) {
                        return None;
                    }
                    checked_scalar_constant_type(module, function, constants, name)
                };
                let operands_checked = match (left.kind, right.kind) {
                    (crate::ExprKind::Identifier(left_name), crate::ExprKind::Identifier(right_name)) => {
                        matches!(
                            (checked_name_type(left_name, left.span), checked_name_type(right_name, right.span)),
                            (Some("u8"), Some("u8")) | (Some("i16"), Some("i16"))
                        )
                    }
                    (crate::ExprKind::Identifier(name), crate::ExprKind::Integer(literal)) => {
                        checked_name_type(name, left.span) == Some("u8")
                            && literal.suffix == Some("u8")
                            && literal.value <= u128::from(u8::MAX)
                    }
                    (crate::ExprKind::Integer(literal), crate::ExprKind::Identifier(name)) => {
                        checked_name_type(name, right.span) == Some("u8")
                            && literal.suffix == Some("u8")
                            && literal.value <= u128::from(u8::MAX)
                    }
                    _ => false,
                };
                if !operands_checked {
                    continue;
                }
                "bool"
            }
            _ => continue,
        };
        if actual != expected {
            let offset = function.body_expression_span.start + local.initializer_span.start;
            return Err(SemanticError {
                kind: SemanticErrorKind::AnnotatedLocalInitializerTypeMismatch,
                span: crate::Span {
                    start: offset + expression.span.start,
                    end: offset + expression.span.end,
                },
            });
        }
    }
    Ok(())
}

fn check_u8_parameter_comparison_return_types<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    selected: &crate::Function<'_, PARAMETERS>,
) -> Result<(), SemanticError> {
    if module.members().any(|(_, member)| matches!(member, crate::parser::ModuleMember::Import(_))) {
        return Ok(());
    }
    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        if core::ptr::eq(function, selected)
            || function.is_generic()
            || function.constant
            || function.unsafe_function
            || function.naked
            || function.abi != crate::FunctionAbi::Rust
        {
            continue;
        }
        let Some(return_type) = function.return_type else { continue };
        let LocalScalarTypeResolution::Resolved(expected) =
            resolve_local_signature_scalar_type(module, return_type, true)
        else { continue };
        if expected == "bool" {
            continue;
        }
        let Ok(body) = function.parse_body_expression::<3>() else { continue };
        let Some(expression) = body.expression(body.root()) else { continue };
        if !is_u8_parameter_less_than(module, function, &body, expression.kind) {
            continue;
        }
        let offset = function.body_expression_span.start;
        return Err(SemanticError {
            kind: SemanticErrorKind::PrimitiveComparisonReturnTypeMismatch,
            span: crate::Span {
                start: offset + expression.span.start,
                end: offset + expression.span.end,
            },
        });
    }
    Ok(())
}

fn check_boolean_not_return_types<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    selected: &crate::Function<'_, PARAMETERS>,
) -> Result<(), SemanticError> {
    if module.members().any(|(_, member)| matches!(member, crate::parser::ModuleMember::Import(_))) {
        return Ok(());
    }
    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        if core::ptr::eq(function, selected)
            || function.is_generic()
            || function.constant
            || function.unsafe_function
            || function.naked
            || function.abi != crate::FunctionAbi::Rust
        {
            continue;
        }
        let Some(return_type) = function.return_type else { continue };
        let LocalScalarTypeResolution::Resolved(expected) =
            resolve_local_signature_scalar_type(module, return_type, true)
        else { continue };
        if expected == "bool" {
            continue;
        }

        let Ok(body) = function.parse_body_expression::<2>() else { continue };
        let Some(expression) = body.expression(body.root()) else { continue };
        if !is_boolean_parameter_negation(module, function, &body, expression.kind) {
            continue;
        }

        let offset = function.body_expression_span.start;
        return Err(SemanticError {
            kind: SemanticErrorKind::BooleanNotReturnTypeMismatch,
            span: crate::Span {
                start: offset + expression.span.start,
                end: offset + expression.span.end,
            },
        });
    }
    Ok(())
}

fn is_boolean_parameter_negation<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    function: &crate::Function<'_, PARAMETERS>,
    body: &crate::ExpressionTree<'_, 2>,
    expression: crate::ExprKind<'_>,
) -> bool {
    let crate::ExprKind::Unary { operator: crate::UnaryOperator::Not, operand } = expression
    else { return false };
    let Some(operand) = body.expression(operand) else { return false };
    is_unambiguous_bool_parameter(module, function, operand.kind)
}

fn is_unambiguous_bool_parameter<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    function: &crate::Function<'_, PARAMETERS>,
    operand: crate::ExprKind<'_>,
) -> bool {
    let crate::ExprKind::Identifier(name) = operand else { return false };
    if crate::parser::flat_type_name(name) != Some((name, false))
        || module.value_item(name).is_some()
        || module.binding_conflicts_with_value(name)
    {
        return false;
    }
    let mut bindings = function.parameters().iter().flatten().filter(|binding| binding.name == name);
    let Some(binding) = bindings.next() else { return false };
    bindings.next().is_none()
        && matches!(
            resolve_local_signature_scalar_type(module, binding.ty, false),
            LocalScalarTypeResolution::Resolved("bool")
        )
}

fn check_u8_binary_return_types<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    selected: &crate::Function<'_, PARAMETERS>,
    checked_operator: crate::BinaryOperator,
    actual: &str,
    mismatch: SemanticErrorKind,
) -> Result<(), SemanticError> {
    if module.members().any(|(_, member)| matches!(member, crate::parser::ModuleMember::Import(_))) {
        return Ok(());
    }
    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        if core::ptr::eq(function, selected)
            || function.is_generic()
            || function.constant
            || function.unsafe_function
            || function.naked
            || function.abi != crate::FunctionAbi::Rust
        {
            continue;
        }
        let Some(return_type) = function.return_type else { continue };
        let LocalScalarTypeResolution::Resolved(expected) =
            resolve_local_signature_scalar_type(module, return_type, true)
        else { continue };
        if expected == actual {
            continue;
        }

        let Ok(body) = function.parse_body_expression::<3>() else { continue };
        let Some(span) = u8_parameter_literal_binary_span(module, function, &body, checked_operator)
        else { continue };

        let offset = function.body_expression_span.start;
        return Err(SemanticError {
            kind: mismatch,
            span: crate::Span {
                start: offset + span.start,
                end: offset + span.end,
            },
        });
    }
    Ok(())
}

fn u8_parameter_literal_binary_span<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    function: &crate::Function<'_, PARAMETERS>,
    body: &crate::ExpressionTree<'_, 3>,
    checked_operator: crate::BinaryOperator,
) -> Option<Span> {
    let expression = body.expression(body.root())?;
    let crate::ExprKind::Binary { operator, left, right } = expression.kind else { return None };
    if operator != checked_operator {
        return None;
    }
    let crate::ExprKind::Integer(literal) = body.expression(right)?.kind else { return None };
    if literal.suffix != Some("u8") || literal.value > u128::from(u8::MAX) {
        return None;
    }
    if !is_unambiguous_u8_parameter(module, function, body.expression(left)?.kind) {
        return None;
    }
    Some(expression.span)
}

fn is_u8_parameter_less_than<const ITEMS: usize, const PARAMETERS: usize, const NODES: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    function: &crate::Function<'_, PARAMETERS>,
    body: &crate::ExpressionTree<'_, NODES>,
    expression: crate::ExprKind<'_>,
) -> bool {
    let crate::ExprKind::Binary { operator: crate::BinaryOperator::Less, left, right } = expression
    else { return false };
    [left, right].into_iter().all(|operand| {
        body.expression(operand).is_some_and(|operand| {
            is_unambiguous_u8_parameter(module, function, operand.kind)
        })
    })
}

fn is_unambiguous_u8_parameter<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    function: &crate::Function<'_, PARAMETERS>,
    operand: crate::ExprKind<'_>,
) -> bool {
    is_unambiguous_parameter_of_type(module, function, operand, "u8")
}

fn is_unambiguous_parameter_of_type<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    function: &crate::Function<'_, PARAMETERS>,
    operand: crate::ExprKind<'_>,
    expected: &str,
) -> bool {
    let crate::ExprKind::Identifier(name) = operand else { return false };
    if crate::parser::flat_type_name(name) != Some((name, false))
        || module.value_item(name).is_some()
        || module.binding_conflicts_with_value(name)
    {
        return false;
    }
    let mut bindings = function.parameters().iter().flatten().filter(|binding| binding.name == name);
    let Some(binding) = bindings.next() else { return false };
    bindings.next().is_none()
        && matches!(
            resolve_local_signature_scalar_type(module, binding.ty, false),
            LocalScalarTypeResolution::Resolved(actual) if actual == expected
        )
}

fn check_unbound_scalar_return_names<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    selected: &crate::Function<'_, PARAMETERS>,
) -> Result<(), SemanticError> {
    if module.members().any(|(_, member)| matches!(member, crate::parser::ModuleMember::Import(_))) {
        return Ok(());
    }

    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        if core::ptr::eq(function, selected)
            || function.is_generic()
            || function.constant
            || function.unsafe_function
            || function.naked
            || function.abi != crate::FunctionAbi::Rust
        {
            continue;
        }
        let Some(ty) = function.return_type else { continue };
        if !matches!(resolve_local_signature_scalar_type(module, ty, true), LocalScalarTypeResolution::Resolved(_)) {
            continue;
        }
        let Ok(body) = function.parse_body_expression::<1>() else { continue };
        let Some(expression) = body.expression(body.root()) else { continue };
        let crate::ExprKind::Identifier(name) = expression.kind else { continue };
        let span = expression.span;
        if crate::parser::flat_type_name(name) != Some((name, false))
            || function.body_expression.get(span.start..span.end) != Some(name)
            || matches!(name, "None" | "Some" | "Ok" | "Err" | "drop" | "size_of" | "align_of" | "size_of_val" | "align_of_val")
            || function.parameters().iter().flatten().any(|parameter| parameter.name == name)
            || module.value_item(name).is_some()
            || module.binding_conflicts_with_value(name)
        {
            continue;
        }
        let offset = function.body_expression_span.start;
        return Err(SemanticError {
            kind: SemanticErrorKind::UnboundScalarReturnName,
            span: crate::Span { start: offset + span.start, end: offset + span.end },
        });
    }
    Ok(())
}

fn check_scalar_constant_return_types<
    const ITEMS: usize,
    const PARAMETERS: usize,
    const CONSTANTS: usize,
>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    selected: &crate::Function<'_, PARAMETERS>,
    constants: &ConstantTable<'_, CONSTANTS>,
) -> Result<(), SemanticError> {
    if module.members().any(|(_, member)| matches!(member, crate::parser::ModuleMember::Import(_))) {
        return Ok(());
    }
    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        if core::ptr::eq(function, selected)
            || function.is_generic()
            || function.constant
            || function.unsafe_function
            || function.naked
            || function.abi != crate::FunctionAbi::Rust
        {
            continue;
        }
        let Some(return_type) = function.return_type else { continue };
        let LocalScalarTypeResolution::Resolved(expected) =
            resolve_local_signature_scalar_type(module, return_type, true)
        else { continue };
        let Ok(body) = function.parse_body_expression::<1>() else { continue };
        let Some(expression) = body.expression(body.root()) else { continue };
        let crate::ExprKind::Identifier(name) = expression.kind else { continue };
        let span = expression.span;
        if function.body_expression.get(span.start..span.end) != Some(name) {
            continue;
        }
        let Some(declared) = checked_scalar_constant_type(module, function, constants, name)
        else { continue };
        if declared != expected {
            let offset = function.body_expression_span.start;
            return Err(SemanticError {
                kind: SemanticErrorKind::ScalarConstantReturnTypeMismatch,
                span: crate::Span { start: offset + span.start, end: offset + span.end },
            });
        }
    }
    Ok(())
}

fn checked_scalar_constant_type<
    'source,
    const ITEMS: usize,
    const PARAMETERS: usize,
    const CONSTANTS: usize,
>(
    module: &Module<'source, ITEMS, PARAMETERS>,
    function: &crate::Function<'_, PARAMETERS>,
    constants: &ConstantTable<'_, CONSTANTS>,
    name: &str,
) -> Option<&'source str> {
    if crate::parser::flat_type_name(name) != Some((name, false))
        || function.parameters().iter().flatten().any(|parameter| parameter.name == name)
    {
        return None;
    }
    let Item::Const(declaration) = module.value_item(name)? else { return None };
    let constant = constants.get(name)?;
    let LocalScalarTypeResolution::Resolved(declared) =
        resolve_local_signature_scalar_type(module, declaration.ty, true)
    else { return None };
    (constant.ty == declared).then_some(declared)
}

fn check_flat_conditional_return_types<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    selected: &crate::Function<'_, PARAMETERS>,
) -> Result<(), SemanticError> {
    if module.members().any(|(_, member)| matches!(member, crate::parser::ModuleMember::Import(_))) {
        return Ok(());
    }
    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        if core::ptr::eq(function, selected)
            || function.is_generic()
            || function.constant
            || function.unsafe_function
            || function.naked
            || function.abi != crate::FunctionAbi::Rust
        {
            continue;
        }
        let Some(return_type) = function.return_type else { continue };
        let LocalScalarTypeResolution::Resolved(expected) =
            resolve_local_signature_scalar_type(module, return_type, true)
        else { continue };
        let Ok(body) = function.parse_body_expression::<4>() else { continue };
        let Some(expression) = body.expression(body.root()) else { continue };
        let crate::ExprKind::If { condition, then_branch, else_branch } =
            expression.kind
        else { continue };
        let Some(operand) = body.expression(condition) else { continue };
        let crate::ExprKind::Identifier(name) = operand.kind else { continue };
        if crate::parser::flat_type_name(name) != Some((name, false))
            || module.value_item(name).is_some()
            || module.binding_conflicts_with_value(name)
        {
            continue;
        }
        let mut bindings = function.parameters().iter().flatten().filter(|binding| binding.name == name);
        let Some(binding) = bindings.next() else { continue };
        if bindings.next().is_some()
            || !matches!(
                resolve_local_signature_scalar_type(module, binding.ty, false),
                LocalScalarTypeResolution::Resolved("bool")
            )
        {
            continue;
        }

        let Some(then_kind) = body.expression(then_branch).map(|branch| branch.kind) else { continue };
        let Some(else_kind) = body.expression(else_branch).map(|branch| branch.kind) else { continue };
        let Some(actual) = infer_scalar_literal_type(then_kind) else { continue };
        if matches!(actual, ScalarConstantType::Integer(None))
            || infer_scalar_literal_type(else_kind) != Some(actual)
            || ScalarConstantType::from_name(expected) == Some(actual)
        {
            continue;
        }

        let offset = function.body_expression_span.start;
        return Err(SemanticError {
            kind: SemanticErrorKind::FlatConditionalReturnTypeMismatch,
            span: crate::Span {
                start: offset + expression.span.start,
                end: offset + expression.span.end,
            },
        });
    }
    Ok(())
}
