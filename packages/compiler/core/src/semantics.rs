mod annotated_local_initializer;
mod immutable_scalar_reassignment;
mod local_call_arity;

include!("semantics/implementation.rs");
include!("semantics/tests.rs");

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
    Ok(())
}

pub(crate) fn check_immutable_reassignment_outside_parameter_return<
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    module: &Module<'_, MAX_ITEMS, MAX_PARAMETERS>,
    selected: &crate::Function<'_, MAX_PARAMETERS>,
) -> Result<(), SemanticError> {
    // A complete body that just reads a parameter cannot reach another body.
    let Ok(body) = selected.parse_body_expression::<1>() else { return Ok(()) };
    let Some(expression) = body.expression(body.root()) else { return Ok(()) };
    let crate::ExprKind::Identifier(name) = expression.kind else { return Ok(()) };
    if !selected.parameters().iter().flatten().any(|parameter| parameter.name == name) {
        return Ok(());
    }

    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        if core::ptr::eq(function, selected) {
            continue;
        }
        if let Some(span) =
            immutable_scalar_reassignment::immutable_scalar_reassignment(module, function)
        {
            return Err(SemanticError {
                kind: SemanticErrorKind::ImmutableLocalReassignment,
                span,
            });
        }
    }
    Ok(())
}
