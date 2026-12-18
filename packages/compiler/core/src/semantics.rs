mod annotated_local_initializer;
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
