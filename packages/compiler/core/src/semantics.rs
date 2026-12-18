mod local_call_arity;

include!("semantics/implementation.rs");
include!("semantics/tests.rs");

pub(crate) fn check_direct_local_call_arity<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    module: &Module<'_, MAX_ITEMS, MAX_PARAMETERS>,
) -> Result<(), SemanticError> {
    local_call_arity::check_direct_local_call_arity(module).map_err(|error| SemanticError {
        kind: SemanticErrorKind::DirectLocalCallArityMismatch {
            expected: error.expected,
            actual: error.actual,
        },
        span: error.span,
    })
}
