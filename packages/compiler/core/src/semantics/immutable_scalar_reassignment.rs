use super::{
    infer_scalar_literal_type, resolve_local_signature_scalar_type, LocalScalarTypeResolution,
    ScalarConstantType, SemanticError, SemanticErrorKind,
};
use crate::{AssignmentOperator, BodyStatement, ExpressionParser, Function, FunctionAbi, Module, Span};

/// Checks proven scalar reassignments in a flat ordinary function body.
/// The caller owns function selection and must exclude bodies the established path checks.
pub(super) fn check_scalar_reassignments<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    function: &Function<'_, PARAMETERS>,
) -> Option<SemanticError> {
    if function.is_generic()
        || function.constant
        || function.unsafe_function
        || function.naked
        || function.abi != FunctionAbi::Rust
    {
        return None;
    }

    let body = function.parse_body::<4>().ok()?;
    let statements = body.statements();
    if !statements.iter().flatten().all(|statement| {
        matches!(statement, BodyStatement::Local(_) | BodyStatement::Assignment(_))
    }) {
        return None;
    }

    let start = function.body_expression_span.start;
    let original = |span: Span| Span { start: start + span.start, end: start + span.end };
    let mut type_mismatch = None;
    for (position, statement) in statements.iter().enumerate() {
        let Some(BodyStatement::Assignment(index)) = statement else { continue };
        let assignment = body.assignments().get(*index)?.as_ref()?;
        if assignment.operator != AssignmentOperator::Assign || assignment.projection.is_some() {
            continue;
        }
        // Look up the last visible declaration before testing its properties, including
        // declarations that shadow an earlier initialized immutable local.
        let local = statements[..position].iter().rev().flatten().find_map(|statement| {
            let BodyStatement::Local(index) = statement else { return None };
            body.locals().get(*index)?.as_ref()
                .filter(|local| local.name == assignment.binding_name())
        });
        let Some(local) = local else { continue };
        if !local.initialized || module.binding_conflicts_with_value(local.name) {
            continue;
        }
        let Some(initializer_type) = known_scalar_literal(local.initializer) else { continue };
        if let Some(annotation) = local.ty {
            let LocalScalarTypeResolution::Resolved(name) =
                resolve_local_signature_scalar_type(module, annotation, true)
            else {
                continue;
            };
            if ScalarConstantType::from_name(name) != Some(initializer_type) {
                continue;
            }
        }
        let Some(rhs_type) = known_scalar_literal(assignment.value) else { continue };
        if !local.mutable {
            if rhs_type == initializer_type {
                return Some(SemanticError {
                    kind: SemanticErrorKind::ImmutableLocalReassignment,
                    span: original(assignment.name_span),
                });
            }
            continue;
        }

        if local.ty.is_none()
            || function.parameters().iter().flatten().any(|parameter| parameter.name == local.name)
            || body.locals().iter().flatten()
                .any(|binding| binding.name == local.name && binding.name_span != local.name_span)
        {
            continue;
        }
        if rhs_type.common_type(initializer_type).is_none() {
            type_mismatch.get_or_insert(SemanticError {
                kind: SemanticErrorKind::MutableLocalAssignmentTypeMismatch,
                span: original(assignment.value_span),
            });
        }
    }
    type_mismatch
}

pub(super) fn check_delayed_scalar_initialization<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    function: &Function<'_, PARAMETERS>,
) -> Option<SemanticError> {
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
    let [Some(BodyStatement::Local(local)), Some(BodyStatement::Assignment(assignment))] =
        body.statements()
    else { return None };
    let local = body.locals().get(*local)?.as_ref()?;
    let assignment = body.assignments().get(*assignment)?.as_ref()?;
    if local.initialized
        || !local.mutable
        || local.name == "_"
        || crate::parser::flat_type_name(local.name) != Some((local.name, false))
        || function.parameters().iter().flatten().any(|parameter| parameter.name == local.name)
        || module.value_item(local.name).is_some()
        || module.binding_conflicts_with_value(local.name)
        || assignment.operator != AssignmentOperator::Assign
        || assignment.projection.is_some()
        || assignment.binding_name() != local.name
        || body.tail_diverges
        || body.tail_expression != local.name
    {
        return None;
    }

    let LocalScalarTypeResolution::Resolved(annotation) =
        resolve_local_signature_scalar_type(module, local.ty?, true)
    else { return None };
    let expected = ScalarConstantType::from_name(annotation)?;
    let actual = known_scalar_literal(assignment.value)?;
    if actual.common_type(expected).is_some() {
        return None;
    }

    let start = function.body_expression_span.start;
    Some(SemanticError {
        kind: SemanticErrorKind::MutableLocalAssignmentTypeMismatch,
        span: Span {
            start: start + assignment.value_span.start,
            end: start + assignment.value_span.end,
        },
    })
}

fn known_scalar_literal(source: &str) -> Option<ScalarConstantType> {
    let tree = ExpressionParser::<1>::new(source).parse().ok()?;
    let ty = infer_scalar_literal_type(tree.expression(tree.root())?.kind)?;
    (!matches!(ty, ScalarConstantType::Integer(None))).then_some(ty)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Item, Parser};

    fn reassignment(source: &str) -> Option<Span> {
        let module = Parser::new(source).parse_module::<4, 2>().unwrap();
        let Some(Item::Function(function)) = module.value_item("helper") else {
            panic!("expected helper function");
        };
        check_scalar_reassignments(&module, function).map(|error| error.span)
    }

    #[test]
    fn reports_the_original_assignment_target_in_the_frozen_negative() {
        let source = concat!(
            "#[mrml_abi::export(version = 1)] pub fn answer(value: u64) -> u64 { value }\n",
            "pub fn helper() -> u8 { let v = 1u8; v = 2u8; v }\n",
        );
        assert_eq!(reassignment(source), Some(Span { start: 113, end: 114 }));
        assert_eq!(reassignment("fn helper() -> u8 { let mut v = 1u8; v = 2u8; v }"), None);
    }

    #[test]
    fn uses_the_latest_preceding_binding() {
        let allowed = "fn helper() -> u8 { let v = 1u8; let mut v = v; v = 2u8; v }";
        assert_eq!(reassignment(allowed), None);
        let refused = "fn helper() -> u8 { let mut v = 1u8; let v = 1u8; v = 2u8; v }";
        let start = refused.find("v = 2u8").unwrap();
        assert_eq!(reassignment(refused), Some(Span { start, end: start + 1 }));
        let earlier = "fn helper() -> u8 { let v = 1u8; v = 2u8; let mut v = 3u8; v }";
        let start = earlier.find("v = 2u8").unwrap();
        assert_eq!(reassignment(earlier), Some(Span { start, end: start + 1 }));
    }

    #[test]
    fn defers_first_initialization_and_compound_assignment() {
        for source in [
            "fn helper() -> u8 { let v: u8; v = 2u8; v }",
            "fn helper() -> u8 { let v = 1u8; v += 2u8; v }",
        ] {
            assert_eq!(reassignment(source), None);
        }
    }
}
