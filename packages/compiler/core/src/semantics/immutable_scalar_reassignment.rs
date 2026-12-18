use super::{
    infer_scalar_literal_type, resolve_local_signature_scalar_type, LocalScalarTypeResolution,
    ScalarConstantType,
};
use crate::{AssignmentOperator, BodyStatement, ExpressionParser, Function, FunctionAbi, Module, Span};

/// Finds a proven immutable-local reassignment in a flat ordinary function body.
/// The caller owns function selection and must exclude bodies the established path checks.
pub(super) fn immutable_scalar_reassignment<const ITEMS: usize, const PARAMETERS: usize>(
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

    let body = function.parse_body::<4>().ok()?;
    let statements = body.statements();
    if !statements.iter().flatten().all(|statement| {
        matches!(statement, BodyStatement::Local(_) | BodyStatement::Assignment(_))
    }) {
        return None;
    }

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
        if local.mutable || !local.initialized || module.binding_conflicts_with_value(local.name) {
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
        if known_scalar_literal(assignment.value) != Some(initializer_type) {
            continue;
        }

        let start = function.body_expression_span.start;
        return Some(Span {
            start: start + assignment.name_span.start,
            end: start + assignment.name_span.end,
        });
    }
    None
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
        immutable_scalar_reassignment(&module, function)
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
