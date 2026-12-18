use super::{resolve_local_signature_scalar_type, LocalScalarTypeResolution};
use crate::parser::ModuleMember;
use crate::{ExprKind, Function, FunctionAbi, Item, Lexer, Module, Span, TokenKind};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct DirectLocalCallArityError {
    pub(super) span: Span,
    pub(super) expected: usize,
    pub(super) actual: usize,
}

// Run after module-level binding validation and before selecting a body for emission.
pub(super) fn check_direct_local_call_arity<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
) -> Result<(), DirectLocalCallArityError> {
    for item in module.items().iter().flatten() {
        let Item::Function(caller) = item else { continue };
        if !has_scalar_signature(module, caller) {
            continue;
        }
        if let Some(error) = direct_call_mismatch(module, caller) {
            return Err(error);
        }
    }
    Ok(())
}

fn direct_call_mismatch<const ITEMS: usize, const PARAMETERS: usize>(
    module: &Module<'_, ITEMS, PARAMETERS>,
    caller: &Function<'_, PARAMETERS>,
) -> Option<DirectLocalCallArityError> {
    let body = caller.parse_body_expression::<32>().ok()?;
    let expression = body.expression(body.root())?;
    let ExprKind::Call { callee, argument_count, .. } = expression.kind else { return None };

    // Require an original bare callee followed by an opening parenthesis.
    let mut tokens = Lexer::new(caller.body_expression);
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

    let expected = function.parameter_count();
    let actual = argument_count;
    let offset = caller.body_expression_span.start;
    (expected != actual).then_some(DirectLocalCallArityError {
        span: Span { start: offset + expression.span.start, end: offset + expression.span.end },
        expected,
        actual,
    })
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
        assert_eq!(check_direct_local_call_arity(&module), Ok(()));

        let module = Parser::new(INVALID).parse_module::<4, 2>().unwrap();
        assert_eq!(
            check_direct_local_call_arity(&module),
            Err(DirectLocalCallArityError {
                span: Span { start: 138, end: 144 },
                expected: 1,
                actual: 0,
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
        assert_eq!(check_direct_local_call_arity(&module), Ok(()));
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
        assert_eq!(check_direct_local_call_arity(&module), Ok(()));
    }

    #[test]
    fn counts_only_parameters_of_the_named_local_function() {
        let source = concat!(
            "fn other(value: i32, extra: i32) -> i32 { value }\n",
            "fn step(value: i32) -> i32 { value }\n",
            "fn helper() -> i32 { step(1i32) }\n",
        );
        let module = Parser::new(source).parse_module::<4, 2>().unwrap();
        assert_eq!(check_direct_local_call_arity(&module), Ok(()));
    }
}
