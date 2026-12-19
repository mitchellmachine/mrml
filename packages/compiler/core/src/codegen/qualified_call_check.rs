use super::{
    runtime_call_arguments_preanalysis_supported, runtime_expression_type_with_locals,
    runtime_type_from_scalar, runtime_types_compatible,
};
use crate::{
    CodegenErrorKind, ConstantResolver, ExprKind, ExpressionTree, Function, FunctionAbi,
    RuntimeCallParameter, RuntimeCallTarget, ScalarType,
};

// Only the qualified-call checker borrows this target. It is never passed to emission.
pub(crate) struct BoundQualifiedCall<'source> {
    pub(crate) owner: (usize, usize),
    pub(crate) callee: &'source str,
    pub(crate) parameter: RuntimeCallParameter<'source>,
    pub(crate) result: ScalarType,
    pub(crate) body: &'source str,
}

impl ConstantResolver for BoundQualifiedCall<'_> {
    fn resolve(&self, _: &str) -> Option<u128> {
        None
    }

    fn resolve_runtime_call<const PARAMETERS: usize>(
        &self,
        callee: &str,
        argument_count: usize,
    ) -> Option<RuntimeCallTarget<'_, PARAMETERS>> {
        if callee != self.callee || argument_count != 1 {
            return None;
        }
        let mut parameters = [None; PARAMETERS];
        *parameters.first_mut()? = Some(self.parameter);
        Some(RuntimeCallTarget {
            name: self.callee,
            parameters,
            parameter_count: 1,
            return_type: self.result,
            return_type_name: "bool",
            body_expression: self.body,
        })
    }
}

pub(crate) fn check_bound_call<const NODES: usize>(
    caller: &Function<'_, 1>,
    tree: &ExpressionTree<'_, NODES>,
    target: BoundQualifiedCall<'_>,
) -> Result<(usize, usize), CodegenErrorKind> {
    let unsupported = CodegenErrorKind::RuntimeExpressionUnsupported;
    if caller.abi != FunctionAbi::Rust
        || caller.constant
        || caller.unsafe_function
        || caller.naked
        || caller.is_generic()
        || target.parameter.ty != (ScalarType::StrReference { mutable: false })
        || target.result != ScalarType::Bool
    {
        return Err(unsupported);
    }
    let [Some(parameter)] = caller.parameters() else {
        return Err(unsupported);
    };
    let root = tree.root();
    let expression = tree.expression(root).ok_or(unsupported)?;
    let ExprKind::Call { callee, arguments, argument_count: 1 } = expression.kind else {
        return Err(unsupported);
    };
    if callee != target.callee
        || caller.body_expression.get(expression.span.start..expression.span.end)
            != Some(caller.body_expression)
    {
        return Err(unsupported);
    }
    let argument = tree.expression(arguments[0].ok_or(unsupported)?).ok_or(unsupported)?;
    if !matches!(argument.kind, ExprKind::Identifier(name) if name == parameter.name) {
        return Err(unsupported);
    }

    if !runtime_call_arguments_preanalysis_supported(caller, &target, &[], tree, root, 0)? {
        return Err(CodegenErrorKind::RuntimeTypeMismatch);
    }
    let expected = caller.return_type
        .and_then(|ty| ScalarType::from_name(ty.text))
        .ok_or(unsupported)?;
    let actual = runtime_expression_type_with_locals(caller, &target, &[], tree, root, 0)?;
    if !runtime_types_compatible(actual, runtime_type_from_scalar(expected)) {
        return Err(CodegenErrorKind::RuntimeTypeMismatch);
    }
    Ok(target.owner)
}
