mod closed_enum;
mod closed_record;
mod supplied_source_check;

pub use crate::parser::DeclarationNamespace;
pub use supplied_source_check::{
    BoundRootImport, CheckedRootImportGroup, HOSTED_PACKAGE_CHECK_MAX_SOURCE_BYTES,
    HostedImportGroupCheck, HostedPackageCheck, HostedPackageCheckError, HostedThreeSiblingCheck,
    RootImportGroupError, RootTypeExportError, SourceAssociation,
};

use crate::parser::InspectedModuleDeclaration;
use crate::semantics::{
    checked_integer_const_argument, const_call_parts, evaluate_scalar_const_function,
    resolve_module_scalar_type_name,
};
use crate::{
    CodegenErrorKind, CodegenOptions, ConstantResolver, ConstantTable, ExternalRecord,
    ExternalUnitEnum, ExternalUsizeConstant, Item,
    Module, ObjectError, ObjectFile, ParseErrorKind, Parser, SemanticErrorKind, SourceTraitDeclarationError,
    SourceTraitDeclarationTable, SourceTraitImplementationError, SourceTraitImplementationTable,
    SourceTraitObligationError, Span, TargetLayout, X86_64Abi, X86_64PcRelativeRelocation,
    X86_64PcRelativeRelocationKind, X86_64ReadonlyRelocation, analyze_constants,
    compile_x86_64_naked_relocatable, compile_x86_64_runtime_function_with_options,
    emit_elf64_x86_64, emit_elf64_x86_64_with_readonly_data, emit_elf64_x86_64_with_relocations,
    emit_x86_64_coff, emit_x86_64_coff_with_readonly_data, emit_x86_64_coff_with_relocations,
};

struct PipelineResolver<
    'module,
    'source,
    const MAX_CONSTANTS: usize,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
> {
    module: &'module Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    constants: &'module ConstantTable<'source, MAX_CONSTANTS>,
    target: TargetLayout,
}

impl<const MAX_CONSTANTS: usize, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>
    ConstantResolver for PipelineResolver<'_, '_, MAX_CONSTANTS, MAX_ITEMS, MAX_PARAMETERS>
{
    fn resolve(&self, name: &str) -> Option<u128> {
        self.constants.resolve(self.module.value_name(name)?)
    }

    fn resolve_type(&self, name: &str) -> Option<crate::IntegerType> {
        self.constants.resolve_type(self.module.value_name(name)?)
    }

    fn resolve_type_size(&self, name: &str, pointer_bits: u8) -> Option<u128> {
        crate::semantics::resolve_module_type_size(
            self.module,
            name,
            self.target.for_pointer_bits(pointer_bits)?,
            &|name| self.constants.resolve(name),
        )
    }

    fn resolve_type_alignment(&self, name: &str, pointer_bits: u8) -> Option<u128> {
        crate::semantics::resolve_module_type_alignment(
            self.module,
            name,
            self.target.for_pointer_bits(pointer_bits)?,
            &|name| self.constants.resolve(name),
        )
    }

    fn resolve_field_offset(&self, name: &str, fields: &str, pointer_bits: u8) -> Option<u128> {
        crate::semantics::resolve_module_field_offset(
            self.module,
            name,
            fields,
            self.target.for_pointer_bits(pointer_bits)?,
            &|name| self.constants.resolve(name),
        )
    }

    fn resolves_external_core(&self) -> bool {
        self.module.resolves_external_core()
    }

    fn resolve_derived_enum_clone(&self, receiver: &str) -> Option<(crate::IntegerType, u128)> {
        use crate::parser::EnumVariantForm;
        use crate::semantics::{ResolvedSourceType, enum_variant_operand, resolve_module_type_name};

        let (name, variant, EnumVariantForm::Unit) = enum_variant_operand(receiver)? else {
            return None;
        };
        let ResolvedSourceType::Enum(declaration) = resolve_module_type_name(self.module, name).ok()?
        else {
            return None;
        };
        // This subset has no trait method lookup for a competing in-scope clone.
        if !declaration.derived_clone
            || self.module.items().iter().flatten().any(|item| {
                matches!(item, Item::Trait(trait_declaration)
                    if trait_declaration.methods().iter().flatten().any(|method| method.name == "clone" && method.receiver.is_some()))
            })
        {
            return None;
        }
        let (representation, discriminant, EnumVariantForm::Unit) =
            declaration.variant_discriminant(variant)?
        else {
            return None;
        };
        Some((representation, discriminant))
    }

    fn resolves_bool(&self, name: &str) -> bool {
        self.module
            .value_name(name)
            .is_some_and(|name| self.constants.resolves_bool(name))
    }

    fn resolve_call(&self, name: &str, arguments: &[u128]) -> Option<u128> {
        evaluate_scalar_const_function(
            self.module,
            self.constants,
            self.target,
            self.module.value_name(name)?,
            arguments,
        )
    }

    fn resolve_call_type(&self, name: &str, argument_count: usize) -> Option<crate::IntegerType> {
        let name = self.module.value_name(name)?;
        self.module
            .items()
            .iter()
            .flatten()
            .find_map(|item| match item {
                Item::Function(function)
                    if function.name == name
                        && function.constant
                        && !function.unsafe_function
                        && function.abi == crate::FunctionAbi::Rust
                        && function.parameter_count() == argument_count =>
                {
                    function
                        .return_type
                        .and_then(|return_type| {
                            resolve_module_scalar_type_name(self.module, return_type.text).ok()
                        })
                        .and_then(crate::IntegerType::from_name)
                }
                _ => None,
            })
    }

    fn resolve_call_parameter_type(
        &self,
        name: &str,
        argument_count: usize,
        parameter_index: usize,
    ) -> Option<crate::IntegerType> {
        let name = self.module.value_name(name)?;
        self.module
            .items()
            .iter()
            .flatten()
            .find_map(|item| match item {
                Item::Function(function)
                    if function.name == name
                        && function.constant
                        && !function.unsafe_function
                        && function.abi == crate::FunctionAbi::Rust
                        && function.parameter_count() == argument_count =>
                {
                    function
                        .parameters()
                        .get(parameter_index)
                        .copied()
                        .flatten()
                        .and_then(|parameter| {
                            resolve_module_scalar_type_name(self.module, parameter.ty.text).ok()
                        })
                        .and_then(crate::IntegerType::from_name)
                }
                _ => None,
            })
    }

    fn call_resolves_bool(&self, name: &str, argument_count: usize) -> bool {
        let Some(name) = self.module.value_name(name) else {
            return false;
        };
        self.module.items().iter().flatten().any(|item| {
            matches!(item, Item::Function(function)
                if function.name == name
                    && function.constant
                    && !function.unsafe_function
                    && function.abi == crate::FunctionAbi::Rust
                    && function.parameter_count() == argument_count
                    && function.return_type.and_then(|return_type| {
                        resolve_module_scalar_type_name(self.module, return_type.text).ok()
                    }) == Some("bool"))
        })
    }

    fn resolves_direct_const_integer_call(&self, name: &str, argument_count: usize) -> bool {
        if crate::parser::flat_type_name(name) != Some((name, false))
            || self.module.value_name(name) != Some(name)
            || self.resolve_call_type(name, argument_count).is_none()
        {
            return false;
        }
        self.module.items().iter().flatten().any(|item| {
            matches!(item, Item::Function(function)
                if function.name == name
                    && function.constant
                    && !function.is_generic()
                    && !function.unsafe_function
                    && function.abi == crate::FunctionAbi::Rust
                    && function.parameter_count() == argument_count)
        })
    }

    fn resolves_direct_const_bool_call(&self, name: &str, argument_count: usize) -> bool {
        if crate::parser::flat_type_name(name) != Some((name, false))
            || self.module.value_name(name) != Some(name)
        {
            return false;
        }
        self.module.items().iter().flatten().any(|item| {
            matches!(item, Item::Function(function)
                if function.name == name
                    && function.constant
                    && !function.is_generic()
                    && !function.unsafe_function
                    && function.abi == crate::FunctionAbi::Rust
                    && function.parameter_count() == argument_count
                    && function.return_type.and_then(|return_type| {
                        resolve_module_scalar_type_name(self.module, return_type.text).ok()
                    }) == Some("bool"))
        })
    }

    fn runtime_const_argument(
        &self,
        callee: &str,
        argument_count: usize,
    ) -> Result<Option<(&str, crate::IntegerType, u64)>, CodegenErrorKind> {
        let Some(function) = self.local_runtime_function(callee, argument_count) else {
            return Ok(None);
        };
        let argument =
            checked_integer_const_argument(function, callee, Some(self.target.pointer_bits()))
            .map_err(|kind| match kind {
                SemanticErrorKind::LocalConstGenericArgumentCount => CodegenErrorKind::Expression(
                    crate::ExpressionErrorKind::LocalConstGenericArgumentCount,
                ),
                SemanticErrorKind::ConstantOutOfRange => CodegenErrorKind::ValueOutOfRange,
                _ => CodegenErrorKind::LocalConstGenericArgumentType,
            })?;
        argument
            .map(|(name, ty, value)| {
                u64::try_from(value)
                    .map(|value| (name, ty, value))
                    .map_err(|_| CodegenErrorKind::ValueOutOfRange)
            })
            .transpose()
    }

    fn resolve_runtime_call<const CALL_PARAMETERS: usize>(
        &self,
        name: &str,
        argument_count: usize,
    ) -> Option<crate::RuntimeCallTarget<'_, CALL_PARAMETERS>> {
        if argument_count > CALL_PARAMETERS {
            return None;
        }
        let function = self.local_runtime_function(name, argument_count)?;
        let return_type_name = function
            .return_type
            .map_or("()", |ty| runtime_type_name(self.module, ty.text));
        let return_type = crate::ScalarType::from_name(return_type_name)?;
        let mut parameters = [None; CALL_PARAMETERS];
        for (index, parameter) in function.parameters().iter().flatten().enumerate() {
            let parameter_type = match crate::semantics::resolve_module_type_name(
                self.module, parameter.ty.text,
            ) {
                Ok(crate::semantics::ResolvedSourceType::Scalar(name)) => name,
                Ok(crate::semantics::ResolvedSourceType::Array {
                    source,
                    alias_index: Some(_),
                    ..
                }) => source,
                _ => parameter.ty.text,
            };
            let ty = crate::ScalarType::from_name(parameter_type)?;
            if ty == crate::ScalarType::Never {
                return None;
            }
            parameters[index] = Some(crate::RuntimeCallParameter {
                name: parameter.name,
                ty,
            });
        }
        Some(crate::RuntimeCallTarget {
            name: function.name,
            parameters,
            parameter_count: argument_count,
            return_type,
            return_type_name,
            body_expression: function.body_expression,
        })
    }

    fn runtime_call_body_origin(
        &self,
        name: &str,
        argument_count: usize,
        body: &str,
    ) -> Option<crate::Span> {
        let function = self.local_runtime_function(name, argument_count)?;
        let span = function.body_expression_span;
        (core::ptr::eq(function.body_expression, body)
            && span.end.checked_sub(span.start) == Some(body.len()))
            .then_some(span)
    }
}

impl<'source, const MAX_CONSTANTS: usize, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>
    PipelineResolver<'_, 'source, MAX_CONSTANTS, MAX_ITEMS, MAX_PARAMETERS>
{
    fn local_runtime_function(
        &self,
        callee: &str,
        argument_count: usize,
    ) -> Option<&crate::Function<'source, MAX_PARAMETERS>> {
        let name = self.module.value_name(const_call_parts(callee).0)?;
        self.module.items().iter().flatten().find_map(|item| match item {
            Item::Function(function)
                if function.name == name
                    && !function.constant
                    && !function.unsafe_function
                    && function.abi == crate::FunctionAbi::Rust
                    && function.parameter_count() == argument_count =>
            {
                Some(function)
            }
            _ => None,
        })
    }
}

fn runtime_type_name<'source, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    name: &'source str,
) -> &'source str {
    resolve_module_scalar_type_name(module, name).unwrap_or(name)
}

pub use crate::object_format::ObjectFormat;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompileErrorKind {
    Parse(ParseErrorKind),
    Semantic(SemanticErrorKind),
    TraitDeclaration(SourceTraitDeclarationError),
    TraitImplementation(SourceTraitImplementationError),
    TraitObligation(SourceTraitObligationError),
    FunctionNotFound,
    Codegen(CodegenErrorKind),
    Object(ObjectError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompileError {
    pub kind: CompileErrorKind,
    pub span: Option<Span>,
}

impl CompileError {
    pub const fn message(&self) -> &'static str {
        match self.kind {
            CompileErrorKind::Parse(ParseErrorKind::InvalidLoopLabel)
            | CompileErrorKind::Semantic(SemanticErrorKind::Expression(
                crate::ExpressionErrorKind::InvalidLoopLabel,
            ))
            | CompileErrorKind::Codegen(CodegenErrorKind::Expression(
                crate::ExpressionErrorKind::InvalidLoopLabel,
            )) => "use a valid identifier or raw identifier for this loop label",
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedHigherRankedWherePredicate) => {
                "higher-ranked where predicates are outside the supported source subset"
            }
            CompileErrorKind::Parse(ParseErrorKind::TooManyTraitMethods) => {
                "too many methods in this trait declaration"
            }
            CompileErrorKind::Parse(ParseErrorKind::TooManyAssociatedConstants) => {
                "too many associated constants in this trait or implementation"
            }
            CompileErrorKind::Parse(ParseErrorKind::DuplicateTraitValue) => {
                "a method or associated constant with this name is already present"
            }
            CompileErrorKind::Parse(ParseErrorKind::DuplicateTraitMethod) => {
                "a method with this name is already present"
            }
            CompileErrorKind::Parse(ParseErrorKind::DuplicateMethodGenericParameter) => {
                "this generic parameter is already declared in the method or its trait"
            }
            CompileErrorKind::Parse(ParseErrorKind::InvalidMethodLifetimeParameter) => {
                "this lifetime name cannot be declared as a parameter"
            }
            CompileErrorKind::Parse(ParseErrorKind::MethodLifetimeParameterAfterType) => {
                "declare method lifetime parameters before type parameters"
            }
            CompileErrorKind::Parse(ParseErrorKind::UnknownMethodLifetime) => {
                "this lifetime is not declared in the method signature"
            }
            CompileErrorKind::Parse(ParseErrorKind::MethodResultLifetimeRequired) => {
                "give the result reference a lifetime because it cannot be inferred from these inputs"
            }
            CompileErrorKind::Parse(ParseErrorKind::MethodLocalMustBeReturned) => {
                "return the initialized local directly in this checked method body"
            }
            CompileErrorKind::Parse(ParseErrorKind::MutableMethodBindingRequiresBody) => {
                "a mutable method binding requires a method body"
            }
            CompileErrorKind::Parse(ParseErrorKind::GroupedMethodBindingRequiresBody) => {
                "a parenthesized method parameter binding requires a method body"
            }
            CompileErrorKind::Parse(ParseErrorKind::MutableWildcardMethodParameter) => {
                "use a named method parameter with mut"
            }
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedTraitDefaultBody) => {
                "supported method bodies can return unit, a scalar literal, a named input, or a supported unary or binary expression"
            }
            CompileErrorKind::Parse(ParseErrorKind::DuplicateMethodParameterBinding) => {
                "this parameter name is already bound in the method"
            }
            CompileErrorKind::Parse(ParseErrorKind::ExpectedTypeAliasEquals) => {
                "expected `=` after the type alias name"
            }
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedGenericTypeAlias) => {
                "generic type alias declarations are not supported"
            }
            CompileErrorKind::Parse(ParseErrorKind::ExpectedTypeAliasTarget) => {
                "expected a type after `=` in the type alias"
            }
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedScalarTypeAlias) => {
                "expected a simple type alias with a non-primitive name"
            }
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedAssociatedTypeBound) => {
                "expected Sized or ?Sized for this associated type bound"
            }
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedTraitPath) => {
                "expected a local trait or a supported core::marker::Sized path"
            }
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedRelaxedTraitBound) => {
                "only Rust's implicit Sized bound can be relaxed, once"
            }
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedPublicUseTarget) => {
                "public re-exports currently require at least one supported public binding"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::LocalConstGenericArgumentCount)
            | CompileErrorKind::Semantic(SemanticErrorKind::Expression(
                crate::ExpressionErrorKind::LocalConstGenericArgumentCount,
            ))
            | CompileErrorKind::Codegen(CodegenErrorKind::Expression(
                crate::ExpressionErrorKind::LocalConstGenericArgumentCount,
            )) => "expected exactly one explicit const argument for a supported local function",
            CompileErrorKind::Semantic(SemanticErrorKind::LocalConstGenericArgumentType)
            | CompileErrorKind::Codegen(CodegenErrorKind::LocalConstGenericArgumentType) => {
                "const argument does not match the declared integer parameter type"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::Expression(
                crate::ExpressionErrorKind::UnsupportedLocalConstGenericArgument,
            )) => "expected a literal const argument in a local const function call",
            CompileErrorKind::Semantic(SemanticErrorKind::UnsupportedGenericFunction) => {
                "function generic parameters parsed successfully, but hosted compilation requires monomorphization"
            }
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedUsePath) => {
                "expected a local alias, a supported unit enum variant, an explicitly supplied external declaration, or a supported `core` import"
            }
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedExternalRecordDeclaration) => {
                "expected a standalone public Copy struct with uniform scalar fields or a single public Boolean field with inherent constants"
            }
            CompileErrorKind::Parse(ParseErrorKind::ExternalRecordTargetMismatch) => {
                "external struct declaration was checked for a different target"
            }
            CompileErrorKind::Parse(ParseErrorKind::UnresolvedExternalConstantDependency) => {
                "external usize constant references a name missing from its supplied crate declarations"
            }
            CompileErrorKind::Parse(ParseErrorKind::CyclicExternalConstantDependency) => {
                "cycle in external usize constant dependencies"
            }
            CompileErrorKind::Parse(ParseErrorKind::TooManyExternalConstantInputs) => {
                "too many explicitly supplied external constant declarations"
            }
            CompileErrorKind::Parse(ParseErrorKind::ExternalConstantTargetMismatch) => {
                "the external constant declaration was checked for a different target"
            }
            CompileErrorKind::Parse(ParseErrorKind::DuplicateExternalConstantInput) => {
                "the external constant declaration duplicates a supplied crate and name"
            }
            CompileErrorKind::Parse(ParseErrorKind::TooManyExternalEnumInputs) => {
                "too many explicitly supplied external enum declarations"
            }
            CompileErrorKind::Parse(ParseErrorKind::TooManyExternalRecordInputs) => {
                "too many explicitly supplied external record declarations"
            }
            CompileErrorKind::Parse(ParseErrorKind::DuplicateExternalTypeInput) => {
                "two external type inputs declare the same crate and type name"
            }
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedExternCrate) => {
                "external crate loading requires the pinned Rust compiler"
            }
            CompileErrorKind::Parse(ParseErrorKind::TooManyItems) => {
                "this source exceeds the experimental compiler's module item and import limit. Use the pinned Rust compiler for this source"
            }
            CompileErrorKind::Parse(ParseErrorKind::TooManyImports) => {
                "this source exceeds the experimental compiler's hosted import limit. Use the pinned Rust compiler for this source"
            }
            CompileErrorKind::Parse(ParseErrorKind::TooManyDeclarations) => {
                "this source exceeds the experimental compiler's hosted declaration limit. Use the pinned Rust compiler for this source"
            }
            CompileErrorKind::Parse(ParseErrorKind::ExpectedUseSeparator) => {
                "expected `,` or `}` after an import alias"
            }
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedVisibilityScope) => {
                "expected `crate` or `self` as the visibility scope in the root module"
            }
            CompileErrorKind::Parse(ParseErrorKind::ExpectedVisibilityDelimiter) => {
                "expected `)` after the root visibility scope"
            }
            CompileErrorKind::Parse(ParseErrorKind::InvalidDeriveAttribute) => {
                "expected #[derive(...)] with the trait list in parentheses"
            }
            CompileErrorKind::Parse(ParseErrorKind::DeriveRequiresDataDeclaration) => {
                "derive attributes require a struct or enum in this compiler"
            }
            CompileErrorKind::Parse(ParseErrorKind::DeriveCloneRequiresFieldlessEnum) => {
                "Clone derive currently requires an enum with only unit variants"
            }
            CompileErrorKind::Parse(ParseErrorKind::DuplicateCloneImplementation) => {
                "conflicting implementations of the built-in Clone trait"
            }
            CompileErrorKind::Codegen(CodegenErrorKind::UnsupportedDerivedClone)
            | CompileErrorKind::Codegen(CodegenErrorKind::Expression(
                crate::ExpressionErrorKind::UnsupportedDerivedClone,
            )) => {
                "derived enum clone requires a unit variant with #[derive(Clone)] and an integer cast"
            }
            CompileErrorKind::Codegen(CodegenErrorKind::NonConstDerivedClone)
            | CompileErrorKind::Codegen(CodegenErrorKind::Expression(
                crate::ExpressionErrorKind::NonConstDerivedClone,
            ))
            | CompileErrorKind::Semantic(SemanticErrorKind::Expression(
                crate::ExpressionErrorKind::NonConstDerivedClone,
            )) => "cannot call a derived Clone method in a constant expression",
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedDeriveExpansion) => {
                "derive expansion requires the pinned Rust compiler"
            }
            CompileErrorKind::Parse(ParseErrorKind::ExpectedConfigurationPredicateSeparator) => {
                "expected a comma or closing parenthesis after the configuration predicate"
            }
            CompileErrorKind::Parse(ParseErrorKind::ExpectedFeatureString) => {
                "expected a Rust string literal after feature ="
            }
            CompileErrorKind::Parse(ParseErrorKind::InvalidConfigurationPredicate)
            | CompileErrorKind::Semantic(SemanticErrorKind::Expression(
                crate::ExpressionErrorKind::InvalidConfigurationPredicate,
            )) => {
                "expected one configuration predicate with valid operands"
            }
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedConfigurationPredicate)
            | CompileErrorKind::Semantic(SemanticErrorKind::Expression(
                crate::ExpressionErrorKind::UnsupportedConfigurationPredicate,
            )) => {
                "supported configuration predicates use Boolean literals, `test`, `windows`, `unix`, `target_arch`, `target_endian`, `target_pointer_width`, `target_os`, `target_family`, `all`, `any`, or `not`"
            }
            CompileErrorKind::Parse(ParseErrorKind::ConfigurationTargetRequired)
            | CompileErrorKind::Semantic(SemanticErrorKind::Expression(
                crate::ExpressionErrorKind::ConfigurationTargetRequired,
            )) => {
                "this configuration predicate requires an explicit target with the requested property"
            }
            CompileErrorKind::Parse(ParseErrorKind::UnexpectedCrateFlagValue) => {
                "`no_std` and `no_main` do not take a value"
            }
            CompileErrorKind::Parse(ParseErrorKind::InvalidConditionalAttribute) => {
                "expected `cfg_attr(predicate, attributes...)`"
            }
            CompileErrorKind::Parse(ParseErrorKind::ExpectedInlineAttributeClose) => {
                "expected `]` to close the `inline` attribute"
            }
            CompileErrorKind::Parse(ParseErrorKind::InvalidInlineMode) => {
                "expected one inline mode, `always` or `never`"
            }
            CompileErrorKind::Parse(ParseErrorKind::InlineRequiresFunction) => {
                "`#[inline]` requires a function declaration"
            }
            CompileErrorKind::Parse(ParseErrorKind::InlineOnNakedFunction) => {
                "`#[inline]` is incompatible with `#[unsafe(naked)]`"
            }
            CompileErrorKind::Parse(ParseErrorKind::ExpectedInlineModeClose) => {
                "expected `)` after the `inline` mode"
            }
            CompileErrorKind::Parse(ParseErrorKind::InvalidColdHint) => {
                "use `#[cold]` without arguments"
            }
            CompileErrorKind::Parse(ParseErrorKind::ColdRequiresFunction) => {
                "`#[cold]` requires a function declaration"
            }
            CompileErrorKind::Parse(ParseErrorKind::OptimizationHintRequiresMethodBody) => {
                "apply this optimization hint to a method with a body"
            }
            CompileErrorKind::Parse(ParseErrorKind::InvalidExportName) => {
                "expected `export_name = \"name\"` with a nonempty raw or unescaped string"
            }
            CompileErrorKind::Parse(ParseErrorKind::ExportNameRequiresFunction) => {
                "`export_name` requires a supported function declaration"
            }
            CompileErrorKind::Parse(ParseErrorKind::ConflictingExportName) => {
                "conflicting export name attributes"
            }
            CompileErrorKind::Parse(ParseErrorKind::ExpectedFunctionName) => {
                "expected a name after `fn`"
            }
            CompileErrorKind::Parse(ParseErrorKind::ExpectedTraitName) => {
                "expected a name after `trait`"
            }
            CompileErrorKind::Parse(ParseErrorKind::ExpectedIdentifier) => "expected an identifier",
            CompileErrorKind::Parse(ParseErrorKind::TypeParameterUsedAsTrait) => {
                "type parameter cannot be used as a trait"
            }
            CompileErrorKind::Parse(ParseErrorKind::ExpectedInitializer) => {
                "expected an initializer expression"
            }
            CompileErrorKind::Parse(ParseErrorKind::ExpectedSemicolon) => "expected `;`",
            CompileErrorKind::Parse(ParseErrorKind::ExpectedFunctionParameterListOpen) => {
                "expected `(` to start the function parameter list"
            }
            CompileErrorKind::Parse(ParseErrorKind::ExpectedFunctionParameterListClose) => {
                "expected `)` to close the function parameter list"
            }
            CompileErrorKind::Parse(ParseErrorKind::ExpectedFunctionReturnType) => {
                "expected a return type after `->`"
            }
            CompileErrorKind::Parse(ParseErrorKind::ExpectedFunctionBody) => {
                "expected `{` to start the function body"
            }
            CompileErrorKind::Parse(ParseErrorKind::ExpectedStructFieldColon) => {
                "expected `:` after the struct field name"
            }
            CompileErrorKind::Parse(ParseErrorKind::ExpectedStructFieldSeparator) => {
                "expected a comma between struct fields"
            }
            CompileErrorKind::Parse(ParseErrorKind::ExpectedEnumVariantFieldSeparator) => {
                "expected a comma between enum variant fields"
            }
            CompileErrorKind::Parse(ParseErrorKind::ExpectedStructRepresentation) => {
                "expected Rust, C, transparent, align(N), packed, packed(N), or an integer representation"
            }
            CompileErrorKind::Parse(ParseErrorKind::InvalidRepresentationAlignment) => {
                "expected an unsuffixed power-of-two alignment from 1 to 2^29"
            }
            CompileErrorKind::Parse(ParseErrorKind::ConflictingPackedRepresentation) => {
                "conflicting packed representation hints"
            }
            CompileErrorKind::Parse(ParseErrorKind::ConflictingPackedAndAlignedRepresentation) => {
                "a struct cannot combine packed and align representation hints"
            }
            CompileErrorKind::Parse(ParseErrorKind::RepresentationRequiresStruct) => {
                "the representation hint requires a struct or a compatible enum declaration"
            }
            CompileErrorKind::Parse(ParseErrorKind::DuplicateStructField) => {
                "struct field name already declared"
            }
            CompileErrorKind::Parse(ParseErrorKind::TooManyStructFields) => {
                "struct declaration exceeds the supported field count"
            }
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedInherentRecordImpl) => {
                "this inherent impl supports only constants of the form `const NAME: Self = Self { field: true };`"
            }
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedInherentRecordOwner) => {
                "the inherent constants must belong to a local named struct"
            }
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedInherentRecordField) => {
                "initialize the struct's single named bool field"
            }
            CompileErrorKind::Parse(ParseErrorKind::DuplicateInherentConstant) => {
                "an inherent constant with this name is already declared on this struct"
            }
            CompileErrorKind::Parse(ParseErrorKind::TooManyInherentConstants) => {
                "this impl exceeds the supported number of inherent constants"
            }
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedForeignCDeclaration) => {
                "expected one safe zero-argument function declaration in this C foreign block"
            }
            CompileErrorKind::Parse(ParseErrorKind::Lexical(crate::LexError {
                kind: crate::LexErrorKind::UnterminatedBlockComment,
                ..
            })) => "unterminated block comment: expected a closing `*/`",
            CompileErrorKind::Parse(ParseErrorKind::UnexpectedClosingDelimiter) => {
                "unexpected closing delimiter"
            }
            CompileErrorKind::Parse(ParseErrorKind::UnterminatedDelimiter) => {
                "missing closing delimiter"
            }
            CompileErrorKind::Parse(kind) => match kind.aggregate_declaration_message() {
                Some(message) => message,
                None => "source parsing failed",
            },
            CompileErrorKind::Semantic(SemanticErrorKind::Expression(
                crate::ExpressionErrorKind::InvalidIntegerRadixPrefix,
            ))
            | CompileErrorKind::Codegen(CodegenErrorKind::Expression(
                crate::ExpressionErrorKind::InvalidIntegerRadixPrefix,
            )) => "use a lowercase integer base prefix: `0x`, `0o`, or `0b`",
            CompileErrorKind::Semantic(SemanticErrorKind::Expression(
                crate::ExpressionErrorKind::InvalidRangeBounds,
            ))
            | CompileErrorKind::Codegen(CodegenErrorKind::Expression(
                crate::ExpressionErrorKind::InvalidRangeBounds,
            ))
            | CompileErrorKind::Codegen(CodegenErrorKind::InvalidRangeBounds)
            | CompileErrorKind::Semantic(SemanticErrorKind::Execution(
                crate::ExecutionError::Arithmetic(crate::ConstEvalError::InvalidRangeBounds),
            ))
            | CompileErrorKind::Codegen(CodegenErrorKind::Execution(
                crate::ExecutionError::Arithmetic(crate::ConstEvalError::InvalidRangeBounds),
            )) => "range pattern bounds are reversed or the exclusive range is empty",
            CompileErrorKind::Semantic(SemanticErrorKind::Expression(
                crate::ExpressionErrorKind::InvalidRangeType,
            ))
            | CompileErrorKind::Codegen(CodegenErrorKind::Expression(
                crate::ExpressionErrorKind::InvalidRangeType,
            ))
            | CompileErrorKind::Codegen(CodegenErrorKind::InvalidRangeType)
            | CompileErrorKind::Semantic(SemanticErrorKind::Execution(
                crate::ExecutionError::Arithmetic(crate::ConstEvalError::InvalidRangeType),
            ))
            | CompileErrorKind::Codegen(CodegenErrorKind::Execution(
                crate::ExecutionError::Arithmetic(crate::ConstEvalError::InvalidRangeType),
            )) => "range pattern bounds require the same integer or character type",
            CompileErrorKind::Codegen(CodegenErrorKind::RangeEndpointOutOfRange) => {
                "range pattern endpoint is outside the matched value's type"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::Execution(
                crate::ExecutionError::BooleanOperandTypeMismatch,
            ))
            | CompileErrorKind::Codegen(CodegenErrorKind::Execution(
                crate::ExecutionError::BooleanOperandTypeMismatch,
            )) => "conditions and logical operands must have type `bool`",
            CompileErrorKind::Semantic(SemanticErrorKind::Execution(
                crate::ExecutionError::IntegerResultTypeMismatch,
            )) => {
                "constant result must match the declared integer type. Use an explicit cast to convert it"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::ScalarParameterReturnTypeMismatch) => {
                "returned parameter type does not match the declared return type"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::BooleanLiteralReturnTypeMismatch) => {
                "returned Boolean literal does not match the declared return type"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::CharacterLiteralReturnTypeMismatch) => {
                "returned character literal type does not match the declared return type"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::IntegerLiteralReturnTypeMismatch) => {
                "returned integer literal type does not match the declared return type"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::DuplicateDefinition) => {
                "name already defined in this namespace"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::Expression(
                crate::ExpressionErrorKind::ExpectedInlineConstType
                | crate::ExpressionErrorKind::UnsupportedInlineConstType,
            )) => "the const binding annotation must resolve to a supported scalar type",
            CompileErrorKind::Semantic(SemanticErrorKind::Expression(
                crate::ExpressionErrorKind::UnsupportedInlineConstBindingPattern,
            )) => "this name resolves to a constant, static, or struct constructor. Use a local binding name",
            CompileErrorKind::Semantic(SemanticErrorKind::UnsupportedParameterPattern) => {
                "this parameter name resolves to a constant, static, or struct constructor. Use a binding name"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::UnknownUseTarget) => {
                "expected a local function, constant, static, type alias, struct, enum, or trait as import target"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::PrimitiveTypeImportShadow) => {
                "importing a type under a primitive type name is unsupported"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::CyclicImport) => {
                "cycle in local import aliases"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::UnsupportedSizeOfType) => {
                "unknown or unsupported type in size_of"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::UnsupportedAlignOfType) => {
                "unknown or unsupported type in align_of"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::UnknownEnumVariant) => {
                "enum variant is not declared"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::InvalidEnumVariantConstructor) => {
                "use () for an empty tuple variant or {} for a fieldless variant"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::EnumVariantCastRequiresFieldlessEnum) => {
                "an enum-to-integer cast requires a fieldless enum with explicit discriminants only on unit variants"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::UnsupportedOffsetOfField) => {
                "unknown field or unsupported struct layout in offset_of"
            }
            CompileErrorKind::Semantic(
                SemanticErrorKind::ShadowedCoreLayoutPath
                | SemanticErrorKind::ShadowedCorePrimitivePath,
            ) => "local type name `core` shadows this path. Use `::core` for the external crate",
            CompileErrorKind::Semantic(SemanticErrorKind::UnsupportedForeignCResultType) => {
                "the C foreign function result must resolve to a local repr(C) record"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::UnsupportedStructFieldType) => {
                "unknown or unsupported struct field type"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::TransparentLayoutRequiresHostedTarget) => {
                "transparent struct layout requires the hosted x86-64 target"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::TooManyTransparentLayoutFields) => {
                "a transparent struct can have at most one field with nonzero size or alignment greater than one"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::RecursiveStructFieldType) => {
                "recursive struct field would give the type infinite size"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::PackedStructContainsAlignedStruct) => {
                "a packed struct cannot contain an explicitly aligned struct by direct fields"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::EnumDiscriminantTargetWidth) => {
                "enum discriminant requires a wider target pointer width"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::UnknownScalarTypeAliasTarget) => {
                "unknown local type alias target"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::UnsupportedConstantType) => {
                "constant type is outside the supported scalar subset"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::ConstantAssertionFailed) => {
                "compile-time assertion failed"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::ShadowedCoreAssertionImport) => {
                "relative core assertion import is shadowed by a module declaration"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::CyclicTypeAlias) => {
                "cycle in local type aliases"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::CyclicConstant) => {
                "cycle in module constant dependencies"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::UnresolvedConstantName) => {
                "unresolved module value in scalar constant"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::ExpectedBooleanOperand) => {
                "expected a Boolean operand in scalar constant"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::ExpectedBooleanCondition) => {
                "expected a Boolean condition in scalar constant"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::ExpectedIntegerBinaryOperand) => {
                "expected an integer binary operand in scalar constant"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::NegationRequiresSignedInteger) => {
                "unary `-` requires a signed integer operand"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::IncompatibleScalarBinaryOperands) => {
                "incompatible scalar binary operands"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::ConditionalConstantTypeMismatch) => {
                "incompatible branch types in scalar constant"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::ConstBindingTypeMismatch) => {
                "this value does not match the local const binding's type"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::ConstBlockResultTypeMismatch) => {
                "constant block result does not match the declared type"
            }
            CompileErrorKind::Semantic(
                SemanticErrorKind::ConditionalConstantResultTypeMismatch,
            ) => "conditional result type does not match the constant declaration",
            CompileErrorKind::Semantic(SemanticErrorKind::InvalidScalarConstCallTarget) => {
                "expected a supported const function in scalar constant"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::DirectLocalCallArgumentTypeMismatch) => {
                "local function call argument type does not match the parameter"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::DirectLocalCallArityMismatch { .. }) => {
                "incorrect number of arguments for local function call"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::UnknownBareSignatureTypeName) => {
                "unknown type name in function signature"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::FlatConditionalReturnTypeMismatch) => {
                "conditional result type does not match the declared return type"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::BooleanRightShiftOperand) => {
                "right shift count must have an integer type"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::BooleanArithmeticNegationOperand) => {
                "cannot apply unary minus to a Boolean operand"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::LogicalOperandTypeMismatch) => {
                "logical operator operand must have type bool"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::AdditionIntegerOperandTypeMismatch) => {
                "integer addition operands must have the same type"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::OrderedIntegerOperandTypeMismatch) => {
                "integer comparison operands must have the same type"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::InvalidBuiltinArrayIndexOperand) => {
                "fixed-array index must have type usize"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::InvalidCharacterCastOperand) => {
                "cannot cast this operand type to char"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::PrimitiveAdditionReturnTypeMismatch) => {
                "primitive addition result does not match the declared return type"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::PrimitiveComparisonReturnTypeMismatch) => {
                "primitive comparison result does not match the declared return type"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::BooleanNotReturnTypeMismatch) => {
                "Boolean negation result does not match the declared return type"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::ScalarConstantReturnTypeMismatch) => {
                "returned constant type does not match the declared return type"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::ScalarCallReturnTypeMismatch) => {
                "returned call type does not match the declared return type"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::ScalarLocalReturnTypeMismatch) => {
                "returned local type does not match the declared return type"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::UnboundScalarReturnName) => {
                "unbound name in scalar return expression"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::MutableLocalAssignmentTypeMismatch) => {
                "assignment value type does not match its mutable local"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::ImmutableLocalReassignment) => {
                "cannot assign to an initialized immutable local"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::MutableBindingShadowsConstant) => {
                "mutable bindings cannot shadow constants"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::AnnotatedLocalInitializerTypeMismatch)
            | CompileErrorKind::Codegen(CodegenErrorKind::NamedConstantInitializerTypeMismatch) => {
                "local initializer type does not match its declared type"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::ScalarConstCallArityMismatch) => {
                "incorrect number of arguments for scalar const call"
            }
            CompileErrorKind::Semantic(SemanticErrorKind::ScalarConstCallArgumentTypeMismatch) => {
                "scalar const call argument type does not match the parameter"
            }
            CompileErrorKind::Semantic(_) => "semantic analysis failed",
            CompileErrorKind::TraitDeclaration(
                crate::SourceTraitDeclarationError::ShadowedAssociatedSizedBound(_),
            ) => "this Sized name does not resolve to Rust's implicit trait bound",
            CompileErrorKind::TraitDeclaration(
                crate::SourceTraitDeclarationError::UnsupportedMethodReceiverBound(_),
            ) => "the supported method receiver bound is Self: Sized",
            CompileErrorKind::TraitDeclaration(
                crate::SourceTraitDeclarationError::UnsupportedAssociatedReceiverBound(_),
            )
            | CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnsupportedAssociatedReceiverBound,
                ..
            }) => "the supported associated type receiver bound is Self: Sized",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::StricterAssociatedReceiverBound,
                ..
            }) => "this associated type implementation adds a Sized bound absent from its trait declaration",
            CompileErrorKind::TraitDeclaration(
                crate::SourceTraitDeclarationError::UnsizedAssociatedReceiver(_),
            )
            | CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnsizedAssociatedReceiver,
                ..
            }) => "this associated type requires a sized receiver",
            CompileErrorKind::TraitDeclaration(
                crate::SourceTraitDeclarationError::ShadowedCoreMarkerImport(_),
            ) => "this relative core::marker import requires the external core crate",
            CompileErrorKind::TraitDeclaration(_) => "trait declaration admission failed",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::TraitUsedAsConcreteType,
                ..
            }) => "a trait name cannot stand alone as a concrete type",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnknownTraitObjectPrincipal,
                ..
            }) => "unknown local trait in this trait object type",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::TypeParameterTraitObjectPrincipal,
                ..
            }) => "a type parameter cannot be the principal trait of a trait object",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::TraitObjectRequiresSized,
                ..
            }) => "a trait that requires Sized cannot be used as a trait object",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::TraitObjectIncompatibleAssociatedConstant,
                ..
            }) => "this trait object depends on a trait with an associated constant",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnsupportedAssociatedConstantType,
                ..
            }) => "associated constants currently require unit, a Boolean, a character, or a primitive integer type",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::InvalidAssociatedConstantInitializer,
                ..
            }) => "use a supported constant initializer within the range of the declared type",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::AssociatedConstantTypeMismatch,
                ..
            }) => "this associated constant's type differs from the trait declaration",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnknownAssociatedConstant,
                ..
            }) => "the implemented trait does not declare this associated constant",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::MissingAssociatedConstant,
                ..
            }) => "supply the trait's required associated constants in this implementation",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::TraitObjectIncompatibleMethod,
                ..
            }) => "a method on this trait or a supertrait prevents use as a trait object",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnsatisfiedMethodProjectionTraitBound,
                ..
            }) => "this qualified associated type requires a matching declared trait or supertrait bound",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::MissingRequiredTraitMethod,
                ..
            }) => "this trait implementation is missing a required method",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnknownTraitMethod,
                ..
            }) => "this method is not declared by the implemented trait",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnsupportedTraitMethodImplementationSignature,
                ..
            }) => "this method signature uses a type outside the supported implementation subset",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnsupportedMethodReferenceResultLifetime,
                ..
            }) => "this reference result lifetime could not be inferred from the inputs",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnsupportedMethodImplementationBound,
                ..
            }) => "method implementations currently support the Self: Sized bound",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnsizedTraitMethodReceiver,
                ..
            }) => "this concrete receiver type cannot satisfy the method's Sized bound",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnsizedByValueMethodReceiver,
                ..
            }) => "a method body that takes self by value requires a Sized receiver",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnsupportedTraitMethodParameter,
                ..
            }) => "this parameter needs unit, a primitive scalar, or a supported Sized type",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::TraitMethodTypeParameterCountMismatch,
                ..
            }) => "the number of method type parameters differs from the trait declaration",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::TraitMethodSignatureMismatch,
                ..
            }) => "this method's receiver, parameters, or result type differ from the trait declaration",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::NoopDefaultMethodRequiresUnitResult,
                ..
            }) => "this body produces unit and requires a unit result type",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::IntegerDefaultMethodRequiresIntegerResult,
                ..
            }) => "this integer body requires an integer result type",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::InvalidIntegerDefaultMethodLiteral,
                ..
            }) => "this integer literal does not match its expected type or range",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::InvalidTraitMethodScalarLiteral,
                ..
            }) => "this method contains an invalid Boolean, character, or byte-character literal",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::TraitMethodScalarLiteralResultMismatch,
                ..
            }) => "this literal's type differs from its expected Boolean, character, or byte-character type",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnsupportedTraitMethodNotInput,
                ..
            }) => "this method `!` operand needs a Boolean, primitive integer, or shared reference to one",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnsupportedTraitMethodNegateInput,
                ..
            }) => "this method `-` operand needs a signed integer, floating-point value, or shared reference to one",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnsupportedTraitMethodComparisonInputs,
                ..
            }) => "this method comparison needs matching primitive operand types",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::TraitMethodComparisonRequiresBooleanResult,
                ..
            }) => "this method comparison produces a bool",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::TraitMethodArithmeticRequiresMatchingNumericTypes,
                ..
            }) => "this method arithmetic needs a by-value primitive numeric input and operands matching the result type",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::ZeroMethodArithmeticDivisor,
                ..
            }) => "this integer divisor is zero",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::TraitMethodLogicalRequiresBooleanOperands,
                ..
            }) => "this logical expression needs two Boolean operands",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::TraitMethodLogicalRequiresBooleanResult,
                ..
            }) => "this logical expression produces a bool",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnsupportedMethodLocalType,
                ..
            }) => "use a supported Sized value type or reference for this local annotation",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::MethodLocalInitializerTypeMismatch,
                ..
            }) => "this initializer cannot supply the local's annotated type or lifetime",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::MethodLocalResultTypeMismatch,
                ..
            }) => "this local's annotated type cannot supply the method result type or lifetime",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::MissingMethodConditionalElse,
                ..
            }) => "add an else arm for this non-unit method result",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::NonBooleanMethodCondition,
                ..
            }) => "this method condition must have type bool",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::TraitMethodParameterResultMismatch,
                ..
            }) => "the returned receiver or parameter must match the method's result type and lifetime",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnsizedTraitMethodParameter,
                ..
            }) => "the returned parameter needs a Sized bound to be passed and returned by value",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::WrongTraitObjectArgumentCount,
                ..
            }) => "this trait object has the wrong number of type arguments",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::MissingSelfDependentTraitObjectArgument,
                ..
            }) => "specify the type argument whose default is Self for this trait object",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::OpenTraitObjectArgument,
                ..
            }) => "trait object arguments currently require concrete types",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::TraitObjectSelfArgument,
                ..
            }) => "a trait object cannot inherit a trait that uses its Self as a type argument",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::CyclicTraitObjectArgument,
                ..
            }) => "a cycle in inherited trait object type arguments prevents this type from being resolved",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::TraitObjectSelfInOtherBound,
                ..
            }) => "the trait mentions its Self as a type argument in a bound on another type",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind:
                    crate::SourceTraitImplementationErrorKind::MissingTraitObjectAssociatedBindings,
                ..
            }) => "this trait object requires associated type bindings",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnknownTraitObjectAssociatedBinding,
                ..
            }) => "the trait object has no associated type with this name",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::AmbiguousTraitObjectAssociatedBinding,
                ..
            }) => "more than one associated type matches this trait object binding",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::ConflictingImplicitTraitObjectAssociatedBinding,
                ..
            }) => "inherited bounds specify different types for the same object binding",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::DuplicateTraitObjectAssociatedBinding,
                ..
            }) => "this trait object binds the same associated type more than once",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::RedundantTraitObjectImplementation,
                ..
            }) => "the trait object already implements this trait",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnsizedTupleField,
                ..
            }) => "only the last tuple field can have an unsized type",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnsizedSliceElement,
                ..
            }) => "slice element type must be sized",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnsizedAssociatedType,
                ..
            }) => "associated type must be sized",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnsizedTraitArgument,
                ..
            }) => "trait type argument must be sized",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnsizedTraitReceiver,
                ..
            }) => "this trait requires a sized receiver type",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnsatisfiedSizedBound,
                ..
            })
            | CompileErrorKind::TraitObligation(SourceTraitObligationError {
                kind: crate::SourceTraitObligationErrorKind::UnsatisfiedSizedBound,
                ..
            }) => "type in this bound must be sized",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::ShadowedSizedRelaxation,
                ..
            }) => "this Sized name does not resolve to Rust's implicit trait bound",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnknownTrait,
                ..
            }) => "unknown trait in implementation",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnresolvedAssociatedTypeProjection,
                ..
            }) => "could not resolve the associated type projection",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::AmbiguousAssociatedTypeProjection,
                ..
            }) => "qualify the ambiguous associated type as <Type as Trait>::Associated",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnknownAssociatedType,
                ..
            }) => "unknown associated type",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::ConcreteWherePredicate(_),
                ..
            }) => "could not prove a concrete where predicate on this implementation",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::ConcreteDeclarationWherePredicate(_),
                ..
            }) => "could not prove a concrete where predicate on this trait declaration",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnsatisfiedDeclarationRequirements,
                ..
            }) => "could not prove the trait declaration bounds for this implementation",
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnsatisfiedInheritedDeclarationRequirement,
                ..
            }) => "this declaration needs a bound that satisfies its inherited trait requirements",
            CompileErrorKind::TraitImplementation(_) => "trait implementation admission failed",
            CompileErrorKind::TraitObligation(_) => "trait obligation proof failed",
            CompileErrorKind::FunctionNotFound => "requested function was not found",
            CompileErrorKind::Codegen(CodegenErrorKind::Expression(
                crate::ExpressionErrorKind::ExpectedClosedEnumValue,
            )) => "expected a local enum value in the closed match",
            CompileErrorKind::Codegen(CodegenErrorKind::Expression(
                crate::ExpressionErrorKind::InvalidClosedEnumConstructor,
            )) => "enum constructor payload must be a unit variant of the declared field type",
            CompileErrorKind::Codegen(CodegenErrorKind::Expression(
                crate::ExpressionErrorKind::InvalidClosedEnumPattern,
            )) => "match pattern must name a variant of the scrutinee enum type",
            CompileErrorKind::Codegen(CodegenErrorKind::Expression(
                crate::ExpressionErrorKind::NonExhaustiveMatch,
            )) => "match patterns do not cover every supported value",
            CompileErrorKind::Codegen(CodegenErrorKind::Expression(
                crate::ExpressionErrorKind::UnsupportedClosedEnumMatchArm,
            )) => "match arm must be a nested closed match or an in-range integer literal of the return type",
            CompileErrorKind::Codegen(CodegenErrorKind::Expression(
                crate::ExpressionErrorKind::UnknownInherentConstant,
            )) => "this struct has no visible supported inherent constant with that name",
            CompileErrorKind::Codegen(CodegenErrorKind::Expression(
                crate::ExpressionErrorKind::MismatchedClosedRecord,
            )) => "the inherent constant's struct type must match the local annotation",
            CompileErrorKind::Codegen(CodegenErrorKind::Expression(
                crate::ExpressionErrorKind::UnknownClosedRecordField,
            )) => "the struct has no field with this name",
            CompileErrorKind::Codegen(CodegenErrorKind::Expression(
                crate::ExpressionErrorKind::UnsupportedClosedRecordCondition,
            )) => "the condition must use bool literals or known bool fields with Boolean operators",
            CompileErrorKind::Codegen(CodegenErrorKind::Expression(
                crate::ExpressionErrorKind::UnsupportedClosedRecordBranch,
            )) => "each branch must be an in-range integer literal of the return type",
            CompileErrorKind::Codegen(CodegenErrorKind::ConstFunctionRuntimeParameterUnsupported) => {
                "this compiler profile requires constant arguments for calls to const functions"
            }
            CompileErrorKind::Codegen(CodegenErrorKind::ArrayArgumentLengthMismatch) => {
                "array argument length does not match the parameter type"
            }
            CompileErrorKind::Codegen(CodegenErrorKind::ArrayTailReturnLengthMismatch) => {
                "returned array length does not match the declared return type"
            }
            CompileErrorKind::Codegen(CodegenErrorKind::ArrayTailReturnElementTypeMismatch) => {
                "returned array element type does not match the declared return type"
            }
            CompileErrorKind::Codegen(CodegenErrorKind::InlineTupleReturnFieldTypeMismatch) => {
                "returned tuple field type does not match the declared return type"
            }
            CompileErrorKind::Codegen(CodegenErrorKind::ClosedRecordFieldValueTypeMismatch) => {
                "record field value must have type u8"
            }
            CompileErrorKind::Codegen(CodegenErrorKind::TupleFieldInitializerTypeMismatch) => {
                "tuple field type does not match the local type annotation"
            }
            CompileErrorKind::Codegen(CodegenErrorKind::ConstantArrayReadIndexOutOfBounds) => {
                "constant array index is out of bounds"
            }
            CompileErrorKind::Codegen(_) => "machine-code generation failed",
            CompileErrorKind::Object(_) => "object emission failed",
        }
    }
}

impl core::fmt::Display for CompileError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(self.message())?;
        if let Some(span) = self.span {
            write!(formatter, " at bytes {}..{}", span.start, span.end)?;
        }
        Ok(())
    }
}

struct SourceSession<'source> {
    source: &'source str,
    target: TargetLayout,
    features: crate::SourceFeatures<'source>,
}

struct ParsedSource<
    'module,
    'source: 'module,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
> {
    module: &'module Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
}

fn parse_source_session_into<
    'module,
    'source: 'module,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    session: SourceSession<'source>,
    module: &'module mut Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    declaration: Option<&mut Option<InspectedModuleDeclaration<'source>>>,
) -> Result<ParsedSource<'module, 'source, MAX_ITEMS, MAX_PARAMETERS>, CompileError> {
    Parser::new(session.source)
        .with_target_layout(session.target)
        .with_source_features(session.features)
        .parse_empty_module_observing_declaration_into(module, declaration)
        .map_err(|error| CompileError {
            kind: CompileErrorKind::Parse(error.kind),
            span: Some(error.span),
        })?;
    Ok(ParsedSource { module })
}

/// Inspects active source and checks the supported direct scalar returns without compiling it.
pub fn inspect_source_module<'source, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    source: &'source str,
    target: TargetLayout,
    features: crate::SourceFeatures<'source>,
) -> Result<usize, CompileError> {
    inspect_source_module_inner::<MAX_ITEMS, MAX_PARAMETERS>(source, target, features, None)
}

/// Observes up to two leading bare private out-of-line module declarations in one supplied source.
/// Stops at any other syntax. The prefix is independent of ordinary parse acceptance.
pub fn inspect_leading_module_declarations(
    source: &str,
) -> [Option<InspectedModuleDeclaration<'_>>; 2] {
    Parser::new(source).observe_leading_module_declarations()
}

/// Preserves the inspection result and observes the first refused bare private
/// out-of-line module declaration, when the parser reaches a complete head.
pub fn inspect_source_module_with_declaration<
    'source,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    source: &'source str,
    target: TargetLayout,
    features: crate::SourceFeatures<'source>,
) -> (Result<usize, CompileError>, Option<InspectedModuleDeclaration<'source>>) {
    let mut declaration = None;
    let result = inspect_source_module_inner::<MAX_ITEMS, MAX_PARAMETERS>(
        source, target, features, Some(&mut declaration),
    );
    (result, declaration)
}

fn inspect_source_module_inner<'source, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    source: &'source str,
    target: TargetLayout,
    features: crate::SourceFeatures<'source>,
    declaration: Option<&mut Option<InspectedModuleDeclaration<'source>>>,
) -> Result<usize, CompileError> {
    let session = SourceSession {
        source,
        target,
        features,
    };
    let mut module = Module::<MAX_ITEMS, MAX_PARAMETERS>::empty();
    let parsed = parse_source_session_into(session, &mut module, declaration)?;
    validate_direct_scalar_returns(parsed.module)?;
    Ok(parsed.module.item_count())
}

pub fn compile_source_function<
    const MAX_OBJECT_BYTES: usize,
    const MAX_CODE_BYTES: usize,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
    const MAX_CONSTANTS: usize,
    const MAX_EXPRESSION_NODES: usize,
>(
    source: &str,
    function_name: &str,
    format: ObjectFormat,
    target: TargetLayout,
) -> Result<ObjectFile<MAX_OBJECT_BYTES>, CompileError> {
    compile_source_function_with_options::<
        MAX_OBJECT_BYTES,
        MAX_CODE_BYTES,
        MAX_ITEMS,
        MAX_PARAMETERS,
        MAX_CONSTANTS,
        MAX_EXPRESSION_NODES,
    >(
        source,
        function_name,
        format,
        target,
        CodegenOptions::CHECKED,
    )
}

pub fn compile_source_function_with_options<
    const MAX_OBJECT_BYTES: usize,
    const MAX_CODE_BYTES: usize,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
    const MAX_CONSTANTS: usize,
    const MAX_EXPRESSION_NODES: usize,
>(
    source: &str,
    function_name: &str,
    format: ObjectFormat,
    target: TargetLayout,
    options: CodegenOptions,
) -> Result<ObjectFile<MAX_OBJECT_BYTES>, CompileError> {
    compile_source_function_with_symbol::<
        MAX_OBJECT_BYTES,
        MAX_CODE_BYTES,
        MAX_ITEMS,
        MAX_PARAMETERS,
        MAX_CONSTANTS,
        MAX_EXPRESSION_NODES,
    >(source, function_name, format, target, options)
    .map(|(object, _)| object)
}

// Keep the bounded trait tables in the validation frame, not in the frame
// that emits code and builds the object.
#[inline(never)]
fn validate_function_module_traits<
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
    const MAX_CONSTANTS: usize,
>(
    module: &Module<'_, MAX_ITEMS, MAX_PARAMETERS>,
    constants: &ConstantTable<'_, MAX_CONSTANTS>,
    target: TargetLayout,
) -> Result<(), CompileError> {
    let traits =
        SourceTraitDeclarationTable::from_module(module).map_err(|error| CompileError {
            kind: CompileErrorKind::TraitDeclaration(error),
            span: match error {
                crate::SourceTraitDeclarationError::ShadowedAssociatedSizedBound(span)
                | crate::SourceTraitDeclarationError::UnsupportedAssociatedReceiverBound(span)
                | crate::SourceTraitDeclarationError::UnsupportedMethodReceiverBound(span)
                | crate::SourceTraitDeclarationError::UnsizedAssociatedReceiver(span)
                | crate::SourceTraitDeclarationError::ShadowedCoreMarkerImport(span) => Some(span),
                _ => None,
            },
        })?;
    let resolve_length = |text: &str| {
        crate::semantics::resolve_array_length(
            module,
            text,
            target,
            Some(&|name| constants.resolve(name)),
        )
    };
    let implementations = SourceTraitImplementationTable::from_module_for_target(
        module,
        &traits,
        target,
        &resolve_length,
    )
    .map_err(|error| CompileError {
        kind: CompileErrorKind::TraitImplementation(error),
        span: Some(error.span),
    })?;
    implementations
        .prove_module(module, &traits)
        .map_err(|error| CompileError {
            kind: CompileErrorKind::TraitObligation(error),
            span: Some(error.span),
        })?;
    Ok(())
}

fn validate_direct_scalar_returns<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    module: &Module<'_, MAX_ITEMS, MAX_PARAMETERS>,
) -> Result<(), CompileError> {
    crate::semantics::check_direct_scalar_returns(module).map_err(|error| CompileError {
        kind: CompileErrorKind::Semantic(error.kind),
        span: Some(error.span),
    })
}

/// Compiles the selected Rust function and returns its emitted object symbol.
pub fn compile_source_function_with_symbol<
    'source,
    const MAX_OBJECT_BYTES: usize,
    const MAX_CODE_BYTES: usize,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
    const MAX_CONSTANTS: usize,
    const MAX_EXPRESSION_NODES: usize,
>(
    source: &'source str,
    function_name: &str,
    format: ObjectFormat,
    target: TargetLayout,
    options: CodegenOptions,
) -> Result<(ObjectFile<MAX_OBJECT_BYTES>, &'source str), CompileError> {
    compile_source_function_with_import_storage::<
        MAX_OBJECT_BYTES,
        MAX_CODE_BYTES,
        MAX_ITEMS,
        MAX_PARAMETERS,
        MAX_CONSTANTS,
        MAX_EXPRESSION_NODES,
    >(source, function_name, format, target, options, false, None, HostedTypeImports::default(), &[])
}

/// Compiles a hosted source file with an independent bounded import table.
pub fn compile_hosted_source_function_with_symbol<
    'source,
    const MAX_OBJECT_BYTES: usize,
    const MAX_CODE_BYTES: usize,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
    const MAX_CONSTANTS: usize,
    const MAX_EXPRESSION_NODES: usize,
>(
    source: &'source str,
    function_name: &str,
    format: ObjectFormat,
    target: TargetLayout,
    options: CodegenOptions,
) -> Result<(ObjectFile<MAX_OBJECT_BYTES>, &'source str), CompileError> {
    compile_source_function_with_import_storage::<
        MAX_OBJECT_BYTES,
        MAX_CODE_BYTES,
        MAX_ITEMS,
        MAX_PARAMETERS,
        MAX_CONSTANTS,
        MAX_EXPRESSION_NODES,
    >(source, function_name, format, target, options, true, None, HostedTypeImports::default(), &[])
}

/// Compiles a hosted source file with an explicitly supplied external enum layout.
pub fn compile_hosted_source_function_with_enum_import<
    'source,
    const MAX_OBJECT_BYTES: usize,
    const MAX_CODE_BYTES: usize,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
    const MAX_CONSTANTS: usize,
    const MAX_EXPRESSION_NODES: usize,
>(
    source: &'source str,
    function_name: &str,
    format: ObjectFormat,
    target: TargetLayout,
    options: CodegenOptions,
    external_unit_enum: Option<ExternalUnitEnum<'source>>,
) -> Result<(ObjectFile<MAX_OBJECT_BYTES>, &'source str), CompileError> {
    compile_source_function_with_import_storage::<
        MAX_OBJECT_BYTES,
        MAX_CODE_BYTES,
        MAX_ITEMS,
        MAX_PARAMETERS,
        MAX_CONSTANTS,
        MAX_EXPRESSION_NODES,
    >(
        source, function_name, format, target, options, true, external_unit_enum,
        HostedTypeImports::default(),
        &[],
    )
}

/// The production driver imports eleven enums from the compiler library.
pub const MAX_HOSTED_EXTERNAL_ENUMS: usize = 11;

/// The driver imports eighteen compiler records and three runtime records.
pub const MAX_HOSTED_EXTERNAL_RECORDS: usize = 21;

/// The production driver imports eleven compiler constants, including this limit.
pub const MAX_HOSTED_EXTERNAL_CONSTANTS: usize = 11;

/// Explicit standalone type inputs for hosted source compilation.
#[derive(Clone, Copy, Default)]
pub struct HostedTypeImports<'source> {
    pub unit_enums: &'source [ExternalUnitEnum<'source>],
    pub records: &'source [ExternalRecord<'source>],
}

#[test]
fn hosted_array_descriptor_prepares_scalar_export() {
    const SOURCE: &str = concat!(
        "use ::dep::Words as Buffer;\n",
        "const VALUE: i32 = (core::mem::size_of::<Buffer>() * 10 ",
        "+ core::mem::align_of::<Buffer>()) as i32;\n",
        "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }\n",
    );
    let target = TargetLayout::hosted_x86_64(crate::HostedTargetOs::Windows);
    let descriptors = [crate::semantics::ArrayDescriptor {
        crate_name: "dep",
        name: "Words",
        element: crate::IntegerType::U16,
        length: 3,
        target,
    }];
    let mut module = Module::<3, 0>::empty();
    module
        .install_external_array_aliases_for_test(&descriptors, target)
        .unwrap();
    Parser::new(SOURCE)
        .with_target_layout(target)
        .parse_empty_module_into(&mut module)
        .unwrap();

    let (constants, entry) =
        analyze_and_select_entry::<1, 16, 3, 0>(&module, "answer", target).unwrap();

    assert_eq!(constants.resolve("VALUE"), Some(62));
    assert_eq!(module.item_count(), 3);
    assert_eq!(entry.object_symbol(), "answer");
}

#[test]
fn absent_entry_in_concrete_module_has_no_span() {
    const SOURCE: &str = "fn answer() -> i32 { 62 }";
    let target = TargetLayout::hosted_x86_64(crate::HostedTargetOs::Windows);
    let module = Parser::new(SOURCE)
        .with_target_layout(target)
        .parse_module::<1, 0>()
        .unwrap();

    let error = analyze_and_select_entry::<0, 16, 1, 0>(&module, "absent", target)
        .unwrap_err();
    assert_eq!(
        error,
        CompileError { kind: CompileErrorKind::FunctionNotFound, span: None },
    );
}

#[test]
fn const_generic_refusal_precedes_absent_entry_lookup() {
    const SOURCE: &str = "fn answer<const N: u8>() -> i32 { 62 }";
    let target = TargetLayout::hosted_x86_64(crate::HostedTargetOs::Windows);
    let module = Parser::new(SOURCE)
        .with_target_layout(target)
        .parse_module::<1, 0>()
        .unwrap();

    let error = analyze_and_select_entry::<0, 16, 1, 0>(&module, "absent", target)
        .unwrap_err();
    assert_eq!(
        error,
        CompileError {
            kind: CompileErrorKind::Semantic(SemanticErrorKind::UnsupportedGenericFunction),
            span: Some(Span { start: 3, end: 9 }),
        },
    );
    assert_eq!(&SOURCE[3..9], "answer");
}

#[test]
fn hosted_usize_constant_imports_resolve_in_values_and_array_lengths() {
    let target = TargetLayout::X86_64;
    let constant = ExternalUsizeConstant::parse("limits", "pub const COUNT: usize = 0x2ausize;", target)
        .unwrap();
    let descriptors = [constant];
    let compile = |source| compile_hosted_source_function_with_imports::<1024, 256, 12, 4, 8, 32>(
        source, "answer", ObjectFormat::Elf64, target, CodegenOptions::CHECKED,
        HostedTypeImports::default(), &descriptors,
    );
    let entry = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32";
    let imported = [ "use limits::COUNT as LENGTH; use self::LENGTH as N; ",
        "type Buffer = [u8; N]; const SIZE: usize = core::mem::size_of::<Buffer>(); ",
        "const ANSWER: i32 = (SIZE + N - 42) as i32; ",
        entry, " { ANSWER }"].concat();
    let literal = [entry, " { 42 }"].concat();
    assert_eq!(compile(&imported).unwrap().0.bytes(), compile(&literal).unwrap().0.bytes());
    let invalid = [ "use limits::MISSING;", entry, " { 42 }"].concat();
    assert_eq!(
        compile(&invalid).unwrap_err().kind,
        CompileErrorKind::Parse(ParseErrorKind::UnsupportedUsePath),
    );
    for declaration in ["const COUNT: usize = 42;", "pub const COUNT: usize = 42u8;",
        "pub const COUNT: usize = 18446744073709551616;", "pub const COUNT: usize = 42 + 1;"]
    {
        assert!(ExternalUsizeConstant::parse("limits", declaration, target).is_err());
    }
}

#[test]
fn grouped_hosted_usize_imports_resolve_before_cross_format_emission() {
    const SOURCE: &str = concat!(
        "use limits::{LEFT as BASE, RIGHT as DELTA}; ",
        "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
        "{ (BASE + DELTA) as i32 }",
    );
    const CONTROL: &str =
        "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";

    let target = TargetLayout::X86_64;
    let constants = [
        ExternalUsizeConstant::parse(
            "limits",
            "pub const LEFT: usize = 19usize;",
            target,
        )
        .unwrap(),
        ExternalUsizeConstant::parse(
            "limits",
            "pub const RIGHT: usize = 23usize;",
            target,
        )
        .unwrap(),
    ];

    for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
        let compile = |source, constants| {
            compile_hosted_source_function_with_imports::<1024, 256, 12, 4, 8, 32>(
                source,
                "answer",
                format,
                target,
                CodegenOptions::CHECKED,
                HostedTypeImports::default(),
                constants,
            )
            .map(|(object, _)| object)
        };

        assert_eq!(
            compile(SOURCE, &constants).unwrap().bytes(),
            compile(CONTROL, &[]).unwrap().bytes(),
        );
    }
}

#[test]
fn hosted_same_named_usize_constants_preserve_supplied_crate_identity() {
    const SOURCE: &str = concat!(
        "use {first::VALUE as BASE, second::VALUE as DELTA}; ",
        "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
        "{ (BASE + 2usize * DELTA) as i32 }",
    );
    const CONTROL: &str =
        "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 65 }";

    let target = TargetLayout::X86_64;
    let first = ExternalUsizeConstant::parse(
        "first",
        "pub const VALUE: usize = 19usize;",
        target,
    )
    .unwrap();
    let second = ExternalUsizeConstant::parse(
        "second",
        "pub const VALUE: usize = 23usize;",
        target,
    )
    .unwrap();

    let orders = [[first, second], [second, first]];
    for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
        let compile = |source, constants| {
            compile_hosted_source_function_with_imports::<1024, 256, 12, 4, 8, 32>(
                source,
                "answer",
                format,
                target,
                CodegenOptions::CHECKED,
                HostedTypeImports::default(),
                constants,
            )
            .map(|(object, _)| object)
        };

        let expected = compile(CONTROL, &[]).unwrap();
        let swapped = compile("#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 61 }", &[]).unwrap();
        assert_ne!(expected.bytes(), swapped.bytes());
        for constants in &orders {
            assert_eq!(
                compile(SOURCE, constants).unwrap().bytes(),
                expected.bytes(),
            );
        }
    }
}

#[test]
fn hosted_cross_module_bounds_preserve_independent_alias_layouts() {
    const SOURCE: &str = concat!(
        "use {first::VALUE as BASE, second::VALUE as DELTA}; ",
        "type First = [u8; BASE]; ",
        "type Second = [u16; DELTA]; ",
        "const FIRST_SIZE: usize = core::mem::size_of::<First>(); ",
        "const SECOND_SIZE: usize = core::mem::size_of::<Second>(); ",
        "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
        "{ (FIRST_SIZE + SECOND_SIZE) as i32 }",
    );
    const CORRECT: &str =
        "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 65 }";
    const SWAPPED: &str =
        "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 61 }";

    let target = TargetLayout::X86_64;
    let first = ExternalUsizeConstant::parse(
        "first",
        "pub const VALUE: usize = 19usize;",
        target,
    )
    .unwrap();
    let second = ExternalUsizeConstant::parse(
        "second",
        "pub const VALUE: usize = 23usize;",
        target,
    )
    .unwrap();

    // Keep descriptors alive across every borrowed builder invocation.
    let orders = [[first, second], [second, first]];

    for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
        let compile = |source, constants| {
            compile_hosted_source_function_with_imports::<1024, 256, 12, 4, 8, 32>(
                source,
                "answer",
                format,
                target,
                CodegenOptions::CHECKED,
                HostedTypeImports::default(),
                constants,
            )
            .map(|(object, _)| object)
        };

        let correct = compile(CORRECT, &[]).unwrap();
        let swapped = compile(SWAPPED, &[]).unwrap();
        assert_ne!(correct.bytes(), swapped.bytes());

        for constants in &orders {
            assert_eq!(
                compile(SOURCE, constants).unwrap().bytes(),
                correct.bytes(),
            );
        }
    }
}

#[test]
fn hosted_type_and_value_imports_may_share_a_local_identifier() {
    const SOURCE: &str = concat!(
        "use types::Pair as Shared; ",
        "use values::VALUE as Shared; ",
        "#[unsafe(no_mangle)] pub extern \"C\" fn layout_answer() -> i32 ",
        "{ core::mem::size_of::<Shared>() as i32 } ",
        "#[unsafe(no_mangle)] pub extern \"C\" fn value_answer() -> i32 ",
        "{ Shared as i32 }",
    );
    const LAYOUT_CONTROL: &str =
        "#[unsafe(no_mangle)] pub extern \"C\" fn layout_answer() -> i32 { 4 }";
    const VALUE_CONTROL: &str =
        "#[unsafe(no_mangle)] pub extern \"C\" fn value_answer() -> i32 { 38 }";

    let target = TargetLayout::X86_64;
    let records = [ExternalRecord::parse(
        "types",
        "#[derive(Clone, Copy)] pub struct Pair { low: u16, high: u16 }",
        target,
    )
    .unwrap()];
    let constants = [ExternalUsizeConstant::parse(
        "values",
        "pub const VALUE: usize = 38usize;",
        target,
    )
    .unwrap()];

    for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
        let imports = HostedTypeImports {
            unit_enums: &[],
            records: &records,
        };

        let layout =
            compile_hosted_source_function_with_imports::<1024, 256, 12, 4, 8, 32>(
                SOURCE,
                "layout_answer",
                format,
                target,
                CodegenOptions::CHECKED,
                imports,
                &constants,
            )
            .unwrap()
            .0;
        let expected_layout =
            compile_hosted_source_function_with_imports::<1024, 256, 12, 4, 8, 32>(
                LAYOUT_CONTROL,
                "layout_answer",
                format,
                target,
                CodegenOptions::CHECKED,
                HostedTypeImports::default(),
                &[],
            )
            .unwrap()
            .0;
        assert_eq!(layout.bytes(), expected_layout.bytes());

        let value =
            compile_hosted_source_function_with_imports::<1024, 256, 12, 4, 8, 32>(
                SOURCE,
                "value_answer",
                format,
                target,
                CodegenOptions::CHECKED,
                imports,
                &constants,
            )
            .unwrap()
            .0;
        let expected_value =
            compile_hosted_source_function_with_imports::<1024, 256, 12, 4, 8, 32>(
                VALUE_CONTROL,
                "value_answer",
                format,
                target,
                CodegenOptions::CHECKED,
                HostedTypeImports::default(),
                &[],
            )
            .unwrap()
            .0;
        assert_eq!(value.bytes(), expected_value.bytes());
    }
}

#[test]
fn hosted_constant_alias_collision_reports_second_binding() {
    const SOURCE: &str = concat!(
        "use first::VALUE as SHARED; ",
        "use second::VALUE as SHARED; ",
        "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
        "{ SHARED as i32 }",
    );

    let target = TargetLayout::X86_64;
    let constants = [
        ExternalUsizeConstant::parse(
            "first",
            "pub const VALUE: usize = 19usize;",
            target,
        )
        .unwrap(),
        ExternalUsizeConstant::parse(
            "second",
            "pub const VALUE: usize = 23usize;",
            target,
        )
        .unwrap(),
    ];

    for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
        let error =
            compile_hosted_source_function_with_imports::<1024, 256, 12, 4, 8, 32>(
                SOURCE,
                "answer",
                format,
                target,
                CodegenOptions::CHECKED,
                HostedTypeImports::default(),
                &constants,
            )
            .unwrap_err();

        assert_eq!(
            error.kind,
            CompileErrorKind::Semantic(SemanticErrorKind::DuplicateDefinition),
        );
        let span = error.span.unwrap();
        assert_eq!((span.start, span.end), (49, 55));
        assert_eq!(&SOURCE[span.start..span.end], "SHARED");
    }
}

#[test]
fn hosted_cross_module_usize_alias_drives_layout_and_value_resolution() {
    const SOURCE: &str = concat!(
        "use {first::VALUE as BASE, second::VALUE as DELTA}; ",
        "type Buffer = [u8; BASE]; ",
        "const SIZE: usize = core::mem::size_of::<Buffer>(); ",
        "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
        "{ (SIZE + BASE + DELTA) as i32 }",
    );
    const CONTROL: &str =
        "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 61 }";

    let target = TargetLayout::X86_64;
    let first = ExternalUsizeConstant::parse(
        "first",
        "pub const VALUE: usize = 19usize;",
        target,
    )
    .unwrap();
    let second = ExternalUsizeConstant::parse(
        "second",
        "pub const VALUE: usize = 23usize;",
        target,
    )
    .unwrap();

    let orders = [[first, second], [second, first]];
    for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
        let expected =
            compile_hosted_source_function_with_imports::<1024, 256, 12, 4, 8, 32>(
                CONTROL,
                "answer",
                format,
                target,
                CodegenOptions::CHECKED,
                HostedTypeImports::default(),
                &[],
            )
            .unwrap()
            .0;

        for constants in &orders {
            let actual =
                compile_hosted_source_function_with_imports::<1024, 256, 12, 4, 8, 32>(
                    SOURCE,
                    "answer",
                    format,
                    target,
                    CodegenOptions::CHECKED,
                    HostedTypeImports::default(),
                    constants,
                )
                .unwrap()
                .0;
            assert_eq!(actual.bytes(), expected.bytes());
        }
    }
}

#[test]
fn hosted_usize_constant_dependencies_are_bounded_by_supplied_crate() {
    let target = TargetLayout::X86_64;
    let descriptor = |crate_name, source| ExternalUsizeConstant::parse(crate_name, source, target)
        .unwrap();
    let first = descriptor("limits", "pub const COUNT: usize = NEXT;");
    let next = descriptor("limits", "pub const NEXT: usize = BASE;");
    let base = descriptor("limits", "pub const BASE: usize = 42usize;");
    let foreign = descriptor("another", "pub const NEXT: usize = 19;");
    let cycle = descriptor("limits", "pub const BASE: usize = COUNT;");
    let source = "use limits::COUNT; #[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { COUNT as i32 }";
    let compile = |constants| compile_hosted_source_function_with_imports::<1024, 256, 12, 4, 8, 32>(
        source, "answer", ObjectFormat::Elf64, target, CodegenOptions::CHECKED,
        HostedTypeImports::default(), constants,
    ).map(|(object, _)| object);
    let valid = [first, foreign, next, base];
    let missing = [first, foreign];
    let cyclic = [first, next, cycle];
    assert!(compile(&valid).is_ok());
    assert_eq!(
        compile(&missing).unwrap_err().kind,
        CompileErrorKind::Parse(ParseErrorKind::UnresolvedExternalConstantDependency),
    );
    assert_eq!(
        compile(&cyclic).unwrap_err().kind,
        CompileErrorKind::Parse(ParseErrorKind::CyclicExternalConstantDependency),
    );

    let maximum = descriptor("limits", "pub const NEXT: usize = 18446744073709551615;");
    let descriptors = [first, maximum];
    let source = concat!(
        "use limits::COUNT; const SUM: usize = COUNT + 1; ",
        "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { SUM as i32 }",
    );
    let error = compile_hosted_source_function_with_imports::<1024, 256, 12, 4, 8, 32>(
        source, "answer", ObjectFormat::Elf64, target, CodegenOptions::CHECKED,
        HostedTypeImports::default(), &descriptors,
    ).unwrap_err();
    assert_eq!(
        error.kind,
        CompileErrorKind::Semantic(SemanticErrorKind::Execution(
            crate::ExecutionError::Arithmetic(crate::ConstEvalError::Overflow),
        )),
    );
}

/// Compiles a hosted source file with scoped external declarations.
pub fn compile_hosted_source_function_with_type_imports<
    'source,
    const MAX_OBJECT_BYTES: usize,
    const MAX_CODE_BYTES: usize,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
    const MAX_CONSTANTS: usize,
    const MAX_EXPRESSION_NODES: usize,
>(
    source: &'source str,
    function_name: &str,
    format: ObjectFormat,
    target: TargetLayout,
    options: CodegenOptions,
    imports: HostedTypeImports<'source>,
) -> Result<(ObjectFile<MAX_OBJECT_BYTES>, &'source str), CompileError> {
    compile_hosted_source_function_with_imports::<
        MAX_OBJECT_BYTES,
        MAX_CODE_BYTES,
        MAX_ITEMS,
        MAX_PARAMETERS,
        MAX_CONSTANTS,
        MAX_EXPRESSION_NODES,
    >(source, function_name, format, target, options, imports, &[])
}

/// Compiles a hosted source file with explicit type and constant inputs.
pub fn compile_hosted_source_function_with_imports<
    'source,
    const MAX_OBJECT_BYTES: usize,
    const MAX_CODE_BYTES: usize,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
    const MAX_CONSTANTS: usize,
    const MAX_EXPRESSION_NODES: usize,
>(
    source: &'source str,
    function_name: &str,
    format: ObjectFormat,
    target: TargetLayout,
    options: CodegenOptions,
    imports: HostedTypeImports<'source>,
    usize_constants: &'source [ExternalUsizeConstant<'source>],
) -> Result<(ObjectFile<MAX_OBJECT_BYTES>, &'source str), CompileError> {
    compile_source_function_with_import_storage::<
        MAX_OBJECT_BYTES,
        MAX_CODE_BYTES,
        MAX_ITEMS,
        MAX_PARAMETERS,
        MAX_CONSTANTS,
        MAX_EXPRESSION_NODES,
    >(source, function_name, format, target, options, true, None, imports, usize_constants)
}

fn analyze_and_select_entry<
    'module,
    'source: 'module,
    const MAX_CONSTANTS: usize,
    const MAX_EXPRESSION_NODES: usize,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    module: &'module Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    function_name: &str,
    target: TargetLayout,
) -> Result<
    (
        ConstantTable<'source, MAX_CONSTANTS>,
        &'module crate::Function<'source, MAX_PARAMETERS>,
    ),
    CompileError,
> {
    let constants =
        analyze_constants::<MAX_CONSTANTS, MAX_EXPRESSION_NODES, MAX_ITEMS, MAX_PARAMETERS>(
            module, target,
        )
        .map_err(|error| CompileError {
            kind: CompileErrorKind::Semantic(error.kind),
            span: Some(error.span),
        })?;
    let function = module
        .items()
        .iter()
        .flatten()
        .find_map(|item| match item {
            Item::Function(function) if function.name == function_name => Some(function),
            _ => None,
        })
        .ok_or(CompileError {
            kind: CompileErrorKind::FunctionNotFound,
            span: None,
        })?;
    if function.is_generic() {
        return Err(CompileError {
            kind: CompileErrorKind::Semantic(SemanticErrorKind::UnsupportedGenericFunction),
            span: Some(function.name_span),
        });
    }
    Ok((constants, function))
}

fn compile_source_function_with_import_storage<
    'source,
    const MAX_OBJECT_BYTES: usize,
    const MAX_CODE_BYTES: usize,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
    const MAX_CONSTANTS: usize,
    const MAX_EXPRESSION_NODES: usize,
>(
    source: &'source str,
    function_name: &str,
    format: ObjectFormat,
    target: TargetLayout,
    options: CodegenOptions,
    hosted_imports: bool,
    legacy_enum: Option<ExternalUnitEnum<'source>>,
    imports: HostedTypeImports<'source>,
    usize_constants: &'source [ExternalUsizeConstant<'source>],
) -> Result<(ObjectFile<MAX_OBJECT_BYTES>, &'source str), CompileError> {
    let enums = || legacy_enum.iter().chain(imports.unit_enums);
    if imports.unit_enums.len() > MAX_HOSTED_EXTERNAL_ENUMS - usize::from(legacy_enum.is_some()) {
        return Err(CompileError {
            kind: CompileErrorKind::Parse(ParseErrorKind::TooManyExternalEnumInputs),
            span: None,
        });
    }
    if enums().any(|external| external.target != target) {
        return Err(CompileError {
            kind: CompileErrorKind::Parse(ParseErrorKind::ExternalEnumTargetMismatch),
            span: None,
        });
    }
    if imports.records.len() > MAX_HOSTED_EXTERNAL_RECORDS {
        return Err(CompileError {
            kind: CompileErrorKind::Parse(ParseErrorKind::TooManyExternalRecordInputs),
            span: None,
        });
    }
    if imports.records.iter().any(|external| external.target != target) {
        return Err(CompileError {
            kind: CompileErrorKind::Parse(ParseErrorKind::ExternalRecordTargetMismatch),
            span: None,
        });
    }
    if enums().enumerate().any(|(index, unit_enum)| {
        let key = (unit_enum.crate_name, unit_enum.declaration.name);
        enums().take(index).any(|earlier| key == (earlier.crate_name, earlier.declaration.name))
    }) || imports.records.iter().enumerate().any(|(index, record)| {
        let key = (record.crate_name, record.declaration.name);
        enums().any(|unit_enum| key == (unit_enum.crate_name, unit_enum.declaration.name))
            || imports.records[..index].iter().any(|earlier| {
                key == (earlier.crate_name, earlier.declaration.name)
            })
    }) {
        return Err(CompileError {
            kind: CompileErrorKind::Parse(ParseErrorKind::DuplicateExternalTypeInput),
            span: None,
        });
    }
    let constant_error = |kind| CompileError { kind: CompileErrorKind::Parse(kind), span: None };
    if usize_constants.len() > MAX_HOSTED_EXTERNAL_CONSTANTS {
        return Err(constant_error(ParseErrorKind::TooManyExternalConstantInputs));
    }
    for (index, constant) in usize_constants.iter().enumerate() {
        if constant.target != target {
            return Err(constant_error(ParseErrorKind::ExternalConstantTargetMismatch));
        }
        let key = (constant.crate_name, constant.name);
        if usize_constants[..index].iter().any(|earlier| {
            key == (earlier.crate_name, earlier.name)
        }) || enums().any(|enumeration| key == (enumeration.crate_name, enumeration.declaration.name))
            || imports.records.iter().any(|record| key == (record.crate_name, record.declaration.name))
        {
            return Err(constant_error(ParseErrorKind::DuplicateExternalConstantInput));
        }
    }
    for constant in usize_constants {
        constant.resolve_value(usize_constants).map_err(constant_error)?;
    }
    let mut module = Module::<MAX_ITEMS, MAX_PARAMETERS>::empty();
    module.external_constants = usize_constants;
    module.external_unit_enum = legacy_enum;
    module.additional_external_enums = imports.unit_enums;
    module.external_records = imports.records;
    if hosted_imports {
        module.enable_hosted_import_storage();
    }
    Parser::new(source)
        .with_target_layout(target)
        .parse_empty_module_into(&mut module)
        .map_err(|error| CompileError {
            kind: CompileErrorKind::Parse(error.kind),
            span: Some(error.span),
        })?;
    let (constants, function) =
        analyze_and_select_entry::<MAX_CONSTANTS, MAX_EXPRESSION_NODES, MAX_ITEMS, MAX_PARAMETERS>(
            &module, function_name, target,
        )?;
    validate_function_module_traits(&module, &constants, target)?;
    validate_direct_scalar_returns(&module)?;
    crate::semantics::check_direct_local_calls(&module).map_err(|error| CompileError {
        kind: CompileErrorKind::Semantic(error.kind),
        span: Some(error.span),
    })?;
    crate::semantics::check_bare_signature_type_names(&module).map_err(|error| CompileError {
        kind: CompileErrorKind::Semantic(error.kind),
        span: Some(error.span),
    })?;
    crate::semantics::check_unselected_annotated_local_initializers(&module, function).map_err(
        |error| CompileError {
            kind: CompileErrorKind::Semantic(error.kind),
            span: Some(error.span),
        },
    )?;
    let abi = match format {
        ObjectFormat::Elf64 => X86_64Abi::SystemV,
        ObjectFormat::Coff => X86_64Abi::Windows,
    };
    let resolver = PipelineResolver {
        module: &module,
        constants: &constants,
        target,
    };
    let symbol = function.object_symbol();
    let object = if function.naked {
        let mut relocations = [X86_64PcRelativeRelocation {
            offset: 0,
            symbol: "",
            kind: X86_64PcRelativeRelocationKind::Branch,
        }; crate::MAX_X86_64_EXTERNAL_RELOCATIONS];
        let mut relocation_count = 0usize;
        let output = compile_x86_64_naked_relocatable::<MAX_CODE_BYTES, MAX_PARAMETERS>(function)
            .map_err(|error| CompileError {
            kind: CompileErrorKind::Codegen(error.kind),
            span: Some(error.span),
        })?;
        for external in output.relocations() {
            relocations[relocation_count] = X86_64PcRelativeRelocation {
                offset: external.offset,
                symbol: external.symbol,
                kind: match external.kind {
                    crate::X86_64ExternalRelocationKind::Branch => {
                        X86_64PcRelativeRelocationKind::Branch
                    }
                    crate::X86_64ExternalRelocationKind::RipRelativeMemory => {
                        X86_64PcRelativeRelocationKind::Data
                    }
                },
            };
            relocation_count += 1;
        }
        match (format, relocation_count) {
            (ObjectFormat::Elf64, 0) => emit_elf64_x86_64(symbol, &output.code),
            (ObjectFormat::Coff, 0) => emit_x86_64_coff(symbol, &output.code),
            (ObjectFormat::Elf64, count) => emit_elf64_x86_64_with_relocations(
                symbol,
                &output.code,
                &relocations[..count],
            ),
            (ObjectFormat::Coff, count) => emit_x86_64_coff_with_relocations(
                symbol,
                &output.code,
                &relocations[..count],
            ),
        }
    } else if let Some(value) = closed_record::WindowsCRecordReturn::resolve(&module, function, format, target)
        .and_then(|descriptor| descriptor.constant_value(&module, function))
        .transpose()?
    {
        let code = match value {
            closed_record::WindowsCRecordValue::Direct(bytes) =>
                crate::codegen::emit_windows_c_byte_pair_return::<MAX_CODE_BYTES>(bytes),
            closed_record::WindowsCRecordValue::Indirect(bytes) =>
                crate::codegen::emit_windows_c_byte_triple_return::<MAX_CODE_BYTES>(bytes),
        }.map_err(|kind| CompileError {
                kind: CompileErrorKind::Codegen(kind),
                span: Some(function.body_expression_span),
            })?;
        emit_x86_64_coff(symbol, &code)
    } else if let Some(call) = closed_record::checked_indirect_call(&module, function, format, target) {
        let code = crate::codegen::emit_windows_c_record_field_call::<MAX_CODE_BYTES>(
            call.result_offset, call.field_offset, call.frame_size,
        ).map_err(|kind| CompileError {
            kind: CompileErrorKind::Codegen(kind),
            span: Some(call.span),
        })?;
        crate::object::emit_x86_64_coff_with_stack_allocation(
            symbol, &code,
            X86_64PcRelativeRelocation {
                offset: 14,
                symbol: call.callee,
                kind: X86_64PcRelativeRelocationKind::Branch,
            },
            call.frame_size as u8,
        )
    } else if let Some(value) = closed_enum::fold(&module, function)?
        .map_or_else(|| closed_record::fold(&module, function), |value| Ok(Some(value)))?
    {
        let code = crate::codegen::emit_x86_64_integer_return::<MAX_CODE_BYTES>(
            value, function.body_expression_span,
        ).map_err(|error| CompileError {
            kind: CompileErrorKind::Codegen(error.kind),
            span: Some(error.span),
        })?;
        match format {
            ObjectFormat::Elf64 => emit_elf64_x86_64(symbol, &code),
            ObjectFormat::Coff => emit_x86_64_coff(symbol, &code),
        }
    } else {
        let mut runtime_function = *function;
        runtime_function.map_signature_type_names(|name| runtime_type_name(&module, name));
        let output = compile_x86_64_runtime_function_with_options::<
            _,
            MAX_CODE_BYTES,
            MAX_PARAMETERS,
            MAX_EXPRESSION_NODES,
        >(&runtime_function, &resolver, abi, options)
        .map_err(|error| CompileError {
            kind: CompileErrorKind::Codegen(error.kind),
            span: Some(error.span),
        })?;
        // Keep selected-body and reachable-body diagnostics ahead of the isolated check.
        crate::semantics::check_scalar_reassignments_outside_parameter_return(&module, function, &constants)
            .map_err(|error| CompileError {
                kind: CompileErrorKind::Semantic(error.kind),
                span: Some(error.span),
            })?;
        crate::semantics::check_selected_mutable_local_constant_names(&module, function, &constants)
            .map_err(|error| CompileError {
                kind: CompileErrorKind::Semantic(error.kind),
                span: Some(error.span),
            })?;
        let mut relocations = [X86_64ReadonlyRelocation {
            offset: 0,
            data_offset: 0,
        }; crate::MAX_X86_64_READONLY_RELOCATIONS];
        for (destination, source) in relocations.iter_mut().zip(output.readonly_relocations()) {
            *destination = X86_64ReadonlyRelocation {
                offset: source.offset,
                data_offset: source.data_offset,
            };
        }
        let relocation_count = output.readonly_relocations().len();
        match (format, relocation_count) {
            (ObjectFormat::Elf64, 0) => emit_elf64_x86_64(symbol, &output.code),
            (ObjectFormat::Coff, 0) => emit_x86_64_coff(symbol, &output.code),
            (ObjectFormat::Elf64, count) => emit_elf64_x86_64_with_readonly_data(
                symbol,
                &output.code,
                output.readonly_data(),
                &relocations[..count],
            ),
            (ObjectFormat::Coff, count) => emit_x86_64_coff_with_readonly_data(
                symbol,
                &output.code,
                output.readonly_data(),
                &relocations[..count],
            ),
        }
    };
    let object = object.map_err(|error| CompileError {
        kind: CompileErrorKind::Object(error),
        span: Some(function.name_span),
    })?;
    Ok((object, symbol))
}

#[cfg(test)]
mod hosted_array_alias_layout_reference {
    use crate::{
        CodegenOptions, CompileErrorKind, HostedTargetOs, HostedTypeImports,
        ObjectFormat, ParseErrorKind, TargetLayout,
        compile_hosted_source_function_with_imports,
    };

    #[test]
    fn hosted_local_array_alias_size_and_alignment_match_literal() {
        const LOCAL: &str = concat!(
            "type Buffer = [u16; 3]; ",
            "const SIZE: usize = core::mem::size_of::<Buffer>(); ",
            "const ALIGN: usize = core::mem::align_of::<Buffer>(); ",
            "const VALUE: i32 = (SIZE * 10 + ALIGN) as i32; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }",
        );
        const LITERAL: &str =
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 62 }";
        const UNSUPPLIED: &str = concat!(
            "use types::Words as Buffer; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 62 }",
        );

        let target = TargetLayout::hosted_x86_64(HostedTargetOs::Linux);
        let compile = |source: &'static str| {
            compile_hosted_source_function_with_imports::<1024, 256, 12, 4, 8, 32>(
                source,
                "answer",
                ObjectFormat::Elf64,
                target,
                CodegenOptions::CHECKED,
                HostedTypeImports::default(),
                &[],
            )
        };

        let (object, symbol) = compile(LOCAL).unwrap();
        let (literal, literal_symbol) = compile(LITERAL).unwrap();
        assert_eq!(symbol, "answer");
        assert_eq!(literal_symbol, symbol);
        assert_eq!(object.bytes(), literal.bytes());
        assert_eq!(
            compile(UNSUPPLIED).unwrap_err().kind,
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedUsePath),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspection_observes_only_first_bare_private_out_of_line_declaration() {
        let target = TargetLayout::X86_64;
        let features = crate::SourceFeatures::new(&[]).unwrap();
        let source = "// caf\u{e9}\r\nmod r#type; mod later;";
        let (result, declaration) =
            inspect_source_module_with_declaration::<1, 0>(source, target, features);
        assert_eq!(result, inspect_source_module::<1, 0>(source, target, features));
        assert_eq!(
            result.unwrap_err(),
            CompileError {
                kind: CompileErrorKind::Parse(ParseErrorKind::ExpectedItem),
                span: Some(Span { start: 10, end: 13 }),
            },
        );
        assert_eq!(
            declaration,
            Some(InspectedModuleDeclaration {
                name: "type",
                name_span: Span { start: 14, end: 20 },
                span: Span { start: 10, end: 21 },
            }),
        );
        for source in [
            "pub mod child;",
            "mod child {}",
            "mod ;",
            "mod child",
            "#[cfg(false)] mod child; fn leaf() {}",
        ] {
            let (observed, declaration) =
                inspect_source_module_with_declaration::<1, 0>(source, target, features);
            assert_eq!(observed, inspect_source_module::<1, 0>(source, target, features));
            assert_eq!(declaration, None);
        }
    }

    type Artifact = ObjectFile<1024>;

    fn compile(source: &str, name: &str, format: ObjectFormat) -> Result<Artifact, CompileError> {
        compile_source_function::<1024, 256, 8, 4, 8, 32>(
            source,
            name,
            format,
            TargetLayout::X86_64,
        )
    }

    fn compile_wide(
        source: &str,
        name: &str,
        format: ObjectFormat,
    ) -> Result<ObjectFile<4096>, CompileError> {
        compile_source_function::<4096, 2048, 8, 8, 8, 64>(
            source,
            name,
            format,
            TargetLayout::X86_64,
        )
    }

    #[test]
    fn derived_unit_enum_clone_cast_lowers_in_runtime_functions() {
        let source = concat!(
            "#[cfg_attr(all(), derive(Clone))] #[repr(i8)] enum Signal { Down = -2, Up = 3 } ",
            "type Alias = Signal; #[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
            "{ ((Alias::Down).clone() as i32 + 44) + (self::Signal::Up.clone() as i32 - 3) }",
        );
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            compile(source, "answer", format).unwrap();
        }
        let local = concat!(
            "#[derive(Clone)] #[repr(u8)] enum Signal { Up = 42 } ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
            "{ let value = Signal::Up.clone() as i32; value }",
        );
        compile(local, "answer", ObjectFormat::Elf64).unwrap();
    }

    #[test]
    fn derived_enum_clone_requires_supported_runtime_use() {
        let missing = concat!(
            "enum Signal { Up } #[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
            "{ Signal::Up.clone() as i32 }",
        );
        assert_eq!(
            compile(missing, "answer", ObjectFormat::Elf64).unwrap_err().kind,
            CompileErrorKind::Codegen(CodegenErrorKind::UnsupportedDerivedClone)
        );

        let constant = concat!(
            "#[derive(Clone)] enum Signal { Up } const TAG: i32 = Signal::Up.clone() as i32; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { TAG }",
        );
        assert_eq!(
            compile(constant, "answer", ObjectFormat::Elf64).unwrap_err().kind,
            CompileErrorKind::Semantic(SemanticErrorKind::Expression(
                crate::ExpressionErrorKind::NonConstDerivedClone,
            ))
        );
    }

    #[test]
    fn trait_tuple_aliases_share_structural_identity_and_check_sizing_at_use() {
        let source = concat!(
            "type Inner = (u8,); type Pair = (Inner, u16); ",
            "use self::Pair as Shape; trait Gate {} ",
            "impl Gate for Shape {} fn check() where ((u8,), u16): Gate {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }",
        );
        compile(source, "answer", ObjectFormat::Elf64).unwrap();

        let source = concat!(
            "type Pair = (str, u8); trait Gate {} impl Gate for Pair {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }",
        );
        let error = compile(source, "answer", ObjectFormat::Elf64).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnsizedTupleField,
                ..
            })
        ));
        let span = error.span.unwrap();
        assert_eq!(&source[span.start..span.end], "Pair");
    }

    #[test]
    fn trait_array_lengths_resolve_evaluated_module_constants() {
        let source = concat!(
            "const BASE: usize = 2; use self::BASE as PREFIX; ",
            "trait Gate { type Item; } ",
            "impl Gate for u8 { type Item = [u16; PREFIX + 2]; } ",
            "fn check() where u8: Gate<Item = [u16; 4]> {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }",
        );
        compile(source, "answer", ObjectFormat::Elf64).unwrap();

        let source = concat!(
            "const BASE: u8 = 2; trait Gate {} ",
            "impl Gate for [u16; BASE + 2] {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }",
        );
        let error = compile(source, "answer", ObjectFormat::Elf64).unwrap_err();
        let span = error.span.unwrap();
        assert_eq!(&source[span.start..span.end], "[u16; BASE + 2]");
        assert!(matches!(error.kind, CompileErrorKind::TraitImplementation(_)));
    }

    #[test]
    fn uppercase_integer_base_prefixes_report_how_to_fix_the_literal() {
        for source in [
            "const VALUE: i32 = 0X2A; #[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 0X2A }",
        ] {
            let error = compile(source, "answer", ObjectFormat::Elf64).unwrap_err();
            let span = error.span.unwrap();
            assert_eq!(&source[span.start..span.end], "0X");
            assert_eq!(
                error.message(),
                "use a lowercase integer base prefix: `0x`, `0o`, or `0b`"
            );
        }
    }

    #[test]
    fn resolves_root_qualified_values_through_the_module() {
        const PLAIN: &str = "const r#type: i32 = 42; use self::r#type as answer; \
            const RESULT: i32 = answer; \
            #[unsafe(no_mangle)] pub extern \"C\" fn answer_entry() -> i32 { RESULT }";
        const QUALIFIED: &str = "const r#type: i32 = 42; use self::r#type as answer; \
            const RESULT: i32 = crate /* scope */ :: answer; \
            #[unsafe(no_mangle)] pub extern \"C\" fn answer_entry() -> i32 { self::RESULT }";
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            let expected = compile(PLAIN, "answer_entry", format).unwrap();
            let actual = compile(QUALIFIED, "answer_entry", format).unwrap();
            assert_eq!(actual.bytes(), expected.bytes());
        }
        for source in [
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { let value = 42; crate::value }",
            "const r#type: i32 = 42; #[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { self::type }",
        ] {
            assert!(compile(source, "answer", ObjectFormat::Elf64).is_err());
        }
    }

    #[test]
    fn resolves_root_qualified_helper_calls_without_local_capture() {
        const PLAIN: &str = "const RESULT: i32 = compute(); \
            const fn compute() -> i32 { advance(41) } \
            const fn advance(value: i32) -> i32 { value + 1 } \
            fn identity(value: i32) -> i32 { value } use self::identity as finish; \
            #[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { finish(RESULT) }";
        const QUALIFIED: &str = "const RESULT: i32 = crate::compute(); \
            const fn compute() -> i32 { let advance = 0; crate::advance(41) } \
            const fn advance(value: i32) -> i32 { value + 1 } \
            fn identity(value: i32) -> i32 { value } use self::identity as finish; \
            #[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { self::finish(RESULT) }";
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            let expected = compile(PLAIN, "answer", format).unwrap();
            let actual = compile(QUALIFIED, "answer", format).unwrap();
            assert_eq!(actual.bytes(), expected.bytes());
        }

        let source = "const VALUE: i32 = 42; \
            #[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { self::VALUE() }";
        assert!(compile(source, "answer", ObjectFormat::Elf64).is_err());
    }

    #[test]
    fn scalar_alias_signatures_preserve_runtime_object_bytes() {
        const PLAIN: &str = "fn choose(flag: bool, value: u16) -> u16 { if flag { value } else { 0 } } \
            #[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { choose(true, 42u16) as i32 }";
        const ALIASED: &str = "type Flag = bool; type Word = u16; type ExitCode = i32; \
            fn choose(flag: Flag, value: crate::Word) -> Word { if flag { value } else { 0 } } \
            #[unsafe(no_mangle)] pub extern \"C\" fn answer() -> self::ExitCode { choose(true, 42u16) as i32 }";
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            let expected = compile(PLAIN, "answer", format).unwrap();
            let actual = compile(ALIASED, "answer", format).unwrap();
            assert_eq!(actual.bytes(), expected.bytes());
        }

        let source = "type Word = u16; fn read(value: Word) -> Word { value } \
            #[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { read(42u32) as i32 }";
        assert!(compile(source, "answer", ObjectFormat::Elf64).is_err());
    }

    #[test]
    fn inline_hints_preserve_supported_function_object_bytes() {
        const PLAIN: &str = "fn add_one(value: i32) -> i32 { value + 1 } \
            #[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { add_one(41) }";
        const BARE: &str = "#[inline] fn add_one(value: i32) -> i32 { value + 1 } \
            #[inline] #[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { add_one(41) }";
        const MODES: &str = "#[inline(always,)] fn add_one(value: i32) -> i32 { value + 1 } \
            #[inline(r#never)] #[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { add_one(41) }";
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            let expected = compile(PLAIN, "answer", format).unwrap();
            for source in [BARE, MODES] {
                let actual = compile(source, "answer", format).unwrap();
                assert_eq!(actual.bytes(), expected.bytes());
            }
        }
    }

    #[test]
    fn source_cfg_selects_enum_payload_fields_before_layout() {
        const WIDTH: &str = concat!(
            "const WIDTH: usize = core::mem::size_of::<Choice>(); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { WIDTH as i32 + 38 }",
        );
        const VALUE: &str = concat!(
            "const ANSWER: i32 = Choice::Next() as i32; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { ANSWER }",
        );
        let cases = [
            (
                [
                    "#[repr(C, u8)] enum Choice { Kept { x: Word } } type Word = u16; ",
                    WIDTH,
                ]
                .concat(),
                [
                    "#[repr(C, u8)] enum Choice { Kept { ",
                    "#[cfg(target_pointer_width = \"32\")] x: Absent, ",
                    "#[cfg_attr(true, cfg(target_pointer_width = \"64\"))] x: Word } } ",
                    "type Word = u16; ",
                    WIDTH,
                ]
                .concat(),
            ),
            (
                ["#[repr(u8)] enum Choice { Start = 41, Next() } ", VALUE].concat(),
                [
                    "#[repr(u8)] enum Choice { Start = 41, Next(#[cfg(false)] u64) } ",
                    VALUE,
                ]
                .concat(),
            ),
        ];
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            for (ordinary, configured) in &cases {
                let direct = compile(ordinary, "probe", format).unwrap();
                let selected = compile(configured, "probe", format).unwrap();
                assert_eq!(direct.bytes(), selected.bytes());
            }
        }
    }

    #[test]
    fn source_cfg_allows_native_empty_enum_payloads() {
        const ENTRY: &str = concat!(
            "const VALUE: i32 = Choice::Next() as i32; ",
            "const WIDTH: usize = core::mem::size_of::<Choice>(); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { VALUE + WIDTH as i32 + 40 }",
        );
        let ordinary = ["enum Choice { Start {}, Next() } ", ENTRY].concat();
        let configured = [
            "enum Choice { Start { #[cfg(test)] absent: Missing }, ",
            "Next(#[cfg_attr(target_pointer_width = \"64\", cfg(false))] Missing) } ",
            ENTRY,
        ]
        .concat();
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let direct = compile(&ordinary, "probe", format).unwrap();
            let selected = compile(&configured, "probe", format).unwrap();
            assert_eq!(direct.bytes(), selected.bytes());
        }

        let populated = Parser::new("enum Choice { Next(#[cfg(true)] u8) }")
            .parse_module::<1, 0>()
            .unwrap_err();
        assert_eq!(populated.kind, ParseErrorKind::UnsupportedEnumDeclaration);

        let explicit = Parser::new("enum Choice { Start = 41, Next(#[cfg(false)] u8) }")
            .parse_module::<1, 0>()
            .unwrap_err();
        assert_eq!(
            explicit.kind,
            ParseErrorKind::ExplicitEnumDiscriminantRequiresIntegerRepresentation
        );
    }

    #[test]
    fn member_cfg_attr_expands_configuration_guards() {
        const PROBE: &str = concat!(
            "const OFFSET: usize = core::mem::offset_of!(Packet, retained); ",
            "const VALUE: i32 = Choice::Next as i32; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { VALUE + OFFSET as i32 }",
        );
        let ordinary = [
            "#[repr(C)] struct Packet { retained: u16 } ",
            "#[repr(u8)] enum Choice { Start = 41, Next } ",
            PROBE,
        ]
        .concat();
        let configured = [
            "#[repr(C)] struct Packet { ",
            "#[cfg_attr(true, cfg_attr(not(test), cfg(false)))] omitted: u64, ",
            "#[cfg_attr(false, ignored_attribute{ data })] retained: u16 } ",
            "#[repr(u8)] enum Choice { ",
            "#[cfg_attr(target_pointer_width = \"64\", cfg(false))] Removed = 255, ",
            "Start = 41, #[cfg_attr(test, cfg(false))] Next } ",
            PROBE,
        ]
        .concat();
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let direct = compile(&ordinary, "probe", format).unwrap();
            let generated = compile(&configured, "probe", format).unwrap();
            assert_eq!(direct.bytes(), generated.bytes());
        }
    }

    #[test]
    fn source_cfg_selects_enum_variants_consistently() {
        const ENTRY: &str = concat!(
            "const VALUE: i32 = Choice::Next as i32; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { VALUE }",
        );
        let ordinary = ["#[repr(u8)] enum Choice { Start = 41, Next } ", ENTRY].concat();
        let configured = [
            "#[repr(u8)] enum Choice { ",
            "#[cfg(target_pointer_width = \"32\")] Start = 256, ",
            "#[cfg(false)] Missing(Unknown), ",
            "#[cfg(target_pointer_width = \"64\")] Start = 41, ",
            "#[cfg(test)] Omitted = 100, Next } ",
            ENTRY,
        ]
        .concat();
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let control = compile(&ordinary, "probe", format).unwrap();
            let conditional = compile(&configured, "probe", format).unwrap();
            assert_eq!(control.bytes(), conditional.bytes());
        }
        let empty = Parser::new("#[repr(u8)] enum Choice { #[cfg(false)] Removed }")
            .parse_module::<1, 0>()
            .unwrap_err();
        assert_eq!(empty.kind, ParseErrorKind::EmptyRepresentedEnum);
    }

    #[test]
    fn source_cfg_selects_struct_fields_before_layout() {
        const ENTRY: &str = concat!(
            "const SIZE: usize = core::mem::size_of::<Packet>(); ",
            "const OFFSET: usize = core::mem::offset_of!(Packet, amount); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { (SIZE + OFFSET + 36) as i32 }",
        );
        let ordinary = ["#[repr(C)] struct Packet { tag: u8, amount: u16 } ", ENTRY].concat();
        let configured = [
            "#[repr(C)] struct Packet { tag: u8, ",
            "#[cfg(test)] amount: Absent, ",
            "#[cfg(true)] #[cfg(false)] other: u64, ",
            "#[cfg(target_pointer_width = \"64\")] amount: u16 } ",
            ENTRY,
        ]
        .concat();
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let control = compile(&ordinary, "probe", format).unwrap();
            let conditional = compile(&configured, "probe", format).unwrap();
            assert_eq!(control.bytes(), conditional.bytes());
        }

        let duplicate =
            Parser::new("struct Packet { #[cfg(true)] same: u8, #[cfg(not(test))] same: u16 }")
                .parse_module::<1, 0>()
                .unwrap_err();
        assert_eq!(duplicate.kind, ParseErrorKind::DuplicateStructField);
    }

    #[test]
    fn source_cfg_accepts_boolean_literals() {
        const ENTRY: &str = concat!(
            "const SIZE: usize = core::mem::size_of::<Chosen>(); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { SIZE as i32 + 41 }",
        );
        let control = ["#[repr(u8)] enum Chosen { One } ", ENTRY].concat();
        let configured = [
            "#[cfg(false)] mod disabled; ",
            "#[cfg(all(true, not(false)))] #[cfg_attr(any(false, true), repr(u8))] ",
            "#[cfg_attr(false, repr(u16))] enum Chosen { One } ",
            ENTRY,
        ]
        .concat();
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let direct = compile(&control, "probe", format).unwrap();
            let conditional = compile(&configured, "probe", format).unwrap();
            assert_eq!(direct.bytes(), conditional.bytes());
        }

        let invalid = Parser::new("#[cfg(true())] fn rejected() {}")
            .parse_module::<1, 0>()
            .unwrap_err();
        assert_eq!(invalid.kind, ParseErrorKind::InvalidConfigurationPredicate);
        let raw = Parser::new("#[cfg(r#true)] fn named() {}")
            .parse_module::<1, 0>()
            .unwrap_err();
        assert_eq!(raw.kind, ParseErrorKind::UnsupportedConfigurationPredicate);
    }

    #[test]
    fn source_cfg_uses_explicit_target_pointer_width() {
        const WIDTHS: &str = concat!(
            "#[cfg(target_pointer_width = \"16\")] fn narrow() {} ",
            "#[cfg(target_pointer_width = \"32\")] fn usual() {} ",
            "#[cfg(all(target_pointer_width = r\"64\", not(target_pointer_width = \"064\")))] ",
            "fn wide() {}",
        );
        let absent = Parser::new(WIDTHS).parse_module::<1, 0>().unwrap_err();
        assert_eq!(absent.kind, ParseErrorKind::ConfigurationTargetRequired);
        for (bits, name) in [(16, "narrow"), (32, "usual"), (64, "wide")] {
            let module = Parser::new(WIDTHS)
                .with_target_layout(TargetLayout::new(bits).unwrap())
                .parse_module::<1, 0>()
                .unwrap();
            assert_eq!(module.item_count(), 1);
            let Some(Item::Function(function)) = module.items()[0] else {
                panic!("expected the selected function");
            };
            assert_eq!(function.name, name);
        }

        const PROBE: &str = concat!(
            "#[cfg(target_pointer_width = \"32\")] const VALUE: i32 = 13; ",
            "#[cfg(target_pointer_width = r\"64\")] const VALUE: i32 = 42; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { VALUE }",
        );
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            compile(PROBE, "probe", format).unwrap();
        }
    }

    #[test]
    fn module_array_lengths_evaluate_cfg_macros() {
        use crate::HostedTargetOs;

        const ENTRY: &str = concat!(
            "const VALUE: i32 = (core::mem::size_of::<Packet>() ",
            "+ core::mem::align_of::<Packet>() + core::mem::offset_of!(Packet, tail)) as i32; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { VALUE }",
        );
        let ordinary = [
            "#[repr(C)] struct Packet { payload: [u8; 1], tail: u8 } ",
            ENTRY,
        ]
        .concat();
        let configured = [
            "#[repr(C)] struct Packet { ",
            "payload: [u8; cfg![any(windows, unix)] as usize], tail: u8 } ",
            ENTRY,
        ]
        .concat();
        let wrong = [
            "#[repr(C)] struct Packet { payload: [u8; cfg!(true)], tail: u8 } ",
            ENTRY,
        ]
        .concat();
        for (format, os) in [
            (ObjectFormat::Coff, HostedTargetOs::Windows),
            (ObjectFormat::Elf64, HostedTargetOs::Linux),
        ] {
            let direct = compile(&ordinary, "probe", format).unwrap();
            let selected = compile_source_function::<1024, 256, 8, 4, 8, 32>(
                &configured,
                "probe",
                format,
                TargetLayout::hosted_x86_64(os),
            )
            .unwrap();
            assert_eq!(direct.bytes(), selected.bytes());
            assert!(compile(&wrong, "probe", format).is_err());
        }
    }

    #[test]
    fn scalar_module_initializers_evaluate_cfg_macros() {
        const ENTRY: &str = concat!(
            "const VALUE: i32 = if SELECTED { 42 } else { 7 }; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { VALUE }",
        );
        let ordinary = ["const SELECTED: bool = true; ", ENTRY].concat();
        let configured = [
            "const SELECTED: bool = cfg![target_arch = r\"x86_64\",] ",
            "&& !cfg!{test}; ",
            ENTRY,
        ]
        .concat();
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let direct = compile(&ordinary, "probe", format).unwrap();
            let selected = compile(&configured, "probe", format).unwrap();
            assert_eq!(direct.bytes(), selected.bytes());
        }

        let invalid = ["const SELECTED: bool = cfg!(true, false); ", ENTRY].concat();
        let error = compile(&invalid, "probe", ObjectFormat::Coff).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Semantic(SemanticErrorKind::Expression(
                crate::ExpressionErrorKind::InvalidConfigurationPredicate
            ))
        );
        let span = error.span.unwrap();
        assert_eq!(&invalid[span.start..span.end], "false");
    }

    #[test]
    fn source_cfg_uses_explicit_target_endianness() {
        const ENTRY: &str = concat!(
            "const VALUE: i32 = Marker::Next as i32; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { VALUE }",
        );
        let ordinary = ["#[repr(u8)] enum Marker { Start = 41, Next } ", ENTRY].concat();
        let configured = [
            "#[cfg_attr(target_endian = \"little\", repr(u8))] ",
            "enum Marker { #[cfg(target_endian = \"big\")] Start = 1, ",
            "#[cfg(target_endian = r\"little\")] Start = 41, Next } ",
            ENTRY,
        ]
        .concat();
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let direct = compile(&ordinary, "probe", format).unwrap();
            let selected = compile(&configured, "probe", format).unwrap();
            assert_eq!(direct.bytes(), selected.bytes());
        }

        let unknown = Parser::new(&configured)
            .with_target_layout(TargetLayout::new(64).unwrap())
            .parse_module::<4, 0>()
            .unwrap_err();
        assert_eq!(unknown.kind, ParseErrorKind::ConfigurationTargetRequired);
    }

    #[test]
    fn source_cfg_uses_explicit_hosted_target_os() {
        use crate::HostedTargetOs;

        const SOURCE: &str = concat!(
            "#[cfg(all(windows, target_family = \"windows\", target_os = \"windows\"))] ",
            "fn windows_target() {} ",
            "#[cfg(all(unix, target_family = \"unix\", target_os = r\"linux\"))] ",
            "fn linux_target() {}",
        );
        for (os, expected) in [
            (HostedTargetOs::Windows, "windows_target"),
            (HostedTargetOs::Linux, "linux_target"),
        ] {
            let module = Parser::new(SOURCE)
                .with_target_layout(TargetLayout::hosted_x86_64(os))
                .parse_module::<1, 0>()
                .unwrap();
            assert_eq!(module.item_count(), 1);
            let Some(Item::Function(function)) = module.items()[0] else {
                panic!("expected the configured function");
            };
            assert_eq!(function.name, expected);
        }

        let unknown = Parser::new(SOURCE)
            .with_target_layout(TargetLayout::X86_64)
            .parse_module::<1, 0>()
            .unwrap_err();
        assert_eq!(unknown.kind, ParseErrorKind::ConfigurationTargetRequired);
    }

    #[test]
    fn source_cfg_uses_explicit_target_architecture() {
        const ENTRY: &str = concat!(
            "#[repr(u8)] enum Choice { ",
            "#[cfg(target_arch = \"aarch64\")] Other = 255, ",
            "#[cfg(all(target_arch = r\"x86_64\", target_pointer_width = \"64\"))] ",
            "Start = 41, Next } ",
            "const VALUE: i32 = Choice::Next as i32; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { VALUE }",
        );
        let ordinary = [
            "#[repr(u8)] enum Choice { Start = 41, Next } ",
            "const VALUE: i32 = Choice::Next as i32; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { VALUE }",
        ]
        .concat();
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let direct = compile(&ordinary, "probe", format).unwrap();
            let configured = compile(ENTRY, "probe", format).unwrap();
            assert_eq!(direct.bytes(), configured.bytes());
        }

        let unspecified = Parser::new(ENTRY)
            .with_target_layout(TargetLayout::new(64).unwrap())
            .parse_module::<4, 0>()
            .unwrap_err();
        assert_eq!(
            unspecified.kind,
            ParseErrorKind::ConfigurationTargetRequired
        );
    }

    #[test]
    fn conditional_item_attributes_apply_only_when_selected() {
        const ENTRY: &str = concat!(
            "const WIDTH: usize = core::mem::size_of::<Choice>(); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { WIDTH as i32 + 41 }",
        );
        let control = ["#[repr(u8)] enum Choice { Value = 7 } ", ENTRY].concat();
        let conditional = [
            "#[cfg_attr(all(), cfg_attr(not(test), repr(u8)))] ",
            "#[cfg_attr(test, repr(u16), cold(), inactive_note = \"test only\")] ",
            "enum Choice { Value = 7 } ",
            ENTRY,
        ]
        .concat();
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let control_object = compile(&control, "probe", format).unwrap();
            let conditional_object = compile(&conditional, "probe", format).unwrap();
            assert_eq!(control_object.bytes(), conditional_object.bytes());
            for (attribute, error) in [
                (
                    "#[cfg_attr(test, cold() extra)]",
                    ParseErrorKind::InvalidConditionalAttribute,
                ),
                (
                    "#[cfg_attr(not(test), cold())]",
                    ParseErrorKind::InvalidColdHint,
                ),
            ] {
                let source = [attribute, " ", &control].concat();
                let actual = compile(&source, "probe", format).unwrap_err();
                assert_eq!(actual.kind, CompileErrorKind::Parse(error));
            }
        }
    }

    #[test]
    fn source_configuration_only_admits_enabled_items() {
        const CONTROL: &str = concat!(
            "const VALUE: i32 = 40; fn extra() -> i32 { 2 } ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { VALUE + extra() }",
        );
        const CONFIGURED: &str = concat!(
            "#[cfg(test)] mod test_only; ",
            "#[cfg(any())] mod skipped { #[test] fn unknown() { let _: Unavailable = (); } } ",
            "#[cfg(test)] use self::UNDECLARED as VALUE; ",
            "#[cfg(all())] #[cfg(test)] const VALUE: i32 = UNDECLARED; ",
            "#[cfg(not(test,))] const VALUE: i32 = 40; ",
            "#[cfg(test)] fn extra() -> i32 { unknown() } ",
            "#[cfg(all(any(test, all()), not(any()),))] fn extra() -> i32 { 2 } ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { VALUE + extra() }",
        );
        let one_item = concat!(
            "fn selected() {} ",
            "#[cfg(test)] use self::{Missing as first, Absent as second}; ",
            "#[cfg(any())] mod missing;",
        );
        let module = crate::Parser::new(one_item).parse_module::<1, 0>().unwrap();
        assert_eq!(module.item_count(), 1);
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let control = compile(CONTROL, "probe", format).unwrap();
            let configured = compile(CONFIGURED, "probe", format).unwrap();
            assert_eq!(control.bytes(), configured.bytes());
            for source in [
                "#[cfg(not())] const VALUE: i32 = 42;",
                "#[cfg(not(test, all()))] const VALUE: i32 = 42;",
                "#[cfg(test, all())] const VALUE: i32 = 42;",
                "#[cfg(test)] const VALUE: i32 = 42; #[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { VALUE }",
            ] {
                assert!(compile(source, "probe", format).is_err(), "{source}");
            }
        }
    }

    #[test]
    fn freestanding_crate_attributes_preserve_explicit_entry() {
        const ENTRY: &str = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let unannotated = compile(ENTRY, "answer", format).unwrap();
            for header in [
                "#![no_main]\n",
                "#![no_std]\n#![no_main]\n",
                "#! /* crate header */ [r#no_main]\n#![r#no_std]\n",
            ] {
                let source = [header, ENTRY].concat();
                let annotated = compile(&source, "answer", format).unwrap();
                assert_eq!(annotated.bytes(), unannotated.bytes());
            }
            for (header, kind) in [
                (
                    "#![no_main(extra)]\n",
                    ParseErrorKind::ExpectedAttributeDelimiter,
                ),
                ("#[no_main]\n", ParseErrorKind::UnsupportedAttribute),
            ] {
                let source = [header, ENTRY].concat();
                let error = compile(&source, "answer", format).unwrap_err();
                assert_eq!(error.kind, CompileErrorKind::Parse(kind));
            }
        }
    }

    #[test]
    fn source_cfg_selects_checked_trait_parameters() {
        const ENTRY: &str = "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { 42 }";
        let ordinary = [
            "trait Reward { fn pick<'a>(&self, value: &'a u8) -> &'a u8; } ",
            "struct Chosen; impl Reward for Chosen { ",
            "fn pick<'a>(&self, value: &'a u8) -> &'a u8 { value } } ",
            ENTRY,
        ]
        .concat();
        let configured = [
            "trait Reward { fn pick<'a>(&self, #[cfg(test)] unused: Missing, ",
            "value: &'a u8) -> &'a u8; } ",
            "struct Chosen; impl Reward for Chosen { ",
            "fn pick<'a>(&self, #[cfg_attr(true, cfg(false))] value: Missing, ",
            "value: &'a u8) -> &'a u8 { value } } ",
            ENTRY,
        ]
        .concat();
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let direct = compile(&ordinary, "probe", format).unwrap();
            let selected = compile(&configured, "probe", format).unwrap();
            assert_eq!(direct.bytes(), selected.bytes());
        }
    }

    #[test]
    fn source_cfg_selects_trait_associated_types_and_constants() {
        const ENTRY: &str = "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { 42 }";
        let ordinary = [
            "trait Reward { type Value; const TOTAL: i32; } struct Chosen; ",
            "impl Reward for Chosen { type Value = u8; const TOTAL: i32 = 42; } ",
            ENTRY,
        ]
        .concat();
        let configured = [
            "trait Reward { #[cfg(test)] type Hidden; ",
            "#[cfg(false)] const TOTAL: Unknown; type Value; const TOTAL: i32; } ",
            "struct Chosen; impl Reward for Chosen { ",
            "#[cfg(false)] type Value = Missing; type Value = u8; ",
            "#[cfg_attr(not(test), cfg(false))] const TOTAL: Missing = 0; ",
            "const TOTAL: i32 = 42; } ",
            ENTRY,
        ]
        .concat();
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let direct = compile(&ordinary, "probe", format).unwrap();
            let selected = compile(&configured, "probe", format).unwrap();
            assert_eq!(direct.bytes(), selected.bytes());
        }

        let module = Parser::new(&configured).parse_module::<8, 4>().unwrap();
        let Some(Item::TraitImplementation(implementation)) = module.items()[2] else {
            panic!("expected the configured trait implementation");
        };
        let [Some(ty)] = implementation.associated_types() else {
            panic!("expected one associated type");
        };
        let [Some(constant)] = implementation.associated_constants() else {
            panic!("expected one associated constant");
        };
        assert_eq!(ty.value.text, "u8");
        assert_eq!(constant.ty.text, "i32");
    }

    #[test]
    fn source_cfg_selects_checked_trait_methods() {
        const ENTRY: &str = "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { 42 }";
        let ordinary = [
            "trait Reward { fn amount(&self) -> u8; } struct Chosen; ",
            "impl Reward for Chosen { fn amount(&self) -> u8 { 42 } } ",
            ENTRY,
        ]
        .concat();
        let configured = [
            "trait Reward { #[cfg(test)] fn additional(&self); ",
            "#[cfg(false)] fn amount(&self) -> Missing; fn amount(&self) -> u8; } ",
            "struct Chosen; impl Reward for Chosen { ",
            "#[cfg_attr(not(test), cfg(false))] fn additional(&self) {} ",
            "#[cfg_attr(true, inline)] fn amount(&self) -> u8 { 42 } } ",
            ENTRY,
        ]
        .concat();
        let missing = [
            "trait Reward { #[cfg(not(test))] fn amount(&self) -> u8; } ",
            "struct Chosen; impl Reward for Chosen {} ",
            ENTRY,
        ]
        .concat();
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let direct = compile(&ordinary, "probe", format).unwrap();
            let selected = compile(&configured, "probe", format).unwrap();
            assert_eq!(direct.bytes(), selected.bytes());
            let rejected = compile(&missing, "probe", format).unwrap_err();
            assert!(matches!(
                rejected.kind,
                CompileErrorKind::TraitImplementation(_)
            ));
        }
    }

    #[test]
    fn local_const_generic_argument_uses_checked_scalar_evaluation() {
        let entry = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { ANSWER as i32 }";
        let helper = "const fn add<const N: u32>(value: u32) -> u32 { N + value }";
        let compile = |initializer: &str| {
            let source = [helper, "const ANSWER: u32 = ", initializer, ";", entry].concat();
            compile_hosted_source_function_with_symbol::<1024, 256, 12, 4, 8, 32>(
                &source, "answer", ObjectFormat::Elf64, TargetLayout::X86_64, CodegenOptions::CHECKED,
            ).map(|(object, _)| object).map_err(|error| error.kind)
        };
        assert_eq!(compile("add::<40u32>(2)").unwrap().bytes(),
            compile("42").unwrap().bytes());
        assert_eq!(compile("self::add::<40,>(2)").unwrap().bytes(),
            compile("42").unwrap().bytes());
        assert_eq!(compile("add::<40u64>(2)").unwrap_err(),
            CompileErrorKind::Semantic(SemanticErrorKind::LocalConstGenericArgumentType));
        assert_eq!(compile("add::<40, 41>(2)").unwrap_err(),
            CompileErrorKind::Semantic(SemanticErrorKind::Expression(
                crate::ExpressionErrorKind::LocalConstGenericArgumentCount,
            )));
        assert_eq!(compile("add(2)").unwrap_err(),
            CompileErrorKind::Semantic(SemanticErrorKind::LocalConstGenericArgumentCount));
        assert!(compile("add::<4294967295>(1)").is_err());
    }

    #[test]
    fn local_runtime_const_generic_arguments_are_checked() {
        let helper = "fn add<const N: u32>(value: u32) -> u32 { value + N }";
        let entry = "#[unsafe(no_mangle)] pub extern \"C\" fn probe(value: u32) -> u32 { ";
        let compile = |call: &str, format| {
            let source = [helper, entry, call, " }"].concat();
            compile_hosted_source_function_with_symbol::<1024, 256, 12, 4, 8, 32>(
                &source, "probe", format, TargetLayout::X86_64, CodegenOptions::CHECKED,
            )
            .map(|(object, _)| object)
            .map_err(|error| error.kind)
        };
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            assert!(compile("self::add::<40u32>(value)", format).is_ok());
            assert_eq!(
                compile("add::<40u64>(value)", format).unwrap_err(),
                CompileErrorKind::Codegen(CodegenErrorKind::LocalConstGenericArgumentType),
            );
            for call in ["add(value)", "add::<40, 41>(value)"] {
                assert_eq!(
                    compile(call, format).unwrap_err(),
                    CompileErrorKind::Codegen(CodegenErrorKind::Expression(
                        crate::ExpressionErrorKind::LocalConstGenericArgumentCount,
                    )),
                );
            }
            assert!(compile("add::<40>(true)", format).is_err());
            assert!(compile("add::<40>()", format).is_err());
        }
    }

    #[test]
    fn local_generic_function_headers_parse_before_instantiation() {
        let source = "fn width<'a, const N: usize, const FLAG: bool, const LABEL: char>(
            bytes: &'a [u8; N],
        ) -> usize { if FLAG && LABEL == 'x' { bytes.len() } else { 0 } }";
        let module = Parser::new(source).parse_module::<4, 2>().unwrap();
        let Item::Function(function) = module.items()[0].as_ref().unwrap() else {
            panic!("expected a local function");
        };
        assert!(function.is_generic());
        assert_eq!(function.parameters()[0].unwrap().ty.text, "&'a [u8; N]");
        assert_eq!(function.return_type.unwrap().text, "usize");

        for (invalid, expected) in [
            ("fn f<const N: f32>() {}", ParseErrorKind::UnsupportedConstGenericParameterType),
            ("fn f<const N: usize, const N: usize>() {}", ParseErrorKind::DuplicateFunctionGenericParameter),
            ("fn f<const N: usize, 'a>() {}", ParseErrorKind::UnsupportedFunctionGenericParameter),
            ("fn f<const N: usize = 1>() {}", ParseErrorKind::UnsupportedFunctionGenericParameter),
            ("fn f<const A: usize, const B: usize, const C: usize, const D: usize,
                const E: usize, const F: usize, const G: usize, const H: usize,
                const I: usize>() {}", ParseErrorKind::TooManyFunctionGenericParameters),
        ] {
            assert_eq!(Parser::new(invalid).parse_module::<4, 2>().unwrap_err().kind, expected);
        }

        let source = [source, "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }"]
            .join("\n");
        let error = compile_hosted_source_function_with_type_imports::<1024, 256, 12, 4, 8, 32>(
            &source, "answer", ObjectFormat::Elf64, TargetLayout::X86_64, CodegenOptions::CHECKED,
            HostedTypeImports::default(),
        ).unwrap_err();
        assert_eq!(error.kind, CompileErrorKind::Semantic(SemanticErrorKind::UnsupportedGenericFunction));
    }

    #[test]
    fn source_cfg_selects_free_function_parameters() {
        const ENTRY: &str = concat!(
            "-> i32 { left - right } const VALUE: i32 = difference(50, 8); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { VALUE }",
        );
        let ordinary = ["const fn difference(left: i32, right: i32) ", ENTRY].concat();
        let configured = [
            "const fn difference(#[cfg(test)] ignored: Missing, left: i32, ",
            "#[cfg_attr(not(test), cfg(false))] right: Invalid, right: i32,) ",
            ENTRY,
        ]
        .concat();
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let direct = compile(&ordinary, "probe", format).unwrap();
            let selected = compile(&configured, "probe", format).unwrap();
            assert_eq!(direct.bytes(), selected.bytes());
        }

        let c_body = "-> i32 { left - right }";
        let direct_c = [
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe(left: i32, right: i32) ",
            c_body,
        ]
        .concat();
        let configured_c = [
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe(",
            "left: i32, #[cfg(false)] omitted: Missing, right: i32) ",
            c_body,
        ]
        .concat();
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let direct = compile(&direct_c, "probe", format).unwrap();
            let selected = compile(&configured_c, "probe", format).unwrap();
            assert_eq!(direct.bytes(), selected.bytes());
        }

        let module = Parser::new("fn tiny(#[cfg(test)] ignored: Missing, kept: u8) {}")
            .parse_module::<1, 1>()
            .unwrap();
        let Some(Item::Function(tiny)) = module.items()[0] else {
            panic!("expected the configured function");
        };
        assert_eq!(tiny.parameters().len(), 1);
        assert_eq!(tiny.parameters()[0].unwrap().name, "kept");
    }

    #[test]
    fn source_cfg_omits_inactive_use_paths() {
        const ENTRY: &str = concat!(
            "type Local = u8; use self::Local as Word; ",
            "const VALUE: Word = 42; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { VALUE as i32 }",
        );
        let configured = [
            "#[cfg(test)] use core::ops::Add; ",
            "#[cfg(false)] use ::absent::support::{self as Word, types::{Item as _, *}}; ",
            "#[cfg_attr(not(test), cfg(false))] use Missing; ",
            ENTRY,
        ]
        .concat();
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let direct = compile(ENTRY, "probe", format).unwrap();
            let selected = compile(&configured, "probe", format).unwrap();
            assert_eq!(direct.bytes(), selected.bytes());
        }

        let malformed = Parser::new("#[cfg(false)] use absent::support::{First Second};")
            .parse_module::<1, 0>()
            .unwrap_err();
        assert_eq!(malformed.kind, ParseErrorKind::ExpectedUseSeparator);
    }

    #[test]
    fn source_cfg_omits_inactive_extern_crates() {
        const ENTRY: &str = "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { 42 }";
        let configured = [
            "#[cfg(test)] extern crate std; ",
            "#[cfg_attr(true, cfg(false))] extern crate Absent as _; ",
            "#[cfg(false)] extern crate self as r#type; ",
            "#[cfg(false)] extern \"Rust\" fn hidden() -> i32 { 0 } ",
            ENTRY,
        ]
        .concat();
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let direct = compile(ENTRY, "probe", format).unwrap();
            let selected = compile(&configured, "probe", format).unwrap();
            assert_eq!(direct.bytes(), selected.bytes());
        }

        for (prefix, kind) in [
            (
                "#[cfg(true)] extern crate Absent;",
                ParseErrorKind::UnsupportedExternCrate,
            ),
            (
                "#[cfg(false)] extern crate Absent as ;",
                ParseErrorKind::ExpectedIdentifier,
            ),
            (
                "#[cfg(false)] extern crate Absent",
                ParseErrorKind::ExpectedSemicolon,
            ),
        ] {
            let source = [prefix, ENTRY].join(" ");
            let error = compile(&source, "probe", ObjectFormat::Coff).unwrap_err();
            assert_eq!(error.kind, CompileErrorKind::Parse(kind));
        }
    }

    #[test]
    fn conditional_freestanding_crate_attributes_preserve_explicit_entry() {
        const ENTRY: &str = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        let ordinary = ["#![no_std]\n#![no_main]\n", ENTRY].concat();
        let configured = [
            "#![cfg_attr(test, allow(dead_code))]\n",
            "#![cfg_attr(not(test), no_std, cfg_attr(true, r#no_main))]\n",
            ENTRY,
        ]
        .concat();
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let direct = compile(&ordinary, "answer", format).unwrap();
            let selected = compile(&configured, "answer", format).unwrap();
            assert_eq!(direct.bytes(), selected.bytes());
        }
        for (header, kind) in [
            (
                "#![cfg_attr(true, no_main(extra))]\n",
                ParseErrorKind::InvalidConditionalAttribute,
            ),
            (
                "#![cfg_attr(not(test), unsupported)]\n",
                ParseErrorKind::UnsupportedAttribute,
            ),
        ] {
            let source = [header, ENTRY].concat();
            let error = compile(&source, "answer", ObjectFormat::Coff).unwrap_err();
            assert_eq!(error.kind, CompileErrorKind::Parse(kind));
        }
    }

    #[test]
    fn safe_external_definitions_resolve_supported_abi_names() {
        const CONTROL: &str = concat!(
            "const fn seed() -> i32 { 40 } const START: i32 = seed(); ",
            "fn step(value: i32) -> i32 { value + 2 } ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { step(START) }",
        );
        const EXPLICIT: &str = concat!(
            "const extern \"Rust\" fn seed() -> i32 { 40 } const START: i32 = seed(); ",
            "extern r\"Rust\" fn step(value: i32) -> i32 { value + 2 } ",
            "#[unsafe(no_mangle)] pub extern r\"C\" fn answer() -> i32 { step(START) }",
        );
        const ABI_MIX: &str = concat!(
            "#[mrml_abi::export(version = 1)] ",
            "pub extern \"Rust\" fn answer() -> i32 { 42 }",
        );
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let implicit = compile(CONTROL, "answer", format).unwrap();
            let explicit = compile(EXPLICIT, "answer", format).unwrap();
            assert_eq!(implicit.bytes(), explicit.bytes());
            let mismatched = compile(ABI_MIX, "answer", format).unwrap_err();
            assert_eq!(
                mismatched.kind,
                CompileErrorKind::Parse(ParseErrorKind::UnsupportedAttribute)
            );
            let invalid = EXPLICIT.replace("r\"Rust\"", "\"rust\"");
            let error = compile(&invalid, "answer", format).unwrap_err();
            assert_eq!(
                error.kind,
                CompileErrorKind::Parse(ParseErrorKind::UnsupportedAbi)
            );
        }
    }

    #[test]
    fn trait_methods_resolve_raw_lifetime_names() {
        let positive = [
            concat!(
                "trait Picker { fn pick<'r#type>(&self, value: &'r#type i32) -> &'r#type i32 ",
                "{ let selected: &'r#type i32 = value; selected } }",
            ),
            "trait Picker { fn pick<'r#src>(&'src self) -> &'r#src Self { self } }",
            "trait Picker { fn pick(&self, x: &'r#static i32) -> &'static i32 { x } }",
        ];
        let negative = [
            concat!(
                "trait Picker { fn pick<'a, 'r#a>(&self, value: &'a i32) ",
                "-> &'a i32 { value } }",
            ),
            concat!(
                "trait Picker { fn pick<'r#a, 'b>(&self, a: &'a i32, b: &'b i32) ",
                "-> &'r#a i32 { b } }",
            ),
            "trait Picker { fn pick<'type>(&self, x: &'type i32) -> &'type i32 { x } }",
        ];
        let entry = "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            for body in positive {
                let source = [body, " ", entry].concat();
                assert!(compile(&source, "probe", format).is_ok(), "{source}");
            }
            for body in negative {
                let source = [body, " ", entry].concat();
                assert!(compile(&source, "probe", format).is_err(), "{source}");
            }
        }
    }

    #[test]
    fn optimization_hints_preserve_trait_method_checks() {
        const PROBE: &str = concat!(
            "struct Marker; ",
            "trait Pick { #[inline(always)] fn choose(&self, value: i32) -> i32 { value } } ",
            "impl Pick for Marker { #[cold] #[inline(never,)] ",
            "fn choose(&self, value: i32) -> i32 { value } } ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { 42 }",
        );
        let invalid = [
            (
                "trait Pick { #[inline] fn choose(&self) -> i32; }",
                ParseErrorKind::OptimizationHintRequiresMethodBody,
            ),
            (
                "trait Pick { #[cold] const ITEM: i32 = 42; }",
                ParseErrorKind::OptimizationHintRequiresMethodBody,
            ),
            (
                "trait Pick { #[cold()] fn choose(&self) {} }",
                ParseErrorKind::InvalidColdHint,
            ),
        ];
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            compile(PROBE, "probe", format).unwrap();
            for (source, kind) in invalid {
                let error = compile(source, "probe", format).unwrap_err();
                assert_eq!(error.kind, CompileErrorKind::Parse(kind));
            }
        }
    }

    #[test]
    fn cold_function_hint_preserves_object_bytes() {
        const ORDINARY: &str = concat!(
            "#[inline(never)] fn shift(value: i32) -> i32 { value + 1 } ",
            "const fn initial() -> i32 { 41 } const INITIAL: i32 = initial(); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { shift(INITIAL) }",
        );
        const COLD: &str = concat!(
            "#[cold] #[inline(never)] fn shift(value: i32) -> i32 { value + 1 } ",
            "#[cold] const fn initial() -> i32 { 41 } const INITIAL: i32 = initial(); ",
            "#[cold] #[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { shift(INITIAL) }",
        );
        let invalid = [
            ("#[cold()] fn item() {}", ParseErrorKind::InvalidColdHint),
            (
                "#[cold] const VALUE: i32 = 7;",
                ParseErrorKind::ColdRequiresFunction,
            ),
            (
                "#[cold] struct Marker;",
                ParseErrorKind::ColdRequiresFunction,
            ),
        ];
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let ordinary = compile(ORDINARY, "answer", format).unwrap();
            let cold = compile(COLD, "answer", format).unwrap();
            assert_eq!(ordinary.bytes(), cold.bytes());
            for (source, kind) in invalid {
                let error = compile(source, "answer", format).unwrap_err();
                assert_eq!(error.kind, CompileErrorKind::Parse(kind));
            }
        }
    }

    #[test]
    fn safe_c_foreign_record_producer_binds_its_declared_result() {
        const RECORD: &str = "#[repr(C)] struct Reading { level: u8, status: u8, channel: u8 } ";
        const DECLARATION: &str = "unsafe extern \"C\" { safe fn read_sample() -> Reading; } ";
        const ENTRY: &str = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u8 { 42 }";
        let compile_source = |source: &str| compile_source_function::<1024, 256, 8, 4, 8, 32>(
            source, "answer", ObjectFormat::Coff, TargetLayout::hosted_x86_64(crate::HostedTargetOs::Windows),
        );
        let control = compile_source(ENTRY).unwrap();
        let source = [DECLARATION, RECORD, ENTRY].concat();
        assert_eq!(compile_source(&source).unwrap().bytes(), control.bytes());

        let unknown = source.replace("-> Reading", "-> Missing");
        let error = compile_source(&unknown).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Semantic(SemanticErrorKind::UnsupportedForeignCResultType)
        );
        let span = error.span.unwrap();
        assert_eq!(&unknown[span.start..span.end], "Missing");

        let duplicate = [RECORD, DECLARATION, DECLARATION, ENTRY].concat();
        assert_eq!(
            compile_source(&duplicate).unwrap_err().kind,
            CompileErrorKind::Semantic(SemanticErrorKind::DuplicateDefinition)
        );
        let default_unsafe = source.replace("safe fn", "fn");
        assert_eq!(
            compile_source(&default_unsafe).unwrap_err().kind,
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedForeignCDeclaration)
        );
        let caller = source.replace("{ 42 }", "{ let sample: Reading = read_sample(); sample.channel }");
        let object = compile_source(&caller).unwrap();
        let bytes = object.bytes();
        let u32_at = |offset| u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
        assert_eq!(&bytes[2..4], &[3, 0]);
        assert_eq!(&bytes[60..66], b".xdata");
        assert_eq!(&bytes[100..106], b".pdata");
        let unwind = u32_at(80) as usize;
        assert_eq!(&bytes[unwind..unwind + 8], &[1, 8, 1, 0, 8, 0x42, 0, 0]);
        let runtime_function = u32_at(120) as usize;
        assert_eq!(u32_at(runtime_function + 4), 28);
        let relocations = u32_at(124) as usize;
        for (index, target) in [0, 0, 2].into_iter().enumerate() {
            let entry = relocations + 10 * index;
            assert_eq!(u32_at(entry), 4 * index as u32);
            assert_eq!(u32_at(entry + 4), target);
            assert_eq!(&bytes[entry + 8..entry + 10], &[3, 0]);
        }

        let unsupported = source.replace("{ 42 }", "{ read_sample().level }");
        assert!(compile_source(&unsupported).is_err());
    }

    #[test]
    fn explicit_export_names_select_the_object_symbol() {
        const CONTROL: &str =
            "#[unsafe(no_mangle)] pub extern \"C\" fn ordinary_answer() -> i32 { 42 }";
        const PUBLIC: &str =
            "#[unsafe(export_name = \"ordinary_answer\")] pub extern \"C\" fn source() -> i32 { 42 }";
        const PRIVATE: &str = r##"
            #[unsafe(export_name = r#"ordinary_answer"#)]
            extern "C" fn source() -> i32 { 42 }
        "##;
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            let control = compile(CONTROL, "ordinary_answer", format).unwrap();
            for source in [PUBLIC, PRIVATE] {
                let (object, symbol) =
                    compile_source_function_with_symbol::<1024, 256, 8, 4, 8, 32>(
                        source,
                        "source",
                        format,
                        TargetLayout::X86_64,
                        CodegenOptions::CHECKED,
                    )
                    .unwrap();
                assert_eq!(symbol, "ordinary_answer");
                assert_eq!(object.bytes(), control.bytes());
                assert_eq!(
                    compile(source, symbol, format).unwrap_err().kind,
                    CompileErrorKind::FunctionNotFound
                );
            }
        }
    }

    #[test]
    fn zero_field_structs_reserve_their_rust_namespaces() {
        const CONTROL: &str = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        const NOMINAL: &str = concat!(
            "struct Marker; trait Tagged {} impl Tagged for Marker {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }",
        );
        const BRACED: &str = concat!(
            "struct Marker {} const Marker: i32 = 42; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { Marker }",
        );
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            let control = compile(CONTROL, "answer", format).unwrap();
            for source in [NOMINAL, BRACED] {
                let object = compile(source, "answer", format).unwrap();
                assert_eq!(object.bytes(), control.bytes(), "{source}");
            }
        }
        for source in [
            "struct Marker; type Marker = i32;",
            "struct Marker; const Marker: i32 = 42;",
            "struct Marker(); const Marker: i32 = 42;",
        ] {
            let error = compile(source, "answer", ObjectFormat::Elf64).unwrap_err();
            assert_eq!(
                error.kind,
                CompileErrorKind::Semantic(SemanticErrorKind::DuplicateDefinition)
            );
            assert_eq!(error.span.unwrap().start, source.rfind("Marker").unwrap());
        }
    }

    #[test]
    fn scalar_struct_field_types_resolve_through_the_module() {
        const CONTROL: &str = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        const NAMED: &str = concat!(
            "struct Reading { value: self::Word, tag: char } ",
            "type Base = u16; use self::Base as Word; const Reading: i32 = 42; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { Reading }",
        );
        const TUPLE: &str = concat!(
            "struct Pair(u16, bool); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }",
        );
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            let control = compile(CONTROL, "answer", format).unwrap();
            for source in [NAMED, TUPLE] {
                assert_eq!(
                    compile(source, "answer", format).unwrap().bytes(),
                    control.bytes()
                );
            }
        }
        const UNKNOWN: &str = "struct Reading { value: Missing }";
        let error = compile(UNKNOWN, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Semantic(SemanticErrorKind::UnsupportedStructFieldType)
        );
        let span = error.span.unwrap();
        assert_eq!(&UNKNOWN[span.start..span.end], "Missing");
    }

    #[test]
    fn nested_struct_fields_require_finite_types() {
        const CONTROL: &str = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        const FORWARD: &str = concat!(
            "struct Outer { leaf: crate::Leaf } struct Leaf { tag: char } ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }",
        );
        const SHARED: &str = concat!(
            "struct Pair(Marker, Marker); struct Marker; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }",
        );
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            let control = compile(CONTROL, "answer", format).unwrap();
            for source in [FORWARD, SHARED] {
                assert_eq!(
                    compile(source, "answer", format).unwrap().bytes(),
                    control.bytes()
                );
            }
        }
        for (source, name) in [
            ("struct Node { next: Node }", "Node"),
            ("struct Left(Right); struct Right { left: Left }", "Left"),
        ] {
            let error = compile(source, "answer", ObjectFormat::Elf64).unwrap_err();
            assert_eq!(
                error.kind,
                CompileErrorKind::Semantic(SemanticErrorKind::RecursiveStructFieldType)
            );
            let span = error.span.unwrap();
            assert_eq!(&source[span.start..span.end], name);
            assert_eq!(span.start, source.rfind(name).unwrap());
        }
    }

    #[test]
    fn local_struct_aliases_preserve_nominal_type_identity() {
        const CONTROL: &str = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        const ALIASED: &str = concat!(
            "struct Pack(Member); struct r#type; type Name = self::r#type; ",
            "use crate::Name as Member; trait Tagged {} impl Tagged for Member {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }",
        );
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            assert_eq!(
                compile(ALIASED, "answer", format).unwrap().bytes(),
                compile(CONTROL, "answer", format).unwrap().bytes()
            );
        }

        const OVERLAP: &str = concat!(
            "struct r#type; type Name = r#type; trait Tagged {} ",
            "impl Tagged for r#type {} impl Tagged for Name {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }",
        );
        let error = compile(OVERLAP, "answer", ObjectFormat::Elf64).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::TraitImplementation(error)
                if error.kind
                    == crate::SourceTraitImplementationErrorKind::Goal(
                        crate::TraitGoalError::OverlappingImplementation
                    )
        ));

        for (source, expected) in [
            (
                "type Alias = Node; struct Node { next: Alias }",
                SemanticErrorKind::RecursiveStructFieldType,
            ),
            (
                "struct Leaf; type Alias = Leaf; const VALUE: Alias = 42;",
                SemanticErrorKind::UnsupportedConstantType,
            ),
        ] {
            let error = compile(source, "answer", ObjectFormat::Elf64).unwrap_err();
            assert_eq!(error.kind, CompileErrorKind::Semantic(expected));
            let span = error.span.unwrap();
            assert_eq!(&source[span.start..span.end], "Alias");
        }
    }

    #[test]
    fn struct_imports_keep_type_and_constructor_names() {
        const CONTROL: &str = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        const BRACED: &str = concat!(
            "struct Label { code: u8 } const VALUE: i32 = 42; ",
            "use self::Label as Tag; use self::VALUE as Tag; ",
            "struct Holder { label: Tag } ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { Tag }",
        );
        const FORWARD: &str = concat!(
            "use crate::Middle as Tail; use self::Marker as Middle; ",
            "struct Holder(Tail); struct Marker; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }",
        );
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            let control = compile(CONTROL, "answer", format).unwrap();
            for source in [BRACED, FORWARD] {
                assert_eq!(
                    compile(source, "answer", format).unwrap().bytes(),
                    control.bytes()
                );
            }
        }

        for source in [
            "struct Marker; use self::Marker as Tag; const Tag: i32 = 42;",
            "struct Marker(); use self::Marker as Tag; const Tag: i32 = 42;",
            "struct Label {} use self::Label as Tag; type Tag = u8;",
        ] {
            let error = compile(source, "answer", ObjectFormat::Elf64).unwrap_err();
            assert_eq!(
                error.kind,
                CompileErrorKind::Semantic(SemanticErrorKind::DuplicateDefinition)
            );
            let span = error.span.unwrap();
            assert_eq!(&source[span.start..span.end], "Tag");
        }

        let constructor_value = concat!(
            "struct Marker; use self::Marker as Tag; ",
            "const VALUE: i32 = if false { Tag } else { 42 };",
        );
        let error = compile(constructor_value, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Semantic(SemanticErrorKind::UnresolvedConstantName)
        );

        const OVERLAP: &str = concat!(
            "struct r#type; use self::r#type as Tag; trait Tagged {} ",
            "impl Tagged for r#type {} impl Tagged for Tag {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }",
        );
        let error = compile(OVERLAP, "answer", ObjectFormat::Elf64).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::TraitImplementation(error)
                if error.kind
                    == crate::SourceTraitImplementationErrorKind::Goal(
                        crate::TraitGoalError::OverlappingImplementation
                    )
        ));
    }

    #[test]
    fn integer_size_of_reaches_native_runtime_expressions() {
        const SOURCE: &str = concat!(
            "fn seed(value: i32) -> i32 { value } ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { ",
            "let delta = seed(26); ::core::mem::size_of::<u128>() as i32 + delta }",
        );
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            assert!(compile(SOURCE, "answer", format).is_ok());
        }
    }

    #[test]
    fn no_std_crate_header_preserves_scalar_object_bytes() {
        const FUNCTION: &str = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        const NO_STD_SOURCE: &str =
            "#![no_std]\n#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            let baseline = compile(FUNCTION, "answer", format).unwrap();
            let no_std = compile(NO_STD_SOURCE, "answer", format).unwrap();
            assert_eq!(no_std.bytes(), baseline.bytes());
        }
    }

    #[test]
    fn module_use_aliases_resolve_without_changing_object_symbols() {
        let direct = concat!(
            "const BASE: i32 = 40; fn add_step(value: i32) -> i32 { value + 2 } ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { return add_step(BASE); }",
        );
        let aliases = concat!(
            "use self::BASE as r#type; use crate::add_step as lift; ",
            "const BASE: i32 = 40; fn add_step(value: i32) -> i32 { value + 2 } ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { return lift(r#type); }",
        );
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            assert_eq!(
                compile(direct, "answer", format).unwrap().bytes(),
                compile(aliases, "answer", format).unwrap().bytes(),
            );
            assert_eq!(
                compile(aliases, "lift", format).unwrap_err().kind,
                CompileErrorKind::FunctionNotFound,
            );
        }

        let missing = concat!(
            "use self::ABSENT as SEED; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }",
        );
        let error = compile(missing, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Semantic(SemanticErrorKind::UnknownUseTarget),
        );
        let span = error.span.unwrap();
        assert_eq!(&missing[span.start..span.end], "ABSENT");
        assert_eq!(
            compile(
                concat!(
                    "use self::BASE as BASE; const BASE: i32 = 40; ",
                    "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }",
                ),
                "answer",
                ObjectFormat::Elf64,
            )
            .unwrap_err()
            .kind,
            CompileErrorKind::Semantic(SemanticErrorKind::DuplicateDefinition),
        );
        let external = concat!(
            "use core::ops::Deref; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }",
        );
        let error = compile(external, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedUsePath),
        );
        let span = error.span.unwrap();
        assert_eq!(&external[span.start..span.end], "core");
    }

    #[test]
    fn public_core_type_imports_preserve_primitive_identity() {
        let source = concat!(
            "pub use self::Byte as Number; pub use ::core::primitive::u8 as Byte; ",
            "pub use core::marker::Sized as Bound; trait Rule<T: Bound> {} ",
            "impl Rule<u8> for u16 {} const VALUE: Number = 42; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE as i32 }",
        );
        let private = source.replace("pub use", "use");
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            assert_eq!(
                compile(source, "answer", format).unwrap().bytes(),
                compile(&private, "answer", format).unwrap().bytes(),
            );
        }

        let private_alias = source.replace("pub use ::core", "use ::core");
        let error = compile(&private_alias, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedPublicUseTarget),
        );
        let span = error.span.unwrap();
        assert_eq!(&private_alias[span.start..span.end], "Byte");
    }

    #[test]
    fn reexported_constants_and_statics_keep_their_underlying_bindings() {
        let source = concat!(
            "pub use crate::{BASE as SEED, BONUS as EXTRA}; ",
            "pub const BASE: i32 = 40; pub static BONUS: i32 = 2; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { SEED + EXTRA }",
        );
        let private = source.replace("pub use", "use");
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            assert_eq!(
                compile(source, "answer", format).unwrap().bytes(),
                compile(&private, "answer", format).unwrap().bytes(),
            );
        }

        let crate_visible = source.replace("pub static BONUS", "pub(crate) static BONUS");
        let error = compile(&crate_visible, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedPublicUseTarget),
        );
        let span = error.span.unwrap();
        assert_eq!(&crate_visible[span.start..span.end], "BONUS");
    }

    #[test]
    fn reexports_resolve_through_public_type_aliases() {
        let source = concat!(
            "pub type Number = i32; pub use self::Number as Intermediate; ",
            "pub use self::Intermediate as ResultValue; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> ResultValue { 42 }",
        );
        let private = source.replace("pub use", "use");
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            assert_eq!(
                compile(source, "answer", format).unwrap().bytes(),
                compile(&private, "answer", format).unwrap().bytes(),
            );
        }

        let crate_visible = source.replace("pub type Number", "pub(crate) type Number");
        let error = compile(&crate_visible, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedPublicUseTarget),
        );
        let span = error.span.unwrap();
        assert_eq!(&crate_visible[span.start..span.end], "Number");
    }

    #[test]
    fn reexports_resolve_through_public_function_aliases() {
        let source = concat!(
            "pub use self::forward as select; pub use crate::step as forward; ",
            "pub fn step(value: i32) -> i32 { value + 2 } ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { select(40) }",
        );
        let private = source.replace("pub use", "use");
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            assert_eq!(
                compile(source, "answer", format).unwrap().bytes(),
                compile(&private, "answer", format).unwrap().bytes(),
            );
        }

        let private_alias = source.replace("pub use crate::step", "use crate::step");
        let error = compile(&private_alias, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedPublicUseTarget),
        );
        let span = error.span.unwrap();
        assert_eq!(&private_alias[span.start..span.end], "forward");
    }

    #[test]
    fn restricted_local_imports_keep_the_existing_alias_bindings() {
        let restricted = concat!(
            "pub(crate) use self::add_step as lift; ",
            "pub(self) use crate::{BASE as seed}; ",
            "pub(in crate) use self::lift as forward; ",
            "const BASE: i32 = 40; fn add_step(value: i32) -> i32 { value + 2 } ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { forward(seed) }",
        );
        let private = restricted
            .replace("pub(crate) ", "")
            .replace("pub(self) ", "")
            .replace("pub(in crate) ", "");
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            assert_eq!(
                compile(restricted, "answer", format).unwrap().bytes(),
                compile(&private, "answer", format).unwrap().bytes(),
            );
            assert_eq!(
                compile(restricted, "forward", format).unwrap_err().kind,
                CompileErrorKind::FunctionNotFound,
            );
        }

        let public_import = restricted.replace("pub(crate) use", "pub use");
        let error = compile(&public_import, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedPublicUseTarget),
        );
        let span = error.span.unwrap();
        assert_eq!(&public_import[span.start..span.end], "add_step");
    }

    #[test]
    fn typed_const_evaluation_can_read_imported_module_values() {
        let sources = [
            concat!(
                "use self::BASE as SEED; const BASE: i32 = 84; ",
                "const VALUE: i32 = const { SEED >> 1 }; ",
                "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }",
            ),
            concat!(
                "use self::BASE as SEED; const BASE: i32 = 40; ",
                "const fn build(value: i32) -> i32 { SEED + value } ",
                "const VALUE: i32 = build(2); ",
                "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }",
            ),
        ];
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            let control = compile(control, "answer", format).unwrap();
            for source in sources {
                let object = compile(source, "answer", format).unwrap();
                assert_eq!(object.bytes(), control.bytes(), "{source}");
            }
        }
        let invalid_capture = concat!(
            "use self::BASE as SEED; const BASE: i32 = 40; ",
            "const fn build(value: i32) -> i32 { const { SEED + value } } ",
            "const VALUE: i32 = build(2); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }",
        );
        assert!(compile(invalid_capture, "answer", ObjectFormat::Elf64).is_err());
    }

    #[test]
    fn constant_initializers_can_call_imported_const_helpers() {
        let sources = [
            concat!(
                "use crate::step as make; use self::make as build; ",
                "const fn step(value: i32) -> i32 { value + 2 } ",
                "const VALUE: i32 = build(40); ",
                "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }",
            ),
            concat!(
                "use self::identity as check; const fn identity(value: bool) -> bool { value } ",
                "const FLAG: bool = check(true); ",
                "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
                "{ if FLAG { 42 } else { 0 } }",
            ),
        ];
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            let control = compile(control, "answer", format).unwrap();
            for source in sources {
                let object = compile(source, "answer", format).unwrap();
                assert_eq!(object.bytes(), control.bytes(), "{source}");
            }
        }
        let shadowed = concat!(
            "use self::step as make; const fn step(value: i32) -> i32 { value + 2 } ",
            "const fn inner(make: i32) -> i32 { make(40) } const VALUE: i32 = inner(1); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }",
        );
        assert!(compile(shadowed, "answer", ObjectFormat::Elf64).is_err());
    }

    #[test]
    fn scalar_constant_initializers_can_read_imported_values() {
        let sources = [
            concat!(
                "use self::BASE as SEED; use crate::SEED as SECOND; ",
                "const BASE: i32 = 40; const VALUE: i32 = SECOND + 2; ",
                "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }",
            ),
            concat!(
                "use self::BASE as SEED; const BASE: u8 = 40; const VALUE: u8 = SEED + 2; ",
                "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE as i32 }",
            ),
            concat!(
                "use self::BASE as SEED; const BASE: bool = true; const FLAG: bool = SEED; ",
                "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
                "{ if FLAG { 42 } else { 0 } }",
            ),
        ];
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            let control = compile(control, "answer", format).unwrap();
            for source in sources {
                let object = compile(source, "answer", format).unwrap();
                assert_eq!(object.bytes(), control.bytes(), "{source}");
            }
        }
        let mismatched = concat!(
            "use self::BASE as SEED; const BASE: i32 = 40; const VALUE: i8 = SEED + 2; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE as i32 }",
        );
        assert!(compile(mismatched, "answer", ObjectFormat::Elf64).is_err());
    }

    #[test]
    fn chained_module_imports_resolve_forward_and_reject_cycles() {
        let source = concat!(
            "use crate::MIDDLE as FINAL; use self::BASE as MIDDLE; const BASE: i32 = 40; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { FINAL + 2 }",
        );
        let direct = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            assert_eq!(
                compile(source, "answer", format).unwrap().bytes(),
                compile(direct, "answer", format).unwrap().bytes(),
            );
        }
        for (source, kind) in [
            (
                concat!(
                    "use self::SECOND as FIRST; use crate::FIRST as SECOND; ",
                    "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }",
                ),
                SemanticErrorKind::CyclicImport,
            ),
            (
                concat!(
                    "use self::SAME as SAME; ",
                    "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }",
                ),
                SemanticErrorKind::CyclicImport,
            ),
            (
                concat!(
                    "use crate::MIDDLE as FINAL; use self::MISSING as MIDDLE; ",
                    "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }",
                ),
                SemanticErrorKind::UnknownUseTarget,
            ),
        ] {
            let error = compile(source, "answer", ObjectFormat::Elf64).unwrap_err();
            assert_eq!(error.kind, CompileErrorKind::Semantic(kind));
        }
    }

    #[test]
    fn scalar_type_imports_resolve_independently_of_values() {
        macro_rules! with_export {
            ($declarations:literal $(,)?) => {
                concat!(
                    $declarations,
                    " #[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { RESULT as i32 }",
                )
            };
        }
        let sources = [
            with_export!(
                "use crate::Middle as Final; use self::Origin as Middle; type Origin = u16; \
                const RESULT: self::Final = 42;",
            ),
            with_export!(
                "type Origin = u16; const Origin: u16 = 42; use self::Origin as Word; \
                const RESULT: Word = Word;",
            ),
            with_export!(
                "type Origin = u16; const BASE: u16 = 42; \
                use self::BASE as Word; use crate::Origin as Word; \
                const RESULT: Word = Word;",
            ),
            with_export!(
                "type Origin = u16; use crate::Origin as Word; const Word: u16 = 42; \
                const RESULT: Word = Word;",
            ),
            with_export!("type r#type = u16; use crate::r#type as Word; const RESULT: self::Word = 42;"),
        ];
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            let direct = compile(with_export!("const RESULT: u16 = 42;"), "answer", format).unwrap();
            for source in sources {
                let actual = compile(source, "answer", format).unwrap();
                assert_eq!(actual.bytes(), direct.bytes(), "{source}");
            }
        }
        for (source, kind, token) in [
            (
                with_export!("type Origin = u16; type Word = u32; use self::Origin as Word;"),
                SemanticErrorKind::DuplicateDefinition,
                "Word",
            ),
            (
                with_export!("use self::u16 as Word;"),
                SemanticErrorKind::UnknownUseTarget,
                "u16",
            ),
            (
                with_export!("type Origin = u16; use self::Origin as u8;"),
                SemanticErrorKind::PrimitiveTypeImportShadow,
                "u8",
            ),
        ] {
            let error = compile(source, "answer", ObjectFormat::Elf64).unwrap_err();
            assert_eq!(error.kind, CompileErrorKind::Semantic(kind), "{source}");
            let span = error.span.unwrap();
            assert_eq!(&source[span.start..span.end], token);
        }
    }

    #[test]
    fn source_helpers_work_in_tail_calls_and_local_initializers() {
        for source in [
            concat!(
                "fn add_step(value: i32) -> i32 { value + 2 } ",
                "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { add_step(40) }",
            ),
            concat!(
                "use self::add_step as lift; fn add_step(value: i32) -> i32 { value + 2 } ",
                "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
                "{ let result: i32 = lift(40); result }",
            ),
        ] {
            for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
                assert!(compile(source, "answer", format).is_ok(), "{source}");
            }
        }
        let inline_const = concat!(
            "fn add_step(value: i32) -> i32 { value + 2 } ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
            "{ const { add_step(40) } }",
        );
        assert!(compile(inline_const, "answer", ObjectFormat::Elf64).is_err());

        let const_call = concat!(
            "const fn add_step(value: i32) -> i32 { value + 2 } ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { add_step(40) }",
        );
        let literal = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        assert_eq!(
            compile(const_call, "answer", ObjectFormat::Elf64)
                .unwrap()
                .bytes(),
            compile(literal, "answer", ObjectFormat::Elf64)
                .unwrap()
                .bytes(),
        );
    }

    #[test]
    fn compiles_source_to_both_native_object_formats() {
        let source = "const BASE: u64 = 40; #[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 { BASE + 2 }";
        let elf = compile(source, "answer", ObjectFormat::Elf64).unwrap();
        assert_eq!(&elf.bytes()[..4], b"\x7fELF");
        let coff = compile(source, "answer", ObjectFormat::Coff).unwrap();
        assert_eq!(&coff.bytes()[..2], &0x8664u16.to_le_bytes());
    }

    #[test]
    fn emits_restricted_naked_assembly_to_both_object_formats() {
        let source = concat!(
            "#[unsafe(naked)] pub unsafe extern \"C\" fn entry() ",
            "{ naked_asm!(\"nop\", \"ret\"); }"
        );
        let elf = compile(source, "entry", ObjectFormat::Elf64).unwrap();
        assert_eq!(&elf.bytes()[..4], b"\x7fELF");
        let coff = compile(source, "entry", ObjectFormat::Coff).unwrap();
        assert_eq!(&coff.bytes()[..2], &0x8664u16.to_le_bytes());
    }

    #[test]
    fn emits_naked_external_branches_with_typed_object_relocations() {
        let intel = concat!(
            "#[unsafe(naked)] pub unsafe extern \"C\" fn entry() ",
            "{ naked_asm!(\"nop\", \"jmp external_target\"); }"
        );
        let elf = compile(intel, "entry", ObjectFormat::Elf64).unwrap();
        assert_eq!(
            u16::from_le_bytes(elf.bytes()[60..62].try_into().unwrap()),
            6
        );
        assert!(
            elf.bytes()
                .windows(b"external_target".len())
                .any(|window| window == b"external_target")
        );
        let coff = compile(intel, "entry", ObjectFormat::Coff).unwrap();
        assert_eq!(
            u32::from_le_bytes(coff.bytes()[12..16].try_into().unwrap()),
            2
        );
        assert_eq!(
            u16::from_le_bytes(coff.bytes()[52..54].try_into().unwrap()),
            1
        );

        let att = concat!(
            "#[unsafe(naked)] pub unsafe extern \"C\" fn entry() ",
            "{ naked_asm!(\"jmp external_target\", options(att_syntax)); }"
        );
        compile(att, "entry", ObjectFormat::Elf64).unwrap();
        compile(att, "entry", ObjectFormat::Coff).unwrap();
    }

    #[test]
    fn emits_naked_rip_relative_memory_with_data_relocations() {
        for source in [
            concat!(
                "#[unsafe(naked)] pub unsafe extern \"C\" fn entry() ",
                "{ naked_asm!(\"mov r10, [rip + external_data]\", \"ret\"); }"
            ),
            concat!(
                "#[unsafe(naked)] pub unsafe extern \"C\" fn entry() ",
                "{ naked_asm!(\"movq external_data(%rip), %r10\", \"ret\", ",
                "options(att_syntax)); }"
            ),
        ] {
            let elf = compile(source, "entry", ObjectFormat::Elf64).unwrap();
            let section_headers =
                u64::from_le_bytes(elf.bytes()[40..48].try_into().unwrap()) as usize;
            let rela = section_headers + 2 * 64;
            let entries =
                u64::from_le_bytes(elf.bytes()[rela + 24..rela + 32].try_into().unwrap()) as usize;
            let info =
                u64::from_le_bytes(elf.bytes()[entries + 8..entries + 16].try_into().unwrap());
            assert_eq!(info, (2u64 << 32) | 2);

            let coff = compile(source, "entry", ObjectFormat::Coff).unwrap();
            let relocation_offset =
                u32::from_le_bytes(coff.bytes()[44..48].try_into().unwrap()) as usize;
            assert_eq!(
                u16::from_le_bytes(
                    coff.bytes()[relocation_offset + 8..relocation_offset + 10]
                        .try_into()
                        .unwrap()
                ),
                4
            );
        }
    }

    #[test]
    fn emits_multiple_naked_relocations_in_source_order() {
        let source = concat!(
            "#[unsafe(naked)] pub unsafe extern \"C\" fn entry() { naked_asm!(",
            "\"mov rax, [rip + shared]\", \"mov [rip + shared], r10\", ",
            "\"jmp branch_target\"); }"
        );
        let elf = compile(source, "entry", ObjectFormat::Elf64).unwrap();
        let section_headers = u64::from_le_bytes(elf.bytes()[40..48].try_into().unwrap()) as usize;
        let rela = section_headers + 2 * 64;
        assert_eq!(
            u64::from_le_bytes(elf.bytes()[rela + 32..rela + 40].try_into().unwrap()),
            72
        );
        let entries =
            u64::from_le_bytes(elf.bytes()[rela + 24..rela + 32].try_into().unwrap()) as usize;
        for (index, expected) in [2u64, 2, 4].iter().enumerate() {
            let info_offset = entries + index * 24 + 8;
            let info = u64::from_le_bytes(
                elf.bytes()[info_offset..info_offset + 8]
                    .try_into()
                    .unwrap(),
            );
            assert_eq!(info & u32::MAX as u64, *expected);
        }

        let coff = compile(source, "entry", ObjectFormat::Coff).unwrap();
        assert_eq!(
            u16::from_le_bytes(coff.bytes()[52..54].try_into().unwrap()),
            3
        );
        assert_eq!(
            u32::from_le_bytes(coff.bytes()[12..16].try_into().unwrap()),
            4
        );
    }

    #[test]
    fn emits_runtime_string_literals_as_internal_readonly_data() {
        let direct = "#[unsafe(no_mangle)] pub extern \"C\" fn probe(input: &str, choose: bool) -> &str { if choose { input } else { \"fallback\" } }";
        let direct_elf = compile_wide(direct, "probe", ObjectFormat::Elf64).unwrap();
        assert!(
            direct_elf
                .bytes()
                .windows(8)
                .any(|bytes| bytes == b"fallback")
        );

        let source = "#[unsafe(no_mangle)] pub extern \"C\" fn probe(input: &str, choose: bool) -> &str { let value: &str; if choose { value = input; } else { value = \"fallback\"; } value }";
        let elf = compile_wide(source, "probe", ObjectFormat::Elf64).unwrap();
        assert!(elf.bytes().windows(8).any(|bytes| bytes == b"fallback"));
        assert!(elf.bytes().windows(8).any(|bytes| bytes == b".rodata\0"));

        let coff = compile_wide(source, "probe", ObjectFormat::Coff).unwrap();
        assert!(coff.bytes().windows(8).any(|bytes| bytes == b"fallback"));
        assert!(coff.bytes().windows(8).any(|bytes| bytes == b".rdata\0\0"));

        let escaped = "#[unsafe(no_mangle)] pub extern \"C\" fn probe(input: &str, choose: bool) -> &str { let value: &str; if choose { value = input; } else { value = \"line\\nbreak\"; } value }";
        let elf = compile_wide(escaped, "probe", ObjectFormat::Elf64).unwrap();
        assert!(elf.bytes().windows(10).any(|bytes| bytes == b"line\nbreak"));

        let unicode = "#[unsafe(no_mangle)] pub extern \"C\" fn probe(input: &str, choose: bool) -> &str { let value: &str; if choose { value = input; } else { value = \"smile:\\u{1F642}\"; } value }";
        let coff = compile_wide(unicode, "probe", ObjectFormat::Coff).unwrap();
        assert!(
            coff.bytes()
                .windows(10)
                .any(|bytes| bytes == b"smile:\xf0\x9f\x99\x82")
        );

        let ascii = "#[unsafe(no_mangle)] pub extern \"C\" fn probe(input: &str, choose: bool) -> &str { let value: &str; if choose { value = input; } else { value = \"A\\x42\"; } value }";
        let elf = compile_wide(ascii, "probe", ObjectFormat::Elf64).unwrap();
        assert!(elf.bytes().windows(2).any(|bytes| bytes == b"AB"));

        let raw = r####"#[unsafe(no_mangle)] pub extern "C" fn probe(input: &str, choose: bool) -> &str { if choose { input } else { r##"raw\n"#text"## } }"####;
        let coff = compile_wide(raw, "probe", ObjectFormat::Coff).unwrap();
        assert!(
            coff.bytes()
                .windows(11)
                .any(|bytes| bytes == br###"raw\n"#text"###)
        );

        let pooled = concat!(
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe(input: &str, choose: bool) -> &str { if choose { \"",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "\" } else { r\"",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "\" } }"
        );
        assert!(compile_wide(pooled, "probe", ObjectFormat::Elf64).is_ok());
        assert!(compile_wide(pooled, "probe", ObjectFormat::Coff).is_ok());

        let nine_literals = concat!(
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe(input: &str, index: u8) -> &str { ",
            "if index == 0 { \"zero\" } else if index == 1 { \"one\" } ",
            "else if index == 2 { \"two\" } else if index == 3 { \"three\" } ",
            "else if index == 4 { \"four\" } else if index == 5 { \"five\" } ",
            "else if index == 6 { \"six\" } else if index == 7 { \"seven\" } ",
            "else if index == 8 { \"eight\" } else { input } }"
        );
        compile_wide(nine_literals, "probe", ObjectFormat::Elf64).unwrap();
        assert!(compile_wide(nine_literals, "probe", ObjectFormat::Coff).is_ok());

        let missing_lifetime =
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe(index: u8) -> &str { \"fallback\" }";
        let error = compile_wide(missing_lifetime, "probe", ObjectFormat::Elf64).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::UnsupportedLifetimeElision)
        ));

        let explicit_static = "#[unsafe(no_mangle)] pub extern \"C\" fn probe(index: u8) -> &'static str { if index == 0 { \"zero\" } else { r\"fallback\" } }";
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            let object = compile_wide(explicit_static, "probe", format).unwrap();
            assert!(object.bytes().windows(4).any(|bytes| bytes == b"zero"));
            assert!(object.bytes().windows(8).any(|bytes| bytes == b"fallback"));
        }

        let narrowed_parameter =
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe(input: &str) -> &'static str { input }";
        let error = compile_wide(narrowed_parameter, "probe", ObjectFormat::Elf64).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::UnsupportedLifetimeRelation)
        ));

        let static_parameter = "#[unsafe(no_mangle)] pub extern \"C\" fn probe(input: &'static str) -> &'static str { input }";
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            compile_wide(static_parameter, "probe", format).unwrap();
        }

        let static_bytes = r##"#[unsafe(no_mangle)] pub extern "C" fn probe(index: u8) -> &'static [u8] { if index == 0 { b"zero" } else { br"fallback" } }"##;
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            let object = compile_wide(static_bytes, "probe", format).unwrap();
            assert!(object.bytes().windows(4).any(|bytes| bytes == b"zero"));
            assert!(object.bytes().windows(8).any(|bytes| bytes == b"fallback"));
        }

        let static_thin = "#[unsafe(no_mangle)] pub extern \"C\" fn probe(input: &'static u32) -> &'static u32 { input }";
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            compile_wide(static_thin, "probe", format).unwrap();
        }

        let narrowed_thin =
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe(input: &u32) -> &'static u32 { input }";
        let error = compile_wide(narrowed_thin, "probe", ObjectFormat::Coff).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::UnsupportedLifetimeRelation)
        ));

        for invalid in [
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe(input: &str, choose: bool) -> &str { let value: &str; if choose { value = input; } else { value = \"bad\\q\"; } value }",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe(input: &str, choose: bool) -> &str { let value: &str; if choose { value = input; } else { value = \"bad\\xFF\"; } value }",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe(input: &str, choose: bool) -> &str { let value: &str; if choose { value = input; } else { value = \"bad\\u{D800}\"; } value }",
        ] {
            assert!(compile_wide(invalid, "probe", ObjectFormat::Elf64).is_err());
        }
    }

    #[test]
    fn normalizes_source_line_endings_in_string_objects() {
        for (source, expected) in [
            (
                "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> &'static str { \"plum\r\npear\" }",
                b"plum\npear".as_slice(),
            ),
            (
                "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> &'static str { r#\"plum\r\npear\"# }",
                b"plum\npear",
            ),
            (
                "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> &'static [u8] { b\"plum\r\npear\" }",
                b"plum\npear",
            ),
            (
                "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> &'static [u8] { br#\"plum\r\npear\"# }",
                b"plum\npear",
            ),
            (
                "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> *const i8 { c\"plum\r\npear\".as_ptr() }",
                b"plum\npear\0",
            ),
            (
                "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> *const i8 { cr#\"plum\r\npear\"#.as_ptr() }",
                b"plum\npear\0",
            ),
            (
                "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> &'static str { \"plum\\r\r\npear\" }",
                b"plum\r\npear",
            ),
            (
                "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> &'static str { \"plum\\\r\n \r \t\u{c}pear\" }",
                b"plum\x0cpear",
            ),
        ] {
            for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
                let object = compile_wide(source, "probe", format).unwrap();
                assert!(
                    object
                        .bytes()
                        .windows(expected.len())
                        .any(|bytes| bytes == expected),
                    "incorrect literal bytes in {format:?} for {source:?}"
                );
            }
        }
    }

    #[test]
    fn rejects_bare_carriage_returns_in_materialized_strings() {
        for source in [
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> &'static str { \"plum\rpear\" }",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> &'static str { r\"plum\rpear\" }",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> &'static [u8] { b\"plum\rpear\" }",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> &'static [u8] { br\"plum\rpear\" }",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> *const i8 { c\"plum\rpear\".as_ptr() }",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> *const i8 { cr\"plum\rpear\".as_ptr() }",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> &'static str { \"plum\r\r\npear\" }",
        ] {
            for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
                let error = compile_wide(source, "probe", format).unwrap_err();
                assert_eq!(
                    error.kind,
                    CompileErrorKind::Codegen(CodegenErrorKind::RuntimeExpressionUnsupported)
                );
            }
        }
    }

    #[test]
    fn raw_value_identifiers_reach_both_object_formats() {
        for (name, source) in [
            (
                "gen",
                r#"#[unsafe(no_mangle)] pub extern "C" fn r#gen() -> i32 { 42 }"#,
            ),
            (
                "probe",
                r#"fn r#gen(r#type: i32) -> i32 { r#type + 2 }
                #[unsafe(no_mangle)] pub extern "C" fn probe() -> i32 { return r#gen(40); }"#,
            ),
            (
                "probe",
                r#"const r#type: i32 = 40;
                #[unsafe(no_mangle)] pub extern "C" fn probe() -> i32 {
                    let mut r#answer: i32 = r#type;
                    answer += 2;
                    r#answer
                }"#,
            ),
            (
                "probe",
                r#"#[unsafe(no_mangle)] pub extern "C" fn probe() -> i32 {
                    let r#true: i32 = 42;
                    r#true
                }"#,
            ),
        ] {
            for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
                compile_wide(source, name, format).unwrap();
            }
        }

        for source in [
            r#"#[unsafe(no_mangle)] pub extern "C" fn probe() -> i32 { let gen: i32 = 42; gen }"#,
            r#"#[unsafe(no_mangle)] pub extern "C" fn probe() -> i32 { let r#gen: i32 = 42; gen }"#,
            r#"const VALUE: i32 = 42; const r#VALUE: i32 = 0;
            #[unsafe(no_mangle)] pub extern "C" fn probe() -> i32 { VALUE }"#,
        ] {
            for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
                assert!(compile_wide(source, "probe", format).is_err());
            }
        }
    }

    #[test]
    fn emits_rust_string_escapes_with_literal_specific_byte_ranges() {
        for (source, expected) in [
            (
                r#"#[unsafe(no_mangle)] pub extern "C" fn probe() -> *const i8 { c"\x80\xFF\u{1_F980_}".as_ptr() }"#,
                b"\x80\xff\xf0\x9f\xa6\x80\0".as_slice(),
            ),
            (
                r#"#[unsafe(no_mangle)] pub extern "C" fn probe() -> &'static [u8] { b"\x80\xFF" }"#,
                b"\x80\xff",
            ),
            (
                r#"#[unsafe(no_mangle)] pub extern "C" fn probe() -> &'static str { "\x7f\u{4__1_}\u{10_FF_FF_}" }"#,
                b"\x7fA\xf4\x8f\xbf\xbf",
            ),
        ] {
            for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
                let object = compile_wide(source, "probe", format).unwrap();
                assert!(
                    object
                        .bytes()
                        .windows(expected.len())
                        .any(|bytes| bytes == expected),
                    "incorrect escape bytes in {format:?} for {source:?}"
                );
            }
        }

        for (source, kind) in [
            (
                r#"#[unsafe(no_mangle)] pub extern "C" fn probe() -> &'static str { "\x80" }"#,
                CodegenErrorKind::RuntimeExpressionUnsupported,
            ),
            (
                r#"#[unsafe(no_mangle)] pub extern "C" fn probe() -> &'static str { "\u{_41}" }"#,
                CodegenErrorKind::RuntimeExpressionUnsupported,
            ),
            (
                r#"#[unsafe(no_mangle)] pub extern "C" fn probe() -> *const i8 { c"\u{_41}".as_ptr() }"#,
                CodegenErrorKind::RuntimeExpressionUnsupported,
            ),
            (
                r#"#[unsafe(no_mangle)] pub extern "C" fn probe() -> &'static [u8] { b"\u{41}" }"#,
                CodegenErrorKind::RuntimeExpressionUnsupported,
            ),
            (
                r#"#[unsafe(no_mangle)] pub extern "C" fn probe() -> *const i8 { c"\x00".as_ptr() }"#,
                CodegenErrorKind::UnsupportedCStringLiteral,
            ),
            (
                r#"#[unsafe(no_mangle)] pub extern "C" fn probe() -> *const i8 { c"\u{0}".as_ptr() }"#,
                CodegenErrorKind::UnsupportedCStringLiteral,
            ),
        ] {
            for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
                let error = compile_wide(source, "probe", format).unwrap_err();
                assert_eq!(error.kind, CompileErrorKind::Codegen(kind));
            }
        }
    }

    #[test]
    fn emits_runtime_byte_string_literals_as_internal_readonly_data() {
        let cooked = r##"#[unsafe(no_mangle)] pub extern "C" fn probe(input: &[u8], choose: bool) -> &[u8] { if choose { input } else { b"A\xFF\n" } }"##;
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            let object = compile_wide(cooked, "probe", format).unwrap();
            assert!(object.bytes().windows(3).any(|bytes| bytes == b"A\xff\n"));
        }

        let raw = r####"#[unsafe(no_mangle)] pub extern "C" fn probe(input: &[u8], choose: bool) -> &[u8] { if choose { input } else { br##"raw\n"#text"## } }"####;
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            let object = compile_wide(raw, "probe", format).unwrap();
            assert!(
                object
                    .bytes()
                    .windows(11)
                    .any(|bytes| bytes == br###"raw\n"#text"###)
            );
        }

        let mixed = r##"#[unsafe(no_mangle)] pub extern "C" fn probe(input: &str, choose: bool) -> &str { if choose { input } else { b"bytes" } }"##;
        assert!(compile_wide(mixed, "probe", ObjectFormat::Elf64).is_err());
    }

    #[test]
    fn emits_bounded_c_string_literal_pointers_and_rejects_unsupported_values() {
        for (source, expected) in [
            (
                "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> *const i8 { c\"hello\\n\".as_ptr() }",
                b"hello\n".as_slice(),
            ),
            (
                r####"#[unsafe(no_mangle)] pub extern "C" fn probe() -> *const i8 { cr##"raw\n"#text"##.as_ptr() }"####,
                br###"raw\n"#text"###.as_slice(),
            ),
        ] {
            for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
                let object = compile_wide(source, "probe", format).unwrap();
                assert!(
                    object
                        .bytes()
                        .windows(expected.len())
                        .any(|bytes| bytes == expected)
                );
                assert!(object.bytes().windows(expected.len() + 1).any(|bytes| {
                    bytes[..expected.len()] == *expected && bytes[expected.len()] == 0
                }));
            }
        }

        for source in [
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> u8 { c\"hello\"; 1 }",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> *const i8 { c\"bad\\0value\".as_ptr() }",
        ] {
            for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
                let error = compile_wide(source, "probe", format).unwrap_err();
                assert!(matches!(
                    error.kind,
                    CompileErrorKind::Codegen(CodegenErrorKind::UnsupportedCStringLiteral)
                ));
            }
        }
    }

    #[test]
    fn emits_bounded_c_string_byte_views_with_exact_lengths() {
        for (source, expected_length) in [
            (
                "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> &'static [u8] { c\"hello\".to_bytes() }",
                5u64,
            ),
            (
                "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> &'static [u8] { c\"hello\".to_bytes_with_nul() }",
                6u64,
            ),
        ] {
            let length_encoding = expected_length.to_le_bytes();
            for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
                let object = compile_wide(source, "probe", format).unwrap();
                assert!(object.bytes().windows(6).any(|bytes| bytes == b"hello\0"));
                assert!(
                    object.bytes().windows(10).any(|bytes| {
                        bytes[..2] == [0x48, 0xb8] && bytes[2..] == length_encoding
                    })
                );
            }
        }

        let source = "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> &'static [u8] { c\"bad\\0value\".to_bytes() }";
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            let error = compile_wide(source, "probe", format).unwrap_err();
            assert!(matches!(
                error.kind,
                CompileErrorKind::Codegen(CodegenErrorKind::UnsupportedCStringLiteral)
            ));
        }

        for source in [
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> usize { c\"hello\".to_bytes().len() }",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> usize { c\"hello\".to_bytes_with_nul().len() }",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> bool { c\"\".to_bytes().is_empty() }",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> bool { c\"\".to_bytes_with_nul().is_empty() }",
        ] {
            for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
                compile_wide(source, "probe", format).unwrap();
            }
        }
    }

    #[test]
    fn enforces_concrete_source_trait_obligations_before_codegen() {
        let satisfied = concat!(
            "trait Visible {} impl Visible for u32 {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 where u32: Visible { 42 }"
        );
        compile(satisfied, "answer", ObjectFormat::Coff).unwrap();

        let missing = concat!(
            "trait Visible {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 where u32: Visible { 42 }"
        );
        let error = compile(missing, "answer", ObjectFormat::Coff).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::TraitObligation(SourceTraitObligationError {
                kind: crate::SourceTraitObligationErrorKind::Unsatisfied,
                ..
            })
        ));
        assert_eq!(
            &missing[error.span.unwrap().start..error.span.unwrap().end],
            "Visible"
        );
    }

    #[test]
    fn rejects_source_implementations_with_missing_supertraits_before_codegen() {
        let source = concat!(
            "trait Parent {} trait Child: Parent {} impl Child for u32 {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 { 42 }"
        );
        let error = compile(source, "answer", ObjectFormat::Coff).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::MissingSupertraitImplementation,
                ..
            })
        ));
    }

    #[test]
    fn proves_exact_source_supertraits_through_generic_parents() {
        let source = concat!(
            "trait Gate {} trait Parent {} trait Child: Parent {} ",
            "impl Gate for u32 {} impl Parent for u32 where u32: Gate {} ",
            "impl Child for u32 {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 { 42 }"
        );
        compile(source, "answer", ObjectFormat::Coff).unwrap();

        let unavailable = source.replace("impl Gate for u32 {} ", "");
        let error = compile(&unavailable, "answer", ObjectFormat::Coff).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::MissingSupertraitImplementation,
                ..
            })
        ));
    }

    #[test]
    fn rejects_missing_source_associated_type_values_before_codegen() {
        let complete = concat!(
            "trait Iterator { type Item; } impl Iterator for u32 { type Item = u8; } ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 { 42 }"
        );
        compile(complete, "answer", ObjectFormat::Coff).unwrap();

        let source = concat!(
            "trait Iterator { type Item; } impl Iterator for u32 {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 { 42 }"
        );
        let error = compile(source, "answer", ObjectFormat::Coff).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::MissingAssociatedTypeValue,
                ..
            })
        ));
    }

    #[test]
    fn proves_source_projection_equalities_before_codegen() {
        let complete = concat!(
            "trait Iterator { type Item; } impl Iterator for u32 { type Item = u8; } ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 ",
            "where <u32 as Iterator>::Item = u8 { 42 }"
        );
        compile(complete, "answer", ObjectFormat::Coff).unwrap();

        let mismatch = complete.replace("= u8 { 42 }", "= u16 { 42 }");
        let error = compile(&mismatch, "answer", ObjectFormat::Coff).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::TraitObligation(SourceTraitObligationError {
                kind: crate::SourceTraitObligationErrorKind::ProjectionMismatch,
                ..
            })
        ));
    }

    #[test]
    fn proves_concrete_source_trait_arguments_before_codegen() {
        let source = concat!(
            "trait Convert<Input> { type Output; } ",
            "impl Convert<u8> for u32 { type Output = u16; } ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 ",
            "where u32: Convert<u8>, <u32 as Convert<u8>>::Output = u16 { 42 }"
        );
        compile(source, "answer", ObjectFormat::Coff).unwrap();

        let missing = source.replace("u32: Convert<u8>", "u32: Convert<u16>");
        let error = compile(&missing, "answer", ObjectFormat::Coff).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::TraitObligation(SourceTraitObligationError {
                kind: crate::SourceTraitObligationErrorKind::Unsatisfied,
                ..
            })
        ));
    }

    #[test]
    fn materializes_trailing_trait_defaults_before_codegen() {
        let source = concat!(
            "trait Convert<Input = u8, Output = Input> { type Value = Output; } ",
            "impl<T> Convert for T {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 ",
            "where u32: Convert, <u32 as Convert>::Value = u8 { 42 }"
        );
        compile(source, "answer", ObjectFormat::Coff).unwrap();

        let self_default = concat!(
            "trait Identity<T = Self> { type Value = T; } impl<T> Identity for T {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn identity() -> u64 ",
            "where u32: Identity, <u32 as Identity>::Value = u32 { 42 }"
        );
        compile(self_default, "identity", ObjectFormat::Coff).unwrap();
    }

    #[test]
    fn proves_flat_generic_source_implementations_before_codegen() {
        let source = concat!(
            "trait Identity<Input> { type Output; } ",
            "impl<T> Identity<T> for T { type Output = T; } ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 ",
            "where u32: Identity<u32>, <u8 as Identity<u8>>::Output = u8 { 42 }"
        );
        compile(source, "answer", ObjectFormat::Coff).unwrap();

        let mismatch = source.replace("::Output = u8", "::Output = u16");
        let error = compile(&mismatch, "answer", ObjectFormat::Coff).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::TraitObligation(SourceTraitObligationError {
                kind: crate::SourceTraitObligationErrorKind::ProjectionMismatch,
                ..
            })
        ));
    }

    #[test]
    fn proves_projection_valued_generic_associated_types_before_codegen() {
        let source = concat!(
            "trait Parent<Input> { type Output; } trait Child<Input> { type Output; } ",
            "impl<T> Parent<T> for T { type Output = T; } ",
            "impl<T> Child<T> for T { type Output = <T as Parent<T>>::Output; } ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 ",
            "where <u32 as Child<u32>>::Output = u32 { 42 }"
        );
        compile(source, "answer", ObjectFormat::Coff).unwrap();

        let missing = source.replace("impl<T> Parent<T> for T { type Output = T; } ", "");
        let error = compile(&missing, "answer", ObjectFormat::Coff).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnresolvedAssociatedTypeProjection,
                ..
            })
        ));
    }

    #[test]
    fn empty_enum_variants_keep_tag_layout_and_unit_casts() {
        let source = concat!(
            "enum Native { First(), Second {}, Third } ",
            "#[repr(C, u16)] enum Combined { First(), Second {}, Third = 8 } ",
            "#[repr(transparent)] enum Transparent { Only() } ",
            "const NATIVE: isize = Native::Third as isize; ",
            "const COMBINED: u16 = Combined::Third as u16; ",
            "const LAYOUT: usize = core::mem::size_of::<Combined>() ",
            "+ core::mem::size_of::<Transparent>(); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
            "{ NATIVE as i32 + COMBINED as i32 + LAYOUT as i32 + 30 }",
        );
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            compile(source, "answer", format).unwrap();
        }

        let explicit_native = source.replace("Second {}, Third }", "Second {}, Third = 2 }");
        let error = compile(&explicit_native, "answer", ObjectFormat::Elf64).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::Parse(
                ParseErrorKind::ExplicitEnumDiscriminantRequiresIntegerRepresentation
            )
        ));

        for (invalid, expected) in [
            (
                source.replace("Combined { First()", "Combined { First() = 2"),
                SemanticErrorKind::EnumVariantCastRequiresFieldlessEnum,
            ),
            (
                source.replace("Native::Third", "Native::First"),
                SemanticErrorKind::InvalidEnumVariantConstructor,
            ),
        ] {
            let error = compile(&invalid, "answer", ObjectFormat::Elf64).unwrap_err();
            assert_eq!(error.kind, CompileErrorKind::Semantic(expected));
        }
    }

    #[test]
    fn explicit_rust_representation_preserves_native_layout_and_checks_conflicts() {
        let source = concat!(
            "#[repr(Rust)] #[repr(Rust)] enum Choice { A, B } ",
            "#[repr(Rust, align(8))] struct Marker; ",
            "#[repr(C)] #[repr(C)] struct Pair(u8, u16); ",
            "const SIZE: usize = core::mem::size_of::<Choice>() ",
            "+ core::mem::align_of::<Marker>() + core::mem::size_of::<Pair>(); ",
            "const VALUE: i32 = SIZE as i32 + 29; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        for (invalid, expected) in [
            (
                source.replace("repr(Rust, align(8))", "repr(Rust, C)"),
                ParseErrorKind::ConflictingDefaultRepresentation,
            ),
            (
                source.replace("enum Choice { A, B }", "enum Choice {}"),
                ParseErrorKind::EmptyRepresentedEnum,
            ),
            (
                source.replace("pub extern", "#[repr(Rust)] pub extern"),
                ParseErrorKind::RepresentationRequiresStruct,
            ),
        ] {
            let error = compile(&invalid, "answer", ObjectFormat::Elf64).unwrap_err();
            assert_eq!(error.kind, CompileErrorKind::Parse(expected));
        }
    }

    #[test]
    fn represented_enums_keep_pointer_field_and_array_alignment() {
        let source = concat!(
            "#[repr(C)] enum Data { Item(u8, &'static str, u16), Empty } ",
            "#[repr(transparent)] enum Marker { Only([*const u8; 0]) } ",
            "const DATA_SIZE: usize = core::mem::size_of::<Data>(); ",
            "const DATA_ALIGN: usize = core::mem::align_of::<Data>(); ",
            "const MARKER_ALIGN: usize = core::mem::align_of::<Marker>(); ",
            "const VALUE: i32 = if DATA_SIZE == 40usize && DATA_ALIGN == 8usize ",
            "&& MARKER_ALIGN == 8usize { 42 } else { 0 }; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        for invalid in [
            source.replace("&'static str", "&str"),
            source.replace("&'static str", "*const [str]"),
        ] {
            let error = compile(&invalid, "answer", ObjectFormat::Elf64).unwrap_err();
            assert_eq!(
                error.kind,
                CompileErrorKind::Parse(ParseErrorKind::UnsupportedEnumPayload)
            );
        }
    }

    #[test]
    fn const_expressions_resolve_angle_bracketed_integer_types() {
        let source = concat!(
            "type Width = u16; ",
            "const RESULT: i32 = if <(self::Width)>::BITS == 16 { 42 } else { 1 }; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { RESULT }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let invalid = source.replace("== 16", "== 16u16");
        let error = compile(&invalid, "answer", ObjectFormat::Elf64).unwrap_err();
        assert!(matches!(error.kind, CompileErrorKind::Semantic(_)));
    }

    #[test]
    fn raw_loop_labels_keep_identity_across_spelling() {
        let positive = [
            concat!(
                "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { ",
                "'r#type: loop { break 'r#type 42 } }",
            ),
            concat!(
                "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { ",
                "'label: loop { break 'r#label 42 } }",
            ),
            concat!(
                "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { ",
                "let mut n: i32 = 0; 'r#count: while n < 42 { n += 1; ",
                "if n < 42 { continue 'count; } break 'r#count; } n }",
            ),
        ];
        let negative = [
            concat!(
                "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { ",
                "'label: loop { break 'r#other 42 } }",
            ),
            concat!(
                "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { ",
                "'type: loop { break 'type 42 } }",
            ),
            concat!(
                "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { ",
                "'r#_: loop { break 'r#_ 42 } }",
            ),
        ];
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            for source in positive {
                assert!(compile(source, "answer", format).is_ok(), "{source}");
            }
            for source in negative {
                assert!(compile(source, "answer", format).is_err(), "{source}");
            }
        }
    }

    #[test]
    fn range_errors_report_bounds_and_types() {
        let cases = [
            (
                concat!(
                    "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { ",
                    "let input: u8 = b'Q'; match input { b'Z'..=b'A' => 1, _ => 42 } }",
                ),
                "range pattern bounds are reversed or the exclusive range is empty",
                "b'Z'..=b'A'",
            ),
            (
                concat!(
                    "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { ",
                    "match false { false..=true => 1, _ => 42 } }",
                ),
                "range pattern bounds require the same integer or character type",
                "false..=true",
            ),
        ];
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            for (source, message, range) in cases {
                let error = compile(source, "answer", format).unwrap_err();
                assert_eq!(error.message(), message);
                let span = error.span.unwrap();
                assert_eq!(&source[span.start..span.end], range);
            }
        }
    }

    #[test]
    fn byte_pattern_ranges_check_endpoint_order() {
        let source = concat!(
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { ",
            "let input: u8 = b'G'; match input { b'A'..=b'Z' => 42, _ => 1 } }",
        );
        let numeric = source.replace("b'A'..=b'Z'", "65u8..=90u8");
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(&numeric, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        for range in ["b'Z'..=b'A'", "b'A'..b'A'"] {
            let invalid = source.replace("b'A'..=b'Z'", range);
            let error = compile(&invalid, "answer", ObjectFormat::Elf64).unwrap_err();
            let span = error.span.unwrap();
            assert_eq!(&invalid[span.start..span.end], range);
        }
    }

    #[test]
    fn grouped_mutable_method_parameters_preserve_binding_rules() {
        let source = concat!(
            "trait Value { fn value(&self, ((mut input)): i32) -> i32 { input } } ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }",
        );
        let ungrouped = source.replace("((mut input))", "mut input");
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(&ungrouped, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let wildcard = source.replace("((mut input))", "(mut _)");
        let error = compile(&wildcard, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::MutableWildcardMethodParameter)
        );
    }

    #[test]
    fn grouped_method_parameters_require_checked_bodies() {
        let source = concat!(
            "trait Value { fn value(&self, ((input)): i32) -> i32 { input } } ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }",
        );
        let ungrouped = source.replace("((input))", "input");
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(&ungrouped, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let abstract_method = source.replace(" -> i32 { input }", " -> i32;");
        let error = compile(&abstract_method, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::GroupedMethodBindingRequiresBody)
        );
        let span = error.span.unwrap();
        assert_eq!(&abstract_method[span.start..span.end], "(");
    }

    #[test]
    fn grouped_function_parameters_preserve_types_and_abi() {
        let source =
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer(((value)): i32) -> i32 { value + 2 }";
        let ungrouped = source.replace("((value))", "value");
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(&ungrouped, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let invalid = source.replace("((value))", "(value,)");
        assert!(compile(&invalid, "answer", ObjectFormat::Elf64).is_err());
    }

    #[test]
    fn inline_const_parenthesized_bindings_preserve_scope_and_type() {
        let source = concat!(
            "const RESULT: i32 = const { let ((mut value)): i32 = 40; value += 2; value }; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { RESULT }",
        );
        let ungrouped = source.replace("((mut value))", "mut value");
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(&ungrouped, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let immutable = source.replace("((mut value))", "(value)");
        assert!(compile(&immutable, "answer", ObjectFormat::Elf64).is_err());
    }

    #[test]
    fn parenthesized_local_bindings_preserve_type_and_mutability() {
        let source = concat!(
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { ",
            "let ((mut value)): i32 = 40; value += 2; value }",
        );
        let ungrouped = source.replace("((mut value))", "mut value");
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(&ungrouped, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let invalid = source.replace("((mut value))", "mut (value)");
        assert!(compile(&invalid, "answer", ObjectFormat::Elf64).is_err());
    }

    #[test]
    fn qualified_assertion_imports_require_a_macro_binding() {
        let source = concat!(
            "use core::assert as check; const VALUE: i32 = 42; ",
            "const _: () = { self::check!(true); crate::check!(VALUE == 42); }; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }",
        );
        let direct = source
            .replace("self::check!", "check!")
            .replace("crate::check!", "check!");
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(&direct, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let missing_import = source.replace("self::check!", "self::assert!");
        assert!(compile(&missing_import, "answer", ObjectFormat::Elf64).is_err());
    }

    #[test]
    fn assertion_macro_imports_preserve_macro_namespace() {
        let source = concat!(
            "use core::assert as VALUE; const VALUE: i32 = 42; ",
            "const _: () = VALUE!(VALUE == 42); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }",
        );
        let direct = source
            .replace("use core::assert as VALUE; ", "")
            .replace("VALUE!", "assert!");
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(&direct, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let duplicate = source.replace(
            "use core::assert as VALUE;",
            "use core::mem::offset_of as VALUE; use core::assert as VALUE;",
        );
        let error = compile(&duplicate, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Semantic(SemanticErrorKind::DuplicateDefinition)
        );
    }

    #[test]
    fn anonymous_assertions_resolve_qualified_core_macro_paths() {
        let source = concat!(
            "struct LocalCore; use self::LocalCore as core; ",
            "const _: () = ::r#core::r#assert!(42 == 42); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }",
        );
        let control = source.replace("::r#core::r#assert!", "assert!");
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(&control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let shadowed = source.replace("::r#core::r#assert!", "core::assert!");
        assert!(compile(&shadowed, "answer", ObjectFormat::Elf64).is_err());
    }

    #[test]
    fn anonymous_unit_assertion_blocks_preserve_statement_order() {
        let source = concat!(
            "const _: () = { assert!(true); assert!(VALUE == 42); () }; ",
            "const VALUE: i32 = 42; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }",
        );
        let direct = source.replace(
            "{ assert!(true); assert!(VALUE == 42); () }",
            "assert!(VALUE == 42)",
        );
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(&direct, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let invalid = source.replace("VALUE == 42", "VALUE == 43");
        let error = compile(&invalid, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Semantic(SemanticErrorKind::ConstantAssertionFailed)
        );
    }

    #[test]
    fn anonymous_unit_assertions_are_checked_before_object_emission() {
        let source = concat!(
            "const _: () = assert!(VALUE == 42); const VALUE: i32 = 42; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }",
        );
        let control = source.replace("const _: () = assert!(VALUE == 42); ", "");
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(&control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let invalid = source.replace("VALUE == 42", "VALUE == 43");
        let error = compile(&invalid, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Semantic(SemanticErrorKind::ConstantAssertionFailed)
        );
        let span = error.span.unwrap();
        assert_eq!(&invalid[span.start..span.end], "assert!(VALUE == 43)");
    }

    #[test]
    fn anonymous_scalar_constants_evaluate_without_binding_a_name() {
        let source = concat!(
            "const _: i32 = RESULT; const _: bool = true; const RESULT: i32 = 42; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { RESULT }",
        );
        let control = source.replace("const _: i32 = RESULT; const _: bool = true; ", "");
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(&control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        for invalid in [
            source.replace("bool = true", "bool = 42"),
            source.replace("const RESULT: i32 = 42", "const RESULT: i32 = _"),
            source.replace("const _: bool = true", "static _: bool = true"),
        ] {
            assert!(compile(&invalid, "answer", ObjectFormat::Elf64).is_err());
        }
    }

    #[test]
    fn primitive_associated_values_can_be_scalar_patterns() {
        let source = concat!(
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { ",
            "let input: u8 = 255; ",
            "match input { <u8>::MAX => 42, _ => 1 } }",
        );
        let literal = source.replace("<u8>::MAX", "255u8");
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(&literal, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        for pattern in ["<u16>::MAX", "u8::MAX..=u8::MIN"] {
            let invalid = source.replace("<u8>::MAX", pattern);
            assert!(compile(&invalid, "answer", ObjectFormat::Elf64).is_err());
        }
    }

    #[test]
    fn open_ended_match_ranges_survive_grouping_and_guards() {
        let source = concat!(
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { ",
            "let input: i32 = 42; ",
            "match input { ((40..)) if input > 50 => 1, _ => 42 } }",
        );
        let ungrouped = source.replace("((40..))", "40..");
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(&ungrouped, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let invalid = source.replace("40..", "40..=");
        assert!(compile(&invalid, "answer", ObjectFormat::Elf64).is_err());
    }

    #[test]
    fn grouped_if_and_while_let_patterns_keep_scalar_semantics() {
        let source = concat!(
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { ",
            "let mut counter: i32 = 0; ",
            "while let ((0)) = counter { counter += 42; } ",
            "if let (42) = counter && counter > 0 { counter } else { 1 } }",
        );
        let ungrouped = source.replace("((0))", "0").replace("let (42)", "let 42");
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(&ungrouped, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let invalid = source.replace("let (42)", "let (42,)");
        assert!(compile(&invalid, "answer", ObjectFormat::Elf64).is_err());
    }

    #[test]
    fn const_primitive_paths_normalize_raw_identifiers() {
        let source = concat!(
            "type Width = u16; ",
            "const RESULT: i32 = if <r#Width>::r#BITS == 16 ",
            "&& ::r#core::r#mem::r#size_of::<u16>() == 2 { 42 } else { 1 }; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { RESULT }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let invalid = source.replace("r#BITS", "r#UNKNOWN");
        assert!(compile(&invalid, "answer", ObjectFormat::Elf64).is_err());
    }

    #[test]
    fn const_character_associated_values_preserve_character_type() {
        let source = concat!(
            "type Letter = char; ",
            "const RESULT: i32 = if Letter::MAX == '\\u{10ffff}' ",
            "&& <(self::Letter)>::REPLACEMENT_CHARACTER == '\\u{fffd}' { 42 } else { 1 }; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { RESULT }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let invalid = source.replace("'\\u{10ffff}'", "0x10ffffu32");
        let error = compile(&invalid, "answer", ObjectFormat::Elf64).unwrap_err();
        assert!(matches!(error.kind, CompileErrorKind::Semantic(_)));
    }

    #[test]
    fn const_helpers_use_module_integer_associated_values() {
        let source = concat!(
            "type Width = u16; ",
            "const fn result() -> i32 { let mut n: u32 = Width::BITS; ",
            "n += self::Width::BITS; n as i32 + 10 } ",
            "const RESULT: i32 = result(); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { RESULT }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let invalid = source.replace("n: u32", "n: u16");
        let error = compile(&invalid, "answer", ObjectFormat::Elf64).unwrap_err();
        assert!(matches!(error.kind, CompileErrorKind::Semantic(_)));
    }

    #[test]
    fn constants_accept_qualified_primitive_associated_values() {
        let source = concat!(
            "#[repr(u32)] enum Tag { Value = ::core::primitive::u16::BITS } ",
            "const RESULT: i32 = Tag::Value as i32 + 26; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { RESULT }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let invalid = source.replace("repr(u32)", "repr(u16)");
        let error = compile(&invalid, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::InvalidEnumDiscriminantExpression)
        );
        let span = error.span.unwrap();
        assert_eq!(
            &invalid[span.start..span.end],
            "::core::primitive::u16::BITS"
        );
    }

    #[test]
    fn module_constants_resolve_integer_associated_items_through_aliases() {
        let source = concat!(
            "type Width = u16; ",
            "const RESULT: i32 = if self::Width::BITS == 16 { 42 } else { 1 }; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { RESULT }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let invalid = source.replace("== 16", "== 16u16");
        let error = compile(&invalid, "answer", ObjectFormat::Elf64).unwrap_err();
        assert!(matches!(error.kind, CompileErrorKind::Semantic(_)));
    }

    #[test]
    fn enum_struct_payloads_resolve_by_value_enum_fields() {
        let source = concat!(
            "#[repr(transparent)] enum Packet { Data(Header) } ",
            "#[repr(C)] struct Header { tag: u8, kind: Inner } ",
            "#[repr(u8)] enum Inner { Value(Word), Empty } type Word = u32; ",
            "const RESULT: i32 = if ::core::mem::size_of::<Packet>() == 12 ",
            "&& ::core::mem::align_of::<Packet>() == 4 { 42 } else { 1 }; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { RESULT }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let recursive = source.replace("kind: Inner", "kind: Packet");
        let error = compile(&recursive, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::CyclicEnumPayloadLayout)
        );
        let span = error.span.unwrap();
        assert_eq!(&recursive[span.start..span.end], "Header");
    }

    #[test]
    fn enum_payloads_accept_supported_recursive_pointees() {
        let source = concat!(
            "#[repr(C)] struct Header { next: *const Packet } ",
            "#[repr(transparent)] enum Packet { Data(Header) } ",
            "const RESULT: i32 = if ::core::mem::size_of::<Packet>() == 8 ",
            "&& ::core::mem::align_of::<Packet>() == 8 { 42 } else { 1 }; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { RESULT }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let recursive = source.replace("Data(Header)", "Data(Packet)");
        let error = compile(&recursive, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::CyclicEnumPayloadLayout)
        );
        let span = error.span.unwrap();
        assert_eq!(&recursive[span.start..span.end], "Packet");
    }

    #[test]
    fn enum_payloads_resolve_forward_nested_enum_layouts() {
        let source = concat!(
            "#[repr(transparent)] enum Packet { Data(Middle) } ",
            "#[repr(C)] enum Middle { Data(Inner), Empty } ",
            "#[repr(u8)] enum Inner { Data(Word), Empty } type Word = u16; ",
            "const RESULT: i32 = if ::core::mem::size_of::<Packet>() == 8 ",
            "&& ::core::mem::align_of::<Packet>() == 4 { 42 } else { 1 }; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { RESULT }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let recursive = source.replace("type Word = u16", "type Word = Packet");
        let error = compile(&recursive, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::CyclicEnumPayloadLayout)
        );
        let span = error.span.unwrap();
        assert_eq!(&recursive[span.start..span.end], "Middle");
    }

    #[test]
    fn enum_payloads_lay_out_one_field_rust_structs() {
        let source = concat!(
            "#[repr(packed(2))] struct Wrapper(u64); ",
            "#[repr(u8)] enum Packet { Data(Wrapper), Empty } ",
            "const RESULT: i32 = if ::core::mem::size_of::<Packet>() == 10 ",
            "&& ::core::mem::align_of::<Packet>() == 2 { 42 } else { 1 }; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { RESULT }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let recursive = source.replace("Wrapper(u64)", "Wrapper(Packet)");
        let error = compile(&recursive, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::CyclicEnumPayloadLayout)
        );
        let span = error.span.unwrap();
        assert_eq!(&recursive[span.start..span.end], "Wrapper");
    }

    #[test]
    fn enum_payloads_lay_out_transparent_structs() {
        let source = concat!(
            "#[repr(align(16))] struct Marker; ",
            "#[repr(transparent)] struct Wrapper([Marker; 0], ()); ",
            "#[repr(transparent)] enum Packet { Data(Wrapper) } ",
            "const RESULT: i32 = if ::core::mem::size_of::<Packet>() == 0 ",
            "&& ::core::mem::align_of::<Packet>() == 16 { 42 } else { 1 }; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { RESULT }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let invalid = source.replace("Wrapper([Marker; 0], ())", "Wrapper([Marker; 0], u16)");
        let error = compile(&invalid, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedEnumPayload)
        );
        let span = error.span.unwrap();
        assert_eq!(&invalid[span.start..span.end], "Wrapper");
    }

    #[test]
    fn enum_c_struct_payloads_resolve_pointer_fields() {
        let source = concat!(
            "#[repr(transparent)] enum Packet { Data(Header) } ",
            "#[repr(C, packed)] struct Header { tag: u8, view: View } ",
            "type View = *const str; ",
            "const SIZE: usize = core::mem::size_of::<Packet>(); ",
            "const ALIGN: usize = core::mem::align_of::<Packet>(); ",
            "const RESULT: i32 = if SIZE == 17 && ALIGN == 1 { 42 } else { 1 }; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { RESULT }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let invalid = source.replace("*const str", "&str");
        let error = compile(&invalid, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedEnumPayload)
        );
        let span = error.span.unwrap();
        assert_eq!(&invalid[span.start..span.end], "Header");
    }

    #[test]
    fn integer_const_conditions_use_direct_layout_queries() {
        let source = concat!(
            "#[repr(C)] struct Record { first: u8, second: u32 } ",
            "const RESULT: i32 = if ::core::mem::size_of::<Record>() == 8 ",
            "&& ::core::mem::offset_of!(Record, second) == 4 { 42 } else { 1 }; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { RESULT }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let invalid = source.replace("== 8", "== 8u32");
        let error = compile(&invalid, "answer", ObjectFormat::Elf64).unwrap_err();
        assert!(matches!(error.kind, CompileErrorKind::Semantic(_)));
    }

    #[test]
    fn enum_c_struct_payloads_resolve_fixed_array_fields() {
        let source = concat!(
            "#[repr(transparent)] enum Packet { Data(Header) } ",
            "#[repr(C, packed(2))] struct Header { flag: u8, values: [Row; 2] } ",
            "type Row = [Word; 2]; type Word = u32; ",
            "const SIZE: usize = core::mem::size_of::<Packet>(); ",
            "const ALIGN: usize = core::mem::align_of::<Packet>(); ",
            "const RESULT: i32 = if SIZE == 18 && ALIGN == 2 { 42 } else { 1 }; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { RESULT }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let invalid = source.replace("[Word; 2]", "[Word; 1 / 0]");
        let error = compile(&invalid, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedEnumPayload)
        );
        let span = error.span.unwrap();
        assert_eq!(&invalid[span.start..span.end], "Header");
    }

    #[test]
    fn enum_payloads_lay_out_c_structs_with_nominal_leaf_fields() {
        let source = concat!(
            "#[repr(transparent)] enum Packet { Data(Header) } ",
            "#[repr(C)] struct Header { state: Status, flag: u8, marker: Marker } ",
            "#[repr(u16)] enum Status { Ready, Busy } ",
            "#[repr(align(8))] struct Marker; ",
            "const SIZE: usize = core::mem::size_of::<Packet>(); ",
            "const ALIGN: usize = core::mem::align_of::<Packet>(); ",
            "const RESULT: i32 = if SIZE == 8 && ALIGN == 8 { 42 } else { 1 }; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { RESULT }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let recursive = source.replace("state: Status", "state: Packet");
        let error = compile(&recursive, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::CyclicEnumPayloadLayout)
        );
        let span = error.span.unwrap();
        assert_eq!(&recursive[span.start..span.end], "Header");
    }

    #[test]
    fn enum_payloads_lay_out_c_structs_with_scalar_fields() {
        let source = concat!(
            "#[repr(transparent)] enum Packet { Data(Header) } ",
            "#[repr(C, packed)] struct Header { flag: u8, word: Word } ",
            "type Word = u32; ",
            "const SIZE: usize = core::mem::size_of::<Packet>(); ",
            "const ALIGN: usize = core::mem::align_of::<Packet>(); ",
            "const RESULT: i32 = if SIZE == 5 && ALIGN == 1 { 42 } else { 1 }; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { RESULT }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let invalid = source.replace("type Word = u32", "type Word = str");
        let error = compile(&invalid, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedEnumPayload)
        );
        let span = error.span.unwrap();
        assert_eq!(&invalid[span.start..span.end], "Header");
    }

    #[test]
    fn enum_raw_pointer_payloads_accept_qualified_pointees() {
        let source = concat!(
            "struct LocalCore; use self::LocalCore as core; ",
            "type Address = *const (::core::primitive::str); ",
            "#[repr(transparent)] enum Packet { Data(Address) } ",
            "const SIZE: usize = ::core::mem::size_of::<Packet>(); ",
            "const ALIGN: usize = ::core::mem::align_of::<Packet>(); ",
            "const RESULT: i32 = if SIZE == 16 && ALIGN == 8 { 42 } else { 1 }; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { RESULT }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let shadowed = source.replace("::core::primitive::str", "core::primitive::str");
        let error = compile(&shadowed, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedEnumPayload)
        );
        let span = error.span.unwrap();
        assert_eq!(&shadowed[span.start..span.end], "Address");
    }

    #[test]
    fn enum_indirection_accepts_supported_nominal_pointees() {
        let source = concat!(
            "#[repr(align(16))] struct Marker; ",
            "#[repr(transparent)] enum Packet { Data(&'static [Marker]) } ",
            "const SIZE: usize = core::mem::size_of::<Packet>(); ",
            "const ALIGN: usize = core::mem::align_of::<Packet>(); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { (SIZE + ALIGN) as i32 + 18 }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let invalid = source.replace("&'static [Marker]", "&[Marker]");
        let error = compile(&invalid, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedEnumPayload)
        );
        let span = error.span.unwrap();
        assert_eq!(&invalid[span.start..span.end], "&[Marker]");
    }

    #[test]
    fn enum_payloads_use_existing_fieldless_enum_layout() {
        let source = concat!(
            "#[repr(C, u8)] enum Packet { Data([Flag; 3]), Empty } ",
            "#[repr(u8, align(8))] enum Kind { Low, High } ",
            "type Flag = Kind; ",
            "const SIZE: usize = core::mem::size_of::<Packet>(); ",
            "const ALIGN: usize = core::mem::align_of::<Packet>(); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { (SIZE + ALIGN) as i32 + 2 }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let recursive = source.replace("type Flag = Kind", "type Flag = Packet");
        let error = compile(&recursive, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::CyclicEnumPayloadLayout)
        );
        let span = error.span.unwrap();
        assert_eq!(&recursive[span.start..span.end], "[Flag; 3]");
    }

    #[test]
    fn default_enum_layout_reuses_unused_discriminants_of_local_payload() {
        const DECLARATIONS: &str = concat!(
            "enum EmitKind { Object(Kind), Pe, ElfExecutable } ",
            "type Kind = crate::ObjectFormat; ",
            "#[repr(Rust)] enum ObjectFormat { Elf64, Coff } ",
        );
        let source = [
            DECLARATIONS,
            "const SIZE: usize = core::mem::size_of::<EmitKind>(); ",
            "const ALIGN: usize = core::mem::align_of::<EmitKind>(); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { (SIZE * 40 + ALIGN * 2) as i32 }",
        ]
        .concat();
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(&source, "answer", format).unwrap();
            assert_eq!(object.bytes(), compile(control, "answer", format).unwrap().bytes());
        }

        let invalid_cast = [
            DECLARATIONS,
            "const TAG: i32 = EmitKind::Pe as i32; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { TAG }",
        ]
        .concat();
        assert_eq!(
            compile(&invalid_cast, "answer", ObjectFormat::Elf64).unwrap_err().kind,
            CompileErrorKind::Semantic(SemanticErrorKind::EnumVariantCastRequiresFieldlessEnum),
        );

        let clone = concat!(
            "#[derive(Clone)] enum Format { Elf, Coff } ",
            "#[derive(Clone)] enum EmitKind { Object(Format), Pe } ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }",
        );
        assert_eq!(
            compile(clone, "answer", ObjectFormat::Elf64).unwrap_err().kind,
            CompileErrorKind::Parse(ParseErrorKind::DeriveCloneRequiresFieldlessEnum),
        );
    }

    #[test]
    fn external_unit_enum_layout_uses_the_real_object_format_declaration() {
        let declaration = include_str!("object_format.rs");
        let entry = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32";
        let declarations = concat!(
            "use mrml_rustc::{ObjectFormat as Format}; ",
            "type Alias = self::Format; ",
            "enum EmitKind { Object(Alias), Pe, ElfExecutable } ",
        );
        let source = [
            declarations,
            "const SIZE: usize = core::mem::size_of::<EmitKind>(); ",
            "const ALIGN: usize = core::mem::align_of::<EmitKind>(); ",
            entry,
            " { (SIZE * 40 + ALIGN * 2) as i32 }",
        ].concat();
        let control = [entry, " { 42 }"].concat();
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let target = TargetLayout::X86_64;
            let external = ExternalUnitEnum::parse("mrml_rustc", declaration, target).unwrap();
            let compile_external = |program| compile_hosted_source_function_with_enum_import::<
                1024, 256, 8, 4, 8, 32,
            >(program, "answer", format, target, CodegenOptions::CHECKED, Some(external));
            let (object, _) = compile_external(&source).unwrap();
            assert_eq!(object.bytes(), compile(&control, "answer", format).unwrap().bytes());

            let wrong_member = source.replace("ObjectFormat as", "Missing as");
            assert_eq!(compile_external(&wrong_member).unwrap_err().kind,
                CompileErrorKind::Parse(ParseErrorKind::UnsupportedUsePath));
            let mixed = source.replace("enum EmitKind", "#[derive(Clone, Copy)] enum EmitKind");
            assert_eq!(compile_external(&mixed).unwrap_err().kind,
                CompileErrorKind::Parse(ParseErrorKind::UnsupportedDeriveExpansion));
        }
        closed_enum::check_object_format_closed_matches(declaration);
    }

    #[test]
    fn enum_payloads_lay_out_zero_field_structs() {
        let source = concat!(
            "#[repr(C, align(8))] struct Marker {} ",
            "use self::{Marker as Tag}; ",
            "#[repr(transparent)] enum Packet { Data([Tag; 2]) } ",
            "const SIZE: usize = core::mem::size_of::<Packet>(); ",
            "const ALIGN: usize = core::mem::align_of::<Packet>(); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { (SIZE + ALIGN) as i32 + 34 }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let invalid = source.replace("Data([Tag; 2])", "Data([Tag; 2], u8)");
        let error = compile(&invalid, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::TooManyTransparentEnumFields)
        );
        let span = error.span.unwrap();
        assert_eq!(&invalid[span.start..span.end], "u8");
    }

    #[test]
    fn enum_payloads_resolve_nested_array_aliases() {
        let source = concat!(
            "type Row = [[u32; 2]; 0]; type Rows = [Row; 3]; ",
            "#[repr(transparent)] enum Packet { Rows(Rows) } ",
            "const SIZE: usize = core::mem::size_of::<Packet>(); ",
            "const ALIGN: usize = core::mem::align_of::<Packet>(); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { (SIZE + ALIGN) as i32 + 38 }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let cyclic = source.replace("type Row = [[u32; 2]; 0]", "type Row = [Rows; 0]");
        let error = compile(&cyclic, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedEnumPayload)
        );
        let span = error.span.unwrap();
        assert_eq!(&cyclic[span.start..span.end], "Rows");
    }

    #[test]
    fn enum_payloads_accept_checked_function_pointer_types() {
        let source = concat!(
            "type Word = u16; type Callback = fn(Word) -> Word; ",
            "#[repr(transparent)] enum Packet { Call([Callback; 2]) } ",
            "const SIZE: usize = core::mem::size_of::<Packet>(); ",
            "const ALIGN: usize = core::mem::align_of::<Packet>(); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { (SIZE + ALIGN) as i32 + 18 }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let invalid = source.replace("[Callback; 2]", "fn(Missing) -> Word");
        let error = compile(&invalid, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedEnumPayload)
        );
        let span = error.span.unwrap();
        assert_eq!(&invalid[span.start..span.end], "fn(Missing) -> Word");
    }

    #[test]
    fn enum_pointer_fields_resolve_supported_pointee_aliases() {
        let source = concat!(
            "type Word = u16; type Words = [Word]; type Handle = *const Words; ",
            "#[repr(transparent)] enum Packet { Word(Handle) } ",
            "const SIZE: usize = core::mem::size_of::<Packet>(); ",
            "const ALIGN: usize = core::mem::align_of::<Packet>(); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { (SIZE + ALIGN) as i32 + 18 }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let invalid = source.replace("type Word = u16", "type Word = str");
        let error = compile(&invalid, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedEnumPayload)
        );
        let span = error.span.unwrap();
        assert_eq!(&invalid[span.start..span.end], "Handle");
    }

    #[test]
    fn enum_arrays_resolve_supported_element_aliases() {
        let source = concat!(
            "type Word = u16; use self::{Word as Element}; ",
            "type Row = [[Element; 1 + 2]; 2]; ",
            "#[repr(u8)] enum Packet { Word(Row), Empty } ",
            "const SIZE: usize = core::mem::size_of::<Packet>(); ",
            "const ALIGN: usize = core::mem::align_of::<Packet>(); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { (SIZE + ALIGN) as i32 + 26 }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let unsized_element = source
            .replace("type Word = u16", "type Word = [u16]")
            .replace("Word(Row)", "Word([Element; 0])");
        let error = compile(&unsized_element, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedEnumPayload)
        );
        let span = error.span.unwrap();
        assert_eq!(&unsized_element[span.start..span.end], "[Element; 0]");
    }

    #[test]
    fn enum_composite_aliases_preserve_payload_layout_and_alignment() {
        let source = concat!(
            "type Reserved = [&'static str; 0]; ",
            "#[repr(transparent)] enum Token { Data(Reserved) } ",
            "const SIZE: usize = core::mem::size_of::<Token>(); ",
            "const ALIGN: usize = core::mem::align_of::<Token>(); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { (SIZE + ALIGN) as i32 + 34 }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let multiple = source.replace("Data(Reserved)", "Data(Reserved, u8)");
        let error = compile(&multiple, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::TooManyTransparentEnumFields)
        );
        let span = error.span.unwrap();
        assert_eq!(&multiple[span.start..span.end], "u8");
    }

    #[test]
    fn represented_enum_payloads_resolve_local_scalar_aliases() {
        let source = concat!(
            "#[repr(C, u8)] enum Token { Data { bits: Field }, Empty } ",
            "use core::primitive::u16 as Field; ",
            "const SIZE: usize = core::mem::size_of::<Token>(); ",
            "const ALIGN: usize = core::mem::align_of::<Token>(); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { (SIZE + ALIGN) as i32 + 36 }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let invalid = source.replace("bits: Field", "bits: Missing");
        let error = compile(&invalid, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedEnumPayload)
        );
        let span = error.span.unwrap();
        assert_eq!(&invalid[span.start..span.end], "Missing");
    }

    #[test]
    fn parenthesized_scalar_const_annotations_preserve_type_identity() {
        let source = concat!(
            "type Byte = u8; ",
            "const VALUE: i32 = const { let mut bytes: ((crate::Byte)) = 0; ",
            "bytes = 213; (!bytes) as i32 }; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let unknown = source.replace("crate::Byte", "crate::Missing");
        let error = compile(&unknown, "answer", ObjectFormat::Elf64).unwrap_err();
        let span = error.span.unwrap();
        assert_eq!(&unknown[span.start..span.end], "crate::Missing");

        let tuple = source.replace("((crate::Byte))", "(crate::Byte,)");
        assert!(compile(&tuple, "answer", ObjectFormat::Elf64).is_err());
        let overflow = source.replace("bytes = 213", "bytes = 256");
        assert!(compile(&overflow, "answer", ObjectFormat::Elf64).is_err());
    }

    #[test]
    fn layout_queries_supply_usize_to_inline_const_bindings() {
        let source = concat!(
            "#[repr(C)] struct Pair { tag: u8, body: u32 } ",
            "const VALUE: i32 = const { let mut bytes = core::mem::offset_of!(Pair, body); ",
            "bytes = 1; ((bytes >> 32) as i32) + 42 }; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let mismatch = source.replace("bytes = 1;", "bytes = 1u8;");
        let error = compile(&mismatch, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Semantic(SemanticErrorKind::ConstBindingTypeMismatch)
        );
        let underflow = source.replace("bytes = 1;", "bytes -= 5; bytes = 1;");
        assert!(compile(&underflow, "answer", ObjectFormat::Elf64).is_err());
    }

    #[test]
    fn const_binding_types_follow_module_values_and_helper_results() {
        let source = concat!(
            "type Small = u8; const INITIAL: Small = 0; ",
            "const fn initial() -> Small { INITIAL } ",
            "const VALUE: i32 = const { let mut n = initial(); n = 213; (!n) as i32 }; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }
        let constant = source.replace("let mut n = initial();", "let mut n = INITIAL;");
        let object = compile(&constant, "answer", ObjectFormat::Elf64).unwrap();
        let expected = compile(control, "answer", ObjectFormat::Elf64).unwrap();
        assert_eq!(object.bytes(), expected.bytes());

        let non_const = source.replace("const fn initial", "fn initial");
        let error = compile(&non_const, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Semantic(SemanticErrorKind::InvalidScalarConstCallTarget)
        );
        let wrong_type = source.replace("n = 213", "n = 213u16");
        assert!(compile(&wrong_type, "answer", ObjectFormat::Elf64).is_err());
    }

    #[test]
    fn computed_inline_const_initializers_supply_their_known_type() {
        let source = concat!(
            "const VALUE: i32 = const { let mut n = if true { 1 } else { 0u8 }; ",
            "n = 213; let selected = 1u8 < 2; ",
            "if selected { (!n) as i32 } else { 0 } }; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let overflow = source.replace("if true { 1 } else { 0u8 }", "u8::MAX + 1");
        assert!(compile(&overflow, "answer", ObjectFormat::Elf64).is_err());
        let mismatch = source.replace(
            "let selected = 1u8 < 2;",
            "let mut selected = 1u8 < 2; selected = 1;",
        );
        assert!(compile(&mismatch, "answer", ObjectFormat::Elf64).is_err());
    }

    #[test]
    fn inline_const_bindings_keep_a_known_initializer_type() {
        let source = concat!(
            "const VALUE: i32 = const { let mut n = 0u8; n = 213; ",
            "let enabled = true; if enabled { (!n) as i32 } else { 0 } }; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let mismatch = source.replace("n = 213", "n = 213u16");
        let error = compile(&mismatch, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Semantic(SemanticErrorKind::ConstBindingTypeMismatch)
        );
        let overflow = source.replace("n = 0u8; n = 213", "n = 255u8; n += 1; n = 213");
        assert!(compile(&overflow, "answer", ObjectFormat::Elf64).is_err());
    }

    #[test]
    fn const_bindings_resolve_scoped_scalar_type_annotations() {
        let source = concat!(
            "type Word = u8; type Flag = bool; use self::Word as Byte; ",
            "const VALUE: i32 = const { let mut n: crate::Byte = 40; ",
            "n += 2; let enabled: self::Flag = true; ",
            "if enabled { n as i32 } else { 0 } }; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let unknown = source.replace("crate::Byte", "crate::Missing");
        let error = compile(&unknown, "answer", ObjectFormat::Elf64).unwrap_err();
        let span = error.span.unwrap();
        assert_eq!(&unknown[span.start..span.end], "crate::Missing");
        let overflow = source.replace("crate::Byte = 40", "crate::Byte = 256");
        assert!(compile(&overflow, "answer", ObjectFormat::Elf64).is_err());
    }

    #[test]
    fn const_wildcard_patterns_evaluate_the_value_without_binding_a_name() {
        let source = concat!(
            "const fn increment(value: u8) -> u8 { value + 1 } ",
            "const VALUE: i32 = const { let _ = increment(1); let _: u8 = 42; 42 }; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        for invalid in [
            source.replace("increment(1)", "increment(255)"),
            source.replace("let _: u8 = 42; 42", "let _: u8 = 42; _"),
            source.replace("let _ = increment", "let mut _ = increment"),
        ] {
            assert!(compile(&invalid, "answer", ObjectFormat::Elf64).is_err(), "{invalid}");
        }
    }

    #[test]
    fn annotated_const_bindings_evaluate_each_assignment() {
        let source = concat!(
            "const VALUE: i32 = const { let mut count: u8 = 38; ",
            "count += 2; let ready: bool = count < 41; count += 2; ",
            "if ready { count as i32 } else { 0 } }; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let overflow = source.replace("u8 = 38; count += 2;", "u8 = 255; count += 2; count = 40;");
        assert!(compile(&overflow, "answer", ObjectFormat::Elf64).is_err());

        let unused = source.replace("let ready:", "let _unused: u8 = 256; let ready:");
        assert!(compile(&unused, "answer", ObjectFormat::Elf64).is_err());

        let mismatch = source.replace("bool = count < 41", "bool = 42");
        let error = compile(&mismatch, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Semantic(SemanticErrorKind::ConstBindingTypeMismatch)
        );
    }

    #[test]
    fn typed_const_blocks_evaluate_discarded_scalar_statements() {
        let source = concat!(
            "const ZERO: i32 = 0; ",
            "const fn step() -> u8 { 3 } ",
            "const VALUE: i32 = const { step(); 20u8 + 22; ",
            "false && (1 / ZERO == 0); 42 }; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let overflow = source.replace("20u8 + 22", "u8::MAX + 1");
        assert!(compile(&overflow, "answer", ObjectFormat::Elf64).is_err());
        let default_overflow = source.replace("20u8 + 22", "2147483647 + 1");
        assert!(compile(&default_overflow, "answer", ObjectFormat::Elf64).is_err());
        let executed = source.replace("false &&", "true &&");
        assert!(compile(&executed, "answer", ObjectFormat::Elf64).is_err());
        let mismatch = source.replace("; 42 };", "; if true { 42 } else { 43u16 } };");
        assert!(compile(&mismatch, "answer", ObjectFormat::Elf64).is_err());

        for (statement, literal) in [
            ("false && (256u8 == 0)", "256u8"),
            ("false && (256 == 0u8)", "256"),
            ("if false { 256 } else { 0u8 }", "256"),
        ] {
            let invalid = source.replace("false && (1 / ZERO == 0)", statement);
            let error = compile(&invalid, "answer", ObjectFormat::Elf64).unwrap_err();
            assert_eq!(
                error.kind,
                CompileErrorKind::Semantic(SemanticErrorKind::ConstantOutOfRange)
            );
            let span = error.span.unwrap();
            assert_eq!(&invalid[span.start..span.end], literal);
        }
    }

    #[test]
    fn fixed_width_discriminants_track_pointer_sized_operands() {
        let source = concat!(
            "#[repr(u8)] enum Mode { Value = (usize::BITS / 2) as u8 + 10 } ",
            "const ANSWER: i32 = Mode::Value as i32; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { ANSWER }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let layout = TargetLayout::new(32).unwrap();
        let module = Parser::new(source).parse_module::<3, 1>().unwrap();
        let error = analyze_constants::<1, 32, 3, 1>(&module, layout).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::EnumDiscriminantTargetWidth);
        assert_eq!(&source[error.span.start..error.span.end], "Value");

        let independent = source.replace("usize::BITS / 2", "u64::BITS / 2");
        let module = Parser::new(&independent).parse_module::<3, 1>().unwrap();
        let constants = analyze_constants::<1, 32, 3, 1>(&module, layout).unwrap();
        assert_eq!(
            crate::ConstantResolver::resolve(&constants, "ANSWER"),
            Some(42)
        );

        let overflow = source.replace("(usize::BITS / 2) as u8 + 10", "(usize::MAX + 1) as u8");
        assert!(compile(&overflow, "answer", ObjectFormat::Elf64).is_err());
    }

    #[test]
    fn imported_unit_enum_variants_keep_identity_and_namespace() {
        let source = concat!(
            "pub enum Mode { High = 40, Low = 2 } ",
            "use crate::Mode as Other; ",
            "pub use Other::{High as Start, Low as End}; ",
            "pub use Start as Begin; ",
            "const ANSWER: i32 = Begin as i32 + self::End as i32; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { ANSWER }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let duplicate = source.replace(
            "pub use Start as Begin;",
            "pub use Start as Begin; type End = u8;",
        );
        let error = compile(&duplicate, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Semantic(SemanticErrorKind::DuplicateDefinition)
        );

        let private = source.replace("pub use Other::", "use Other::");
        let error = compile(&private, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedPublicUseTarget)
        );
    }

    #[test]
    fn pointer_sized_discriminants_compute_at_the_checked_target_width() {
        let source = concat!(
            "#[repr(usize)] enum Mode { Value = ((usize::BITS / 2) as usize) + 10 } ",
            "const TAG: usize = Mode::Value as usize; ",
            "const ANSWER: i32 = TAG as i32; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { ANSWER }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        let module = Parser::new(source).parse_module::<4, 1>().unwrap();
        let narrow =
            analyze_constants::<2, 32, 4, 1>(&module, TargetLayout::new(32).unwrap()).unwrap_err();
        assert_eq!(narrow.kind, SemanticErrorKind::EnumDiscriminantTargetWidth);
        assert_eq!(&source[narrow.span.start..narrow.span.end], "Value");
        let overflow = source.replace("((usize::BITS / 2) as usize) + 10", "usize::MAX + 1");
        assert!(compile(&overflow, "answer", ObjectFormat::Elf64).is_err());
    }

    #[test]
    fn inline_const_bindings_respect_existing_value_names() {
        let source = concat!(
            "const fn Input() -> i32 { 0 } ",
            "const VALUE: u8 = const { let Input = 20u8; ",
            "let Input = Input + 22u8; Input }; ",
            "const ANSWER: i32 = VALUE as i32; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { ANSWER }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        for declaration in [
            "struct Input;",
            "const Seed: u8 = 40; use crate::Seed as Input;",
            "static Input: u8 = 40;",
        ] {
            let invalid = source.replace("const fn Input() -> i32 { 0 }", declaration);
            let error = compile(&invalid, "answer", ObjectFormat::Elf64).unwrap_err();
            assert_eq!(
                error.kind,
                CompileErrorKind::Semantic(SemanticErrorKind::Expression(
                    crate::ExpressionErrorKind::UnsupportedInlineConstBindingPattern,
                ))
            );
            let span = error.span.unwrap();
            assert_eq!(&invalid[span.start..span.end], "Input");
            assert_eq!(span.start, invalid.find("let Input").unwrap() + "let ".len());
        }
    }

    #[test]
    fn function_parameters_respect_existing_value_names() {
        let source = concat!(
            "struct Input { field: u8 } ",
            "const fn plus(Input: i32) -> i32 { Input + 2 } ",
            "const VALUE: i32 = plus(40); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        for declaration in [
            "struct Input;",
            "struct Marker; use self::Marker as Input;",
            "const Input: i32 = 40;",
            "static Input: i32 = 40;",
        ] {
            let invalid = source.replace("struct Input { field: u8 }", declaration);
            let error = compile(&invalid, "answer", ObjectFormat::Elf64).unwrap_err();
            assert_eq!(
                error.kind,
                CompileErrorKind::Semantic(SemanticErrorKind::UnsupportedParameterPattern)
            );
            let span = error.span.unwrap();
            assert_eq!(&invalid[span.start..span.end], "Input: i32");
        }
    }

    #[test]
    fn character_and_byte_constants_keep_their_scalar_types() {
        let source = concat!(
            "#[repr(u8)] enum Choice { Glyph = ((const { '\\u{f1}' }) < '\\u{100}') as u8, ",
            "Octet = b'Q' + 1 } ",
            "const BYTE: i32 = (b'Q' + 1) as i32; ",
            "const VALUE: i32 = (Choice::Glyph as u8) as i32 ",
            "+ (Choice::Octet as u8) as i32 + BYTE - 123; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        for invalid in [
            source.replace("'\\u{100}'", "b'x'"),
            source.replace("b'Q' + 1", "b'\\xff' + 1"),
        ] {
            assert!(compile(&invalid, "answer", ObjectFormat::Elf64).is_err());
        }
    }

    #[test]
    fn computed_boolean_constant_casts_check_short_circuited_operand_types() {
        let source = concat!(
            "#[repr(i8)] enum Tag { Comparison = (5u8 < 10u8) as i8, ",
            "Short = (false && (250u8 + 6 == 0)) as i8 } ",
            "const FLAG: bool = false; const BOOL: i8 = (!FLAG) as i8; ",
            "const VALUE: i32 = (Tag::Comparison as i8) as i32 ",
            "+ (Tag::Short as i8) as i32 + BOOL as i32 + 40; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        for invalid in [
            source.replace("false && (250u8 + 6 == 0)", "false && 0"),
            source.replace("false && (250u8 + 6 == 0)", "true && (250u8 + 6 == 0)"),
            source.replace("(!FLAG) as i8", "(false && 0) as i8"),
        ] {
            assert!(compile(&invalid, "answer", ObjectFormat::Elf64).is_err());
        }
    }

    #[test]
    fn computed_unsigned_constants_cast_after_checked_source_arithmetic() {
        let source = concat!(
            "const BASE: usize = 30; const EXTRA: usize = 12; ",
            "const SUM: i32 = (BASE + EXTRA) as i32; ",
            "const fn cast_sum(value: u16) -> i32 { (value + 12) as i32 } ",
            "const VALUE: i32 = if cast_sum(30) == SUM { SUM } else { 0 }; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        for invalid in [
            source.replace("(BASE + EXTRA) as i32", "(250u8 + 6) as i32"),
            source.replace("(value + 12) as i32", "(value - 32) as i32"),
        ] {
            assert!(compile(&invalid, "answer", ObjectFormat::Elf64).is_err());
        }
    }

    #[test]
    fn constant_character_and_boolean_literals_can_cast_to_integers() {
        let source = concat!(
            "#[repr(i8)] enum Marker { Text = '\\u{e9}' as i8, ",
            "Truth = const { true } as i8, Byte = b'A' as i8 } ",
            "const MODULE: i8 = b'\\xff' as i8; ",
            "const VALUE: i32 = (Marker::Text as i8) as i32 + (Marker::Truth as i8) as i32 ",
            "+ (Marker::Byte as i8) as i32 + MODULE as i32; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        for invalid in [
            source.replace("'\\u{e9}' as i8", "'\\u{e9}'"),
            source.replace("const { true } as i8", "const { true }"),
            source.replace("b'A' as i8", "b'A'"),
        ] {
            assert!(compile(&invalid, "answer", ObjectFormat::Elf64).is_err());
        }
    }

    #[test]
    fn constant_integer_casts_check_the_source_width_before_truncation() {
        let source = concat!(
            "#[repr(u8)] enum Tag { Value = (100 + 156) as u8 } ",
            "const SHIFT: u8 = (1 << 8) as u8; ",
            "const SIGNED: i8 = (100 + 200) as i8; ",
            "const VALUE: i32 = (Tag::Value as u8) as i32 + SHIFT as i32 + SIGNED as i32 - 2; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        for invalid in [
            source.replace("(100 + 156) as u8", "256 as u8"),
            source.replace(
                "SHIFT: u8 = (1 << 8) as u8",
                "SHIFT: u64 = (1 << 32) as u64",
            ),
        ] {
            assert!(compile(&invalid, "answer", ObjectFormat::Elf64).is_err());
        }
    }

    #[test]
    fn empty_enum_constructors_cast_in_constant_contexts() {
        let source = concat!(
            "enum Route { First(), Second {}, Third } ",
            "type Bytes = [u8; (Route::Second {} as usize) + 1]; ",
            "const TAG: i32 = Route::First() as i32 + (Route::Third {}) as i32; ",
            "const SIZE: usize = core::mem::size_of::<Bytes>(); ",
            "const ANSWER: i32 = TAG + SIZE as i32 + 38; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { ANSWER }",
        );
        let control = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }";
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile(source, "answer", format).unwrap();
            let expected = compile(control, "answer", format).unwrap();
            assert_eq!(object.bytes(), expected.bytes());
        }

        for invalid in [
            source.replace("Route::First()", "Route::Third()"),
            source.replace("Route::First()", "Route::Second()"),
        ] {
            let error = compile(&invalid, "answer", ObjectFormat::Elf64).unwrap_err();
            assert_eq!(
                error.kind,
                CompileErrorKind::Semantic(SemanticErrorKind::InvalidEnumVariantConstructor)
            );
        }
    }

    #[test]
    fn function_pointer_type_operands_preserve_slice_identity() {
        let source = concat!(
            "type Word = u16; type Data = [Word]; type Callback = fn(&Data) -> &Data; ",
            "trait Handler {} impl Handler for Callback {} ",
            "const WIDTH: usize = core::mem::size_of::<fn(*const [u8]) -> *const [u8]>(); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
            "where fn(&[u16]) -> &[u16]: Handler { WIDTH as i32 + 34 }",
        );
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            compile(source, "answer", format).unwrap();
        }

        let mismatch = source.replace("where fn(&[u16]) -> &[u16]", "where fn(&[u32]) -> &[u32]");
        let error = compile(&mismatch, "answer", ObjectFormat::Elf64).unwrap_err();
        assert!(matches!(error.kind, CompileErrorKind::TraitObligation(_)));
        let unsized_element = source.replace("type Data = [Word]", "type Data = [str]");
        assert!(compile(&unsized_element, "answer", ObjectFormat::Elf64).is_err());
    }

    #[test]
    fn function_pointer_type_operands_preserve_parenthesized_identity() {
        let source = concat!(
            "type Text = str; type Callback = fn((&(Text))) -> (&((Text))); ",
            "trait Handler {} impl Handler for Callback {} ",
            "const WIDTH: usize = core::mem::size_of::<fn((*const ((u16)))) -> ((()))>(); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
            "where fn(&str) -> &str: Handler { WIDTH as i32 + 34 }",
        );
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            compile(source, "answer", format).unwrap();
        }

        let tuple = source.replace("((u16))", "((u16,))");
        assert!(compile(&tuple, "answer", ObjectFormat::Elf64).is_err());
        let mismatch = source.replace("where fn(&str) -> &str", "where fn((&mut str)) -> &str");
        let error = compile(&mismatch, "answer", ObjectFormat::Elf64).unwrap_err();
        assert!(matches!(error.kind, CompileErrorKind::TraitObligation(_)));
    }

    #[test]
    fn function_pointer_type_operands_preserve_str_identity() {
        let source = concat!(
            "type Text = str; type Callback = fn(&Text) -> &Text; ",
            "trait Handler {} impl Handler for Callback {} ",
            "const WIDTH: usize = core::mem::size_of::<fn(Text) -> Text>(); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
            "where fn(&str) -> &str: Handler { WIDTH as i32 + 34 }",
        );
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            compile(source, "answer", format).unwrap();
        }

        let mismatch = source.replace("where fn(&str) -> &str", "where fn(&u8) -> &u8");
        let error = compile(&mismatch, "answer", ObjectFormat::Elf64).unwrap_err();
        assert!(matches!(error.kind, CompileErrorKind::TraitObligation(_)));
    }

    #[test]
    fn function_pointer_type_operands_resolve_qualified_scalar_names() {
        let source = concat!(
            "struct core; type Word = u16; ",
            "type Callback = fn(::core::primitive::u8) -> crate::Word; ",
            "trait Handler {} impl Handler for Callback {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
            "where fn(u8) -> u16: Handler { 42 }",
        );
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            compile(source, "answer", format).unwrap();
        }

        let shadowed = source.replace("::core::primitive::u8", "core::primitive::u8");
        assert!(compile(&shadowed, "answer", ObjectFormat::Elf64).is_err());
        let missing = source.replace("crate::Word", "self::Missing");
        assert!(compile(&missing, "answer", ObjectFormat::Elf64).is_err());
    }

    #[test]
    fn function_pointer_type_operands_resolve_scalar_aliases() {
        let source = concat!(
            "type Callback = fn(*const Byte) -> &'static Word; ",
            "type Byte = u8; type Word = u16; ",
            "trait Handler {} impl Handler for Callback {} ",
            "const WIDTH: usize = core::mem::size_of::<fn(Byte) -> Word>(); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
            "where fn(*const u8) -> &'static u16: Handler { WIDTH as i32 + 34 }",
        );
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            compile(source, "answer", format).unwrap();
        }

        let mismatch = source.replace("u16: Handler", "u32: Handler");
        let error = compile(&mismatch, "answer", ObjectFormat::Elf64).unwrap_err();
        assert!(matches!(error.kind, CompileErrorKind::TraitObligation(_)));

        let unresolved = source.replace("size_of::<fn(Byte)", "size_of::<fn(Missing)");
        assert!(compile(&unresolved, "answer", ObjectFormat::Elf64).is_err());
    }

    #[test]
    fn function_pointer_traits_preserve_system_abi_identity() {
        let source = concat!(
            "type Callback = unsafe extern \"system\" fn(i32, ...); ",
            "trait Handler {} impl Handler for Callback {} ",
            "const WIDTH: usize = core::mem::size_of::<Callback>(); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
            "where unsafe extern \"system\" fn(data: i32, ...) -> (): Handler ",
            "{ WIDTH as i32 + 34 }",
        );
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            compile(source, "answer", format).unwrap();
        }

        for spelling in [
            "where unsafe extern \"C\"",
            "where unsafe extern \"system-unwind\"",
        ] {
            let mismatch = source.replace("where unsafe extern \"system\"", spelling);
            let error = compile(&mismatch, "answer", ObjectFormat::Elf64).unwrap_err();
            assert!(matches!(error.kind, CompileErrorKind::TraitObligation(_)));
        }
    }

    #[test]
    fn function_pointer_trait_identity_retains_variadic_tails() {
        let source = concat!(
            "type Callback = extern \"C\" fn(i32, ...); ",
            "trait Handler {} impl Handler for Callback {} ",
            "const WIDTH: usize = core::mem::size_of::<Callback>(); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
            "where extern fn(data: i32, tail: ...,) -> (): Handler { WIDTH as i32 + 34 }",
        );
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            compile(source, "answer", format).unwrap();
        }

        let fixed = source.replace("data: i32, tail: ...,", "data: i32,");
        let error = compile(&fixed, "answer", ObjectFormat::Elf64).unwrap_err();
        assert!(matches!(error.kind, CompileErrorKind::TraitObligation(_)));

        let separated = source.replace("tail: ...", "tail: . . .");
        assert!(compile(&separated, "answer", ObjectFormat::Elf64).is_err());
    }

    #[test]
    fn function_pointer_trait_identity_distinguishes_the_c_unwind_abi() {
        let source = concat!(
            "type Callback = extern \"C-unwind\" fn(u8) -> u16; ",
            "trait Handler {} impl Handler for Callback {} ",
            "const WIDTH: usize = core::mem::size_of::<Callback>(); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
            "where extern \"C-unwind\" fn(data: u8) -> u16: Handler { WIDTH as i32 + 34 }",
        );
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            compile(source, "answer", format).unwrap();
        }

        for abi in ["extern \"C\"", "extern \"Rust\""] {
            let mismatch = source.replace("where extern \"C-unwind\"", &["where ", abi].concat());
            let error = compile(&mismatch, "answer", ObjectFormat::Elf64).unwrap_err();
            assert!(matches!(error.kind, CompileErrorKind::TraitObligation(_)));
        }
    }

    #[test]
    fn trait_objects_resolve_raw_static_bounds() {
        let positive = [
            concat!(
                "trait Payload<T> {} trait Group {} ",
                "impl Group for dyn 'r#static + Payload<u32> {} ",
                "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 ",
                "where (dyn Payload<u32> + 'static): Group { 42 }",
            ),
            concat!(
                "trait Payload {} trait Group {} ",
                "impl Group for dyn Payload + 'r#static {} ",
                "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 ",
                "where (dyn Payload): Group { 42 }",
            ),
        ];
        let invalid_bounds = [
            "dyn 'r#static + Payload + 'static",
            "dyn Payload + 'r#not_declared",
        ];
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            for source in positive {
                assert!(compile(source, "probe", format).is_ok(), "{source}");
            }
            for bound in invalid_bounds {
                let source = [
                    "trait Payload {} trait Group {} impl Group for ",
                    bound,
                    " {} #[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { 42 }",
                ]
                .concat();
                assert!(compile(&source, "probe", format).is_err(), "{source}");
            }
        }
    }

    #[test]
    fn function_pointer_traits_resolve_raw_lifetime_identifiers() {
        const ALIAS: &str = concat!(
            "type Transform = for<'r#type> fn(&'r#type i32) -> &'r#type i32; ",
            "const WIDTH: usize = core::mem::size_of::<Transform>(); ",
            "trait Case {} impl Case for Transform {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
            "where (for<'arg> fn(&'r#arg i32) -> &'arg i32): Case { WIDTH as i32 + 34 }",
        );
        const STATIC: &str = concat!(
            "trait Case {} impl Case for fn(&'r#static i32) -> &'static i32 {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
            "where (fn(&'static i32) -> &'r#static i32): Case { 42 }",
        );
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            compile(ALIAS, "answer", format).unwrap();
            compile(STATIC, "answer", format).unwrap();
            for pointer in [
                "for<'word, 'r#word> fn(&'word i32)",
                "for<'word> fn(&'r#unknown i32)",
                "for<'r#static> fn(&'static i32)",
                "for<'type> fn(&'type i32)",
            ] {
                let source = [
                    "trait Case {} impl Case for ",
                    pointer,
                    " {} #[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }",
                ]
                .concat();
                assert!(compile(&source, "answer", format).is_err(), "{source}");
            }
        }
    }

    #[test]
    fn function_pointer_traits_normalize_multiple_lifetime_binders() {
        let source = concat!(
            "trait Case {} ",
            "impl Case for for<'a, 'b> fn(&'a u8, &'b u16) -> &'a u32 {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
            "where (for<'y, 'x> fn(&'x u8, &'y u16) -> &'x u32): Case { 42 }",
        );
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            compile(source, "answer", format).unwrap();
        }

        let wrong_result = source.replace("-> &'x u32): Case", "-> &'y u32): Case");
        let error = compile(&wrong_result, "answer", ObjectFormat::Elf64).unwrap_err();
        assert!(matches!(error.kind, CompileErrorKind::TraitObligation(_)));

        let duplicate = source.replace("for<'a, 'b>", "for<'a, 'a>");
        assert!(compile(&duplicate, "answer", ObjectFormat::Elf64).is_err());
    }

    #[test]
    fn function_pointer_traits_normalize_single_named_lifetime_binders() {
        let source = concat!(
            "type Callback = for<'region> fn(&'region u8) -> &'region u16; ",
            "trait Case {} impl Case for Callback {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
            "where fn(&u8) -> &u16: Case { 42 }",
        );
        let named = source.replace(
            "where fn(&u8) -> &u16",
            "where (for<'item> fn(&'item u8) -> &'item u16)",
        );
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let expected = compile(source, "answer", format).unwrap();
            assert_eq!(
                compile(&named, "answer", format).unwrap().bytes(),
                expected.bytes(),
            );
        }

        let predicate = named.replace(
            "(for<'item> fn(&'item u8) -> &'item u16)",
            "for<'item> fn(&'item u8) -> &'item u16",
        );
        let error = compile(&predicate, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedHigherRankedWherePredicate),
        );
        let span = error.span.unwrap();
        assert_eq!(&predicate[span.start..span.end], "for");

        for invalid in [
            "type Bad = for<'a> fn() -> &'a u16; fn answer() -> i32 { 42 }",
            "type Bad = for<'a> fn(&'b u8); fn answer() -> i32 { 42 }",
        ] {
            assert!(compile(invalid, "answer", ObjectFormat::Elf64).is_err());
        }
    }

    #[test]
    fn function_pointer_traits_resolve_elided_reference_lifetimes() {
        let source = concat!(
            "trait Case {} impl Case for fn(&u8) -> &u16 {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
            "where fn(input: &'_ u8,) -> &'_ u16: Case { 42 }",
        );
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            compile(source, "answer", format).unwrap();
        }

        for invalid in [
            "type Bad = fn() -> &u8; fn answer() -> i32 { 42 }",
            "type Bad = fn(&u8, &u16) -> &u32; fn answer() -> i32 { 42 }",
            "type Bad = fn(&'static u8, &'static u16) -> &u32; fn answer() -> i32 { 42 }",
        ] {
            assert!(compile(invalid, "answer", ObjectFormat::Elf64).is_err());
        }
    }

    #[test]
    fn function_pointer_traits_distinguish_static_reference_operands() {
        let source = concat!(
            "type Callback = fn(&'static mut ()) -> &'static u8; ",
            "trait Handle {} impl Handle for Callback {} ",
            "const WIDTH: usize = core::mem::size_of::<Callback>(); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
            "where fn(data: &'static mut ()) -> &'static u8: Handle { WIDTH as i32 + 34 }",
        );
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            compile(source, "answer", format).unwrap();
        }

        for invalid in [
            source.replace("data: &'static mut ()", "data: &'static ()"),
            source.replace("-> &'static u8: Handle", "-> *const u8: Handle"),
        ] {
            let error = compile(&invalid, "answer", ObjectFormat::Elf64).unwrap_err();
            assert!(matches!(error.kind, CompileErrorKind::TraitObligation(_)));
        }
    }

    #[test]
    fn function_pointer_traits_distinguish_thin_pointer_operands() {
        let source = concat!(
            "type Callback = extern \"C\" fn(*mut ()) -> *const u8; ",
            "trait Handle {} impl Handle for Callback {} ",
            "const WIDTH: usize = core::mem::size_of::<Callback>(); ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
            "where extern fn(data: *mut ()) -> *const u8: Handle { WIDTH as i32 + 34 }",
        );
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            compile(source, "answer", format).unwrap();
        }

        for invalid in [
            source.replace("data: *mut ()", "data: *const ()"),
            source.replace("*const u8: Handle", "*const u16: Handle"),
        ] {
            let error = compile(&invalid, "answer", ObjectFormat::Elf64).unwrap_err();
            assert!(matches!(error.kind, CompileErrorKind::TraitObligation(_)));
        }
    }

    #[test]
    fn scalar_function_pointer_types_use_structural_trait_identity() {
        let source = concat!(
            "type Callback = extern \"C\" fn(u8, u16) -> u32; ",
            "trait Handle {} impl Handle for Callback {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
            "where extern fn(first: u8, second: u16,) -> u32: Handle { 42 }",
        );
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            compile(source, "answer", format).unwrap();
        }

        for invalid in [
            source.replace("where extern fn", "where fn"),
            source.replace("where extern fn", "where unsafe extern fn"),
            source.replace("-> u32: Handle", "-> u16: Handle"),
        ] {
            let error = compile(&invalid, "answer", ObjectFormat::Elf64).unwrap_err();
            assert!(matches!(error.kind, CompileErrorKind::TraitObligation(_)));
        }
    }

    #[test]
    fn trait_argument_lists_accept_empty_and_trailing_comma_forms() {
        let source = concat!(
            "trait Rule<T = u8> { type Output; } ",
            "impl Rule<> for u32 { type Output = u16; } ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
            "where u32: Rule::<u8, Output = u16,> { 42 }",
        );
        let ordinary = source.replace("Rule<>", "Rule").replace("u16,>", "u16>");
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            assert_eq!(
                compile(source, "answer", format).unwrap().bytes(),
                compile(&ordinary, "answer", format).unwrap().bytes(),
            );
        }

        let missing = source.replace("T = u8", "T");
        assert!(compile(&missing, "answer", ObjectFormat::Elf64).is_err());
        let repeated = source.replace("u16,>", "u16,,>");
        assert!(compile(&repeated, "answer", ObjectFormat::Elf64).is_err());
    }

    #[test]
    fn trait_paths_accept_the_explicit_generic_separator() {
        let source = concat!(
            "trait Rule<T> { type Output; } trait Child: Rule::<u8> {} ",
            "impl Rule::<u8> for u32 { type Output = u16; } impl Child for u32 {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
            "where u32: Child + Rule::<u8, Output = u16> { 42 }",
        );
        let ordinary = source.replace("::<", "<");
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            assert_eq!(
                compile(source, "answer", format).unwrap().bytes(),
                compile(&ordinary, "answer", format).unwrap().bytes(),
            );
        }
        let invalid = source.replace("Rule::<u8, Output = u16>", "Rule::u8");
        let error = compile(&invalid, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedTraitPath),
        );
        let span = error.span.unwrap();
        assert_eq!(&invalid[span.start..span.end], "::");
    }

    #[test]
    fn parenthesized_concrete_types_preserve_identity() {
        let source = concat!(
            "type Number = (u8); const VALUE: ((Number)) = 42; ",
            "trait Mark {} impl Mark for (u8) {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> ((i32)) ",
            "where (Number): Mark { VALUE as i32 }",
        );
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            compile(source, "answer", format).unwrap();
        }

        let tuple = source.replace("type Number = (u8)", "type Number = (u8,)");
        let error = compile(&tuple, "answer", ObjectFormat::Coff).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Semantic(SemanticErrorKind::UnsupportedConstantType)
        );
    }

    #[test]
    fn underscore_imports_validate_targets_without_binding_names() {
        let imports = concat!(
            "use self::Rule as _; use crate::Rule as _; ",
            "use core::{primitive::u8 as _, mem::size_of as _, marker::Sized as _}; ",
        );
        let body = concat!(
            "trait Rule {} impl Rule for u8 {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
            "where u8: Rule { 42 }",
        );
        let source = [imports, body].concat();
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            assert_eq!(
                compile(&source, "answer", format).unwrap().bytes(),
                compile(body, "answer", format).unwrap().bytes(),
            );
        }

        let missing = source.replace("self::Rule as _", "self::Missing as _");
        let error = compile(&missing, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Semantic(SemanticErrorKind::UnknownUseTarget)
        );
        let span = error.span.unwrap();
        assert_eq!(&missing[span.start..span.end], "Missing");
    }

    #[test]
    fn public_layout_imports_keep_separate_value_and_macro_bindings() {
        let source = concat!(
            "pub use self::query as inspect; ",
            "pub use core::mem::{size_of as query, offset_of as query}; ",
            "#[repr(C)] struct Pair { a: u8, b: u32 } ",
            "const VALUE: i32 = (inspect::<u8>() + inspect!(Pair, b) + 37) as i32; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE }",
        );
        let private = source.replace("pub use", "use");
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            assert_eq!(
                compile(source, "answer", format).unwrap().bytes(),
                compile(&private, "answer", format).unwrap().bytes(),
            );
        }

        for item in ["size_of", "offset_of"] {
            let private = [
                "use core::mem::",
                item,
                " as query; pub use self::query as inspect; ",
                "fn answer() -> i32 { 42 }",
            ]
            .concat();
            let error = compile(&private, "answer", ObjectFormat::Elf64).unwrap_err();
            assert_eq!(
                error.kind,
                CompileErrorKind::Parse(ParseErrorKind::UnsupportedPublicUseTarget),
            );
            let span = error.span.unwrap();
            assert_eq!(&private[span.start..span.end], "query");
        }
    }

    #[test]
    fn grouped_core_imports_resolve_supported_submodules() {
        let body = concat!(
            "trait Rule<T: Fixed> {} impl Rule<u8> for u16 {} ",
            "const VALUE: Byte = (size_of::<Byte>() + 41) as Byte; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { VALUE as i32 }",
        );
        let grouped = [
            "use core::{primitive::{u8 as Byte}, marker::Sized as Fixed, mem::size_of}; ",
            body,
        ]
        .concat();
        let separate = [
            "use core::primitive::u8 as Byte; use core::marker::Sized as Fixed; ",
            "use core::mem::size_of; ",
            body,
        ]
        .concat();
        let absolute = grouped.replace("use core", "struct core; use ::core");
        for format in [ObjectFormat::Elf64, ObjectFormat::Coff] {
            let expected = compile(&separate, "answer", format).unwrap();
            assert_eq!(
                compile(&grouped, "answer", format).unwrap().bytes(),
                expected.bytes(),
            );
            assert_eq!(
                compile(&absolute, "answer", format).unwrap().bytes(),
                expected.bytes(),
            );
        }

        let relative = grouped.replace("use core", "struct core; use core");
        let error = compile(&relative, "answer", ObjectFormat::Elf64).unwrap_err();
        let span = error.span.unwrap();
        assert_eq!(&relative[span.start..span.end], "core");
    }

    #[test]
    fn core_primitive_imports_bind_through_local_aliases() {
        let source = concat!(
            "use self::Byte as Number; use core::primitive::{u8 as Byte, u16}; ",
            "trait Mark {} impl Mark for Number {} ",
            "const VALUE: Number = 42; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
            "where u8: Mark { VALUE as i32 }",
        );
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            compile(source, "answer", format).unwrap();
        }

        let shadowed = source.replace("use self::Byte", "struct core; use self::Byte");
        let error = compile(&shadowed, "answer", ObjectFormat::Coff).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Semantic(SemanticErrorKind::ShadowedCorePrimitivePath)
        );
    }

    #[test]
    fn proves_projection_valued_exact_associated_types_before_codegen() {
        let source = concat!(
            "trait Parent { type Output; } trait Child { type Output; } ",
            "impl Parent for u32 { type Output = u8; } ",
            "impl Child for u32 { type Output = <u32 as Parent>::Output; } ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 ",
            "where <u32 as Child>::Output = u8 { 42 }"
        );
        compile(source, "answer", ObjectFormat::Coff).unwrap();

        let missing = source.replace("impl Parent for u32 { type Output = u8; } ", "");
        let error = compile(&missing, "answer", ObjectFormat::Coff).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnresolvedAssociatedTypeProjection,
                ..
            })
        ));
        assert_eq!(
            error.message(),
            "could not resolve the associated type projection"
        );
    }

    #[test]
    fn proves_generic_source_implementation_premises_before_codegen() {
        let source = concat!(
            "trait Parent<Input> {} trait Child<Input> { type Output; } ",
            "impl Parent<u32> for u32 {} ",
            "impl<T> Child<T> for T where T: Parent<T> { type Output = T; } ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 ",
            "where u32: Child<u32>, <u32 as Child<u32>>::Output = u32 { 42 }"
        );
        compile(source, "answer", ObjectFormat::Coff).unwrap();

        let missing = source.replace("impl Parent<u32> for u32 {} ", "");
        let error = compile(&missing, "answer", ObjectFormat::Coff).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::TraitObligation(SourceTraitObligationError {
                kind: crate::SourceTraitObligationErrorKind::Unsatisfied,
                ..
            })
        ));
    }

    #[test]
    fn proves_implementation_parameter_bounds_before_codegen() {
        let source = concat!(
            "trait Parent<T> {} trait Child<T> {} ",
            "impl<T> Parent<T> for T {} impl<T: Parent<T>> Child<T> for T {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 ",
            "where u32: Child<u32> { 42 }"
        );
        compile(source, "answer", ObjectFormat::Coff).unwrap();

        let missing = source.replace("impl<T> Parent<T> for T {} ", "");
        let error = compile(&missing, "answer", ObjectFormat::Coff).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::TraitObligation(SourceTraitObligationError {
                kind: crate::SourceTraitObligationErrorKind::Unsatisfied,
                ..
            })
        ));
    }

    #[test]
    fn proves_associated_bindings_on_parameter_bounds_before_codegen() {
        let source = concat!(
            "trait Iterator<Input> { type Item; } trait Child<T> {} ",
            "impl<T> Iterator<u8> for T { type Item = T; } ",
            "impl<T: Iterator<u8, Item = T>> Child<T> for T {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 ",
            "where u32: Child<u32> { 42 }"
        );
        compile(source, "answer", ObjectFormat::Coff).unwrap();

        let mismatch = source.replace("type Item = T", "type Item = u8");
        let error = compile(&mismatch, "answer", ObjectFormat::Coff).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::TraitObligation(SourceTraitObligationError {
                kind: crate::SourceTraitObligationErrorKind::Unsatisfied,
                ..
            })
        ));
    }

    #[test]
    fn proves_associated_bindings_in_explicit_where_clauses_before_codegen() {
        let source = concat!(
            "trait Parent<Input> { type Output; } trait Child<T> {} ",
            "impl<T> Parent<u8> for T { type Output = T; } ",
            "impl<T> Child<T> for T where T: Parent<u8, Output = T> {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 ",
            "where u32: Child<u32> { 42 }"
        );
        compile(source, "answer", ObjectFormat::Coff).unwrap();
    }

    #[test]
    fn proves_trait_declaration_where_requirements_before_codegen() {
        let source = concat!(
            "trait Parent<T> {} trait Child<T> where T: Parent<T> {} ",
            "impl<T> Parent<T> for T {} impl<T> Child<T> for T {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 ",
            "where u32: Child<u32> { 42 }"
        );
        compile(source, "answer", ObjectFormat::Coff).unwrap();

        let missing = source.replace("impl<T> Parent<T> for T {} ", "");
        let error = compile(&missing, "answer", ObjectFormat::Coff).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnsatisfiedDeclarationRequirements,
                ..
            })
        ));
    }

    #[test]
    fn proves_trait_declaration_projection_requirements_before_codegen() {
        let source = concat!(
            "trait Parent<T> { type Output; } ",
            "trait Child<T> where <T as Parent<T>>::Output = T {} ",
            "impl<T> Parent<T> for T { type Output = T; } impl<T> Child<T> for T {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 ",
            "where u32: Child<u32> { 42 }"
        );
        compile(source, "answer", ObjectFormat::Coff).unwrap();

        let mismatch = source.replace("type Output = T", "type Output = u8");
        let error = compile(&mismatch, "answer", ObjectFormat::Coff).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnsatisfiedDeclarationRequirements,
                ..
            })
        ));
    }

    #[test]
    fn resolves_forward_declaration_projection_identities_before_codegen() {
        let source = concat!(
            "trait Child<T> where <T as Parent<T>>::Output = T {} ",
            "trait Parent<T> { type Output; } ",
            "impl<T> Parent<T> for T { type Output = T; } impl<T> Child<T> for T {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 ",
            "where u32: Child<u32> { 42 }"
        );
        compile(source, "answer", ObjectFormat::Coff).unwrap();
    }

    #[test]
    fn applies_associated_type_defaults_before_codegen() {
        let source = concat!(
            "trait Value<T> { type Output = T; } impl<T> Value<T> for T {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 ",
            "where <u32 as Value<u32>>::Output = u32 { 42 }"
        );
        compile(source, "answer", ObjectFormat::Coff).unwrap();

        let mismatch = source.replace("::Output = u32", "::Output = u8");
        let error = compile(&mismatch, "answer", ObjectFormat::Coff).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::TraitObligation(SourceTraitObligationError {
                kind: crate::SourceTraitObligationErrorKind::ProjectionMismatch,
                ..
            })
        ));
    }

    #[test]
    fn normalizes_projection_valued_associated_defaults_before_codegen() {
        let source = concat!(
            "trait Child<T> { type Output = <T as Parent<T>>::Output; } ",
            "trait Parent<T> { type Output; } ",
            "impl<T> Parent<T> for T { type Output = T; } impl<T> Child<T> for T {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 ",
            "where <u32 as Child<u32>>::Output = u32 { 42 }"
        );
        compile(source, "answer", ObjectFormat::Coff).unwrap();

        let missing = source.replace("impl<T> Parent<T> for T { type Output = T; } ", "");
        let error = compile(&missing, "answer", ObjectFormat::Coff).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::TraitObligation(SourceTraitObligationError {
                kind: crate::SourceTraitObligationErrorKind::Unsatisfied,
                ..
            })
        ));
    }

    #[test]
    fn proves_trait_declaration_parameter_bounds_before_codegen() {
        let source = concat!(
            "trait Parent<T> {} trait Child<T: Parent<T>> {} ",
            "impl<T> Parent<T> for T {} impl<T> Child<T> for T {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 ",
            "where u32: Child<u32> { 42 }"
        );
        compile(source, "answer", ObjectFormat::Coff).unwrap();

        let missing = source.replace("impl<T> Parent<T> for T {} ", "");
        let error = compile(&missing, "answer", ObjectFormat::Coff).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnsatisfiedDeclarationRequirements,
                ..
            })
        ));
    }

    #[test]
    fn proves_inherited_source_supertraits_before_codegen() {
        let source = concat!(
            "trait Parent {} trait Child<Input>: Parent {} ",
            "impl Parent for u32 {} impl<T: Parent> Child<T> for T {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 ",
            "where u32: Child<u32> { 42 }"
        );
        compile(source, "answer", ObjectFormat::Coff).unwrap();

        let missing = source.replace("impl Parent for u32 {} ", "");
        let error = compile(&missing, "answer", ObjectFormat::Coff).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::TraitObligation(SourceTraitObligationError {
                kind: crate::SourceTraitObligationErrorKind::Unsatisfied,
                ..
            })
        ));
    }

    #[test]
    fn proves_parameterized_source_supertraits_before_codegen() {
        let source = concat!(
            "trait Parent<T> {} trait Child<T>: Parent<T> {} ",
            "impl<T> Parent<T> for T {} impl<T> Child<T> for T {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 ",
            "where u32: Child<u32> { 42 }"
        );
        compile(source, "answer", ObjectFormat::Coff).unwrap();

        let missing = source.replace("impl<T> Parent<T> for T {} ", "");
        let error = compile(&missing, "answer", ObjectFormat::Coff).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnsatisfiedDeclarationRequirements,
                ..
            })
        ));
    }

    #[test]
    fn proves_concrete_source_supertrait_arguments_before_codegen() {
        let source = concat!(
            "trait Parent<T> {} trait Child<T>: Parent<u8> {} ",
            "impl Parent<u8> for u32 {} impl<T> Child<T> for u32 {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 ",
            "where u32: Child<u16> { 42 }"
        );
        compile(source, "answer", ObjectFormat::Coff).unwrap();

        let missing = source.replace("impl Parent<u8> for u32 {} ", "");
        let error = compile(&missing, "answer", ObjectFormat::Coff).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnsatisfiedDeclarationRequirements,
                ..
            })
        ));
        let span = error.span.unwrap();
        assert_eq!(&missing[span.start..span.end], "Child");
    }

    #[test]
    fn proves_self_source_supertrait_arguments_before_codegen() {
        let source = concat!(
            "trait Parent<T: ?Sized> {} trait Child: Parent<Self> {} ",
            "impl<T> Parent<T> for T {} impl Child for u32 {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 { 42 }"
        );
        compile(source, "answer", ObjectFormat::Coff).unwrap();

        let missing = source.replace("impl<T> Parent<T> for T {} ", "");
        let error = compile(&missing, "answer", ObjectFormat::Coff).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::MissingSupertraitImplementation,
                ..
            })
        ));
    }

    #[test]
    fn proves_distinct_source_supertrait_instantiations_before_codegen() {
        let source = concat!(
            "trait Parent<T> {} trait Child: Parent<u8> + Parent<u16> {} ",
            "impl Parent<u8> for u32 {} impl Parent<u16> for u32 {} impl Child for u32 {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 { 42 }"
        );
        compile(source, "answer", ObjectFormat::Coff).unwrap();

        let missing = source.replace("impl Parent<u16> for u32 {} ", "");
        let error = compile(&missing, "answer", ObjectFormat::Coff).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::MissingSupertraitImplementation,
                ..
            })
        ));
    }

    #[test]
    fn proves_associated_bindings_on_supertraits_before_codegen() {
        let source = concat!(
            "trait Parent<Input> { type Output; } ",
            "trait Child: Parent<u8, Output = u16> {} ",
            "impl Parent<u8> for u32 { type Output = u16; } impl Child for u32 {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 ",
            "where u32: Child { 42 }"
        );
        compile(source, "answer", ObjectFormat::Coff).unwrap();

        let mismatch = source.replace("{ type Output = u16; }", "{ type Output = u8; }");
        let error = compile(&mismatch, "answer", ObjectFormat::Coff).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::UnsatisfiedDeclarationRequirements,
                ..
            })
        ));
    }

    #[test]
    fn proves_generic_source_projection_premises_before_codegen() {
        let source = concat!(
            "trait Parent<Input> { type Output; } trait Child<Input> {} ",
            "impl Parent<u32> for u32 { type Output = u8; } ",
            "impl<T> Child<T> for T where <T as Parent<T>>::Output = u8 {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 ",
            "where u32: Child<u32> { 42 }"
        );
        compile(source, "answer", ObjectFormat::Coff).unwrap();

        let mismatch = source.replace("::Output = u8 {}", "::Output = u16 {}");
        let error = compile(&mismatch, "answer", ObjectFormat::Coff).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::TraitObligation(SourceTraitObligationError {
                kind: crate::SourceTraitObligationErrorKind::Unsatisfied,
                ..
            })
        ));
    }

    #[test]
    fn proves_premise_bearing_exact_implementations_before_codegen() {
        let source = concat!(
            "trait Parent<Input> {} trait Child<Input> { type Output; } ",
            "impl Parent<u32> for u32 {} ",
            "impl Child<u32> for u32 where u32: Parent<u32> { type Output = u8; } ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 ",
            "where u32: Child<u32>, <u32 as Child<u32>>::Output = u8 { 42 }"
        );
        compile(source, "answer", ObjectFormat::Coff).unwrap();

        let missing = source.replace("impl Parent<u32> for u32 {} ", "");
        let error = compile(&missing, "answer", ObjectFormat::Coff).unwrap_err();
        assert!(matches!(
            error.kind,
            CompileErrorKind::TraitImplementation(SourceTraitImplementationError {
                kind: crate::SourceTraitImplementationErrorKind::ConcreteWherePredicate(
                    crate::SourceTraitObligationErrorKind::Unsatisfied
                ),
                ..
            })
        ));
        assert_eq!(
            error.message(),
            "could not prove a concrete where predicate on this implementation"
        );
    }

    #[test]
    fn reports_each_pipeline_boundary() {
        let parse = compile("fn broken(", "broken", ObjectFormat::Elf64).unwrap_err();
        assert!(matches!(parse.kind, CompileErrorKind::Parse(_)));

        let semantic = compile(
            "const VALUE: f32 = 1; #[unsafe(no_mangle)] pub extern \"C\" fn value() -> u64 { 1 }",
            "value",
            ObjectFormat::Elf64,
        )
        .unwrap_err();
        assert!(matches!(semantic.kind, CompileErrorKind::Semantic(_)));

        let missing = compile(
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 { 42 }",
            "other",
            ObjectFormat::Elf64,
        )
        .unwrap_err();
        assert_eq!(missing.kind, CompileErrorKind::FunctionNotFound);

        let codegen = compile(
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer(value: f64) -> f64 { value + 1 }",
            "answer",
            ObjectFormat::Elf64,
        )
        .unwrap_err();
        assert!(matches!(codegen.kind, CompileErrorKind::Codegen(_)));
    }

    #[test]
    fn selects_the_object_formats_native_calling_convention() {
        let source =
            "#[unsafe(no_mangle)] pub extern \"C\" fn identity(value: u64) -> u64 { value }";
        let elf = compile(source, "identity", ObjectFormat::Elf64).unwrap();
        assert_eq!(
            &elf.bytes()[64..75],
            &[0x57, 0x48, 0x8b, 0x44, 0x24, 0, 0x48, 0x83, 0xc4, 8, 0xc3]
        );
        let coff = compile(source, "identity", ObjectFormat::Coff).unwrap();
        assert_eq!(
            &coff.bytes()[60..71],
            &[0x51, 0x48, 0x8b, 0x44, 0x24, 0, 0x48, 0x83, 0xc4, 8, 0xc3]
        );
    }

    #[test]
    fn hosted_imports_use_independent_bounded_storage() {
        extern crate std;

        use core::fmt::Write;
        use std::string::String;

        let mut source = String::from("const BASE: i32 = 42; use self::{");
        for index in 0..crate::parser::MAX_HOSTED_IMPORTS {
            write!(&mut source, "BASE as binding_{index},").unwrap();
        }
        write!(
            &mut source,
            "}}; #[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 {{ binding_{} }}",
            crate::parser::MAX_HOSTED_IMPORTS - 1
        )
        .unwrap();

        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let (hosted, symbol) =
                compile_hosted_source_function_with_symbol::<1024, 256, 2, 4, 4, 32>(
                    &source,
                    "probe",
                    format,
                    TargetLayout::X86_64,
                    CodegenOptions::CHECKED,
                )
                .unwrap();
            let direct = compile(
                concat!(
                    "const BASE: i32 = 42; use self::BASE as binding_95; ",
                    "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { binding_95 }",
                ),
                "probe",
                format,
            )
            .unwrap();
            assert_eq!(symbol, "probe");
            assert_eq!(hosted.bytes(), direct.bytes());
        }

        let excess = "use self::BASE as excess;";
        source.push_str(excess);
        let error = compile_hosted_source_function_with_symbol::<1024, 256, 2, 4, 4, 32>(
            &source,
            "probe",
            ObjectFormat::Coff,
            TargetLayout::X86_64,
            CodegenOptions::CHECKED,
        )
        .unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::TooManyImports)
        );
        let span = error.span.unwrap();
        assert_eq!(&source[span.start..span.end], "BASE");

        source.truncate(source.len() - excess.len());
        source.push_str("const EXTRA: i32 = 0;");
        let error = compile_hosted_source_function_with_symbol::<1024, 256, 2, 4, 4, 32>(
            &source,
            "probe",
            ObjectFormat::Coff,
            TargetLayout::X86_64,
            CodegenOptions::CHECKED,
        )
        .unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::TooManyDeclarations)
        );
    }

    #[test]
    fn hosted_imports_preserve_resolution_and_collisions() {
        let source = concat!(
            "use self::{BASE as second, second as first}; ",
            "const BASE: i32 = 42; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { first }",
        );
        let valid = compile_hosted_source_function_with_symbol::<1024, 256, 2, 4, 4, 32>(
            source,
            "probe",
            ObjectFormat::Coff,
            TargetLayout::X86_64,
            CodegenOptions::CHECKED,
        );
        assert!(valid.is_ok());

        let collision = concat!(
            "use self::BASE as probe; const BASE: i32 = 42; ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { BASE }",
        );
        let error = compile_hosted_source_function_with_symbol::<1024, 256, 2, 4, 4, 32>(
            collision,
            "probe",
            ObjectFormat::Coff,
            TargetLayout::X86_64,
            CodegenOptions::CHECKED,
        )
        .unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Semantic(crate::SemanticErrorKind::DuplicateDefinition)
        );
    }

    #[test]
    fn module_item_limit_reports_the_first_excess_import() {
        const SOURCE: &str = concat!(
            "use self::{first as one, second as two}; ",
            "fn first() {} fn second() {} ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { 42 }",
        );
        compile(SOURCE, "probe", ObjectFormat::Coff).unwrap();
        let error = compile_source_function::<1024, 256, 1, 4, 4, 32>(
            SOURCE,
            "probe",
            ObjectFormat::Coff,
            TargetLayout::X86_64,
        )
        .unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Parse(ParseErrorKind::TooManyItems)
        );
        let span = error.span.unwrap();
        assert_eq!(&SOURCE[span.start..span.end], "second");
        assert_eq!(
            error.message(),
            "this source exceeds the experimental compiler's module item and import limit. Use the pinned Rust compiler for this source"
        );
    }

    #[test]
    fn diagnostics_include_bounded_source_locations() {
        let source = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 { 1 + }";
        let error = compile(source, "answer", ObjectFormat::Elf64).unwrap_err();
        let span = error.span.unwrap();
        assert!(span.start <= span.end);
        assert!(span.end <= source.len());
        assert_eq!(error.message(), "machine-code generation failed");
    }

    #[test]
    fn inlines_earlier_scalar_rust_functions_without_relocations() {
        let source = "fn add(value: u16, offset: u16) -> u16 { let mut total: u16 = value; total += offset; total } fn twice(value: u16) -> u64 { let doubled: u16 = add(value, value); doubled as u64 } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u8) -> u64 { twice(add(value as u16, 5)) }";
        let elf = compile(source, "answer", ObjectFormat::Elf64).unwrap();
        assert_eq!(&elf.bytes()[..4], b"\x7fELF");
        let coff = compile(source, "answer", ObjectFormat::Coff).unwrap();
        assert_eq!(&coff.bytes()[..2], &0x8664u16.to_le_bytes());

        let forward = "#[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u64) -> u64 { later(value) } fn later(value: u64) -> u64 { value + 1 }";
        assert!(compile(forward, "answer", ObjectFormat::Elf64).is_ok());

        let recursive = "fn recurse(value: u64) -> u64 { recurse(value) } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u64) -> u64 { recurse(value) }";
        let error = compile(recursive, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::RuntimeExpressionUnsupported)
        );

        let mutual_recursion = "fn first(value: u64) -> u64 { second(value) } fn second(value: u64) -> u64 { first(value) } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u64) -> u64 { first(value) }";
        let error = compile(mutual_recursion, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::RuntimeExpressionUnsupported)
        );

        let character = "#[unsafe(no_mangle)] pub extern \"C\" fn answer(value: char, choose: bool) -> char { select(value, choose) } fn select(value: char, choose: bool) -> char { if choose { identity(value) } else { identity('🦀') } } fn identity(value: char) -> char { value }";
        assert!(compile(character, "answer", ObjectFormat::Coff).is_ok());

        let wrong_character = "fn identity(value: char) -> char { value } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u64) -> char { identity(value) }";
        let error = compile(wrong_character, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::RuntimeTypeMismatch)
        );

        let unit = "#[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u64) -> u64 { forward(value); consume(()); 7 } fn forward(value: u64) { check(value); } fn check(value: u64) { if value == 0 { return; } value; } fn consume(unit: ()) { unit; }";
        assert!(compile(unit, "answer", ObjectFormat::Elf64).is_ok());

        let wrong_unit = "fn check(value: u64) { value; } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u64) -> u64 { check(value) + 1 }";
        let error = compile(wrong_unit, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::RuntimeTypeMismatch)
        );

        let raw_pointer = "#[unsafe(no_mangle)] pub extern \"C\" fn answer(input: *mut u16, fallback: usize, choose: bool) -> usize { let selected: *const u16 = select(input, fallback as *const u16, choose); selected.addr() } fn select(primary: *mut u16, fallback: *const u16, choose: bool) -> *const u16 { if choose { identity(primary) } else { identity(fallback) } } fn identity(value: *const u16) -> *const u16 { value }";
        assert!(compile(raw_pointer, "answer", ObjectFormat::Coff).is_ok());

        let wrong_pointee = "fn identity(value: *const u32) -> *const u32 { value } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: *const u16) -> *const u32 { identity(value) }";
        let error = compile(wrong_pointee, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::RuntimeTypeMismatch)
        );

        let wrong_mutability = "fn identity(value: *mut u16) -> *mut u16 { value } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: *const u16) -> *mut u16 { identity(value) }";
        let error = compile(wrong_mutability, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::RuntimeTypeMismatch)
        );

        let reference = "#[unsafe(no_mangle)] pub extern \"C\" fn answer(value: &mut u16, delta: u16, mutate: bool) -> u16 { if mutate { *update(value, delta) } else { read(value) } } fn update(value: &mut u16, delta: u16) -> &mut u16 { *value += delta; identity_mut(value) } fn identity_mut(value: &mut u16) -> &mut u16 { value } fn read(value: &u16) -> u16 { *identity(value) } fn identity(value: &u16) -> &u16 { value }";
        assert!(compile(reference, "answer", ObjectFormat::Elf64).is_ok());

        let boolean_reference = "#[unsafe(no_mangle)] pub extern \"C\" fn answer(value: &mut bool) -> bool { *flip(value) } fn flip(value: &mut bool) -> &mut bool { *value = !*value; value }";
        assert!(compile(boolean_reference, "answer", ObjectFormat::Coff).is_ok());

        let character_reference = "#[unsafe(no_mangle)] pub extern \"C\" fn answer(value: &char) -> char { *identity(value) } fn identity(value: &char) -> &char { value }";
        assert!(compile(character_reference, "answer", ObjectFormat::Elf64).is_ok());

        let wrong_reference_target = "fn identity(value: &u32) -> &u32 { value } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: &u16) -> u32 { *identity(value) }";
        let error = compile(wrong_reference_target, "answer", ObjectFormat::Coff).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::RuntimeTypeMismatch)
        );

        let wrong_reference_mutability = "fn identity(value: &mut u16) -> &mut u16 { value } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: &u16) -> u16 { *identity(value) }";
        let error = compile(wrong_reference_mutability, "answer", ObjectFormat::Coff).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::RuntimeTypeMismatch)
        );

        let array_reference = "#[unsafe(no_mangle)] pub extern \"C\" fn answer(values: &mut [u16; 4], index: usize, delta: u16, mutate: bool) -> u16 { if mutate { update(values, index, delta)[index] } else { read(values, index) } } fn update(values: &mut [u16; 4], index: usize, delta: u16) -> &mut [u16; 4] { values[index] += delta; values } fn read(values: &[u16; 4], index: usize) -> u16 { identity(values)[index] } fn identity(values: &[u16; 4]) -> &[u16; 4] { values }";
        assert!(compile(array_reference, "answer", ObjectFormat::Coff).is_ok());

        let wrong_array_count = "fn identity(values: &[u16; 3]) -> &[u16; 3] { values } #[unsafe(no_mangle)] pub extern \"C\" fn answer(values: &[u16; 4]) -> u16 { identity(values)[0] }";
        let error = compile(wrong_array_count, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::RuntimeTypeMismatch)
        );

        let wrong_array_element = "fn identity(values: &[bool; 4]) -> &[bool; 4] { values } #[unsafe(no_mangle)] pub extern \"C\" fn answer(values: &[u16; 4]) -> bool { identity(values)[0] }";
        let error = compile(wrong_array_element, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::RuntimeTypeMismatch)
        );

        let wrong_array_mutability = "fn identity(values: &mut [u16; 4]) -> &mut [u16; 4] { values } #[unsafe(no_mangle)] pub extern \"C\" fn answer(values: &[u16; 4]) -> u16 { identity(values)[0] }";
        let error = compile(wrong_array_mutability, "answer", ObjectFormat::Coff).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::RuntimeTypeMismatch)
        );

        let slice_parameter = "fn sum(values: &[u16], index: usize) -> usize { values.len() + values[index] as usize } #[unsafe(no_mangle)] pub extern \"C\" fn answer(values: &[u16], index: usize) -> usize { sum(values, index) }";
        assert!(compile(slice_parameter, "answer", ObjectFormat::Elf64).is_ok());

        let mutable_slice_parameter = "fn bump(values: &mut [u16], index: usize) -> u16 { values[index] += 1; values[index] } #[unsafe(no_mangle)] pub extern \"C\" fn answer(values: &mut [u16], index: usize) -> u16 { bump(values, index) }";
        assert!(compile(mutable_slice_parameter, "answer", ObjectFormat::Coff).is_ok());

        let string_parameter = "fn measure(text: &str) -> usize { text.len() } #[unsafe(no_mangle)] pub extern \"C\" fn answer(text: &str) -> usize { measure(text) }";
        assert!(compile(string_parameter, "answer", ObjectFormat::Elf64).is_ok());

        let slice_return = "fn choose(values: &[u16], early: bool) -> &[u16] { if early { return values; } values } #[unsafe(no_mangle)] pub extern \"C\" fn answer(values: &[u16], early: bool) -> usize { let returned: &[u16] = choose(values, early); returned.len() + returned[0] as usize }";
        assert!(compile(slice_return, "answer", ObjectFormat::Coff).is_ok());

        let mutable_slice_return = "fn identity(values: &mut [u16]) -> &mut [u16] { values } #[unsafe(no_mangle)] pub extern \"C\" fn answer(values: &mut [u16]) -> usize { let returned: &mut [u16] = identity(values); returned[0] += 1; returned.len() + returned[0] as usize }";
        assert!(compile(mutable_slice_return, "answer", ObjectFormat::Elf64).is_ok());

        let string_return = "fn identity(text: &str) -> &str { text } #[unsafe(no_mangle)] pub extern \"C\" fn answer(text: &str) -> usize { let returned: &str = identity(text); returned.len() }";
        assert!(compile(string_return, "answer", ObjectFormat::Coff).is_ok());

        let wrong_slice_element = "fn first(values: &[u32]) -> u32 { values[0] } #[unsafe(no_mangle)] pub extern \"C\" fn answer(values: &[u16]) -> u32 { first(values) }";
        let error = compile(wrong_slice_element, "answer", ObjectFormat::Coff).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::RuntimeTypeMismatch)
        );

        let wrong_slice_mutability = "fn first(values: &mut [u16]) -> u16 { values[0] } #[unsafe(no_mangle)] pub extern \"C\" fn answer(values: &[u16]) -> u16 { first(values) }";
        let error = compile(wrong_slice_mutability, "answer", ObjectFormat::Coff).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::RuntimeTypeMismatch)
        );

        let wrong_fat_kind = "fn measure(text: &str) -> usize { text.len() } #[unsafe(no_mangle)] pub extern \"C\" fn answer(values: &[u8]) -> usize { measure(values) }";
        let error = compile(wrong_fat_kind, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::RuntimeTypeMismatch)
        );

        let value_loop = "fn choose(value: u16, alternate: u16, first: bool) -> u16 { let offset: u16 = 1; loop { if first { break value + offset; } break alternate + offset; } } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u16, alternate: u16, first: bool) -> u16 { choose(value, alternate, first) }";
        assert!(compile(value_loop, "answer", ObjectFormat::Coff).is_ok());

        let unit_value_loop = "fn finish() { loop { break; } } #[unsafe(no_mangle)] pub extern \"C\" fn answer() { finish() }";
        assert!(compile(unit_value_loop, "answer", ObjectFormat::Elf64).is_ok());

        let reference_value_loop = "fn choose(value: &mut u16, first: bool) -> &mut u16 { loop { if first { break value; } break value; } } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: &mut u16, first: bool) -> u16 { let returned: &mut u16 = choose(value, first); *returned += 1; *value }";
        let result = compile(reference_value_loop, "answer", ObjectFormat::Coff);
        assert!(result.is_ok(), "{result:?}");

        let slice_value_loop = "fn choose(values: &[u16], first: bool) -> &[u16] { loop { if first { break values; } break values; } } #[unsafe(no_mangle)] pub extern \"C\" fn answer(values: &[u16], first: bool) -> usize { let returned: &[u16] = choose(values, first); returned.len() }";
        let result = compile(slice_value_loop, "answer", ObjectFormat::Elf64);
        assert!(result.is_ok(), "{result:?}");

        let wrong_value_loop_type = "fn choose(value: u16, flag: bool) -> u16 { loop { if flag { break value; } break false; } } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u16, flag: bool) -> u16 { choose(value, flag) }";
        let error = compile(wrong_value_loop_type, "answer", ObjectFormat::Coff).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::RuntimeTypeMismatch)
        );

        let array_value_parameter = "fn sum(values: [u16; 3]) -> u16 { values[0] + values[1] + values[2] } #[unsafe(no_mangle)] pub extern \"C\" fn answer(first: u16, second: u16, third: u16) -> u16 { sum([first, second, third]) }";
        let result = compile_wide(array_value_parameter, "answer", ObjectFormat::Coff);
        assert!(result.is_ok(), "{result:?}");

        let array_value_return = "fn choose(values: [u16; 3], early: bool) -> [u16; 3] { let copy: [u16; 3] = values; if early { return copy; } copy } #[unsafe(no_mangle)] pub extern \"C\" fn answer(first: u16, second: u16, third: u16, early: bool) -> u16 { let returned: [u16; 3] = choose([first, second, third], early); returned[0] + returned[1] + returned[2] }";
        let result = compile_wide(array_value_return, "answer", ObjectFormat::Elf64);
        assert!(result.is_ok(), "{result:?}");

        let direct_array_value_index = "fn identity(values: [char; 2]) -> [char; 2] { values } #[unsafe(no_mangle)] pub extern \"C\" fn answer(first: char, second: char) -> char { identity([first, second])[1] }";
        let result = compile_wide(direct_array_value_index, "answer", ObjectFormat::Coff);
        assert!(result.is_ok(), "{result:?}");

        let wrong_array_value_count = "fn identity(values: [u16; 3]) -> [u16; 3] { values } #[unsafe(no_mangle)] pub extern \"C\" fn answer(values: [u16; 2]) -> u16 { identity(values)[0] }";
        let error =
            compile_wide(wrong_array_value_count, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::RuntimeTypeMismatch)
        );

        let wrong_array_value_element = "fn identity(values: [bool; 2]) -> [bool; 2] { values } #[unsafe(no_mangle)] pub extern \"C\" fn answer(values: [u16; 2]) -> bool { identity(values)[0] }";
        let error =
            compile_wide(wrong_array_value_element, "answer", ObjectFormat::Coff).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::RuntimeTypeMismatch)
        );

        let diverging_helper = "fn diverge(seed: u64) -> ! { let mut value: u64 = seed; loop { value += 1; } } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u64, diverges: bool) -> u64 { if diverges { diverge(value); } value + 1 }";
        let result = compile(diverging_helper, "answer", ObjectFormat::Coff);
        assert!(result.is_ok(), "{result:?}");

        let diverging_value = "fn diverge() -> ! { loop {} } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u64, diverges: bool) -> u64 { let selected: u64 = if diverges { diverge() } else { value }; selected }";
        let result = compile(diverging_value, "answer", ObjectFormat::Elf64);
        assert!(result.is_ok(), "{result:?}");

        let invalid_never_tail = "fn bad(value: u64) -> ! { 1 } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u64) -> u64 { bad(value) }";
        let error = compile(invalid_never_tail, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::RuntimeTypeMismatch)
        );

        let tuple_helpers = "fn identity(value: (u16, bool, char)) -> (u16, bool, char) { value } fn choose(value: (u16, bool, char), alternate: (u16, bool, char), first: bool) -> (u16, bool, char) { let copy: (u16, bool, char) = identity(value); if first { return copy; } identity(alternate) } #[unsafe(no_mangle)] pub extern \"C\" fn answer(first: u16, second: u16, flag: bool, choose_first: bool) -> u64 { let selected: (u16, bool, char) = choose((first, flag, 'x'), (second, !flag, 'y'), choose_first); selected.0 as u64 + if selected.1 { 100 } else { 0 } + if selected.2 == 'x' { 10 } else { 20 } }";
        let result = compile_wide(tuple_helpers, "answer", ObjectFormat::Coff);
        assert!(result.is_ok(), "{result:?}");

        let tuple_assignment = "#[unsafe(no_mangle)] pub extern \"C\" fn answer(first: u16, second: u16, flag: bool) -> u64 { let mut selected: (u16, bool) = (first, flag); selected = (second, !flag); selected.0 as u64 + if selected.1 { 100 } else { 0 } }";
        let result = compile_wide(tuple_assignment, "answer", ObjectFormat::Elf64);
        assert!(result.is_ok(), "{result:?}");

        let singleton_and_unit = "fn identity(value: (u64,)) -> (u64,) { value } fn carry(value: ((), bool)) -> ((), bool) { value } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u64, flag: bool) -> u64 { let unit: ((), bool) = carry(((), flag)); identity((value,)).0 + if unit.1 { 1 } else { 0 } }";
        let result = compile_wide(singleton_and_unit, "answer", ObjectFormat::Coff);
        assert!(result.is_ok(), "{result:?}");

        let four_element_tuple = "#[unsafe(no_mangle)] pub extern \"C\" fn answer(first: u8, second: u16, flag: bool) -> u64 { let values: (u8, u16, bool, char) = (first, second, flag, 'z'); values.0 as u64 + values.1 as u64 + if values.2 { 1 } else { 0 } + if values.3 == 'z' { 2 } else { 0 } }";
        let result = compile_wide(four_element_tuple, "answer", ObjectFormat::Elf64);
        assert!(result.is_ok(), "{result:?}");

        let wrong_tuple_count = "fn identity(value: (u16, bool, char)) -> (u16, bool, char) { value } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u16, flag: bool) -> u16 { identity((value, flag)).0 }";
        let error = compile_wide(wrong_tuple_count, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::RuntimeTypeMismatch)
        );

        let wrong_tuple_element = "fn identity(value: (u16, bool, char)) -> (u16, bool, char) { value } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u16) -> u16 { identity((value, value, 'x')).0 }";
        let error = compile_wide(wrong_tuple_element, "answer", ObjectFormat::Coff).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::RuntimeTypeMismatch)
        );

        let tuple_field_out_of_range = "#[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u16, flag: bool) -> u16 { let pair: (u16, bool) = (value, flag); pair.2 }";
        let error =
            compile_wide(tuple_field_out_of_range, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::ValueOutOfRange)
        );

        let too_many_tuple_elements = "#[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u16) -> u16 { (value, false, 'x', (), value).0 }";
        let error =
            compile_wide(too_many_tuple_elements, "answer", ObjectFormat::Coff).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::Expression(
                crate::ExpressionErrorKind::TooManyTupleElements
            ))
        );

        let public_tuple_parameter = "#[unsafe(no_mangle)] pub extern \"C\" fn answer(value: (u16, bool)) -> u16 { value.0 }";
        let error = compile_wide(public_tuple_parameter, "answer", ObjectFormat::Coff).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::UnsupportedParameterType)
        );

        let public_tuple_return = "#[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u16) -> (u16, bool) { (value, true) }";
        let error = compile_wide(public_tuple_return, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::UnsupportedReturnType)
        );

        let tuple_conditional = "fn choose(value: (u16, bool), alternate: (u16, bool), first: bool) -> (u16, bool) { if first { value } else { alternate } } #[unsafe(no_mangle)] pub extern \"C\" fn answer(first: u16, second: u16, flag: bool, choose_first: bool) -> u64 { let selected: (u16, bool) = choose((first, flag), (second, !flag), choose_first); selected.0 as u64 + if selected.1 { 100 } else { 0 } }";
        let result = compile_wide(tuple_conditional, "answer", ObjectFormat::Coff);
        assert!(result.is_ok(), "{result:?}");

        let tuple_value_loop = "fn choose(value: (u16, bool), alternate: (u16, bool), first: bool) -> (u16, bool) { loop { if first { break value; } break alternate; } } #[unsafe(no_mangle)] pub extern \"C\" fn answer(first: u16, second: u16, flag: bool, choose_first: bool) -> u64 { let selected: (u16, bool) = choose((first, flag), (second, !flag), choose_first); selected.0 as u64 + if selected.1 { 100 } else { 0 } }";
        let result = compile_wide(tuple_value_loop, "answer", ObjectFormat::Elf64);
        assert!(result.is_ok(), "{result:?}");

        let tuple_sequence = "fn bump(value: &mut u16) { *value += 1; } fn choose(value: (u16, bool), count: &mut u16) -> (u16, bool) { bump(count); value } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u16, flag: bool) -> u64 { let mut count: u16 = 0; let selected: (u16, bool) = choose({ bump(&mut count); (value, flag) }, &mut count); selected.0 as u64 + count as u64 + if selected.1 { 100 } else { 0 } }";
        let result = compile_wide(tuple_sequence, "answer", ObjectFormat::Coff);
        assert!(result.is_ok(), "{result:?}");

        let tuple_field_assignment = "#[unsafe(no_mangle)] pub extern \"C\" fn answer(first: u16, second: u16, flag: bool) -> u64 { let mut selected: (u16, bool, char) = (first, flag, 'x'); selected.0 += second; selected.1 ^= true; selected.2 = 'z'; selected.0 as u64 + if selected.1 { 100 } else { 0 } + if selected.2 == 'z' { 1 } else { 0 } }";
        let result = compile_wide(tuple_field_assignment, "answer", ObjectFormat::Elf64);
        assert!(result.is_ok(), "{result:?}");

        let immutable_tuple_field = "#[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u16) -> u16 { let selected: (u16, bool) = (value, false); selected.0 = 1; selected.0 }";
        let error = compile_wide(immutable_tuple_field, "answer", ObjectFormat::Coff).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::ImmutableAssignment)
        );

        let tuple_assignment_out_of_range = "#[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u16) -> u16 { let mut selected: (u16, bool) = (value, false); selected.2 = true; selected.0 }";
        let error =
            compile_wide(tuple_assignment_out_of_range, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::ValueOutOfRange)
        );

        let capture = "fn bad(value: u64) -> u64 { hidden + value } #[unsafe(no_mangle)] pub extern \"C\" fn answer(hidden: u64) -> u64 { bad(1) }";
        let error = compile(capture, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::UnknownRuntimeName)
        );

        let wrong_type = "fn choose(value: bool) -> bool { value } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u64) -> bool { choose(value) }";
        let error = compile(wrong_type, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::RuntimeTypeMismatch)
        );

        let early_return = "fn stop(value: u64) -> u64 { let next: u64 = value + 1; if next > 10 { return next; } next * 2 } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u64) -> u64 { stop(value) }";
        assert!(compile(early_return, "answer", ObjectFormat::Elf64).is_ok());

        let boolean_return = "fn large(value: u16) -> bool { if value > 10 { return true; } false } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u16) -> bool { large(value) }";
        assert!(compile(boolean_return, "answer", ObjectFormat::Coff).is_ok());

        let conditional_actions = "fn adjust(value: u16, choose: bool) -> u64 { let mut total: u16 = value; if choose { total += 3; } else { total += 1; } total as u64 } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u16, choose: bool) -> u64 { adjust(value, choose) }";
        assert!(compile(conditional_actions, "answer", ObjectFormat::Elf64).is_ok());

        let branch_return = "fn adjust(value: u64, choose: bool) -> u64 { let mut total: u64 = value; if choose { total += 1; return total; } else { total += 2; } total } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u64, choose: bool) -> u64 { adjust(value, choose) }";
        assert!(compile(branch_return, "answer", ObjectFormat::Elf64).is_ok());

        let exhaustive_actions = "fn adjust(value: u64, choose: bool) -> u64 { let mut total: u64 = value; if choose { total += 1; return total; } else { total += 2; return total; } } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u64, choose: bool) -> u64 { adjust(value, choose) }";
        assert!(compile(exhaustive_actions, "answer", ObjectFormat::Coff).is_ok());

        let wrong_branch_return = "fn adjust(value: u64, choose: bool) -> u64 { let mut total: u64 = value; if choose { total += 1; return false; } else { total += 2; } total } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u64, choose: bool) -> u64 { adjust(value, choose) }";
        let error = compile(wrong_branch_return, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::RuntimeTypeMismatch)
        );

        let loop_body = "fn count(value: u16) -> u64 { let mut current: u16 = 0; while current < value { current += 1; } current as u64 } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u16) -> u64 { count(value) }";
        assert!(compile(loop_body, "answer", ObjectFormat::Elf64).is_ok());

        let loop_control = "fn count(value: u64) -> u64 { let mut current: u64 = 0; while current < value { if current == 3 { break; } current += 1; } current } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u64) -> u64 { count(value) }";
        assert!(compile(loop_control, "answer", ObjectFormat::Elf64).is_ok());

        let loop_continue = "fn count(value: u64) -> u64 { let mut current: u64 = 0; while current < value { current += 1; continue; } current } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u64) -> u64 { count(value) }";
        assert!(compile(loop_continue, "answer", ObjectFormat::Coff).is_ok());

        let loop_return = "fn count(value: u64) -> u64 { let mut current: u64 = 0; while current < value { if current == 3 { return current; } current += 1; } current } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u64) -> u64 { count(value) }";
        assert!(compile(loop_return, "answer", ObjectFormat::Elf64).is_ok());

        let direct_loop_return = "fn first(value: u64) -> u64 { while value > 0 { return value + 1; } 9 } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u64) -> u64 { first(value) }";
        assert!(compile(direct_loop_return, "answer", ObjectFormat::Coff).is_ok());

        let wrong_loop_return = "fn count(value: u64) -> u64 { let mut current: u64 = 0; while current < value { if current == 3 { return false; } current += 1; } current } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u64) -> u64 { count(value) }";
        let error = compile(wrong_loop_return, "answer", ObjectFormat::Elf64).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Codegen(CodegenErrorKind::RuntimeTypeMismatch)
        );

        let structured_loop = "fn select(value: u64, choose: bool) -> u64 { let mut total: u64 = 0; while total < value { if choose { total += 1; break; } else { total += 1; continue; } } total } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u64, choose: bool) -> u64 { select(value, choose) }";
        assert!(compile(structured_loop, "answer", ObjectFormat::Elf64).is_ok());

        let nested_loop = "fn count(value: u64) -> u64 { let mut current: u64 = 0; while current < value { while current < 3 { current += 1; } current += 1; } current } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u64) -> u64 { count(value) }";
        assert!(compile(nested_loop, "answer", ObjectFormat::Elf64).is_ok());

        let nested_unit_loop = "fn spin(value: u64) -> u64 { while value > 0 { loop {} } value } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u64) -> u64 { spin(value) }";
        assert!(compile(nested_unit_loop, "answer", ObjectFormat::Elf64).is_ok());

        let unconditional_loop = "fn spin(value: u64) -> u64 { loop {} } #[unsafe(no_mangle)] pub extern \"C\" fn answer(value: u64) -> u64 { spin(value) }";
        assert!(compile(unconditional_loop, "answer", ObjectFormat::Elf64).is_ok());
    }
}


#[cfg(test)]
#[test]
fn uniform_native_struct_queries_do_not_assume_field_order() {
    const PREFIX: &str = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ";

    for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
        let compile = |source: &str| {
            compile_source_function::<1024, 256, 12, 4, 8, 32>(
                source, "answer", format, TargetLayout::X86_64,
            )
        };
        for (fields, result) in [
            ("{ object: u16, section: u16 }", "42"),
            ("{ object: Word, section: i16 }", "42"),
            ("(u16, i16, u16);", "62"),
            ("{ object: bool, section: u8 }", "21"),
        ] {
            let source = [
                "type Word = u16; struct Id ", fields,
                " const SIZE: usize = core::mem::size_of::<Id>();",
                " const ALIGN: usize = core::mem::align_of::<Id>(); ",
                PREFIX, "{ (SIZE * 10 + ALIGN) as i32 }",
            ].concat();
            let expected = [PREFIX, "{ ", result, " }"].concat();
            assert_eq!(
                compile(&source).unwrap().bytes(),
                compile(&expected).unwrap().bytes(),
                "{source}",
            );
        }

        for (declaration, query, error) in [
            (
                "struct Id { object: u16, section: u16 } ",
                "core::mem::offset_of!(Id, section)",
                SemanticErrorKind::UnsupportedOffsetOfField,
            ),
            (
                "struct Id { object: u8, section: u16 } ",
                "core::mem::size_of::<Id>()",
                SemanticErrorKind::UnsupportedSizeOfType,
            ),
        ] {
            let source = [declaration, "const VALUE: usize = ", query, "; ", PREFIX, "{ 0 }"].concat();
            assert_eq!(compile(&source).unwrap_err().kind, CompileErrorKind::Semantic(error));
        }
    }
}

#[cfg(test)]
#[test]
fn nested_const_bool_runtime_byte_call_reports_the_call_span() {
    const CALL: &str = "is_unreserved_ascii(byte)";
    const SOURCE: &str = concat!(
        "const fn is_unreserved_ascii(byte: u8) -> bool {\n",
        "    byte.is_ascii_alphanumeric()\n",
        "}\n\n",
        "#[mrml_abi::export(version = 1)]\n",
        "pub fn encoded_len_runtime_byte(input: &str, index: u64) -> u64 {\n",
        "    let bytes = input.as_bytes();\n",
        "    let byte = bytes[index as usize];\n",
        "    if is_unreserved_ascii(byte) { 1 } else { 3 }\n",
        "}\n",
    );
    let compile = |source: &str| {
        compile_source_function::<1024, 256, 12, 4, 8, 32>(
            source,
            "encoded_len_runtime_byte",
            ObjectFormat::Coff,
            TargetLayout::X86_64,
        )
    };

    let ordinary = SOURCE.replacen("const fn", "fn", 1);
    assert!(compile(&ordinary).is_ok());

    let error = compile(SOURCE).unwrap_err();
    assert_eq!(
        error.kind,
        CompileErrorKind::Codegen(CodegenErrorKind::ConstFunctionRuntimeParameterUnsupported)
    );
    let span = error.span.unwrap();
    assert_eq!(&SOURCE[span.start..span.end], CALL);

    let unknown = SOURCE.replace(CALL, "missing(byte)");
    let error = compile(&unknown).unwrap_err();
    assert_ne!(
        error.kind,
        CompileErrorKind::Codegen(CodegenErrorKind::ConstFunctionRuntimeParameterUnsupported)
    );
    assert_eq!(error.message(), "machine-code generation failed");
    let wrong_type = SOURCE.replacen("byte: u8", "byte: u16", 1);
    let error = compile(&wrong_type).unwrap_err();
    assert_ne!(
        error.kind,
        CompileErrorKind::Codegen(CodegenErrorKind::ConstFunctionRuntimeParameterUnsupported)
    );
    assert_eq!(error.message(), "machine-code generation failed");

    let mutable = SOURCE.replacen("let byte =", "let mut byte =", 1);
    let error = compile(&mutable).unwrap_err();
    assert_ne!(
        error.kind,
        CompileErrorKind::Codegen(CodegenErrorKind::ConstFunctionRuntimeParameterUnsupported)
    );
    assert_eq!(error.message(), "machine-code generation failed");

    let shadowed = SOURCE.replacen(
        "    if is_unreserved_ascii(byte)",
        "    let is_unreserved_ascii = 0u8;\n    if is_unreserved_ascii(byte)",
        1,
    );
    let error = compile(&shadowed).unwrap_err();
    assert_ne!(
        error.kind,
        CompileErrorKind::Codegen(CodegenErrorKind::ConstFunctionRuntimeParameterUnsupported)
    );
    assert_eq!(error.message(), "machine-code generation failed");
}

#[cfg(test)]
mod supplied_sources_tests;
