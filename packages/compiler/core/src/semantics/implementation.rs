use crate::ir::lower_expression_with_expected_integer;
use crate::parser::{MAX_HOSTED_IMPORTS, ModuleMember};
use crate::{
    BinaryOperator, ConstEvalError, ConstantResolver, ExecutionError, ExprId, ExprKind,
    ExpressionErrorKind, ExpressionTree, IrErrorKind, Item, Module, Span, UnaryOperator,
};

pub const MAX_CONSTANT_IR_INSTRUCTIONS: usize = 256;
pub const MAX_CONSTANT_STACK_VALUES: usize = 64;
pub const MAX_CONST_CALL_DEPTH: usize = 8;
pub const MAX_CONST_FUNCTION_EXPRESSION_NODES: usize = 16;
pub const MAX_CONST_LOOP_ITERATIONS: usize = 65_536;
const MAX_CONST_CALL_BINDINGS: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CDataLayout {
    Unspecified,
    X86_64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedTargetOs {
    Linux,
    Windows,
}

impl HostedTargetOs {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
        }
    }

    pub(crate) const fn family(self) -> &'static str {
        match self {
            Self::Linux => "unix",
            Self::Windows => "windows",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TargetLayout {
    pointer_bits: u8,
    c_data_layout: CDataLayout,
    operating_system: Option<HostedTargetOs>,
}
impl TargetLayout {
    pub const X86_64: Self = Self {
        pointer_bits: 64,
        c_data_layout: CDataLayout::X86_64,
        operating_system: None,
    };
    pub const NVPTX64: Self = Self {
        pointer_bits: 64,
        c_data_layout: CDataLayout::Unspecified,
        operating_system: None,
    };

    pub const fn hosted_x86_64(operating_system: HostedTargetOs) -> Self {
        Self {
            operating_system: Some(operating_system),
            ..Self::X86_64
        }
    }

    pub(crate) const fn operating_system(self) -> Option<HostedTargetOs> {
        self.operating_system
    }

    pub(crate) const fn architecture_name(self) -> Option<&'static str> {
        match self.c_data_layout {
            CDataLayout::X86_64 => Some("x86_64"),
            CDataLayout::Unspecified => None,
        }
    }

    pub(crate) const fn endianness_name(self) -> Option<&'static str> {
        match self.c_data_layout {
            CDataLayout::X86_64 => Some("little"),
            CDataLayout::Unspecified => None,
        }
    }

    pub const fn new(pointer_bits: u8) -> Option<Self> {
        if matches!(pointer_bits, 16 | 32 | 64) {
            Some(Self {
                pointer_bits,
                c_data_layout: CDataLayout::Unspecified,
                operating_system: None,
            })
        } else {
            None
        }
    }

    pub const fn pointer_bits(self) -> u8 {
        self.pointer_bits
    }

    pub(crate) fn for_pointer_bits(self, pointer_bits: u8) -> Option<Self> {
        if self.pointer_bits == pointer_bits {
            Some(self)
        } else {
            Self::new(pointer_bits)
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Constant<'source> {
    pub name: &'source str,
    pub ty: &'source str,
    pub value: u128,
    pub span: Span,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConstantTable<'source, const MAX_CONSTANTS: usize> {
    constants: [Option<Constant<'source>>; MAX_CONSTANTS],
    count: usize,
}

impl<'source, const MAX_CONSTANTS: usize> ConstantTable<'source, MAX_CONSTANTS> {
    pub fn constants(&self) -> &[Option<Constant<'source>>] {
        &self.constants[..self.count]
    }

    pub const fn len(&self) -> usize {
        self.count
    }

    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn get(&self, name: &str) -> Option<&Constant<'source>> {
        self.constants()
            .iter()
            .flatten()
            .find(|constant| constant.name == name)
    }
}

impl<const MAX_CONSTANTS: usize> ConstantResolver for ConstantTable<'_, MAX_CONSTANTS> {
    fn resolve(&self, name: &str) -> Option<u128> {
        self.get(name).map(|constant| constant.value)
    }

    fn resolve_type(&self, name: &str) -> Option<crate::IntegerType> {
        self.get(name)
            .and_then(|constant| crate::IntegerType::from_name(constant.ty))
    }

    fn resolves_bool(&self, name: &str) -> bool {
        self.get(name).is_some_and(|constant| constant.ty == "bool")
    }
}

struct ModuleConstantResolver<
    'module,
    'source,
    const MAX_CONSTANTS: usize,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
> {
    module: &'module Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    table: &'module ConstantTable<'source, MAX_CONSTANTS>,
    target: TargetLayout,
    layout_dependency: core::cell::Cell<Option<&'source str>>,
}

impl<const MAX_CONSTANTS: usize, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>
    ModuleConstantResolver<'_, '_, MAX_CONSTANTS, MAX_ITEMS, MAX_PARAMETERS>
{
    fn array_length(&self, name: &str) -> Option<u128> {
        let value = self.table.resolve(name);
        if value.is_none() && self.layout_dependency.get().is_none() {
            let constant = declared_module_constant(self.module, name)?;
            self.layout_dependency.set(Some(constant.name));
        }
        value
    }
}

impl<const MAX_CONSTANTS: usize, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>
    ConstantResolver for ModuleConstantResolver<'_, '_, MAX_CONSTANTS, MAX_ITEMS, MAX_PARAMETERS>
{
    fn resolve(&self, name: &str) -> Option<u128> {
        self.table.resolve(self.module.value_name(name)?)
    }

    fn resolve_type(&self, name: &str) -> Option<crate::IntegerType> {
        self.table.resolve_type(self.module.value_name(name)?)
    }

    fn resolve_type_size(&self, name: &str, pointer_bits: u8) -> Option<u128> {
        resolve_module_type_size(
            self.module,
            name,
            self.target.for_pointer_bits(pointer_bits)?,
            &|name| self.array_length(name),
        )
    }

    fn resolve_type_alignment(&self, name: &str, pointer_bits: u8) -> Option<u128> {
        resolve_module_type_alignment(
            self.module,
            name,
            self.target.for_pointer_bits(pointer_bits)?,
            &|name| self.array_length(name),
        )
    }

    fn resolve_field_offset(&self, name: &str, fields: &str, pointer_bits: u8) -> Option<u128> {
        resolve_module_field_offset(
            self.module,
            name,
            fields,
            self.target.for_pointer_bits(pointer_bits)?,
            &|name| self.array_length(name),
        )
    }

    fn resolves_external_core(&self) -> bool {
        self.module.resolves_external_core()
    }

    fn resolves_bool(&self, name: &str) -> bool {
        self.module
            .value_name(name)
            .is_some_and(|name| self.table.resolves_bool(name))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SemanticErrorKind {
    DuplicateDefinition,
    UnsupportedParameterPattern,
    ScalarParameterReturnTypeMismatch,
    BooleanLiteralReturnTypeMismatch,
    IntegerLiteralReturnTypeMismatch,
    CharacterLiteralReturnTypeMismatch,
    UnknownUseTarget,
    PrimitiveTypeImportShadow,
    CyclicImport,
    UnknownScalarTypeAliasTarget,
    UnsupportedStructFieldType,
    UnsupportedForeignCResultType,
    TransparentLayoutRequiresHostedTarget,
    TooManyTransparentLayoutFields,
    UnsupportedSizeOfType,
    UnsupportedAlignOfType,
    UnsupportedOffsetOfField,
    UnknownEnumVariant,
    InvalidEnumVariantConstructor,
    EnumVariantCastRequiresFieldlessEnum,
    ShadowedCoreLayoutPath,
    ShadowedCorePrimitivePath,
    ShadowedCoreAssertionImport,
    RecursiveStructFieldType,
    PackedStructContainsAlignedStruct,
    EnumDiscriminantTargetWidth,
    CyclicTypeAlias,
    CyclicConstant,
    UnresolvedConstantName,
    ExpectedBooleanOperand,
    ExpectedBooleanCondition,
    ExpectedIntegerBinaryOperand,
    NegationRequiresSignedInteger,
    IncompatibleScalarBinaryOperands,
    ConditionalConstantTypeMismatch,
    ConditionalConstantResultTypeMismatch,
    ConstBlockResultTypeMismatch,
    ConstBindingTypeMismatch,
    InvalidScalarConstCallTarget,
    ScalarConstCallArityMismatch,
    DirectLocalCallArityMismatch { expected: usize, actual: usize },
    UnknownBareSignatureTypeName,
    AnnotatedLocalInitializerTypeMismatch,
    MutableBindingShadowsConstant,
    ImmutableLocalReassignment,
    MutableLocalAssignmentTypeMismatch,
    UnboundScalarReturnName,
    ScalarLocalReturnTypeMismatch,
    ScalarCallReturnTypeMismatch,
    ScalarConstantReturnTypeMismatch,
    BooleanNotReturnTypeMismatch,
    FlatConditionalReturnTypeMismatch,
    PrimitiveComparisonReturnTypeMismatch,
    PrimitiveAdditionReturnTypeMismatch,
    InvalidCharacterCastOperand,
    InvalidBuiltinArrayIndexOperand,
    OrderedIntegerOperandTypeMismatch,
    AdditionIntegerOperandTypeMismatch,
    LogicalOperandTypeMismatch,
    BooleanArithmeticNegationOperand,
    BooleanRightShiftOperand,
    DirectLocalCallArgumentTypeMismatch,
    ScalarConstCallArgumentTypeMismatch,
    TooManyConstants,
    UnsupportedConstantType,
    UnsupportedGenericFunction,
    LocalConstGenericArgumentCount,
    LocalConstGenericArgumentType,
    ConstantAssertionFailed,
    ConstantOutOfRange,
    Expression(ExpressionErrorKind),
    Lowering(IrErrorKind),
    Execution(ExecutionError),
    UnsupportedConstCall,
    ConstLoopLimitExceeded,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SemanticError {
    pub kind: SemanticErrorKind,
    pub span: Span,
}

pub fn analyze_constants<
    'source,
    const MAX_CONSTANTS: usize,
    const MAX_EXPRESSION_NODES: usize,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    target: TargetLayout,
) -> Result<ConstantTable<'source, MAX_CONSTANTS>, SemanticError> {
    const VALUE_NAMESPACE: u8 = 1;
    const TYPE_NAMESPACE: u8 = 2;
    const MACRO_NAMESPACE: u8 = 4;
    if let Some(span) = module.relative_core_layout_import
        && !module.resolves_external_core()
    {
        return Err(SemanticError { kind: SemanticErrorKind::ShadowedCoreLayoutPath, span });
    }
    if let Some(span) = module.relative_core_primitive_import
        && !module.resolves_external_core()
    {
        return Err(SemanticError {
            kind: SemanticErrorKind::ShadowedCorePrimitivePath,
            span,
        });
    }
    if !module.resolves_external_core()
        && let Some(span) = module.relative_assertion_core_import()
    {
        return Err(SemanticError {
            kind: SemanticErrorKind::ShadowedCoreAssertionImport,
            span,
        });
    }
    let mut symbols = [None; MAX_ITEMS];
    let mut hosted_symbols = [None; MAX_HOSTED_IMPORTS];
    let mut struct_states = [StructFieldState::Unchecked; MAX_ITEMS];
    let mut table = ConstantTable {
        constants: [None; MAX_CONSTANTS],
        count: 0,
    };
    for (index, member) in module.members() {
        let ModuleMember::Import(alias) = member else { continue };
        if !alias.binds_name() || module.import_targets(index).external_constant.is_none() {
            continue;
        }
        let Some(constant) = module.imported_constant(alias.name) else { continue };
        if table.count == MAX_CONSTANTS {
            return Err(SemanticError { kind: SemanticErrorKind::TooManyConstants, span: alias.name_span });
        }
        table.constants[table.count] = Some(constant);
        table.count += 1;
    }
    let mut declared_count = table.count;
    let mut deferred: [Option<(&crate::ConstItem<'source>, &str)>; MAX_CONSTANTS] =
        [None; MAX_CONSTANTS];
    let mut deferred_count = 0;
    let evaluate = |constant: &crate::ConstItem<'source>,
                    table: &mut ConstantTable<'source, MAX_CONSTANTS>,
                    allow_deferral: bool|
     -> Result<Option<&'source str>, SemanticError> {
        match evaluate_module_constant::<
            MAX_CONSTANTS,
            MAX_EXPRESSION_NODES,
            MAX_ITEMS,
            MAX_PARAMETERS,
        >(module, constant, table, target, allow_deferral)?
        {
            ModuleConstantEvaluation::Value(value) => {
                if value.name != "_" {
                    table.constants[table.count] = Some(value);
                    table.count += 1;
                }
                Ok(None)
            }
            ModuleConstantEvaluation::Awaiting(dependency) => Ok(Some(dependency)),
        }
    };

    for (item_index, member) in module.members() {
        let (name, name_span, namespaces) = match member {
            ModuleMember::Item(Item::Function(function)) => {
                (function.name, function.name_span, VALUE_NAMESPACE)
            }
            ModuleMember::Item(Item::ForeignCFunction(function)) => {
                (function.name, function.name_span, VALUE_NAMESPACE)
            }
            ModuleMember::Item(Item::Const(constant)) if constant.name == "_" => {
                (constant.name, constant.name_span, 0)
            }
            ModuleMember::Item(Item::Const(constant))
            | ModuleMember::Item(Item::Static(constant)) => {
                (constant.name, constant.name_span, VALUE_NAMESPACE)
            }
            ModuleMember::Item(Item::Trait(declaration)) => {
                (declaration.name, declaration.name_span, TYPE_NAMESPACE)
            }
            ModuleMember::Item(Item::TypeAlias(alias)) => {
                (alias.name, alias.name_span, TYPE_NAMESPACE)
            }
            ModuleMember::Item(Item::Enum(declaration)) => {
                (declaration.name, declaration.name_span, TYPE_NAMESPACE)
            }
            ModuleMember::Item(Item::Struct(declaration)) => {
                let namespaces = if declaration.has_value_constructor {
                    TYPE_NAMESPACE | VALUE_NAMESPACE
                } else {
                    TYPE_NAMESPACE
                };
                (declaration.name, declaration.name_span, namespaces)
            }
            ModuleMember::Import(alias) => {
                let targets = module.import_targets(item_index);
                let has_value = targets.value.is_some()
                    || targets.external_constant.is_some()
                    || targets.builtins.function.is_some()
                    || matches!(
                        targets.type_binding,
                        Some(crate::parser::TypeBinding::EnumVariant { .. })
                    );
                let has_macro = targets.builtins.macro_binding.is_some();
                if !has_value && !has_macro && targets.type_binding.is_none() {
                    let kind = if module.value_name(alias.target).is_none() {
                        SemanticErrorKind::CyclicImport
                    } else {
                        SemanticErrorKind::UnknownUseTarget
                    };
                    return Err(SemanticError {
                        kind,
                        span: alias.target_span,
                    });
                }
                if !alias.binds_name() {
                    continue;
                }
                let same_primitive = matches!(
                    targets.type_binding,
                    Some(crate::parser::TypeBinding::Primitive(primitive)) if primitive == alias.name
                );
                if targets.type_binding.is_some()
                    && crate::parser::is_primitive_type_name(alias.name)
                    && !same_primitive
                {
                    return Err(SemanticError {
                        kind: SemanticErrorKind::PrimitiveTypeImportShadow,
                        span: alias.name_span,
                    });
                }
                let namespaces = (u8::from(has_value) * VALUE_NAMESPACE)
                    | (u8::from(targets.type_binding.is_some()) * TYPE_NAMESPACE)
                    | (u8::from(has_macro) * MACRO_NAMESPACE);
                (alias.name, alias.name_span, namespaces)
            }
            ModuleMember::Item(Item::TraitImplementation(_) | Item::InherentRecordImpl(_) | Item::UseAlias(_)) => continue,
        };
        let hosted_index = item_index.checked_sub(MAX_ITEMS);
        if symbols[..item_index.min(MAX_ITEMS)]
            .iter()
            .chain(&hosted_symbols[..hosted_index.unwrap_or(0)])
            .flatten()
            .any(|&(prior_name, prior_namespaces)| {
                prior_name == name && prior_namespaces & namespaces != 0
            })
        {
            return Err(SemanticError {
                kind: SemanticErrorKind::DuplicateDefinition,
                span: name_span,
            });
        }
        if let Some(hosted_index) = hosted_index {
            hosted_symbols[hosted_index] = Some((name, namespaces));
        } else {
            symbols[item_index] = Some((name, namespaces));
        }
        let ModuleMember::Item(item) = member else {
            continue;
        };

        let constant = match item {
            Item::Const(constant) | Item::Static(constant) => constant,
            Item::TypeAlias(alias) => {
                // Trait checking validates aliases that resolve to trait object types.
                if module.trait_object_alias_target(alias.target.text).is_none()
                    && module.external_unit_enum_variants(alias.target.text).is_none()
                    && module.external_record_declaration(alias.target.text).is_none()
                {
                    resolve_layout_leaf(
                        module,
                        alias.target.text,
                        target,
                        LayoutTypeContext::Alias,
                        None,
                    )
                    .map_err(|kind| SemanticError {
                        kind,
                        span: alias.target.span,
                    })?;
                }
                continue;
            }
            Item::Struct(declaration) => {
                validate_struct_fields(module, item_index, declaration, target, &mut struct_states)?;
                continue;
            }
            Item::Enum(declaration) => {
                if let Some((required_width, span)) = declaration.pointer_width_requirement
                    && required_width > target.pointer_bits()
                {
                    return Err(SemanticError {
                        kind: SemanticErrorKind::EnumDiscriminantTargetWidth,
                        span,
                    });
                }
                continue;
            }
            Item::Function(function) => {
                if function.is_generic() {
                    let machine_integer = |name| {
                        crate::IntegerType::from_name(name)
                            .is_some_and(|ty| !matches!(ty, crate::IntegerType::I128 | crate::IntegerType::U128))
                    };
                    let scalar_runtime_helper = function.parameter_count() == 1
                        && function.parameters().iter().flatten().all(|parameter| machine_integer(parameter.ty.text))
                        && function.return_type.is_some_and(|ty| machine_integer(ty.text));
                    let supported = (function.constant || scalar_runtime_helper)
                        && !function.unsafe_function
                        && function.abi == crate::FunctionAbi::Rust
                        && !function.no_mangle && function.where_predicate_count() == 0
                        && function.const_integer_parameter().is_some_and(|(name, ty)| {
                            (function.constant || machine_integer(ty.name()))
                                && function.parameters().iter().flatten().all(|parameter| parameter.name != name)
                        });
                    if !supported {
                        return Err(SemanticError {
                            kind: SemanticErrorKind::UnsupportedGenericFunction,
                            span: function.name_span,
                        });
                    }
                }
                for parameter in function.parameters().iter().flatten() {
                    if module.binding_conflicts_with_value(parameter.name) {
                        return Err(SemanticError {
                            kind: SemanticErrorKind::UnsupportedParameterPattern,
                            span: parameter.span,
                        });
                    }
                }
                continue;
            }
            Item::ForeignCFunction(function) => {
                if !module.local_record(function.return_type.text).is_some_and(|record| record.c_repr) {
                    return Err(SemanticError {
                        kind: SemanticErrorKind::UnsupportedForeignCResultType,
                        span: function.return_type.span,
                    });
                }
                continue;
            }
            Item::UseAlias(_) | Item::Trait(_) | Item::TraitImplementation(_) | Item::InherentRecordImpl(_) => continue,
        };
        if declared_count == MAX_CONSTANTS {
            return Err(SemanticError {
                kind: SemanticErrorKind::TooManyConstants,
                span: constant.name_span,
            });
        }
        declared_count += 1;
        // Newly appended values also serve as the worklist for dependents.
        let mut ready = table.count;
        if let Some(dependency) = evaluate(constant, &mut table, matches!(item, Item::Const(_)))? {
            deferred[deferred_count] = Some((constant, dependency));
            deferred_count += 1;
            continue;
        }
        while let Some(resolved) = table.constants().get(ready).copied().flatten() {
            ready += 1;
            for entry in &mut deferred[..deferred_count] {
                let Some((dependent, dependency)) = *entry else {
                    continue;
                };
                if resolved.name == dependency {
                    *entry = evaluate(dependent, &mut table, true)?
                        .map(|dependency| (dependent, dependency));
                }
            }
        }
    }
    if deferred_count != 0 {
        if let Some((constant, _)) = deferred[..deferred_count].iter().flatten().next() {
            return Err(SemanticError {
                kind: SemanticErrorKind::CyclicConstant,
                span: constant.initializer_span,
            });
        }
        table.constants[..table.count]
            .sort_unstable_by_key(|constant| constant.map(|constant| constant.span.start));
    }
    let lookup = |name: &str| table.resolve(name);
    let mut layout_states = [CLayoutState::Unchecked; MAX_ITEMS];
    for item in module.items().iter().flatten() {
        let Item::Struct(declaration) = item else { continue };
        for field in declaration.fields().iter().flatten() {
            resolve_layout_leaf(module, field.ty.text, target, LayoutTypeContext::Field, Some(&lookup)).map_err(|_| {
                SemanticError {
                    kind: SemanticErrorKind::UnsupportedStructFieldType,
                    span: field.ty.span,
                }
            })?;
        }
        if declaration.repr_transparent {
            if target.c_data_layout != CDataLayout::X86_64 {
                return Err(SemanticError {
                    kind: SemanticErrorKind::TransparentLayoutRequiresHostedTarget,
                    span: declaration.name_span,
                });
            }
            x86_64_transparent_struct_layout(
                module,
                declaration,
                target,
                &mut layout_states,
                &lookup,
            )?;
        }
    }
    Ok(table)
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum StructFieldState {
    Unchecked,
    Checking,
    Checked { contains_aligned_struct: bool },
}

fn validate_struct_fields<
    'source,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    item_index: usize,
    declaration: &crate::StructDeclaration<'source>,
    target: TargetLayout,
    states: &mut [StructFieldState; MAX_ITEMS],
) -> Result<bool, SemanticError> {
    if let StructFieldState::Checked { contains_aligned_struct } = states[item_index] {
        return Ok(contains_aligned_struct);
    }
    states[item_index] = StructFieldState::Checking;
    let mut contains_aligned_struct = declaration.repr_align.is_some();
    for field in declaration.fields().iter().flatten() {
        let (leaf, through_array) =
            resolve_layout_leaf(module, field.ty.text, target, LayoutTypeContext::Field, None).map_err(|kind| SemanticError {
                kind: if kind == SemanticErrorKind::CyclicTypeAlias {
                    kind
                } else {
                    SemanticErrorKind::UnsupportedStructFieldType
                },
                span: field.ty.span,
            })?;
        let ResolvedSourceType::Struct { index, declaration: nested } = leaf else {
            continue;
        };
        if states[index] == StructFieldState::Checking {
            return Err(SemanticError {
                kind: SemanticErrorKind::RecursiveStructFieldType,
                span: field.ty.span,
            });
        }
        let aligned = validate_struct_fields(module, index, nested, target, states)?;
        // Rust's packed representation check follows direct struct fields.
        if !through_array && aligned {
            if declaration.repr_pack.is_some() {
                return Err(SemanticError {
                    kind: SemanticErrorKind::PackedStructContainsAlignedStruct,
                    span: field.ty.span,
                });
            }
            contains_aligned_struct = true;
        }
    }
    states[item_index] = StructFieldState::Checked { contains_aligned_struct };
    Ok(contains_aligned_struct)
}

pub(crate) enum ResolvedSourceType<'module, 'source> {
    Scalar(&'source str),
    Float(&'source str),
    Character,
    Unit,
    Str,
    Slice {
        source: &'source str,
        element: &'source str,
        alias_index: Option<usize>,
    },
    FunctionPointer(&'source str),
    RawPointer {
        source: &'source str,
        pointee: &'source str,
        alias_index: Option<usize>,
    },
    Reference {
        source: &'source str,
        pointee: &'source str,
        has_static_lifetime: bool,
        alias_index: Option<usize>,
    },
    Enum(&'module crate::EnumDeclaration<'source>),
    ExternalRecord(&'module crate::ExternalRecord<'source>),
    ExternalNominalEnum(&'module crate::ExternalUnitEnum<'source>),
    Tuple {
        source: &'source str,
        alias_index: Option<usize>,
    },
    Array {
        source: &'source str,
        shape: crate::parser::FixedArrayType<'source>,
        alias_index: Option<usize>,
    },
    Struct {
        index: usize,
        declaration: &'module crate::StructDeclaration<'source>,
    },
}

impl<'source> ResolvedSourceType<'_, 'source> {
    pub(crate) fn name(&self) -> &'source str {
        match self {
            Self::Scalar(name) | Self::Float(name) => name,
            Self::Character => "char",
            Self::Unit => "()",
            Self::Str => "str",
            Self::Slice { source, .. }
            | Self::FunctionPointer(source)
            | Self::RawPointer { source, .. }
            | Self::Reference { source, .. } => source,
            Self::Enum(declaration) => declaration.name,
            Self::ExternalRecord(record) => record.declaration.name,
            Self::ExternalNominalEnum(enumeration) => enumeration.declaration.name,
            Self::Array { source, .. } | Self::Tuple { source, .. } => source,
            Self::Struct { declaration, .. } => declaration.name,
        }
    }
}

pub(crate) fn resolve_module_type_name<
    'module,
    'source,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    module: &'module Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    name: &'source str,
) -> Result<ResolvedSourceType<'module, 'source>, SemanticErrorKind> {
    resolve_module_type_name_with_options(module, name, true)
}

fn resolve_module_type_name_with_options<
    'module,
    'source,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    module: &'module Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    mut name: &'source str,
    allow_function_pointers: bool,
) -> Result<ResolvedSourceType<'module, 'source>, SemanticErrorKind> {
    let is_primitive =
        |candidate: &str| candidate == "bool" || crate::IntegerType::from_name(candidate).is_some();
    let mut alias_index = None;
    for _ in 0..=module.item_count() {
        name = crate::parser::ungrouped_type(name);
        if let Some(path) = crate::parser::core_primitive_path(name) {
            name = path.resolve(module.resolves_external_core())
                .ok_or(SemanticErrorKind::UnknownScalarTypeAliasTarget)?;
        }
        if is_primitive(name) {
            return Ok(ResolvedSourceType::Scalar(name));
        }
        if let Some(element) = crate::parser::slice_type(name) {
            return Ok(ResolvedSourceType::Slice { source: name, element, alias_index });
        }
        if let Some(shape) = crate::parser::fixed_array_type(name) {
            return Ok(ResolvedSourceType::Array { source: name, shape, alias_index });
        }
        if let Some(pointer) = crate::parser::raw_pointer_type(name) {
            return Ok(ResolvedSourceType::RawPointer {
                source: name,
                pointee: pointer.pointee,
                alias_index,
            });
        }
        if let Some(reference) = crate::parser::reference_type(name) {
            return Ok(ResolvedSourceType::Reference {
                source: name,
                pointee: reference.pointee,
                has_static_lifetime: reference.has_static_lifetime,
                alias_index,
            });
        }
        if crate::parser::is_unit_type(name) {
            return Ok(ResolvedSourceType::Unit);
        }
        if crate::parser::tuple_type_fields(name).is_some() {
            return Ok(ResolvedSourceType::Tuple {
                source: name,
                alias_index,
            });
        }
        if allow_function_pointers
            && crate::parser::scalar_function_pointer_signature(
                name,
                |operand| {
                    use crate::parser::{FunctionPointerBuiltinType, FunctionPointerOperandType};
                    if let Some(builtin) = FunctionPointerBuiltinType::from_name(operand) {
                        return Some(FunctionPointerOperandType::Builtin(builtin));
                    }
                    let resolve_type =
                        |name| resolve_module_type_name_with_options(module, name, false).ok();
                    let classify_builtin = |resolved| match resolved {
                        ResolvedSourceType::Scalar(name) | ResolvedSourceType::Float(name) => {
                            FunctionPointerBuiltinType::from_name(name)
                        }
                        ResolvedSourceType::Unit => Some(FunctionPointerBuiltinType::Unit),
                        ResolvedSourceType::Character => Some(FunctionPointerBuiltinType::Char),
                        ResolvedSourceType::Str => Some(FunctionPointerBuiltinType::Str),
                        _ => None,
                    };
                    match resolve_type(operand)? {
                        ResolvedSourceType::Slice { element, .. } => {
                            let element = classify_builtin(resolve_type(element)?)?;
                            FunctionPointerOperandType::slice(element)
                        }
                        resolved => {
                            classify_builtin(resolved).map(FunctionPointerOperandType::Builtin)
                        }
                    }
                },
                |_| Some(()),
            )
            .is_some()
        {
            return Ok(ResolvedSourceType::FunctionPointer(name));
        }
        if let Some(record) = module.external_static_record_declaration(name) {
            return Ok(ResolvedSourceType::ExternalRecord(record));
        }
        if name.contains('<')
            && let Some(enumeration) = module.external_unit_enum_declaration(name)
            && enumeration.layout_is_unresolved()
        {
            return Ok(ResolvedSourceType::ExternalNominalEnum(enumeration));
        }
        let (identifier, qualified) = crate::parser::flat_type_name(name)
            .ok_or(SemanticErrorKind::UnknownScalarTypeAliasTarget)?;
        if !qualified {
            if is_primitive(identifier) {
                return Ok(ResolvedSourceType::Scalar(identifier));
            }
            if identifier == "char" {
                return Ok(ResolvedSourceType::Character);
            }
            if identifier == "str" {
                return Ok(ResolvedSourceType::Str);
            }
            if matches!(identifier, "f32" | "f64") {
                return Ok(ResolvedSourceType::Float(identifier));
            }
        }
        if let Some(primitive) = module.imported_primitive(identifier) {
            name = primitive;
            continue;
        }
        match module.type_item(identifier) {
            Some((index, Item::Struct(declaration))) => {
                return Ok(ResolvedSourceType::Struct { index, declaration });
            }
            Some((_, Item::Enum(declaration))) => return Ok(ResolvedSourceType::Enum(declaration)),
            Some((index, Item::TypeAlias(alias))) => {
                name = alias.target.text;
                alias_index = Some(index);
            }
            None => {
                return module.external_record_declaration(name)
                    .map(ResolvedSourceType::ExternalRecord)
                    .or_else(|| module.external_unit_enum_declaration(name)
                        .filter(|enumeration| enumeration.layout_is_unresolved())
                        .map(ResolvedSourceType::ExternalNominalEnum))
                    .ok_or(SemanticErrorKind::UnknownScalarTypeAliasTarget);
            }
            _ => return Err(SemanticErrorKind::UnknownScalarTypeAliasTarget),
        }
    }
    Err(SemanticErrorKind::CyclicTypeAlias)
}

#[derive(Clone, Copy)]
enum LayoutTypeContext {
    Alias,
    Field,
    Query,
}

fn resolve_layout_leaf<
    'module,
    'source,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    module: &'module Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    name: &'source str,
    target: TargetLayout,
    context: LayoutTypeContext,
    constants: Option<&dyn Fn(&str) -> Option<u128>>,
) -> Result<(ResolvedSourceType<'module, 'source>, bool), SemanticErrorKind> {
    let mut remaining_tuple_fields =
        crate::parser::MAX_DELIMITER_DEPTH * crate::expression::MAX_TUPLE_ELEMENTS;
    resolve_layout_leaf_with_budget(
        module,
        name,
        target,
        context,
        constants,
        module.item_count(),
        &mut remaining_tuple_fields,
    )
}

fn resolve_layout_leaf_with_budget<
    'module,
    'source,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    module: &'module Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    mut name: &'source str,
    target: TargetLayout,
    context: LayoutTypeContext,
    constants: Option<&dyn Fn(&str) -> Option<u128>>,
    mut remaining_aliases: usize,
    remaining_tuple_fields: &mut usize,
) -> Result<(ResolvedSourceType<'module, 'source>, bool), SemanticErrorKind> {
    let mut through_array = false;
    let mut requires_sized = !matches!(context, LayoutTypeContext::Alias);
    let mut pointer = None;
    loop {
        let resolved = resolve_module_type_name(module, name)?;
        let alias_index = match &resolved {
            ResolvedSourceType::Array { alias_index, .. }
            | ResolvedSourceType::Tuple { alias_index, .. }
            | ResolvedSourceType::Slice { alias_index, .. }
            | ResolvedSourceType::RawPointer { alias_index, .. }
            | ResolvedSourceType::Reference { alias_index, .. } => *alias_index,
            _ => None,
        };
        // Peeling an inline type takes a shorter source slice. An alias can revisit a type.
        if alias_index.is_some() {
            remaining_aliases = remaining_aliases
                .checked_sub(1)
                .ok_or(SemanticErrorKind::CyclicTypeAlias)?;
        }
        match resolved {
            ResolvedSourceType::Array { shape, .. } => {
                shape
                    .byte_size(0, target.pointer_bits(), |text| {
                        resolve_array_length(module, text, target, constants)
                    })
                    .ok_or(SemanticErrorKind::UnknownScalarTypeAliasTarget)?;
                name = shape.element;
                requires_sized = true;
                through_array |= pointer.is_none();
            }
            ResolvedSourceType::Slice { element, .. } => {
                if requires_sized {
                    return Err(SemanticErrorKind::UnknownScalarTypeAliasTarget);
                }
                name = element;
                requires_sized = true;
            }
            ResolvedSourceType::Tuple { source, .. } => {
                if !matches!(context, LayoutTypeContext::Alias) {
                    return Err(SemanticErrorKind::UnknownScalarTypeAliasTarget);
                }
                let fields = crate::parser::tuple_type_fields(source)
                    .ok_or(SemanticErrorKind::UnknownScalarTypeAliasTarget)?;
                // Defining a tuple alias resolves its fields. Sized is checked when the alias is used.
                for field in fields.into_iter().flatten() {
                    *remaining_tuple_fields = remaining_tuple_fields
                        .checked_sub(1)
                        .ok_or(SemanticErrorKind::UnknownScalarTypeAliasTarget)?;
                    resolve_layout_leaf_with_budget(
                        module,
                        field.text,
                        target,
                        context,
                        constants,
                        remaining_aliases,
                        remaining_tuple_fields,
                    )?;
                }
                return Ok((pointer.unwrap_or(resolved), through_array));
            }
            ResolvedSourceType::Str if requires_sized => {
                return Err(SemanticErrorKind::UnknownScalarTypeAliasTarget);
            }
            pointer_type @ (ResolvedSourceType::RawPointer { pointee, .. }
                | ResolvedSourceType::Reference { pointee, .. }) => {
                if !matches!(context, LayoutTypeContext::Query)
                    && matches!(
                        &pointer_type,
                        ResolvedSourceType::Reference { has_static_lifetime: false, .. }
                    )
                {
                    return Err(SemanticErrorKind::UnknownScalarTypeAliasTarget);
                }
                if pointer.is_none() {
                    pointer = Some(pointer_type);
                }
                name = pointee;
                requires_sized = false;
            }
            ResolvedSourceType::ExternalNominalEnum(_)
                if !matches!(context, LayoutTypeContext::Alias) =>
            {
                return Err(SemanticErrorKind::UnknownScalarTypeAliasTarget);
            }
            ResolvedSourceType::ExternalRecord(record)
                if record.layout.is_none() && !matches!(context, LayoutTypeContext::Alias) =>
            {
                return Err(SemanticErrorKind::UnknownScalarTypeAliasTarget);
            }
            leaf => return Ok((pointer.unwrap_or(leaf), through_array)),
        }
    }
}

pub(crate) fn resolve_module_scalar_type_name<
    'source,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    name: &'source str,
) -> Result<&'source str, SemanticErrorKind> {
    match resolve_module_type_name(module, name)? {
        ResolvedSourceType::Scalar(name) => Ok(name),
        _ => Err(SemanticErrorKind::UnknownScalarTypeAliasTarget),
    }
}

pub(crate) enum LocalScalarTypeResolution<'source> {
    Resolved(&'source str),
    Unresolved,
}

pub(crate) fn check_bare_signature_type_names<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    module: &Module<'_, MAX_ITEMS, MAX_PARAMETERS>,
) -> Result<(), SemanticError> {
    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        if function.is_generic()
            || function.constant
            || function.unsafe_function
            || function.naked
            || function.abi != crate::FunctionAbi::Rust
        {
            continue;
        }

        let types = function.parameters().iter().flatten().map(|parameter| parameter.ty)
            .chain(function.return_type);
        for source in types {
            let Some((name, false)) = crate::parser::flat_type_name(source.text) else { continue };
            if name != source.text
                || matches!(name, "_" | "Self" | "Option" | "Result" | "String" | "Vec" | "Box")
                || module.type_item(name).is_some()
                || resolve_module_type_name(module, name).is_ok()
                || module.items().iter().flatten().any(|item| {
                    matches!(item, Item::UseAlias(alias)
                        if alias.target.contains('*') || (alias.binds_name() && alias.name == name))
                })
            {
                continue;
            }
            return Err(SemanticError {
                kind: SemanticErrorKind::UnknownBareSignatureTypeName,
                span: source.span,
            });
        }
    }
    Ok(())
}

pub(crate) fn check_direct_scalar_returns<
    'source,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
) -> Result<(), SemanticError> {
    for item in module.items().iter().flatten() {
        let Item::Function(function) = item else { continue };
        let Some(return_type) = function.return_type else { continue };
        if function.is_generic()
            || function.constant
            || function.unsafe_function
            || function.naked
            || function.abi != crate::FunctionAbi::Rust
        {
            continue;
        }

        let Some(value) = direct_return_token(function.body_expression) else { continue };
        let allow_character = matches!(
            value.kind,
            crate::TokenKind::Character | crate::TokenKind::ByteCharacter
        );
        let LocalScalarTypeResolution::Resolved(expected) =
            resolve_local_signature_scalar_type(module, return_type, allow_character)
        else {
            continue;
        };
        let (actual, mismatch) = match (value.kind, value.text) {
            (crate::TokenKind::Identifier, "true" | "false") => {
                ("bool", SemanticErrorKind::BooleanLiteralReturnTypeMismatch)
            }
            (crate::TokenKind::Character, _) => {
                if crate::expression::decode_character(value).is_err() {
                    continue;
                }
                ("char", SemanticErrorKind::CharacterLiteralReturnTypeMismatch)
            }
            (crate::TokenKind::ByteCharacter, _) => {
                if crate::expression::decode_byte_character(value).is_err() {
                    continue;
                }
                ("u8", SemanticErrorKind::IntegerLiteralReturnTypeMismatch)
            }
            (crate::TokenKind::Integer, _) => {
                let Ok(literal) = crate::expression::decode_integer(value) else { continue };
                let Some(suffix) = literal.suffix else { continue };
                (suffix, SemanticErrorKind::IntegerLiteralReturnTypeMismatch)
            }
            _ => {
                let Some(name) = value.value_identifier() else { continue };
                if name.text == "_" || module.binding_conflicts_with_value(name.text) {
                    continue;
                }
                let mut bindings =
                    function.parameters().iter().flatten().filter(|binding| binding.name == name.text);
                let Some(parameter) = bindings.next() else { continue };
                if bindings.next().is_some() {
                    continue;
                }
                let LocalScalarTypeResolution::Resolved(actual) =
                    resolve_local_signature_scalar_type(module, parameter.ty, false)
                else {
                    continue;
                };
                (actual, SemanticErrorKind::ScalarParameterReturnTypeMismatch)
            }
        };
        if actual != expected {
            let start = function.body_expression_span.start;
            return Err(SemanticError {
                kind: mismatch,
                span: Span { start: start + value.span.start, end: start + value.span.end },
            });
        }
    }
    Ok(())
}

// Skip only parentheses that enclose the entire single-token expression.
fn direct_return_token(source: &str) -> Option<crate::Token<'_>> {
    let mut tokens = crate::Lexer::new(source);
    let mut value = tokens.next_token().ok()??;
    let mut groups = 0;
    while value.kind == crate::TokenKind::OpenParen {
        groups += 1;
        value = tokens.next_token().ok()??;
    }
    for _ in 0..groups {
        if tokens.next_token().ok()??.kind != crate::TokenKind::CloseParen {
            return None;
        }
    }
    tokens.next_token().ok()?.is_none().then_some(value)
}

pub(crate) fn resolve_local_signature_scalar_type<
    'source,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    mut source: crate::TypeRef<'source>,
    allow_character: bool,
) -> LocalScalarTypeResolution<'source> {
    // Source inspection has no external type metadata. Resolution therefore
    // returns `Unresolved` for an unavailable imported type, while unrelated
    // imports must not suppress checks for signatures that resolve entirely
    // in-module. The caller retains the original TypeRef and its source span.
    for _ in 0..=module.item_count() {
        let Some((name, false)) =
            crate::parser::flat_type_name(crate::parser::ungrouped_type(source.text))
        else {
            return LocalScalarTypeResolution::Unresolved;
        };
        match module.type_item(name) {
            Some((_, Item::TypeAlias(alias))) => source = alias.target,
            Some(_) => return LocalScalarTypeResolution::Unresolved,
            None => {
                let Ok(resolved) = resolve_module_type_name(module, name) else {
                    return LocalScalarTypeResolution::Unresolved;
                };
                return match resolved {
                    ResolvedSourceType::Scalar(name) => {
                        LocalScalarTypeResolution::Resolved(name)
                    }
                    ResolvedSourceType::Character if allow_character => {
                        LocalScalarTypeResolution::Resolved("char")
                    }
                    _ => LocalScalarTypeResolution::Unresolved,
                };
            }
        }
    }
    LocalScalarTypeResolution::Unresolved
}

fn resolve_expression_scalar_type<'source, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    name: &'source str,
) -> Option<crate::ScalarType> {
    match resolve_module_type_name(module, name).ok()? {
        ResolvedSourceType::Scalar(name) => crate::ScalarType::from_name(name),
        ResolvedSourceType::Character => Some(crate::ScalarType::Char),
        _ => None,
    }
}

fn declared_module_constant<'module, 'source, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    module: &'module Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    name: &str,
) -> Option<&'module crate::ConstItem<'source>> {
    module.items().iter().flatten().find_map(|item| match item {
        Item::Const(constant) | Item::Static(constant) if name != "_" && constant.name == name => {
            Some(constant)
        }
        _ => None,
    })
}

fn module_array_length_binding<'source, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    name: &str,
) -> Option<(&'source str, ScalarConstantType)> {
    if let Some(constant) = module.imported_constant(name) {
        return Some((constant.name, ScalarConstantType::Integer(Some(crate::IntegerType::Usize))));
    }
    let constant = declared_module_constant(module, module.value_name(name)?)?;
    let ty = resolve_module_scalar_type_name(module, constant.ty.text).ok()?;
    Some((constant.name, ScalarConstantType::from_name(ty)?))
}

struct ArrayLengthValues<'module, 'source, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize> {
    module: &'module Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    constants: Option<&'module dyn Fn(&str) -> Option<u128>>,
    target: TargetLayout,
}

impl<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize> ConstantResolver
    for ArrayLengthValues<'_, '_, MAX_ITEMS, MAX_PARAMETERS>
{
    fn resolve(&self, name: &str) -> Option<u128> {
        let (name, _) = module_array_length_binding(self.module, name)?;
        self.constants?(name)
    }

    fn resolve_type(&self, name: &str) -> Option<crate::IntegerType> {
        match module_array_length_binding(self.module, name)?.1 {
            ScalarConstantType::Integer(ty) => ty,
            _ => None,
        }
    }

    fn resolves_bool(&self, name: &str) -> bool {
        module_array_length_binding(self.module, name)
            .is_some_and(|(_, ty)| ty == ScalarConstantType::Bool)
    }

    fn resolves_external_core(&self) -> bool {
        self.module.resolves_external_core()
    }

    fn resolve_type_size(&self, name: &str, pointer_bits: u8) -> Option<u128> {
        // Scalar and unit operands have no array length or layout dependencies.
        match resolve_module_type_name(self.module, name).ok()? {
            ResolvedSourceType::Scalar(name) | ResolvedSourceType::Float(name) => {
                scalar_byte_size(name, pointer_bits)
            }
            ResolvedSourceType::Character => Some(4),
            ResolvedSourceType::Unit => Some(0),
            _ => None,
        }
    }

    fn resolve_type_alignment(&self, name: &str, pointer_bits: u8) -> Option<u128> {
        let size = self.resolve_type_size(name, pointer_bits)?;
        let target = self.target.for_pointer_bits(pointer_bits)?;
        (target.c_data_layout == CDataLayout::X86_64 || size <= 1).then_some(size.max(1))
    }
}

fn closed_array_length_node(kind: ExprKind<'_>) -> bool {
    matches!(
        kind,
        ExprKind::Integer(_)
            | ExprKind::Bool(_)
            | ExprKind::Char(_)
            | ExprKind::ByteChar(_)
            | ExprKind::IntegerAssociatedConstant { .. }
            | ExprKind::Unary {
                operator: UnaryOperator::Negate | UnaryOperator::Not,
                ..
            }
            | ExprKind::Binary { .. }
            | ExprKind::Cast { target: crate::CastType::Integer(_), .. }
            | ExprKind::If { .. }
            | ExprKind::InlineConst { .. }
            | ExprKind::Sequence { .. }
    )
}

pub(crate) fn resolve_closed_array_length(text: &str, pointer_bits: u8) -> Option<u128> {
    let expression = crate::ExpressionParser::<MAX_CONST_FUNCTION_EXPRESSION_NODES>::new(text)
        .without_block_bindings()
        .parse()
        .ok()?;
    if !expression.nodes().iter().flatten().all(|node| closed_array_length_node(node.kind)) {
        return None;
    }
    validate_array_length_type::<0, 0>(&expression, None)?;
    execute_array_length(&expression, pointer_bits, &crate::NoConstants)
}

fn validate_array_length_type<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    expression: &ExpressionTree<'_, MAX_CONST_FUNCTION_EXPRESSION_NODES>,
    module: Option<&Module<'_, MAX_ITEMS, MAX_PARAMETERS>>,
) -> Option<()> {
    let expected = ScalarConstantType::Integer(Some(crate::IntegerType::Usize));
    let inferred =
        check_scalar_constant_types(expression, module, expected, None, &|_| None).ok()?;
    (!inferred.is_some_and(|ty| ty.common_type(expected).is_none())).then_some(())
}

pub(crate) fn resolve_array_length<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    module: &Module<'_, MAX_ITEMS, MAX_PARAMETERS>,
    text: &str,
    target: TargetLayout,
    constants: Option<&dyn Fn(&str) -> Option<u128>>,
) -> Option<u128> {
    if let Some((name, _)) = crate::parser::flat_type_name(text) {
        let (name, ty) = module_array_length_binding(module, name)?;
        if ty != ScalarConstantType::Integer(Some(crate::IntegerType::Usize)) {
            return None;
        }
        return constants.map_or(Some(0), |lookup| lookup(name));
    }
    let scalar_types = |name: &str| {
        resolve_module_scalar_type_name(module, name)
            .ok()
            .and_then(crate::ScalarType::from_name)
    };
    let builtin_names = |name: &str| module.builtin_names(name);
    let mut expression = crate::ExpressionParser::<MAX_CONST_FUNCTION_EXPRESSION_NODES>::new(text)
        .without_block_bindings()
        .with_configuration_target(target)
        .parse_module_initializer(
            Some(&scalar_types),
            Some(&builtin_names),
            crate::expression::ModuleInitializerMode::Scalar,
        )
        .ok()?;
    resolve_enum_variant_casts(module, &mut expression, 0).ok()?;
    let resolver = ArrayLengthValues { module, constants, target };
    let mut has_dependencies = false;
    for node in expression.nodes().iter().flatten() {
        match node.kind {
            ExprKind::Identifier(name) => {
                let (name, _) = module_array_length_binding(module, name)?;
                if let Some(lookup) = constants {
                    lookup(name)?;
                }
                has_dependencies = true;
            }
            ExprKind::TypeLayout { query } => {
                query.value(&resolver, target.pointer_bits())?;
            }
            kind if closed_array_length_node(kind) => {}
            _ => return None,
        }
    }
    validate_array_length_type(&expression, Some(module))?;
    if has_dependencies && constants.is_none() {
        return Some(0);
    }
    execute_array_length(&expression, target.pointer_bits(), &resolver)
}

fn execute_array_length<R: ConstantResolver>(
    expression: &ExpressionTree<'_, MAX_CONST_FUNCTION_EXPRESSION_NODES>,
    pointer_bits: u8,
    resolver: &R,
) -> Option<u128> {
    let length_type = crate::IntegerType::Usize;
    lower_expression_with_expected_integer::<
        MAX_CONSTANT_IR_INSTRUCTIONS,
        MAX_CONST_FUNCTION_EXPRESSION_NODES,
    >(expression, pointer_bits, Some(length_type))
    .ok()?
    .execute_with_declared_integer::<_, MAX_CONSTANT_STACK_VALUES>(resolver, length_type)
    .ok()
}

fn array_layout_byte_size<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    module: &Module<'_, MAX_ITEMS, MAX_PARAMETERS>,
    shape: crate::parser::FixedArrayType<'_>,
    element_size: u128,
    target: TargetLayout,
    constants: &dyn Fn(&str) -> Option<u128>,
) -> Option<u128> {
    shape.byte_size(element_size, target.pointer_bits(), |text| {
        resolve_array_length(module, text, target, Some(constants))
    })
}

pub(crate) fn resolve_module_type_size<
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    module: &Module<'_, MAX_ITEMS, MAX_PARAMETERS>,
    name: &str,
    target: TargetLayout,
    constants: &dyn Fn(&str) -> Option<u128>,
) -> Option<u128> {
    if target.c_data_layout == CDataLayout::X86_64 {
        let mut states = [CLayoutState::Unchecked; MAX_ITEMS];
        return Some(x86_64_c_field_layout(module, name, target, &mut states, constants)?.size);
    }
    portable_type_size(module, name, target, module.item_count().saturating_add(1), constants)
}

fn portable_type_size<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    module: &Module<'_, MAX_ITEMS, MAX_PARAMETERS>,
    name: &str,
    target: TargetLayout,
    remaining_arrays: usize,
    constants: &dyn Fn(&str) -> Option<u128>,
) -> Option<u128> {
    match resolve_module_type_name(module, name).ok()? {
        ResolvedSourceType::Scalar(name) | ResolvedSourceType::Float(name) => {
            scalar_byte_size(name, target.pointer_bits())
        }
        ResolvedSourceType::Character => Some(4),
        ResolvedSourceType::Unit => Some(0),
        ResolvedSourceType::Str
        | ResolvedSourceType::Slice { .. }
        | ResolvedSourceType::Tuple { .. } => None,
        ResolvedSourceType::FunctionPointer(_) => Some(u128::from(target.pointer_bits() / 8)),
        ResolvedSourceType::RawPointer { .. } | ResolvedSourceType::Reference { .. } => {
            indirection_byte_size(module, name, target, constants)
        }
        ResolvedSourceType::Enum(declaration) if declaration.hosted_data_layout.is_none() => {
            let size = match declaration.representation {
                crate::EnumRepresentation::Integer(integer) => {
                    scalar_byte_size(integer.name(), target.pointer_bits())
                }
                crate::EnumRepresentation::C | crate::EnumRepresentation::CWithInteger(_) => None,
                crate::EnumRepresentation::Transparent => Some(0),
                crate::EnumRepresentation::Native { bytes } => Some(u128::from(bytes)),
            }?;
            align_c_struct_size(size, declaration.minimum_alignment())
        }
        ResolvedSourceType::Enum(_) => None,
        ResolvedSourceType::Struct { declaration, .. } if declaration.fields().is_empty() => Some(0),
        ResolvedSourceType::Array { shape, .. } => {
            let remaining = remaining_arrays.checked_sub(1)?;
            let size = portable_type_size(module, shape.element, target, remaining, constants)?;
            array_layout_byte_size(module, shape, size, target, constants)
        }
        ResolvedSourceType::Struct { .. }
        | ResolvedSourceType::ExternalRecord(_)
        | ResolvedSourceType::ExternalNominalEnum(_) => None,
    }
}

pub(crate) fn resolve_module_type_alignment<
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    module: &Module<'_, MAX_ITEMS, MAX_PARAMETERS>,
    name: &str,
    target: TargetLayout,
    constants: &dyn Fn(&str) -> Option<u128>,
) -> Option<u128> {
    if target.c_data_layout == CDataLayout::X86_64 {
        let mut states = [CLayoutState::Unchecked; MAX_ITEMS];
        return Some(
            x86_64_c_field_layout(module, name, target, &mut states, constants)?.alignment,
        );
    }
    let (leaf, through_array) = resolve_layout_leaf(module, name, target, LayoutTypeContext::Query, None).ok()?;
    if through_array {
        resolve_module_type_size(module, name, target, constants)?;
    }
    match leaf {
        ResolvedSourceType::Scalar("bool") | ResolvedSourceType::Unit => Some(1),
        ResolvedSourceType::Enum(declaration)
            if declaration.hosted_data_layout.is_none() && matches!(
                declaration.representation,
                crate::EnumRepresentation::Integer(crate::IntegerType::U8 | crate::IntegerType::I8)
                    | crate::EnumRepresentation::Native { bytes: 0 | 1 }
                    | crate::EnumRepresentation::Transparent
            ) =>
        {
            Some(declaration.minimum_alignment())
        }
        ResolvedSourceType::Struct { declaration, .. } if declaration.fields().is_empty() => {
            Some(declaration.minimum_alignment())
        }
        _ => None,
    }
}

pub(crate) fn resolve_module_field_offset<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    module: &Module<'_, MAX_ITEMS, MAX_PARAMETERS>,
    name: &str,
    fields: &str,
    target: TargetLayout,
    constants: &dyn Fn(&str) -> Option<u128>,
) -> Option<u128> {
    if target.c_data_layout != CDataLayout::X86_64 {
        return None;
    }
    let ResolvedSourceType::Struct { index, mut declaration } =
        resolve_module_type_name(module, name).ok()?
    else {
        return None;
    };
    let mut states = [CLayoutState::Unchecked; MAX_ITEMS];
    let mut struct_layout =
        x86_64_c_struct_layout(module, index, declaration, target, &mut states, constants)?;
    let mut path = crate::Lexer::new(fields);
    let mut total_offset = 0u128;
    loop {
        // A size and alignment can be known even when field order is not supported.
        if !declaration.c_repr && !declaration.repr_transparent && declaration.fields().len() > 1 {
            return None;
        }
        let member = path.next_token().ok()??;
        let index = if member.kind == crate::TokenKind::Integer {
            let index = member.tuple_field_index()?;
            if declaration.fields().get(index)?.as_ref()?.name.is_some() {
                return None;
            }
            index
        } else {
            let name = member.value_identifier()?.text;
            declaration
                .fields()
                .iter()
                .position(|field| field.is_some_and(|field| field.name == Some(name)))?
        };
        let member = declaration.fields().get(index)?.as_ref()?;
        let field_layout =
            x86_64_c_field_layout(module, member.ty.text, target, &mut states, constants)?;
        let offset = if declaration.repr_transparent {
            if field_layout.size == 0 && field_layout.alignment == 1 {
                struct_layout.size
            } else {
                0
            }
        } else {
            let mut offset = 0;
            for earlier in declaration.fields()[..index].iter().flatten() {
                let layout =
                    x86_64_c_field_layout(module, earlier.ty.text, target, &mut states, constants)?;
                offset = align_c_struct_size(offset, declaration.field_alignment(layout.alignment))?
                    .checked_add(layout.size)?;
            }
            align_c_struct_size(offset, declaration.field_alignment(field_layout.alignment))?
        };
        total_offset = total_offset.checked_add(offset)?;
        match path.next_token().ok()? {
            None => return Some(total_offset),
            Some(separator) if separator.kind == crate::TokenKind::Dot => {
                let ResolvedSourceType::Struct { index, declaration: nested } =
                    resolve_module_type_name(module, member.ty.text).ok()?
                else {
                    return None;
                };
                declaration = nested;
                struct_layout =
                    x86_64_c_struct_layout(module, index, nested, target, &mut states, constants)?;
            }
            Some(_) => return None,
        }
    }
}

fn indirection_byte_size<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    module: &Module<'_, MAX_ITEMS, MAX_PARAMETERS>,
    name: &str,
    target: TargetLayout,
    constants: &dyn Fn(&str) -> Option<u128>,
) -> Option<u128> {
    let (outer, _) =
        resolve_layout_leaf(module, name, target, LayoutTypeContext::Query, Some(constants)).ok()?;
    let pointee = match outer {
        ResolvedSourceType::RawPointer { pointee, .. }
        | ResolvedSourceType::Reference { pointee, .. } => pointee,
        _ => return None,
    };
    let pointee = resolve_module_type_name(module, pointee).ok()?;
    let words = if matches!(pointee, ResolvedSourceType::Str | ResolvedSourceType::Slice { .. }) {
        2
    } else {
        1
    };
    Some(u128::from(target.pointer_bits() / 8) * words)
}

fn scalar_byte_size(name: &str, pointer_bits: u8) -> Option<u128> {
    match name {
        "bool" => Some(1),
        "char" | "f32" => Some(4),
        "f64" => Some(8),
        _ => Some(u128::from(crate::IntegerType::from_name(name)?.bits(pointer_bits)? / 8)),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CStructLayout {
    size: u128,
    alignment: u128,
}

impl CStructLayout {
    fn array_layout(self, byte_size: impl FnOnce(u128) -> Option<u128>) -> Option<Self> {
        Some(Self {
            size: byte_size(self.size)?,
            alignment: self.alignment,
        })
    }
}

#[cfg(test)]
mod hosted_array_descriptor_tests {
    include!("hosted_array_descriptor_tests.rs");
}

#[cfg(test)]
pub(crate) use hosted_array_descriptor_tests::{ArrayDescriptor, ArrayDescriptors, DescriptorError};

#[derive(Clone, Copy)]
enum CLayoutState {
    Unchecked,
    Checking,
    Complete(CStructLayout),
}

fn align_c_struct_size(size: u128, alignment: u128) -> Option<u128> {
    let mask = alignment - 1;
    Some(size.checked_add(mask)? & !mask)
}

#[cfg(test)]
fn resolve_imported_array_layout_alias<
    'source,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    name: &str,
) -> Result<Option<ArrayDescriptor<'source>>, SemanticErrorKind> {
    let mut name = name;
    for _ in 0..=module.item_count() {
        let Some((identifier, false)) =
            crate::parser::flat_type_name(crate::parser::ungrouped_type(name))
        else {
            return Ok(None);
        };
        match module.type_item(identifier) {
            Some((_, Item::TypeAlias(alias))) => name = alias.target.text,
            Some(_) => return Ok(None),
            None => return Ok(module.bound_array_alias_for_test(identifier)),
        }
    }
    Err(SemanticErrorKind::CyclicTypeAlias)
}

fn x86_64_c_field_layout<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    module: &Module<'_, MAX_ITEMS, MAX_PARAMETERS>,
    name: &str,
    target: TargetLayout,
    states: &mut [CLayoutState; MAX_ITEMS],
    constants: &dyn Fn(&str) -> Option<u128>,
) -> Option<CStructLayout> {
    #[cfg(test)]
    if let Some(descriptor) = resolve_imported_array_layout_alias(module, name).ok()? {
        return descriptor.layout_for(target);
    }
    if let Some(payload) = crate::parser::prelude_option_payload(name) {
        return x86_64_optional_integer_record_layout(module, payload);
    }
    match resolve_module_type_name(module, name).ok()? {
        ResolvedSourceType::Scalar(name) | ResolvedSourceType::Float(name) => {
            let size = scalar_byte_size(name, target.pointer_bits())?;
            Some(CStructLayout { size, alignment: size })
        }
        ResolvedSourceType::Character => Some(CStructLayout { size: 4, alignment: 4 }),
        ResolvedSourceType::Unit => Some(CStructLayout { size: 0, alignment: 1 }),
        ResolvedSourceType::Str
        | ResolvedSourceType::Slice { .. }
        | ResolvedSourceType::Tuple { .. } => None,
        ResolvedSourceType::FunctionPointer(_) => {
            let size = u128::from(target.pointer_bits() / 8);
            Some(CStructLayout { size, alignment: size })
        }
        ResolvedSourceType::RawPointer { .. } | ResolvedSourceType::Reference { .. } => {
            let size = indirection_byte_size(module, name, target, constants)?;
            let alignment = u128::from(target.pointer_bits() / 8);
            Some(CStructLayout { size, alignment })
        }
        ResolvedSourceType::Enum(declaration) => {
            let layout = declaration
                .hosted_data_layout
                .or_else(|| declaration.hosted_fieldless_layout())?;
            Some(CStructLayout {
                size: layout.size,
                alignment: layout.alignment,
            })
        }
        ResolvedSourceType::Array { shape, alias_index, .. } => {
            if let Some(index) = alias_index {
                match states[index] {
                    CLayoutState::Checking => return None,
                    CLayoutState::Complete(layout) => return Some(layout),
                    CLayoutState::Unchecked => states[index] = CLayoutState::Checking,
                }
            }
            let element = x86_64_c_field_layout(module, shape.element, target, states, constants)?;
            let layout = element.array_layout(|element_size| {
                array_layout_byte_size(module, shape, element_size, target, constants)
            })?;
            if let Some(index) = alias_index {
                states[index] = CLayoutState::Complete(layout);
            }
            Some(layout)
        }
        ResolvedSourceType::Struct { index, declaration } => {
            x86_64_c_struct_layout(module, index, declaration, target, states, constants)
        }
        ResolvedSourceType::ExternalRecord(record) => record.layout,
        ResolvedSourceType::ExternalNominalEnum(_) => None,
    }
}

fn x86_64_optional_integer_record_layout<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    module: &Module<'_, MAX_ITEMS, MAX_PARAMETERS>,
    payload: &str,
) -> Option<CStructLayout> {
    if !module.resolves_prelude_option() {
        return None;
    }
    let record = module.external_record_declaration(payload)?;
    if !record.declaration.fields().iter().flatten().all(|field| {
        crate::IntegerType::from_name(crate::parser::ungrouped_type(field.ty.text)).is_some()
    }) {
        return None;
    }
    // Every bit pattern of the uniform integer fields is valid, so Option
    // needs a discriminant in addition to the aligned payload.
    let layout = record.layout?;
    let alignment = layout.alignment;
    let size = align_c_struct_size(layout.size.checked_add(1)?, alignment)?;
    (size <= i64::MAX as u128).then_some(CStructLayout { size, alignment })
}

fn x86_64_transparent_struct_layout<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    module: &Module<'_, MAX_ITEMS, MAX_PARAMETERS>,
    declaration: &crate::StructDeclaration<'_>,
    target: TargetLayout,
    states: &mut [CLayoutState; MAX_ITEMS],
    constants: &dyn Fn(&str) -> Option<u128>,
) -> Result<CStructLayout, SemanticError> {
    x86_64_transparent_struct_field_placement(declaration, |field| {
        x86_64_c_field_layout(module, field, target, states, constants)
    })
}

fn x86_64_transparent_struct_field_placement<'source>(
    declaration: &crate::StructDeclaration<'source>,
    mut field_layout: impl FnMut(&'source str) -> Option<CStructLayout>,
) -> Result<CStructLayout, SemanticError> {
    let mut layout = None;
    for field in declaration.fields().iter().flatten() {
        let span = field.ty.span;
        let field = field_layout(field.ty.text).ok_or(SemanticError {
            kind: SemanticErrorKind::UnsupportedStructFieldType,
            span,
        })?;
        if field.size == 0 && field.alignment == 1 {
            continue;
        }
        if layout.replace(field).is_some() {
            return Err(SemanticError {
                kind: SemanticErrorKind::TooManyTransparentLayoutFields,
                span,
            });
        }
    }
    Ok(layout.unwrap_or(CStructLayout { size: 0, alignment: 1 }))
}

fn x86_64_c_struct_layout<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    module: &Module<'_, MAX_ITEMS, MAX_PARAMETERS>,
    index: usize,
    declaration: &crate::StructDeclaration<'_>,
    target: TargetLayout,
    states: &mut [CLayoutState; MAX_ITEMS],
    constants: &dyn Fn(&str) -> Option<u128>,
) -> Option<CStructLayout> {
    if declaration.fields().is_empty() {
        return Some(CStructLayout {
            size: 0,
            alignment: declaration.minimum_alignment(),
        });
    }
    // With uniform field layouts, size and alignment are independent of field order.
    if !declaration.c_repr && !declaration.repr_transparent && declaration.fields().len() > 1 {
        return uniform_native_struct_layout(module, declaration, target);
    }
    match states[index] {
        CLayoutState::Checking => return None,
        CLayoutState::Complete(layout) => return Some(layout),
        CLayoutState::Unchecked => {}
    }
    states[index] = CLayoutState::Checking;
    if declaration.repr_transparent {
        let layout =
            x86_64_transparent_struct_layout(module, declaration, target, states, constants)
                .ok()?;
        states[index] = CLayoutState::Complete(layout);
        return Some(layout);
    }
    let layout = x86_64_struct_field_placement(declaration, |field| {
        x86_64_c_field_layout(module, field, target, states, constants)
    })?;
    states[index] = CLayoutState::Complete(layout);
    Some(layout)
}

fn uniform_native_struct_layout<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    module: &Module<'_, MAX_ITEMS, MAX_PARAMETERS>,
    declaration: &crate::StructDeclaration<'_>,
    target: TargetLayout,
) -> Option<CStructLayout> {
    uniform_struct_layout(declaration, |name| {
        match resolve_module_type_name(module, name).ok()? {
            ResolvedSourceType::Scalar(ty) | ResolvedSourceType::Float(ty) => {
                scalar_struct_field_layout(ty, target)
            }
            ResolvedSourceType::Character => scalar_struct_field_layout("char", target),
            ResolvedSourceType::ExternalRecord(record) => record.layout,
            _ => None,
        }
    })
}

fn scalar_struct_field_layout(name: &str, target: TargetLayout) -> Option<CStructLayout> {
    let size = scalar_byte_size(name, target.pointer_bits())?;
    Some(CStructLayout { size, alignment: size })
}

pub(crate) fn standalone_native_scalar_struct_layout(
    declaration: &crate::StructDeclaration<'_>,
    target: TargetLayout,
) -> Option<CStructLayout> {
    uniform_struct_layout(declaration, |name| {
        scalar_struct_field_layout(crate::parser::ungrouped_type(name), target)
    })
}

fn uniform_struct_layout<'source>(
    declaration: &crate::StructDeclaration<'source>,
    field_layout: impl Fn(&'source str) -> Option<CStructLayout>,
) -> Option<CStructLayout> {
    if declaration.repr_align.is_some() || declaration.repr_pack.is_some() {
        return None;
    }
    let mut fields = declaration.fields().iter().flatten();
    let field = field_layout(fields.next()?.ty.text)?;
    if !fields.all(|next| field_layout(next.ty.text) == Some(field)) {
        return None;
    }
    let size = field.size.checked_mul(declaration.fields().len() as u128)?;
    (size <= i64::MAX as u128).then_some(CStructLayout { size, alignment: field.alignment })
}

pub(crate) fn hosted_enum_payload_struct_layout<'source>(
    declaration: &crate::StructDeclaration<'source>,
    mut field_layout: impl FnMut(&'source str) -> Option<crate::parser::HostedEnumLayout>,
) -> Option<crate::parser::HostedEnumLayout> {
    let adapt_field_layout = |field| {
        let layout = field_layout(field)?;
        Some(CStructLayout {
            size: layout.size,
            alignment: layout.alignment,
        })
    };
    let layout = if declaration.repr_transparent {
        x86_64_transparent_struct_field_placement(declaration, adapt_field_layout).ok()?
    } else if declaration.c_repr || declaration.fields().len() == 1 {
        x86_64_struct_field_placement(declaration, adapt_field_layout)?
    } else {
        return None;
    };
    Some(crate::parser::HostedEnumLayout {
        size: layout.size,
        alignment: layout.alignment,
    })
}

fn x86_64_struct_field_placement<'source>(
    declaration: &crate::StructDeclaration<'source>,
    mut field_layout: impl FnMut(&'source str) -> Option<CStructLayout>,
) -> Option<CStructLayout> {
    let mut layout = CStructLayout {
        size: 0,
        alignment: declaration.minimum_alignment(),
    };
    for field in declaration.fields().iter().flatten() {
        let field = field_layout(field.ty.text)?;
        let alignment = declaration.field_alignment(field.alignment);
        layout.size = align_c_struct_size(layout.size, alignment)?.checked_add(field.size)?;
        layout.alignment = layout.alignment.max(alignment);
    }
    layout.size = align_c_struct_size(layout.size, layout.alignment)?;
    (layout.size <= i64::MAX as u128).then_some(layout)
}

fn scalar_dependency_shape(kind: ExprKind<'_>) -> bool {
    matches!(
        kind,
        ExprKind::Identifier(_)
            | ExprKind::Call { .. }
            | ExprKind::Integer(_)
            | ExprKind::Bool(_)
            | ExprKind::Char(_)
            | ExprKind::ByteChar(_)
            | ExprKind::IntegerAssociatedConstant { .. }
            | ExprKind::TypeLayout { .. }
            | ExprKind::Unary {
                operator: UnaryOperator::Negate | UnaryOperator::Not,
                ..
            }
            | ExprKind::Binary { .. }
            | ExprKind::Cast {
                target: crate::CastType::Integer(_),
                ..
            }
            | ExprKind::If { .. }
    )
}

fn const_statement_shape(kind: ExprKind<'_>) -> bool {
    matches!(
        kind,
        ExprKind::Unit
            | ExprKind::InlineConst { .. }
            | ExprKind::Sequence { .. }
            | ExprKind::Ascribe {
                target: crate::ScalarType::Integer(_) | crate::ScalarType::Bool,
                ..
            }
    )
}

fn contains_scalar_const_statements<const MAX_NODES: usize>(
    tree: &ExpressionTree<'_, MAX_NODES>,
) -> bool {
    let has_inline_const = tree
        .nodes()
        .iter()
        .flatten()
        .any(|expression| matches!(expression.kind, ExprKind::InlineConst { .. }));
    tree.nodes().iter().flatten().any(|expression| {
        let ExprKind::Sequence { first, .. } = expression.kind else {
            return false;
        };
        has_inline_const
            || tree
                .expression(first)
                .is_some_and(|statement| matches!(statement.kind, ExprKind::Ascribe { .. }))
    }) && tree.nodes().iter().flatten().all(|expression| {
        scalar_dependency_shape(expression.kind) || const_statement_shape(expression.kind)
    })
}

fn check_scalar_const_dependencies<
    'source,
    const MAX_CONSTANTS: usize,
    const MAX_EXPRESSION_NODES: usize,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    tree: &ExpressionTree<'_, MAX_EXPRESSION_NODES>,
    values: &ModuleConstantResolver<'_, 'source, MAX_CONSTANTS, MAX_ITEMS, MAX_PARAMETERS>,
    result_type: ScalarConstantType,
) -> Result<Option<&'source str>, SemanticError> {
    let module = values.module;
    let table = values.table;
    let has_const_statements = contains_scalar_const_statements(tree);
    let mut pending = None;
    let mut unresolved = None;
    for expression in tree.nodes().iter().flatten() {
        let (name, span) = match expression.kind {
            ExprKind::Identifier(name) => (name, expression.span),
            ExprKind::Call { callee, .. } => (
                const_call_parts(callee).0,
                Span {
                    start: expression.span.start,
                    end: expression.span.start + callee.len(),
                },
            ),
            kind if scalar_dependency_shape(kind)
                || (has_const_statements && const_statement_shape(kind)) =>
            {
                continue;
            }
            // Other expression forms may require their own lexical scopes.
            _ => return Ok(None),
        };
        match module
            .value_name(name)
            .and_then(|name| module.value_item(name))
        {
            Some(Item::Const(dependency))
                if matches!(expression.kind, ExprKind::Identifier(_))
                    && pending.is_none()
                    && table.get(dependency.name).is_none() =>
            {
                pending = Some(dependency.name);
            }
            Some(_) => {}
            None if matches!(expression.kind, ExprKind::Identifier(_))
                && module.imported_constant(name).is_some() => {}
            None => {
                unresolved.get_or_insert(span);
            }
        }
    }
    if let Some(span) = unresolved {
        return Err(SemanticError {
            kind: SemanticErrorKind::UnresolvedConstantName,
            span,
        });
    }
    let _ = check_scalar_constant_types(
        tree,
        Some(module),
        result_type,
        has_const_statements.then_some(values.target.pointer_bits()),
        &|_| None,
    )?;
    Ok(pending.or_else(|| unavailable_scalar_const_helper_dependency(tree, values)))
}

fn scan_scalar_const_references<
    'module,
    'source,
    const MAX_CONSTANTS: usize,
    const MAX_NODES: usize,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    tree: &ExpressionTree<'_, MAX_NODES>,
    values: &ModuleConstantResolver<'module, 'source, MAX_CONSTANTS, MAX_ITEMS, MAX_PARAMETERS>,
    is_local: impl Fn(&str) -> bool,
    functions: &mut [Option<&'module crate::Function<'source, MAX_PARAMETERS>>; MAX_ITEMS],
) -> Option<&'source str> {
    let module = values.module;
    let table = values.table;
    let expressions = tree.nodes().iter().flatten();
    if !expressions
        .clone()
        .all(|expression| scalar_dependency_shape(expression.kind))
    {
        return None;
    }
    for expression in expressions {
        match expression.kind {
            ExprKind::Identifier(name) if !is_local(name) => {
                if let Some(Item::Const(constant)) = module
                    .value_name(name)
                    .and_then(|name| module.value_item(name))
                    && table.get(constant.name).is_none()
                {
                    return Some(constant.name);
                }
            }
            ExprKind::TypeLayout { query } => {
                if query.value(values, values.target.pointer_bits()).is_none()
                    && let Some(dependency) = values.layout_dependency.take()
                {
                    return Some(dependency);
                }
            }
            ExprKind::Call { callee, .. } if !is_local(callee) => {
                if let Some(function) = find_declared_const_function(module, callee)
                    && functions
                        .iter()
                        .flatten()
                        .all(|queued| queued.name != function.name)
                    && let Some(slot) = functions.iter_mut().find(|slot| slot.is_none())
                {
                    *slot = Some(function);
                }
            }
            _ => {}
        }
    }
    None
}

fn scoped_builtin_names<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    module: &Module<'_, MAX_ITEMS, MAX_PARAMETERS>,
    path: &str,
    is_local: impl Fn(&str) -> bool,
) -> crate::expression::BuiltinNames {
    let mut names = module.builtin_names(path);
    if let Some((name, false)) = crate::parser::flat_type_name(path)
        && is_local(name)
    {
        names.function = None;
    }
    names
}

fn unavailable_scalar_const_helper_dependency<
    'source,
    const MAX_CONSTANTS: usize,
    const MAX_NODES: usize,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    tree: &ExpressionTree<'_, MAX_NODES>,
    values: &ModuleConstantResolver<'_, 'source, MAX_CONSTANTS, MAX_ITEMS, MAX_PARAMETERS>,
) -> Option<&'source str> {
    let module = values.module;
    // A helper is inspected once per pass. Calls may be recursive even when
    // the constants they read form an acyclic dependency graph.
    let mut functions = [None; MAX_ITEMS];
    if let Some(dependency) =
        scan_scalar_const_references(tree, values, |_| false, &mut functions)
    {
        return Some(dependency);
    }
    'helpers: for index in 0..functions.len() {
        let Some(function) = functions[index] else {
            break;
        };
        let Ok(body) = function.parse_body::<MAX_PARAMETERS>() else {
            continue;
        };
        if !body
            .statements()
            .iter()
            .flatten()
            .all(|statement| match *statement {
                crate::BodyStatement::Loop(index) => body.while_loops()[index]
                    .as_ref()
                    .is_some_and(|loop_statement| {
                        loop_statement.operations().iter().flatten().all(|operation| {
                            matches!(
                                operation,
                                crate::LoopOperation::Local(_)
                                    | crate::LoopOperation::Assignment(_)
                                    | crate::LoopOperation::Expression(_)
                                    | crate::LoopOperation::Break
                                    | crate::LoopOperation::Continue
                                    | crate::LoopOperation::Return(_)
                            )
                        })
                    }),
                _ => true,
            })
        {
            continue;
        }
        let locals = body.locals();
        let is_local = |visible: usize, name: &str| {
            function
                .parameters()
                .iter()
                .flatten()
                .any(|parameter| parameter.name == name)
                || locals[..visible]
                    .iter()
                    .flatten()
                    .any(|local| local.name == name)
        };
        let no_inner_binding = |_: &str| false;
        let scalar_types = |name: &str| resolve_expression_scalar_type(module, name);
        let mut visible = 0;
        for statement in body.statements().iter().flatten() {
            let mut scan = |source: &str, condition: bool, inner: &ConstLexicalBinding<'_>| {
                let is_visible = |name: &str| is_local(visible, name) || inner(name);
                let builtin_names = |path: &str| scoped_builtin_names(module, path, is_visible);
                let parser =
                    crate::ExpressionParser::<MAX_CONST_FUNCTION_EXPRESSION_NODES>::new(source)
                        .with_builtin_names(&builtin_names)
                        .with_module_scalar_types(&scalar_types);
                let expression = if condition { parser.parse_condition() } else { parser.parse() }
                    .ok()?;
                scan_scalar_const_references(&expression, values, is_visible, &mut functions)
            };
            let (dependency, ends_path) = match *statement {
                crate::BodyStatement::Local(index) => {
                    let Some(local) = locals[index] else {
                        continue;
                    };
                    let dependency = scan(local.initializer, false, &no_inner_binding);
                    visible = index + 1;
                    (dependency, false)
                }
                crate::BodyStatement::Assignment(index) => {
                    let Some(assignment) = body.assignments()[index] else {
                        continue;
                    };
                    (scan(assignment.value, false, &no_inner_binding), false)
                }
                crate::BodyStatement::Expression(index) => {
                    let Some(statement) = body.expression_statements()[index] else {
                        continue;
                    };
                    (scan(statement.expression, false, &no_inner_binding), false)
                }
                crate::BodyStatement::Return(index) => {
                    let Some(return_statement) = body.returns()[index] else {
                        continue;
                    };
                    (scan(return_statement.value, false, &no_inner_binding), true)
                }
                crate::BodyStatement::ConditionalReturn(index) => {
                    let Some(branch) = body.conditional_returns()[index] else {
                        continue;
                    };
                    (
                        scan(branch.condition, true, &no_inner_binding)
                            .or_else(|| scan(branch.value, false, &no_inner_binding)),
                        false,
                    )
                }
                crate::BodyStatement::ConditionalReturnElse(index) => {
                    let Some(conditional) = body.conditional_return_elses()[index] else {
                        continue;
                    };
                    let dependency = conditional.branches().iter().flatten().find_map(|branch| {
                        scan(branch.condition, true, &no_inner_binding)
                            .or_else(|| scan(branch.value, false, &no_inner_binding))
                    });
                    (
                        dependency.or_else(|| scan(conditional.else_value?.value, false, &no_inner_binding)),
                        conditional.else_value.is_some(),
                    )
                }
                crate::BodyStatement::ConditionalAssignment(index) => {
                    let Some(conditional) = body.conditional_assignments()[index].as_ref() else {
                        continue;
                    };
                    let mut all_return = true;
                    for branch in conditional.branches().iter().flatten() {
                        if let Some(dependency) = scan(branch.condition, true, &no_inner_binding) {
                            return Some(dependency);
                        }
                        let (dependency, returns) =
                            scan_const_branch_actions(branch.actions(), &mut scan);
                        if dependency.is_some() {
                            return dependency;
                        }
                        all_return &= returns;
                    }
                    let (dependency, fallback_returns) =
                        scan_const_branch_actions(conditional.else_actions(), &mut scan);
                    (dependency, all_return && fallback_returns)
                }
                crate::BodyStatement::Loop(index) => {
                    let Some(loop_statement) = body.while_loops()[index].as_ref() else {
                        continue;
                    };
                    if let Some(guard) = loop_statement.condition
                        && let Some(dependency) = scan(guard, true, &no_inner_binding)
                    {
                        return Some(dependency);
                    }
                    scan_const_loop_operations(loop_statement, &mut scan)
                }
            };
            if dependency.is_some() {
                return dependency;
            }
            if ends_path {
                continue 'helpers;
            }
        }
        let builtin_names =
            |path: &str| scoped_builtin_names(module, path, |name| is_local(locals.len(), name));
        if let Ok(tail) = crate::ExpressionParser::<MAX_CONST_FUNCTION_EXPRESSION_NODES>::new(
            body.tail_expression,
        )
        .with_builtin_names(&builtin_names)
        .with_module_scalar_types(&scalar_types)
        .parse()
            && let Some(dependency) = scan_scalar_const_references(
                &tail,
                values,
                |name| is_local(locals.len(), name),
                &mut functions,
            )
        {
            return Some(dependency);
        }
    }
    None
}

type ConstLexicalBinding<'scope> = dyn Fn(&str) -> bool + Sync + 'scope;

fn scan_const_branch_actions<'source>(
    actions: &[Option<crate::ConditionalAssignmentAction<'_>>],
    mut scan: impl FnMut(&str, bool, &ConstLexicalBinding<'_>) -> Option<&'source str>,
) -> (Option<&'source str>, bool) {
    for (index, action) in actions.iter().enumerate() {
        let Some(action) = action else {
            continue;
        };
        let (source, returns) = match action {
            crate::ConditionalAssignmentAction::Local(local) => (local.initializer, false),
            crate::ConditionalAssignmentAction::Assignment(assignment) => (assignment.value, false),
            crate::ConditionalAssignmentAction::Expression(statement) => (statement.expression, false),
            crate::ConditionalAssignmentAction::Return(statement) => (statement.value, true),
        };
        let dependency = scan(source, false, &|name| {
            actions[..index].iter().flatten().any(|action| {
                matches!(action, crate::ConditionalAssignmentAction::Local(local) if local.name == name)
            })
        });
        if dependency.is_some() || returns {
            return (dependency, returns);
        }
    }
    (None, false)
}

fn scan_const_loop_operations<'source>(
    loop_statement: &crate::WhileLoop<'_>,
    mut scan: impl FnMut(&str, bool, &ConstLexicalBinding<'_>) -> Option<&'source str>,
) -> (Option<&'source str>, bool) {
    let operations = loop_statement.operations();
    for (index, operation) in operations.iter().enumerate() {
        let Some(operation) = operation else {
            continue;
        };
        let (source, returns) = match operation {
            crate::LoopOperation::Local(local) => (local.initializer, false),
            crate::LoopOperation::Assignment(assignment) => (assignment.value, false),
            crate::LoopOperation::Expression(statement) => (statement.expression, false),
            crate::LoopOperation::Return(statement) => (statement.value, true),
            _ => break,
        };
        let dependency = scan(source, false, &|name| {
            operations[..index].iter().flatten().any(|operation| {
                matches!(operation, crate::LoopOperation::Local(local) if local.name == name)
            })
        });
        if dependency.is_some() || returns {
            return (dependency, returns && loop_statement.condition.is_none());
        }
    }
    (None, false)
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ScalarConstantType {
    Integer(Option<crate::IntegerType>),
    Bool,
    Char,
}

impl ScalarConstantType {
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "bool" => Some(Self::Bool),
            "char" => Some(Self::Char),
            _ => crate::IntegerType::from_name(name).map(|ty| Self::Integer(Some(ty))),
        }
    }

    fn common_type(self, other: Self) -> Option<Self> {
        match (self, other) {
            (Self::Integer(None), ty @ Self::Integer(_))
            | (ty @ Self::Integer(_), Self::Integer(None)) => Some(ty),
            (left, right) if left == right => Some(left),
            _ => None,
        }
    }
}

fn check_scalar_binary_operator(
    operator: BinaryOperator,
    left: Option<ScalarConstantType>,
    left_span: Span,
    right: Option<ScalarConstantType>,
    right_span: Span,
) -> Result<Option<ScalarConstantType>, SemanticError> {
    let operands = [(left, left_span), (right, right_span)];
    if matches!(
        operator,
        BinaryOperator::LogicalAnd | BinaryOperator::LogicalOr
    ) {
        for (operand, span) in operands {
            if operand != Some(ScalarConstantType::Bool) {
                return Err(SemanticError {
                    kind: SemanticErrorKind::ExpectedBooleanOperand,
                    span,
                });
            }
        }
        return Ok(Some(ScalarConstantType::Bool));
    }
    let comparison = matches!(
        operator,
        BinaryOperator::Equal
            | BinaryOperator::NotEqual
            | BinaryOperator::Less
            | BinaryOperator::LessEqual
            | BinaryOperator::Greater
            | BinaryOperator::GreaterEqual
    );
    let bitwise = matches!(
        operator,
        BinaryOperator::BitAnd | BinaryOperator::BitOr | BinaryOperator::BitXor
    );
    for (operand, span) in operands {
        let permitted = match operand {
            None | Some(ScalarConstantType::Integer(_)) => true,
            Some(ScalarConstantType::Bool) => comparison || bitwise,
            Some(ScalarConstantType::Char) => comparison,
        };
        if !permitted {
            return Err(SemanticError {
                kind: if comparison || bitwise {
                    SemanticErrorKind::IncompatibleScalarBinaryOperands
                } else {
                    SemanticErrorKind::ExpectedIntegerBinaryOperand
                },
                span,
            });
        }
    }
    if matches!(
        operator,
        BinaryOperator::ShiftLeft | BinaryOperator::ShiftRight
    ) {
        return Ok(left);
    }
    let common_type = match left.zip(right) {
        Some((left, right)) => Some(left.common_type(right).ok_or(SemanticError {
            kind: SemanticErrorKind::IncompatibleScalarBinaryOperands,
            span: right_span,
        })?),
        None => None,
    };
    Ok(if comparison {
        Some(ScalarConstantType::Bool)
    } else {
        common_type
    })
}

fn infer_scalar_literal_type(kind: ExprKind<'_>) -> Option<ScalarConstantType> {
    use crate::IntegerType;

    match kind {
        ExprKind::Integer(literal) => Some(ScalarConstantType::Integer(
            literal.suffix.and_then(IntegerType::from_name),
        )),
        ExprKind::Bool(_) => Some(ScalarConstantType::Bool),
        ExprKind::Char(_) => Some(ScalarConstantType::Char),
        ExprKind::ByteChar(_) => Some(ScalarConstantType::Integer(Some(IntegerType::U8))),
        _ => None,
    }
}

fn check_scalar_constant_types<
    const MAX_NODES: usize,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    tree: &ExpressionTree<'_, MAX_NODES>,
    module: Option<&Module<'_, MAX_ITEMS, MAX_PARAMETERS>>,
    result_type: ScalarConstantType,
    literal_pointer_bits: Option<u8>,
    local_type: &dyn Fn(&str) -> Option<ScalarConstantType>,
) -> Result<Option<ScalarConstantType>, SemanticError> {
    use crate::IntegerType;

    let declaration = |name| {
        let module = module?;
        module.value_name(name).and_then(|name| module.value_item(name))
    };
    let declared_type = |text| {
        module
            .and_then(|module| resolve_module_scalar_type_name(module, text).ok())
            .and_then(ScalarConstantType::from_name)
            .or_else(|| ScalarConstantType::from_name(text))
    };
    // In this scalar subset, the parser appends parents after their operands.
    let mut types: [Option<ScalarConstantType>; MAX_NODES] = [None; MAX_NODES];
    for (index, expression) in tree.nodes().iter().enumerate() {
        let Some(expression) = expression else {
            continue;
        };
        let type_of = |id: ExprId| types.get(id.index()).copied().flatten();
        let operand_span = |id| {
            tree.expression(id)
                .map_or(expression.span, |operand| operand.span)
        };
        let inferred = match expression.kind {
            ExprKind::Identifier(name) => match local_type(name).or_else(|| {
                module?.imported_constant(name)?;
                Some(ScalarConstantType::Integer(Some(IntegerType::Usize)))
            }) {
                Some(ty) => Some(ty),
                None => match declaration(name) {
                    Some(Item::Const(constant) | Item::Static(constant)) => {
                        declared_type(constant.ty.text)
                    }
                    None if crate::parser::flat_type_name(name).is_some() => {
                        return Err(SemanticError {
                            kind: SemanticErrorKind::UnresolvedConstantName,
                            span: expression.span,
                        });
                    }
                    _ => None,
                },
            },
            ExprKind::Call {
                callee,
                arguments,
                argument_count,
            } => {
                let function = if local_type(const_call_parts(callee).0).is_some() {
                    None
                } else {
                    module.and_then(|module| find_declared_const_function(module, callee))
                }
                .ok_or(SemanticError {
                        kind: SemanticErrorKind::InvalidScalarConstCallTarget,
                        span: Span {
                            start: expression.span.start,
                            end: expression.span.start + callee.len(),
                        },
                    })?;
                const_call_argument(function, callee, literal_pointer_bits).map_err(|kind| SemanticError {
                    kind,
                    span: expression.span,
                })?;
                if function.parameter_count() != argument_count {
                    return Err(SemanticError {
                        kind: SemanticErrorKind::ScalarConstCallArityMismatch,
                        span: expression.span,
                    });
                }
                for (argument, parameter) in arguments[..argument_count]
                    .iter()
                    .flatten()
                    .zip(function.parameters().iter().flatten())
                {
                    if let Some(actual) = type_of(*argument)
                        && let Some(expected) = declared_type(parameter.ty.text)
                        && actual.common_type(expected).is_none()
                    {
                        return Err(SemanticError {
                            kind: SemanticErrorKind::ScalarConstCallArgumentTypeMismatch,
                            span: operand_span(*argument),
                        });
                    }
                }
                function.return_type.and_then(|ty| declared_type(ty.text))
            }
            ExprKind::Integer(_) | ExprKind::Bool(_) | ExprKind::Char(_) | ExprKind::ByteChar(_) => {
                infer_scalar_literal_type(expression.kind)
            }
            ExprKind::IntegerAssociatedConstant {
                integer_type,
                constant,
            } => Some(ScalarConstantType::Integer(Some(
                constant.result_type(integer_type),
            ))),
            ExprKind::TypeLayout { .. } => Some(ScalarConstantType::Integer(Some(IntegerType::Usize))),
            ExprKind::Unary { operator, operand } => {
                let ty = type_of(operand);
                if operator == UnaryOperator::Negate
                    && matches!(ty, Some(ScalarConstantType::Integer(Some(ty))) if !ty.is_signed())
                {
                    return Err(SemanticError {
                        kind: SemanticErrorKind::NegationRequiresSignedInteger,
                        span: operand_span(operand),
                    });
                }
                ty.filter(|ty| {
                    matches!(ty, ScalarConstantType::Integer(_))
                        || (operator == UnaryOperator::Not && *ty == ScalarConstantType::Bool)
                })
            }
            ExprKind::Ascribe { operand, target } if literal_pointer_bits.is_some() => {
                let annotation = match target {
                    crate::ScalarType::Integer(ty) => Some(ScalarConstantType::Integer(Some(ty))),
                    crate::ScalarType::Bool => Some(ScalarConstantType::Bool),
                    _ => None,
                };
                if annotation.is_some_and(|expected| {
                    type_of(operand).is_none_or(|actual| actual.common_type(expected).is_none())
                }) {
                    return Err(SemanticError {
                        kind: SemanticErrorKind::ConstBindingTypeMismatch,
                        span: operand_span(operand),
                    });
                }
                annotation
            }
            ExprKind::Cast {
                target: crate::CastType::Integer(ty),
                ..
            } => Some(ScalarConstantType::Integer(Some(ty))),
            ExprKind::InlineConst { operand }
            | ExprKind::Sequence { then: operand, .. } => type_of(operand),
            ExprKind::Binary {
                operator,
                left,
                right,
            } => check_scalar_binary_operator(
                operator,
                type_of(left),
                operand_span(left),
                type_of(right),
                operand_span(right),
            )?,
            ExprKind::If {
                condition,
                then_branch,
                else_branch,
            } => {
                if type_of(condition).is_some_and(|ty| ty != ScalarConstantType::Bool) {
                    return Err(SemanticError {
                        kind: SemanticErrorKind::ExpectedBooleanCondition,
                        span: operand_span(condition),
                    });
                }
                let arms = type_of(then_branch).zip(type_of(else_branch));
                match arms {
                    Some((left, right)) => Some(left.common_type(right).ok_or(SemanticError {
                        kind: SemanticErrorKind::ConditionalConstantTypeMismatch,
                        span: operand_span(else_branch),
                    })?),
                    None => None,
                }
            }
            _ => None,
        };
        if index == tree.root().index()
            && inferred.is_some_and(|ty| ty.common_type(result_type).is_none())
        {
            let kind = match expression.kind {
                ExprKind::If { .. } => {
                    Some(SemanticErrorKind::ConditionalConstantResultTypeMismatch)
                }
                ExprKind::InlineConst { .. } if contains_scalar_const_statements(tree) => {
                    Some(SemanticErrorKind::ConstBlockResultTypeMismatch)
                }
                _ => None,
            };
            if let Some(kind) = kind {
                return Err(SemanticError { kind, span: expression.span });
            }
        }
        types[index] = inferred;
    }
    if let Some(pointer_bits) = literal_pointer_bits {
        check_const_statement_literal_ranges(
            tree,
            &types,
            result_type,
            pointer_bits,
            &|name, index| {
                let function = find_declared_const_function(module?, name)?;
                let parameter = function.parameters().get(index)?.as_ref()?;
                match declared_type(parameter.ty.text)? {
                    ScalarConstantType::Integer(ty) => ty,
                    _ => None,
                }
            },
        )?;
    }
    Ok(types[tree.root().index()])
}

fn check_const_statement_literal_ranges<const MAX_NODES: usize>(
    tree: &ExpressionTree<'_, MAX_NODES>,
    types: &[Option<ScalarConstantType>; MAX_NODES],
    result_type: ScalarConstantType,
    pointer_bits: u8,
    parameter_integer_type: &dyn Fn(&str, usize) -> Option<crate::IntegerType>,
) -> Result<(), SemanticError> {
    use crate::IntegerType;

    let known_type = |id: ExprId| match types[id.index()] {
        Some(ScalarConstantType::Integer(ty)) => ty,
        _ => None,
    };
    let mut contexts = [None; MAX_NODES];
    if let ScalarConstantType::Integer(Some(ty)) = result_type {
        contexts[tree.root().index()] = Some((ty, false));
    }
    // The type pass visits operands first. Propagate their contextual widths in reverse.
    for (index, expression) in tree.nodes().iter().enumerate().rev() {
        let Some(expression) = expression else {
            continue;
        };
        let (context_type, directly_negated) = contexts[index].unwrap_or((IntegerType::I32, false));
        let ty = match types[index] {
            Some(ScalarConstantType::Integer(Some(ty))) => ty,
            _ => context_type,
        };
        let mut expect = |id: ExprId, ty: IntegerType, directly_negated: bool| {
            if !matches!(types[id.index()], Some(ScalarConstantType::Integer(_))) {
                return Ok(());
            }
            let slot = &mut contexts[id.index()];
            let mut negated_in_all_uses = directly_negated;
            if let Some((prior_type, prior_negated)) = *slot {
                if prior_type != ty {
                    return Err(SemanticError {
                        kind: SemanticErrorKind::IncompatibleScalarBinaryOperands,
                        span: tree
                            .expression(id)
                            .map_or(expression.span, |operand| operand.span),
                    });
                }
                negated_in_all_uses &= prior_negated;
            }
            *slot = Some((ty, negated_in_all_uses));
            Ok(())
        };
        match expression.kind {
            ExprKind::Integer(literal) => {
                let bits = ty.bits(pointer_bits).ok_or(SemanticError {
                    kind: SemanticErrorKind::UnsupportedConstantType,
                    span: expression.span,
                })?;
                let maximum = if ty.is_signed() {
                    signed_maximum(bits) as u128 + u128::from(directly_negated)
                } else {
                    signed_mask(bits)
                };
                if literal.value > maximum {
                    return Err(SemanticError {
                        kind: SemanticErrorKind::ConstantOutOfRange,
                        span: expression.span,
                    });
                }
            }
            ExprKind::Unary { operator, operand } => {
                let negated = operator == UnaryOperator::Negate;
                if negated && !ty.is_signed() {
                    return Err(SemanticError {
                        kind: SemanticErrorKind::NegationRequiresSignedInteger,
                        span: expression.span,
                    });
                }
                expect(operand, ty, negated)?;
            }
            ExprKind::Binary { operator, left, right } => {
                let (left_type, right_type) = match operator {
                    BinaryOperator::ShiftLeft | BinaryOperator::ShiftRight => {
                        (ty, known_type(right).unwrap_or(IntegerType::I32))
                    }
                    BinaryOperator::Equal
                    | BinaryOperator::NotEqual
                    | BinaryOperator::Less
                    | BinaryOperator::LessEqual
                    | BinaryOperator::Greater
                    | BinaryOperator::GreaterEqual => {
                        let operand = known_type(left)
                            .or(known_type(right))
                            .unwrap_or(IntegerType::I32);
                        (operand, operand)
                    }
                    _ => (ty, ty),
                };
                expect(left, left_type, false)?;
                expect(right, right_type, false)?;
            }
            ExprKind::Cast {
                operand,
                target: crate::CastType::Integer(target),
            } => {
                let source_type = known_type(operand)
                    .unwrap_or_else(|| default_integer_cast_source_type(tree, operand, target));
                expect(operand, source_type, false)?;
            }
            ExprKind::Ascribe {
                operand,
                target: crate::ScalarType::Integer(annotation),
            } => expect(operand, annotation, false)?,
            ExprKind::If { then_branch, else_branch, .. } => {
                expect(then_branch, ty, false)?;
                expect(else_branch, ty, false)?;
            }
            ExprKind::InlineConst { operand } | ExprKind::Sequence { then: operand, .. } => {
                expect(operand, ty, false)?;
            }
            ExprKind::Call {
                callee,
                arguments,
                argument_count,
            } => {
                for (index, argument) in arguments[..argument_count].iter().enumerate() {
                    if let (Some(argument), Some(ty)) =
                        (argument, parameter_integer_type(callee, index))
                    {
                        expect(*argument, ty, false)?;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

enum ModuleConstantEvaluation<'source> {
    Value(Constant<'source>),
    Awaiting(&'source str),
}

pub(crate) fn enum_variant_operand(
    text: &str,
) -> Option<(&str, &str, crate::parser::EnumVariantForm)> {
    use crate::parser::EnumVariantForm;

    let mut tokens = crate::Lexer::new(text);
    let first = tokens.next_token().ok()??;
    if tokens.next_token().ok()??.kind != crate::TokenKind::PathSeparator {
        return None;
    }
    let member = tokens.next_token().ok()??;
    let (type_end, variant) = if matches!(first.text, "self" | "crate") {
        if tokens.next_token().ok()??.kind != crate::TokenKind::PathSeparator {
            return None;
        }
        (member.span.end, tokens.next_token().ok()??)
    } else {
        (first.span.end, member)
    };
    let variant = variant.value_identifier()?;
    let form = if let Some(opening) = tokens.next_token().ok()? {
        let (form, closing) = EnumVariantForm::delimited_by(opening.kind)?;
        if tokens.next_token().ok()??.kind != closing || tokens.next_token().ok()?.is_some() {
            return None;
        }
        form
    } else {
        EnumVariantForm::Unit
    };
    Some((text.get(first.span.start..type_end)?, variant.text, form))
}

fn resolve_enum_variant_casts<
    'source,
    const MAX_EXPRESSION_NODES: usize,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    tree: &mut ExpressionTree<'source, MAX_EXPRESSION_NODES>,
    source_start: usize,
) -> Result<(), SemanticError> {
    for index in 0..tree.nodes().len() {
        let Some(expression) = tree.nodes()[index] else { continue };
        let ExprKind::Cast { operand, target: crate::CastType::Integer(_) } = expression.kind else {
            continue;
        };
        let Some(source) = tree.expression(operand).copied() else { continue };
        let ExprKind::Identifier(path) = source.kind else { continue };
        let (declaration, variant, form) = if let Some((name, variant, form)) =
            enum_variant_operand(path)
        {
            let Ok(ResolvedSourceType::Enum(declaration)) = resolve_module_type_name(module, name)
            else {
                continue;
            };
            (declaration, variant, form)
        } else if let Some((declaration, variant)) = module.imported_enum_variant(path) {
            (declaration, variant, crate::parser::EnumVariantForm::Unit)
        } else {
            continue;
        };
        let span = Span {
            start: source_start + source.span.start,
            end: source_start + source.span.end,
        };
        let invalid_cast = SemanticError {
            kind: SemanticErrorKind::EnumVariantCastRequiresFieldlessEnum,
            span,
        };
        if !declaration.allows_numeric_discriminant_cast() {
            return Err(invalid_cast);
        }
        let (integer_type, bits, declared_form) =
            declaration
                .variant_discriminant(variant)
                .ok_or(SemanticError {
                    kind: SemanticErrorKind::UnknownEnumVariant,
                    span,
                })?;
        if form != crate::parser::EnumVariantForm::Record && form != declared_form {
            return Err(SemanticError {
                kind: SemanticErrorKind::InvalidEnumVariantConstructor,
                span,
            });
        }
        tree.replace_kind(
            operand,
            ExprKind::IntegerAssociatedConstant {
                integer_type,
                constant: crate::expression::IntegerAssociatedConstant::EnumDiscriminant { bits },
            },
        )
        .map_err(|kind| SemanticError { kind: SemanticErrorKind::Expression(kind), span })?;
    }
    Ok(())
}

fn type_layout_error<R: ConstantResolver>(
    query: crate::expression::TypeLayoutQuery<'_>,
    resolver: &R,
    target: TargetLayout,
) -> Option<(SemanticErrorKind, Span)> {
    if let Some(span) = query.relative_core.filter(|_| !resolver.resolves_external_core()) {
        return Some((SemanticErrorKind::ShadowedCoreLayoutPath, span));
    }
    if query.value(resolver, target.pointer_bits()).is_some() {
        return None;
    }
    let kind = match query.kind {
        crate::expression::LayoutQueryKind::Size => SemanticErrorKind::UnsupportedSizeOfType,
        crate::expression::LayoutQueryKind::Alignment => SemanticErrorKind::UnsupportedAlignOfType,
        crate::expression::LayoutQueryKind::FieldOffset(_) => {
            SemanticErrorKind::UnsupportedOffsetOfField
        }
    };
    Some((kind, query.operand_span))
}

fn evaluate_module_constant<
    'source,
    const MAX_CONSTANTS: usize,
    const MAX_EXPRESSION_NODES: usize,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    constant: &crate::ConstItem<'source>,
    table: &ConstantTable<'source, MAX_CONSTANTS>,
    target: TargetLayout,
    allow_deferral: bool,
) -> Result<ModuleConstantEvaluation<'source>, SemanticError> {
    let (ty, anonymous_unit) = resolve_module_type_name(module, constant.ty.text)
        .and_then(|ty| match ty {
            ResolvedSourceType::Scalar(name) => Ok((name, false)),
            ResolvedSourceType::Unit if constant.name == "_" => Ok(("bool", true)),
            _ => Err(SemanticErrorKind::UnknownScalarTypeAliasTarget),
        })
        .map_err(|kind| SemanticError {
            kind: if kind == SemanticErrorKind::UnknownScalarTypeAliasTarget {
                SemanticErrorKind::UnsupportedConstantType
            } else {
                kind
            },
            span: constant.ty.span,
        })?;
    let result = |ty, value| {
        ModuleConstantEvaluation::Value(Constant {
            name: constant.name,
            ty,
            value,
            span: Span {
                start: constant.name_span.start,
                end: constant.initializer_span.end,
            },
        })
    };
    if anonymous_unit
        && crate::parser::is_unit_type(crate::parser::ungrouped_type(constant.initializer))
    {
        return Ok(result("()", 0));
    }

    let integer_type = crate::IntegerType::from_name(ty);
    let scalar_types = |name: &str| resolve_expression_scalar_type(module, name);
    let builtin_names = |name: &str| module.builtin_names(name);
    let binding_conflicts = |name: &str| module.binding_conflicts_with_value(name);
    let value_types = |expression: &ExprKind<'_>| {
        let ty = match *expression {
            ExprKind::Identifier(name) => {
                let Item::Const(declaration) = module.value_item(module.value_name(name)?)? else {
                    return None;
                };
                declaration.ty
            }
            ExprKind::Call { callee, .. } => {
                let name = module.value_name(const_call_parts(callee).0)?;
                let Item::Function(function) = module.value_item(name)? else {
                    return None;
                };
                function.return_type?
            }
            _ => return None,
        };
        scalar_types(ty.text).filter(|ty| {
            matches!(ty, crate::ScalarType::Integer(_) | crate::ScalarType::Bool)
        })
    };
    let mode = if anonymous_unit {
        crate::expression::ModuleInitializerMode::AnonymousUnit {
            external_core: module.resolves_external_core(),
        }
    } else {
        crate::expression::ModuleInitializerMode::Scalar
    };
    let mut tree = crate::ExpressionParser::<MAX_EXPRESSION_NODES>::new(constant.initializer)
        .with_local_const_generic_calls()
        .with_configuration_target(target)
        .with_value_binding_conflicts(&binding_conflicts)
        .with_const_binding_statements(&value_types)
        .parse_module_initializer(Some(&scalar_types), Some(&builtin_names), mode)
        .map_err(|error| SemanticError {
            kind: SemanticErrorKind::Expression(error.kind),
            span: Span {
                start: constant.initializer_span.start + error.span.start,
                end: constant.initializer_span.start + error.span.end,
            },
        })?;
    resolve_enum_variant_casts(module, &mut tree, constant.initializer_span.start)?;
    let values = ModuleConstantResolver {
        module,
        table,
        target,
        layout_dependency: core::cell::Cell::new(None),
    };
    for expression in tree.nodes().iter().flatten() {
        let ExprKind::TypeLayout { query } = expression.kind else {
            continue;
        };
        let Some((kind, span)) = type_layout_error(query, &values, target) else {
            continue;
        };
        if allow_deferral
            && kind != SemanticErrorKind::ShadowedCoreLayoutPath
            && let Some(dependency) = values.layout_dependency.take()
        {
            return Ok(ModuleConstantEvaluation::Awaiting(dependency));
        }
        return Err(SemanticError {
            kind,
            span: Span {
                start: constant.initializer_span.start + span.start,
                end: constant.initializer_span.start + span.end,
            },
        });
    }
    if allow_deferral
        && let Some(dependency) = check_scalar_const_dependencies(
            &tree,
            &values,
            integer_type.map_or(ScalarConstantType::Bool, |ty| {
                ScalarConstantType::Integer(Some(ty))
            }),
        )
        .map_err(|mut error| {
            error.span.start += constant.initializer_span.start;
            error.span.end += constant.initializer_span.start;
            error
        })?
    {
        return Ok(ModuleConstantEvaluation::Awaiting(dependency));
    }
    let Some(integer_type) = integer_type else {
        let value = if expression_contains_call(&tree, tree.root(), 0)
            || expression_requires_typed_integer_evaluation(&tree, &values)
        {
            let resolver =
                ConstCallResolver::from_constants(table, module, target).map_err(|kind| SemanticError {
                    kind,
                    span: constant.initializer_span,
                })?;
            evaluate_call_aware_boolean(
                &ConstCallContext { module, target },
                &tree,
                tree.root(),
                &resolver,
                ConstEvalDepth::ROOT,
            )
            .map_err(|kind| SemanticError {
                kind,
                span: constant.initializer_span,
            })?
        } else {
            evaluate_boolean_constant(&tree, tree.root(), &values, 0).map_err(|error| {
                SemanticError {
                    kind: SemanticErrorKind::Execution(error),
                    span: constant.initializer_span,
                }
            })?
        };
        if anonymous_unit {
            if !value {
                return Err(SemanticError {
                    kind: SemanticErrorKind::ConstantAssertionFailed,
                    span: constant.initializer_span,
                });
            }
            return Ok(result("()", 0));
        }
        return Ok(result(ty, u128::from(value)));
    };
    let requires_typed_evaluation = expression_contains_call(&tree, tree.root(), 0)
        || expression_requires_typed_integer_evaluation(&tree, &values);
    let call_value = if requires_typed_evaluation {
        let resolver =
            ConstCallResolver::from_constants(table, module, target).map_err(|kind| SemanticError {
                kind,
                span: constant.initializer_span,
            })?;
        let context = ConstCallContext { module, target };
        Some(
            evaluate_integer_const_expression(
                &context,
                &tree,
                tree.root(),
                integer_type,
                &resolver,
                ConstEvalDepth::ROOT,
            )
            .map_err(|kind| SemanticError {
                kind: if kind
                    == SemanticErrorKind::Execution(ExecutionError::Arithmetic(
                        ConstEvalError::Overflow,
                    )) {
                    SemanticErrorKind::ConstantOutOfRange
                } else {
                    kind
                },
                span: constant.initializer_span,
            })?,
        )
    } else {
        None
    };
    let value = if let Some(value) = call_value {
        value
    } else if integer_type.is_signed() {
        evaluate_signed_integer(&tree, tree.root(), integer_type, target, &values, 0).map_err(
            |error| SemanticError {
                kind: if error == ExecutionError::Arithmetic(ConstEvalError::Overflow) {
                    SemanticErrorKind::ConstantOutOfRange
                } else {
                    SemanticErrorKind::Execution(error)
                },
                span: constant.initializer_span,
            },
        )?
    } else {
        let program = lower_expression_with_expected_integer::<
            MAX_CONSTANT_IR_INSTRUCTIONS,
            MAX_EXPRESSION_NODES,
        >(&tree, target.pointer_bits(), Some(integer_type))
        .map_err(|error| SemanticError {
            kind: SemanticErrorKind::Lowering(error.kind),
            span: Span {
                start: constant.initializer_span.start + error.span.start,
                end: constant.initializer_span.start + error.span.end,
            },
        })?;
        program
            .execute_with_declared_integer::<_, MAX_CONSTANT_STACK_VALUES>(&values, integer_type)
            .map_err(|error| SemanticError {
                kind: SemanticErrorKind::Execution(error),
                span: constant.initializer_span,
            })?
    };
    let in_range = if integer_type.is_signed() {
        let bits = integer_type
            .bits(target.pointer_bits())
            .ok_or(SemanticError {
                kind: SemanticErrorKind::UnsupportedConstantType,
                span: constant.ty.span,
            })?;
        value & signed_mask(bits) == value
    } else {
        value <= maximum_unsigned_value(ty, target)
    };
    if !in_range {
        return Err(SemanticError {
            kind: SemanticErrorKind::ConstantOutOfRange,
            span: constant.initializer_span,
        });
    }
    Ok(result(ty, value))
}

#[derive(Clone, Copy)]
enum ConstCallType {
    Integer(crate::IntegerType),
    Bool,
}

#[derive(Clone, Copy)]
struct ConstCallArgument<'source> {
    name: &'source str,
    ty: ConstCallType,
    value: u128,
    mutable: bool,
}

trait ModuleValueNames {
    fn value_name<'lookup>(&'lookup self, name: &'lookup str) -> Option<&'lookup str>;
    fn const_call_returns_bool(&self, name: &str, argument_count: usize) -> bool;
    fn resolve_type_size(
        &self,
        name: &str,
        target: TargetLayout,
        constants: &dyn Fn(&str) -> Option<u128>,
    ) -> Option<u128>;
    fn resolve_type_alignment(
        &self,
        name: &str,
        target: TargetLayout,
        constants: &dyn Fn(&str) -> Option<u128>,
    ) -> Option<u128>;
    fn resolve_field_offset(
        &self,
        name: &str,
        fields: &str,
        target: TargetLayout,
        constants: &dyn Fn(&str) -> Option<u128>,
    ) -> Option<u128>;
    fn resolves_external_core(&self) -> bool;
}

impl<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize> ModuleValueNames
    for Module<'_, MAX_ITEMS, MAX_PARAMETERS>
{
    fn value_name<'lookup>(&'lookup self, name: &'lookup str) -> Option<&'lookup str> {
        Module::value_name(self, name)
    }

    fn resolve_type_size(
        &self,
        name: &str,
        target: TargetLayout,
        constants: &dyn Fn(&str) -> Option<u128>,
    ) -> Option<u128> {
        resolve_module_type_size(self, name, target, constants)
    }

    fn resolve_type_alignment(
        &self,
        name: &str,
        target: TargetLayout,
        constants: &dyn Fn(&str) -> Option<u128>,
    ) -> Option<u128> {
        resolve_module_type_alignment(self, name, target, constants)
    }

    fn resolve_field_offset(
        &self,
        name: &str,
        fields: &str,
        target: TargetLayout,
        constants: &dyn Fn(&str) -> Option<u128>,
    ) -> Option<u128> {
        resolve_module_field_offset(self, name, fields, target, constants)
    }

    fn resolves_external_core(&self) -> bool {
        Module::resolves_external_core(self)
    }

    fn const_call_returns_bool(&self, name: &str, argument_count: usize) -> bool {
        find_declared_const_function(self, name).is_some_and(|function| {
            function.parameter_count() == argument_count
                && function
                    .return_type
                    .and_then(|ty| resolve_module_scalar_type_name(self, ty.text).ok())
                    == Some("bool")
        })
    }
}

#[derive(Clone, Copy)]
struct ConstCallResolver<'source, 'module> {
    module: &'module dyn ModuleValueNames,
    target: TargetLayout,
    arguments: [Option<ConstCallArgument<'source>>; MAX_CONST_CALL_BINDINGS],
    count: usize,
    constant_count: usize,
}

impl<'source, 'module> ConstCallResolver<'source, 'module> {
    fn from_constants<const MAX_CONSTANTS: usize>(
        constants: &ConstantTable<'source, MAX_CONSTANTS>,
        module: &'module dyn ModuleValueNames,
        target: TargetLayout,
    ) -> Result<Self, SemanticErrorKind> {
        let mut resolver = Self {
            module,
            target,
            arguments: [None; MAX_CONST_CALL_BINDINGS],
            count: 0,
            constant_count: 0,
        };
        for constant in constants.constants().iter().flatten() {
            let ty = if constant.ty == "bool" {
                ConstCallType::Bool
            } else if let Some(ty) = crate::IntegerType::from_name(constant.ty) {
                ConstCallType::Integer(ty)
            } else {
                continue;
            };
            resolver.push(ConstCallArgument {
                name: constant.name,
                ty,
                value: constant.value,
                mutable: false,
            })?;
        }
        resolver.constant_count = resolver.count;
        Ok(resolver)
    }

    fn push(&mut self, argument: ConstCallArgument<'source>) -> Result<(), SemanticErrorKind> {
        if self.count == MAX_CONST_CALL_BINDINGS {
            return Err(SemanticErrorKind::UnsupportedConstCall);
        }
        self.arguments[self.count] = Some(argument);
        self.count += 1;
        Ok(())
    }

    fn binding(&self, name: &str) -> Option<ConstCallArgument<'source>> {
        self.arguments[self.constant_count..self.count]
            .iter()
            .rev()
            .flatten()
            .find(|argument| argument.name == name)
            .copied()
            .or_else(|| self.module_binding(name))
    }

    fn module_binding(&self, name: &str) -> Option<ConstCallArgument<'source>> {
        let name = self.module.value_name(name)?;
        self.arguments[..self.constant_count]
            .iter()
            .rev()
            .flatten()
            .find(|argument| argument.name == name)
            .copied()
    }

    fn has_nonconstant_binding(&self, name: &str) -> bool {
        self.arguments[self.constant_count..self.count]
            .iter()
            .flatten()
            .any(|argument| argument.name == name)
    }

    fn has_module_constant(&self, name: &str) -> bool {
        self.module_binding(name).is_some()
    }

    fn assign(&mut self, name: &str, value: u128) -> Result<(), SemanticErrorKind> {
        let binding = self.arguments[..self.count]
            .iter_mut()
            .rev()
            .flatten()
            .find(|argument| argument.name == name)
            .ok_or(SemanticErrorKind::UnsupportedConstCall)?;
        if !binding.mutable {
            return Err(SemanticErrorKind::UnsupportedConstCall);
        }
        binding.value = value;
        Ok(())
    }

    fn truncate(&mut self, count: usize) -> Result<(), SemanticErrorKind> {
        if count < self.constant_count || count > self.count {
            return Err(SemanticErrorKind::UnsupportedConstCall);
        }
        for argument in &mut self.arguments[count..self.count] {
            *argument = None;
        }
        self.count = count;
        Ok(())
    }
}

impl ConstantResolver for ConstCallResolver<'_, '_> {
    fn resolve(&self, name: &str) -> Option<u128> {
        self.binding(name).map(|argument| argument.value)
    }

    fn resolve_type_size(&self, name: &str, pointer_bits: u8) -> Option<u128> {
        self.module.resolve_type_size(
            name,
            self.target.for_pointer_bits(pointer_bits)?,
            &|name| self.module_binding(name).map(|binding| binding.value),
        )
    }

    fn resolve_type_alignment(&self, name: &str, pointer_bits: u8) -> Option<u128> {
        self.module.resolve_type_alignment(
            name,
            self.target.for_pointer_bits(pointer_bits)?,
            &|name| self.module_binding(name).map(|binding| binding.value),
        )
    }

    fn resolve_field_offset(&self, name: &str, fields: &str, pointer_bits: u8) -> Option<u128> {
        self.module.resolve_field_offset(
            name,
            fields,
            self.target.for_pointer_bits(pointer_bits)?,
            &|name| self.module_binding(name).map(|binding| binding.value),
        )
    }

    fn resolves_external_core(&self) -> bool {
        self.module.resolves_external_core()
    }

    fn resolve_type(&self, name: &str) -> Option<crate::IntegerType> {
        self.binding(name).and_then(|argument| match argument.ty {
            ConstCallType::Integer(ty) => Some(ty),
            ConstCallType::Bool => None,
        })
    }

    fn resolves_bool(&self, name: &str) -> bool {
        self.binding(name)
            .is_some_and(|argument| matches!(argument.ty, ConstCallType::Bool))
    }

    fn call_resolves_bool(&self, name: &str, argument_count: usize) -> bool {
        !self.has_nonconstant_binding(name)
            && self.module.const_call_returns_bool(name, argument_count)
    }
}

struct ConstCallContext<'module, 'source, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize> {
    module: &'module Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    target: TargetLayout,
}

impl<'source, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>
    ConstCallContext<'_, 'source, MAX_ITEMS, MAX_PARAMETERS>
{
    fn scalar_type_name(&self, name: &'source str) -> Option<&'source str> {
        resolve_module_scalar_type_name(self.module, name).ok()
    }

    fn find_const_function(
        &self,
        name: &str,
        constants: &ConstCallResolver<'_, '_>,
    ) -> Option<&crate::Function<'source, MAX_PARAMETERS>> {
        if constants.has_nonconstant_binding(const_call_parts(name).0) {
            return None;
        }
        find_declared_const_function(self.module, name)
    }
}

pub(crate) fn const_call_parts(callee: &str) -> (&str, Option<crate::Token<'_>>) {
    if !callee.contains('<') {
        return (callee, None);
    }
    let mut tokens = crate::Lexer::new(callee);
    while let Ok(Some(token)) = tokens.next_token() {
        if token.kind == crate::TokenKind::PathSeparator
            && tokens.clone().next_token().ok().flatten().is_some_and(|open| open.text == "<")
        {
            let _ = tokens.next_token();
            let name = &callee[..token.span.start];
            let name = crate::parser::flat_type_name(name).map_or(name, |(name, _)| name);
            return (name, tokens.next_token().ok().flatten());
        }
    }
    (callee, None)
}

fn const_call_argument<'source, const MAX_PARAMETERS: usize>(
    function: &crate::Function<'source, MAX_PARAMETERS>,
    callee: &str,
    pointer_bits: Option<u8>,
) -> Result<Option<ConstCallArgument<'source>>, SemanticErrorKind> {
    Ok(checked_integer_const_argument(function, callee, pointer_bits)?.map(
        |(name, ty, value)| ConstCallArgument {
            name,
            ty: ConstCallType::Integer(ty),
            value,
            mutable: false,
        },
    ))
}

pub(crate) fn checked_integer_const_argument<'source, const MAX_PARAMETERS: usize>(
    function: &crate::Function<'source, MAX_PARAMETERS>,
    callee: &str,
    pointer_bits: Option<u8>,
) -> Result<Option<(&'source str, crate::IntegerType, u128)>, SemanticErrorKind> {
    let actual = const_call_parts(callee).1;
    let parameter = function.const_integer_parameter();
    let (name, ty, actual) = match (parameter, actual) {
        (None, None) if !function.is_generic() => return Ok(None),
        (Some((name, ty)), Some(actual)) => (name, ty, actual),
        _ => return Err(SemanticErrorKind::LocalConstGenericArgumentCount),
    };
    let invalid = SemanticErrorKind::LocalConstGenericArgumentType;
    if actual.kind != crate::TokenKind::Integer {
        return Err(invalid);
    }
    let literal = crate::expression::decode_integer(actual).map_err(|_| invalid)?;
    if literal.suffix.is_some_and(|suffix| suffix != ty.name()) {
        return Err(invalid);
    }
    let bits = ty.bits(pointer_bits.unwrap_or(64)).ok_or(invalid)? - u8::from(ty.is_signed());
    if literal.value > signed_mask(bits) {
        return Err(SemanticErrorKind::ConstantOutOfRange);
    }
    Ok(Some((name, ty, literal.value)))
}

fn find_declared_const_function<
    'module,
    'source,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    module: &'module Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    name: &str,
) -> Option<&'module crate::Function<'source, MAX_PARAMETERS>> {
    let name = module.value_name(const_call_parts(name).0)?;
    module.items().iter().flatten().find_map(|item| match item {
        Item::Function(function)
            if function.name == name
                && function.constant
                && !function.unsafe_function
                && function.abi == crate::FunctionAbi::Rust =>
        {
            Some(function)
        }
        _ => None,
    })
}

pub(crate) fn evaluate_scalar_const_function<
    'source,
    const MAX_CONSTANTS: usize,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    constants: &ConstantTable<'source, MAX_CONSTANTS>,
    target: TargetLayout,
    name: &str,
    arguments: &[u128],
) -> Option<u128> {
    let context = ConstCallContext { module, target };
    let mut resolver = ConstCallResolver::from_constants(constants, module, target).ok()?;
    let function = context.find_const_function(name, &resolver)?;
    if function.parameter_count() != arguments.len() {
        return None;
    }
    if let Some(argument) = const_call_argument(function, name, Some(target.pointer_bits())).ok()? {
        resolver.push(argument).ok()?;
    }
    for (parameter, value) in function.parameters().iter().flatten().zip(arguments) {
        let parameter_type = context.scalar_type_name(parameter.ty.text)?;
        let (ty, value) = if parameter_type == "bool" {
            if *value > 1 {
                return None;
            }
            (ConstCallType::Bool, *value)
        } else {
            let ty = crate::IntegerType::from_name(parameter_type)?;
            let bits = ty.bits(target.pointer_bits())?;
            let mask = signed_mask(bits);
            let raw = *value;
            let value = raw & mask;
            if ty.is_signed() {
                let sign_extended = if value & (1u128 << (bits - 1)) != 0 {
                    value | !mask
                } else {
                    value
                };
                if raw != value && raw != sign_extended {
                    return None;
                }
            } else if raw != value {
                return None;
            }
            (ConstCallType::Integer(ty), value)
        };
        resolver
            .push(ConstCallArgument {
                name: parameter.name,
                ty,
                value,
                mutable: false,
            })
            .ok()?;
    }
    let return_type = context.scalar_type_name(function.return_type?.text)?;
    if return_type == "bool" {
        let value = evaluate_boolean_const_function_body(
            &context,
            function,
            &mut resolver,
            ConstEvalDepth::ROOT.enter_call().ok()?,
        )
        .ok()?;
        return Some(u128::from(value));
    }
    let ty = crate::IntegerType::from_name(return_type)?;
    let value = evaluate_integer_const_function_body(
        &context,
        function,
        ty,
        &mut resolver,
        ConstEvalDepth::ROOT.enter_call().ok()?,
    )
    .ok()?;
    Some(value)
}

#[derive(Clone, Copy)]
struct ConstEvalDepth {
    calls: usize,
    expressions: usize,
}

impl ConstEvalDepth {
    const ROOT: Self = Self {
        calls: 0,
        expressions: 0,
    };

    fn enter_call(self) -> Result<Self, SemanticErrorKind> {
        if self.calls == MAX_CONST_CALL_DEPTH {
            Err(SemanticErrorKind::UnsupportedConstCall)
        } else {
            Ok(Self {
                calls: self.calls + 1,
                expressions: self.expressions,
            })
        }
    }

    fn enter_expression(self) -> Result<Self, SemanticErrorKind> {
        if self.expressions == 64 {
            Err(SemanticErrorKind::Execution(ExecutionError::Arithmetic(
                ConstEvalError::NestingLimitExceeded,
            )))
        } else {
            Ok(Self {
                calls: self.calls,
                expressions: self.expressions + 1,
            })
        }
    }
}

fn evaluate_integer_const_call<
    const MAX_EXPRESSION_NODES: usize,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    context: &ConstCallContext<'_, '_, MAX_ITEMS, MAX_PARAMETERS>,
    call_tree: &ExpressionTree<'_, MAX_EXPRESSION_NODES>,
    call_id: ExprId,
    declared_type: crate::IntegerType,
    constants: &ConstCallResolver<'_, '_>,
    depth: ConstEvalDepth,
) -> Result<u128, SemanticErrorKind> {
    let depth = depth.enter_call()?;
    let Some(ExprKind::Call {
        callee,
        arguments,
        argument_count,
    }) = call_tree
        .expression(call_id)
        .map(|expression| expression.kind)
    else {
        return Err(SemanticErrorKind::UnsupportedConstCall);
    };
    let function = context
        .find_const_function(callee, constants)
        .ok_or(SemanticErrorKind::UnsupportedConstCall)?;
    let return_type = function
        .return_type
        .and_then(|return_type| context.scalar_type_name(return_type.text))
        .and_then(crate::IntegerType::from_name)
        .ok_or(SemanticErrorKind::UnsupportedConstCall)?;
    if function.parameter_count() != argument_count || return_type != declared_type {
        return Err(SemanticErrorKind::UnsupportedConstCall);
    }
    let mut values = [None; MAX_PARAMETERS];
    for (index, parameter) in function.parameters().iter().flatten().enumerate() {
        let argument = arguments[index].ok_or(SemanticErrorKind::UnsupportedConstCall)?;
        let parameter_type = context
            .scalar_type_name(parameter.ty.text)
            .ok_or(SemanticErrorKind::UnsupportedConstCall)?;
        let (ty, value, in_range) = if parameter_type == "bool" {
            let value =
                evaluate_boolean_const_expression(context, call_tree, argument, constants, depth)?;
            (ConstCallType::Bool, u128::from(value), true)
        } else {
            let ty = crate::IntegerType::from_name(parameter_type)
                .ok_or(SemanticErrorKind::UnsupportedConstCall)?;
            let value = evaluate_integer_const_expression(
                context, call_tree, argument, ty, constants, depth,
            )?;
            let in_range = if ty.is_signed() {
                let bits = ty
                    .bits(context.target.pointer_bits())
                    .ok_or(SemanticErrorKind::UnsupportedConstCall)?;
                value & signed_mask(bits) == value
            } else {
                value <= maximum_unsigned_value(ty.name(), context.target)
            };
            (ConstCallType::Integer(ty), value, in_range)
        };
        if !in_range {
            return Err(SemanticErrorKind::ConstantOutOfRange);
        }
        values[index] = Some(ConstCallArgument {
            name: parameter.name,
            ty,
            value,
            mutable: false,
        });
    }
    let mut resolver = *constants;
    resolver.truncate(constants.constant_count)?;
    if let Some(argument) = const_call_argument(function, callee, Some(context.target.pointer_bits()))? {
        resolver.push(argument)?;
    }
    for value in values[..argument_count].iter().flatten() {
        resolver.push(*value)?;
    }
    let value = evaluate_integer_const_function_body::<MAX_ITEMS, MAX_PARAMETERS>(
        context,
        function,
        return_type,
        &mut resolver,
        depth,
    )?;
    if !return_type.is_signed()
        && value > maximum_unsigned_value(return_type.name(), context.target)
    {
        return Err(SemanticErrorKind::ConstantOutOfRange);
    }
    Ok(value)
}

fn evaluate_boolean_const_call<
    const MAX_EXPRESSION_NODES: usize,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    context: &ConstCallContext<'_, '_, MAX_ITEMS, MAX_PARAMETERS>,
    call_tree: &ExpressionTree<'_, MAX_EXPRESSION_NODES>,
    call_id: ExprId,
    constants: &ConstCallResolver<'_, '_>,
    depth: ConstEvalDepth,
) -> Result<bool, SemanticErrorKind> {
    let depth = depth.enter_call()?;
    let Some(ExprKind::Call {
        callee,
        arguments,
        argument_count,
    }) = call_tree
        .expression(call_id)
        .map(|expression| expression.kind)
    else {
        return Err(SemanticErrorKind::UnsupportedConstCall);
    };
    let function = context
        .find_const_function(callee, constants)
        .ok_or(SemanticErrorKind::UnsupportedConstCall)?;
    if function.parameter_count() != argument_count
        || function
            .return_type
            .and_then(|return_type| context.scalar_type_name(return_type.text))
            != Some("bool")
    {
        return Err(SemanticErrorKind::UnsupportedConstCall);
    }
    let mut values = [None; MAX_PARAMETERS];
    for (index, parameter) in function.parameters().iter().flatten().enumerate() {
        let argument = arguments[index].ok_or(SemanticErrorKind::UnsupportedConstCall)?;
        let parameter_type = context
            .scalar_type_name(parameter.ty.text)
            .ok_or(SemanticErrorKind::UnsupportedConstCall)?;
        let (ty, value) = if parameter_type == "bool" {
            (
                ConstCallType::Bool,
                u128::from(evaluate_boolean_const_expression(
                    context, call_tree, argument, constants, depth,
                )?),
            )
        } else {
            let ty = crate::IntegerType::from_name(parameter_type)
                .ok_or(SemanticErrorKind::UnsupportedConstCall)?;
            let value = evaluate_integer_const_expression(
                context, call_tree, argument, ty, constants, depth,
            )?;
            let in_range = if ty.is_signed() {
                let bits = ty
                    .bits(context.target.pointer_bits())
                    .ok_or(SemanticErrorKind::UnsupportedConstCall)?;
                value & signed_mask(bits) == value
            } else {
                value <= maximum_unsigned_value(ty.name(), context.target)
            };
            if !in_range {
                return Err(SemanticErrorKind::ConstantOutOfRange);
            }
            (ConstCallType::Integer(ty), value)
        };
        values[index] = Some(ConstCallArgument {
            name: parameter.name,
            ty,
            value,
            mutable: false,
        });
    }
    let mut resolver = *constants;
    resolver.truncate(constants.constant_count)?;
    if let Some(argument) = const_call_argument(function, callee, Some(context.target.pointer_bits()))? {
        resolver.push(argument)?;
    }
    for value in values[..argument_count].iter().flatten() {
        resolver.push(*value)?;
    }
    evaluate_boolean_const_function_body::<MAX_ITEMS, MAX_PARAMETERS>(
        context,
        function,
        &mut resolver,
        depth,
    )
}

fn evaluate_integer_const_function_body<
    'source,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    context: &ConstCallContext<'_, 'source, MAX_ITEMS, MAX_PARAMETERS>,
    function: &crate::Function<'source, MAX_PARAMETERS>,
    return_type: crate::IntegerType,
    resolver: &mut ConstCallResolver<'source, '_>,
    depth: ConstEvalDepth,
) -> Result<u128, SemanticErrorKind> {
    let body = function
        .parse_body::<MAX_PARAMETERS>()
        .map_err(|_| SemanticErrorKind::UnsupportedConstCall)?;
    if let Some(value) = evaluate_const_body_statements(
        context,
        &body,
        ConstCallType::Integer(return_type),
        resolver,
        depth,
    )? {
        return Ok(value);
    }
    evaluate_const_function_tail(context, &body, ConstCallType::Integer(return_type), resolver, depth)
}

fn evaluate_boolean_const_function_body<
    'source,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    context: &ConstCallContext<'_, 'source, MAX_ITEMS, MAX_PARAMETERS>,
    function: &crate::Function<'source, MAX_PARAMETERS>,
    resolver: &mut ConstCallResolver<'source, '_>,
    depth: ConstEvalDepth,
) -> Result<bool, SemanticErrorKind> {
    let body = function
        .parse_body::<MAX_PARAMETERS>()
        .map_err(|_| SemanticErrorKind::UnsupportedConstCall)?;
    if let Some(value) =
        evaluate_const_body_statements(context, &body, ConstCallType::Bool, resolver, depth)?
    {
        return Ok(value != 0);
    }
    evaluate_const_function_tail(context, &body, ConstCallType::Bool, resolver, depth)
        .map(|value| value != 0)
}

fn evaluate_const_function_tail<
    'source,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    context: &ConstCallContext<'_, 'source, MAX_ITEMS, MAX_PARAMETERS>,
    body: &crate::FunctionBody<'source, MAX_PARAMETERS>,
    return_type: ConstCallType,
    resolver: &ConstCallResolver<'source, '_>,
    depth: ConstEvalDepth,
) -> Result<u128, SemanticErrorKind> {
    if body.tail_diverges {
        return Err(SemanticErrorKind::UnsupportedConstCall);
    }
    evaluate_const_function_result(context, body.tail_expression, return_type, resolver, depth)
}

fn evaluate_const_function_result<
    'source,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    context: &ConstCallContext<'_, 'source, MAX_ITEMS, MAX_PARAMETERS>,
    source: &'source str,
    return_type: ConstCallType,
    resolver: &ConstCallResolver<'source, '_>,
    depth: ConstEvalDepth,
) -> Result<u128, SemanticErrorKind> {
    let bindings = &resolver.arguments[resolver.constant_count..resolver.count];
    let scalar_types = |name: &str| resolve_expression_scalar_type(context.module, name);
    let builtin_names = |path: &str| const_builtin_names(context.module, bindings, path);
    let value = crate::ExpressionParser::<MAX_CONST_FUNCTION_EXPRESSION_NODES>::new(source)
        .with_builtin_names(&builtin_names)
        .with_module_scalar_types(&scalar_types)
        .parse()
        .map_err(|error| SemanticErrorKind::Expression(error.kind))?;
    validate_const_scalar_expression(context, &value, return_type, resolver)?;
    evaluate_const_result_value(context, &value, return_type, resolver, depth)
}

fn evaluate_const_conditional_returns<
    'source,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    context: &ConstCallContext<'_, 'source, MAX_ITEMS, MAX_PARAMETERS>,
    branches: &[Option<crate::ConditionalReturn<'source>>],
    fallback: Option<&'source str>,
    return_type: ConstCallType,
    resolver: &ConstCallResolver<'source, '_>,
    depth: ConstEvalDepth,
) -> Result<Option<u128>, SemanticErrorKind> {
    let bindings = &resolver.arguments[resolver.constant_count..resolver.count];
    let scalar_types = |name: &str| resolve_expression_scalar_type(context.module, name);
    let builtin_names = |path: &str| const_builtin_names(context.module, bindings, path);
    let parse_value = |source| {
        let value = crate::ExpressionParser::<MAX_CONST_FUNCTION_EXPRESSION_NODES>::new(source)
            .with_builtin_names(&builtin_names)
            .with_module_scalar_types(&scalar_types)
            .parse()
            .map_err(|error| SemanticErrorKind::Expression(error.kind))?;
        validate_const_scalar_expression(context, &value, return_type, resolver)?;
        Ok(value)
    };
    let mut selected = None;
    for branch in branches.iter().flatten() {
        let condition =
            crate::ExpressionParser::<MAX_CONST_FUNCTION_EXPRESSION_NODES>::new(branch.condition)
                .with_builtin_names(&builtin_names)
                .with_module_scalar_types(&scalar_types)
                .parse_condition()
                .map_err(|error| SemanticErrorKind::Expression(error.kind))?;
        validate_const_scalar_expression(context, &condition, ConstCallType::Bool, resolver)?;
        let value = parse_value(branch.value)?;
        if selected.is_none()
            && evaluate_boolean_const_expression(
                context, &condition, condition.root(), resolver, depth,
            )?
        {
            selected = Some(value);
        }
    }
    let fallback = fallback.map(parse_value).transpose()?;
    selected.or(fallback)
        .map(|value| evaluate_const_result_value(context, &value, return_type, resolver, depth))
        .transpose()
}

fn evaluate_const_result_value<
    const MAX_NODES: usize,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    context: &ConstCallContext<'_, '_, MAX_ITEMS, MAX_PARAMETERS>,
    value: &ExpressionTree<'_, MAX_NODES>,
    return_type: ConstCallType,
    resolver: &ConstCallResolver<'_, '_>,
    depth: ConstEvalDepth,
) -> Result<u128, SemanticErrorKind> {
    match return_type {
        ConstCallType::Integer(ty) => {
            evaluate_integer_const_expression(context, value, value.root(), ty, resolver, depth)
        }
        ConstCallType::Bool => {
            evaluate_boolean_const_expression(context, value, value.root(), resolver, depth)
                .map(u128::from)
        }
    }
}

fn const_builtin_names<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    module: &Module<'_, MAX_ITEMS, MAX_PARAMETERS>,
    bindings: &[Option<ConstCallArgument<'_>>],
    path: &str,
) -> crate::expression::BuiltinNames {
    scoped_builtin_names(module, path, |name| {
        bindings.iter().flatten().any(|binding| binding.name == name)
    })
}

fn validate_const_scalar_expression<
    const MAX_NODES: usize,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    context: &ConstCallContext<'_, '_, MAX_ITEMS, MAX_PARAMETERS>,
    tree: &ExpressionTree<'_, MAX_NODES>,
    result_type: ConstCallType,
    resolver: &ConstCallResolver<'_, '_>,
) -> Result<(), SemanticErrorKind> {
    for expression in tree.nodes().iter().flatten() {
        if let ExprKind::TypeLayout { query } = expression.kind
            && let Some((kind, _)) = type_layout_error(query, resolver, context.target)
        {
            return Err(kind);
        }
    }
    if tree.nodes().iter().flatten().all(|node| scalar_dependency_shape(node.kind)) {
        let expected = match result_type {
            ConstCallType::Integer(ty) => ScalarConstantType::Integer(Some(ty)),
            ConstCallType::Bool => ScalarConstantType::Bool,
        };
        let bindings = &resolver.arguments[resolver.constant_count..resolver.count];
        let actual =
            check_scalar_constant_types(tree, Some(context.module), expected, None, &|name| {
                bindings
                    .iter()
                    .rev()
                    .flatten()
                    .find(|binding| binding.name == name)
                    .map(|binding| match binding.ty {
                        ConstCallType::Integer(ty) => ScalarConstantType::Integer(Some(ty)),
                        ConstCallType::Bool => ScalarConstantType::Bool,
                    })
            })
            .map_err(|error| error.kind)?;
        if actual.is_some_and(|ty| ty.common_type(expected).is_none()) {
            return Err(SemanticErrorKind::Execution(match result_type {
                ConstCallType::Integer(_) => ExecutionError::IntegerResultTypeMismatch,
                ConstCallType::Bool => ExecutionError::BooleanOperandTypeMismatch,
            }));
        }
    }
    Ok(())
}

fn const_tail_local_integer_types<'source, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    context: &ConstCallContext<'_, 'source, MAX_ITEMS, MAX_PARAMETERS>,
    body: &crate::FunctionBody<'source, MAX_PARAMETERS>,
    return_type: ConstCallType,
) -> [Option<crate::IntegerType>; MAX_PARAMETERS] {
    let mut types = [None; MAX_PARAMETERS];
    let ConstCallType::Integer(ty) = return_type else {
        return types;
    };
    let Ok(tail) = body.parse_tail::<1>() else {
        return types;
    };
    let Some(ExprKind::Identifier(mut name)) = tail
        .expression(tail.root())
        .map(|expression| expression.kind)
    else {
        return types;
    };
    let locals = body.locals();
    let mut visible = locals.len();
    while let Some((index, local)) =
        locals[..visible]
            .iter()
            .enumerate()
            .rev()
            .find_map(|(index, entry)| {
                let local = entry.as_ref()?;
                (local.name == name).then_some((index, local))
            })
    {
        types[index] = Some(ty);
        if local.ty.is_some_and(|local_ty| {
            context
                .scalar_type_name(local_ty.text)
                .and_then(crate::IntegerType::from_name)
                != Some(ty)
        }) {
            break;
        }
        let initializer = local
            .parse_initializer::<MAX_CONST_FUNCTION_EXPRESSION_NODES>()
            .ok()
            .and_then(|tree| {
                let mut id = tree.root();
                for _ in tree.nodes() {
                    match tree.expression(id)?.kind {
                        ExprKind::Binary {
                            operator: BinaryOperator::ShiftLeft | BinaryOperator::ShiftRight,
                            left,
                            ..
                        } => id = left,
                        kind => return Some(kind),
                    }
                }
                None
            });
        match initializer {
            Some(ExprKind::Identifier(source)) => {
                name = source;
                visible = index;
            }
            Some(ExprKind::Integer(_)) => break,
            _ if local.ty.is_some() => break,
            _ => return [None; MAX_PARAMETERS],
        }
    }
    types
}

fn evaluate_const_body_statements<'source, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    context: &ConstCallContext<'_, 'source, MAX_ITEMS, MAX_PARAMETERS>,
    body: &crate::FunctionBody<'source, MAX_PARAMETERS>,
    return_type: ConstCallType,
    resolver: &mut ConstCallResolver<'source, '_>,
    depth: ConstEvalDepth,
) -> Result<Option<u128>, SemanticErrorKind> {
    let tail_types = const_tail_local_integer_types(context, body, return_type);
    for statement in body.statements().iter().flatten() {
        match statement {
            crate::BodyStatement::Local(index) => {
                let local = body.locals()[*index]
                    .as_ref()
                    .ok_or(SemanticErrorKind::UnsupportedConstCall)?;
                evaluate_const_local(context, local, tail_types[*index], resolver, depth)?;
            }
            crate::BodyStatement::Assignment(index) => {
                let assignment = body.assignments()[*index]
                    .as_ref()
                    .ok_or(SemanticErrorKind::UnsupportedConstCall)?;
                evaluate_const_assignment(context, assignment, resolver, depth)?;
            }
            crate::BodyStatement::ConditionalReturn(index) => {
                let branch = &body.conditional_returns()[*index];
                if let Some(value) = evaluate_const_conditional_returns(
                    context, core::slice::from_ref(branch), None, return_type, resolver, depth,
                )? {
                    return Ok(Some(value));
                }
            }
            crate::BodyStatement::ConditionalReturnElse(index) => {
                let conditional = body.conditional_return_elses()[*index]
                    .as_ref()
                    .ok_or(SemanticErrorKind::UnsupportedConstCall)?;
                if let Some(value) = evaluate_const_conditional_returns(
                    context,
                    conditional.branches(),
                    conditional.else_value.map(|branch| branch.value),
                    return_type,
                    resolver,
                    depth,
                )? {
                    return Ok(Some(value));
                }
            }
            crate::BodyStatement::ConditionalAssignment(index) => {
                let conditional = body.conditional_assignments()[*index]
                    .as_ref()
                    .ok_or(SemanticErrorKind::UnsupportedConstCall)?;
                let bindings = &resolver.arguments[resolver.constant_count..resolver.count];
                let scalar_types =
                    |name: &str| resolve_expression_scalar_type(context.module, name);
                let builtin_names =
                    |path: &str| const_builtin_names(context.module, bindings, path);
                let mut selected = None;
                for branch in conditional.branches().iter().flatten() {
                    let condition =
                        crate::ExpressionParser::<MAX_CONST_FUNCTION_EXPRESSION_NODES>::new(
                            branch.condition,
                        )
                        .with_builtin_names(&builtin_names)
                        .with_module_scalar_types(&scalar_types)
                        .parse_condition()
                        .map_err(|error| SemanticErrorKind::Expression(error.kind))?;
                    validate_const_scalar_expression(context, &condition, ConstCallType::Bool, resolver)?;
                    if selected.is_none()
                        && evaluate_boolean_const_expression(
                            context, &condition, condition.root(), resolver, depth,
                        )?
                    {
                        selected = Some(branch.actions());
                    }
                }
                let actions = selected.unwrap_or_else(|| conditional.else_actions());
                let binding_checkpoint = resolver.count;
                for action in actions.iter().flatten() {
                    match action {
                        crate::ConditionalAssignmentAction::Local(local) => {
                            evaluate_const_local(context, local, None, resolver, depth)?;
                        }
                        crate::ConditionalAssignmentAction::Assignment(assignment) => {
                            evaluate_const_assignment(context, assignment, resolver, depth)?;
                        }
                        crate::ConditionalAssignmentAction::Expression(statement) => {
                            evaluate_const_expression_statement(context, statement, resolver, depth)?;
                        }
                        crate::ConditionalAssignmentAction::Return(return_statement) => {
                            return evaluate_const_function_result(
                                context, return_statement.value, return_type, resolver, depth,
                            )
                            .map(Some);
                        }
                    }
                }
                resolver.truncate(binding_checkpoint)?;
            }
            crate::BodyStatement::Loop(index) => {
                let loop_statement = body.while_loops()[*index]
                    .as_ref()
                    .ok_or(SemanticErrorKind::UnsupportedConstCall)?;
                if let Some(value) =
                    evaluate_const_loop(context, loop_statement, return_type, resolver, depth)?
                {
                    return Ok(Some(value));
                }
            }
            crate::BodyStatement::Expression(index) => {
                let statement = body.expression_statements()[*index]
                    .as_ref()
                    .ok_or(SemanticErrorKind::UnsupportedConstCall)?;
                evaluate_const_expression_statement(context, statement, resolver, depth)?;
            }
            crate::BodyStatement::Return(index) => {
                let return_statement = body.returns()[*index]
                    .as_ref()
                    .ok_or(SemanticErrorKind::UnsupportedConstCall)?;
                return evaluate_const_function_result(
                    context, return_statement.value, return_type, resolver, depth,
                )
                .map(Some);
            }
        }
    }
    Ok(None)
}

fn evaluate_const_expression_statement<
    'source,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    context: &ConstCallContext<'_, 'source, MAX_ITEMS, MAX_PARAMETERS>,
    statement: &crate::ExpressionStatement<'source>,
    resolver: &ConstCallResolver<'source, '_>,
    depth: ConstEvalDepth,
) -> Result<(), SemanticErrorKind> {
    if statement.expression.is_empty() {
        return Ok(());
    }
    let bindings = &resolver.arguments[resolver.constant_count..resolver.count];
    let scalar_types = |name: &str| resolve_expression_scalar_type(context.module, name);
    let builtin_names = |path: &str| const_builtin_names(context.module, bindings, path);
    let tree =
        crate::ExpressionParser::<MAX_CONST_FUNCTION_EXPRESSION_NODES>::new(statement.expression)
            .with_builtin_names(&builtin_names)
            .with_module_scalar_types(&scalar_types)
            .parse()
            .map_err(|error| SemanticErrorKind::Expression(error.kind))?;
    evaluate_discarded_const_expression(context, &tree, resolver, depth)
}

fn evaluate_discarded_const_expression<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    context: &ConstCallContext<'_, '_, MAX_ITEMS, MAX_PARAMETERS>,
    tree: &ExpressionTree<'_, MAX_CONST_FUNCTION_EXPRESSION_NODES>,
    resolver: &ConstCallResolver<'_, '_>,
    depth: ConstEvalDepth,
) -> Result<(), SemanticErrorKind> {
    if matches!(
        tree.expression(tree.root()).map(|expression| expression.kind),
        Some(ExprKind::Unit)
    ) {
        return tree
            .evaluate(resolver)
            .map(|_| ())
            .map_err(|error| SemanticErrorKind::Execution(ExecutionError::Arithmetic(error)));
    }
    let ty = if tree.is_boolean_expression_with_resolver(tree.root(), 0, resolver) {
        ConstCallType::Bool
    } else {
        ConstCallType::Integer(
            integer_expression_type(context, tree, tree.root(), resolver)
                .unwrap_or(crate::IntegerType::I32),
        )
    };
    validate_const_scalar_expression(context, tree, ty, resolver)?;
    evaluate_const_result_value(context, tree, ty, resolver, depth).map(|_| ())
}

fn evaluate_const_return_statement<'source, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    context: &ConstCallContext<'_, 'source, MAX_ITEMS, MAX_PARAMETERS>,
    return_statement: &crate::LoopReturn<'source>,
    return_type: ConstCallType,
    resolver: &mut ConstCallResolver<'source, '_>,
    depth: ConstEvalDepth,
) -> Result<u128, SemanticErrorKind> {
    let value = return_statement
        .parse_value::<MAX_CONST_FUNCTION_EXPRESSION_NODES>()
        .map_err(|error| SemanticErrorKind::Expression(error.kind))?;
    match return_type {
        ConstCallType::Bool => Ok(u128::from(evaluate_boolean_const_expression(
            context,
            &value,
            value.root(),
            resolver,
            depth,
        )?)),
        ConstCallType::Integer(ty) => {
            evaluate_integer_const_expression(context, &value, value.root(), ty, resolver, depth)
        }
    }
}

fn evaluate_const_local<'source, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    context: &ConstCallContext<'_, 'source, MAX_ITEMS, MAX_PARAMETERS>,
    local: &crate::LocalBinding<'source>,
    expected_integer: Option<crate::IntegerType>,
    resolver: &mut ConstCallResolver<'source, '_>,
    depth: ConstEvalDepth,
) -> Result<(), SemanticErrorKind> {
    let bindings = &resolver.arguments[resolver.constant_count..resolver.count];
    let scalar_types = |name: &str| resolve_expression_scalar_type(context.module, name);
    let builtin_names = |path: &str| const_builtin_names(context.module, bindings, path);
    let tree =
        crate::ExpressionParser::<MAX_CONST_FUNCTION_EXPRESSION_NODES>::new(local.initializer)
            .with_builtin_names(&builtin_names)
            .with_module_scalar_types(&scalar_types)
            .parse()
            .map_err(|error| SemanticErrorKind::Expression(error.kind))?;
    let declared_type = local
        .ty
        .map(|ty| {
            context
                .scalar_type_name(ty.text)
                .ok_or(SemanticErrorKind::UnsupportedConstCall)
        })
        .transpose()?;
    let ty = match declared_type {
        Some("bool") => ConstCallType::Bool,
        Some(name) => ConstCallType::Integer(
            crate::IntegerType::from_name(name).ok_or(SemanticErrorKind::UnsupportedConstCall)?,
        ),
        None if tree.is_boolean_expression_with_resolver(tree.root(), 0, resolver) => {
            ConstCallType::Bool
        }
        None => ConstCallType::Integer(
            integer_expression_type(context, &tree, tree.root(), resolver)
                .or(expected_integer)
                .unwrap_or(crate::IntegerType::I32),
        ),
    };
    if let Some(expected) = expected_integer
        && !matches!(ty, ConstCallType::Integer(actual) if actual == expected)
    {
        return Err(SemanticErrorKind::Execution(
            ExecutionError::IntegerResultTypeMismatch,
        ));
    }
    validate_const_scalar_expression(context, &tree, ty, resolver)?;
    let value = match ty {
        ConstCallType::Bool => u128::from(evaluate_boolean_const_expression(
            context,
            &tree,
            tree.root(),
            resolver,
            depth,
        )?),
        ConstCallType::Integer(ty) => evaluate_integer_const_expression_with_result_check(
            context,
            &tree,
            tree.root(),
            ty,
            resolver,
            depth,
            declared_type.is_some(),
        )?,
    };
    if local.name == "_" {
        Ok(())
    } else {
        resolver.push(ConstCallArgument {
            name: local.name,
            ty,
            value,
            mutable: local.mutable,
        })
    }
}

fn evaluate_const_assignment<'source, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    context: &ConstCallContext<'_, 'source, MAX_ITEMS, MAX_PARAMETERS>,
    assignment: &crate::Assignment<'source>,
    resolver: &mut ConstCallResolver<'source, '_>,
    depth: ConstEvalDepth,
) -> Result<(), SemanticErrorKind> {
    if assignment.projection.is_some() {
        return Err(SemanticErrorKind::UnsupportedConstCall);
    }
    let bindings = &resolver.arguments[resolver.constant_count..resolver.count];
    let scalar_types = |name: &str| resolve_expression_scalar_type(context.module, name);
    let builtin_names = |path: &str| const_builtin_names(context.module, bindings, path);
    let tree =
        crate::ExpressionParser::<MAX_CONST_FUNCTION_EXPRESSION_NODES>::new(assignment.value)
            .with_builtin_names(&builtin_names)
            .with_module_scalar_types(&scalar_types)
            .parse()
            .map_err(|error| SemanticErrorKind::Expression(error.kind))?;
    if assignment.binding_name() == "_" {
        if assignment.operator != crate::AssignmentOperator::Assign {
            return Err(SemanticErrorKind::UnsupportedConstCall);
        }
        return evaluate_discarded_const_expression(context, &tree, resolver, depth);
    }
    let binding = resolver
        .binding(assignment.binding_name())
        .ok_or(SemanticErrorKind::UnsupportedConstCall)?;
    if !binding.mutable {
        return Err(SemanticErrorKind::UnsupportedConstCall);
    }
    let value = match binding.ty {
        ConstCallType::Bool => {
            validate_const_scalar_expression(context, &tree, ConstCallType::Bool, resolver)?;
            let right =
                evaluate_boolean_const_expression(context, &tree, tree.root(), resolver, depth)?;
            let left = binding.value != 0;
            u128::from(match assignment.operator {
                crate::AssignmentOperator::Assign => right,
                crate::AssignmentOperator::BitAnd => left && right,
                crate::AssignmentOperator::BitOr => left || right,
                crate::AssignmentOperator::BitXor => left != right,
                _ => return Err(SemanticErrorKind::UnsupportedConstCall),
            })
        }
        ConstCallType::Integer(ty) => {
            let right_type = if matches!(
                assignment.operator,
                crate::AssignmentOperator::ShiftLeft | crate::AssignmentOperator::ShiftRight
            ) {
                integer_expression_type(context, &tree, tree.root(), resolver).unwrap_or(ty)
            } else {
                ty
            };
            validate_const_scalar_expression(
                context, &tree, ConstCallType::Integer(right_type), resolver,
            )?;
            let right = evaluate_integer_const_expression(
                context,
                &tree,
                tree.root(),
                right_type,
                resolver,
                depth,
            )?;
            if assignment.operator == crate::AssignmentOperator::Assign {
                right
            } else {
                let operator = match assignment.operator {
                    crate::AssignmentOperator::Add => BinaryOperator::Add,
                    crate::AssignmentOperator::Subtract => BinaryOperator::Subtract,
                    crate::AssignmentOperator::Multiply => BinaryOperator::Multiply,
                    crate::AssignmentOperator::Divide => BinaryOperator::Divide,
                    crate::AssignmentOperator::Remainder => BinaryOperator::Remainder,
                    crate::AssignmentOperator::BitAnd => BinaryOperator::BitAnd,
                    crate::AssignmentOperator::BitOr => BinaryOperator::BitOr,
                    crate::AssignmentOperator::BitXor => BinaryOperator::BitXor,
                    crate::AssignmentOperator::ShiftLeft => BinaryOperator::ShiftLeft,
                    crate::AssignmentOperator::ShiftRight => BinaryOperator::ShiftRight,
                    crate::AssignmentOperator::Assign => BinaryOperator::Add,
                };
                let bits = ty
                    .bits(context.target.pointer_bits())
                    .ok_or(SemanticErrorKind::UnsupportedConstCall)?;
                if ty.is_signed() {
                    evaluate_call_aware_signed_binary(operator, binding.value, right, bits)
                } else {
                    evaluate_call_aware_unsigned_binary(operator, binding.value, right, bits)
                }
                .map_err(|error| SemanticErrorKind::Execution(ExecutionError::Arithmetic(error)))?
            }
        }
    };
    resolver.assign(assignment.binding_name(), value)
}

fn evaluate_const_loop<'source, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    context: &ConstCallContext<'_, 'source, MAX_ITEMS, MAX_PARAMETERS>,
    loop_statement: &crate::WhileLoop<'source>,
    return_type: ConstCallType,
    resolver: &mut ConstCallResolver<'source, '_>,
    depth: ConstEvalDepth,
) -> Result<Option<u128>, SemanticErrorKind> {
    let mut lexical_names = [None; MAX_CONST_CALL_BINDINGS];
    if loop_statement.condition.is_some() {
        let bindings = &resolver.arguments[resolver.constant_count..resolver.count];
        for (name, binding) in lexical_names.iter_mut().zip(bindings.iter().flatten()) {
            *name = Some(binding.name);
        }
    }
    let builtin_names = |path: &str| {
        scoped_builtin_names(context.module, path, |name| {
            lexical_names.iter().flatten().any(|local| *local == name)
        })
    };
    let scalar_types = |name: &str| resolve_expression_scalar_type(context.module, name);
    let condition = loop_statement
        .condition
        .map(|source| -> Result<_, SemanticErrorKind> {
            let tree = crate::ExpressionParser::<MAX_CONST_FUNCTION_EXPRESSION_NODES>::new(source)
                .with_builtin_names(&builtin_names)
                .with_module_scalar_types(&scalar_types)
                .parse_condition()
                .map_err(|error| SemanticErrorKind::Expression(error.kind))?;
            validate_const_scalar_expression(context, &tree, ConstCallType::Bool, resolver)?;
            Ok(tree)
        })
        .transpose()?;
    let mut iterations = 0usize;
    loop {
        if let Some(condition) = condition.as_ref()
            && !evaluate_boolean_const_expression(
                context,
                condition,
                condition.root(),
                resolver,
                depth,
            )?
        {
            break;
        }
        if iterations == MAX_CONST_LOOP_ITERATIONS {
            return Err(SemanticErrorKind::ConstLoopLimitExceeded);
        }
        iterations = iterations
            .checked_add(1)
            .ok_or(SemanticErrorKind::ConstLoopLimitExceeded)?;
        let binding_checkpoint = resolver.count;
        let mut break_loop = false;
        let mut continue_loop = false;
        for operation in loop_statement.operations().iter().flatten() {
            match operation {
                crate::LoopOperation::Local(local) => {
                    evaluate_const_local(context, local, None, resolver, depth)?;
                }
                crate::LoopOperation::Assignment(assignment) => {
                    evaluate_const_assignment(context, assignment, resolver, depth)?;
                }
                crate::LoopOperation::Expression(statement) => {
                    evaluate_const_expression_statement(context, statement, resolver, depth)?;
                }
                crate::LoopOperation::NestedUnitLoop => {}
                crate::LoopOperation::NestedBlock(index) => {
                    let block = loop_statement.nested_blocks()[*index]
                        .as_ref()
                        .ok_or(SemanticErrorKind::UnsupportedConstCall)?;
                    let mut nested_iterations = 0usize;
                    'nested: loop {
                        if nested_iterations == MAX_CONST_LOOP_ITERATIONS {
                            return Err(SemanticErrorKind::ConstLoopLimitExceeded);
                        }
                        nested_iterations += 1;
                        if let Some(condition) = block.entry_condition {
                            let tree = condition
                                .parse_condition::<MAX_CONST_FUNCTION_EXPRESSION_NODES>()
                                .map_err(|error| SemanticErrorKind::Expression(error.kind))?;
                            if !evaluate_boolean_const_expression(
                                context,
                                &tree,
                                tree.root(),
                                resolver,
                                depth,
                            )? {
                                break;
                            }
                        }
                        let nested_checkpoint = resolver.count;
                        for action_index in 0..=block.action_count() {
                            let control_count = block
                                .conditional_blocks()
                                .len()
                                .checked_add(block.conditional_returns().len())
                                .and_then(|count| {
                                    count.checked_add(block.conditional_continues().len())
                                })
                                .and_then(|count| {
                                    count.checked_add(block.conditional_breaks().len())
                                })
                                .and_then(|count| {
                                    count.checked_add(block.unconditional_controls().len())
                                })
                                .ok_or(SemanticErrorKind::UnsupportedConstCall)?;
                            for control_order in 0..control_count {
                                for ((branch, branch_action_index), branch_control_order) in block
                                    .conditional_blocks()
                                    .iter()
                                    .flatten()
                                    .zip(block.conditional_block_action_indices())
                                    .zip(block.conditional_block_control_orders())
                                {
                                    if action_index != *branch_action_index
                                        || control_order != *branch_control_order
                                    {
                                        continue;
                                    }
                                    let condition = branch
                                        .parse_condition::<MAX_CONST_FUNCTION_EXPRESSION_NODES>()
                                        .map_err(|error| {
                                            SemanticErrorKind::Expression(error.kind)
                                        })?;
                                    let condition_is_true = evaluate_boolean_const_expression(
                                        context,
                                        &condition,
                                        condition.root(),
                                        resolver,
                                        depth,
                                    )?;
                                    let selected = if condition_is_true {
                                        Some((branch.actions(), branch.terminal))
                                    } else {
                                        let mut selected = None;
                                        for else_arm in branch.else_arms().iter().flatten() {
                                            if let Some(condition) = else_arm
                                                .parse_condition::<
                                                    MAX_CONST_FUNCTION_EXPRESSION_NODES,
                                                >()
                                                .map_err(|error| {
                                                    SemanticErrorKind::Expression(error.kind)
                                                })?
                                            {
                                                if !evaluate_boolean_const_expression(
                                                    context,
                                                    &condition,
                                                    condition.root(),
                                                    resolver,
                                                    depth,
                                                )? {
                                                    continue;
                                                }
                                            }
                                            selected =
                                                Some((else_arm.actions(), else_arm.terminal));
                                            break;
                                        }
                                        selected
                                    };
                                    let Some((selected_actions, selected_terminal)) = selected
                                    else {
                                        continue;
                                    };
                                    let branch_checkpoint = resolver.count;
                                    for action in selected_actions.iter().flatten() {
                                        match action {
                                            crate::ConditionalLoopAction::Local(local) => {
                                                evaluate_const_local(
                                                    context, local, None, resolver, depth,
                                                )?;
                                            }
                                            crate::ConditionalLoopAction::Assignment(
                                                assignment,
                                            ) => {
                                                evaluate_const_assignment(
                                                    context, assignment, resolver, depth,
                                                )?;
                                            }
                                            crate::ConditionalLoopAction::Expression(statement) => {
                                                evaluate_const_expression_statement(
                                                    context, statement, resolver, depth,
                                                )?;
                                            }
                                        }
                                    }
                                    match selected_terminal {
                                        crate::NestedLoopUnconditionalControl::Break(target) => {
                                            resolver.truncate(branch_checkpoint)?;
                                            resolver.truncate(nested_checkpoint)?;
                                            if target == crate::NestedLoopControlTarget::Outer {
                                                break_loop = true;
                                            }
                                            break 'nested;
                                        }
                                        crate::NestedLoopUnconditionalControl::Continue(target) => {
                                            resolver.truncate(branch_checkpoint)?;
                                            resolver.truncate(nested_checkpoint)?;
                                            if target == crate::NestedLoopControlTarget::Outer {
                                                continue_loop = true;
                                                break 'nested;
                                            }
                                            continue 'nested;
                                        }
                                        crate::NestedLoopUnconditionalControl::Return(value) => {
                                            return Ok(Some(evaluate_const_return_statement(
                                                context,
                                                &value,
                                                return_type,
                                                resolver,
                                                depth,
                                            )?));
                                        }
                                    }
                                }
                                for ((control, action_index_for_control), stored_control_order) in
                                    block
                                        .unconditional_controls()
                                        .iter()
                                        .flatten()
                                        .zip(block.unconditional_control_action_indices())
                                        .zip(block.unconditional_control_orders())
                                {
                                    if action_index != *action_index_for_control
                                        || control_order != *stored_control_order
                                    {
                                        continue;
                                    }
                                    match control {
                                        crate::NestedLoopUnconditionalControl::Break(target) => {
                                            resolver.truncate(nested_checkpoint)?;
                                            if *target == crate::NestedLoopControlTarget::Outer {
                                                break_loop = true;
                                            }
                                            break 'nested;
                                        }
                                        crate::NestedLoopUnconditionalControl::Continue(target) => {
                                            resolver.truncate(nested_checkpoint)?;
                                            if *target == crate::NestedLoopControlTarget::Outer {
                                                continue_loop = true;
                                                break 'nested;
                                            }
                                            continue 'nested;
                                        }
                                        crate::NestedLoopUnconditionalControl::Return(value) => {
                                            return Ok(Some(evaluate_const_return_statement(
                                                context,
                                                value,
                                                return_type,
                                                resolver,
                                                depth,
                                            )?));
                                        }
                                    }
                                }
                                for (
                                    ((condition, break_action_index), break_control_order),
                                    target,
                                ) in block
                                    .conditional_breaks()
                                    .iter()
                                    .flatten()
                                    .zip(block.conditional_break_action_indices())
                                    .zip(block.conditional_break_control_orders())
                                    .zip(block.conditional_break_targets())
                                {
                                    if action_index == *break_action_index
                                        && control_order == *break_control_order
                                    {
                                        let tree = condition
                                            .parse_condition::<MAX_CONST_FUNCTION_EXPRESSION_NODES>(
                                            )
                                            .map_err(|error| {
                                                SemanticErrorKind::Expression(error.kind)
                                            })?;
                                        if evaluate_boolean_const_expression(
                                            context,
                                            &tree,
                                            tree.root(),
                                            resolver,
                                            depth,
                                        )? {
                                            resolver.truncate(nested_checkpoint)?;
                                            if *target == crate::NestedLoopControlTarget::Outer {
                                                break_loop = true;
                                            }
                                            break 'nested;
                                        }
                                    }
                                }
                                for ((conditional, return_action_index), return_control_order) in
                                    block
                                        .conditional_returns()
                                        .iter()
                                        .flatten()
                                        .zip(block.conditional_return_action_indices())
                                        .zip(block.conditional_return_control_orders())
                                {
                                    if action_index == *return_action_index
                                        && control_order == *return_control_order
                                    {
                                        let condition = conditional
                                            .parse_condition::<MAX_CONST_FUNCTION_EXPRESSION_NODES>(
                                            )
                                            .map_err(|error| {
                                                SemanticErrorKind::Expression(error.kind)
                                            })?;
                                        if evaluate_boolean_const_expression(
                                            context,
                                            &condition,
                                            condition.root(),
                                            resolver,
                                            depth,
                                        )? {
                                            let value = crate::LoopReturn {
                                                value: conditional.value,
                                                value_span: conditional.value_span,
                                            };
                                            return Ok(Some(evaluate_const_return_statement(
                                                context,
                                                &value,
                                                return_type,
                                                resolver,
                                                depth,
                                            )?));
                                        }
                                    }
                                }
                                for (
                                    ((condition, continue_action_index), continue_control_order),
                                    target,
                                ) in block
                                    .conditional_continues()
                                    .iter()
                                    .flatten()
                                    .zip(block.conditional_continue_action_indices())
                                    .zip(block.conditional_continue_control_orders())
                                    .zip(block.conditional_continue_targets())
                                {
                                    if action_index == *continue_action_index
                                        && control_order == *continue_control_order
                                    {
                                        let tree = condition
                                            .parse_condition::<MAX_CONST_FUNCTION_EXPRESSION_NODES>(
                                            )
                                            .map_err(|error| {
                                                SemanticErrorKind::Expression(error.kind)
                                            })?;
                                        if evaluate_boolean_const_expression(
                                            context,
                                            &tree,
                                            tree.root(),
                                            resolver,
                                            depth,
                                        )? {
                                            resolver.truncate(nested_checkpoint)?;
                                            if *target == crate::NestedLoopControlTarget::Outer {
                                                continue_loop = true;
                                                break 'nested;
                                            }
                                            continue 'nested;
                                        }
                                    }
                                }
                            }
                            if action_index == block.action_count() {
                                break;
                            }
                            let action = block.actions()[action_index]
                                .as_ref()
                                .ok_or(SemanticErrorKind::UnsupportedConstCall)?;
                            match action {
                                crate::ConditionalLoopAction::Local(local) => {
                                    evaluate_const_local(context, local, None, resolver, depth)?
                                }
                                crate::ConditionalLoopAction::Assignment(assignment) => {
                                    evaluate_const_assignment(
                                        context, assignment, resolver, depth,
                                    )?;
                                }
                                crate::ConditionalLoopAction::Expression(statement) => {
                                    evaluate_const_expression_statement(
                                        context, statement, resolver, depth,
                                    )?;
                                }
                            }
                        }
                        resolver.truncate(nested_checkpoint)?;
                    }
                    if break_loop || continue_loop {
                        break;
                    }
                }
                crate::LoopOperation::ConditionalBlock(index) => {
                    let block = loop_statement.conditional_blocks()[*index]
                        .as_ref()
                        .ok_or(SemanticErrorKind::UnsupportedConstCall)?;
                    let condition = block
                        .parse_condition::<MAX_CONST_FUNCTION_EXPRESSION_NODES>()
                        .map_err(|error| SemanticErrorKind::Expression(error.kind))?;
                    let condition_selected = evaluate_boolean_const_expression(
                        context,
                        &condition,
                        condition.root(),
                        resolver,
                        depth,
                    )?;
                    let (actions, terminal) = if condition_selected {
                        (block.actions(), block.terminal)
                    } else {
                        let mut selected = None;
                        if let Some(else_index) = block.else_arm {
                            for arm in loop_statement.conditional_else_arms()
                                [else_index..else_index + block.else_arm_count]
                                .iter()
                                .flatten()
                            {
                                let arm_selected = if let Some(condition) = arm
                                    .parse_condition::<MAX_CONST_FUNCTION_EXPRESSION_NODES>()
                                    .map_err(|error| SemanticErrorKind::Expression(error.kind))?
                                {
                                    evaluate_boolean_const_expression(
                                        context,
                                        &condition,
                                        condition.root(),
                                        resolver,
                                        depth,
                                    )?
                                } else {
                                    true
                                };
                                if arm_selected {
                                    selected = Some((arm.actions(), arm.terminal));
                                    break;
                                }
                            }
                        }
                        let Some(selected) = selected else {
                            continue;
                        };
                        selected
                    };
                    let block_checkpoint = resolver.count;
                    for action in actions.iter().flatten() {
                        match action {
                            crate::ConditionalLoopAction::Local(local) => {
                                evaluate_const_local(context, local, None, resolver, depth)?;
                            }
                            crate::ConditionalLoopAction::Assignment(assignment) => {
                                evaluate_const_assignment(context, assignment, resolver, depth)?;
                            }
                            crate::ConditionalLoopAction::Expression(statement) => {
                                evaluate_const_expression_statement(
                                    context, statement, resolver, depth,
                                )?;
                            }
                        }
                    }
                    match terminal {
                        Some(crate::ConditionalLoopTerminal::Break) => break_loop = true,
                        Some(crate::ConditionalLoopTerminal::Continue) => {}
                        Some(crate::ConditionalLoopTerminal::Return(return_statement)) => {
                            return Ok(Some(evaluate_const_return_statement(
                                context,
                                &return_statement,
                                return_type,
                                resolver,
                                depth,
                            )?));
                        }
                        None => {
                            resolver.truncate(block_checkpoint)?;
                            continue;
                        }
                    }
                    resolver.truncate(block_checkpoint)?;
                    break;
                }
                crate::LoopOperation::Break => {
                    break_loop = true;
                    break;
                }
                crate::LoopOperation::Continue => break,
                crate::LoopOperation::ConditionalBreak(conditional)
                | crate::LoopOperation::ConditionalContinue(conditional) => {
                    let tree = conditional
                        .parse_condition::<MAX_CONST_FUNCTION_EXPRESSION_NODES>()
                        .map_err(|error| SemanticErrorKind::Expression(error.kind))?;
                    if evaluate_boolean_const_expression(
                        context,
                        &tree,
                        tree.root(),
                        resolver,
                        depth,
                    )? {
                        if matches!(operation, crate::LoopOperation::ConditionalBreak(_)) {
                            break_loop = true;
                        }
                        break;
                    }
                }
                crate::LoopOperation::ConditionalReturn(conditional) => {
                    let condition = conditional
                        .parse_condition::<MAX_CONST_FUNCTION_EXPRESSION_NODES>()
                        .map_err(|error| SemanticErrorKind::Expression(error.kind))?;
                    if evaluate_boolean_const_expression(
                        context,
                        &condition,
                        condition.root(),
                        resolver,
                        depth,
                    )? {
                        let value = conditional
                            .parse_value::<MAX_CONST_FUNCTION_EXPRESSION_NODES>()
                            .map_err(|error| SemanticErrorKind::Expression(error.kind))?;
                        return Ok(Some(match return_type {
                            ConstCallType::Bool => u128::from(evaluate_boolean_const_expression(
                                context,
                                &value,
                                value.root(),
                                resolver,
                                depth,
                            )?),
                            ConstCallType::Integer(ty) => evaluate_integer_const_expression(
                                context,
                                &value,
                                value.root(),
                                ty,
                                resolver,
                                depth,
                            )?,
                        }));
                    }
                }
                crate::LoopOperation::Return(loop_return) => {
                    return evaluate_const_function_result(
                        context, loop_return.value, return_type, resolver, depth,
                    )
                    .map(Some);
                }
            }
        }
        resolver.truncate(binding_checkpoint)?;
        if break_loop {
            break;
        }
    }
    Ok(None)
}

fn evaluate_boolean_const_expression<
    const MAX_NODES: usize,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    context: &ConstCallContext<'_, '_, MAX_ITEMS, MAX_PARAMETERS>,
    tree: &ExpressionTree<'_, MAX_NODES>,
    id: ExprId,
    constants: &ConstCallResolver<'_, '_>,
    depth: ConstEvalDepth,
) -> Result<bool, SemanticErrorKind> {
    if inline_const_has_invalid_capture(tree, id, constants, false, 0) {
        return Err(SemanticErrorKind::UnsupportedConstCall);
    }
    if expression_contains_call(tree, id, 0)
        || expression_requires_typed_integer_evaluation(tree, constants)
    {
        evaluate_call_aware_boolean(context, tree, id, constants, depth)
    } else {
        evaluate_boolean_constant(tree, id, constants, 0).map_err(SemanticErrorKind::Execution)
    }
}

fn evaluate_integer_const_expression<
    const MAX_EXPRESSION_NODES: usize,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    context: &ConstCallContext<'_, '_, MAX_ITEMS, MAX_PARAMETERS>,
    tree: &ExpressionTree<'_, MAX_EXPRESSION_NODES>,
    id: ExprId,
    ty: crate::IntegerType,
    constants: &ConstCallResolver<'_, '_>,
    depth: ConstEvalDepth,
) -> Result<u128, SemanticErrorKind> {
    evaluate_integer_const_expression_with_result_check(
        context, tree, id, ty, constants, depth, false,
    )
}

fn evaluate_integer_const_expression_with_result_check<
    const MAX_EXPRESSION_NODES: usize,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    context: &ConstCallContext<'_, '_, MAX_ITEMS, MAX_PARAMETERS>,
    tree: &ExpressionTree<'_, MAX_EXPRESSION_NODES>,
    id: ExprId,
    ty: crate::IntegerType,
    constants: &ConstCallResolver<'_, '_>,
    depth: ConstEvalDepth,
    check_result_type: bool,
) -> Result<u128, SemanticErrorKind> {
    if inline_const_has_invalid_capture(tree, id, constants, false, 0) {
        return Err(SemanticErrorKind::UnsupportedConstCall);
    }
    if matches!(
        tree.expression(id).map(|expression| expression.kind),
        Some(ExprKind::Call { .. })
    ) {
        return evaluate_integer_const_call::<MAX_EXPRESSION_NODES, MAX_ITEMS, MAX_PARAMETERS>(
            context, tree, id, ty, constants, depth,
        );
    }
    if expression_contains_call(tree, id, 0) {
        return evaluate_call_aware_integer(context, tree, id, ty, constants, depth);
    }
    if expression_requires_typed_integer_evaluation(tree, constants) {
        return evaluate_call_aware_integer(context, tree, id, ty, constants, depth);
    }
    if ty.is_signed() {
        evaluate_signed_integer(tree, id, ty, context.target, constants, 0)
            .map_err(SemanticErrorKind::Execution)
    } else if id != tree.root() {
        tree.evaluate_at(id, constants)
            .map_err(|error| SemanticErrorKind::Execution(ExecutionError::Arithmetic(error)))
    } else {
        let program = lower_expression_with_expected_integer::<
            MAX_CONSTANT_IR_INSTRUCTIONS,
            MAX_EXPRESSION_NODES,
        >(tree, context.target.pointer_bits(), Some(ty))
        .map_err(|error| SemanticErrorKind::Lowering(error.kind))?;
        let result = if check_result_type {
            program.execute_with_declared_integer::<_, MAX_CONSTANT_STACK_VALUES>(constants, ty)
        } else {
            program
                .execute_with_expected_integer::<_, MAX_CONSTANT_STACK_VALUES>(constants, Some(ty))
        };
        result.map_err(SemanticErrorKind::Execution)
    }
}

fn expression_requires_typed_integer_evaluation<R: ConstantResolver, const MAX_NODES: usize>(
    tree: &ExpressionTree<'_, MAX_NODES>,
    constants: &R,
) -> bool {
    if contains_scalar_const_statements(tree) {
        return true;
    }
    tree.nodes().iter().flatten().any(|expression| {
        // Compute unsigned cast operands at their inferred source width.
        if let ExprKind::Cast {
            operand,
            target: crate::CastType::Integer(target),
        } = expression.kind
            && target.is_signed()
            && matches!(
                tree.expression(operand).map(|operand| operand.kind),
                Some(
                    ExprKind::Unary { .. }
                        | ExprKind::Binary { .. }
                        | ExprKind::Cast { .. }
                        | ExprKind::InlineConst { .. }
                )
            )
            && expression_integer_type(tree, operand, constants)
                .is_some_and(|source| !source.is_signed())
        {
            return true;
        }
        matches!(
            expression.kind,
            ExprKind::Binary {
                operator: BinaryOperator::ShiftLeft | BinaryOperator::ShiftRight,
                ..
            }
                | ExprKind::WrappingArithmetic { .. }
                | ExprKind::SaturatingArithmetic { .. }
                | ExprKind::IntegerRotate { .. }
                | ExprKind::IntegerFunnelShift { .. }
                | ExprKind::IntegerSignCast { .. }
                | ExprKind::IntegerWidthCast { .. }
                | ExprKind::IntegerClampMagnitude { .. }
                | ExprKind::IntegerEndianFrom { .. }
                | ExprKind::IntegerFromBytes { .. }
                | ExprKind::IntegerAssociatedConstant { .. }
                | ExprKind::TypeLayout { .. }
                | ExprKind::IntegerWrappingShift { .. }
                | ExprKind::IntegerWrappingPower { .. }
                | ExprKind::IntegerBitTransform { .. }
                | ExprKind::IntegerUnsignedAbsolute { .. }
                | ExprKind::IntegerPairTransform { .. }
                | ExprKind::IntegerClamp { .. }
                | ExprKind::IntegerBitCount { .. }
                | ExprKind::IntegerLogarithm { .. }
        )
    })
}

fn inline_const_has_invalid_capture<const MAX_NODES: usize>(
    tree: &ExpressionTree<'_, MAX_NODES>,
    id: ExprId,
    constants: &ConstCallResolver<'_, '_>,
    inside_inline_const: bool,
    depth: usize,
) -> bool {
    if depth == 64 {
        return true;
    }
    let Some(expression) = tree.expression(id) else {
        return true;
    };
    let recurse = |operand, inside| {
        inline_const_has_invalid_capture(tree, operand, constants, inside, depth + 1)
    };
    match expression.kind {
        ExprKind::Identifier(name) if inside_inline_const => {
            constants.has_nonconstant_binding(name) || !constants.has_module_constant(name)
        }
        ExprKind::Call {
            arguments,
            argument_count,
            ..
        } => arguments[..argument_count]
            .iter()
            .flatten()
            .any(|argument| recurse(*argument, inside_inline_const)),
        ExprKind::Array {
            elements,
            element_count,
        } => elements[..element_count]
            .iter()
            .flatten()
            .any(|element| recurse(*element, inside_inline_const)),
        ExprKind::ArrayRepeat { element, .. } => recurse(element, inside_inline_const),
        ExprKind::Tuple {
            elements,
            element_count,
        } => elements[..element_count]
            .iter()
            .flatten()
            .any(|element| recurse(*element, inside_inline_const)),
        ExprKind::TupleField { base, .. } => recurse(base, inside_inline_const),
        ExprKind::Index { base, index } => {
            recurse(base, inside_inline_const) || recurse(index, inside_inline_const)
        }
        ExprKind::RangeIndex {
            base, start, end, ..
        } => {
            recurse(base, inside_inline_const)
                || start.is_some_and(|start| recurse(start, inside_inline_const))
                || end.is_some_and(|end| recurse(end, inside_inline_const))
        }
        ExprKind::SliceLen { base }
        | ExprKind::SliceIsEmpty { base }
        | ExprKind::StrAsBytes { base }
        | ExprKind::CStrToBytes { base, .. }
        | ExprKind::ReferenceAsPointer { base, .. } => recurse(base, inside_inline_const),
        ExprKind::RawPointerIsNull { base } | ExprKind::RawPointerIsAligned { base } => {
            recurse(base, inside_inline_const)
        }
        ExprKind::RawPointerAddress { base }
        | ExprKind::RawPointerMutability { base, .. }
        | ExprKind::RawPointerPointeeCast { base, .. }
        | ExprKind::RawPointerAsReference { base, .. } => recurse(base, inside_inline_const),
        ExprKind::RawPointerWithAddress { base, address } => {
            recurse(base, inside_inline_const) || recurse(address, inside_inline_const)
        }
        ExprKind::RawPointerWithMetadata { base, metadata } => {
            recurse(base, inside_inline_const) || recurse(metadata, inside_inline_const)
        }
        ExprKind::RawPointerWrite { base, value, .. } => {
            recurse(base, inside_inline_const) || recurse(value, inside_inline_const)
        }
        ExprKind::RawPointerWriteBytes { base, value, count } => {
            recurse(base, inside_inline_const)
                || recurse(value, inside_inline_const)
                || recurse(count, inside_inline_const)
        }
        ExprKind::RawPointerCopy {
            source,
            destination,
            count,
            ..
        } => {
            recurse(source, inside_inline_const)
                || recurse(destination, inside_inline_const)
                || recurse(count, inside_inline_const)
        }
        ExprKind::RawPointerSwap { left, right } => {
            recurse(left, inside_inline_const) || recurse(right, inside_inline_const)
        }
        ExprKind::RawPointerOffset { base, offset, .. } => {
            recurse(base, inside_inline_const) || recurse(offset, inside_inline_const)
        }
        ExprKind::RawPointerDifference {
            pointer, origin, ..
        } => recurse(pointer, inside_inline_const) || recurse(origin, inside_inline_const),
        ExprKind::RawPointerAlignOffset { base, alignment } => {
            recurse(base, inside_inline_const) || recurse(alignment, inside_inline_const)
        }
        ExprKind::RawPointerMask { base, mask } => {
            recurse(base, inside_inline_const) || recurse(mask, inside_inline_const)
        }
        ExprKind::RawPointerIsAlignedTo { base, alignment } => {
            recurse(base, inside_inline_const) || recurse(alignment, inside_inline_const)
        }
        ExprKind::RawPointerDrop { base } => recurse(base, inside_inline_const),
        ExprKind::UnsignedIntegerPredicate { base, argument, .. } => {
            recurse(base, inside_inline_const)
                || argument.is_some_and(|argument| recurse(argument, inside_inline_const))
        }
        ExprKind::SignedIntegerPredicate { base, .. } => recurse(base, inside_inline_const),
        ExprKind::AsciiPredicate { base, .. } => recurse(base, inside_inline_const),
        ExprKind::WrappingArithmetic { base, argument, .. } => {
            recurse(base, inside_inline_const) || recurse(argument, inside_inline_const)
        }
        ExprKind::UncheckedIntegerOperation {
            base,
            argument,
            second_argument,
            ..
        } => {
            recurse(base, inside_inline_const)
                || argument.is_some_and(|argument| recurse(argument, inside_inline_const))
                || second_argument.is_some_and(|argument| recurse(argument, inside_inline_const))
        }
        ExprKind::CheckedIntegerOption { base, argument, .. } => {
            recurse(base, inside_inline_const)
                || argument.is_some_and(|argument| recurse(argument, inside_inline_const))
        }
        ExprKind::IntegerOptionUnwrapOr {
            option, fallback, ..
        } => {
            recurse(option, inside_inline_const)
                || fallback.is_some_and(|fallback| recurse(fallback, inside_inline_const))
        }
        ExprKind::IntegerOptionPredicate {
            option, closure, ..
        } => {
            recurse(option, inside_inline_const)
                || closure.is_some_and(|closure| recurse(closure, inside_inline_const))
        }
        ExprKind::IntegerOptionMapOr {
            option,
            default,
            closure,
        } => {
            recurse(option, inside_inline_const)
                || recurse(default, inside_inline_const)
                || recurse(closure, inside_inline_const)
        }
        ExprKind::IntegerOptionMapOrElse {
            option,
            default_closure,
            map_closure,
        } => {
            recurse(option, inside_inline_const)
                || recurse(default_closure, inside_inline_const)
                || recurse(map_closure, inside_inline_const)
        }
        ExprKind::IntegerOptionMapOrDefault {
            option,
            map_closure,
        } => recurse(option, inside_inline_const) || recurse(map_closure, inside_inline_const),
        ExprKind::IntegerOptionMap { option, closure } => {
            recurse(option, inside_inline_const) || recurse(closure, inside_inline_const)
        }
        ExprKind::IntegerOptionAndThen { option, closure } => {
            recurse(option, inside_inline_const) || recurse(closure, inside_inline_const)
        }
        ExprKind::IntegerOptionOrElse { option, closure } => {
            recurse(option, inside_inline_const) || recurse(closure, inside_inline_const)
        }
        ExprKind::IntegerOptionOr {
            option,
            alternative,
        } => recurse(option, inside_inline_const) || recurse(alternative, inside_inline_const),
        ExprKind::IntegerOptionXor {
            option,
            alternative,
        } => recurse(option, inside_inline_const) || recurse(alternative, inside_inline_const),
        ExprKind::IntegerOptionAnd {
            option,
            alternative,
        } => recurse(option, inside_inline_const) || recurse(alternative, inside_inline_const),
        ExprKind::IntegerOptionThenSome { condition, value } => {
            recurse(condition, inside_inline_const) || recurse(value, inside_inline_const)
        }
        ExprKind::IntegerOptionThen { condition, closure } => {
            recurse(condition, inside_inline_const) || recurse(closure, inside_inline_const)
        }
        ExprKind::IntegerOptionInspect { option, closure } => {
            recurse(option, inside_inline_const) || recurse(closure, inside_inline_const)
        }
        ExprKind::IntegerOptionFilter { option, closure } => {
            recurse(option, inside_inline_const) || recurse(closure, inside_inline_const)
        }
        ExprKind::Closure { body, .. } => recurse(body, inside_inline_const),
        ExprKind::SaturatingArithmetic { base, argument, .. } => {
            recurse(base, inside_inline_const) || recurse(argument, inside_inline_const)
        }
        ExprKind::IntegerRotate { base, distance, .. } => {
            recurse(base, inside_inline_const) || recurse(distance, inside_inline_const)
        }
        ExprKind::IntegerFunnelShift {
            base,
            other,
            distance,
            ..
        } => {
            recurse(base, inside_inline_const)
                || recurse(other, inside_inline_const)
                || recurse(distance, inside_inline_const)
        }
        ExprKind::IntegerSignCast { base, .. } | ExprKind::IntegerWidthCast { base, .. } => {
            recurse(base, inside_inline_const)
        }
        ExprKind::IntegerClampMagnitude { base, limit } => {
            recurse(base, inside_inline_const) || recurse(limit, inside_inline_const)
        }
        ExprKind::IntegerEndianFrom { value, .. } => recurse(value, inside_inline_const),
        ExprKind::IntegerFromBytes { bytes, .. } => recurse(bytes, inside_inline_const),
        ExprKind::IntegerToBytes { base, .. } => recurse(base, inside_inline_const),
        ExprKind::IntegerAssociatedConstant { .. }
        | ExprKind::TypeLayout { .. }
        | ExprKind::DerivedEnumClone { .. } => false,
        ExprKind::IntegerWrappingShift { base, distance, .. } => {
            recurse(base, inside_inline_const) || recurse(distance, inside_inline_const)
        }
        ExprKind::IntegerWrappingPower { base, exponent, .. } => {
            recurse(base, inside_inline_const) || recurse(exponent, inside_inline_const)
        }
        ExprKind::IntegerBitTransform { base, .. } => recurse(base, inside_inline_const),
        ExprKind::IntegerUnsignedAbsolute { base } => recurse(base, inside_inline_const),
        ExprKind::IntegerPairTransform { base, other, .. } => {
            recurse(base, inside_inline_const) || recurse(other, inside_inline_const)
        }
        ExprKind::IntegerClamp {
            base,
            minimum,
            maximum,
        } => {
            recurse(base, inside_inline_const)
                || recurse(minimum, inside_inline_const)
                || recurse(maximum, inside_inline_const)
        }
        ExprKind::IntegerBitCount { base, .. } => recurse(base, inside_inline_const),
        ExprKind::IntegerLogarithm { base, radix, .. } => {
            recurse(base, inside_inline_const)
                || radix.is_some_and(|radix| recurse(radix, inside_inline_const))
        }
        ExprKind::StrIsCharBoundary { base, index } => {
            recurse(base, inside_inline_const) || recurse(index, inside_inline_const)
        }
        ExprKind::InlineConst { operand } => recurse(operand, true),
        ExprKind::Cast { operand, .. }
        | ExprKind::Ascribe { operand, .. }
        | ExprKind::Unary { operand, .. }
        | ExprKind::Return { operand }
        | ExprKind::UnsafeBlock { operand }
        | ExprKind::LoopBreak { operand } => recurse(operand, inside_inline_const),
        ExprKind::Binary { left, right, .. } => {
            recurse(left, inside_inline_const) || recurse(right, inside_inline_const)
        }
        ExprKind::Sequence { first, then } => {
            recurse(first, inside_inline_const) || recurse(then, inside_inline_const)
        }
        ExprKind::If {
            condition,
            then_branch,
            else_branch,
        }
        | ExprKind::LoopBreakIf {
            condition,
            then_branch,
            else_branch,
        } => {
            recurse(condition, inside_inline_const)
                || recurse(then_branch, inside_inline_const)
                || recurse(else_branch, inside_inline_const)
        }
        ExprKind::Unit
        | ExprKind::DefaultValue
        | ExprKind::Integer(_)
        | ExprKind::Bool(_)
        | ExprKind::Char(_)
        | ExprKind::ByteChar(_)
        | ExprKind::String(_)
        | ExprKind::ByteString(_)
        | ExprKind::CString(_)
        | ExprKind::ClosureParameter { .. }
        | ExprKind::Identifier(_) => false,
    }
}

fn expression_contains_call<const MAX_NODES: usize>(
    tree: &ExpressionTree<'_, MAX_NODES>,
    id: ExprId,
    depth: usize,
) -> bool {
    if depth == 64 {
        return true;
    }
    let Some(expression) = tree.expression(id) else {
        return true;
    };
    let recurse = |operand| expression_contains_call(tree, operand, depth + 1);
    match expression.kind {
        ExprKind::Call { .. } => true,
        ExprKind::Array {
            elements,
            element_count,
        } => elements[..element_count]
            .iter()
            .flatten()
            .any(|element| recurse(*element)),
        ExprKind::ArrayRepeat { element, .. } => recurse(element),
        ExprKind::Tuple {
            elements,
            element_count,
        } => elements[..element_count]
            .iter()
            .flatten()
            .any(|element| recurse(*element)),
        ExprKind::TupleField { base, .. } => recurse(base),
        ExprKind::Index { base, index } => recurse(base) || recurse(index),
        ExprKind::RangeIndex {
            base, start, end, ..
        } => recurse(base) || start.is_some_and(recurse) || end.is_some_and(recurse),
        ExprKind::SliceLen { base }
        | ExprKind::SliceIsEmpty { base }
        | ExprKind::StrAsBytes { base }
        | ExprKind::CStrToBytes { base, .. }
        | ExprKind::ReferenceAsPointer { base, .. } => recurse(base),
        ExprKind::RawPointerIsNull { base } | ExprKind::RawPointerIsAligned { base } => {
            recurse(base)
        }
        ExprKind::RawPointerAddress { base }
        | ExprKind::RawPointerMutability { base, .. }
        | ExprKind::RawPointerPointeeCast { base, .. }
        | ExprKind::RawPointerAsReference { base, .. } => recurse(base),
        ExprKind::RawPointerWithAddress { base, address } => recurse(base) || recurse(address),
        ExprKind::RawPointerWithMetadata { base, metadata } => recurse(base) || recurse(metadata),
        ExprKind::RawPointerWrite { base, value, .. } => recurse(base) || recurse(value),
        ExprKind::RawPointerWriteBytes { base, value, count } => {
            recurse(base) || recurse(value) || recurse(count)
        }
        ExprKind::RawPointerCopy {
            source,
            destination,
            count,
            ..
        } => recurse(source) || recurse(destination) || recurse(count),
        ExprKind::RawPointerSwap { left, right } => recurse(left) || recurse(right),
        ExprKind::RawPointerOffset { base, offset, .. } => recurse(base) || recurse(offset),
        ExprKind::RawPointerDifference {
            pointer, origin, ..
        } => recurse(pointer) || recurse(origin),
        ExprKind::RawPointerAlignOffset { base, alignment } => recurse(base) || recurse(alignment),
        ExprKind::RawPointerMask { base, mask } => recurse(base) || recurse(mask),
        ExprKind::RawPointerIsAlignedTo { base, alignment } => recurse(base) || recurse(alignment),
        ExprKind::RawPointerDrop { base } => recurse(base),
        ExprKind::UnsignedIntegerPredicate { base, argument, .. } => {
            recurse(base) || argument.is_some_and(recurse)
        }
        ExprKind::SignedIntegerPredicate { base, .. } => recurse(base),
        ExprKind::AsciiPredicate { base, .. } => recurse(base),
        ExprKind::WrappingArithmetic { base, argument, .. } => recurse(base) || recurse(argument),
        ExprKind::UncheckedIntegerOperation {
            base,
            argument,
            second_argument,
            ..
        } => recurse(base) || argument.is_some_and(recurse) || second_argument.is_some_and(recurse),
        ExprKind::CheckedIntegerOption { base, argument, .. } => {
            recurse(base) || argument.is_some_and(recurse)
        }
        ExprKind::IntegerOptionUnwrapOr {
            option, fallback, ..
        } => recurse(option) || fallback.is_some_and(recurse),
        ExprKind::IntegerOptionPredicate {
            option, closure, ..
        } => recurse(option) || closure.is_some_and(recurse),
        ExprKind::IntegerOptionMapOr {
            option,
            default,
            closure,
        } => recurse(option) || recurse(default) || recurse(closure),
        ExprKind::IntegerOptionMapOrElse {
            option,
            default_closure,
            map_closure,
        } => recurse(option) || recurse(default_closure) || recurse(map_closure),
        ExprKind::IntegerOptionMapOrDefault {
            option,
            map_closure,
        } => recurse(option) || recurse(map_closure),
        ExprKind::IntegerOptionMap { option, closure } => recurse(option) || recurse(closure),
        ExprKind::IntegerOptionAndThen { option, closure } => recurse(option) || recurse(closure),
        ExprKind::IntegerOptionOrElse { option, closure } => recurse(option) || recurse(closure),
        ExprKind::IntegerOptionOr {
            option,
            alternative,
        } => recurse(option) || recurse(alternative),
        ExprKind::IntegerOptionXor {
            option,
            alternative,
        } => recurse(option) || recurse(alternative),
        ExprKind::IntegerOptionAnd {
            option,
            alternative,
        } => recurse(option) || recurse(alternative),
        ExprKind::IntegerOptionThenSome { condition, value } => {
            recurse(condition) || recurse(value)
        }
        ExprKind::IntegerOptionThen { condition, closure } => {
            recurse(condition) || recurse(closure)
        }
        ExprKind::IntegerOptionInspect { option, closure } => recurse(option) || recurse(closure),
        ExprKind::IntegerOptionFilter { option, closure } => recurse(option) || recurse(closure),
        ExprKind::Closure { body, .. } => recurse(body),
        ExprKind::SaturatingArithmetic { base, argument, .. } => recurse(base) || recurse(argument),
        ExprKind::IntegerRotate { base, distance, .. } => recurse(base) || recurse(distance),
        ExprKind::IntegerFunnelShift {
            base,
            other,
            distance,
            ..
        } => recurse(base) || recurse(other) || recurse(distance),
        ExprKind::IntegerSignCast { base, .. } | ExprKind::IntegerWidthCast { base, .. } => {
            recurse(base)
        }
        ExprKind::IntegerClampMagnitude { base, limit } => recurse(base) || recurse(limit),
        ExprKind::IntegerEndianFrom { value, .. } => recurse(value),
        ExprKind::IntegerFromBytes { bytes, .. } => recurse(bytes),
        ExprKind::IntegerToBytes { base, .. } => recurse(base),
        ExprKind::IntegerAssociatedConstant { .. }
        | ExprKind::TypeLayout { .. }
        | ExprKind::DerivedEnumClone { .. } => false,
        ExprKind::IntegerWrappingShift { base, distance, .. } => recurse(base) || recurse(distance),
        ExprKind::IntegerWrappingPower { base, exponent, .. } => recurse(base) || recurse(exponent),
        ExprKind::IntegerBitTransform { base, .. } => recurse(base),
        ExprKind::IntegerUnsignedAbsolute { base } => recurse(base),
        ExprKind::IntegerPairTransform { base, other, .. } => recurse(base) || recurse(other),
        ExprKind::IntegerClamp {
            base,
            minimum,
            maximum,
        } => recurse(base) || recurse(minimum) || recurse(maximum),
        ExprKind::IntegerBitCount { base, .. } => recurse(base),
        ExprKind::IntegerLogarithm { base, radix, .. } => {
            recurse(base) || radix.is_some_and(recurse)
        }
        ExprKind::StrIsCharBoundary { base, index } => recurse(base) || recurse(index),
        ExprKind::Cast { operand, .. }
        | ExprKind::Ascribe { operand, .. }
        | ExprKind::Unary { operand, .. }
        | ExprKind::Return { operand }
        | ExprKind::LoopBreak { operand }
        | ExprKind::InlineConst { operand }
        | ExprKind::UnsafeBlock { operand } => recurse(operand),
        ExprKind::Binary { left, right, .. } => recurse(left) || recurse(right),
        ExprKind::Sequence { first, then } => recurse(first) || recurse(then),
        ExprKind::If {
            condition,
            then_branch,
            else_branch,
        }
        | ExprKind::LoopBreakIf {
            condition,
            then_branch,
            else_branch,
        } => recurse(condition) || recurse(then_branch) || recurse(else_branch),
        ExprKind::Unit
        | ExprKind::DefaultValue
        | ExprKind::Integer(_)
        | ExprKind::Bool(_)
        | ExprKind::Char(_)
        | ExprKind::ByteChar(_)
        | ExprKind::String(_)
        | ExprKind::ByteString(_)
        | ExprKind::CString(_)
        | ExprKind::ClosureParameter { .. }
        | ExprKind::Identifier(_) => false,
    }
}

fn character_literal_value<const MAX_NODES: usize>(
    tree: &ExpressionTree<'_, MAX_NODES>,
    mut operand: ExprId,
) -> Option<(ScalarConstantType, u128)> {
    for _ in 0..MAX_NODES {
        match tree.expression(operand)?.kind {
            ExprKind::Char(value) => return Some((ScalarConstantType::Char, u128::from(value))),
            ExprKind::ByteChar(value) => {
                return Some((
                    ScalarConstantType::Integer(Some(crate::IntegerType::U8)),
                    u128::from(value),
                ));
            }
            ExprKind::InlineConst { operand: inner } => operand = inner,
            _ => return None,
        }
    }
    None
}

fn character_literal_ordering<const MAX_NODES: usize>(
    tree: &ExpressionTree<'_, MAX_NODES>,
    left: ExprId,
    right: ExprId,
) -> Option<core::cmp::Ordering> {
    let (ScalarConstantType::Char, left) = character_literal_value(tree, left)? else {
        return None;
    };
    let (ScalarConstantType::Char, right) = character_literal_value(tree, right)? else {
        return None;
    };
    Some(left.cmp(&right))
}

fn default_integer_cast_source_type<const MAX_NODES: usize>(
    tree: &ExpressionTree<'_, MAX_NODES>,
    mut operand: ExprId,
    target: crate::IntegerType,
) -> crate::IntegerType {
    // Unary and inline-const wrappers preserve the literal or computed operand's inference.
    for _ in 0..MAX_NODES {
        match tree.expression(operand).map(|expression| expression.kind) {
            Some(
                ExprKind::Unary { operand: inner, .. } | ExprKind::InlineConst { operand: inner },
            ) => {
                operand = inner;
            }
            Some(ExprKind::Binary { .. }) => return crate::IntegerType::I32,
            _ => break,
        }
    }
    target
}

pub(crate) fn evaluate_closed_integer<const MAX_EXPRESSION_NODES: usize>(
    expression: &ExpressionTree<'_, MAX_EXPRESSION_NODES>,
    ty: crate::IntegerType,
) -> Result<u128, SemanticErrorKind> {
    let target = TargetLayout::X86_64;
    let module = Module::<0, 0>::empty();
    check_scalar_constant_types(
        expression,
        Some(&module),
        ScalarConstantType::Integer(Some(ty)),
        None,
        &|_| None,
    )
    .map_err(|error| error.kind)?;
    let table = ConstantTable::<0> { constants: [], count: 0 };
    let constants = ConstCallResolver::from_constants(&table, &module, target)?;
    let context = ConstCallContext { module: &module, target };
    evaluate_call_aware_integer(
        &context, expression, expression.root(), ty, &constants, ConstEvalDepth::ROOT,
    )
}

fn evaluate_call_aware_integer<
    const MAX_EXPRESSION_NODES: usize,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    context: &ConstCallContext<'_, '_, MAX_ITEMS, MAX_PARAMETERS>,
    tree: &ExpressionTree<'_, MAX_EXPRESSION_NODES>,
    id: ExprId,
    ty: crate::IntegerType,
    constants: &ConstCallResolver<'_, '_>,
    depth: ConstEvalDepth,
) -> Result<u128, SemanticErrorKind> {
    let depth = depth.enter_expression()?;
    let bits = ty
        .bits(context.target.pointer_bits())
        .ok_or(SemanticErrorKind::UnsupportedConstCall)?;
    let mask = signed_mask(bits);
    let maximum = maximum_unsigned_value(ty.name(), context.target);
    let expression =
        tree.expression(id)
            .ok_or(SemanticErrorKind::Execution(ExecutionError::Arithmetic(
                ConstEvalError::InvalidExpressionTree,
            )))?;
    let arithmetic_error = |error| SemanticErrorKind::Execution(ExecutionError::Arithmetic(error));
    let recurse =
        |operand| evaluate_call_aware_integer(context, tree, operand, ty, constants, depth);
    let value = match expression.kind {
        ExprKind::ByteChar(value) if ty == crate::IntegerType::U8 => u128::from(value),
        ExprKind::Integer(literal) => {
            if literal.suffix.is_some_and(|suffix| suffix != ty.name())
                || (!ty.is_signed() && literal.value > maximum)
                || (ty.is_signed() && literal.value > signed_maximum(bits) as u128)
            {
                return Err(arithmetic_error(ConstEvalError::Overflow));
            }
            literal.value
        }
        ExprKind::Identifier(name) => {
            if constants.resolve_type(name) != Some(ty) {
                return Err(arithmetic_error(ConstEvalError::InvalidCast));
            }
            constants.resolve(name).ok_or(SemanticErrorKind::Execution(
                ExecutionError::UnknownConstant,
            ))?
        }
        ExprKind::Call { .. } => {
            evaluate_integer_const_call(context, tree, id, ty, constants, depth)?
        }
        ExprKind::Unary {
            operator: UnaryOperator::Negate,
            operand,
        } if ty.is_signed() => {
            if let Some(ExprKind::Integer(literal)) =
                tree.expression(operand).map(|operand| operand.kind)
            {
                let limit = 1u128 << (bits - 1);
                if literal.suffix.is_some_and(|suffix| suffix != ty.name()) || literal.value > limit
                {
                    return Err(arithmetic_error(ConstEvalError::Overflow));
                }
                0u128.wrapping_sub(literal.value) & mask
            } else {
                let value = decode_signed(recurse(operand)?, bits);
                encode_signed(
                    value
                        .checked_neg()
                        .ok_or(arithmetic_error(ConstEvalError::Overflow))?,
                    bits,
                )
                .map_err(|error| match error {
                    ExecutionError::Arithmetic(error) => arithmetic_error(error),
                    other => SemanticErrorKind::Execution(other),
                })?
            }
        }
        ExprKind::Unary {
            operator: UnaryOperator::Not,
            operand,
        } => !recurse(operand)? & mask,
        ExprKind::Cast { operand, target } => {
            if target != crate::CastType::Integer(ty) {
                return Err(arithmetic_error(ConstEvalError::InvalidCast));
            }
            if let Some((_, value)) = character_literal_value(tree, operand) {
                return Ok(value & mask);
            }
            if tree.is_boolean_expression_with_resolver(operand, 0, constants) {
                return evaluate_call_aware_boolean(context, tree, operand, constants, depth)
                    .map(u128::from);
            }
            let source_type = integer_expression_type(context, tree, operand, constants)
                .unwrap_or_else(|| default_integer_cast_source_type(tree, operand, ty));
            let source =
                evaluate_call_aware_integer(context, tree, operand, source_type, constants, depth)?;
            let source = if source_type.is_signed() {
                let source_bits = source_type
                    .bits(context.target.pointer_bits())
                    .ok_or_else(|| arithmetic_error(ConstEvalError::InvalidCast))?;
                decode_signed(source, source_bits) as u128
            } else {
                source
            };
            source & mask
        }
        ExprKind::If {
            condition,
            then_branch,
            else_branch,
        } => {
            let condition =
                evaluate_boolean_const_expression(context, tree, condition, constants, depth)?;
            if condition {
                recurse(then_branch)?
            } else {
                recurse(else_branch)?
            }
        }
        ExprKind::Return { operand }
        | ExprKind::LoopBreak { operand }
        | ExprKind::InlineConst { operand } => recurse(operand)?,
        ExprKind::Ascribe {
            operand,
            target: crate::ScalarType::Integer(annotation),
        } if annotation == ty => recurse(operand)?,
        ExprKind::Sequence { first, then } => {
            evaluate_discarded_const_statement(context, tree, first, constants, depth)?;
            recurse(then)?
        }
        ExprKind::Binary {
            operator,
            left,
            right,
        } => {
            let left_bits = recurse(left)?;
            let right_bits = if matches!(
                operator,
                BinaryOperator::ShiftLeft | BinaryOperator::ShiftRight
            ) {
                let right_type = integer_expression_type(context, tree, right, constants)
                    .unwrap_or(crate::IntegerType::I32);
                evaluate_call_aware_integer(context, tree, right, right_type, constants, depth)?
            } else {
                recurse(right)?
            };
            if ty.is_signed() {
                evaluate_call_aware_signed_binary(operator, left_bits, right_bits, bits)
                    .map_err(arithmetic_error)?
            } else {
                evaluate_call_aware_unsigned_binary(operator, left_bits, right_bits, bits)
                    .map_err(arithmetic_error)?
            }
        }
        ExprKind::WrappingArithmetic {
            base,
            argument,
            operator,
            euclidean,
            euclidean_wrapping,
            strict,
            mixed_signedness,
        } => {
            let base_type = integer_expression_type(context, tree, base, constants);
            let argument_type = if mixed_signedness {
                if ty.is_signed() {
                    ty.unsigned_counterpart()
                } else {
                    ty.signed_counterpart()
                }
            } else {
                Some(ty)
            };
            if base_type.is_some_and(|base_type| base_type != ty)
                || (base_type.is_none() && ty != crate::IntegerType::I32)
                || integer_expression_type(context, tree, argument, constants)
                    .is_some_and(|actual| Some(actual) != argument_type)
            {
                return Err(arithmetic_error(ConstEvalError::InvalidCast));
            }
            let left = recurse(base)?;
            let right = evaluate_call_aware_integer(
                context,
                tree,
                argument,
                argument_type.ok_or_else(|| arithmetic_error(ConstEvalError::InvalidCast))?,
                constants,
                depth,
            )?;
            if euclidean {
                return euclidean_integer_arithmetic(
                    left,
                    right,
                    bits,
                    ty.is_signed(),
                    operator,
                    euclidean_wrapping,
                )
                .map_err(arithmetic_error);
            }
            if strict {
                if mixed_signedness {
                    return strict_mixed_integer_arithmetic(
                        left,
                        right,
                        bits,
                        ty.is_signed(),
                        operator,
                    )
                    .map_err(arithmetic_error);
                }
                return if ty.is_signed() {
                    evaluate_call_aware_signed_binary(operator, left, right, bits)
                } else {
                    evaluate_call_aware_unsigned_binary(operator, left, right, bits)
                }
                .map_err(arithmetic_error);
            }
            match operator {
                BinaryOperator::Add => left.overflowing_add(right).0 & mask,
                BinaryOperator::Subtract => left.overflowing_sub(right).0 & mask,
                BinaryOperator::Multiply => left.overflowing_mul(right).0 & mask,
                BinaryOperator::Divide | BinaryOperator::Remainder => {
                    if right == 0 {
                        return Err(arithmetic_error(ConstEvalError::DivisionByZero));
                    }
                    if ty.is_signed() {
                        let minimum = 1_u128 << (bits - 1);
                        if left == minimum && right == mask {
                            if operator == BinaryOperator::Divide {
                                minimum
                            } else {
                                0
                            }
                        } else {
                            evaluate_call_aware_signed_binary(operator, left, right, bits)
                                .map_err(arithmetic_error)?
                        }
                    } else if operator == BinaryOperator::Divide {
                        left / right
                    } else {
                        left % right
                    }
                }
                _ => return Err(arithmetic_error(ConstEvalError::InvalidExpressionTree)),
            }
        }
        ExprKind::SaturatingArithmetic {
            base,
            argument,
            operator,
            mixed_signedness,
        } => {
            let base_type = integer_expression_type(context, tree, base, constants);
            let argument_type = if mixed_signedness {
                if ty.is_signed() {
                    ty.unsigned_counterpart()
                } else {
                    ty.signed_counterpart()
                }
            } else {
                Some(ty)
            };
            if base_type.is_some_and(|base_type| base_type != ty)
                || (base_type.is_none() && ty != crate::IntegerType::I32)
                || integer_expression_type(context, tree, argument, constants)
                    .is_some_and(|actual| Some(actual) != argument_type)
            {
                return Err(arithmetic_error(ConstEvalError::InvalidCast));
            }
            let left = recurse(base)?;
            let right = evaluate_call_aware_integer(
                context,
                tree,
                argument,
                argument_type.ok_or_else(|| arithmetic_error(ConstEvalError::InvalidCast))?,
                constants,
                depth,
            )?;
            if operator == BinaryOperator::Divide && right & signed_mask(bits) == 0 {
                return Err(arithmetic_error(ConstEvalError::DivisionByZero));
            }
            if mixed_signedness {
                saturating_mixed_integer_arithmetic(left, right, bits, ty.is_signed(), operator)
            } else {
                saturating_integer_arithmetic(left, right, bits, ty.is_signed(), operator)
            }
        }
        ExprKind::IntegerRotate {
            base,
            distance,
            left,
        } => {
            let base_type = integer_expression_type(context, tree, base, constants);
            if base_type.is_some_and(|base_type| base_type != ty)
                || (base_type.is_none() && ty != crate::IntegerType::I32)
                || integer_expression_type(context, tree, distance, constants)
                    .is_some_and(|distance_type| distance_type != crate::IntegerType::U32)
            {
                return Err(arithmetic_error(ConstEvalError::InvalidCast));
            }
            let value = recurse(base)?;
            let distance = evaluate_call_aware_integer(
                context,
                tree,
                distance,
                crate::IntegerType::U32,
                constants,
                depth,
            )?;
            rotate_integer_bits(value, distance, bits, left)
        }
        ExprKind::IntegerFunnelShift {
            base,
            other,
            distance,
            left,
        } => {
            if ty.is_signed()
                || integer_expression_type(context, tree, base, constants)
                    .is_some_and(|actual| actual != ty)
                || integer_expression_type(context, tree, other, constants)
                    .is_some_and(|actual| actual != ty)
                || integer_expression_type(context, tree, distance, constants)
                    .is_some_and(|actual| actual != crate::IntegerType::U32)
            {
                return Err(arithmetic_error(ConstEvalError::InvalidCast));
            }
            let first = recurse(base)? & signed_mask(bits);
            let second = recurse(other)? & signed_mask(bits);
            let distance = evaluate_call_aware_integer(
                context,
                tree,
                distance,
                crate::IntegerType::U32,
                constants,
                depth,
            )?;
            if distance >= u128::from(bits) {
                return Err(arithmetic_error(ConstEvalError::InvalidShift));
            }
            funnel_shift_bits(first, second, distance, bits, left)
        }
        ExprKind::IntegerSignCast {
            base,
            signed,
            saturating,
            strict,
        } => {
            if ty.is_signed() != signed {
                return Err(arithmetic_error(ConstEvalError::InvalidCast));
            }
            let source_type = if signed {
                ty.unsigned_counterpart()
            } else {
                ty.signed_counterpart()
            }
            .ok_or_else(|| arithmetic_error(ConstEvalError::InvalidCast))?;
            if integer_expression_type(context, tree, base, constants)
                .is_some_and(|actual| actual != source_type)
            {
                return Err(arithmetic_error(ConstEvalError::InvalidCast));
            }
            let value =
                evaluate_call_aware_integer(context, tree, base, source_type, constants, depth)?
                    & signed_mask(bits);
            sign_cast_bits(value, bits, signed, saturating, strict).map_err(arithmetic_error)?
        }
        ExprKind::IntegerWidthCast { base, target, mode } => {
            if ty != target {
                return Err(arithmetic_error(ConstEvalError::InvalidCast));
            }
            let source_type = integer_expression_type(context, tree, base, constants)
                .ok_or_else(|| arithmetic_error(ConstEvalError::InvalidCast))?;
            if !source_type.supports_width_cast(target, mode) {
                return Err(arithmetic_error(ConstEvalError::InvalidCast));
            }
            let source_bits = source_type
                .bits(context.target.pointer_bits())
                .ok_or_else(|| arithmetic_error(ConstEvalError::InvalidCast))?;
            let value =
                evaluate_call_aware_integer(context, tree, base, source_type, constants, depth)?;
            width_cast_bits(
                value,
                source_bits,
                bits,
                source_type.is_signed(),
                target.is_signed(),
                mode,
            )
            .map_err(arithmetic_error)?
        }
        ExprKind::IntegerWrappingShift {
            base,
            distance,
            left,
            unbounded,
            strict,
        } => {
            let base_type = integer_expression_type(context, tree, base, constants);
            if base_type.is_some_and(|base_type| base_type != ty)
                || (base_type.is_none() && ty != crate::IntegerType::I32)
                || integer_expression_type(context, tree, distance, constants)
                    .is_some_and(|distance_type| distance_type != crate::IntegerType::U32)
            {
                return Err(arithmetic_error(ConstEvalError::InvalidCast));
            }
            let value = recurse(base)?;
            let distance = evaluate_call_aware_integer(
                context,
                tree,
                distance,
                crate::IntegerType::U32,
                constants,
                depth,
            )?;
            if strict && distance >= u128::from(bits) {
                return Err(arithmetic_error(ConstEvalError::InvalidShift));
            }
            shift_integer_bits(value, distance, bits, left, ty.is_signed(), unbounded)
        }
        ExprKind::IntegerWrappingPower {
            base,
            exponent,
            mode,
        } => {
            let base_type = integer_expression_type(context, tree, base, constants);
            if base_type.is_some_and(|base_type| base_type != ty)
                || (base_type.is_none() && ty != crate::IntegerType::I32)
                || integer_expression_type(context, tree, exponent, constants)
                    .is_some_and(|exponent_type| exponent_type != crate::IntegerType::U32)
            {
                return Err(arithmetic_error(ConstEvalError::InvalidCast));
            }
            let value = recurse(base)?;
            let exponent = evaluate_call_aware_integer(
                context,
                tree,
                exponent,
                crate::IntegerType::U32,
                constants,
                depth,
            )?;
            integer_power_bits(value, exponent, bits, ty.is_signed(), mode)
                .map_err(arithmetic_error)?
        }
        ExprKind::IntegerClampMagnitude { .. } => {
            return Err(SemanticErrorKind::UnsupportedConstCall);
        }
        ExprKind::IntegerEndianFrom {
            value,
            integer_type,
            little,
        } => {
            if ty != integer_type
                || integer_expression_type(context, tree, value, constants)
                    .is_some_and(|actual| actual != integer_type)
            {
                return Err(arithmetic_error(ConstEvalError::InvalidCast));
            }
            let value =
                evaluate_call_aware_integer(context, tree, value, integer_type, constants, depth)?;
            transform_integer_bits(
                value,
                bits,
                if little {
                    crate::expression::IntegerBitTransform::ToLittleEndian
                } else {
                    crate::expression::IntegerBitTransform::ToBigEndian
                },
            )
        }
        ExprKind::IntegerFromBytes {
            bytes: byte_array,
            integer_type,
            order,
        } => {
            if ty != integer_type {
                return Err(arithmetic_error(ConstEvalError::InvalidCast));
            }
            let value = tree
                .evaluate_byte_array(byte_array, usize::from(bits / 8), constants)
                .map_err(arithmetic_error)?;
            integer_from_packed_bytes(value, bits, order)
        }
        ExprKind::IntegerAssociatedConstant {
            integer_type,
            constant,
        } => integer_associated_constant_value(integer_type, constant, ty, context.target)
            .map_err(arithmetic_error)?,
        ExprKind::TypeLayout { query } => {
            type_layout_value(constants, query, ty, context.target).map_err(arithmetic_error)?
        }
        ExprKind::IntegerBitTransform { base, transform } => {
            let base_type = integer_expression_type(context, tree, base, constants);
            if base_type.is_some_and(|base_type| base_type != ty)
                || (base_type.is_none() && ty != crate::IntegerType::I32)
                || (matches!(
                    transform,
                    crate::expression::IntegerBitTransform::WrappingNegate
                        | crate::expression::IntegerBitTransform::WrappingAbsolute
                        | crate::expression::IntegerBitTransform::Absolute
                        | crate::expression::IntegerBitTransform::StrictAbsolute
                        | crate::expression::IntegerBitTransform::SaturatingNegate
                        | crate::expression::IntegerBitTransform::SaturatingAbsolute
                        | crate::expression::IntegerBitTransform::Signum
                ) && !ty.is_signed())
                || (matches!(
                    transform,
                    crate::expression::IntegerBitTransform::NextPowerOfTwo
                        | crate::expression::IntegerBitTransform::WrappingNextPowerOfTwo
                ) && ty.is_signed())
            {
                return Err(arithmetic_error(ConstEvalError::InvalidCast));
            }
            let value = recurse(base)?;
            if transform == crate::expression::IntegerBitTransform::StrictNegate
                && if ty.is_signed() {
                    value == 1_u128 << (bits - 1)
                } else {
                    value != 0
                }
            {
                return Err(arithmetic_error(ConstEvalError::Overflow));
            }
            if transform == crate::expression::IntegerBitTransform::IntegerSquareRoot
                && ty.is_signed()
                && value & (1_u128 << (bits - 1)) != 0
            {
                return Err(arithmetic_error(ConstEvalError::InvalidCast));
            }
            if matches!(
                transform,
                crate::expression::IntegerBitTransform::Absolute
                    | crate::expression::IntegerBitTransform::StrictAbsolute
            ) && value == 1_u128 << (bits - 1)
            {
                return Err(arithmetic_error(ConstEvalError::Overflow));
            }
            if transform == crate::expression::IntegerBitTransform::NextPowerOfTwo
                && next_power_of_two_integer_bits(value, bits) == 0
                && value > 1
            {
                return Err(arithmetic_error(ConstEvalError::Overflow));
            }
            transform_integer_bits(value, bits, transform)
        }
        ExprKind::IntegerUnsignedAbsolute { base } => {
            let base_type = integer_expression_type(context, tree, base, constants)
                .unwrap_or(crate::IntegerType::I32);
            if base_type.unsigned_counterpart() != Some(ty) {
                return Err(arithmetic_error(ConstEvalError::InvalidCast));
            }
            let base_bits = base_type
                .bits(context.target.pointer_bits())
                .ok_or(SemanticErrorKind::UnsupportedConstCall)?;
            let value =
                evaluate_call_aware_integer(context, tree, base, base_type, constants, depth)?;
            if value & (1_u128 << (base_bits - 1)) == 0 {
                value
            } else {
                0_u128.wrapping_sub(value) & signed_mask(base_bits)
            }
        }
        ExprKind::IntegerPairTransform {
            base,
            other,
            transform,
        } => {
            let base_type = integer_expression_type(context, tree, base, constants)
                .unwrap_or(crate::IntegerType::I32);
            if integer_expression_type(context, tree, other, constants)
                .is_some_and(|other_type| other_type != base_type)
                || (matches!(
                    transform,
                    crate::expression::IntegerPairTransform::CarrylessMultiply
                        | crate::expression::IntegerPairTransform::ExtractBits
                        | crate::expression::IntegerPairTransform::DepositBits
                ) && base_type.is_signed())
            {
                return Err(arithmetic_error(ConstEvalError::InvalidCast));
            }
            let result_type =
                if transform == crate::expression::IntegerPairTransform::AbsoluteDifference {
                    base_type.unsigned_counterpart().unwrap_or(base_type)
                } else {
                    base_type
                };
            if result_type != ty {
                return Err(arithmetic_error(ConstEvalError::InvalidCast));
            }
            let base_bits = base_type
                .bits(context.target.pointer_bits())
                .ok_or(SemanticErrorKind::UnsupportedConstCall)?;
            let left =
                evaluate_call_aware_integer(context, tree, base, base_type, constants, depth)?;
            let right =
                evaluate_call_aware_integer(context, tree, other, base_type, constants, depth)?;
            match transform {
                crate::expression::IntegerPairTransform::Minimum => {
                    if integer_bits_less_than(right, left, base_bits, base_type.is_signed()) {
                        right
                    } else {
                        left
                    }
                }
                crate::expression::IntegerPairTransform::Maximum => {
                    if integer_bits_less_than(left, right, base_bits, base_type.is_signed()) {
                        right
                    } else {
                        left
                    }
                }
                crate::expression::IntegerPairTransform::AbsoluteDifference => {
                    absolute_difference_integer_bits(left, right, base_bits, base_type.is_signed())
                }
                crate::expression::IntegerPairTransform::Midpoint => {
                    midpoint_integer_bits(left, right, base_bits, base_type.is_signed())
                }
                crate::expression::IntegerPairTransform::CarrylessMultiply => {
                    carryless_multiply_integer_bits(left, right, base_bits)
                }
                crate::expression::IntegerPairTransform::ExtractBits => {
                    extract_integer_bits(left, right, base_bits)
                }
                crate::expression::IntegerPairTransform::DepositBits => {
                    deposit_integer_bits(left, right, base_bits)
                }
                crate::expression::IntegerPairTransform::DivideFloor => {
                    divide_floor_integer_bits(left, right, base_bits, base_type.is_signed())
                        .map_err(arithmetic_error)?
                }
                crate::expression::IntegerPairTransform::DivideCeiling => {
                    divide_ceiling_integer_bits(left, right, base_bits, base_type.is_signed())
                        .map_err(arithmetic_error)?
                }
                crate::expression::IntegerPairTransform::NextMultiple => {
                    next_multiple_integer_bits(left, right, base_bits, base_type.is_signed())
                        .map_err(arithmetic_error)?
                }
            }
        }
        ExprKind::IntegerClamp {
            base,
            minimum,
            maximum,
        } => {
            let base_type = integer_expression_type(context, tree, base, constants)
                .unwrap_or(crate::IntegerType::I32);
            if base_type != ty
                || [minimum, maximum].into_iter().any(|bound| {
                    integer_expression_type(context, tree, bound, constants)
                        .is_some_and(|bound_type| bound_type != base_type)
                })
            {
                return Err(arithmetic_error(ConstEvalError::InvalidCast));
            }
            let value =
                evaluate_call_aware_integer(context, tree, base, base_type, constants, depth)?;
            let minimum =
                evaluate_call_aware_integer(context, tree, minimum, base_type, constants, depth)?;
            let maximum =
                evaluate_call_aware_integer(context, tree, maximum, base_type, constants, depth)?;
            if integer_bits_less_than(maximum, minimum, bits, base_type.is_signed()) {
                return Err(arithmetic_error(ConstEvalError::InvalidRangeBounds));
            }
            if integer_bits_less_than(value, minimum, bits, base_type.is_signed()) {
                minimum
            } else if integer_bits_less_than(maximum, value, bits, base_type.is_signed()) {
                maximum
            } else {
                value
            }
        }
        ExprKind::IntegerBitCount { base, count } => {
            if ty != crate::IntegerType::U32 {
                return Err(arithmetic_error(ConstEvalError::InvalidCast));
            }
            let base_type = integer_expression_type(context, tree, base, constants)
                .unwrap_or(crate::IntegerType::I32);
            if count == crate::expression::IntegerBitCount::Width && base_type.is_signed() {
                return Err(arithmetic_error(ConstEvalError::InvalidCast));
            }
            let base_bits = base_type
                .bits(context.target.pointer_bits())
                .ok_or(SemanticErrorKind::UnsupportedConstCall)?;
            let value =
                evaluate_call_aware_integer(context, tree, base, base_type, constants, depth)?;
            u128::from(count_integer_bits(value, base_bits, count))
        }
        ExprKind::IntegerLogarithm {
            base,
            radix,
            binary,
        } => {
            if ty != crate::IntegerType::U32 {
                return Err(arithmetic_error(ConstEvalError::InvalidCast));
            }
            let base_type = integer_expression_type(context, tree, base, constants)
                .unwrap_or(crate::IntegerType::I32);
            let base_bits = base_type
                .bits(context.target.pointer_bits())
                .ok_or(SemanticErrorKind::UnsupportedConstCall)?;
            if radix.is_some_and(|radix| {
                integer_expression_type(context, tree, radix, constants)
                    .is_some_and(|radix_type| radix_type != base_type)
            }) {
                return Err(arithmetic_error(ConstEvalError::InvalidCast));
            }
            let value =
                evaluate_call_aware_integer(context, tree, base, base_type, constants, depth)?;
            let radix = if let Some(radix) = radix {
                evaluate_call_aware_integer(context, tree, radix, base_type, constants, depth)?
            } else if binary {
                2
            } else {
                10
            };
            u128::from(
                integer_logarithm(value, radix, base_bits, base_type.is_signed())
                    .map_err(arithmetic_error)?,
            )
        }
        _ => return Err(arithmetic_error(ConstEvalError::InvalidCast)),
    };
    if (!ty.is_signed() && value > maximum) || (ty.is_signed() && value & mask != value) {
        return Err(arithmetic_error(ConstEvalError::Overflow));
    }
    Ok(value)
}

fn integer_expression_type<
    const MAX_NODES: usize,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    context: &ConstCallContext<'_, '_, MAX_ITEMS, MAX_PARAMETERS>,
    tree: &ExpressionTree<'_, MAX_NODES>,
    id: ExprId,
    constants: &ConstCallResolver<'_, '_>,
) -> Option<crate::IntegerType> {
    match tree.expression(id)?.kind {
        ExprKind::InlineConst { operand }
        | ExprKind::Sequence { then: operand, .. }
        | ExprKind::Binary {
            operator: BinaryOperator::ShiftLeft | BinaryOperator::ShiftRight,
            left: operand,
            ..
        } => integer_expression_type(context, tree, operand, constants),
        ExprKind::Call { callee, .. } => {
            let function = context.find_const_function(callee, constants)?;
            function
                .return_type
                .and_then(|return_type| context.scalar_type_name(return_type.text))
                .and_then(crate::IntegerType::from_name)
        }
        _ => expression_integer_type(tree, id, constants),
    }
}

fn evaluate_discarded_const_statement<
    const MAX_NODES: usize,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    context: &ConstCallContext<'_, '_, MAX_ITEMS, MAX_PARAMETERS>,
    tree: &ExpressionTree<'_, MAX_NODES>,
    id: ExprId,
    constants: &ConstCallResolver<'_, '_>,
    depth: ConstEvalDepth,
) -> Result<(), SemanticErrorKind> {
    if tree
        .expression(id)
        .is_some_and(|expression| matches!(expression.kind, ExprKind::Unit | ExprKind::Char(_)))
    {
        return Ok(());
    }
    if tree.is_boolean_expression_with_resolver(id, 0, constants) {
        evaluate_call_aware_boolean(context, tree, id, constants, depth)?;
    } else {
        let ty = integer_expression_type(context, tree, id, constants)
            .unwrap_or(crate::IntegerType::I32);
        evaluate_call_aware_integer(context, tree, id, ty, constants, depth)?;
    }
    Ok(())
}

fn evaluate_call_aware_boolean<
    const MAX_NODES: usize,
    const MAX_ITEMS: usize,
    const MAX_PARAMETERS: usize,
>(
    context: &ConstCallContext<'_, '_, MAX_ITEMS, MAX_PARAMETERS>,
    tree: &ExpressionTree<'_, MAX_NODES>,
    id: ExprId,
    constants: &ConstCallResolver<'_, '_>,
    depth: ConstEvalDepth,
) -> Result<bool, SemanticErrorKind> {
    let depth = depth.enter_expression()?;
    let expression =
        tree.expression(id)
            .ok_or(SemanticErrorKind::Execution(ExecutionError::Arithmetic(
                ConstEvalError::InvalidExpressionTree,
            )))?;
    let recurse = |operand| evaluate_call_aware_boolean(context, tree, operand, constants, depth);
    match expression.kind {
        ExprKind::Bool(value) => Ok(value),
        ExprKind::Identifier(name) if constants.resolves_bool(name) => constants
            .resolve(name)
            .map(|value| value != 0)
            .ok_or(SemanticErrorKind::Execution(
                ExecutionError::UnknownConstant,
            )),
        ExprKind::Call { .. } => evaluate_boolean_const_call(context, tree, id, constants, depth),
        ExprKind::InlineConst { operand }
        | ExprKind::Ascribe {
            operand,
            target: crate::ScalarType::Bool,
        } => recurse(operand),
        ExprKind::Sequence { first, then } => {
            evaluate_discarded_const_statement(context, tree, first, constants, depth)?;
            recurse(then)
        }
        ExprKind::Unary {
            operator: UnaryOperator::Not,
            operand,
        } => Ok(!recurse(operand)?),
        ExprKind::If {
            condition,
            then_branch,
            else_branch,
        } => {
            if recurse(condition)? {
                recurse(then_branch)
            } else {
                recurse(else_branch)
            }
        }
        ExprKind::Binary {
            operator,
            left,
            right,
        } if matches!(
            operator,
            BinaryOperator::LogicalAnd
                | BinaryOperator::LogicalOr
                | BinaryOperator::BitAnd
                | BinaryOperator::BitOr
                | BinaryOperator::BitXor
        ) =>
        {
            let left = recurse(left)?;
            if operator == BinaryOperator::LogicalAnd && !left {
                return Ok(false);
            }
            if operator == BinaryOperator::LogicalOr && left {
                return Ok(true);
            }
            let right = recurse(right)?;
            Ok(match operator {
                BinaryOperator::LogicalAnd | BinaryOperator::BitAnd => left && right,
                BinaryOperator::LogicalOr | BinaryOperator::BitOr => left || right,
                BinaryOperator::BitXor => left != right,
                _ => false,
            })
        }
        ExprKind::Binary {
            operator,
            left,
            right,
        } if matches!(
            operator,
            BinaryOperator::Equal
                | BinaryOperator::NotEqual
                | BinaryOperator::Less
                | BinaryOperator::LessEqual
                | BinaryOperator::Greater
                | BinaryOperator::GreaterEqual
        ) =>
        {
            if tree.is_boolean_expression_with_resolver(left, 0, constants)
                && tree.is_boolean_expression_with_resolver(right, 0, constants)
            {
                let ordering = recurse(left)?.cmp(&recurse(right)?);
                return Ok(compare_ordering(operator, ordering));
            }
            if let Some(ordering) = character_literal_ordering(tree, left, right) {
                return Ok(compare_ordering(operator, ordering));
            }
            let left_type = integer_expression_type(context, tree, left, constants);
            let right_type = integer_expression_type(context, tree, right, constants);
            if left_type.is_some() && right_type.is_some() && left_type != right_type {
                return Err(SemanticErrorKind::Execution(ExecutionError::Arithmetic(
                    ConstEvalError::InvalidCast,
                )));
            }
            let ty = left_type.or(right_type).unwrap_or(crate::IntegerType::I32);
            let left = evaluate_call_aware_integer(context, tree, left, ty, constants, depth)?;
            let right = evaluate_call_aware_integer(context, tree, right, ty, constants, depth)?;
            let ordering = if ty.is_signed() {
                let bits = ty
                    .bits(context.target.pointer_bits())
                    .ok_or(SemanticErrorKind::UnsupportedConstCall)?;
                decode_signed(left, bits).cmp(&decode_signed(right, bits))
            } else {
                left.cmp(&right)
            };
            Ok(compare_ordering(operator, ordering))
        }
        _ => Err(SemanticErrorKind::Execution(ExecutionError::Arithmetic(
            ConstEvalError::InvalidCast,
        ))),
    }
}

fn evaluate_call_aware_unsigned_binary(
    operator: BinaryOperator,
    left: u128,
    right: u128,
    bits: u8,
) -> Result<u128, ConstEvalError> {
    let maximum = signed_mask(bits);
    let checked = |value: Option<u128>| {
        value
            .filter(|value| *value <= maximum)
            .ok_or(ConstEvalError::Overflow)
    };
    match operator {
        BinaryOperator::Add => checked(left.checked_add(right)),
        BinaryOperator::Subtract => checked(left.checked_sub(right)),
        BinaryOperator::Multiply => checked(left.checked_mul(right)),
        BinaryOperator::Divide if right == 0 => Err(ConstEvalError::DivisionByZero),
        BinaryOperator::Divide => Ok(left / right),
        BinaryOperator::Remainder if right == 0 => Err(ConstEvalError::DivisionByZero),
        BinaryOperator::Remainder => Ok(left % right),
        BinaryOperator::BitAnd => Ok(left & right),
        BinaryOperator::BitOr => Ok(left | right),
        BinaryOperator::BitXor => Ok(left ^ right),
        BinaryOperator::ShiftLeft | BinaryOperator::ShiftRight => {
            if right >= u128::from(bits) {
                return Err(ConstEvalError::InvalidShift);
            }
            let left_shift = operator == BinaryOperator::ShiftLeft;
            Ok(shift_integer_bits(left, right, bits, left_shift, false, false))
        }
        _ => Err(ConstEvalError::InvalidCast),
    }
}

fn evaluate_call_aware_signed_binary(
    operator: BinaryOperator,
    left_bits: u128,
    right_bits: u128,
    bits: u8,
) -> Result<u128, ConstEvalError> {
    let left = decode_signed(left_bits, bits);
    let right = decode_signed(right_bits, bits);
    let encode = |value: Option<i128>| {
        encode_signed(value.ok_or(ConstEvalError::Overflow)?, bits).map_err(|error| match error {
            ExecutionError::Arithmetic(error) => error,
            _ => ConstEvalError::InvalidExpressionTree,
        })
    };
    match operator {
        BinaryOperator::Add => encode(left.checked_add(right)),
        BinaryOperator::Subtract => encode(left.checked_sub(right)),
        BinaryOperator::Multiply => encode(left.checked_mul(right)),
        BinaryOperator::Divide if right == 0 => Err(ConstEvalError::DivisionByZero),
        BinaryOperator::Divide => encode(left.checked_div(right)),
        BinaryOperator::Remainder if right == 0 => Err(ConstEvalError::DivisionByZero),
        BinaryOperator::Remainder => encode(left.checked_rem(right)),
        BinaryOperator::BitAnd => Ok(left_bits & right_bits),
        BinaryOperator::BitOr => Ok(left_bits | right_bits),
        BinaryOperator::BitXor => Ok(left_bits ^ right_bits),
        BinaryOperator::ShiftLeft | BinaryOperator::ShiftRight => {
            if right_bits >= u128::from(bits) {
                return Err(ConstEvalError::InvalidShift);
            }
            let left_shift = operator == BinaryOperator::ShiftLeft;
            Ok(shift_integer_bits(left_bits, right_bits, bits, left_shift, true, false))
        }
        _ => Err(ConstEvalError::InvalidCast),
    }
}

#[derive(Clone, Copy)]
enum ComparisonInteger {
    Signed(i128),
    Unsigned(u128),
}

fn evaluate_boolean_constant<R: ConstantResolver, const MAX_NODES: usize>(
    tree: &ExpressionTree<'_, MAX_NODES>,
    id: ExprId,
    constants: &R,
    depth: usize,
) -> Result<bool, ExecutionError> {
    if depth == 64 {
        return Err(ExecutionError::Arithmetic(
            ConstEvalError::NestingLimitExceeded,
        ));
    }
    let expression = tree.expression(id).ok_or(ExecutionError::Arithmetic(
        ConstEvalError::InvalidExpressionTree,
    ))?;
    match expression.kind {
        ExprKind::Bool(value) => Ok(value),
        ExprKind::InlineConst { operand } => {
            evaluate_boolean_constant(tree, operand, constants, depth + 1)
        }
        ExprKind::Identifier(name) if constants.resolves_bool(name) => constants
            .resolve(name)
            .map(|value| value != 0)
            .ok_or(ExecutionError::UnknownConstant),
        ExprKind::UnsignedIntegerPredicate { base, argument, .. } => {
            let base_type = expression_integer_type(tree, base, constants)
                .filter(|ty| !ty.is_signed())
                .ok_or(ExecutionError::Arithmetic(ConstEvalError::InvalidCast))?;
            if argument.is_some_and(|argument| {
                expression_integer_type(tree, argument, constants)
                    .is_some_and(|argument_type| argument_type != base_type)
            }) {
                return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast));
            }
            tree.evaluate_at(id, constants)
                .map(|value| value != 0)
                .map_err(ExecutionError::Arithmetic)
        }
        ExprKind::SignedIntegerPredicate { base, positive } => {
            let base_type = expression_integer_type(tree, base, constants)
                .filter(|ty| ty.is_signed())
                .ok_or(ExecutionError::Arithmetic(ConstEvalError::InvalidCast))?;
            let bits = base_type
                .bits(64)
                .ok_or(ExecutionError::Arithmetic(ConstEvalError::InvalidCast))?;
            let value = tree
                .evaluate_at(base, constants)
                .map_err(ExecutionError::Arithmetic)?;
            let value = decode_signed(value & signed_mask(bits), bits);
            Ok(if positive { value > 0 } else { value < 0 })
        }
        ExprKind::AsciiPredicate { base, .. } => {
            if expression_integer_type(tree, base, constants) != Some(crate::IntegerType::U8) {
                return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast));
            }
            tree.evaluate_at(id, constants)
                .map(|value| value != 0)
                .map_err(ExecutionError::Arithmetic)
        }
        ExprKind::Unary {
            operator: UnaryOperator::Not,
            operand,
        } => Ok(!evaluate_boolean_constant(
            tree,
            operand,
            constants,
            depth + 1,
        )?),
        ExprKind::If {
            condition,
            then_branch,
            else_branch,
        } => {
            if evaluate_boolean_constant(tree, condition, constants, depth + 1)? {
                evaluate_boolean_constant(tree, then_branch, constants, depth + 1)
            } else {
                evaluate_boolean_constant(tree, else_branch, constants, depth + 1)
            }
        }
        ExprKind::Binary {
            operator,
            left,
            right,
        } if matches!(
            operator,
            BinaryOperator::LogicalAnd
                | BinaryOperator::LogicalOr
                | BinaryOperator::BitAnd
                | BinaryOperator::BitOr
                | BinaryOperator::BitXor
        ) =>
        {
            let left = evaluate_boolean_constant(tree, left, constants, depth + 1)?;
            if operator == BinaryOperator::LogicalAnd && !left {
                return Ok(false);
            }
            if operator == BinaryOperator::LogicalOr && left {
                return Ok(true);
            }
            let right = evaluate_boolean_constant(tree, right, constants, depth + 1)?;
            Ok(match operator {
                BinaryOperator::LogicalAnd | BinaryOperator::BitAnd => left && right,
                BinaryOperator::LogicalOr | BinaryOperator::BitOr => left || right,
                BinaryOperator::BitXor => left != right,
                _ => false,
            })
        }
        ExprKind::Binary {
            operator,
            left,
            right,
        } if matches!(
            operator,
            BinaryOperator::Equal
                | BinaryOperator::NotEqual
                | BinaryOperator::Less
                | BinaryOperator::LessEqual
                | BinaryOperator::Greater
                | BinaryOperator::GreaterEqual
        ) =>
        {
            if let (Ok(left), Ok(right)) = (
                evaluate_boolean_constant(tree, left, constants, depth + 1),
                evaluate_boolean_constant(tree, right, constants, depth + 1),
            ) {
                return Ok(compare_ordering(operator, left.cmp(&right)));
            }
            if let Some(ordering) = character_literal_ordering(tree, left, right) {
                return Ok(compare_ordering(operator, ordering));
            }
            let left_type = expression_integer_type(tree, left, constants);
            let right_type = expression_integer_type(tree, right, constants);
            if left_type.is_some() && right_type.is_some() && left_type != right_type {
                return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast));
            }
            let inferred_type = left_type.or(right_type).unwrap_or(crate::IntegerType::I32);
            let left = evaluate_comparison_integer(tree, left, inferred_type, constants)?;
            let right = evaluate_comparison_integer(tree, right, inferred_type, constants)?;
            let ordering = match (left, right) {
                (ComparisonInteger::Signed(left), ComparisonInteger::Signed(right)) => {
                    left.cmp(&right)
                }
                (ComparisonInteger::Unsigned(left), ComparisonInteger::Unsigned(right)) => {
                    left.cmp(&right)
                }
                _ => return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast)),
            };
            Ok(compare_ordering(operator, ordering))
        }
        _ => Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast)),
    }
}

fn compare_ordering(operator: BinaryOperator, ordering: core::cmp::Ordering) -> bool {
    match operator {
        BinaryOperator::Equal => ordering.is_eq(),
        BinaryOperator::NotEqual => !ordering.is_eq(),
        BinaryOperator::Less => ordering.is_lt(),
        BinaryOperator::LessEqual => !ordering.is_gt(),
        BinaryOperator::Greater => ordering.is_gt(),
        BinaryOperator::GreaterEqual => !ordering.is_lt(),
        _ => false,
    }
}

fn evaluate_comparison_integer<R: ConstantResolver, const MAX_NODES: usize>(
    tree: &ExpressionTree<'_, MAX_NODES>,
    id: ExprId,
    inferred_type: crate::IntegerType,
    constants: &R,
) -> Result<ComparisonInteger, ExecutionError> {
    let expression = tree.expression(id).ok_or(ExecutionError::Arithmetic(
        ConstEvalError::InvalidExpressionTree,
    ))?;
    match expression.kind {
        ExprKind::InlineConst { operand } => {
            evaluate_comparison_integer(tree, operand, inferred_type, constants)
        }
        ExprKind::Integer(literal) => {
            if literal
                .suffix
                .and_then(crate::IntegerType::from_name)
                .is_some_and(|ty| ty.is_signed())
            {
                i128::try_from(literal.value)
                    .map(ComparisonInteger::Signed)
                    .map_err(|_| ExecutionError::Arithmetic(ConstEvalError::Overflow))
            } else if literal.suffix.is_none() {
                if inferred_type.is_signed() {
                    i128::try_from(literal.value)
                        .map(ComparisonInteger::Signed)
                        .map_err(|_| ExecutionError::Arithmetic(ConstEvalError::Overflow))
                } else {
                    Ok(ComparisonInteger::Unsigned(literal.value))
                }
            } else {
                Ok(ComparisonInteger::Unsigned(literal.value))
            }
        }
        ExprKind::Unary {
            operator: UnaryOperator::Negate,
            operand,
        } => match tree.expression(operand).map(|operand| operand.kind) {
            Some(ExprKind::Integer(literal)) => {
                let magnitude = i128::try_from(literal.value)
                    .map_err(|_| ExecutionError::Arithmetic(ConstEvalError::Overflow))?;
                Ok(ComparisonInteger::Signed(-magnitude))
            }
            _ => Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast)),
        },
        ExprKind::Identifier(name) => {
            let ty = constants
                .resolve_type(name)
                .ok_or(ExecutionError::Arithmetic(ConstEvalError::InvalidCast))?;
            let value = constants
                .resolve(name)
                .ok_or(ExecutionError::UnknownConstant)?;
            if ty.is_signed() {
                let bits = ty
                    .bits(64)
                    .ok_or(ExecutionError::Arithmetic(ConstEvalError::InvalidCast))?;
                Ok(ComparisonInteger::Signed(decode_signed(value, bits)))
            } else {
                Ok(ComparisonInteger::Unsigned(value))
            }
        }
        ExprKind::Binary { .. } | ExprKind::If { .. } | ExprKind::Cast { .. } => {
            let ty = expression_integer_type(tree, id, constants).unwrap_or(inferred_type);
            if ty.is_signed() {
                let value =
                    evaluate_signed_integer(tree, id, ty, TargetLayout::X86_64, constants, 0)?;
                let bits = ty
                    .bits(64)
                    .ok_or(ExecutionError::Arithmetic(ConstEvalError::InvalidCast))?;
                Ok(ComparisonInteger::Signed(decode_signed(value, bits)))
            } else {
                let value = tree
                    .evaluate_at(id, constants)
                    .map_err(ExecutionError::Arithmetic)?;
                let bits = ty
                    .bits(64)
                    .ok_or(ExecutionError::Arithmetic(ConstEvalError::InvalidCast))?;
                if value > signed_mask(bits) {
                    return Err(ExecutionError::Arithmetic(ConstEvalError::Overflow));
                }
                Ok(ComparisonInteger::Unsigned(value))
            }
        }
        _ => Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast)),
    }
}

fn evaluate_signed_integer<R: ConstantResolver, const MAX_NODES: usize>(
    tree: &ExpressionTree<'_, MAX_NODES>,
    id: ExprId,
    ty: crate::IntegerType,
    target: TargetLayout,
    constants: &R,
    depth: usize,
) -> Result<u128, ExecutionError> {
    if depth == 64 {
        return Err(ExecutionError::Arithmetic(
            ConstEvalError::NestingLimitExceeded,
        ));
    }
    let bits = ty
        .bits(target.pointer_bits())
        .ok_or(ExecutionError::Arithmetic(ConstEvalError::InvalidCast))?;
    let expression = tree.expression(id).ok_or(ExecutionError::Arithmetic(
        ConstEvalError::InvalidExpressionTree,
    ))?;
    let recurse =
        |operand| evaluate_signed_integer(tree, operand, ty, target, constants, depth + 1);
    let value = match expression.kind {
        ExprKind::InlineConst { operand } => recurse(operand)?,
        ExprKind::Integer(literal) => {
            if literal.suffix.is_some_and(|suffix| suffix != ty.name())
                || literal.value > signed_maximum(bits) as u128
            {
                return Err(ExecutionError::Arithmetic(ConstEvalError::Overflow));
            }
            literal.value
        }
        ExprKind::Identifier(name) => {
            if constants.resolve_type(name) != Some(ty) {
                return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast));
            }
            constants
                .resolve(name)
                .ok_or(ExecutionError::UnknownConstant)?
        }
        ExprKind::Unary {
            operator: UnaryOperator::Negate,
            operand,
        } => {
            if let Some(ExprKind::Integer(literal)) =
                tree.expression(operand).map(|operand| operand.kind)
            {
                let limit = 1u128 << (bits - 1);
                if literal.suffix.is_some_and(|suffix| suffix != ty.name()) || literal.value > limit
                {
                    return Err(ExecutionError::Arithmetic(ConstEvalError::Overflow));
                }
                0u128.wrapping_sub(literal.value) & signed_mask(bits)
            } else {
                let operand = decode_signed(recurse(operand)?, bits);
                encode_signed(
                    operand
                        .checked_neg()
                        .ok_or(ExecutionError::Arithmetic(ConstEvalError::Overflow))?,
                    bits,
                )?
            }
        }
        ExprKind::Unary {
            operator: UnaryOperator::Not,
            operand,
        } => !recurse(operand)? & signed_mask(bits),
        ExprKind::Cast {
            operand,
            target: cast,
        } => {
            if cast != crate::CastType::Integer(ty) {
                return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast));
            }
            if let Some((_, value)) = character_literal_value(tree, operand) {
                return Ok(value & signed_mask(bits));
            }
            if tree.is_boolean_expression_with_resolver(operand, 0, constants) {
                return evaluate_boolean_constant(tree, operand, constants, depth + 1)
                    .map(u128::from);
            }
            let source_type = expression_integer_type(tree, operand, constants)
                .unwrap_or_else(|| default_integer_cast_source_type(tree, operand, ty));
            let value = if source_type.is_signed() {
                let operand = evaluate_signed_integer(
                    tree,
                    operand,
                    source_type,
                    target,
                    constants,
                    depth + 1,
                )?;
                let source_bits = source_type
                    .bits(target.pointer_bits())
                    .ok_or(ExecutionError::Arithmetic(ConstEvalError::InvalidCast))?;
                decode_signed(operand, source_bits) as u128
            } else {
                let operand = match tree.expression(operand).map(|operand| operand.kind) {
                    Some(ExprKind::Integer(literal)) => literal.value,
                    Some(ExprKind::Identifier(name))
                        if constants.resolve_type(name) == Some(source_type) =>
                    {
                        constants
                            .resolve(name)
                            .ok_or(ExecutionError::UnknownConstant)?
                    }
                    _ => return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast)),
                };
                if operand > maximum_unsigned_value(source_type.name(), target) {
                    return Err(ExecutionError::Arithmetic(ConstEvalError::Overflow));
                }
                operand
            };
            value & signed_mask(bits)
        }
        ExprKind::If {
            condition,
            then_branch,
            else_branch,
        } => {
            if evaluate_boolean_constant(tree, condition, constants, depth + 1)? {
                recurse(then_branch)?
            } else {
                recurse(else_branch)?
            }
        }
        ExprKind::Binary {
            operator,
            left,
            right,
        } => {
            let left_bits = recurse(left)?;
            let right_bits = recurse(right)?;
            let left = decode_signed(left_bits, bits);
            let right = decode_signed(right_bits, bits);
            let arithmetic = |result: Option<i128>| {
                encode_signed(
                    result.ok_or(ExecutionError::Arithmetic(ConstEvalError::Overflow))?,
                    bits,
                )
            };
            match operator {
                BinaryOperator::Add => arithmetic(left.checked_add(right))?,
                BinaryOperator::Subtract => arithmetic(left.checked_sub(right))?,
                BinaryOperator::Multiply => arithmetic(left.checked_mul(right))?,
                BinaryOperator::Divide => {
                    if right == 0 {
                        return Err(ExecutionError::Arithmetic(ConstEvalError::DivisionByZero));
                    }
                    arithmetic(left.checked_div(right))?
                }
                BinaryOperator::Remainder => {
                    if right == 0 {
                        return Err(ExecutionError::Arithmetic(ConstEvalError::DivisionByZero));
                    }
                    arithmetic(left.checked_rem(right))?
                }
                BinaryOperator::BitAnd => left_bits & right_bits,
                BinaryOperator::BitOr => left_bits | right_bits,
                BinaryOperator::BitXor => left_bits ^ right_bits,
                BinaryOperator::ShiftLeft => {
                    let distance = u32::try_from(right)
                        .map_err(|_| ExecutionError::Arithmetic(ConstEvalError::InvalidShift))?;
                    if distance >= u32::from(bits) {
                        return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidShift));
                    }
                    arithmetic(left.checked_shl(distance))?
                }
                BinaryOperator::ShiftRight => {
                    let distance = u32::try_from(right)
                        .map_err(|_| ExecutionError::Arithmetic(ConstEvalError::InvalidShift))?;
                    if distance >= u32::from(bits) {
                        return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidShift));
                    }
                    arithmetic(left.checked_shr(distance))?
                }
                _ => {
                    return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast));
                }
            }
        }
        ExprKind::IntegerRotate {
            base,
            distance,
            left,
        } => {
            let base_type = expression_integer_type(tree, base, constants);
            if base_type.is_some_and(|base_type| base_type != ty)
                || (base_type.is_none() && ty != crate::IntegerType::I32)
                || expression_integer_type(tree, distance, constants)
                    .is_some_and(|distance_type| distance_type != crate::IntegerType::U32)
            {
                return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast));
            }
            let value = recurse(base)?;
            let distance = tree
                .evaluate_at(distance, constants)
                .map_err(ExecutionError::Arithmetic)?;
            rotate_integer_bits(value, distance, bits, left)
        }
        ExprKind::IntegerFunnelShift {
            base,
            other,
            distance,
            left,
        } => {
            if ty.is_signed()
                || expression_integer_type(tree, base, constants).is_some_and(|actual| actual != ty)
                || expression_integer_type(tree, other, constants)
                    .is_some_and(|actual| actual != ty)
                || expression_integer_type(tree, distance, constants)
                    .is_some_and(|actual| actual != crate::IntegerType::U32)
            {
                return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast));
            }
            let first = recurse(base)? & signed_mask(bits);
            let second = recurse(other)? & signed_mask(bits);
            let distance = tree
                .evaluate_at(distance, constants)
                .map_err(ExecutionError::Arithmetic)?;
            if distance >= u128::from(bits) {
                return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidShift));
            }
            funnel_shift_bits(first, second, distance, bits, left)
        }
        ExprKind::IntegerSignCast {
            base,
            signed,
            saturating,
            strict,
        } => {
            if ty.is_signed() != signed {
                return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast));
            }
            let source_type = if signed {
                ty.unsigned_counterpart()
            } else {
                ty.signed_counterpart()
            }
            .ok_or(ExecutionError::Arithmetic(ConstEvalError::InvalidCast))?;
            if expression_integer_type(tree, base, constants)
                .is_some_and(|actual| actual != source_type)
            {
                return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast));
            }
            let value = recurse(base)? & signed_mask(bits);
            sign_cast_bits(value, bits, signed, saturating, strict)
                .map_err(ExecutionError::Arithmetic)?
        }
        ExprKind::IntegerWidthCast {
            base,
            target: cast_target,
            mode,
        } => {
            if ty != cast_target {
                return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast));
            }
            let source_type = expression_integer_type(tree, base, constants)
                .ok_or(ExecutionError::Arithmetic(ConstEvalError::InvalidCast))?;
            if !source_type.supports_width_cast(cast_target, mode) {
                return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast));
            }
            let source_bits = source_type
                .bits(target.pointer_bits())
                .ok_or(ExecutionError::Arithmetic(ConstEvalError::InvalidCast))?;
            let value =
                evaluate_signed_integer(tree, base, source_type, target, constants, depth + 1)?;
            width_cast_bits(
                value,
                source_bits,
                bits,
                source_type.is_signed(),
                cast_target.is_signed(),
                mode,
            )
            .map_err(ExecutionError::Arithmetic)?
        }
        ExprKind::IntegerClampMagnitude { .. } => {
            return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast));
        }
        ExprKind::IntegerEndianFrom {
            value,
            integer_type,
            little,
        } => {
            if ty != integer_type
                || expression_integer_type(tree, value, constants)
                    .is_some_and(|actual| actual != integer_type)
            {
                return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast));
            }
            let value = recurse(value)?;
            transform_integer_bits(
                value,
                bits,
                if little {
                    crate::expression::IntegerBitTransform::ToLittleEndian
                } else {
                    crate::expression::IntegerBitTransform::ToBigEndian
                },
            )
        }
        ExprKind::IntegerFromBytes {
            bytes: byte_array,
            integer_type,
            order,
        } => {
            if ty != integer_type {
                return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast));
            }
            let value = tree
                .evaluate_byte_array(byte_array, usize::from(bits / 8), constants)
                .map_err(ExecutionError::Arithmetic)?;
            integer_from_packed_bytes(value, bits, order)
        }
        ExprKind::IntegerAssociatedConstant {
            integer_type,
            constant,
        } => integer_associated_constant_value(integer_type, constant, ty, target)
            .map_err(ExecutionError::Arithmetic)?,
        ExprKind::TypeLayout { query } => {
            type_layout_value(constants, query, ty, target).map_err(ExecutionError::Arithmetic)?
        }
        ExprKind::IntegerWrappingShift {
            base,
            distance,
            left,
            unbounded,
            strict,
        } => {
            let base_type = expression_integer_type(tree, base, constants);
            if base_type.is_some_and(|base_type| base_type != ty)
                || (base_type.is_none() && ty != crate::IntegerType::I32)
                || expression_integer_type(tree, distance, constants)
                    .is_some_and(|distance_type| distance_type != crate::IntegerType::U32)
            {
                return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast));
            }
            let value = recurse(base)?;
            let distance = tree
                .evaluate_at(distance, constants)
                .map_err(ExecutionError::Arithmetic)?;
            if strict && distance >= u128::from(bits) {
                return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidShift));
            }
            shift_integer_bits(value, distance, bits, left, true, unbounded)
        }
        ExprKind::IntegerWrappingPower {
            base,
            exponent,
            mode,
        } => {
            let base_type = expression_integer_type(tree, base, constants);
            if base_type.is_some_and(|base_type| base_type != ty)
                || (base_type.is_none() && ty != crate::IntegerType::I32)
                || expression_integer_type(tree, exponent, constants)
                    .is_some_and(|exponent_type| exponent_type != crate::IntegerType::U32)
            {
                return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast));
            }
            let value = recurse(base)?;
            let exponent = tree
                .evaluate_at(exponent, constants)
                .map_err(ExecutionError::Arithmetic)?;
            integer_power_bits(value, exponent, bits, true, mode)
                .map_err(ExecutionError::Arithmetic)?
        }
        ExprKind::IntegerBitTransform { base, transform } => {
            let base_type = expression_integer_type(tree, base, constants);
            if base_type.is_some_and(|base_type| base_type != ty)
                || (base_type.is_none() && ty != crate::IntegerType::I32)
                || matches!(
                    transform,
                    crate::expression::IntegerBitTransform::NextPowerOfTwo
                        | crate::expression::IntegerBitTransform::WrappingNextPowerOfTwo
                )
            {
                return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast));
            }
            let value = recurse(base)?;
            if transform == crate::expression::IntegerBitTransform::StrictNegate
                && value == 1_u128 << (bits - 1)
            {
                return Err(ExecutionError::Arithmetic(ConstEvalError::Overflow));
            }
            if transform == crate::expression::IntegerBitTransform::IntegerSquareRoot
                && value & (1_u128 << (bits - 1)) != 0
            {
                return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast));
            }
            if matches!(
                transform,
                crate::expression::IntegerBitTransform::Absolute
                    | crate::expression::IntegerBitTransform::StrictAbsolute
            ) && value == 1_u128 << (bits - 1)
            {
                return Err(ExecutionError::Arithmetic(ConstEvalError::Overflow));
            }
            transform_integer_bits(value, bits, transform)
        }
        ExprKind::WrappingArithmetic {
            base,
            argument,
            operator,
            euclidean,
            euclidean_wrapping,
            strict,
            mixed_signedness,
        } => {
            let base_type = expression_integer_type(tree, base, constants);
            let argument_type = if mixed_signedness {
                ty.unsigned_counterpart()
            } else {
                Some(ty)
            };
            if base_type.is_some_and(|base_type| base_type != ty)
                || (base_type.is_none() && ty != crate::IntegerType::I32)
                || expression_integer_type(tree, argument, constants)
                    .is_some_and(|actual| Some(actual) != argument_type)
            {
                return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast));
            }
            let left = recurse(base)?;
            let right = recurse(argument)?;
            if euclidean {
                return euclidean_integer_arithmetic(
                    left,
                    right,
                    bits,
                    true,
                    operator,
                    euclidean_wrapping,
                )
                .map_err(ExecutionError::Arithmetic);
            }
            if strict {
                if mixed_signedness {
                    return strict_mixed_integer_arithmetic(left, right, bits, true, operator)
                        .map_err(ExecutionError::Arithmetic);
                }
                return evaluate_call_aware_signed_binary(operator, left, right, bits)
                    .map_err(ExecutionError::Arithmetic);
            }
            match operator {
                BinaryOperator::Add => left.overflowing_add(right).0,
                BinaryOperator::Subtract => left.overflowing_sub(right).0,
                BinaryOperator::Multiply => left.overflowing_mul(right).0,
                BinaryOperator::Divide | BinaryOperator::Remainder => {
                    if right == 0 {
                        return Err(ExecutionError::Arithmetic(ConstEvalError::DivisionByZero));
                    }
                    let minimum = 1_u128 << (bits - 1);
                    if left == minimum && right == signed_mask(bits) {
                        if operator == BinaryOperator::Divide {
                            minimum
                        } else {
                            0
                        }
                    } else {
                        evaluate_call_aware_signed_binary(operator, left, right, bits)
                            .map_err(ExecutionError::Arithmetic)?
                    }
                }
                _ => {
                    return Err(ExecutionError::Arithmetic(
                        ConstEvalError::InvalidExpressionTree,
                    ));
                }
            }
        }
        ExprKind::SaturatingArithmetic {
            base,
            argument,
            operator,
            mixed_signedness,
        } => {
            let base_type = expression_integer_type(tree, base, constants);
            let argument_type = if mixed_signedness {
                ty.unsigned_counterpart()
            } else {
                Some(ty)
            };
            if base_type.is_some_and(|base_type| base_type != ty)
                || (base_type.is_none() && ty != crate::IntegerType::I32)
                || expression_integer_type(tree, argument, constants)
                    .is_some_and(|actual| Some(actual) != argument_type)
            {
                return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast));
            }
            let left = recurse(base)?;
            let right = recurse(argument)?;
            if operator == BinaryOperator::Divide && right & signed_mask(bits) == 0 {
                return Err(ExecutionError::Arithmetic(ConstEvalError::DivisionByZero));
            }
            if mixed_signedness {
                saturating_mixed_integer_arithmetic(left, right, bits, true, operator)
            } else {
                saturating_integer_arithmetic(left, right, bits, true, operator)
            }
        }
        _ => return Err(ExecutionError::Arithmetic(ConstEvalError::InvalidCast)),
    };
    Ok(value & signed_mask(bits))
}

pub(crate) fn expression_integer_type<R: ConstantResolver, const MAX_NODES: usize>(
    tree: &ExpressionTree<'_, MAX_NODES>,
    id: ExprId,
    constants: &R,
) -> Option<crate::IntegerType> {
    match tree.expression(id)?.kind {
        ExprKind::InlineConst { operand } => expression_integer_type(tree, operand, constants),
        ExprKind::Ascribe {
            target: crate::ScalarType::Integer(ty),
            ..
        } => Some(ty),
        ExprKind::Integer(literal) => literal.suffix.and_then(crate::IntegerType::from_name),
        ExprKind::ByteChar(_) => Some(crate::IntegerType::U8),
        ExprKind::Identifier(name) => constants.resolve_type(name),
        ExprKind::Cast {
            target: crate::CastType::Integer(target),
            ..
        } => Some(target),
        ExprKind::Cast {
            target: crate::CastType::RawPointer { .. },
            ..
        } => None,
        ExprKind::Unary { operand, .. }
        | ExprKind::Binary {
            operator: BinaryOperator::ShiftLeft | BinaryOperator::ShiftRight,
            left: operand,
            ..
        } => expression_integer_type(tree, operand, constants),
        ExprKind::Binary { left, right, .. } => expression_integer_type(tree, left, constants)
            .or_else(|| expression_integer_type(tree, right, constants)),
        ExprKind::WrappingArithmetic { base, .. } => expression_integer_type(tree, base, constants),
        ExprKind::SaturatingArithmetic { base, .. } => {
            expression_integer_type(tree, base, constants)
        }
        ExprKind::IntegerRotate { base, .. } => expression_integer_type(tree, base, constants),
        ExprKind::IntegerFunnelShift { base, .. } => expression_integer_type(tree, base, constants),
        ExprKind::IntegerSignCast { base, signed, .. } => {
            let source =
                expression_integer_type(tree, base, constants).unwrap_or(crate::IntegerType::I32);
            if signed {
                source.signed_counterpart()
            } else {
                source.unsigned_counterpart()
            }
        }
        ExprKind::IntegerWidthCast { target, .. } => Some(target),
        ExprKind::IntegerClampMagnitude { base, .. } => {
            expression_integer_type(tree, base, constants)
        }
        ExprKind::IntegerEndianFrom { integer_type, .. } => Some(integer_type),
        ExprKind::IntegerFromBytes { integer_type, .. } => Some(integer_type),
        ExprKind::IntegerAssociatedConstant {
            integer_type,
            constant,
        } => Some(constant.result_type(integer_type)),
        ExprKind::TypeLayout { .. } => Some(crate::IntegerType::Usize),
        ExprKind::IntegerWrappingShift { base, .. } => {
            expression_integer_type(tree, base, constants)
        }
        ExprKind::IntegerWrappingPower { base, .. } => {
            expression_integer_type(tree, base, constants)
        }
        ExprKind::IntegerBitTransform { base, .. } => {
            expression_integer_type(tree, base, constants)
        }
        ExprKind::IntegerUnsignedAbsolute { base } => {
            expression_integer_type(tree, base, constants)
                .unwrap_or(crate::IntegerType::I32)
                .unsigned_counterpart()
        }
        ExprKind::IntegerPairTransform {
            base, transform, ..
        } => {
            let base_type =
                expression_integer_type(tree, base, constants).unwrap_or(crate::IntegerType::I32);
            Some(
                if transform == crate::expression::IntegerPairTransform::AbsoluteDifference {
                    base_type.unsigned_counterpart().unwrap_or(base_type)
                } else {
                    base_type
                },
            )
        }
        ExprKind::IntegerClamp { base, .. } => expression_integer_type(tree, base, constants),
        ExprKind::IntegerBitCount { .. } | ExprKind::IntegerLogarithm { .. } => {
            Some(crate::IntegerType::U32)
        }
        ExprKind::If {
            then_branch,
            else_branch,
            ..
        } => expression_integer_type(tree, then_branch, constants)
            .or_else(|| expression_integer_type(tree, else_branch, constants)),
        _ => None,
    }
}

const fn signed_mask(bits: u8) -> u128 {
    if bits == 128 {
        u128::MAX
    } else {
        (1u128 << bits) - 1
    }
}

fn rotate_integer_bits(value: u128, distance: u128, bits: u8, left: bool) -> u128 {
    let mask = signed_mask(bits);
    let distance = (distance % u128::from(bits)) as u32;
    if distance == 0 {
        return value & mask;
    }
    let value = value & mask;
    if left {
        ((value << distance) | (value >> (u32::from(bits) - distance))) & mask
    } else {
        ((value >> distance) | (value << (u32::from(bits) - distance))) & mask
    }
}

fn funnel_shift_bits(first: u128, second: u128, distance: u128, bits: u8, left: bool) -> u128 {
    let distance = distance as u32;
    let mask = signed_mask(bits);
    if distance == 0 {
        return (if left { first } else { second }) & mask;
    }
    let complement = u32::from(bits) - distance;
    if left {
        ((first << distance) | (second >> complement)) & mask
    } else {
        ((first << complement) | (second >> distance)) & mask
    }
}

fn sign_cast_bits(
    value: u128,
    bits: u8,
    signed: bool,
    saturating: bool,
    strict: bool,
) -> Result<u128, ConstEvalError> {
    let sign_bit = 1u128 << (bits - 1);
    let out_of_range = value & sign_bit != 0;
    if strict && out_of_range {
        return Err(ConstEvalError::Overflow);
    }
    if saturating && out_of_range {
        return Ok(if signed { sign_bit - 1 } else { 0 });
    }
    Ok(value & signed_mask(bits))
}

fn width_cast_bits(
    value: u128,
    source_bits: u8,
    target_bits: u8,
    source_signed: bool,
    target_signed: bool,
    mode: crate::expression::IntegerWidthCastMode,
) -> Result<u128, ConstEvalError> {
    use crate::expression::IntegerWidthCastMode;

    let target_mask = signed_mask(target_bits);
    if mode == IntegerWidthCastMode::Unchecked {
        return Err(ConstEvalError::InvalidCast);
    }
    if mode == IntegerWidthCastMode::Wrapping {
        return Ok(value & target_mask);
    }
    if matches!(
        mode,
        IntegerWidthCastMode::Truncate
            | IntegerWidthCastMode::SaturatingTruncate
            | IntegerWidthCastMode::Widen
    ) && !source_signed
    {
        let value = value & signed_mask(source_bits);
        return Ok(if mode == IntegerWidthCastMode::SaturatingTruncate {
            value.min(target_mask)
        } else {
            value & target_mask
        });
    }
    if matches!(
        mode,
        IntegerWidthCastMode::Truncate
            | IntegerWidthCastMode::SaturatingTruncate
            | IntegerWidthCastMode::Widen
    ) {
        let value = decode_signed(value & signed_mask(source_bits), source_bits);
        let value = if mode == IntegerWidthCastMode::SaturatingTruncate {
            value.clamp(
                if target_bits == 128 {
                    i128::MIN
                } else {
                    -(1_i128 << (target_bits - 1))
                },
                signed_maximum(target_bits),
            )
        } else {
            value
        };
        return Ok((value as u128) & target_mask);
    }

    let (below_minimum, above_maximum) = if source_signed {
        let value = decode_signed(value & signed_mask(source_bits), source_bits);
        if target_signed {
            let minimum = if target_bits == 128 {
                i128::MIN
            } else {
                -(1_i128 << (target_bits - 1))
            };
            (value < minimum, value > signed_maximum(target_bits))
        } else {
            (value < 0, value >= 0 && (value as u128) > target_mask)
        }
    } else {
        let value = value & signed_mask(source_bits);
        let maximum = if target_signed {
            signed_maximum(target_bits) as u128
        } else {
            target_mask
        };
        (false, value > maximum)
    };
    if mode == IntegerWidthCastMode::Strict && (below_minimum || above_maximum) {
        return Err(ConstEvalError::Overflow);
    }
    if mode == IntegerWidthCastMode::Saturating {
        if below_minimum {
            return Ok(if target_signed {
                1_u128 << (target_bits - 1)
            } else {
                0
            });
        }
        if above_maximum {
            return Ok(if target_signed {
                signed_maximum(target_bits) as u128
            } else {
                target_mask
            });
        }
    }
    Ok(if source_signed {
        (decode_signed(value & signed_mask(source_bits), source_bits) as u128) & target_mask
    } else {
        value & target_mask
    })
}

fn saturating_integer_arithmetic(
    left: u128,
    right: u128,
    bits: u8,
    signed: bool,
    operator: BinaryOperator,
) -> u128 {
    let mask = signed_mask(bits);
    if signed {
        let left = decode_signed(left & mask, bits);
        let right = decode_signed(right & mask, bits);
        let value = match operator {
            BinaryOperator::Add => left.saturating_add(right),
            BinaryOperator::Subtract => left.saturating_sub(right),
            BinaryOperator::Multiply => left.saturating_mul(right),
            BinaryOperator::Divide => left.saturating_div(right),
            _ => unreachable!(),
        };
        let minimum = if bits == 128 {
            i128::MIN
        } else {
            -(1_i128 << (bits - 1))
        };
        value.clamp(minimum, signed_maximum(bits)) as u128 & mask
    } else {
        match operator {
            BinaryOperator::Add => left.saturating_add(right).min(mask),
            BinaryOperator::Subtract => left.saturating_sub(right),
            BinaryOperator::Multiply => left.saturating_mul(right).min(mask),
            BinaryOperator::Divide => (left & mask) / (right & mask),
            _ => unreachable!(),
        }
    }
}

fn saturating_mixed_integer_arithmetic(
    left: u128,
    right: u128,
    bits: u8,
    receiver_signed: bool,
    operator: BinaryOperator,
) -> u128 {
    match strict_mixed_integer_arithmetic(left, right, bits, receiver_signed, operator) {
        Ok(value) => value,
        Err(ConstEvalError::Overflow) if receiver_signed => match operator {
            BinaryOperator::Add => signed_mask(bits) >> 1,
            BinaryOperator::Subtract => 1_u128 << (bits - 1),
            _ => unreachable!(),
        },
        Err(ConstEvalError::Overflow) => {
            let right_is_negative = decode_signed(right, bits) < 0;
            match (operator, right_is_negative) {
                (BinaryOperator::Add, false) | (BinaryOperator::Subtract, true) => {
                    signed_mask(bits)
                }
                (BinaryOperator::Add, true) | (BinaryOperator::Subtract, false) => 0,
                _ => unreachable!(),
            }
        }
        Err(_) => unreachable!(),
    }
}

fn euclidean_integer_arithmetic(
    left: u128,
    right: u128,
    bits: u8,
    signed: bool,
    operator: BinaryOperator,
    wrapping: bool,
) -> Result<u128, ConstEvalError> {
    let mask = signed_mask(bits);
    let right = right & mask;
    if right == 0 {
        return Err(ConstEvalError::DivisionByZero);
    }
    if !signed {
        return Ok(if operator == BinaryOperator::Divide {
            (left & mask) / right
        } else {
            (left & mask) % right
        });
    }
    let left = decode_signed(left & mask, bits);
    let right = decode_signed(right, bits);
    if wrapping && left == -(1_i128 << (bits - 1)) && right == -1 {
        return Ok(if operator == BinaryOperator::Divide {
            left as u128 & mask
        } else {
            0
        });
    }
    let value = if operator == BinaryOperator::Divide {
        left.checked_div_euclid(right)
    } else {
        left.checked_rem_euclid(right)
    }
    .ok_or(ConstEvalError::Overflow)?;
    Ok(value as u128 & mask)
}

fn absolute_difference_integer_bits(left: u128, right: u128, bits: u8, signed: bool) -> u128 {
    let mask = signed_mask(bits);
    let left = left & mask;
    let right = right & mask;
    let left_first = if signed {
        decode_signed(left, bits) >= decode_signed(right, bits)
    } else {
        left >= right
    };
    if left_first {
        left.wrapping_sub(right) & mask
    } else {
        right.wrapping_sub(left) & mask
    }
}

fn integer_bits_less_than(left: u128, right: u128, bits: u8, signed: bool) -> bool {
    if signed {
        decode_signed(left, bits) < decode_signed(right, bits)
    } else {
        left < right
    }
}

fn integer_from_packed_bytes(
    value: u128,
    bits: u8,
    order: crate::expression::IntegerByteOrder,
) -> u128 {
    if order != crate::expression::IntegerByteOrder::Big {
        return value;
    }
    let bytes = bits / 8;
    let mut result = 0u128;
    let mut index = 0u8;
    while index < bytes {
        result |= (value >> (u32::from(index) * 8) & 0xff) << (u32::from(bytes - index - 1) * 8);
        index += 1;
    }
    result
}

fn midpoint_integer_bits(left: u128, right: u128, bits: u8, signed: bool) -> u128 {
    let mask = signed_mask(bits);
    let left = left & mask;
    let right = right & mask;
    let differing = left ^ right;
    let mut midpoint = if signed && differing & (1_u128 << (bits - 1)) != 0 {
        ((differing | !mask) as i128 >> 1) as u128 & mask
    } else {
        differing >> 1
    }
    .wrapping_add(left & right)
        & mask;
    if signed && midpoint & (1_u128 << (bits - 1)) != 0 {
        midpoint = midpoint.wrapping_add(differing & 1) & mask;
    }
    midpoint
}

fn carryless_multiply_integer_bits(mut left: u128, mut right: u128, bits: u8) -> u128 {
    let mask = signed_mask(bits);
    let mut result = 0_u128;
    while right != 0 {
        if right & 1 != 0 {
            result ^= left;
        }
        left = left.wrapping_shl(1) & mask;
        right >>= 1;
    }
    result & mask
}

fn extract_integer_bits(value: u128, mut mask: u128, bits: u8) -> u128 {
    mask &= signed_mask(bits);
    let mut result = 0_u128;
    let mut output = 1_u128;
    while mask != 0 {
        let selected = mask & 0_u128.wrapping_sub(mask);
        if value & selected != 0 {
            result |= output;
        }
        mask &= mask - 1;
        output = output.wrapping_shl(1);
    }
    result
}

fn deposit_integer_bits(value: u128, mut mask: u128, bits: u8) -> u128 {
    mask &= signed_mask(bits);
    let mut result = 0_u128;
    let mut input = 1_u128;
    while mask != 0 {
        let selected = mask & 0_u128.wrapping_sub(mask);
        if value & input != 0 {
            result |= selected;
        }
        mask &= mask - 1;
        input = input.wrapping_shl(1);
    }
    result
}

fn divide_ceiling_integer_bits(
    left: u128,
    right: u128,
    bits: u8,
    signed: bool,
) -> Result<u128, ConstEvalError> {
    if right == 0 {
        return Err(ConstEvalError::DivisionByZero);
    }
    if !signed {
        return Ok(left / right + u128::from(!left.is_multiple_of(right)));
    }
    let left = decode_signed(left, bits);
    let right = decode_signed(right, bits);
    let quotient = left.checked_div(right).ok_or(ConstEvalError::Overflow)?;
    let remainder = left.checked_rem(right).ok_or(ConstEvalError::Overflow)?;
    let result = if remainder != 0 && (left < 0) == (right < 0) {
        quotient.checked_add(1).ok_or(ConstEvalError::Overflow)?
    } else {
        quotient
    };
    encode_signed(result, bits).map_err(|error| match error {
        ExecutionError::Arithmetic(error) => error,
        _ => ConstEvalError::InvalidExpressionTree,
    })
}

fn divide_floor_integer_bits(
    left: u128,
    right: u128,
    bits: u8,
    signed: bool,
) -> Result<u128, ConstEvalError> {
    if right == 0 {
        return Err(ConstEvalError::DivisionByZero);
    }
    if !signed {
        return Ok(left / right);
    }
    let left = decode_signed(left, bits);
    let right = decode_signed(right, bits);
    let quotient = left.checked_div(right).ok_or(ConstEvalError::Overflow)?;
    let remainder = left.checked_rem(right).ok_or(ConstEvalError::Overflow)?;
    let result = if remainder != 0 && (left < 0) != (right < 0) {
        quotient.checked_sub(1).ok_or(ConstEvalError::Overflow)?
    } else {
        quotient
    };
    encode_signed(result, bits).map_err(|error| match error {
        ExecutionError::Arithmetic(error) => error,
        _ => ConstEvalError::InvalidExpressionTree,
    })
}

fn next_multiple_integer_bits(
    left: u128,
    right: u128,
    bits: u8,
    signed: bool,
) -> Result<u128, ConstEvalError> {
    if right == 0 {
        return Err(ConstEvalError::DivisionByZero);
    }
    if signed {
        let left = decode_signed(left, bits);
        let right = decode_signed(right, bits);
        if right == -1 {
            return Ok(left as u128 & signed_mask(bits));
        }
        let remainder = left.checked_rem(right).ok_or(ConstEvalError::Overflow)?;
        let adjusted = if (remainder > 0 && right < 0) || (remainder < 0 && right > 0) {
            remainder
                .checked_add(right)
                .ok_or(ConstEvalError::Overflow)?
        } else {
            remainder
        };
        let result = if adjusted == 0 {
            left
        } else {
            left.checked_add(
                right
                    .checked_sub(adjusted)
                    .ok_or(ConstEvalError::Overflow)?,
            )
            .ok_or(ConstEvalError::Overflow)?
        };
        return encode_signed(result, bits).map_err(|error| match error {
            ExecutionError::Arithmetic(error) => error,
            _ => ConstEvalError::InvalidExpressionTree,
        });
    }
    let remainder = left % right;
    if remainder == 0 {
        return Ok(left);
    }
    left.checked_add(right - remainder)
        .filter(|value| *value <= signed_mask(bits))
        .ok_or(ConstEvalError::Overflow)
}

fn integer_power_bits(
    value: u128,
    mut exponent: u128,
    bits: u8,
    signed: bool,
    mode: crate::expression::IntegerPowerMode,
) -> Result<u128, ConstEvalError> {
    use crate::expression::IntegerPowerMode;
    let mask = signed_mask(bits);
    let mut base = value & mask;
    let mut result = 1_u128;
    while exponent != 0 {
        if exponent & 1 != 0 {
            result = match mode {
                IntegerPowerMode::Checked | IntegerPowerMode::Strict => {
                    checked_integer_multiply(result, base, bits, signed)
                        .ok_or(ConstEvalError::Overflow)?
                }
                IntegerPowerMode::Wrapping => result.wrapping_mul(base) & mask,
                IntegerPowerMode::Saturating => saturating_integer_arithmetic(
                    result,
                    base,
                    bits,
                    signed,
                    BinaryOperator::Multiply,
                ),
            };
        }
        exponent >>= 1;
        if exponent == 0 {
            break;
        }
        base = match mode {
            IntegerPowerMode::Checked | IntegerPowerMode::Strict => {
                checked_integer_multiply(base, base, bits, signed)
                    .ok_or(ConstEvalError::Overflow)?
            }
            IntegerPowerMode::Wrapping => base.wrapping_mul(base) & mask,
            IntegerPowerMode::Saturating => {
                saturating_integer_arithmetic(base, base, bits, signed, BinaryOperator::Multiply)
            }
        };
    }
    Ok(result)
}

fn checked_integer_multiply(left: u128, right: u128, bits: u8, signed: bool) -> Option<u128> {
    let mask = signed_mask(bits);
    if signed {
        let value =
            decode_signed(left & mask, bits).checked_mul(decode_signed(right & mask, bits))?;
        let minimum = -(1_i128 << (bits - 1));
        (minimum..=signed_maximum(bits))
            .contains(&value)
            .then_some(value as u128 & mask)
    } else {
        (left & mask)
            .checked_mul(right & mask)
            .filter(|value| *value <= mask)
    }
}

fn shift_integer_bits(
    value: u128,
    distance: u128,
    bits: u8,
    left: bool,
    signed: bool,
    unbounded: bool,
) -> u128 {
    let mask = signed_mask(bits);
    let value = value & mask;
    if unbounded && distance >= u128::from(bits) {
        return if !left && signed && value & (1_u128 << (bits - 1)) != 0 {
            mask
        } else {
            0
        };
    }
    let distance = (distance % u128::from(bits)) as u32;
    if left {
        (value << distance) & mask
    } else if signed && value & (1_u128 << (bits - 1)) != 0 {
        ((value | !mask) as i128 >> distance) as u128 & mask
    } else {
        value >> distance
    }
}

fn transform_integer_bits(
    value: u128,
    bits: u8,
    transform: crate::expression::IntegerBitTransform,
) -> u128 {
    use crate::expression::IntegerBitTransform;
    let mask = signed_mask(bits);
    let value = value & mask;
    match transform {
        IntegerBitTransform::IsolateHighestOne => {
            if value == 0 {
                0
            } else {
                1_u128 << (127 - value.leading_zeros())
            }
        }
        IntegerBitTransform::IsolateLowestOne => value & 0_u128.wrapping_sub(value),
        IntegerBitTransform::SwapBytes | IntegerBitTransform::ToBigEndian => {
            value.swap_bytes() >> (128 - bits)
        }
        IntegerBitTransform::ReverseBits => value.reverse_bits() >> (128 - bits),
        IntegerBitTransform::ToLittleEndian => value,
        IntegerBitTransform::WrappingNegate | IntegerBitTransform::StrictNegate => {
            0_u128.wrapping_sub(value) & mask
        }
        IntegerBitTransform::SaturatingNegate => {
            if value == 1_u128 << (bits - 1) {
                (1_u128 << (bits - 1)) - 1
            } else {
                0_u128.wrapping_sub(value) & mask
            }
        }
        IntegerBitTransform::WrappingAbsolute
        | IntegerBitTransform::Absolute
        | IntegerBitTransform::StrictAbsolute => {
            if value & (1_u128 << (bits - 1)) == 0 {
                value
            } else {
                0_u128.wrapping_sub(value) & mask
            }
        }
        IntegerBitTransform::SaturatingAbsolute => {
            if value == 1_u128 << (bits - 1) {
                (1_u128 << (bits - 1)) - 1
            } else if value & (1_u128 << (bits - 1)) == 0 {
                value
            } else {
                0_u128.wrapping_sub(value) & mask
            }
        }
        IntegerBitTransform::NextPowerOfTwo | IntegerBitTransform::WrappingNextPowerOfTwo => {
            next_power_of_two_integer_bits(value, bits)
        }
        IntegerBitTransform::IntegerSquareRoot => integer_square_root(value, bits),
        IntegerBitTransform::Signum => {
            if value == 0 {
                0
            } else if value & (1_u128 << (bits - 1)) == 0 {
                1
            } else {
                mask
            }
        }
    }
}

fn integer_square_root(mut value: u128, bits: u8) -> u128 {
    let mut result = 0_u128;
    let mut bit = 1_u128 << (bits - 2);
    while bit > value {
        bit >>= 2;
    }
    while bit != 0 {
        if value >= result + bit {
            value -= result + bit;
            result = (result >> 1) + bit;
        } else {
            result >>= 1;
        }
        bit >>= 2;
    }
    result
}

fn next_power_of_two_integer_bits(value: u128, bits: u8) -> u128 {
    let mask = signed_mask(bits);
    let value = value & mask;
    if value <= 1 {
        return 1;
    }
    let mut result = value - 1;
    let mut shift = 1_u32;
    while shift < u32::from(bits) {
        result |= result >> shift;
        shift <<= 1;
    }
    result.wrapping_add(1) & mask
}

fn count_integer_bits(value: u128, bits: u8, count: crate::expression::IntegerBitCount) -> u32 {
    use crate::expression::IntegerBitCount;
    let value = value & signed_mask(bits);
    match count {
        IntegerBitCount::Width => u32::from(bits) - (value << (128 - bits)).leading_zeros(),
        IntegerBitCount::Ones => value.count_ones(),
        IntegerBitCount::Zeros => u32::from(bits) - value.count_ones(),
        IntegerBitCount::LeadingZeros => (value << (128 - bits)).leading_zeros(),
        IntegerBitCount::TrailingZeros => value.trailing_zeros().min(u32::from(bits)),
        IntegerBitCount::LeadingOnes => {
            ((!value & signed_mask(bits)) << (128 - bits)).leading_zeros()
        }
        IntegerBitCount::TrailingOnes => (!value & signed_mask(bits))
            .trailing_zeros()
            .min(u32::from(bits)),
    }
}

fn integer_logarithm(
    value: u128,
    radix: u128,
    bits: u8,
    signed: bool,
) -> Result<u32, ConstEvalError> {
    let mask = signed_mask(bits);
    if value & mask == 0
        || (signed && decode_signed(value & mask, bits) <= 0)
        || radix & mask < 2
        || (signed && decode_signed(radix & mask, bits) < 2)
    {
        return Err(ConstEvalError::InvalidCast);
    }
    let mut value = value & mask;
    let radix = radix & mask;
    let mut result = 0_u32;
    while value >= radix {
        value /= radix;
        result += 1;
    }
    Ok(result)
}

const fn signed_maximum(bits: u8) -> i128 {
    if bits == 128 {
        i128::MAX
    } else {
        (1i128 << (bits - 1)) - 1
    }
}

fn decode_signed(value: u128, bits: u8) -> i128 {
    if bits == 128 {
        value as i128
    } else {
        ((value << (128 - bits)) as i128) >> (128 - bits)
    }
}

fn strict_mixed_integer_arithmetic(
    left: u128,
    right: u128,
    bits: u8,
    receiver_signed: bool,
    operator: BinaryOperator,
) -> Result<u128, ConstEvalError> {
    let mask = signed_mask(bits);
    let left = left & mask;
    let right = right & mask;
    if receiver_signed {
        let signed_left = decode_signed(left, bits);
        let magnitude = signed_left.unsigned_abs();
        let half = 1_u128 << (bits - 1);
        let maximum = half - 1;
        let bound = match operator {
            BinaryOperator::Add if signed_left >= 0 => maximum - signed_left as u128,
            BinaryOperator::Add => maximum + magnitude,
            BinaryOperator::Subtract if signed_left >= 0 => half + signed_left as u128,
            BinaryOperator::Subtract => half - magnitude,
            _ => return Err(ConstEvalError::InvalidExpressionTree),
        };
        if right > bound {
            return Err(ConstEvalError::Overflow);
        }
    } else {
        let signed_right = decode_signed(right, bits);
        let magnitude = signed_right.unsigned_abs();
        let overflows = match (operator, signed_right >= 0) {
            (BinaryOperator::Add, true) | (BinaryOperator::Subtract, false) => {
                left > mask - magnitude
            }
            (BinaryOperator::Add, false) | (BinaryOperator::Subtract, true) => left < magnitude,
            _ => return Err(ConstEvalError::InvalidExpressionTree),
        };
        if overflows {
            return Err(ConstEvalError::Overflow);
        }
    }
    Ok(match operator {
        BinaryOperator::Add => left.wrapping_add(right) & mask,
        BinaryOperator::Subtract => left.wrapping_sub(right) & mask,
        _ => return Err(ConstEvalError::InvalidExpressionTree),
    })
}

fn encode_signed(value: i128, bits: u8) -> Result<u128, ExecutionError> {
    let minimum = if bits == 128 {
        i128::MIN
    } else {
        -(1i128 << (bits - 1))
    };
    if value < minimum || value > signed_maximum(bits) {
        return Err(ExecutionError::Arithmetic(ConstEvalError::Overflow));
    }
    Ok(value as u128 & signed_mask(bits))
}

fn type_layout_value<R: ConstantResolver>(
    resolver: &R,
    query: crate::TypeLayoutQuery<'_>,
    expected_type: crate::IntegerType,
    target: TargetLayout,
) -> Result<u128, ConstEvalError> {
    if expected_type != crate::IntegerType::Usize {
        return Err(ConstEvalError::InvalidCast);
    }
    query
        .value(resolver, target.pointer_bits())
        .ok_or(ConstEvalError::UnknownIdentifier)
}

fn integer_associated_constant_value(
    integer_type: crate::IntegerType,
    constant: crate::expression::IntegerAssociatedConstant,
    expected_type: crate::IntegerType,
    target: TargetLayout,
) -> Result<u128, ConstEvalError> {
    if expected_type != constant.result_type(integer_type) {
        return Err(ConstEvalError::InvalidCast);
    }
    constant
        .value(integer_type, target.pointer_bits())
        .ok_or(ConstEvalError::InvalidCast)
}

fn maximum_unsigned_value(ty: &str, target: TargetLayout) -> u128 {
    match ty {
        "u8" => u128::from(u8::MAX),
        "u16" => u128::from(u16::MAX),
        "u32" => u128::from(u32::MAX),
        "u64" => u128::from(u64::MAX),
        "u128" => u128::MAX,
        "usize" => u128::MAX >> (128 - target.pointer_bits),
        _ => 0,
    }
}
