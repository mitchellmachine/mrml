use crate::lexer::canonical_lifetime_name;
use crate::parser::{
    FunctionPointerBuiltinType, FunctionPointerOperand, FunctionPointerOperandType,
    MAX_TRAIT_METHOD_PARAMETERS, ScalarFunctionPointerSignature, SizedMarkerPath,
    SizedMarkerScopes, TraitAssociatedConstant, TraitMethodBinaryExpression,
    TraitMethodBinaryOperand, TraitMethodBody, TraitMethodBodyInput, TraitMethodBranch,
    TraitMethodLogicalOperand, TraitMethodReceiver, TraitMethodSignature, TraitMethodUnaryOp,
    TraitMethodValue, core_primitive_path, reference_type_parts,
    trait_object_pointee_has_ambiguous_bounds, trait_object_type,
};
use crate::{
    Function, FunctionWherePredicate, Item, MAX_FUNCTION_WHERE_PREDICATES,
    MAX_TRAIT_ASSOCIATED_TYPES, MAX_TRAIT_SUPERTRAITS, Module, Span, TypeRef,
};

pub const MAX_TRAIT_GOAL_ARGUMENTS: usize = 8;
pub const MAX_CANONICAL_TRAIT_VARIABLES: usize = 8;
pub const MAX_TRAIT_IMPLEMENTATIONS: usize = 64;
pub const MAX_TRAIT_PREDICATES: usize = 8;
pub const MAX_TRAIT_GENERIC_PARAMETERS: usize = 8;
const _: () = assert!(MAX_TRAIT_GENERIC_PARAMETERS < u16::BITS as usize);
const _: () = assert!(MAX_TRAIT_METHOD_PARAMETERS < u16::BITS as usize);
const METHOD_RECEIVER_LIFETIME_BIT: u16 = 1 << MAX_TRAIT_METHOD_PARAMETERS;
pub const MAX_TRAIT_WHERE_CLAUSES: usize = 64;
pub const MAX_TRAIT_PROOF_DEPTH: usize = 16;
pub const MAX_TRAIT_ASSOCIATED_TYPE_VALUES: usize = 64;
pub const MAX_TRAIT_PROJECTION_DEPTH: usize = 16;
pub const MAX_GENERIC_TRAIT_IMPLEMENTATIONS: usize = 64;
pub const MAX_TRAIT_GOAL_TERMS: usize = 64;
pub const MAX_COINDUCTIVE_TRAITS: usize = 64;
pub const MAX_SOURCE_TRAIT_DECLARATIONS: usize = 64;
const _: () = assert!(MAX_SOURCE_TRAIT_DECLARATIONS <= u64::BITS as usize);
const MAX_SOURCE_TRAIT_IMPORTS: usize = 64;
pub const MAX_SOURCE_TRAIT_TYPES: usize = 64;
const _: () = assert!(MAX_SOURCE_TRAIT_TYPES <= u64::BITS as usize);
pub const MAX_SOURCE_ASSOCIATED_TYPES: usize = 64;
const _: () = assert!(MAX_SOURCE_ASSOCIATED_TYPES <= u64::BITS as usize);
const _: () = assert!(MAX_TRAIT_ASSOCIATED_TYPES <= u8::BITS as usize);

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct TraitId(u32);

impl TraitId {
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceTraitDeclaration<'source> {
    pub id: TraitId,
    pub name: &'source str,
    pub name_span: Span,
    pub public: bool,
    pub generic_parameter_count: usize,
    generic_parameters: [Option<&'source str>; MAX_TRAIT_GENERIC_PARAMETERS],
    generic_parameter_defaults: [Option<TypeRef<'source>>; MAX_TRAIT_GENERIC_PARAMETERS],
    relaxed_sized_parameters: u8,
    self_requires_sized: bool,
    has_non_dispatchable_method: bool,
    has_associated_constants: bool,
    supertraits: [Option<SourceTraitSupertrait<'source>>; MAX_TRAIT_SUPERTRAITS],
    supertrait_count: usize,
    where_predicates:
        [Option<crate::TraitImplementationWherePredicate<'source>>; MAX_FUNCTION_WHERE_PREDICATES],
    where_predicate_count: usize,
    associated_types: [Option<TraitAssociatedTypeId>; MAX_TRAIT_ASSOCIATED_TYPES],
    associated_type_count: usize,
}

impl<'source> SourceTraitDeclaration<'source> {
    pub fn supertraits(&self) -> &[Option<SourceTraitSupertrait<'source>>] {
        &self.supertraits[..self.supertrait_count]
    }

    pub const fn supertrait_count(&self) -> usize {
        self.supertrait_count
    }

    pub fn generic_parameters(&self) -> &[Option<&'source str>] {
        &self.generic_parameters[..self.generic_parameter_count]
    }

    pub fn generic_parameter_defaults(&self) -> &[Option<TypeRef<'source>>] {
        &self.generic_parameter_defaults[..self.generic_parameter_count]
    }

    fn symbolic_goal(
        &self,
        universe: TraitUniverseIndex,
    ) -> Result<ImplementedTraitGoal, TraitGoalError> {
        let placeholder = |index| {
            TraitGoalType::Placeholder(TraitPlaceholder::new(
                universe,
                TraitPlaceholderId::new(index as u32),
            ))
        };
        let mut goal =
            ImplementedTraitGoal::new(self.id, placeholder(MAX_TRAIT_GENERIC_PARAMETERS));
        for index in 0..self.generic_parameter_count {
            goal.push_argument(placeholder(index))?;
        }
        Ok(goal)
    }

    fn parameter_requires_sized(&self, parameter_index: usize) -> bool {
        self.relaxed_sized_parameters & (1u8 << parameter_index) == 0
    }

    pub fn required_generic_parameter_count(&self) -> usize {
        self.generic_parameter_defaults()
            .iter()
            .position(Option::is_some)
            .unwrap_or(self.generic_parameter_count)
    }

    fn supports_argument_count(&self, count: usize) -> bool {
        count >= self.required_generic_parameter_count() && count <= self.generic_parameter_count
    }

    pub fn where_predicates(&self) -> &[Option<crate::TraitImplementationWherePredicate<'source>>] {
        &self.where_predicates[..self.where_predicate_count]
    }

    fn non_self_requirements(&self) -> impl Iterator<Item = &FunctionWherePredicate<'source>> {
        self.where_predicates()
            .iter()
            .flatten()
            .filter(|predicate| !is_source_self_type(predicate.self_type().text))
    }

    pub const fn where_predicate_count(&self) -> usize {
        self.where_predicate_count
    }

    fn object_argument_default(
        &self,
        index: usize,
    ) -> Option<SourceTraitSupertraitArgument<'source>> {
        let default = self
            .generic_parameter_defaults()
            .get(index)
            .copied()
            .flatten()?;
        if is_source_self_type(default.text) {
            return Some(SourceTraitSupertraitArgument::SelfType);
        }
        let name = source_parameter_name(default.text);
        Some(
            self.generic_parameters()
                .iter()
                .position(|parameter| *parameter == Some(name))
                .map(|parameter| SourceTraitSupertraitArgument::Parameter(parameter as u8))
                .unwrap_or(SourceTraitSupertraitArgument::Concrete(default)),
        )
    }

    pub fn associated_types(&self) -> &[Option<TraitAssociatedTypeId>] {
        &self.associated_types[..self.associated_type_count]
    }

    pub const fn associated_type_count(&self) -> usize {
        self.associated_type_count
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceTraitSupertrait<'source> {
    pub trait_id: TraitId,
    arguments: [Option<SourceTraitSupertraitArgument<'source>>; MAX_TRAIT_GOAL_ARGUMENTS],
    argument_count: usize,
}

impl<'source> SourceTraitSupertrait<'source> {
    pub fn arguments(&self) -> &[Option<SourceTraitSupertraitArgument<'source>>] {
        &self.arguments[..self.argument_count]
    }

    pub const fn argument_count(&self) -> usize {
        self.argument_count
    }

    fn same_requirement(&self, other: &Self) -> bool {
        self.trait_id == other.trait_id
            && self.argument_count == other.argument_count
            && self
                .arguments()
                .iter()
                .zip(other.arguments())
                .all(|(left, right)| match (left.unwrap(), right.unwrap()) {
                    (
                        SourceTraitSupertraitArgument::Concrete(left),
                        SourceTraitSupertraitArgument::Concrete(right),
                    ) => left.text == right.text,
                    (left, right) => left == right,
                })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceTraitSupertraitArgument<'source> {
    SelfType,
    Parameter(u8),
    Concrete(TypeRef<'source>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceTraitAssociatedType<'source> {
    pub id: TraitAssociatedTypeId,
    pub trait_id: TraitId,
    pub name: &'source str,
    pub span: Span,
    pub default: Option<TypeRef<'source>>,
    pub requires_sized: bool,
    receiver_requires_sized: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceTraitDeclarationError {
    TooManyDeclarations,
    TooManyImports,
    DuplicateName,
    UnknownSupertrait,
    DuplicateSupertrait,
    CyclicSupertrait,
    TooManyAssociatedTypes,
    DuplicateAssociatedType,
    DuplicateGenericParameter,
    WrongSupertraitArgumentCount,
    UnsupportedSupertraitArgument,
    UnknownRequirementTrait,
    WrongRequirementArgumentCount,
    UnsupportedRequirementType,
    DuplicateRequirement,
    UnknownRequirementAssociatedType,
    ShadowedAssociatedSizedBound(Span),
    UnsupportedAssociatedReceiverBound(Span),
    UnsupportedMethodReceiverBound(Span),
    UnsizedAssociatedReceiver(Span),
    ShadowedCoreMarkerImport(Span),
    UnsupportedAssociatedTypeDefault,
    UnknownAssociatedTypeDefaultTrait,
    WrongAssociatedTypeDefaultArgumentCount,
    UnknownAssociatedTypeDefaultProjection,
    NonTrailingGenericParameterDefault,
    UnsupportedGenericParameterDefault,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SourceTraitImport {
    Declaration(TraitId),
    SizedMarker,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceTraitDeclarationTable<'source> {
    declarations: [Option<SourceTraitDeclaration<'source>>; MAX_SOURCE_TRAIT_DECLARATIONS],
    count: usize,
    builtin_sized_shadowed: bool,
    external_core_visible: bool,
    imports: [Option<(&'source str, SourceTraitImport)>; MAX_SOURCE_TRAIT_IMPORTS],
    associated_types: [Option<SourceTraitAssociatedType<'source>>; MAX_SOURCE_ASSOCIATED_TYPES],
    associated_type_count: usize,
}

impl<'source> SourceTraitDeclarationTable<'source> {
    pub fn from_module<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
        module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    ) -> Result<Self, SourceTraitDeclarationError> {
        let mut table = Self {
            declarations: [None; MAX_SOURCE_TRAIT_DECLARATIONS],
            count: 0,
            builtin_sized_shadowed: false,
            external_core_visible: module.resolves_external_core(),
            imports: [None; MAX_SOURCE_TRAIT_IMPORTS],
            associated_types: [None; MAX_SOURCE_ASSOCIATED_TYPES],
            associated_type_count: 0,
        };
        for item in module.items().iter().flatten() {
            let Item::Trait(declaration) = item else {
                continue;
            };
            if table.declarations[..table.count]
                .iter()
                .flatten()
                .any(|known| known.name == declaration.name)
            {
                return Err(SourceTraitDeclarationError::DuplicateName);
            }
            if table.count == MAX_SOURCE_TRAIT_DECLARATIONS {
                return Err(SourceTraitDeclarationError::TooManyDeclarations);
            }
            table.declarations[table.count] = Some(SourceTraitDeclaration {
                id: TraitId::new(table.count as u32),
                name: declaration.name,
                name_span: declaration.name_span,
                public: declaration.public,
                generic_parameter_count: declaration.generic_parameter_count(),
                relaxed_sized_parameters: declaration.relaxed_sized.parameters,
                self_requires_sized: false,
                has_non_dispatchable_method: false,
                has_associated_constants: !declaration.associated_constants().is_empty(),
                generic_parameters: {
                    let mut parameters = [None; MAX_TRAIT_GENERIC_PARAMETERS];
                    parameters[..declaration.generic_parameter_count()]
                        .copy_from_slice(declaration.generic_parameters());
                    parameters
                },
                generic_parameter_defaults: {
                    let mut defaults = [None; MAX_TRAIT_GENERIC_PARAMETERS];
                    defaults[..declaration.generic_parameter_count()]
                        .copy_from_slice(declaration.generic_parameter_defaults());
                    defaults
                },
                supertraits: [None; MAX_TRAIT_SUPERTRAITS],
                supertrait_count: 0,
                where_predicates: [None; MAX_FUNCTION_WHERE_PREDICATES],
                where_predicate_count: 0,
                associated_types: [None; MAX_TRAIT_ASSOCIATED_TYPES],
                associated_type_count: 0,
            });
            table.count += 1;
        }
        let mut import_count = 0;
        for (index, member) in module.members() {
            let crate::parser::ModuleMember::Import(alias) = member else {
                continue;
            };
            if let Some(span) = alias.relative_sized_core_root()
                && !table.external_core_visible
                && (alias.name != "core"
                    || module.type_item("core").is_some()
                    || module.imported_primitive("core").is_some()
                    || module.imported_external_type("core"))
            {
                return Err(SourceTraitDeclarationError::ShadowedCoreMarkerImport(span));
            }
            if !alias.binds_name() {
                continue;
            }
            let binding = match module.import_targets(index).type_binding {
                Some(crate::parser::TypeBinding::SizedMarker) => SourceTraitImport::SizedMarker,
                Some(crate::parser::TypeBinding::Declaration(target)) => {
                    let Some(Item::Trait(declaration)) = &module.items()[target] else {
                        continue;
                    };
                    SourceTraitImport::Declaration(table.get(declaration.name).unwrap().id)
                }
                _ => continue,
            };
            let slot = table.imports.get_mut(import_count)
                .ok_or(SourceTraitDeclarationError::TooManyImports)?;
            *slot = Some((alias.name, binding));
            import_count += 1;
        }
        table.builtin_sized_shadowed = table.get("Sized").is_some()
            || module.type_item("Sized").is_some()
            || module.imported_primitive("Sized").is_some()
            || module.imported_enum_variant("Sized").is_some()
            || module.imported_external_type("Sized");
        for item in module.items().iter().flatten() {
            let Item::Trait(declaration) = item else {
                continue;
            };
            let index = table.get(declaration.name).unwrap().id.get() as usize;
            for (parameter_index, parameter) in declaration
                .generic_parameters()
                .iter()
                .flatten()
                .enumerate()
            {
                if declaration.generic_parameters()[..parameter_index]
                    .iter()
                    .flatten()
                    .any(|known| known == parameter)
                {
                    return Err(SourceTraitDeclarationError::DuplicateGenericParameter);
                }
            }
            let mut saw_default = false;
            for (default_index, default) in
                declaration.generic_parameter_defaults().iter().enumerate()
            {
                match default {
                    Some(default) => {
                        saw_default = true;
                        let parameter_index = declaration
                            .generic_parameters()
                            .iter()
                            .position(|parameter| *parameter == Some(source_parameter_name(default.text)));
                        if parameter_index.is_some_and(|index| index >= default_index)
                            || (parameter_index.is_none()
                                && !is_source_self_type(default.text)
                                && !supported_source_trait_type(default.text))
                        {
                            return Err(
                                SourceTraitDeclarationError::UnsupportedGenericParameterDefault,
                            );
                        }
                    }
                    None if saw_default => {
                        return Err(
                            SourceTraitDeclarationError::NonTrailingGenericParameterDefault,
                        );
                    }
                    None => {}
                }
            }
            let mut associated_types = [None; MAX_TRAIT_ASSOCIATED_TYPES];
            let mut associated_type_count = 0usize;
            let sized_scope = table.sized_marker_scope(declaration.generic_parameters());
            let mut has_non_dispatchable_method = false;
            for method in declaration.methods().iter().flatten() {
                if let Some((bound, unqualified)) = method.receiver_bound {
                    if !table.resolves_method_sized_bound(
                        sized_scope,
                        method.generic_parameters(),
                        bound,
                        unqualified,
                    ) {
                        return Err(SourceTraitDeclarationError::UnsupportedMethodReceiverBound(
                            bound.span,
                        ));
                    }
                    continue;
                }
                has_non_dispatchable_method |= method.receiver.is_none()
                    || !method.generic_parameters().is_empty()
                    || method.non_receiver_types().any(|ty| {
                        object_argument_uses_parameter(ty.text, &[])
                            && source_method_projection(ty.referent_or_self()).is_none()
                    });
            }
            for source_associated in declaration.associated_types().iter().flatten() {
                if let Some((bound, unqualified)) = source_associated.receiver_bound
                    && !table.resolves_sized_reference(sized_scope, bound.text, unqualified)
                {
                    return Err(
                        SourceTraitDeclarationError::UnsupportedAssociatedReceiverBound(bound.span),
                    );
                }
                if let Some(span) =
                    sized_scope.unresolved_span(source_associated.sized_marker_scopes)
                {
                    return Err(SourceTraitDeclarationError::ShadowedAssociatedSizedBound(
                        span,
                    ));
                }
                if declaration.associated_types()[..associated_type_count]
                    .iter()
                    .flatten()
                    .any(|known| known.name == source_associated.name)
                {
                    return Err(SourceTraitDeclarationError::DuplicateAssociatedType);
                }
                if let Some(default) = source_associated.default {
                    let projection = default.parse_trait_projection().map_err(|_| {
                        SourceTraitDeclarationError::UnsupportedAssociatedTypeDefault
                    })?;
                    if projection.is_none()
                        && !is_source_self_type(default.text)
                        && !declaration
                            .generic_parameters()
                            .contains(&Some(source_parameter_name(default.text)))
                        && !supported_source_trait_type(default.text)
                    {
                        return Err(SourceTraitDeclarationError::UnsupportedAssociatedTypeDefault);
                    }
                }
                let slot = table
                    .associated_types
                    .get_mut(table.associated_type_count)
                    .ok_or(SourceTraitDeclarationError::TooManyAssociatedTypes)?;
                let id = TraitAssociatedTypeId::new(table.associated_type_count as u32);
                *slot = Some(SourceTraitAssociatedType {
                    id,
                    trait_id: TraitId::new(index as u32),
                    name: source_associated.name,
                    span: source_associated.span,
                    default: source_associated.default,
                    requires_sized: source_associated.requires_sized,
                    receiver_requires_sized: source_associated.receiver_bound.is_some(),
                });
                table.associated_type_count += 1;
                associated_types[associated_type_count] = Some(id);
                associated_type_count += 1;
            }
            let resolved = table.declarations[index].as_mut().unwrap();
            resolved.associated_types = associated_types;
            resolved.associated_type_count = associated_type_count;
            resolved.has_non_dispatchable_method = has_non_dispatchable_method;
        }
        for item in module.items().iter().flatten() {
            let Item::Trait(declaration) = item else {
                continue;
            };
            let index = table.get(declaration.name).unwrap().id.get() as usize;
            for source_associated in declaration.associated_types().iter().flatten() {
                let Some(default) = source_associated.default else {
                    continue;
                };
                let Some(projection) = default
                    .parse_trait_projection()
                    .map_err(|_| SourceTraitDeclarationError::UnsupportedAssociatedTypeDefault)?
                else {
                    continue;
                };
                let target = table
                    .get(projection.trait_name)
                    .ok_or(SourceTraitDeclarationError::UnknownAssociatedTypeDefaultTrait)?;
                if !target.supports_argument_count(projection.trait_argument_count()) {
                    return Err(
                        SourceTraitDeclarationError::WrongAssociatedTypeDefaultArgumentCount,
                    );
                }
                let supported = |source: TypeRef<'source>| {
                    is_source_self_type(source.text)
                        || declaration
                            .generic_parameters()
                            .contains(&Some(source_parameter_name(source.text)))
                        || supported_source_trait_type(source.text)
                };
                if !supported(projection.self_type)
                    || projection
                        .trait_arguments()
                        .iter()
                        .flatten()
                        .any(|argument| !supported(*argument))
                {
                    return Err(SourceTraitDeclarationError::UnsupportedAssociatedTypeDefault);
                }
                if table
                    .get_associated_type(target.id, projection.associated_type)
                    .is_none()
                {
                    return Err(
                        SourceTraitDeclarationError::UnknownAssociatedTypeDefaultProjection,
                    );
                }
            }
            let mut supertraits: [Option<SourceTraitSupertrait<'source>>; MAX_TRAIT_SUPERTRAITS] =
                [None; MAX_TRAIT_SUPERTRAITS];
            let mut supertrait_count = 0usize;
            let sized_scope = table.sized_marker_scope(declaration.generic_parameters());
            let mut self_requires_sized = false;
            for source_supertrait in declaration.supertraits().iter().flatten() {
                if is_builtin_sized_supertrait(&table, source_supertrait, sized_scope) {
                    if source_supertrait.argument_count() != 0 {
                        return Err(SourceTraitDeclarationError::WrongSupertraitArgumentCount);
                    }
                    self_requires_sized = true;
                    continue;
                }
                let target = table
                    .get(source_supertrait.name)
                    .ok_or(SourceTraitDeclarationError::UnknownSupertrait)?;
                if !target.supports_argument_count(source_supertrait.argument_count()) {
                    return Err(SourceTraitDeclarationError::WrongSupertraitArgumentCount);
                }
                let mut arguments = [None; MAX_TRAIT_GOAL_ARGUMENTS];
                for (argument_index, argument) in
                    source_supertrait.arguments().iter().flatten().enumerate()
                {
                    let parameter_index = declaration
                        .generic_parameters()
                        .iter()
                        .position(|parameter| *parameter == Some(source_parameter_name(argument.text)));
                    arguments[argument_index] = Some(if is_source_self_type(argument.text) {
                        SourceTraitSupertraitArgument::SelfType
                    } else if let Some(parameter_index) = parameter_index {
                        SourceTraitSupertraitArgument::Parameter(parameter_index as u8)
                    } else if supported_source_trait_type(argument.text) {
                        SourceTraitSupertraitArgument::Concrete(*argument)
                    } else {
                        return Err(SourceTraitDeclarationError::UnsupportedSupertraitArgument);
                    });
                }
                for argument_index in
                    source_supertrait.argument_count()..target.generic_parameter_count
                {
                    let default = target.generic_parameter_defaults()[argument_index].unwrap();
                    arguments[argument_index] = Some(if is_source_self_type(default.text) {
                        SourceTraitSupertraitArgument::SelfType
                    } else if let Some(parameter_index) = target
                        .generic_parameters()
                        .iter()
                        .position(|parameter| *parameter == Some(source_parameter_name(default.text)))
                    {
                        arguments[parameter_index].unwrap()
                    } else {
                        SourceTraitSupertraitArgument::Concrete(default)
                    });
                }
                let resolved = SourceTraitSupertrait {
                    trait_id: target.id,
                    arguments,
                    argument_count: target.generic_parameter_count,
                };
                if supertraits[..supertrait_count]
                    .iter()
                    .flatten()
                    .any(|known| known.same_requirement(&resolved))
                {
                    return Err(SourceTraitDeclarationError::DuplicateSupertrait);
                }
                supertraits[supertrait_count] = Some(resolved);
                supertrait_count += 1;
            }
            let mut where_predicates = [None; MAX_FUNCTION_WHERE_PREDICATES];
            let mut where_predicate_count = 0usize;
            let mut relaxed_sized_parameters = declaration.relaxed_sized.parameters;
            for predicate in declaration.where_predicates().iter().flatten() {
                if is_builtin_sized_bound(&table, predicate, sized_scope) {
                    let source = predicate.self_type().text;
                    if is_source_self_type(source) {
                        self_requires_sized = true;
                        continue;
                    }
                    let subject = source_parameter_name(source);
                    if let Some(index) = declaration
                        .generic_parameters()
                        .iter()
                        .position(|parameter| *parameter == Some(subject))
                    {
                        relaxed_sized_parameters &= !(1u8 << index);
                    } else if !supported_source_trait_type(source) {
                        return Err(SourceTraitDeclarationError::UnsupportedRequirementType);
                    }
                    continue;
                }
                if where_predicates[..where_predicate_count]
                    .iter()
                    .flatten()
                    .any(|known| source_implementation_predicates_same(known, predicate, &table))
                {
                    return Err(SourceTraitDeclarationError::DuplicateRequirement);
                }
                let target = table
                    .get(predicate.trait_name())
                    .ok_or(SourceTraitDeclarationError::UnknownRequirementTrait)?;
                if !target.supports_argument_count(predicate.trait_argument_count()) {
                    return Err(SourceTraitDeclarationError::WrongRequirementArgumentCount);
                }
                let supported = |source: TypeRef<'source>| {
                    is_source_self_type(source.text)
                        || declaration
                            .generic_parameters()
                            .contains(&Some(source_parameter_name(source.text)))
                        || supported_source_trait_type(source.text)
                };
                if !supported(predicate.self_type())
                    || predicate
                        .trait_arguments()
                        .iter()
                        .flatten()
                        .any(|argument| !supported(*argument))
                {
                    return Err(SourceTraitDeclarationError::UnsupportedRequirementType);
                }
                if let crate::TraitImplementationWherePredicate::ProjectionEquality {
                    associated_type,
                    expected_type,
                    ..
                } = predicate
                {
                    if table
                        .get_associated_type(target.id, associated_type)
                        .is_none()
                    {
                        return Err(SourceTraitDeclarationError::UnknownRequirementAssociatedType);
                    }
                    if !supported(*expected_type) {
                        return Err(SourceTraitDeclarationError::UnsupportedRequirementType);
                    }
                }
                where_predicates[where_predicate_count] = Some(*predicate);
                where_predicate_count += 1;
            }
            let resolved = table.declarations[index].as_mut().unwrap();
            resolved.supertraits = supertraits;
            resolved.supertrait_count = supertrait_count;
            resolved.where_predicates = where_predicates;
            resolved.where_predicate_count = where_predicate_count;
            resolved.relaxed_sized_parameters = relaxed_sized_parameters;
            resolved.self_requires_sized = self_requires_sized;
        }
        let mut states = [0u8; MAX_SOURCE_TRAIT_DECLARATIONS];
        for index in 0..table.count {
            table.visit_supertraits(index, &mut states)?;
        }
        table.apply_implied_sized_requirements();
        for declaration in table.declarations().iter().flatten() {
            for predicate in declaration.where_predicates().iter().flatten() {
                let FunctionWherePredicate::ProjectionEquality {
                    self_type,
                    trait_name,
                    associated_type,
                    associated_type_span,
                    ..
                } = predicate
                else {
                    continue;
                };
                let receiver_is_relaxed = if is_source_self_type(self_type.text) {
                    !declaration.self_requires_sized
                } else {
                    declaration
                        .generic_parameters()
                        .iter()
                        .position(|parameter| {
                            *parameter == Some(source_parameter_name(self_type.text))
                        })
                        .is_some_and(|index| !declaration.parameter_requires_sized(index))
                };
                if receiver_is_relaxed
                    && table
                        .get(trait_name)
                        .and_then(|required| {
                            table.get_associated_type(required.id, associated_type)
                        })
                        .is_some_and(|associated| associated.receiver_requires_sized)
                {
                    return Err(SourceTraitDeclarationError::UnsizedAssociatedReceiver(
                        *associated_type_span,
                    ));
                }
            }
        }
        Ok(table)
    }

    pub const fn len(&self) -> usize {
        self.count
    }

    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn declarations(&self) -> &[Option<SourceTraitDeclaration<'source>>] {
        &self.declarations[..self.count]
    }

    pub fn get(&self, name: &str) -> Option<SourceTraitDeclaration<'source>> {
        self.declarations()
            .iter()
            .flatten()
            .copied()
            .find(|declaration| declaration.name == name)
            .or_else(|| self.get_by_id(source_imported_trait_id(&self.imports, name)?))
    }

    fn sized_marker_scope<'scope>(
        &self,
        parameters: &'scope [Option<&'scope str>],
    ) -> SizedMarkerScope<'scope> {
        let mut scope = SizedMarkerScope {
            prelude: !self.builtin_sized_shadowed,
            relative_core: self.external_core_visible,
            parameters,
        };
        scope.prelude &= !scope.parameter_shadows("Sized");
        scope.relative_core &= !scope.parameter_shadows("core");
        scope
    }

    fn resolves_sized_reference(
        &self,
        scope: SizedMarkerScope<'_>,
        name: &str,
        unqualified: bool,
    ) -> bool {
        scope.resolves(name, unqualified)
            || ((!unqualified || !scope.parameter_shadows(name))
                && self.imports.iter().flatten().any(|(alias, binding)| {
                    *alias == name && *binding == SourceTraitImport::SizedMarker
                }))
    }

    fn resolves_method_sized_bound(
        &self,
        mut scope: SizedMarkerScope<'_>,
        parameters: &[Option<&str>],
        bound: TypeRef<'source>,
        unqualified: bool,
    ) -> bool {
        scope.relative_core &= !parameters.contains(&Some("core"));
        (!unqualified || !parameters.contains(&Some(bound.text)))
            && self.resolves_sized_reference(scope, bound.text, unqualified)
    }

    pub fn get_by_id(&self, id: TraitId) -> Option<SourceTraitDeclaration<'source>> {
        self.declarations()
            .get(id.get() as usize)
            .copied()
            .flatten()
    }

    pub fn associated_types(&self) -> &[Option<SourceTraitAssociatedType<'source>>] {
        &self.associated_types[..self.associated_type_count]
    }

    pub fn get_associated_type(
        &self,
        trait_id: TraitId,
        name: &str,
    ) -> Option<SourceTraitAssociatedType<'source>> {
        self.associated_types()
            .iter()
            .flatten()
            .copied()
            .find(|associated| associated.trait_id == trait_id && associated.name == name)
    }

    pub fn get_associated_type_by_id(
        &self,
        id: TraitAssociatedTypeId,
    ) -> Option<SourceTraitAssociatedType<'source>> {
        self.associated_types()
            .get(id.get() as usize)
            .copied()
            .flatten()
    }

    fn implied_object_associated_types(
        &self,
        ancestry: u64,
        associated: SourceTraitAssociatedType<'source>,
    ) -> impl Iterator<
        Item = (
            &SourceTraitDeclaration<'source>,
            &FunctionWherePredicate<'source>,
        ),
    > {
        self.declarations()
            .iter()
            .flatten()
            .filter(move |declaration| ancestry & (1u64 << declaration.id.get()) != 0)
            .flat_map(move |declaration| {
                declaration
                    .where_predicates()
                    .iter()
                    .flatten()
                    .filter_map(move |predicate| {
                        let FunctionWherePredicate::ProjectionEquality {
                            self_type,
                            trait_name,
                            associated_type,
                            ..
                        } = predicate
                        else {
                            return None;
                        };
                        (is_source_self_type(self_type.text)
                            && *associated_type == associated.name
                            && self
                                .get(trait_name)
                                .is_some_and(|owner| owner.id == associated.trait_id))
                        .then_some((declaration, predicate))
                    })
            })
    }

    fn object_trait_mask(
        &self,
        principal: TraitId,
        span: Span,
        context: TraitObjectContext,
    ) -> Result<u64, SourceTraitImplementationError> {
        let error = |kind| SourceTraitImplementationError { kind, span };
        let mut pending = 1u64 << principal.get();
        let mut implied = 0u64;
        while pending != 0 {
            let id = TraitId::new(pending.trailing_zeros());
            let bit = 1u64 << id.get();
            pending &= !bit;
            if implied & bit != 0 {
                continue;
            }
            let declaration = self.get_by_id(id).ok_or_else(|| {
                error(SourceTraitImplementationErrorKind::UnknownTraitObjectPrincipal)
            })?;
            if declaration.self_requires_sized && matches!(context, TraitObjectContext::Use) {
                return Err(error(
                    SourceTraitImplementationErrorKind::TraitObjectRequiresSized,
                ));
            }
            if declaration.has_non_dispatchable_method && matches!(context, TraitObjectContext::Use)
            {
                return Err(error(
                    SourceTraitImplementationErrorKind::TraitObjectIncompatibleMethod,
                ));
            }
            if declaration.has_associated_constants && matches!(context, TraitObjectContext::Use) {
                return Err(error(
                    SourceTraitImplementationErrorKind::TraitObjectIncompatibleAssociatedConstant,
                ));
            }
            implied |= bit;
            for supertrait in declaration.supertraits().iter().flatten() {
                if supertrait
                    .arguments()
                    .contains(&Some(SourceTraitSupertraitArgument::SelfType))
                {
                    return Err(error(
                        SourceTraitImplementationErrorKind::TraitObjectSelfArgument,
                    ));
                }
                pending |= 1u64 << supertrait.trait_id.get();
            }
            for predicate in declaration.where_predicates().iter().flatten() {
                let receiver = predicate.self_type();
                if !is_source_self_type(receiver.text) {
                    if matches!(context, TraitObjectContext::Use)
                        && predicate
                            .trait_arguments()
                            .iter()
                            .flatten()
                            .any(|argument| is_source_self_type(argument.text))
                    {
                        return Err(error(
                            SourceTraitImplementationErrorKind::TraitObjectSelfInOtherBound,
                        ));
                    }
                    continue;
                }
                let required = self.get(predicate.trait_name()).ok_or_else(|| {
                    error(SourceTraitImplementationErrorKind::UnknownTraitObjectPrincipal)
                })?;
                if (0..required.generic_parameter_count).any(|index| {
                    source_effective_trait_argument(
                        receiver,
                        predicate.trait_arguments(),
                        &required,
                        index,
                    )
                    .is_some_and(|argument| is_source_self_type(argument.source.text))
                }) {
                    return Err(error(
                        SourceTraitImplementationErrorKind::TraitObjectSelfArgument,
                    ));
                }
                pending |= 1u64 << required.id.get();
            }
        }
        Ok(implied)
    }

    fn apply_implied_sized_requirements(&mut self) {
        let mut sized_traits = self
            .declarations()
            .iter()
            .flatten()
            .filter(|declaration| declaration.self_requires_sized)
            .fold(0u64, |mask, declaration| {
                mask | (1u64 << declaration.id.get())
            });
        if sized_traits == 0 {
            return;
        }
        for _ in 0..self.count {
            let before = sized_traits;
            for declaration in self.declarations().iter().flatten() {
                let bit = 1u64 << declaration.id.get();
                if sized_traits & bit != 0 {
                    continue;
                }
                let inherits_sized = declaration
                    .supertraits()
                    .iter()
                    .flatten()
                    .any(|parent| sized_traits & (1u64 << parent.trait_id.get()) != 0)
                    || declaration
                        .where_predicates()
                        .iter()
                        .flatten()
                        .any(|predicate| {
                            is_source_self_type(predicate.self_type().text)
                                && self.get(predicate.trait_name()).is_some_and(|required| {
                                    sized_traits & (1u64 << required.id.get()) != 0
                                })
                        });
                if inherits_sized {
                    sized_traits |= bit;
                }
            }
            if sized_traits == before {
                break;
            }
        }
        for index in 0..self.count {
            let declaration = self.declarations[index].unwrap();
            let mut relaxed_sized = declaration.relaxed_sized_parameters;
            for predicate in declaration.where_predicates().iter().flatten() {
                if self
                    .get(predicate.trait_name())
                    .is_some_and(|required| sized_traits & (1u64 << required.id.get()) != 0)
                {
                    let subject = source_parameter_name(predicate.self_type().text);
                    if let Some(parameter) = declaration
                        .generic_parameters()
                        .iter()
                        .position(|parameter| *parameter == Some(subject))
                    {
                        relaxed_sized &= !(1u8 << parameter);
                    }
                }
            }
            let declaration = self.declarations[index].as_mut().unwrap();
            declaration.self_requires_sized = sized_traits & (1u64 << index) != 0;
            declaration.relaxed_sized_parameters = relaxed_sized;
        }
    }

    fn visit_supertraits(
        &self,
        index: usize,
        states: &mut [u8; MAX_SOURCE_TRAIT_DECLARATIONS],
    ) -> Result<(), SourceTraitDeclarationError> {
        match states[index] {
            1 => return Err(SourceTraitDeclarationError::CyclicSupertrait),
            2 => return Ok(()),
            _ => {}
        }
        states[index] = 1;
        let declaration = self.declarations[index].unwrap();
        for supertrait in declaration.supertraits().iter().flatten() {
            self.visit_supertraits(supertrait.trait_id.get() as usize, states)?;
        }
        for predicate in declaration.where_predicates().iter().flatten() {
            if let FunctionWherePredicate::Implemented {
                self_type,
                trait_name,
                ..
            } = predicate
                && is_source_self_type(self_type.text)
            {
                let required = self
                    .get(trait_name)
                    .ok_or(SourceTraitDeclarationError::UnknownRequirementTrait)?;
                self.visit_supertraits(required.id.get() as usize, states)?;
            }
        }
        states[index] = 2;
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum TraitObjectContext {
    Alias,
    Use,
}

type TupleTraitFields = [Option<TraitTypeId>; crate::expression::MAX_TUPLE_ELEMENTS];

const MAX_SCALAR_FUNCTION_POINTER_PARAMETERS: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SourceTraitTypeShape {
    Tuple(TupleTraitFields),
    ScalarFunctionPointer {
        signature: ScalarFunctionPointerSignature<FunctionPointerOperandType>,
        parameters: [Option<FunctionPointerOperand<FunctionPointerOperandType>>;
            MAX_SCALAR_FUNCTION_POINTER_PARAMETERS],
    },
    Array {
        element: TraitTypeId,
        length: u64,
    },
    Slice {
        element: TraitTypeId,
    },
    StaticReference {
        pointee: TraitTypeId,
        mutable: bool,
    },
    RawPointer {
        pointee: TraitTypeId,
        mutable: bool,
    },
    TraitObject {
        principal: TraitId,
        arguments: [Option<TraitTypeId>; MAX_TRAIT_GOAL_ARGUMENTS],
        bindings: [Option<(TraitAssociatedTypeId, TraitTypeId)>; MAX_TRAIT_ASSOCIATED_TYPES],
        // Multiple instantiated owners can bind the same associated declaration.
        // Their values are fixed by the principal and its arguments.
        bindings_by_owner: u64,
    },
}

fn source_imported_trait_id(
    imports: &[Option<(&str, SourceTraitImport)>],
    name: &str,
) -> Option<TraitId> {
    imports
        .iter()
        .flatten()
        .find_map(|(alias, binding)| match binding {
            SourceTraitImport::Declaration(id) if *alias == name => Some(*id),
            _ => None,
        })
}

fn source_scalar_function_pointer_shape<'source>(
    name: &'source str,
    resolve_operand: impl Fn(&'source str) -> Option<FunctionPointerOperandType>,
) -> Option<SourceTraitTypeShape> {
    let mut parameters = [None; MAX_SCALAR_FUNCTION_POINTER_PARAMETERS];
    let mut slots = parameters.iter_mut();
    let signature = crate::parser::scalar_function_pointer_signature(
        crate::parser::ungrouped_type(name),
        resolve_operand,
        |parameter| {
            *slots.next()? = Some(parameter);
            Some(())
        },
    )?;
    Some(SourceTraitTypeShape::ScalarFunctionPointer {
        signature,
        parameters,
    })
}

fn source_raw_pointer_type(name: &str) -> Option<crate::parser::RawPointerType<'_>> {
    let text = crate::parser::ungrouped_type(name);
    crate::parser::raw_pointer_type(text).or_else(|| {
        let (pointer, _) = crate::parser::raw_pointer_parts(text)?;
        (trait_object_type(pointer.pointee).is_some()
            && !trait_object_pointee_has_ambiguous_bounds(pointer.pointee))
        .then_some(pointer)
    })
}

fn source_static_reference_type(name: &str) -> Option<crate::parser::ReferenceType<'_>> {
    crate::parser::reference_type(crate::parser::ungrouped_type(name)).filter(|reference| {
        reference.has_static_lifetime
            && !trait_object_pointee_has_ambiguous_bounds(reference.pointee)
    })
}

fn source_array_type_parts(name: &str) -> Option<(&str, &str)> {
    TypeRef {
        text: name,
        span: Span {
            start: 0,
            end: name.len(),
        },
    }
    .array_type_parts()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceTraitType<'source> {
    pub id: TraitTypeId,
    pub name: &'source str,
    pub span: Span,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceTraitImplementationErrorKind {
    UnknownTrait,
    UnsupportedSelfType,
    TraitUsedAsConcreteType,
    UnknownTraitObjectPrincipal,
    TypeParameterTraitObjectPrincipal,
    TraitObjectRequiresSized,
    TraitObjectIncompatibleMethod,
    TraitObjectIncompatibleAssociatedConstant,
    UnsupportedAssociatedConstantType,
    InvalidAssociatedConstantInitializer,
    AssociatedConstantTypeMismatch,
    UnknownAssociatedConstant,
    MissingAssociatedConstant,
    UnsatisfiedMethodProjectionTraitBound,
    MissingRequiredTraitMethod,
    UnknownTraitMethod,
    UnsupportedTraitMethodImplementationSignature,
    UnsupportedMethodReferenceResultLifetime,
    UnsupportedMethodImplementationBound,
    UnsizedTraitMethodReceiver,
    UnsizedByValueMethodReceiver,
    UnsupportedTraitMethodParameter,
    TraitMethodTypeParameterCountMismatch,
    TraitMethodSignatureMismatch,
    NoopDefaultMethodRequiresUnitResult,
    IntegerDefaultMethodRequiresIntegerResult,
    InvalidIntegerDefaultMethodLiteral,
    InvalidTraitMethodScalarLiteral,
    TraitMethodScalarLiteralResultMismatch,
    UnsupportedTraitMethodNotInput,
    UnsupportedTraitMethodNegateInput,
    UnsupportedTraitMethodComparisonInputs,
    TraitMethodComparisonRequiresBooleanResult,
    TraitMethodArithmeticRequiresMatchingNumericTypes,
    ZeroMethodArithmeticDivisor,
    TraitMethodLogicalRequiresBooleanOperands,
    TraitMethodLogicalRequiresBooleanResult,
    TraitMethodParameterResultMismatch,
    NonBooleanMethodCondition,
    MissingMethodConditionalElse,
    UnsupportedMethodLocalType,
    MethodLocalInitializerTypeMismatch,
    MethodLocalResultTypeMismatch,
    UnsizedTraitMethodParameter,
    WrongTraitObjectArgumentCount,
    MissingSelfDependentTraitObjectArgument,
    OpenTraitObjectArgument,
    TraitObjectSelfArgument,
    CyclicTraitObjectArgument,
    TraitObjectSelfInOtherBound,
    MissingTraitObjectAssociatedBindings,
    UnknownTraitObjectAssociatedBinding,
    AmbiguousTraitObjectAssociatedBinding,
    ConflictingImplicitTraitObjectAssociatedBinding,
    DuplicateTraitObjectAssociatedBinding,
    RedundantTraitObjectImplementation,
    UnsizedTupleField,
    UnsizedSliceElement,
    UnsizedAssociatedType,
    UnsizedAssociatedReceiver,
    UnsupportedAssociatedReceiverBound,
    StricterAssociatedReceiverBound,
    UnsizedTraitArgument,
    UnsizedTraitReceiver,
    UnsatisfiedSizedBound,
    ShadowedSizedRelaxation,
    TooManyTypes,
    MissingSupertraitImplementation,
    AmbiguousSupertraitImplementation,
    UnknownAssociatedType,
    DuplicateAssociatedTypeValue,
    MissingAssociatedTypeValue,
    WrongTraitArgumentCount,
    DuplicateGenericParameter,
    UnconstrainedGenericParameter,
    UnknownPremiseTrait,
    DuplicatePremise,
    UnsupportedAssociatedTypeProjection,
    UnresolvedAssociatedTypeProjection,
    AmbiguousAssociatedTypeProjection,
    ConcreteWherePredicate(SourceTraitObligationErrorKind),
    ConcreteDeclarationWherePredicate(SourceTraitObligationErrorKind),
    UnsatisfiedDeclarationRequirements,
    UnsatisfiedInheritedDeclarationRequirement,
    Goal(TraitGoalError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceTraitObligationErrorKind {
    UnknownTrait,
    UnknownType,
    DuplicatePredicate,
    UnknownAssociatedType,
    ProjectionMismatch,
    UnsatisfiedSizedBound,
    Unsatisfied,
    Ambiguous,
    Goal(TraitGoalError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceTraitObligationError {
    pub kind: SourceTraitObligationErrorKind,
    pub span: Span,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceTraitImplementationError {
    pub kind: SourceTraitImplementationErrorKind,
    pub span: Span,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LoweredSourceTraitRequirement {
    Implemented(ImplementedTraitGoal),
    Projection(InferredTraitProjectionEquality),
    Unsatisfied,
}

impl LoweredSourceTraitRequirement {
    fn is_proven(
        self,
        environment: TraitProjectionEnvironment<'_>,
    ) -> Result<bool, TraitGoalError> {
        Ok(
            self.prove(environment, None, &mut [None; MAX_TRAIT_PROOF_DEPTH], 0)?
                == TraitProofSolution::Proven,
        )
    }

    fn prove(
        self,
        environment: TraitProjectionEnvironment<'_>,
        coinductive_traits: Option<&CoinductiveTraitDatabase>,
        stack: &mut [Option<ImplementedTraitGoal>; MAX_TRAIT_PROOF_DEPTH],
        depth: usize,
    ) -> Result<TraitProofSolution, TraitGoalError> {
        match self {
            Self::Unsatisfied => Ok(TraitProofSolution::NoSolution),
            Self::Implemented(goal) => solve_rigid_trait_goal_with_generics_inner(
                environment.exact_implementations,
                environment.generic_implementations,
                environment.clauses,
                Some(environment),
                coinductive_traits,
                goal,
                stack,
                depth,
            ),
            Self::Projection(projection) => {
                match environment.normalize_rigid_inner(
                    ConcreteTraitProjectionGoal {
                        goal: projection.goal,
                        associated_type_id: projection.associated_type_id,
                    },
                    &mut [None; MAX_TRAIT_PROJECTION_DEPTH],
                    0,
                    stack,
                    depth,
                )? {
                    InferredProjectionValueSolution::Unique(value)
                        if value == projection.expected =>
                    {
                        Ok(TraitProofSolution::Proven)
                    }
                    InferredProjectionValueSolution::Unique(_)
                    | InferredProjectionValueSolution::NoSolution => {
                        Ok(TraitProofSolution::NoSolution)
                    }
                    InferredProjectionValueSolution::Ambiguous => Ok(TraitProofSolution::Ambiguous),
                    InferredProjectionValueSolution::Cycle => Ok(TraitProofSolution::Cycle),
                    InferredProjectionValueSolution::Overflow => Ok(TraitProofSolution::Overflow),
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
enum SourcePredicateContext<'source, 'scope> {
    Function,
    Declaration(&'scope crate::TraitDeclaration<'source>),
    Implementation(&'scope crate::TraitImplementation<'source>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceTraitImplementationTable<'source> {
    type_names: [Option<(&'source str, &'source str)>; MAX_SOURCE_TRAIT_TYPES],
    trait_names: [Option<&'source str>; MAX_SOURCE_TRAIT_DECLARATIONS],
    object_trait_ancestry: [u64; MAX_SOURCE_TRAIT_DECLARATIONS],
    object_associated_names:
        [Option<(TraitId, &'source str, TraitAssociatedTypeId)>; MAX_SOURCE_ASSOCIATED_TYPES],
    object_argument_defaults:
        [[Option<BoundTraitGoalType>; MAX_TRAIT_GOAL_ARGUMENTS]; MAX_SOURCE_TRAIT_DECLARATIONS],
    trait_imports: [Option<(&'source str, SourceTraitImport)>; MAX_SOURCE_TRAIT_IMPORTS],
    external_core_visible: bool,
    types: [Option<SourceTraitType<'source>>; MAX_SOURCE_TRAIT_TYPES],
    type_shapes: [Option<SourceTraitTypeShape>; MAX_SOURCE_TRAIT_TYPES],
    implicit_object_binding_masks: [u8; MAX_SOURCE_TRAIT_TYPES],
    module_array_lengths: [Option<(&'source str, u64)>; MAX_SOURCE_TRAIT_TYPES],
    type_count: usize,
    pointer_bits: u8,
    implementations: TraitImplementationDatabase,
    associated_types: TraitAssociatedTypeDatabase,
    generic_implementations: GenericTraitImplementationDatabase,
    generic_associated_types: GenericTraitAssociatedTypeDatabase,
}

impl<'source> SourceTraitImplementationTable<'source> {
    pub fn from_module<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
        module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
        traits: &SourceTraitDeclarationTable<'source>,
    ) -> Result<Self, SourceTraitImplementationError> {
        Self::from_module_for_target(module, traits, crate::TargetLayout::X86_64, &|_| None)
    }

    pub(crate) fn from_module_for_target<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
        module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
        traits: &SourceTraitDeclarationTable<'source>,
        target: crate::TargetLayout,
        resolve_module_length: &dyn Fn(&str) -> Option<u128>,
    ) -> Result<Self, SourceTraitImplementationError> {
        let mut trait_names = [None; MAX_SOURCE_TRAIT_DECLARATIONS];
        for declaration in traits.declarations().iter().flatten() {
            trait_names[declaration.id.get() as usize] = Some(declaration.name);
        }
        let mut table = Self {
            type_names: [None; MAX_SOURCE_TRAIT_TYPES],
            trait_names,
            object_trait_ancestry: [0; MAX_SOURCE_TRAIT_DECLARATIONS],
            object_associated_names: traits.associated_types.map(|associated| {
                associated.map(|associated| (associated.trait_id, associated.name, associated.id))
            }),
            object_argument_defaults: [[None; MAX_TRAIT_GOAL_ARGUMENTS];
                MAX_SOURCE_TRAIT_DECLARATIONS],
            trait_imports: traits.imports,
            external_core_visible: module.resolves_external_core(),
            types: [None; MAX_SOURCE_TRAIT_TYPES],
            type_shapes: [None; MAX_SOURCE_TRAIT_TYPES],
            implicit_object_binding_masks: [0; MAX_SOURCE_TRAIT_TYPES],
            module_array_lengths: [None; MAX_SOURCE_TRAIT_TYPES],
            type_count: 0,
            pointer_bits: target.pointer_bits(),
            implementations: TraitImplementationDatabase::EMPTY,
            associated_types: TraitAssociatedTypeDatabase::EMPTY,
            generic_implementations: GenericTraitImplementationDatabase::EMPTY,
            generic_associated_types: GenericTraitAssociatedTypeDatabase::EMPTY,
        };
        let mut slots = table.type_names.iter_mut();
        use crate::parser::ModuleMember;

        for (item_index, member) in module.members() {
            let declaration = crate::parser::TypeBinding::Declaration(item_index);
            let (name, name_span, binding, target_span) = match member {
                ModuleMember::Item(Item::Struct(structure)) => (
                    structure.name,
                    structure.name_span,
                    declaration,
                    structure.name_span,
                ),
                ModuleMember::Item(Item::Enum(enumeration)) => (
                    enumeration.name,
                    enumeration.name_span,
                    declaration,
                    enumeration.name_span,
                ),
                ModuleMember::Item(Item::TypeAlias(alias)) => {
                    (alias.name, alias.name_span, declaration, alias.target.span)
                }
                ModuleMember::Import(alias) if alias.binds_name() => {
                    let Some(binding) = module.import_targets(item_index).type_binding else {
                        continue;
                    };
                    (alias.name, alias.name_span, binding, alias.target_span)
                }
                _ => continue,
            };
            let target = match binding {
                #[cfg(test)]
                crate::parser::TypeBinding::ExternalArrayAlias(_) => continue,
                crate::parser::TypeBinding::Primitive(primitive) => primitive,
                crate::parser::TypeBinding::SizedMarker
                | crate::parser::TypeBinding::ExternalUnitEnum(_)
                | crate::parser::TypeBinding::ExternalRecord(_)
                | crate::parser::TypeBinding::EnumVariant { .. } => continue,
                crate::parser::TypeBinding::Declaration(index) => match &module.items()[index] {
                    Some(Item::Struct(structure)) => structure.name,
                    Some(Item::Enum(enumeration)) => enumeration.name,
                    Some(Item::TypeAlias(alias)) => {
                        if module.external_unit_enum_variants(alias.target.text).is_some()
                            || module.external_record_declaration(alias.target.text).is_some()
                        {
                            continue;
                        }
                        if let Some(target) = module.trait_object_alias_target(alias.target.text) {
                            target
                        } else {
                            let resolved = crate::semantics::resolve_module_type_name(
                                module, alias.target.text,
                            ).map_err(|_| SourceTraitImplementationError {
                                kind: SourceTraitImplementationErrorKind::UnsupportedSelfType,
                                span: target_span,
                            })?;
                            // A foreign declaration's bare name is not a local type identity.
                            if matches!(
                                resolved,
                                crate::semantics::ResolvedSourceType::ExternalNominalEnum(_)
                                    | crate::semantics::ResolvedSourceType::ExternalRecord(_)
                            ) {
                                continue;
                            }
                            resolved.name()
                        }
                    }
                    _ => continue,
                },
            };
            let slot = slots.next().ok_or(SourceTraitImplementationError {
                kind: SourceTraitImplementationErrorKind::TooManyTypes,
                span: name_span,
            })?;
            *slot = Some((name, target));
        }
        let intern_type = |table: &mut Self, ty| {
            table.intern_type_at_depth(
                ty,
                traits,
                resolve_module_length,
                &[],
                TraitObjectContext::Use,
                0,
            )
        };
        for item in module.items().iter().flatten() {
            match item {
                Item::TypeAlias(alias) => {
                    if let Some(target) = module.trait_object_alias_target(alias.target.text) {
                        table.intern_type_at_depth(
                            TypeRef {
                                text: target,
                                span: alias.target.span,
                            },
                            traits,
                            resolve_module_length,
                            &[],
                            TraitObjectContext::Alias,
                            0,
                        )?;
                    }
                }
                Item::TraitImplementation(implementation) => {
                    let intern_type = |table: &mut Self, ty| {
                        table.intern_type_at_depth(
                            ty,
                            traits,
                            resolve_module_length,
                            implementation.generic_parameters(),
                            TraitObjectContext::Use,
                            0,
                        )
                    };
                    if !implementation
                        .generic_parameters()
                        .contains(&Some(source_parameter_name(implementation.self_type.text)))
                    {
                        intern_type(&mut table, implementation.self_type)?;
                    }
                    for argument in implementation.trait_arguments().iter().flatten() {
                        let argument = implementation_context_type(*argument, implementation);
                        if !implementation
                            .generic_parameters()
                            .contains(&Some(source_parameter_name(argument.text)))
                        {
                            intern_type(&mut table, argument)?;
                        }
                    }
                    if implementation.generic_parameter_count() == 0 {
                        for constant in implementation.associated_constants().iter().flatten() {
                            if let Some(SourceMethodProjection::Qualified(projection)) =
                                source_method_projection(constant.ty)
                            {
                                for argument in projection.trait_arguments().iter().flatten() {
                                    let argument =
                                        implementation_context_type(*argument, implementation);
                                    intern_type(&mut table, argument)?;
                                }
                            }
                        }
                        for method in implementation.methods().iter().flatten() {
                            for ty in method.parameter_types().iter().flatten().copied() {
                                if reference_type_parts(ty.text).is_none() {
                                    continue;
                                }
                                let referent = ty.referent_or_self();
                                if object_argument_uses_parameter(
                                    referent.text,
                                    method.generic_parameters(),
                                ) {
                                    continue;
                                }
                                let name = table
                                    .canonical_type_name(referent.text)
                                    .unwrap_or(referent.text);
                                if source_array_type_parts(name).is_some()
                                    || crate::parser::slice_type(name).is_some()
                                {
                                    intern_type(&mut table, referent)?;
                                }
                            }
                        }
                    }
                    for associated in implementation.associated_types().iter().flatten() {
                        let value = implementation_context_type(associated.value, implementation);
                        if source_associated_type_path(value, implementation).is_some() {
                            continue;
                        }
                        let projection = value.parse_trait_projection().map_err(|_| {
                            SourceTraitImplementationError {
                                kind: SourceTraitImplementationErrorKind::UnsupportedAssociatedTypeProjection,
                                span: associated.value.span,
                            }
                        })?;
                        if let Some(projection) = projection {
                            let receiver =
                                implementation_context_type(projection.self_type, implementation);
                            if !implementation
                                .generic_parameters()
                                .contains(&Some(source_parameter_name(receiver.text)))
                            {
                                intern_type(&mut table, receiver)?;
                            }
                            for argument in projection.trait_arguments().iter().flatten() {
                                let argument =
                                    implementation_context_type(*argument, implementation);
                                if !implementation
                                    .generic_parameters()
                                    .contains(&Some(source_parameter_name(argument.text)))
                                {
                                    intern_type(&mut table, argument)?;
                                }
                            }
                        } else if !implementation
                            .generic_parameters()
                            .contains(&Some(source_parameter_name(value.text)))
                        {
                            intern_type(&mut table, value)?;
                        }
                    }
                    let mut intern_predicate_type =
                        |source| -> Result<(), SourceTraitImplementationError> {
                            let source = implementation_context_type(source, implementation);
                            if !implementation
                                .generic_parameters()
                                .contains(&Some(source_parameter_name(source.text)))
                            {
                                intern_type(&mut table, source)?;
                            }
                            Ok(())
                        };
                    for predicate in implementation.where_predicates().iter().flatten() {
                        intern_predicate_type(predicate.self_type())?;
                        for argument in predicate.trait_arguments().iter().flatten() {
                            intern_predicate_type(*argument)?;
                        }
                        if let crate::TraitImplementationWherePredicate::ProjectionEquality {
                            expected_type,
                            ..
                        } = predicate
                        {
                            intern_predicate_type(*expected_type)?;
                        }
                    }
                }
                Item::Function(function) => {
                    for predicate in function.where_predicates().iter().flatten() {
                        match predicate {
                            FunctionWherePredicate::Implemented { self_type, .. } => {
                                intern_type(&mut table, *self_type)?;
                            }
                            FunctionWherePredicate::ProjectionEquality {
                                self_type,
                                expected_type,
                                ..
                            } => {
                                intern_type(&mut table, *self_type)?;
                                intern_type(&mut table, *expected_type)?;
                            }
                        }
                        let arguments = match predicate {
                            FunctionWherePredicate::Implemented {
                                trait_arguments, ..
                            }
                            | FunctionWherePredicate::ProjectionEquality {
                                trait_arguments, ..
                            } => trait_arguments,
                        };
                        for argument in arguments.iter().flatten() {
                            intern_type(&mut table, *argument)?;
                        }
                    }
                }
                Item::Trait(declaration) => {
                    let sized_scope = traits.sized_marker_scope(declaration.generic_parameters());
                    if let Some(span) =
                        sized_scope.unresolved_span(declaration.relaxed_sized.marker_scopes)
                    {
                        return Err(SourceTraitImplementationError {
                            kind: SourceTraitImplementationErrorKind::ShadowedSizedRelaxation,
                            span,
                        });
                    }
                    let intern_declaration_type = |table: &mut Self, ty| {
                        table.intern_type_at_depth(
                            ty,
                            traits,
                            resolve_module_length,
                            declaration.generic_parameters(),
                            TraitObjectContext::Use,
                            0,
                        )
                    };
                    let declared_trait = traits.get(declaration.name).unwrap();
                    let relaxed_sized = declared_trait.relaxed_sized_parameters;
                    let mut intern_method_type =
                        |ty: TypeRef<'source>| -> Result<(), SourceTraitImplementationError> {
                            if !is_source_self_type(ty.text)
                                && !declaration
                                    .generic_parameters()
                                    .contains(&Some(source_parameter_name(ty.text)))
                            {
                                intern_declaration_type(&mut table, ty)?;
                            }
                            Ok(())
                        };
                    for method in declaration.methods().iter().flatten() {
                        for ty in method.non_receiver_types() {
                            match source_method_projection(ty.referent_or_self()) {
                                Some(SourceMethodProjection::Qualified(projection)) => {
                                    for argument in projection.trait_arguments().iter().flatten() {
                                        if !method.generic_parameters().is_empty()
                                            && !is_source_self_type(argument.text)
                                            && object_argument_uses_parameter(
                                                argument.text,
                                                method.generic_parameters(),
                                            )
                                        {
                                            return Err(SourceTraitImplementationError {
                                                kind: SourceTraitImplementationErrorKind::UnsatisfiedMethodProjectionTraitBound,
                                                span: projection.trait_name_span,
                                            });
                                        }
                                        intern_method_type(*argument)?;
                                    }
                                }
                                Some(SourceMethodProjection::Shorthand(_)) => {}
                                None => {
                                    let ty = ty.referent_or_self();
                                    if !method
                                        .generic_parameters()
                                        .contains(&Some(source_parameter_name(ty.text)))
                                    {
                                        intern_method_type(ty)?;
                                    }
                                }
                            }
                        }
                    }
                    for constant in declaration.associated_constants().iter().flatten() {
                        if let Some(SourceMethodProjection::Qualified(projection)) =
                            source_method_projection(constant.ty)
                        {
                            for argument in projection.trait_arguments().iter().flatten() {
                                intern_method_type(*argument)?;
                            }
                        }
                    }
                    let lower_declaration_argument =
                        |table: &mut Self, source: TypeRef<'source>| {
                            if is_source_self_type(source.text) {
                                return Ok(None);
                            }
                            let name = source_parameter_name(source.text);
                            if let Some(index) = declaration
                                .generic_parameters()
                                .iter()
                                .position(|parameter| *parameter == Some(name))
                            {
                                return Ok(Some(BoundTraitGoalType::Parameter(
                                    TraitGenericParameterId::new(index as u8),
                                )));
                            }
                            intern_declaration_type(table, source)
                                .map(|id| Some(BoundTraitGoalType::Concrete(id)))
                        };
                    for predicate in declaration
                        .where_predicates()
                        .iter()
                        .flatten()
                        .filter(|predicate| is_builtin_sized_bound(traits, predicate, sized_scope))
                    {
                        let subject = predicate.self_type();
                        if let Some(value @ BoundTraitGoalType::Concrete(_)) =
                            lower_declaration_argument(&mut table, subject)?
                        {
                            table.check_sized_type(
                                value,
                                subject.span,
                                SourceTraitImplementationErrorKind::UnsatisfiedSizedBound,
                                relaxed_sized,
                            )?;
                        }
                    }
                    let check_declaration_arguments =
                        |table: &mut Self,
                         required_trait: &SourceTraitDeclaration<'source>,
                         receiver: TypeRef<'source>,
                         arguments: &[Option<TypeRef<'source>>]| {
                            for index in 0..required_trait.generic_parameter_count {
                                let argument = source_effective_trait_argument(
                                    receiver,
                                    arguments,
                                    required_trait,
                                    index,
                                )
                                .ok_or(SourceTraitImplementationError {
                                    kind: SourceTraitImplementationErrorKind::WrongTraitArgumentCount,
                                    span: receiver.span,
                                })?;
                                let value = if argument.concrete_default {
                                    Some(BoundTraitGoalType::Concrete(intern_type(
                                        table,
                                        argument.source,
                                    )?))
                                } else {
                                    lower_declaration_argument(table, argument.source)?
                                };
                                if let Some(value) = value {
                                    table.check_trait_type_argument(
                                        required_trait,
                                        index,
                                        value,
                                        argument.source.span,
                                        relaxed_sized,
                                    )?;
                                } else if required_trait.parameter_requires_sized(index)
                                    && !declared_trait.self_requires_sized
                                {
                                    return Err(SourceTraitImplementationError {
                                        kind: SourceTraitImplementationErrorKind::UnsizedTraitArgument,
                                        span: argument.source.span,
                                    });
                                }
                            }
                            Ok(())
                        };
                    for (index, default) in
                        declaration.generic_parameter_defaults().iter().enumerate()
                    {
                        if let Some(default) = default
                            && let Some(BoundTraitGoalType::Concrete(id)) =
                                lower_declaration_argument(&mut table, *default)?
                        {
                            table.check_trait_type_argument(
                                &declared_trait,
                                index,
                                BoundTraitGoalType::Concrete(id),
                                default.span,
                                relaxed_sized,
                            )?;
                        }
                    }
                    for supertrait in declaration.supertraits().iter().flatten() {
                        if is_builtin_sized_supertrait(traits, supertrait, sized_scope) {
                            continue;
                        }
                        let required_trait = traits.get(supertrait.name).unwrap();
                        check_declaration_arguments(
                            &mut table,
                            &required_trait,
                            TypeRef {
                                text: "Self",
                                span: supertrait.span,
                            },
                            supertrait.arguments(),
                        )?;
                    }
                    for predicate in declared_trait.where_predicates().iter().flatten() {
                        if !is_source_self_type(predicate.self_type().text)
                            && !declaration
                                .generic_parameters()
                                .contains(&Some(source_parameter_name(predicate.self_type().text)))
                        {
                            intern_declaration_type(&mut table, predicate.self_type())?;
                        }
                        let required_trait = traits.get(predicate.trait_name()).unwrap();
                        check_declaration_arguments(
                            &mut table,
                            &required_trait,
                            predicate.self_type(),
                            predicate.trait_arguments(),
                        )?;
                        if let crate::TraitImplementationWherePredicate::ProjectionEquality {
                            expected_type,
                            ..
                        } = predicate
                        {
                            if !is_source_self_type(expected_type.text)
                                && !declaration
                                    .generic_parameters()
                                    .contains(&Some(source_parameter_name(expected_type.text)))
                            {
                                intern_declaration_type(&mut table, *expected_type)?;
                            }
                        }
                    }
                    for associated in declaration.associated_types().iter().flatten() {
                        if let Some(default) = associated.default {
                            let projection = default.parse_trait_projection().map_err(|_| {
                                SourceTraitImplementationError {
                                    kind: SourceTraitImplementationErrorKind::UnsupportedAssociatedTypeProjection,
                                    span: default.span,
                                }
                            })?;
                            if let Some(projection) = projection {
                                if !is_source_self_type(projection.self_type.text)
                                    && !declaration
                                        .generic_parameters()
                                        .contains(&Some(source_parameter_name(projection.self_type.text)))
                                {
                                    intern_declaration_type(&mut table, projection.self_type)?;
                                }
                                let projected_trait = traits.get(projection.trait_name).unwrap();
                                check_declaration_arguments(
                                    &mut table,
                                    &projected_trait,
                                    projection.self_type,
                                    projection.trait_arguments(),
                                )?;
                            } else if !is_source_self_type(default.text)
                                && !declaration
                                    .generic_parameters()
                                    .contains(&Some(source_parameter_name(default.text)))
                            {
                                intern_type(&mut table, default)?;
                            }
                        }
                    }
                }
                Item::Const(_)
                | Item::Static(_)
                | Item::UseAlias(_)
                | Item::Struct(_)
                | Item::Enum(_)
                | Item::ForeignCFunction(_)
                | Item::InherentRecordImpl(_) => {}
            }
        }
        table.record_object_argument_defaults(traits, resolve_module_length)?;
        table.check_trait_associated_type_uses(module, traits)?;
        table.check_trait_declaration_items(module, traits)?;
        table.add_object_trait_proofs(traits)?;
        table.add_trait_object_requirements(traits)?;

        let mut implementation_count = 0u32;
        for item in module.items().iter().flatten() {
            let Item::TraitImplementation(implementation) = item else {
                continue;
            };
            if !source_implementation_is_exact_fact(implementation, traits) {
                continue;
            }
            let declaration =
                traits
                    .get(implementation.trait_name)
                    .ok_or(SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::UnknownTrait,
                        span: implementation.trait_name_span,
                    })?;
            if !declaration.supports_argument_count(implementation.trait_argument_count()) {
                return Err(SourceTraitImplementationError {
                    kind: SourceTraitImplementationErrorKind::WrongTraitArgumentCount,
                    span: implementation.trait_name_span,
                });
            }
            let trait_id = declaration.id;
            let self_type = table.get_type(implementation.self_type.text).unwrap().id;
            if table
                .implementations
                .object_implements_trait(self_type, declaration.id)
            {
                return Err(SourceTraitImplementationError {
                    kind: SourceTraitImplementationErrorKind::RedundantTraitObjectImplementation,
                    span: implementation.trait_name_span,
                });
            }
            table.check_trait_receiver(
                &declaration,
                BoundTraitGoalType::Concrete(self_type),
                implementation.self_type.span,
                0,
            )?;
            let mut header = TraitImplementationHeader::new(
                TraitImplementationId::new(implementation_count),
                trait_id,
                self_type,
            );
            for argument in implementation.trait_arguments().iter().flatten() {
                let argument = implementation_context_type(*argument, implementation);
                let value = table.get_type(argument.text).unwrap().id;
                table.check_trait_type_argument(
                    &declaration,
                    header.arguments().len(),
                    BoundTraitGoalType::Concrete(value),
                    argument.span,
                    0,
                )?;
                header
                    .push_argument(value)
                    .map_err(|kind| SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::Goal(kind),
                        span: argument.span,
                    })?;
            }
            for argument_index in
                implementation.trait_argument_count()..declaration.generic_parameter_count
            {
                let default = declaration.generic_parameter_defaults()[argument_index].unwrap();
                let value = if is_source_self_type(default.text) {
                    header.self_type
                } else {
                    declaration
                        .generic_parameters()
                        .iter()
                        .position(|parameter| *parameter == Some(source_parameter_name(default.text)))
                        .map(|parameter_index| header.arguments()[parameter_index].unwrap())
                        .unwrap_or_else(|| table.get_type(default.text).unwrap().id)
                };
                let span = if is_source_self_type(default.text) {
                    implementation.self_type.span
                } else {
                    default.span
                };
                table.check_trait_type_argument(
                    &declaration,
                    argument_index,
                    BoundTraitGoalType::Concrete(value),
                    span,
                    0,
                )?;
                header
                    .push_argument(value)
                    .map_err(|kind| SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::Goal(kind),
                        span,
                    })?;
            }
            table.implementations.insert(header).map_err(|kind| {
                SourceTraitImplementationError {
                    kind: SourceTraitImplementationErrorKind::Goal(kind),
                    span: implementation.trait_name_span,
                }
            })?;
            implementation_count += 1;
        }
        let unsized_types = table
            .types()
            .iter()
            .flatten()
            .filter(|ty| !table.type_is_sized(ty.id))
            .fold(0u64, |mask, ty| mask | (1u64 << ty.id.get()));
        table.implementations.unsized_source_types = unsized_types;
        table.implementations.sized_associated_receivers = traits
            .associated_types()
            .iter()
            .flatten()
            .filter(|associated| associated.receiver_requires_sized)
            .fold(0, |mask, associated| mask | (1u64 << associated.id.get()));
        let mut generic_implementation_count = 0u32;
        let mut explicit_implementation_predicates = [(0, 0); MAX_GENERIC_TRAIT_IMPLEMENTATIONS];
        for item in module.items().iter().flatten() {
            let Item::TraitImplementation(implementation) = item else {
                continue;
            };
            if source_implementation_is_exact_fact(implementation, traits) {
                continue;
            }
            let sized_scope = traits.sized_marker_scope(implementation.generic_parameters());
            if let Some(span) =
                sized_scope.unresolved_span(implementation.relaxed_sized.marker_scopes)
            {
                return Err(SourceTraitImplementationError {
                    kind: SourceTraitImplementationErrorKind::ShadowedSizedRelaxation,
                    span,
                });
            }
            for (index, parameter) in implementation
                .generic_parameters()
                .iter()
                .flatten()
                .enumerate()
            {
                if implementation.generic_parameters()[..index].contains(&Some(*parameter)) {
                    return Err(SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::DuplicateGenericParameter,
                        span: implementation.trait_name_span,
                    });
                }
            }
            let declaration =
                traits
                    .get(implementation.trait_name)
                    .ok_or(SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::UnknownTrait,
                        span: implementation.trait_name_span,
                    })?;
            if !declaration.supports_argument_count(implementation.trait_argument_count()) {
                return Err(SourceTraitImplementationError {
                    kind: SourceTraitImplementationErrorKind::WrongTraitArgumentCount,
                    span: implementation.trait_name_span,
                });
            }
            let mut relaxed_sized = implementation.relaxed_sized.parameters;
            for predicate in implementation.where_predicates().iter().flatten() {
                let requires_sized = is_builtin_sized_bound(traits, predicate, sized_scope)
                    || traits
                        .get(predicate.trait_name())
                        .is_some_and(|required| required.self_requires_sized);
                if !requires_sized {
                    continue;
                }
                let subject = implementation_context_type(predicate.self_type(), implementation);
                let value = source_bound_type(subject, implementation, &table)?;
                if let BoundTraitGoalType::Parameter(parameter) = value {
                    relaxed_sized &= !(1u8 << parameter.get());
                } else {
                    table.check_sized_type(
                        value,
                        predicate.self_type().span,
                        SourceTraitImplementationErrorKind::UnsatisfiedSizedBound,
                        relaxed_sized,
                    )?;
                }
            }
            let self_type = source_bound_type(implementation.self_type, implementation, &table)?;
            if let BoundTraitGoalType::Concrete(id) = self_type
                && table
                    .implementations
                    .object_implements_trait(id, declaration.id)
            {
                return Err(SourceTraitImplementationError {
                    kind: SourceTraitImplementationErrorKind::RedundantTraitObjectImplementation,
                    span: implementation.trait_name_span,
                });
            }
            table.check_trait_receiver(
                &declaration,
                self_type,
                implementation.self_type.span,
                relaxed_sized,
            )?;
            let mut consequence = BoundImplementedTraitGoal::new(declaration.id, self_type);
            for argument in implementation.trait_arguments().iter().flatten() {
                let argument = implementation_context_type(*argument, implementation);
                let value = source_bound_type(argument, implementation, &table)?;
                table.check_trait_type_argument(
                    &declaration,
                    consequence.arguments().len(),
                    value,
                    argument.span,
                    relaxed_sized,
                )?;
                consequence.push_argument(value).map_err(|kind| {
                    SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::Goal(kind),
                        span: argument.span,
                    }
                })?;
            }
            for argument_index in
                implementation.trait_argument_count()..declaration.generic_parameter_count
            {
                let default = declaration.generic_parameter_defaults()[argument_index].unwrap();
                let value = if is_source_self_type(default.text) {
                    consequence.self_type
                } else {
                    declaration
                        .generic_parameters()
                        .iter()
                        .position(|parameter| *parameter == Some(source_parameter_name(default.text)))
                        .map(|parameter_index| consequence.arguments()[parameter_index].unwrap())
                        .unwrap_or_else(|| {
                            BoundTraitGoalType::Concrete(table.get_type(default.text).unwrap().id)
                        })
                };
                let span = if is_source_self_type(default.text) {
                    implementation.self_type.span
                } else {
                    default.span
                };
                table.check_trait_type_argument(
                    &declaration,
                    argument_index,
                    value,
                    span,
                    relaxed_sized,
                )?;
                consequence.push_argument(value).map_err(|kind| {
                    SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::Goal(kind),
                        span,
                    }
                })?;
            }
            for parameter_index in 0..implementation.generic_parameter_count() {
                let parameter = BoundTraitGoalType::Parameter(TraitGenericParameterId::new(
                    parameter_index as u8,
                ));
                if consequence.self_type != parameter
                    && !consequence.arguments().contains(&Some(parameter))
                {
                    return Err(SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::UnconstrainedGenericParameter,
                        span: implementation.trait_name_span,
                    });
                }
            }
            let mut clause =
                TraitWhereClause::new(implementation.generic_parameter_count(), consequence)
                    .map_err(|kind| SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::Goal(kind),
                        span: implementation.trait_name_span,
                    })?;
            clause.unsized_parameter_types = unsized_types;
            clause.relaxed_sized = relaxed_sized;
            let lower_predicate_type = |source| {
                let source = implementation_context_type(source, implementation);
                source_bound_type(source, implementation, &table)
            };
            for (predicate_index, predicate) in implementation
                .where_predicates()
                .iter()
                .flatten()
                .enumerate()
            {
                if is_builtin_sized_bound(traits, predicate, sized_scope) {
                    continue;
                }
                if implementation.where_predicates()[..predicate_index]
                    .iter()
                    .flatten()
                    .any(|known| source_implementation_predicates_same(known, predicate, traits))
                {
                    return Err(SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::DuplicatePremise,
                        span: predicate.trait_name_span(),
                    });
                }
                let premise_trait =
                    traits
                        .get(predicate.trait_name())
                        .ok_or(SourceTraitImplementationError {
                            kind: SourceTraitImplementationErrorKind::UnknownPremiseTrait,
                            span: predicate.trait_name_span(),
                        })?;
                if !premise_trait.supports_argument_count(predicate.trait_argument_count()) {
                    return Err(SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::WrongTraitArgumentCount,
                        span: predicate.trait_name_span(),
                    });
                }
                let mut premise = BoundImplementedTraitGoal::new(
                    premise_trait.id,
                    lower_predicate_type(predicate.self_type())?,
                );
                for argument in predicate.trait_arguments().iter().flatten() {
                    let value = lower_predicate_type(*argument)?;
                    table.check_trait_type_argument(
                        &premise_trait,
                        premise.arguments().len(),
                        value,
                        argument.span,
                        relaxed_sized,
                    )?;
                    premise.push_argument(value).map_err(|kind| {
                        SourceTraitImplementationError {
                            kind: SourceTraitImplementationErrorKind::Goal(kind),
                            span: argument.span,
                        }
                    })?;
                }
                push_source_bound_trait_defaults(
                    &mut premise,
                    &premise_trait,
                    predicate.trait_argument_count(),
                    &table,
                    relaxed_sized,
                )?;
                match predicate {
                    crate::TraitImplementationWherePredicate::Implemented { .. } => clause
                        .push_premise(premise)
                        .map_err(|kind| SourceTraitImplementationError {
                            kind: SourceTraitImplementationErrorKind::Goal(kind),
                            span: predicate.trait_name_span(),
                        })?,
                    crate::TraitImplementationWherePredicate::ProjectionEquality {
                        associated_type,
                        associated_type_span,
                        expected_type,
                        ..
                    } => {
                        let associated = traits
                            .get_associated_type(premise_trait.id, associated_type)
                            .ok_or(SourceTraitImplementationError {
                                kind: SourceTraitImplementationErrorKind::UnknownAssociatedType,
                                span: *associated_type_span,
                            })?;
                        let expected = lower_predicate_type(*expected_type)?;
                        clause
                            .push_projection_premise(
                                BoundTraitProjection::new(premise, associated.id),
                                expected,
                            )
                            .map_err(|kind| SourceTraitImplementationError {
                                kind: SourceTraitImplementationErrorKind::Goal(kind),
                                span: *associated_type_span,
                            })?;
                    }
                }
            }
            let explicit_predicates = (clause.premises().len(), clause.projection_premises().len());
            for supertrait in declaration.supertraits().iter().flatten() {
                let required_trait = traits.get_by_id(supertrait.trait_id).unwrap();
                let mut inherited =
                    BoundImplementedTraitGoal::new(supertrait.trait_id, consequence.self_type);
                for source_argument in supertrait.arguments().iter().flatten() {
                    let argument = match source_argument {
                        SourceTraitSupertraitArgument::SelfType => consequence.self_type,
                        SourceTraitSupertraitArgument::Parameter(parameter_index) => {
                            consequence.arguments()[*parameter_index as usize].unwrap()
                        }
                        SourceTraitSupertraitArgument::Concrete(source_type) => {
                            BoundTraitGoalType::Concrete(
                                table.get_type(source_type.text).unwrap().id,
                            )
                        }
                    };
                    table.check_trait_type_argument(
                        &required_trait,
                        inherited.arguments().len(),
                        argument,
                        implementation.self_type.span,
                        relaxed_sized,
                    )?;
                    inherited.push_argument(argument).map_err(|kind| {
                        SourceTraitImplementationError {
                            kind: SourceTraitImplementationErrorKind::Goal(kind),
                            span: implementation.trait_name_span,
                        }
                    })?;
                }
                if !clause.premises().contains(&Some(inherited)) {
                    clause.push_premise(inherited).map_err(|kind| {
                        SourceTraitImplementationError {
                            kind: SourceTraitImplementationErrorKind::Goal(kind),
                            span: implementation.trait_name_span,
                        }
                    })?;
                }
            }
            for predicate in declaration.where_predicates().iter().flatten() {
                let required_trait = traits.get(predicate.trait_name()).unwrap();
                let mut required = BoundImplementedTraitGoal::new(
                    required_trait.id,
                    source_declaration_bound_type(
                        predicate.self_type(),
                        &declaration,
                        consequence,
                        &table,
                    )?,
                );
                for argument in predicate.trait_arguments().iter().flatten() {
                    let value = source_declaration_bound_type(
                        *argument,
                        &declaration,
                        consequence,
                        &table,
                    )?;
                    table.check_trait_type_argument(
                        &required_trait,
                        required.arguments().len(),
                        value,
                        argument.span,
                        relaxed_sized,
                    )?;
                    required.push_argument(value).map_err(|kind| {
                        SourceTraitImplementationError {
                            kind: SourceTraitImplementationErrorKind::Goal(kind),
                            span: argument.span,
                        }
                    })?;
                }
                push_source_bound_trait_defaults(
                    &mut required,
                    &required_trait,
                    predicate.trait_argument_count(),
                    &table,
                    relaxed_sized,
                )?;
                match predicate {
                    crate::TraitImplementationWherePredicate::Implemented { .. } => {
                        if !clause.premises().contains(&Some(required)) {
                            clause.push_premise(required).map_err(|kind| {
                                SourceTraitImplementationError {
                                    kind: SourceTraitImplementationErrorKind::Goal(kind),
                                    span: predicate.trait_name_span(),
                                }
                            })?;
                        }
                    }
                    crate::TraitImplementationWherePredicate::ProjectionEquality {
                        associated_type,
                        associated_type_span,
                        expected_type,
                        ..
                    } => {
                        let associated = traits
                            .get_associated_type(required_trait.id, associated_type)
                            .unwrap();
                        let expected = source_declaration_bound_type(
                            *expected_type,
                            &declaration,
                            consequence,
                            &table,
                        )?;
                        clause
                            .push_projection_premise(
                                BoundTraitProjection::new(required, associated.id),
                                expected,
                            )
                            .map_err(|kind| SourceTraitImplementationError {
                                kind: SourceTraitImplementationErrorKind::Goal(kind),
                                span: *associated_type_span,
                            })?;
                    }
                }
            }
            let sized_by_projection = clause.projection_premises().iter().flatten().fold(
                0,
                |mask, (projection, expected)| {
                    let associated = traits
                        .get_associated_type_by_id(projection.associated_type_id)
                        .unwrap();
                    match expected {
                        BoundTraitGoalType::Parameter(parameter) if associated.requires_sized => {
                            mask | (1u8 << parameter.get())
                        }
                        _ => mask,
                    }
                },
            );
            clause.sized_by_projection = sized_by_projection & relaxed_sized;
            table
                .generic_implementations
                .insert_coherent_with_exact(
                    &table.implementations,
                    GenericTraitImplementationId::new(generic_implementation_count),
                    clause,
                )
                .map_err(|kind| SourceTraitImplementationError {
                    kind: SourceTraitImplementationErrorKind::Goal(kind),
                    span: implementation.trait_name_span,
                })?;
            explicit_implementation_predicates[generic_implementation_count as usize] =
                explicit_predicates;
            generic_implementation_count += 1;
        }
        let mut implementation_index = 0u32;
        for item in module.items().iter().flatten() {
            let Item::TraitImplementation(implementation) = item else {
                continue;
            };
            if !source_implementation_is_exact_fact(implementation, traits) {
                continue;
            }
            let trait_id = traits.get(implementation.trait_name).unwrap().id;
            let declaration = traits.get_by_id(trait_id).unwrap();
            let mut seen = [None; MAX_TRAIT_ASSOCIATED_TYPES];
            let mut seen_count = 0usize;
            for source_value in implementation.associated_types().iter().flatten() {
                let associated = traits
                    .get_associated_type(trait_id, source_value.name)
                    .ok_or(SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::UnknownAssociatedType,
                        span: source_value.name_span,
                    })?;
                if seen[..seen_count].contains(&Some(associated.id)) {
                    return Err(SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::DuplicateAssociatedTypeValue,
                        span: source_value.name_span,
                    });
                }
                seen[seen_count] = Some(associated.id);
                seen_count += 1;
                let value_type = implementation_context_type(source_value.value, implementation);
                table.associated_implementation_relaxed_sized(
                    associated,
                    source_value,
                    BoundTraitGoalType::Concrete(
                        table.get_type(implementation.self_type.text).unwrap().id,
                    ),
                    0,
                    traits,
                    &[],
                )?;
                let value = table.get_type(value_type.text).unwrap().id;
                table.check_sized_associated_type(
                    associated,
                    BoundTraitGoalType::Concrete(value),
                    value_type.span,
                    0,
                )?;
                table
                    .associated_types
                    .insert(
                        &table.implementations,
                        TraitAssociatedTypeValue::new(
                            TraitImplementationId::new(implementation_index),
                            associated.id,
                            value,
                        ),
                    )
                    .map_err(|kind| SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::Goal(kind),
                        span: source_value.name_span,
                    })?;
            }
            for associated_id in declaration.associated_types().iter().flatten() {
                if seen[..seen_count].contains(&Some(*associated_id)) {
                    continue;
                }
                let associated = traits.get_associated_type_by_id(*associated_id).unwrap();
                let default = associated.default.ok_or(SourceTraitImplementationError {
                    kind: SourceTraitImplementationErrorKind::MissingAssociatedTypeValue,
                    span: implementation.trait_name_span,
                })?;
                let source_value = if is_source_self_type(default.text) {
                    implementation.self_type
                } else if let Some(index) = declaration
                    .generic_parameters()
                    .iter()
                    .position(|parameter| *parameter == Some(source_parameter_name(default.text)))
                {
                    source_declaration_implementation_argument(index, &declaration, implementation)
                } else {
                    default
                };
                let source_value = if is_source_self_type(source_value.text) {
                    implementation.self_type
                } else {
                    source_value
                };
                let value = table.get_type(source_value.text).unwrap().id;
                table.check_sized_associated_type(
                    associated,
                    BoundTraitGoalType::Concrete(value),
                    default.span,
                    0,
                )?;
                table
                    .associated_types
                    .insert(
                        &table.implementations,
                        TraitAssociatedTypeValue::new(
                            TraitImplementationId::new(implementation_index),
                            associated.id,
                            value,
                        ),
                    )
                    .map_err(|kind| SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::Goal(kind),
                        span: associated.span,
                    })?;
                seen[seen_count] = Some(associated.id);
                seen_count += 1;
            }
            if declaration.associated_type_count() != seen_count {
                return Err(SourceTraitImplementationError {
                    kind: SourceTraitImplementationErrorKind::MissingAssociatedTypeValue,
                    span: implementation.trait_name_span,
                });
            }
            implementation_index += 1;
        }
        // Retain source spans at the matching lowered value indices until all implementations are available.
        let mut projection_checks = [None; MAX_TRAIT_ASSOCIATED_TYPE_VALUES];
        let mut generic_implementation_index = 0u32;
        for item in module.items().iter().flatten() {
            let Item::TraitImplementation(implementation) = item else {
                continue;
            };
            if source_implementation_is_exact_fact(implementation, traits) {
                continue;
            }
            let id = GenericTraitImplementationId::new(generic_implementation_index);
            let owner = table.generic_implementations.find(id).unwrap().implementation;
            let relaxed_sized = owner.relaxed_sized;
            let trait_id = traits.get(implementation.trait_name).unwrap().id;
            let declaration = traits.get_by_id(trait_id).unwrap();
            let mut seen = [None; MAX_TRAIT_ASSOCIATED_TYPES];
            let mut seen_count = 0usize;
            for source_value in implementation.associated_types().iter().flatten() {
                let associated = traits
                    .get_associated_type(trait_id, source_value.name)
                    .ok_or(SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::UnknownAssociatedType,
                        span: source_value.name_span,
                    })?;
                if seen[..seen_count].contains(&Some(associated.id)) {
                    return Err(SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::DuplicateAssociatedTypeValue,
                        span: source_value.name_span,
                    });
                }
                seen[seen_count] = Some(associated.id);
                seen_count += 1;
                let relaxed_sized = table.associated_implementation_relaxed_sized(
                    associated,
                    source_value,
                    owner.consequence.self_type,
                    relaxed_sized,
                    traits,
                    implementation.generic_parameters(),
                )?;
                let mut owner = owner;
                owner.relaxed_sized = relaxed_sized;
                let shorthand = source_associated_type_path(source_value.value, implementation);
                let projection = source_value.value.parse_trait_projection().map_err(|_| {
                    SourceTraitImplementationError {
                        kind:
                            SourceTraitImplementationErrorKind::UnsupportedAssociatedTypeProjection,
                        span: source_value.value.span,
                    }
                })?;
                let value = if let Some(path) = shorthand {
                    GenericTraitAssociatedTypeValue::new_projection(
                        id,
                        associated.id,
                        table.resolve_associated_type_path(
                            owner,
                            path,
                            explicit_implementation_predicates[id.get() as usize],
                            traits,
                        )?,
                    )
                } else if let Some(projection) = projection {
                    let projected_trait = traits.get(projection.trait_name).ok_or(
                        SourceTraitImplementationError {
                            kind: SourceTraitImplementationErrorKind::UnknownTrait,
                            span: projection.trait_name_span,
                        },
                    )?;
                    if !projected_trait.supports_argument_count(projection.trait_argument_count()) {
                        return Err(SourceTraitImplementationError {
                            kind: SourceTraitImplementationErrorKind::WrongTraitArgumentCount,
                            span: projection.trait_name_span,
                        });
                    }
                    let projected_associated = traits
                        .get_associated_type(projected_trait.id, projection.associated_type)
                        .ok_or(SourceTraitImplementationError {
                            kind: SourceTraitImplementationErrorKind::UnknownAssociatedType,
                            span: projection.associated_type_span,
                        })?;
                    let receiver =
                        implementation_context_type(projection.self_type, implementation);
                    let mut goal = BoundImplementedTraitGoal::new(
                        projected_trait.id,
                        source_bound_type(receiver, implementation, &table)?,
                    );
                    for argument in projection.trait_arguments().iter().flatten() {
                        let argument = implementation_context_type(*argument, implementation);
                        let value = source_bound_type(argument, implementation, &table)?;
                        table.check_trait_type_argument(
                            &projected_trait,
                            goal.arguments().len(),
                            value,
                            argument.span,
                            relaxed_sized,
                        )?;
                        goal.push_argument(value).map_err(|kind| {
                            SourceTraitImplementationError {
                                kind: SourceTraitImplementationErrorKind::Goal(kind),
                                span: argument.span,
                            }
                        })?;
                    }
                    push_source_bound_trait_defaults(
                        &mut goal,
                        &projected_trait,
                        projection.trait_argument_count(),
                        &table,
                        relaxed_sized,
                    )?;
                    GenericTraitAssociatedTypeValue::new_projection(
                        GenericTraitImplementationId::new(generic_implementation_index),
                        associated.id,
                        BoundTraitProjection::new(goal, projected_associated.id),
                    )
                } else {
                    let value_type =
                        implementation_context_type(source_value.value, implementation);
                    let value = source_bound_type(value_type, implementation, &table)?;
                    table.check_sized_associated_type(
                        associated,
                        value,
                        value_type.span,
                        relaxed_sized,
                    )?;
                    GenericTraitAssociatedTypeValue::new(
                        GenericTraitImplementationId::new(generic_implementation_index),
                        associated.id,
                        value,
                    )
                };
                let value_index = table.generic_associated_types.value_count;
                table
                    .generic_associated_types
                    .insert(&table.generic_implementations, value)
                    .map_err(|kind| SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::Goal(kind),
                        span: source_value.name_span,
                    })?;
                if projection.is_some() || shorthand.is_some() {
                    projection_checks[value_index] = Some((source_value.value.span, relaxed_sized));
                }
            }
            for associated_id in declaration.associated_types().iter().flatten() {
                if seen[..seen_count].contains(&Some(*associated_id)) {
                    continue;
                }
                let associated = traits.get_associated_type_by_id(*associated_id).unwrap();
                let default = associated.default.ok_or(SourceTraitImplementationError {
                    kind: SourceTraitImplementationErrorKind::MissingAssociatedTypeValue,
                    span: implementation.trait_name_span,
                })?;
                let projection = default.parse_trait_projection().unwrap();
                let value = if let Some(projection) = projection {
                    let projected_trait = traits.get(projection.trait_name).unwrap();
                    let projected_associated = traits
                        .get_associated_type(projected_trait.id, projection.associated_type)
                        .unwrap();
                    let mut goal = BoundImplementedTraitGoal::new(
                        projected_trait.id,
                        source_declaration_implementation_bound_type(
                            projection.self_type,
                            &declaration,
                            implementation,
                            &table,
                        )?,
                    );
                    for argument in projection.trait_arguments().iter().flatten() {
                        let value = source_declaration_implementation_bound_type(
                            *argument,
                            &declaration,
                            implementation,
                            &table,
                        )?;
                        table.check_trait_type_argument(
                            &projected_trait,
                            goal.arguments().len(),
                            value,
                            argument.span,
                            relaxed_sized,
                        )?;
                        goal.push_argument(value).map_err(|kind| {
                            SourceTraitImplementationError {
                                kind: SourceTraitImplementationErrorKind::Goal(kind),
                                span: argument.span,
                            }
                        })?;
                    }
                    push_source_bound_trait_defaults(
                        &mut goal,
                        &projected_trait,
                        projection.trait_argument_count(),
                        &table,
                        relaxed_sized,
                    )?;
                    GenericTraitAssociatedTypeValue::new_projection(
                        GenericTraitImplementationId::new(generic_implementation_index),
                        associated.id,
                        BoundTraitProjection::new(goal, projected_associated.id),
                    )
                } else {
                    let value = source_declaration_implementation_bound_type(
                        default,
                        &declaration,
                        implementation,
                        &table,
                    )?;
                    table.check_sized_associated_type(
                        associated,
                        value,
                        default.span,
                        relaxed_sized,
                    )?;
                    GenericTraitAssociatedTypeValue::new(
                        GenericTraitImplementationId::new(generic_implementation_index),
                        associated.id,
                        value,
                    )
                };
                table
                    .generic_associated_types
                    .insert(&table.generic_implementations, value)
                    .map_err(|kind| SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::Goal(kind),
                        span: associated.span,
                    })?;
                seen[seen_count] = Some(associated.id);
                seen_count += 1;
            }
            if declaration.associated_type_count() != seen_count {
                return Err(SourceTraitImplementationError {
                    kind: SourceTraitImplementationErrorKind::MissingAssociatedTypeValue,
                    span: implementation.trait_name_span,
                });
            }
            generic_implementation_index += 1;
        }
        for item in module.items().iter().flatten() {
            let Item::TraitImplementation(implementation) = item else {
                continue;
            };
            if !source_implementation_is_exact_fact(implementation, traits) {
                continue;
            }
            let trait_id = traits.get(implementation.trait_name).unwrap().id;
            let declaration = traits.get_by_id(trait_id).unwrap();
            let self_type = table.get_type(implementation.self_type.text).unwrap().id;
            let mut trait_arguments = [TraitTypeId::new(0); MAX_TRAIT_GOAL_ARGUMENTS];
            for (index, argument) in implementation
                .trait_arguments()
                .iter()
                .flatten()
                .enumerate()
            {
                let argument = implementation_context_type(*argument, implementation);
                trait_arguments[index] = table.get_type(argument.text).unwrap().id;
            }
            for argument_index in
                implementation.trait_argument_count()..declaration.generic_parameter_count
            {
                let default = declaration.generic_parameter_defaults()[argument_index].unwrap();
                trait_arguments[argument_index] = if is_source_self_type(default.text) {
                    self_type
                } else {
                    declaration
                        .generic_parameters()
                        .iter()
                        .position(|parameter| *parameter == Some(source_parameter_name(default.text)))
                        .map(|parameter_index| trait_arguments[parameter_index])
                        .unwrap_or_else(|| table.get_type(default.text).unwrap().id)
                };
            }
            table
                .prove_supertraits(
                    trait_id,
                    &trait_arguments[..declaration.generic_parameter_count],
                    self_type,
                    traits,
                    0,
                )
                .map_err(|kind| SourceTraitImplementationError {
                    kind,
                    span: implementation.trait_name_span,
                })?;
            let mut owner =
                BoundImplementedTraitGoal::new(trait_id, BoundTraitGoalType::Concrete(self_type));
            for argument in &trait_arguments[..declaration.generic_parameter_count] {
                owner
                    .push_argument(BoundTraitGoalType::Concrete(*argument))
                    .map_err(|kind| SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::Goal(kind),
                        span: implementation.trait_name_span,
                    })?;
            }
            table.check_trait_implementation_items(
                module,
                implementation,
                &declaration,
                owner,
                0,
                traits,
            )?;
        }
        table.check_source_associated_type_projections(&projection_checks, traits)?;
        let mut generic_implementation_index = 0u32;
        for item in module.items().iter().flatten() {
            let implementation = match item {
                Item::Trait(declaration) => {
                    let declared_trait = traits.get(declaration.name).unwrap();
                    table
                        .prove_predicates(
                            declared_trait.where_predicates(),
                            traits,
                            SourcePredicateContext::Declaration(declaration),
                        )
                        .map_err(|error| SourceTraitImplementationError {
                            kind: SourceTraitImplementationErrorKind::ConcreteDeclarationWherePredicate(
                                error.kind,
                            ),
                            span: error.span,
                        })?;
                    table.check_inherited_declaration_requirements(&declared_trait, traits)?;
                    continue;
                }
                Item::TraitImplementation(implementation) => implementation,
                _ => continue,
            };
            if source_implementation_is_exact_fact(implementation, traits) {
                continue;
            }
            let id = GenericTraitImplementationId::new(generic_implementation_index);
            generic_implementation_index += 1;
            table
                .prove_predicates(
                    implementation.where_predicates(),
                    traits,
                    SourcePredicateContext::Implementation(implementation),
                )
                .map_err(|error| SourceTraitImplementationError {
                    kind: SourceTraitImplementationErrorKind::ConcreteWherePredicate(error.kind),
                    span: error.span,
                })?;
            let declaration = traits.get(implementation.trait_name).unwrap();
            if declaration.where_predicate_count() != 0
                || (implementation.generic_parameter_count() != 0
                    && !declaration.supertraits().is_empty())
            {
                table.check_declaration_requirements(
                    id,
                    implementation.trait_name_span,
                    explicit_implementation_predicates[id.get() as usize],
                    traits,
                )?;
            }
            let owner = table
                .generic_implementations
                .find(id)
                .unwrap()
                .implementation;
            table.check_trait_implementation_items(
                module,
                implementation,
                &declaration,
                owner.consequence,
                owner.relaxed_sized,
                traits,
            )?;
        }
        Ok(table)
    }

    fn add_trait_object_requirements(
        &mut self,
        traits: &SourceTraitDeclarationTable<'source>,
    ) -> Result<(), SourceTraitImplementationError> {
        let constrained_traits = traits
            .declarations()
            .iter()
            .flatten()
            .filter(|declaration| {
                declaration.generic_parameter_count != 0
                    || declaration.associated_type_count() != 0
                    || declaration.non_self_requirements().next().is_some()
            })
            .fold(0u64, |mask, declaration| {
                mask | (1u64 << declaration.id.get())
            });
        for (index, object_traits) in self.implementations.object_trait_masks[..self.type_count]
            .iter()
            .copied()
            .enumerate()
        {
            let Some(SourceTraitTypeShape::TraitObject {
                bindings,
                bindings_by_owner,
                ..
            }) = self.type_shapes[index]
            else {
                continue;
            };
            let has_bindings = bindings[0].is_some() || bindings_by_owner != 0;
            let required_traits = if has_bindings {
                object_traits
            } else {
                object_traits & constrained_traits
            };
            if required_traits == 0 {
                continue;
            }
            let object = self.types[index].unwrap();
            let receiver = TraitGoalType::Concrete(object.id);
            let error = |kind| SourceTraitImplementationError {
                kind: SourceTraitImplementationErrorKind::Goal(kind),
                span: object.span,
            };
            let parameterless = traits
                .declarations()
                .iter()
                .flatten()
                .filter(|declaration| {
                    declaration.generic_parameter_count == 0
                        && required_traits & (1u64 << declaration.id.get()) != 0
                })
                .map(|declaration| ImplementedTraitGoal::new(declaration.id, receiver));
            let parameterized = self
                .implementations
                .parameterized_object_goals
                .iter()
                .flatten()
                .copied()
                .filter(|goal| {
                    goal.self_type == receiver
                        && required_traits & (1u64 << goal.trait_id.get()) != 0
                });
            for proof in parameterless.chain(parameterized) {
                let declaration = traits
                    .get_by_id(proof.trait_id)
                    .ok_or_else(|| error(TraitGoalError::InvalidGoal))?;
                let unsized_argument = proof.arguments().iter().flatten().enumerate().any(|(index, argument)| {
                    declaration.parameter_requires_sized(index)
                        && matches!(argument, TraitGoalType::Concrete(id) if !self.type_is_sized(*id))
                });
                let unsized_binding = self
                    .implementations
                    .object_associated_values
                    .iter()
                    .map_while(Option::as_ref)
                    .any(|(projection, ty)| {
                        projection.goal == proof
                            && traits
                                .get_associated_type_by_id(projection.associated_type_id)
                                .is_some_and(|associated| {
                                    associated.requires_sized && !self.type_is_sized(*ty)
                                })
                    });
                if unsized_argument || unsized_binding {
                    push_distinct_trait_assumption(
                        &mut self.implementations.object_trait_requirements,
                        (proof, LoweredSourceTraitRequirement::Unsatisfied),
                    )
                    .map_err(error)?;
                    continue;
                }
                for predicate in declaration.where_predicates().iter().flatten() {
                    if !has_bindings && is_source_self_type(predicate.self_type().text) {
                        continue;
                    }
                    let requirement = self
                        .lower_source_trait_requirement(predicate, proof, &declaration, traits)
                        .map_err(error)?;
                    push_distinct_trait_assumption(
                        &mut self.implementations.object_trait_requirements,
                        (proof, requirement),
                    )
                    .map_err(error)?;
                }
                if has_bindings {
                    for supertrait in declaration.supertraits().iter().flatten() {
                        let parent = self
                            .lower_source_supertrait(supertrait, proof)
                            .map_err(error)?;
                        push_distinct_trait_assumption(
                            &mut self.implementations.object_trait_requirements,
                            (proof, LoweredSourceTraitRequirement::Implemented(parent)),
                        )
                        .map_err(error)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn check_trait_implementation_items<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
        &self,
        module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
        implementation: &crate::TraitImplementation<'source>,
        declaration: &SourceTraitDeclaration<'source>,
        owner: BoundImplementedTraitGoal,
        relaxed_sized: u8,
        traits: &SourceTraitDeclarationTable<'source>,
    ) -> Result<(), SourceTraitImplementationError> {
        let source = module
            .items()
            .iter()
            .flatten()
            .find_map(|item| match item {
                Item::Trait(source) if source.name == declaration.name => Some(source),
                _ => None,
            })
            .unwrap();
        let concrete_owner = instantiate_concrete_bound_goal(owner).map_err(|kind| {
            SourceTraitImplementationError {
                kind: SourceTraitImplementationErrorKind::Goal(kind),
                span: implementation.trait_name_span,
            }
        })?;
        self.check_implementation_constants(source, implementation, owner, concrete_owner, traits)?;
        for method in implementation.methods().iter().flatten() {
            let error = |kind| SourceTraitImplementationError {
                kind,
                span: method.name_span,
            };
            let declared = source
                .methods()
                .iter()
                .flatten()
                .find(|declared| declared.name == method.name)
                .ok_or_else(|| error(SourceTraitImplementationErrorKind::UnknownTraitMethod))?;
            if let Some((bound, unqualified)) = method.receiver_bound {
                if !traits.resolves_method_sized_bound(
                    traits.sized_marker_scope(implementation.generic_parameters()),
                    method.generic_parameters(),
                    bound,
                    unqualified,
                ) {
                    return Err(SourceTraitImplementationError {
                        kind:
                            SourceTraitImplementationErrorKind::UnsupportedMethodImplementationBound,
                        span: bound.span,
                    });
                }
                self.check_sized_type(
                    owner.self_type,
                    bound.span,
                    SourceTraitImplementationErrorKind::UnsizedTraitMethodReceiver,
                    relaxed_sized,
                )?;
            }
            if method.receiver == Some(TraitMethodReceiver::Value) {
                self.check_sized_type(
                    owner.self_type,
                    method.name_span,
                    SourceTraitImplementationErrorKind::UnsizedByValueMethodReceiver,
                    relaxed_sized,
                )?;
            }
            if declared.generic_parameters().len() != method.generic_parameters().len() {
                return Err(error(
                    SourceTraitImplementationErrorKind::TraitMethodTypeParameterCountMismatch,
                ));
            }
            let type_of = |ty: TypeRef<'source>,
                           method_parameters: &[Option<&'source str>],
                           trait_parameters: &[Option<&'source str>],
                           impl_parameters: &[Option<&'source str>]| {
                let name = Some(source_parameter_name(ty.text));
                if let Some(index) = method_parameters
                    .iter()
                    .position(|parameter| *parameter == name)
                {
                    return Ok(Some(SourceMethodBodyType::Parameter {
                        name: declared.generic_parameters()[index].unwrap(),
                        sized: true,
                    }));
                }
                if is_source_self_type(ty.text) {
                    return Ok(Some(self.bound_method_type(owner.self_type, relaxed_sized)));
                }
                if let Some(index) = impl_parameters
                    .iter()
                    .position(|parameter| *parameter == name)
                {
                    return Ok(Some(self.bound_method_type(
                        BoundTraitGoalType::Parameter(TraitGenericParameterId::new(index as u8)),
                        relaxed_sized,
                    )));
                }
                if (!method_parameters.is_empty() || !impl_parameters.is_empty())
                    && source_type_mentions(ty.text, |name| {
                        method_parameters.contains(&Some(name))
                            || impl_parameters.contains(&Some(name))
                    })
                {
                    return Ok(None);
                }
                if let Some(index) = trait_parameters
                    .iter()
                    .position(|parameter| *parameter == name)
                {
                    return Ok(Some(self.bound_method_type(
                        owner.arguments()[index].unwrap(),
                        relaxed_sized,
                    )));
                }
                let resolved =
                    self.concrete_method_type(ty, concrete_owner, trait_parameters, traits)?;
                let candidate = resolved.or_else(|| {
                    (!object_argument_uses_parameter(ty.text, trait_parameters)).then_some(ty.text)
                });
                let sequence = candidate
                    .and_then(|name| self.get_type(name))
                    .and_then(|ty| self.method_sequence_type(ty.id));
                Ok(sequence.or_else(|| resolved.map(SourceMethodBodyType::Concrete)))
            };
            let declared_type = |ty| {
                type_of(
                    ty,
                    declared.generic_parameters(),
                    declaration.generic_parameters(),
                    &[],
                )
            };
            let actual_type = |ty| {
                type_of(
                    ty,
                    method.generic_parameters(),
                    &[],
                    implementation.generic_parameters(),
                )
            };
            let expected = Self::check_method_result_type(declared, declared_type)?;
            let actual = Self::check_method_result_type(method, actual_type)?;
            let (Some(expected), Some(actual)) = (expected, actual) else {
                return Err(error(SourceTraitImplementationErrorKind::UnsupportedTraitMethodImplementationSignature));
            };
            let receiver_matches = match (declared.receiver, method.receiver) {
                (
                    Some(TraitMethodReceiver::Borrowed {
                        mutable: expected_mutable,
                        lifetime: expected_lifetime,
                    }),
                    Some(TraitMethodReceiver::Borrowed {
                        mutable: actual_mutable,
                        lifetime: actual_lifetime,
                    }),
                ) => {
                    expected_mutable == actual_mutable
                        && (expected_lifetime.map(canonical_lifetime_name) == Some("static")
                            || actual_lifetime.map(canonical_lifetime_name) != Some("static"))
                }
                (expected, actual) => expected == actual,
            };
            if !receiver_matches || !actual.satisfies(expected) {
                return Err(error(
                    SourceTraitImplementationErrorKind::TraitMethodSignatureMismatch,
                ));
            }
            let expected_parameters = declared.parameter_types().iter().flatten();
            let actual_parameters = method.parameter_types().iter().flatten();
            if expected_parameters.clone().count() != actual_parameters.clone().count() {
                return Err(error(
                    SourceTraitImplementationErrorKind::TraitMethodSignatureMismatch,
                ));
            }
            for (expected, actual) in expected_parameters.zip(actual_parameters) {
                let expected_value = Self::check_method_input_type(*expected, declared_type)?;
                let actual_value = Self::check_method_input_type(*actual, actual_type)?;
                if !actual_value.accepts_input(expected_value) {
                    return Err(SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::TraitMethodSignatureMismatch,
                        span: actual.span,
                    });
                }
            }
            self.check_method_body(method, Some(actual), actual_type)?;
        }
        for method in source.methods().iter().flatten() {
            if method.body.is_none()
                && !implementation
                    .methods()
                    .iter()
                    .flatten()
                    .any(|defined| defined.name == method.name)
            {
                return Err(SourceTraitImplementationError {
                    kind: SourceTraitImplementationErrorKind::MissingRequiredTraitMethod,
                    span: implementation.trait_name_span,
                });
            }
        }
        Ok(())
    }

    fn bound_method_type(
        &self,
        ty: BoundTraitGoalType,
        relaxed_sized: u8,
    ) -> SourceMethodBodyType<'source> {
        match ty {
            BoundTraitGoalType::Concrete(id) => {
                self.method_sequence_type(id).unwrap_or_else(|| {
                    SourceMethodBodyType::Concrete(self.types[id.get() as usize].unwrap().name)
                })
            }
            BoundTraitGoalType::Parameter(parameter) => SourceMethodBodyType::ImplParameter {
                parameter,
                sized: relaxed_sized & (1u8 << parameter.get()) == 0,
            },
        }
    }

    fn concrete_method_type(
        &self,
        ty: TypeRef<'source>,
        owner: Option<ImplementedTraitGoal>,
        parameters: &[Option<&str>],
        traits: &SourceTraitDeclarationTable<'source>,
    ) -> Result<Option<&'source str>, SourceTraitImplementationError> {
        let Some(projection) = source_method_projection(ty) else {
            return Ok(self.canonical_type_name(ty.text));
        };
        let Some(owner) = owner else {
            return Err(SourceTraitImplementationError {
                kind: SourceTraitImplementationErrorKind::UnsupportedTraitMethodImplementationSignature,
                span: ty.span,
            });
        };
        let member = projection.member();
        let goal_error = |kind| SourceTraitImplementationError {
            kind: SourceTraitImplementationErrorKind::Goal(kind),
            span: member.span,
        };
        let scope = self
            .source_trait_assumptions(&[Some(owner)], &[], traits)
            .map_err(goal_error)?;
        let (goal, associated) =
            self.resolve_method_projection(projection, owner, parameters, &scope, traits)?;
        let solution = normalize_concrete_trait_projection(
            &self.implementations,
            &self.generic_implementations,
            &TraitWhereClauseDatabase::EMPTY,
            &self.associated_types,
            &self.generic_associated_types,
            goal,
            associated,
        )
        .map_err(goal_error)?;
        let TraitProjectionSolution::Unique(value) = solution else {
            return Err(SourceTraitImplementationError {
                kind: SourceTraitImplementationErrorKind::UnresolvedAssociatedTypeProjection,
                span: member.span,
            });
        };
        Ok(Some(self.types[value.get() as usize].unwrap().name))
    }

    fn method_sequence_type(&self, id: TraitTypeId) -> Option<SourceMethodBodyType<'source>> {
        let element = match self.type_shapes[id.get() as usize] {
            Some(
                SourceTraitTypeShape::Array { element, .. }
                | SourceTraitTypeShape::Slice { element },
            ) => element,
            _ => return None,
        };
        let name = self.types[element.get() as usize].unwrap().name;
        is_simple_method_value_type(name).then_some(SourceMethodBodyType::Sequence(id))
    }

    fn named_method_lifetime_inputs(method: &TraitMethodSignature<'source>, name: &str) -> u16 {
        let mut inputs = 0;
        if matches!(
            method.receiver,
            Some(TraitMethodReceiver::Borrowed { lifetime: Some(lifetime), .. })
                if canonical_lifetime_name(lifetime) == name
        ) {
            inputs |= METHOD_RECEIVER_LIFETIME_BIT;
        }
        for (index, input) in method.parameter_types().iter().enumerate() {
            if let Some((_, Some(lifetime))) =
                input.as_ref().and_then(|ty| reference_type_parts(ty.text))
                && lifetime.reference_lifetime_name() == Some(name)
            {
                inputs |= 1 << index;
            }
        }
        inputs
    }

    fn check_method_result_type(
        method: &TraitMethodSignature<'source>,
        type_of: impl FnOnce(
            TypeRef<'source>,
        ) -> Result<
            Option<SourceMethodBodyType<'source>>,
            SourceTraitImplementationError,
        >,
    ) -> Result<Option<SourceMethodResult<'source>>, SourceTraitImplementationError> {
        let Some(ty) = method.return_type else {
            return Ok(Some(SourceMethodResult::value(
                SourceMethodBodyType::Concrete("()"),
            )));
        };
        let Some((mut reference, lifetime)) = reference_type_parts(ty.text) else {
            return type_of(ty).map(|result| result.map(SourceMethodResult::value));
        };
        let mut lifetime_inputs = 0;
        let mut output_only_lifetime = None;
        if !reference.has_static_lifetime {
            let error = SourceTraitImplementationError {
                kind: SourceTraitImplementationErrorKind::UnsupportedMethodReferenceResultLifetime,
                span: ty.span,
            };
            let (has_borrowed_receiver, receiver_lifetime) = match method.receiver {
                Some(TraitMethodReceiver::Borrowed { lifetime, .. }) => (true, lifetime),
                _ => (false, None),
            };
            let named_result_lifetime = lifetime
                .and_then(|token| token.reference_lifetime_name())
                .filter(|name| *name != "_")
                .or(receiver_lifetime.map(canonical_lifetime_name));
            if let Some(lifetime) = named_result_lifetime {
                reference.has_static_lifetime = lifetime == "static";
                if !reference.has_static_lifetime {
                    lifetime_inputs = Self::named_method_lifetime_inputs(method, lifetime);
                    if lifetime_inputs == 0 {
                        output_only_lifetime = Some(lifetime);
                    }
                }
            } else if has_borrowed_receiver {
                lifetime_inputs = METHOD_RECEIVER_LIFETIME_BIT;
            } else {
                let mut inputs =
                    method
                        .parameter_types()
                        .iter()
                        .enumerate()
                        .filter_map(|(index, input)| {
                            let (reference, _) = reference_type_parts(input.as_ref()?.text)?;
                            Some((index, reference))
                        });
                let (index, input) = inputs.next().ok_or(error)?;
                if inputs.next().is_some() {
                    return Err(error);
                }
                reference.has_static_lifetime = input.has_static_lifetime;
                if !reference.has_static_lifetime {
                    lifetime_inputs = 1 << index;
                }
            }
        }
        let ty = Self::check_method_borrowed_type(
            ty.referent_or_self(),
            reference.mutable,
            reference.has_static_lifetime,
            type_of,
        )?;
        Ok(Some(SourceMethodResult {
            ty,
            lifetime_inputs,
            output_only_lifetime,
        }))
    }

    fn check_method_input_type(
        ty: TypeRef<'source>,
        type_of: impl FnOnce(
            TypeRef<'source>,
        ) -> Result<
            Option<SourceMethodBodyType<'source>>,
            SourceTraitImplementationError,
        >,
    ) -> Result<SourceMethodType<'source>, SourceTraitImplementationError> {
        let Some((reference, _)) = reference_type_parts(ty.text) else {
            return Self::check_method_parameter_type(type_of(ty)?, ty.span)
                .map(SourceMethodType::Value);
        };
        Self::check_method_borrowed_type(
            ty.referent_or_self(),
            reference.mutable,
            reference.has_static_lifetime,
            type_of,
        )
    }

    fn check_method_borrowed_type(
        referent: TypeRef<'source>,
        mutable: bool,
        static_lifetime: bool,
        type_of: impl FnOnce(
            TypeRef<'source>,
        ) -> Result<
            Option<SourceMethodBodyType<'source>>,
            SourceTraitImplementationError,
        >,
    ) -> Result<SourceMethodType<'source>, SourceTraitImplementationError> {
        let pointee = match type_of(referent)? {
            Some(
                ty @ (SourceMethodBodyType::Concrete("str")
                | SourceMethodBodyType::Sequence(_)
                | SourceMethodBodyType::Parameter { .. }
                | SourceMethodBodyType::ImplParameter { .. }
                | SourceMethodBodyType::Projection { .. }),
            ) => ty,
            Some(ty @ SourceMethodBodyType::Concrete(name))
                if is_simple_method_value_type(name) =>
            {
                ty
            }
            _ => {
                return Err(SourceTraitImplementationError {
                    kind: SourceTraitImplementationErrorKind::UnsupportedTraitMethodParameter,
                    span: referent.span,
                });
            }
        };
        Ok(SourceMethodType::Borrowed {
            pointee,
            mutable,
            static_lifetime,
        })
    }

    fn check_method_parameter_type(
        ty: Option<SourceMethodBodyType<'source>>,
        span: Span,
    ) -> Result<SourceMethodBodyType<'source>, SourceTraitImplementationError> {
        let unsupported = SourceTraitImplementationError {
            kind: SourceTraitImplementationErrorKind::UnsupportedTraitMethodParameter,
            span,
        };
        let ty = ty.ok_or(unsupported)?;
        match ty {
            SourceMethodBodyType::Concrete(name) => {
                if !is_simple_method_value_type(name) {
                    return Err(unsupported);
                }
            }
            SourceMethodBodyType::Sequence(_) => return Err(unsupported),
            SourceMethodBodyType::Parameter { sized, .. }
            | SourceMethodBodyType::ImplParameter { sized, .. }
            | SourceMethodBodyType::Projection { sized, .. } => {
                if !sized {
                    return Err(SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::UnsizedTraitMethodParameter,
                        span,
                    });
                }
            }
        }
        Ok(ty)
    }

    fn check_method_local_binding(
        &self,
        method: &TraitMethodSignature<'source>,
        ty: TypeRef<'source>,
        initializer: TraitMethodValue<'source>,
        type_of: impl Fn(
            TypeRef<'source>,
        ) -> Result<
            Option<SourceMethodBodyType<'source>>,
            SourceTraitImplementationError,
        >,
    ) -> Result<SourceMethodResult<'source>, SourceTraitImplementationError> {
        let unsupported = SourceTraitImplementationError {
            kind: SourceTraitImplementationErrorKind::UnsupportedMethodLocalType,
            span: ty.span,
        };
        if let Some((reference, lifetime)) = reference_type_parts(ty.text) {
            let mismatch = SourceTraitImplementationError {
                kind: SourceTraitImplementationErrorKind::MethodLocalInitializerTypeMismatch,
                span: initializer.span(),
            };
            let TraitMethodValue::Input { source, span } = initializer else {
                return Err(mismatch);
            };
            let (input, origin) = Self::check_method_body_input(method, source, span, &type_of)?;
            let SourceMethodType::Borrowed {
                static_lifetime, ..
            } = input
            else {
                return Err(mismatch);
            };
            let (static_lifetime, lifetime_inputs, output_only_lifetime) =
                match lifetime.and_then(|token| token.reference_lifetime_name()) {
                    None | Some("_") => (static_lifetime, origin, None),
                    Some("static") => (true, 0, None),
                    Some(name) => {
                        let inputs = Self::named_method_lifetime_inputs(method, name);
                        (false, inputs, (inputs == 0).then_some(name))
                    }
                };
            let binding = SourceMethodResult {
                ty: Self::check_method_borrowed_type(
                    ty.referent_or_self(),
                    reference.mutable,
                    static_lifetime,
                    type_of,
                )?,
                lifetime_inputs,
                output_only_lifetime,
            };
            let input = SourceMethodResult::with_inputs(input, origin);
            if !binding.accepts_returned_value(input, &self.type_shapes) {
                return Err(mismatch);
            }
            return Ok(binding);
        }
        let value_type =
            Self::check_method_parameter_type(type_of(ty)?, ty.span).map_err(|_| unsupported)?;
        let binding = SourceMethodResult::value(value_type);
        self.check_method_value(method, initializer, Some(binding), type_of)
            .map_err(|error| {
                if error.kind
                    == SourceTraitImplementationErrorKind::TraitMethodParameterResultMismatch
                {
                    SourceTraitImplementationError {
                        kind:
                            SourceTraitImplementationErrorKind::MethodLocalInitializerTypeMismatch,
                        ..error
                    }
                } else {
                    error
                }
            })?;
        Ok(binding)
    }

    fn check_method_branch(
        &self,
        method: &TraitMethodSignature<'source>,
        branch: TraitMethodBranch<'source>,
        result: Option<SourceMethodResult<'source>>,
        may_execute: bool,
        type_of: impl Fn(
            TypeRef<'source>,
        ) -> Result<
            Option<SourceMethodBodyType<'source>>,
            SourceTraitImplementationError,
        >,
    ) -> Result<(), SourceTraitImplementationError> {
        let value = match branch {
            TraitMethodBranch::Value(value) => {
                self.check_method_value(method, value, result, type_of)?;
                value
            }
            TraitMethodBranch::TypedLocal {
                ty,
                initializer,
                return_span,
            } => {
                let binding = self.check_method_local_binding(method, ty, initializer, type_of)?;
                if !result
                    .is_some_and(|result| result.accepts_returned_value(binding, &self.type_shapes))
                {
                    return Err(SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::MethodLocalResultTypeMismatch,
                        span: return_span,
                    });
                }
                initializer
            }
        };
        if may_execute {
            Self::check_method_divisor(value)?;
        }
        Ok(())
    }

    fn check_method_body(
        &self,
        method: &TraitMethodSignature<'source>,
        result: Option<SourceMethodResult<'source>>,
        type_of: impl Fn(
            TypeRef<'source>,
        ) -> Result<
            Option<SourceMethodBodyType<'source>>,
            SourceTraitImplementationError,
        >,
    ) -> Result<(), SourceTraitImplementationError> {
        match method.body.unwrap() {
            TraitMethodBody::Branch(branch) => {
                self.check_method_branch(method, branch, result, true, type_of)
            }
            TraitMethodBody::Conditional {
                if_span,
                condition,
                then_branch,
                else_branch,
            } => {
                let boolean = SourceMethodResult::value(SourceMethodBodyType::Concrete("bool"));
                let condition_value = self
                    .check_method_value(method, condition, Some(boolean), &type_of)
                    .map_err(|error| match condition {
                        TraitMethodValue::Comparison(_) | TraitMethodValue::Logical { .. } => error,
                        _ => SourceTraitImplementationError {
                            kind: SourceTraitImplementationErrorKind::NonBooleanMethodCondition,
                            span: condition.span(),
                        },
                    })?;
                let then_may_execute = condition_value != Some(false);
                if let Some(else_branch) = else_branch {
                    let else_may_execute = condition_value != Some(true);
                    self.check_method_branch(
                        method,
                        then_branch,
                        result,
                        then_may_execute,
                        &type_of,
                    )?;
                    return self.check_method_branch(
                        method,
                        else_branch,
                        result,
                        else_may_execute,
                        type_of,
                    );
                }
                let unit = SourceMethodResult::value(SourceMethodBodyType::Concrete("()"));
                if !result.is_some_and(|result| result.satisfies(unit)) {
                    return Err(SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::MissingMethodConditionalElse,
                        span: if_span,
                    });
                }
                self.check_method_branch(method, then_branch, Some(unit), then_may_execute, type_of)
            }
        }
    }

    fn check_method_body_input(
        method: &TraitMethodSignature<'source>,
        source: TraitMethodBodyInput,
        span: Span,
        type_of: impl FnOnce(
            TypeRef<'source>,
        ) -> Result<
            Option<SourceMethodBodyType<'source>>,
            SourceTraitImplementationError,
        >,
    ) -> Result<(SourceMethodType<'source>, u16), SourceTraitImplementationError> {
        let (source_type, lifetime_bit) = match source {
            TraitMethodBodyInput::Receiver => {
                let ty = TypeRef { text: "Self", span };
                let receiver_type = match method.receiver.unwrap() {
                    TraitMethodReceiver::Value => {
                        Self::check_method_parameter_type(type_of(ty)?, span)
                            .map(SourceMethodType::Value)
                    }
                    TraitMethodReceiver::Borrowed { mutable, lifetime } => {
                        Self::check_method_borrowed_type(
                            ty,
                            mutable,
                            lifetime.map(canonical_lifetime_name) == Some("static"),
                            type_of,
                        )
                    }
                };
                (receiver_type, METHOD_RECEIVER_LIFETIME_BIT)
            }
            TraitMethodBodyInput::Parameter(index) => (
                Self::check_method_input_type(method.parameter_types()[index].unwrap(), type_of),
                1 << index,
            ),
        };
        let source_type =
            source_type.map_err(|error| SourceTraitImplementationError { span, ..error })?;
        Ok((source_type, lifetime_bit))
    }

    fn method_integer_literal_error(span: Span) -> SourceTraitImplementationError {
        SourceTraitImplementationError {
            kind: SourceTraitImplementationErrorKind::InvalidIntegerDefaultMethodLiteral,
            span,
        }
    }

    fn parse_method_integer_literal(
        literal: &str,
        span: Span,
    ) -> Result<crate::ExpressionTree<'_, 4>, SourceTraitImplementationError> {
        crate::ExpressionParser::new(literal)
            .parse()
            .map_err(|_| Self::method_integer_literal_error(span))
    }

    fn evaluate_method_integer_literal(
        literal: &str,
        span: Span,
        ty: crate::IntegerType,
    ) -> Result<u128, SourceTraitImplementationError> {
        let value = Self::parse_method_integer_literal(literal, span)?;
        crate::semantics::evaluate_closed_integer(&value, ty)
            .map_err(|_| Self::method_integer_literal_error(span))
    }

    fn compare_method_integer_literals(
        (left_literal, left_span): (&str, Span),
        (right_literal, right_span): (&str, Span),
    ) -> Result<core::cmp::Ordering, SourceTraitImplementationError> {
        let left_value = Self::parse_method_integer_literal(left_literal, left_span)?;
        let right_value = Self::parse_method_integer_literal(right_literal, right_span)?;
        let declared_type = |value: &crate::ExpressionTree<'_, 4>| {
            value
                .nodes()
                .iter()
                .flatten()
                .find_map(|node| match node.kind {
                    crate::ExprKind::Integer(literal) => {
                        literal.suffix.and_then(crate::IntegerType::from_name)
                    }
                    _ => None,
                })
        };
        let ty = declared_type(&left_value)
            .or_else(|| declared_type(&right_value))
            .unwrap_or(crate::IntegerType::I32);
        let left = crate::semantics::evaluate_closed_integer(&left_value, ty)
            .map_err(|_| Self::method_integer_literal_error(left_span))?;
        let right = crate::semantics::evaluate_closed_integer(&right_value, ty)
            .map_err(|_| Self::method_integer_literal_error(right_span))?;
        let sign_bit = if ty.is_signed() {
            let bits = ty
                .bits(crate::TargetLayout::X86_64.pointer_bits())
                .ok_or_else(|| Self::method_integer_literal_error(left_span))?;
            1u128 << (bits - 1)
        } else {
            0
        };
        // Flipping the sign bit sorts negative values before non-negative values.
        Ok((left ^ sign_bit).cmp(&(right ^ sign_bit)))
    }

    fn parse_method_scalar_literal(
        literal: &str,
        span: Span,
    ) -> Result<(&'static str, u32), SourceTraitImplementationError> {
        let invalid = || SourceTraitImplementationError {
            kind: SourceTraitImplementationErrorKind::InvalidTraitMethodScalarLiteral,
            span,
        };
        let value = crate::ExpressionParser::<1>::new(literal)
            .parse()
            .map_err(|_| invalid())?;
        let [Some(expression)] = value.nodes() else {
            return Err(invalid());
        };
        match expression.kind {
            crate::ExprKind::Bool(value) => Ok(("bool", u32::from(value))),
            crate::ExprKind::Char(value) => Ok(("char", value)),
            crate::ExprKind::ByteChar(value) => Ok(("u8", u32::from(value))),
            _ => Err(invalid()),
        }
    }

    fn check_method_scalar_literal(
        literal: &str,
        span: Span,
        expected: Option<&str>,
    ) -> Result<u32, SourceTraitImplementationError> {
        let (ty, value) = Self::parse_method_scalar_literal(literal, span)?;
        if expected != Some(ty) {
            return Err(SourceTraitImplementationError {
                kind: SourceTraitImplementationErrorKind::TraitMethodScalarLiteralResultMismatch,
                span,
            });
        }
        Ok(value)
    }

    fn check_method_comparison(
        method: &TraitMethodSignature<'source>,
        comparison: TraitMethodBinaryExpression<'source>,
        type_of: impl Fn(
            TypeRef<'source>,
        ) -> Result<
            Option<SourceMethodBodyType<'source>>,
            SourceTraitImplementationError,
        >,
    ) -> Result<Option<bool>, SourceTraitImplementationError> {
        let unsupported = |span| SourceTraitImplementationError {
            kind: SourceTraitImplementationErrorKind::UnsupportedTraitMethodComparisonInputs,
            span,
        };
        let input_name = |source, span| {
            let (ty, _) = Self::check_method_body_input(method, source, span, &type_of)?;
            match ty {
                SourceMethodType::Value(SourceMethodBodyType::Concrete(name))
                    if is_simple_method_value_type(name) =>
                {
                    Ok(name)
                }
                _ => Err(unsupported(span)),
            }
        };
        let ordering = match (comparison.left, comparison.right) {
            (
                TraitMethodBinaryOperand::Input {
                    source: left,
                    span: left_span,
                },
                TraitMethodBinaryOperand::Input {
                    source: right,
                    span: right_span,
                },
            ) => {
                if input_name(left, left_span)? != input_name(right, right_span)? {
                    return Err(unsupported(right_span));
                }
                None
            }
            (
                TraitMethodBinaryOperand::Input {
                    source: input,
                    span: input_span,
                },
                TraitMethodBinaryOperand::Integer { literal, span },
            )
            | (
                TraitMethodBinaryOperand::Integer { literal, span },
                TraitMethodBinaryOperand::Input {
                    source: input,
                    span: input_span,
                },
            ) => {
                let ty = crate::IntegerType::from_name(input_name(input, input_span)?)
                    .ok_or(unsupported(span))?;
                Self::evaluate_method_integer_literal(literal, span, ty)?;
                None
            }
            (
                TraitMethodBinaryOperand::Input {
                    source: input,
                    span: input_span,
                },
                TraitMethodBinaryOperand::ScalarLiteral { literal, span },
            )
            | (
                TraitMethodBinaryOperand::ScalarLiteral { literal, span },
                TraitMethodBinaryOperand::Input {
                    source: input,
                    span: input_span,
                },
            ) => {
                let expected = input_name(input, input_span)?;
                Self::check_method_scalar_literal(literal, span, Some(expected))?;
                None
            }
            (
                TraitMethodBinaryOperand::Integer {
                    literal: left,
                    span: left_span,
                },
                TraitMethodBinaryOperand::Integer {
                    literal: right,
                    span: right_span,
                },
            ) => Some(Self::compare_method_integer_literals(
                (left, left_span),
                (right, right_span),
            )?),
            (
                TraitMethodBinaryOperand::ScalarLiteral {
                    literal: left,
                    span: left_span,
                },
                TraitMethodBinaryOperand::ScalarLiteral {
                    literal: right,
                    span: right_span,
                },
            ) => {
                let (ty, left) = Self::parse_method_scalar_literal(left, left_span)?;
                let right = Self::check_method_scalar_literal(right, right_span, Some(ty))?;
                Some(left.cmp(&right))
            }
            (
                TraitMethodBinaryOperand::ScalarLiteral {
                    literal: scalar,
                    span: scalar_span,
                },
                TraitMethodBinaryOperand::Integer { literal, span },
            )
            | (
                TraitMethodBinaryOperand::Integer { literal, span },
                TraitMethodBinaryOperand::ScalarLiteral {
                    literal: scalar,
                    span: scalar_span,
                },
            ) => {
                let (scalar_type, scalar) = Self::parse_method_scalar_literal(scalar, scalar_span)?;
                let ty = crate::IntegerType::from_name(scalar_type).ok_or(unsupported(span))?;
                let integer = Self::evaluate_method_integer_literal(literal, span, ty)?;
                let ordering = u128::from(scalar).cmp(&integer);
                let ordering = if matches!(comparison.left, TraitMethodBinaryOperand::Integer { .. }) {
                    ordering.reverse()
                } else {
                    ordering
                };
                Some(ordering)
            }
        };
        let Some(ordering) = ordering else {
            return Ok(None);
        };
        let value = match comparison.operator {
            crate::BinaryOperator::Equal => ordering.is_eq(),
            crate::BinaryOperator::NotEqual => !ordering.is_eq(),
            crate::BinaryOperator::Less => ordering.is_lt(),
            crate::BinaryOperator::LessEqual => !ordering.is_gt(),
            crate::BinaryOperator::Greater => ordering.is_gt(),
            crate::BinaryOperator::GreaterEqual => !ordering.is_lt(),
            _ => return Err(unsupported(comparison.span)),
        };
        Ok(Some(value))
    }

    fn check_method_arithmetic(
        method: &TraitMethodSignature<'source>,
        expression: TraitMethodBinaryExpression<'source>,
        result_type: Option<&'source str>,
        type_of: impl Fn(
            TypeRef<'source>,
        ) -> Result<
            Option<SourceMethodBodyType<'source>>,
            SourceTraitImplementationError,
        >,
    ) -> Result<(), SourceTraitImplementationError> {
        let unsupported = SourceTraitImplementationError {
            kind: SourceTraitImplementationErrorKind::TraitMethodArithmeticRequiresMatchingNumericTypes,
            span: expression.span,
        };
        let result_type = result_type.ok_or(unsupported)?;
        let integer_type = crate::IntegerType::from_name(result_type);
        if (integer_type.is_none() && !matches!(result_type, "f32" | "f64"))
            || (!matches!(expression.left, TraitMethodBinaryOperand::Input { .. })
                && !matches!(expression.right, TraitMethodBinaryOperand::Input { .. }))
        {
            return Err(unsupported);
        }
        let required = SourceMethodType::Value(SourceMethodBodyType::Concrete(result_type));
        for operand in [expression.left, expression.right] {
            match operand {
                TraitMethodBinaryOperand::Input { source, span } => {
                    let (ty, _) = Self::check_method_body_input(method, source, span, &type_of)?;
                    if ty != required {
                        return Err(unsupported);
                    }
                }
                TraitMethodBinaryOperand::Integer { literal, span } => {
                    Self::evaluate_method_integer_literal(
                        literal,
                        span,
                        integer_type.ok_or(unsupported)?,
                    )?;
                }
                TraitMethodBinaryOperand::ScalarLiteral { literal, span } => {
                    Self::check_method_scalar_literal(literal, span, Some(result_type))?;
                }
            }
        }
        Ok(())
    }

    fn check_method_divisor(
        value: TraitMethodValue<'source>,
    ) -> Result<(), SourceTraitImplementationError> {
        let TraitMethodValue::Arithmetic(expression) = value else {
            return Ok(());
        };
        if !matches!(
            expression.operator,
            crate::BinaryOperator::Divide | crate::BinaryOperator::Remainder
        ) {
            return Ok(());
        }
        let zero_span = match expression.right {
            TraitMethodBinaryOperand::Input { .. } => None,
            TraitMethodBinaryOperand::Integer { literal, span } => {
                let value = Self::parse_method_integer_literal(literal, span)?;
                value
                    .nodes()
                    .iter()
                    .flatten()
                    .find_map(|node| match node.kind {
                        crate::ExprKind::Integer(integer) if integer.value == 0 => Some(span),
                        _ => None,
                    })
            }
            TraitMethodBinaryOperand::ScalarLiteral { literal, span } => {
                (Self::parse_method_scalar_literal(literal, span)?.1 == 0).then_some(span)
            }
        };
        if let Some(span) = zero_span {
            return Err(SourceTraitImplementationError {
                kind: SourceTraitImplementationErrorKind::ZeroMethodArithmeticDivisor,
                span,
            });
        }
        Ok(())
    }

    fn check_method_logical_operand(
        method: &TraitMethodSignature<'source>,
        operand: TraitMethodLogicalOperand<'source>,
        type_of: impl Fn(
            TypeRef<'source>,
        ) -> Result<
            Option<SourceMethodBodyType<'source>>,
            SourceTraitImplementationError,
        >,
    ) -> Result<Option<bool>, SourceTraitImplementationError> {
        let span = match operand {
            TraitMethodLogicalOperand::Comparison(comparison) => {
                return Self::check_method_comparison(method, comparison, type_of);
            }
            TraitMethodLogicalOperand::Value(TraitMethodBinaryOperand::ScalarLiteral {
                literal,
                span,
            }) => {
                let value = Self::check_method_scalar_literal(literal, span, Some("bool"))?;
                return Ok(Some(value != 0));
            }
            TraitMethodLogicalOperand::Value(TraitMethodBinaryOperand::Input { source, span }) => {
                let (ty, _) = Self::check_method_body_input(method, source, span, type_of)?;
                if ty == SourceMethodType::Value(SourceMethodBodyType::Concrete("bool")) {
                    return Ok(None);
                }
                span
            }
            TraitMethodLogicalOperand::Value(TraitMethodBinaryOperand::Integer {
                span, ..
            }) => span,
        };
        Err(SourceTraitImplementationError {
            kind: SourceTraitImplementationErrorKind::TraitMethodLogicalRequiresBooleanOperands,
            span,
        })
    }

    fn check_method_value(
        &self,
        method: &TraitMethodSignature<'source>,
        value: TraitMethodValue<'source>,
        result: Option<SourceMethodResult<'source>>,
        type_of: impl Fn(
            TypeRef<'source>,
        ) -> Result<
            Option<SourceMethodBodyType<'source>>,
            SourceTraitImplementationError,
        >,
    ) -> Result<Option<bool>, SourceTraitImplementationError> {
        let concrete_result = result.and_then(|result| match result.ty {
            SourceMethodType::Value(value) => value.concrete_name(),
            SourceMethodType::Borrowed { .. } => None,
        });
        match value {
            TraitMethodValue::Unit(span) => {
                if !concrete_result.is_some_and(crate::parser::is_unit_type) {
                    return Err(SourceTraitImplementationError {
                        kind:
                            SourceTraitImplementationErrorKind::NoopDefaultMethodRequiresUnitResult,
                        span,
                    });
                }
            }
            TraitMethodValue::Integer { literal, span } => {
                let ty = concrete_result.and_then(crate::IntegerType::from_name).ok_or(
                    SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::IntegerDefaultMethodRequiresIntegerResult,
                        span,
                    },
                )?;
                Self::evaluate_method_integer_literal(literal, span, ty)?;
            }
            TraitMethodValue::ScalarLiteral { literal, span } => {
                let value = Self::check_method_scalar_literal(literal, span, concrete_result)?;
                if concrete_result == Some("bool") {
                    return Ok(Some(value != 0));
                }
            }
            TraitMethodValue::Arithmetic(expression) => {
                Self::check_method_arithmetic(method, expression, concrete_result, type_of)?;
            }
            TraitMethodValue::Comparison(comparison) => {
                let value = Self::check_method_comparison(method, comparison, type_of)?;
                if concrete_result != Some("bool") {
                    return Err(SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::TraitMethodComparisonRequiresBooleanResult,
                        span: comparison.span,
                    });
                }
                return Ok(value);
            }
            TraitMethodValue::Logical {
                left,
                right,
                span,
                operator,
            } => {
                let left = Self::check_method_logical_operand(method, left, &type_of)?;
                let right = Self::check_method_logical_operand(method, right, type_of)?;
                if concrete_result != Some("bool") {
                    return Err(SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::TraitMethodLogicalRequiresBooleanResult,
                        span,
                    });
                }
                use crate::BinaryOperator::{LogicalAnd, LogicalOr};
                return Ok(match (operator, left, right) {
                    (LogicalAnd, Some(false), _) | (LogicalAnd, _, Some(false)) => Some(false),
                    (LogicalAnd, Some(true), Some(true)) => Some(true),
                    (LogicalOr, Some(true), _) | (LogicalOr, _, Some(true)) => Some(true),
                    (LogicalOr, Some(false), Some(false)) => Some(false),
                    _ => None,
                });
            }
            TraitMethodValue::Input { source, span }
            | TraitMethodValue::UnaryInput { source, span, .. } => {
                let (mut source_type, lifetime_bit) =
                    Self::check_method_body_input(method, source, span, type_of)?;
                if let TraitMethodValue::UnaryInput { operator, .. } = value {
                    let name = match source_type {
                        SourceMethodType::Value(SourceMethodBodyType::Concrete(name))
                        | SourceMethodType::Borrowed {
                            pointee: SourceMethodBodyType::Concrete(name),
                            mutable: false,
                            ..
                        } => Some(name),
                        _ => None,
                    };
                    let integer = name.and_then(crate::IntegerType::from_name);
                    let (supported, kind) = match operator {
                        TraitMethodUnaryOp::Not => (
                            name == Some("bool") || integer.is_some(),
                            SourceTraitImplementationErrorKind::UnsupportedTraitMethodNotInput,
                        ),
                        TraitMethodUnaryOp::Negate => (
                            matches!(name, Some("f32" | "f64"))
                                || integer.is_some_and(crate::IntegerType::is_signed),
                            SourceTraitImplementationErrorKind::UnsupportedTraitMethodNegateInput,
                        ),
                    };
                    let Some(name) = name.filter(|_| supported) else {
                        return Err(SourceTraitImplementationError { kind, span });
                    };
                    source_type = SourceMethodType::Value(SourceMethodBodyType::Concrete(name));
                }
                let input = SourceMethodResult::with_inputs(source_type, lifetime_bit);
                if !result
                    .is_some_and(|result| result.accepts_returned_value(input, &self.type_shapes))
                {
                    return Err(SourceTraitImplementationError {
                        kind:
                            SourceTraitImplementationErrorKind::TraitMethodParameterResultMismatch,
                        span,
                    });
                }
            }
        }
        Ok(None)
    }

    fn associated_constant_type(
        &self,
        constant: &TraitAssociatedConstant<'source>,
        parameters: &[Option<&'source str>],
        arguments: &[Option<BoundTraitGoalType>],
        self_type: Option<BoundTraitGoalType>,
    ) -> Result<&'source str, SourceTraitImplementationError> {
        let concrete_name = |bound| match bound {
            BoundTraitGoalType::Concrete(id) => self.types[id.get() as usize].map(|ty| ty.name),
            BoundTraitGoalType::Parameter(_) => None,
        };
        let parameter_name = source_parameter_name(constant.ty.text);
        let ty = if is_source_self_type(constant.ty.text) {
            self_type.and_then(concrete_name)
        } else if let Some(index) = parameters
            .iter()
            .position(|parameter| *parameter == Some(parameter_name))
        {
            arguments
                .get(index)
                .copied()
                .flatten()
                .and_then(concrete_name)
        } else if object_argument_uses_parameter(constant.ty.text, parameters) {
            None
        } else {
            self.canonical_type_name(constant.ty.text)
        };
        Self::require_associated_constant_scalar(ty, constant.ty.span)
    }

    fn require_associated_constant_scalar(
        ty: Option<&'source str>,
        span: Span,
    ) -> Result<&'source str, SourceTraitImplementationError> {
        ty.filter(|ty| {
            matches!(*ty, "()" | "bool" | "char") || crate::IntegerType::from_name(ty).is_some()
        })
        .ok_or(SourceTraitImplementationError {
            kind: SourceTraitImplementationErrorKind::UnsupportedAssociatedConstantType,
            span,
        })
    }

    fn check_associated_constant_initializer(
        constant: &TraitAssociatedConstant<'source>,
        ty: &str,
    ) -> Result<(), SourceTraitImplementationError> {
        let Some((initializer, span)) = constant.initializer else {
            return Ok(());
        };
        let error = SourceTraitImplementationError {
            kind: SourceTraitImplementationErrorKind::InvalidAssociatedConstantInitializer,
            span,
        };
        let expression = crate::ExpressionParser::<4>::new(initializer)
            .parse()
            .map_err(|_| error)?;
        let valid = match (
            ty,
            expression
                .expression(expression.root())
                .map(|expr| expr.kind),
        ) {
            ("()", Some(crate::ExprKind::Unit))
            | ("bool", Some(crate::ExprKind::Bool(_)))
            | ("char", Some(crate::ExprKind::Char(_)))
            | ("u8", Some(crate::ExprKind::ByteChar(_))) => true,
            _ => crate::IntegerType::from_name(ty).is_some_and(|ty| {
                crate::semantics::evaluate_closed_integer(&expression, ty).is_ok()
            }),
        };
        if !valid {
            return Err(error);
        }
        Ok(())
    }

    fn check_implementation_constants(
        &self,
        declaration: &crate::parser::TraitDeclaration<'source>,
        implementation: &crate::TraitImplementation<'source>,
        bound_owner: BoundImplementedTraitGoal,
        owner: Option<ImplementedTraitGoal>,
        traits: &SourceTraitDeclarationTable<'source>,
    ) -> Result<(), SourceTraitImplementationError> {
        let declared = declaration.associated_constants();
        let provided = implementation.associated_constants();
        let project = |ty: TypeRef<'source>, parameters: &[Option<&'source str>]| {
            let resolved = self.concrete_method_type(ty, owner, parameters, traits)?;
            Self::require_associated_constant_scalar(resolved, ty.span)
        };
        for constant in provided.iter().flatten() {
            let expected = declared
                .iter()
                .flatten()
                .find(|candidate| candidate.name == constant.name)
                .ok_or(SourceTraitImplementationError {
                    kind: SourceTraitImplementationErrorKind::UnknownAssociatedConstant,
                    span: constant.name_span,
                })?;
            let expected_type = if source_method_projection(expected.ty).is_some() {
                project(expected.ty, declaration.generic_parameters())?
            } else {
                self.associated_constant_type(
                    expected,
                    declaration.generic_parameters(),
                    bound_owner.arguments(),
                    Some(bound_owner.self_type),
                )?
            };
            let actual_type = if implementation.generic_parameter_count() == 0
                && source_method_projection(constant.ty).is_some()
            {
                project(constant.ty, &[])?
            } else {
                self.associated_constant_type(
                    constant,
                    implementation.generic_parameters(),
                    &[],
                    Some(bound_owner.self_type),
                )?
            };
            Self::check_associated_constant_initializer(constant, actual_type)?;
            if expected_type != actual_type {
                return Err(SourceTraitImplementationError {
                    kind: SourceTraitImplementationErrorKind::AssociatedConstantTypeMismatch,
                    span: constant.ty.span,
                });
            }
        }
        if declared.iter().flatten().any(|constant| {
            constant.initializer.is_none()
                && !provided
                    .iter()
                    .flatten()
                    .any(|item| item.name == constant.name)
        }) {
            return Err(SourceTraitImplementationError {
                kind: SourceTraitImplementationErrorKind::MissingAssociatedConstant,
                span: implementation.trait_name_span,
            });
        }
        Ok(())
    }

    fn check_trait_declaration_items<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
        &self,
        module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
        traits: &SourceTraitDeclarationTable<'source>,
    ) -> Result<(), SourceTraitImplementationError> {
        for item in module.items().iter().flatten() {
            let Item::Trait(source) = item else { continue };
            let declaration = traits.get(source.name).unwrap();
            for constant in source.associated_constants().iter().flatten() {
                if constant.initializer.is_none()
                    && (is_source_self_type(constant.ty.text)
                        || source
                            .generic_parameters()
                            .contains(&Some(source_parameter_name(constant.ty.text)))
                        || source_method_projection(constant.ty).is_some())
                {
                    continue;
                }
                let ty = self.associated_constant_type(
                    constant,
                    source.generic_parameters(),
                    &[],
                    None,
                )?;
                Self::check_associated_constant_initializer(constant, ty)?;
            }
            for method in source.methods().iter().flatten() {
                if method.body.is_none() {
                    continue;
                }
                if method.receiver == Some(TraitMethodReceiver::Value)
                    && !declaration.self_requires_sized
                    && method.receiver_bound.is_none()
                {
                    return Err(SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::UnsizedByValueMethodReceiver,
                        span: method.name_span,
                    });
                }
                let type_of = |ty| self.default_method_body_type(ty, method, &declaration, traits);
                let result = Self::check_method_result_type(method, type_of)?;
                self.check_method_body(method, result, type_of)?;
            }
        }
        Ok(())
    }

    fn default_method_body_type(
        &self,
        ty: TypeRef<'source>,
        method: &crate::parser::TraitMethodSignature<'source>,
        declaration: &SourceTraitDeclaration<'source>,
        traits: &SourceTraitDeclarationTable<'source>,
    ) -> Result<Option<SourceMethodBodyType<'source>>, SourceTraitImplementationError> {
        let parameters = declaration.generic_parameters();
        if let Some(projection) = source_method_projection(ty) {
            let goal_error = |kind| SourceTraitImplementationError {
                kind: SourceTraitImplementationErrorKind::Goal(kind),
                span: projection.member().span,
            };
            let universe = TraitUniverseIndex::ROOT.next().map_err(goal_error)?;
            let owner = declaration.symbolic_goal(universe).map_err(goal_error)?;
            let scope = self
                .source_trait_assumptions(&[Some(owner)], &[], traits)
                .map_err(goal_error)?;
            let (goal, associated) =
                self.resolve_method_projection(projection, owner, parameters, &scope, traits)?;
            let sized = traits
                .get_associated_type_by_id(associated)
                .unwrap()
                .requires_sized;
            return Ok(Some(SourceMethodBodyType::Projection {
                goal,
                associated,
                sized,
            }));
        }

        let name = source_parameter_name(ty.text);
        let parameter = |sized| Ok(Some(SourceMethodBodyType::Parameter { name, sized }));
        if is_source_self_type(ty.text) {
            return parameter(declaration.self_requires_sized || method.receiver_bound.is_some());
        }
        if method.generic_parameters().contains(&Some(name)) {
            return parameter(true);
        }
        if let Some(index) = parameters
            .iter()
            .position(|parameter| *parameter == Some(name))
        {
            return parameter(declaration.parameter_requires_sized(index));
        }
        if object_argument_uses_parameter(ty.text, parameters)
            || object_argument_uses_parameter(ty.text, method.generic_parameters())
        {
            return Ok(None);
        }
        let sequence = self
            .get_type(ty.text)
            .and_then(|ty| self.method_sequence_type(ty.id));
        Ok(sequence.or_else(|| {
            self.canonical_type_name(ty.text)
                .map(SourceMethodBodyType::Concrete)
        }))
    }

    fn check_trait_associated_type_uses<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
        &self,
        module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
        traits: &SourceTraitDeclarationTable<'source>,
    ) -> Result<(), SourceTraitImplementationError> {
        for item in module.items().iter().flatten() {
            let Item::Trait(source) = item else { continue };
            let uses = source.methods().iter().flatten().flat_map(|method| {
                let requires_sized = method.receiver_bound.is_some();
                method.non_receiver_types().filter_map(move |ty| {
                    source_method_projection(ty.referent_or_self())
                        .map(|projection| (projection, requires_sized))
                })
            });
            let constant_uses =
                source
                    .associated_constants()
                    .iter()
                    .flatten()
                    .filter_map(|constant| {
                        source_method_projection(constant.ty).map(|projection| (projection, false))
                    });
            let mut uses = uses.chain(constant_uses).peekable();
            if uses.peek().is_none() {
                continue;
            }
            let declaration = traits.get(source.name).unwrap();
            let error = |kind| SourceTraitImplementationError {
                kind: SourceTraitImplementationErrorKind::Goal(kind),
                span: source.name_span,
            };
            let universe = TraitUniverseIndex::ROOT.next().map_err(error)?;
            let owner = declaration.symbolic_goal(universe).map_err(error)?;
            let scope = self
                .source_trait_assumptions(&[Some(owner)], &[], traits)
                .map_err(error)?;
            for (projection, method_requires_sized) in uses {
                let member = projection.member();
                let (_, associated) = self.resolve_method_projection(
                    projection,
                    owner,
                    declaration.generic_parameters(),
                    &scope,
                    traits,
                )?;
                let associated = traits.get_associated_type_by_id(associated).unwrap();
                if associated.receiver_requires_sized
                    && !method_requires_sized
                    && !declaration.self_requires_sized
                {
                    return Err(SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::UnsizedAssociatedReceiver,
                        span: member.span,
                    });
                }
            }
        }
        Ok(())
    }

    fn resolve_method_projection(
        &self,
        projection: SourceMethodProjection<'source>,
        owner: ImplementedTraitGoal,
        parameters: &[Option<&str>],
        scope: &TraitProofAssumptions,
        traits: &SourceTraitDeclarationTable<'source>,
    ) -> Result<(ImplementedTraitGoal, TraitAssociatedTypeId), SourceTraitImplementationError> {
        match projection {
            SourceMethodProjection::Shorthand(member) => {
                scope.resolve_associated_member(owner.self_type, member, traits)
            }
            SourceMethodProjection::Qualified(projection) => self
                .resolve_qualified_method_projection(&projection, owner, parameters, scope, traits),
        }
    }

    fn resolve_qualified_method_projection(
        &self,
        projection: &crate::TraitProjectionTypeRef<'source>,
        owner: ImplementedTraitGoal,
        parameters: &[Option<&str>],
        scope: &TraitProofAssumptions,
        traits: &SourceTraitDeclarationTable<'source>,
    ) -> Result<(ImplementedTraitGoal, TraitAssociatedTypeId), SourceTraitImplementationError> {
        let error = |kind| SourceTraitImplementationError {
            kind,
            span: projection.trait_name_span,
        };
        let target = traits
            .get(projection.trait_name)
            .ok_or_else(|| error(SourceTraitImplementationErrorKind::UnknownTrait))?;
        if !target.supports_argument_count(projection.trait_argument_count()) {
            return Err(error(
                SourceTraitImplementationErrorKind::WrongTraitArgumentCount,
            ));
        }
        let associated = traits
            .get_associated_type(target.id, projection.associated_type)
            .ok_or(SourceTraitImplementationError {
                kind: SourceTraitImplementationErrorKind::UnknownAssociatedType,
                span: projection.associated_type_span,
            })?;
        let goal = Self::lower_source_trait_goal(
            (projection.self_type, projection.trait_arguments()),
            owner,
            parameters,
            &target,
            &mut |ty| {
                self.get_type(ty.text)
                    .map(|ty| ty.id)
                    .ok_or_else(|| error(SourceTraitImplementationErrorKind::UnsupportedSelfType))
            },
            &|kind| error(SourceTraitImplementationErrorKind::Goal(kind)),
        )?;
        if !scope.implemented.contains(&Some(goal)) {
            return Err(error(
                SourceTraitImplementationErrorKind::UnsatisfiedMethodProjectionTraitBound,
            ));
        }
        Ok((goal, associated.id))
    }

    fn check_inherited_declaration_requirements(
        &self,
        declaration: &SourceTraitDeclaration<'source>,
        traits: &SourceTraitDeclarationTable<'source>,
    ) -> Result<(), SourceTraitImplementationError> {
        if !traits
            .declarations()
            .iter()
            .flatten()
            .any(|parent| parent.non_self_requirements().next().is_some())
        {
            return Ok(());
        }
        if declaration.supertraits().is_empty()
            && !declaration
                .where_predicates()
                .iter()
                .flatten()
                .any(|predicate| is_source_self_type(predicate.self_type().text))
        {
            return Ok(());
        }

        let span = declaration.name_span;
        let goal_error = |kind| SourceTraitImplementationError {
            kind: SourceTraitImplementationErrorKind::Goal(kind),
            span,
        };
        let universe = TraitUniverseIndex::ROOT.next().map_err(goal_error)?;
        let self_index = MAX_TRAIT_GENERIC_PARAMETERS;
        let owner = declaration.symbolic_goal(universe).map_err(goal_error)?;
        let mut assumptions = self
            .source_trait_assumptions(&[Some(owner)], &[], traits)
            .map_err(goal_error)?;
        let inherited_count = assumptions
            .implemented
            .iter()
            .map_while(Option::as_ref)
            .count();
        if !assumptions.implemented[1..inherited_count]
            .iter()
            .flatten()
            .any(|given| {
                traits
                    .get_by_id(given.trait_id)
                    .is_some_and(|parent| parent.non_self_requirements().next().is_some())
            })
        {
            return Ok(());
        }
        for predicate in declaration.non_self_requirements() {
            let requirement = self
                .lower_source_trait_requirement(predicate, owner, declaration, traits)
                .map_err(goal_error)?;
            assumptions
                .push_requirement(requirement)
                .map_err(goal_error)?;
        }
        self.elaborate_source_trait_assumptions(&mut assumptions, traits, inherited_count)
            .map_err(goal_error)?;
        let relaxed_sized = u16::from(declaration.relaxed_sized_parameters)
            | (u16::from(!declaration.self_requires_sized) << self_index);
        assumptions.relaxed_sized = Some((universe, relaxed_sized));
        let environment = self.rigid_projection_environment(&assumptions);
        for given in assumptions.implemented[1..inherited_count]
            .iter()
            .flatten()
            .copied()
        {
            let parent = traits
                .get_by_id(given.trait_id)
                .ok_or_else(|| goal_error(TraitGoalError::InvalidGoal))?;
            for predicate in parent.non_self_requirements() {
                let requirement = self
                    .lower_source_trait_requirement(predicate, given, &parent, traits)
                    .map_err(goal_error)?;
                if !requirement.is_proven(environment).map_err(goal_error)? {
                    return Err(SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::UnsatisfiedInheritedDeclarationRequirement,
                        span,
                    });
                }
            }
        }
        Ok(())
    }

    fn check_declaration_requirements(
        &self,
        implementation: GenericTraitImplementationId,
        span: Span,
        explicit_predicates: (usize, usize),
        traits: &SourceTraitDeclarationTable<'source>,
    ) -> Result<(), SourceTraitImplementationError> {
        let clause = self
            .generic_implementations
            .find(implementation)
            .unwrap()
            .implementation;
        let goal_error = |kind| SourceTraitImplementationError {
            kind: SourceTraitImplementationErrorKind::Goal(kind),
            span,
        };
        let unsatisfied = SourceTraitImplementationError {
            kind: SourceTraitImplementationErrorKind::UnsatisfiedDeclarationRequirements,
            span,
        };
        if clause.parameter_count() != 0 {
            return if self
                .prove_rigid_declaration_requirements(clause, explicit_predicates, traits)
                .map_err(goal_error)?
            {
                Ok(())
            } else {
                Err(unsatisfied)
            };
        }
        for premise in clause.premises().iter().flatten() {
            let Some(goal) = instantiate_concrete_bound_goal(*premise).map_err(goal_error)? else {
                continue;
            };
            let solution = solve_concrete_trait_goal_with_projection_environment(
                &self.implementations,
                &self.generic_implementations,
                &TraitWhereClauseDatabase::EMPTY,
                &self.associated_types,
                &self.generic_associated_types,
                goal,
            )
            .map_err(goal_error)?;
            if solution != TraitProofSolution::Proven {
                return Err(unsatisfied);
            }
        }
        for (projection, expected) in clause.projection_premises().iter().flatten() {
            let BoundTraitGoalType::Concrete(expected) = expected else {
                continue;
            };
            let Some(goal) =
                instantiate_concrete_bound_goal(projection.goal).map_err(goal_error)?
            else {
                continue;
            };
            let solution = normalize_concrete_trait_projection(
                &self.implementations,
                &self.generic_implementations,
                &TraitWhereClauseDatabase::EMPTY,
                &self.associated_types,
                &self.generic_associated_types,
                goal,
                projection.associated_type_id,
            )
            .map_err(goal_error)?;
            if solution != TraitProjectionSolution::Unique(*expected) {
                return Err(unsatisfied);
            }
        }
        Ok(())
    }

    fn prove_rigid_declaration_requirements(
        &self,
        clause: TraitWhereClause,
        explicit_predicates: (usize, usize),
        traits: &SourceTraitDeclarationTable<'source>,
    ) -> Result<bool, TraitGoalError> {
        let universe = TraitUniverseIndex::ROOT.next()?;
        let instantiated = clause.instantiate_rigid(universe)?;
        let (known_traits, required_traits) = instantiated
            .premises
            .predicates()
            .split_at(explicit_predicates.0);
        let (known_projections, required_projections) = instantiated
            .projection_premises
            .predicates()
            .split_at(explicit_predicates.1);
        if required_traits.is_empty() && required_projections.is_empty() {
            return Ok(true);
        }
        let mut assumptions =
            self.source_trait_assumptions(known_traits, known_projections, traits)?;
        assumptions.relaxed_sized = Some((universe, u16::from(clause.relaxed_sized)));
        let environment = self.rigid_projection_environment(&assumptions);
        for goal in required_traits.iter().flatten() {
            if environment.prove_rigid_goal(*goal)? != TraitProofSolution::Proven {
                return Ok(false);
            }
        }
        for projection in required_projections.iter().flatten() {
            let solution = environment.normalize_rigid_inner(
                ConcreteTraitProjectionGoal {
                    goal: projection.goal,
                    associated_type_id: projection.associated_type_id,
                },
                &mut [None; MAX_TRAIT_PROJECTION_DEPTH],
                0,
                &mut [None; MAX_TRAIT_PROOF_DEPTH],
                0,
            )?;
            if !matches!(solution, InferredProjectionValueSolution::Unique(value) if value == projection.expected)
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn resolve_associated_type_path(
        &self,
        owner: TraitWhereClause,
        path: (SourceAssociatedTypeReceiver, TypeRef<'source>),
        explicit_predicates: (usize, usize),
        traits: &SourceTraitDeclarationTable<'source>,
    ) -> Result<BoundTraitProjection, SourceTraitImplementationError> {
        let (receiver, member) = path;
        let goal_error = |kind| SourceTraitImplementationError {
            kind: SourceTraitImplementationErrorKind::Goal(kind),
            span: member.span,
        };
        let universe = TraitUniverseIndex::ROOT.next().map_err(goal_error)?;
        let instantiated = owner.instantiate_rigid(universe).map_err(goal_error)?;
        let (bound_receiver, rigid_receiver, scope) = match receiver {
            SourceAssociatedTypeReceiver::SelfType => (
                owner.consequence.self_type,
                instantiated.consequence.self_type,
                self.source_trait_assumptions(&[Some(instantiated.consequence)], &[], traits),
            ),
            SourceAssociatedTypeReceiver::Parameter(parameter) => (
                BoundTraitGoalType::Parameter(parameter),
                TraitGoalType::Placeholder(TraitPlaceholder::new(
                    universe,
                    TraitPlaceholderId::new(u32::from(parameter.get())),
                )),
                self.source_trait_assumptions(
                    &instantiated.premises.predicates()[..explicit_predicates.0],
                    &instantiated.projection_premises.predicates()[..explicit_predicates.1],
                    traits,
                ),
            ),
        };
        let scope = scope.map_err(goal_error)?;
        let (goal, associated) = scope.resolve_associated_member(rigid_receiver, member, traits)?;
        let mut bound = BoundImplementedTraitGoal::new(goal.trait_id, bound_receiver);
        for argument in goal.arguments().iter().flatten() {
            let argument = match argument {
                TraitGoalType::Concrete(ty) => BoundTraitGoalType::Concrete(*ty),
                TraitGoalType::Placeholder(placeholder)
                    if placeholder.universe == universe
                        && (placeholder.id.get() as usize) < owner.parameter_count() =>
                {
                    BoundTraitGoalType::Parameter(TraitGenericParameterId::new(
                        placeholder.id.get() as u8,
                    ))
                }
                _ => return Err(goal_error(TraitGoalError::InvalidGoal)),
            };
            bound.push_argument(argument).map_err(goal_error)?;
        }
        Ok(BoundTraitProjection::new(bound, associated))
    }

    fn record_object_argument_defaults(
        &mut self,
        traits: &SourceTraitDeclarationTable<'source>,
        resolve_module_length: &dyn Fn(&str) -> Option<u128>,
    ) -> Result<(), SourceTraitImplementationError> {
        for declaration in traits.declarations().iter().flatten() {
            for index in
                declaration.required_generic_parameter_count()..declaration.generic_parameter_count
            {
                let value = match declaration.object_argument_default(index) {
                    Some(SourceTraitSupertraitArgument::Concrete(ty)) => {
                        BoundTraitGoalType::Concrete(self.intern_type_at_depth(
                            ty,
                            traits,
                            resolve_module_length,
                            &[],
                            TraitObjectContext::Use,
                            0,
                        )?)
                    }
                    Some(SourceTraitSupertraitArgument::Parameter(parameter)) => {
                        BoundTraitGoalType::Parameter(TraitGenericParameterId::new(parameter))
                    }
                    Some(SourceTraitSupertraitArgument::SelfType) | None => continue,
                };
                self.object_argument_defaults[declaration.id.get() as usize][index] = Some(value);
            }
        }
        Ok(())
    }

    fn add_object_trait_proofs(
        &mut self,
        traits: &SourceTraitDeclarationTable<'source>,
    ) -> Result<(), SourceTraitImplementationError> {
        let parameterized = traits
            .declarations()
            .iter()
            .flatten()
            .filter(|declaration| declaration.generic_parameter_count != 0)
            .fold(0u64, |mask, declaration| {
                mask | (1u64 << declaration.id.get())
            });
        self.implementations.parameterized_object_trait_ids = parameterized;
        let embedded_objects = self.embedded_object_types();
        let mut dependencies = [0u64; MAX_SOURCE_TRAIT_TYPES];
        for (index, inherited) in dependencies.iter_mut().enumerate().take(self.type_count) {
            let Some(SourceTraitTypeShape::TraitObject {
                principal,
                arguments,
                bindings,
                bindings_by_owner,
            }) = self.type_shapes[index]
            else {
                continue;
            };
            let object_traits = self.implementations.object_trait_masks[index];
            if object_traits & parameterized == 0 && bindings[0].is_none() && bindings_by_owner == 0
            {
                continue;
            }
            let receiver = self.types[index].unwrap();
            let error = |kind| SourceTraitImplementationError {
                kind: SourceTraitImplementationErrorKind::Goal(kind),
                span: receiver.span,
            };
            let mut principal_goal =
                ImplementedTraitGoal::new(principal, TraitGoalType::Concrete(receiver.id));
            for argument in arguments.into_iter().flatten() {
                principal_goal
                    .push_argument(TraitGoalType::Concrete(argument))
                    .map_err(error)?;
            }
            let closure = self
                .source_trait_assumptions(&[Some(principal_goal)], &[], traits)
                .map_err(error)?;
            let mut install_binding = |projection, value: TraitTypeId| {
                *inherited |= embedded_objects[value.get() as usize];
                if object_traits != 0 {
                    let slot = self
                        .implementations
                        .object_associated_values
                        .iter_mut()
                        .find(|value| value.is_none())
                        .ok_or_else(|| error(TraitGoalError::TooManyAssociatedTypeValues))?;
                    *slot = Some((projection, value));
                }
                Ok(())
            };
            for (associated_type_id, value) in bindings.into_iter().flatten() {
                let associated = traits
                    .get_associated_type_by_id(associated_type_id)
                    .ok_or_else(|| error(TraitGoalError::InvalidGoal))?;
                let owner = associated.trait_id;
                let mut candidates = closure
                    .implemented
                    .iter()
                    .flatten()
                    .copied()
                    .filter(|goal| goal.trait_id == owner);
                let goal = candidates
                    .next()
                    .ok_or_else(|| error(TraitGoalError::InvalidGoal))?;
                if candidates.next().is_some() {
                    return Err(SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::AmbiguousTraitObjectAssociatedBinding,
                        span: receiver.span,
                    });
                }
                if !associated.receiver_requires_sized {
                    install_binding(
                        ConcreteTraitProjectionGoal {
                            goal,
                            associated_type_id,
                        },
                        value,
                    )?;
                }
            }
            for associated in traits
                .associated_types()
                .iter()
                .flatten()
                .filter(|associated| bindings_by_owner & (1u64 << associated.id.get()) != 0)
            {
                for goal in closure
                    .implemented
                    .iter()
                    .flatten()
                    .copied()
                    .filter(|goal| goal.trait_id == associated.trait_id)
                {
                    let projection = ConcreteTraitProjectionGoal {
                        goal,
                        associated_type_id: associated.id,
                    };
                    let Some(InferredProjectionValueSolution::Unique(TraitGoalType::Concrete(
                        value,
                    ))) = closure.projection_value(projection)
                    else {
                        return Err(error(TraitGoalError::InvalidGoal));
                    };
                    install_binding(projection, value)?;
                }
            }
            if object_traits == 0 {
                continue;
            }
            for goal in closure.implemented.iter().flatten().copied() {
                if goal.arguments().is_empty() {
                    continue;
                }
                for argument in goal.arguments().iter().flatten() {
                    if let TraitGoalType::Concrete(id) = argument {
                        *inherited |= embedded_objects[id.get() as usize];
                    }
                }
                push_distinct_trait_assumption(
                    &mut self.implementations.parameterized_object_goals,
                    goal,
                )
                .map_err(error)?;
            }
        }
        self.check_object_argument_cycles(&dependencies[..self.type_count])
    }

    fn embedded_object_types(&self) -> [u64; MAX_SOURCE_TRAIT_TYPES] {
        let mut embedded = [0u64; MAX_SOURCE_TRAIT_TYPES];
        // Structural types are interned after their component types.
        for (index, shape) in self.type_shapes[..self.type_count].iter().enumerate() {
            embedded[index] = match shape {
                Some(SourceTraitTypeShape::TraitObject { .. }) => 1u64 << index,
                Some(SourceTraitTypeShape::Tuple(fields)) => fields
                    .iter()
                    .flatten()
                    .fold(0, |mask, field| mask | embedded[field.get() as usize]),
                Some(
                    SourceTraitTypeShape::Array { element, .. }
                    | SourceTraitTypeShape::Slice { element }
                    | SourceTraitTypeShape::StaticReference {
                        pointee: element, ..
                    }
                    | SourceTraitTypeShape::RawPointer {
                        pointee: element, ..
                    },
                ) => embedded[element.get() as usize],
                Some(SourceTraitTypeShape::ScalarFunctionPointer { .. }) | None => 0,
            };
        }
        embedded
    }

    fn check_object_argument_cycles(
        &self,
        dependencies: &[u64],
    ) -> Result<(), SourceTraitImplementationError> {
        for (index, direct) in dependencies.iter().copied().enumerate() {
            let mut pending = direct;
            let mut visited = 0u64;
            while pending != 0 {
                let dependency = pending.trailing_zeros() as usize;
                if dependency == index {
                    return Err(SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::CyclicTraitObjectArgument,
                        span: self.types[index].unwrap().span,
                    });
                }
                visited |= 1u64 << dependency;
                pending = (pending | dependencies[dependency]) & !visited;
            }
        }
        Ok(())
    }

    fn source_trait_assumptions(
        &self,
        known_traits: &[Option<ImplementedTraitGoal>],
        known_projections: &[Option<InferredTraitProjectionEquality>],
        traits: &SourceTraitDeclarationTable<'source>,
    ) -> Result<TraitProofAssumptions, TraitGoalError> {
        let mut assumptions = TraitProofAssumptions::EMPTY;
        for goal in known_traits.iter().flatten().copied() {
            assumptions.push_implemented(goal)?;
        }
        for projection in known_projections.iter().flatten().copied() {
            assumptions.push_projection(projection)?;
        }
        self.elaborate_source_trait_assumptions(&mut assumptions, traits, 0)?;
        Ok(assumptions)
    }

    fn elaborate_source_trait_assumptions(
        &self,
        assumptions: &mut TraitProofAssumptions,
        traits: &SourceTraitDeclarationTable<'source>,
        start: usize,
    ) -> Result<(), TraitGoalError> {
        for index in start..assumptions.implemented.len() {
            let Some(given) = assumptions.implemented[index] else {
                break;
            };
            let declaration = traits
                .get_by_id(given.trait_id)
                .ok_or(TraitGoalError::InvalidGoal)?;
            for parent in declaration.supertraits().iter().flatten() {
                assumptions.push_implemented(self.lower_source_supertrait(parent, given)?)?;
            }
            for predicate in declaration.where_predicates().iter().flatten() {
                if !is_source_self_type(predicate.self_type().text) {
                    continue;
                }
                let requirement =
                    self.lower_source_trait_requirement(predicate, given, &declaration, traits)?;
                assumptions.push_requirement(requirement)?;
            }
        }
        Ok(())
    }

    fn lower_source_supertrait(
        &self,
        parent: &SourceTraitSupertrait<'source>,
        given: ImplementedTraitGoal,
    ) -> Result<ImplementedTraitGoal, TraitGoalError> {
        Self::lower_source_supertrait_with(
            parent,
            given,
            &mut |source| {
                self.get_type(source.text)
                    .map(|ty| ty.id)
                    .ok_or(TraitGoalError::InvalidGoal)
            },
            &|error| error,
        )
    }

    fn lower_source_supertrait_with<E>(
        parent: &SourceTraitSupertrait<'source>,
        given: ImplementedTraitGoal,
        resolve: &mut impl FnMut(TypeRef<'source>) -> Result<TraitTypeId, E>,
        error: &impl Fn(TraitGoalError) -> E,
    ) -> Result<ImplementedTraitGoal, E> {
        let mut goal = ImplementedTraitGoal::new(parent.trait_id, given.self_type);
        for argument in parent.arguments().iter().flatten() {
            let argument = match argument {
                SourceTraitSupertraitArgument::SelfType => given.self_type,
                SourceTraitSupertraitArgument::Parameter(index) => given.arguments()
                    [*index as usize]
                    .ok_or_else(|| error(TraitGoalError::InvalidGoal))?,
                SourceTraitSupertraitArgument::Concrete(source) => {
                    TraitGoalType::Concrete(resolve(*source)?)
                }
            };
            goal.push_argument(argument).map_err(error)?;
        }
        Ok(goal)
    }

    fn lower_source_trait_requirement(
        &self,
        predicate: &FunctionWherePredicate<'source>,
        given: ImplementedTraitGoal,
        declaration: &SourceTraitDeclaration<'source>,
        traits: &SourceTraitDeclarationTable<'source>,
    ) -> Result<LoweredSourceTraitRequirement, TraitGoalError> {
        let required = traits
            .get(predicate.trait_name())
            .ok_or(TraitGoalError::InvalidGoal)?;
        let mut resolve = |source: TypeRef<'source>| {
            self.get_type(source.text)
                .map(|ty| ty.id)
                .ok_or(TraitGoalError::InvalidGoal)
        };
        let goal = Self::lower_source_trait_goal(
            (predicate.self_type(), predicate.trait_arguments()),
            given,
            declaration.generic_parameters(),
            &required,
            &mut resolve,
            &|error| error,
        )?;
        if let FunctionWherePredicate::ProjectionEquality {
            associated_type,
            expected_type,
            ..
        } = predicate
        {
            let associated = traits
                .get_associated_type(required.id, associated_type)
                .ok_or(TraitGoalError::InvalidGoal)?;
            return Ok(LoweredSourceTraitRequirement::Projection(
                InferredTraitProjectionEquality {
                    goal,
                    associated_type_id: associated.id,
                    expected: Self::type_in_trait_assumption(
                        *expected_type,
                        given,
                        declaration.generic_parameters(),
                        &mut resolve,
                        &|error| error,
                    )?,
                },
            ));
        }
        Ok(LoweredSourceTraitRequirement::Implemented(goal))
    }

    fn lower_source_trait_goal<E>(
        source: (TypeRef<'source>, &[Option<TypeRef<'source>>]),
        given: ImplementedTraitGoal,
        parameters: &[Option<&str>],
        required: &SourceTraitDeclaration<'source>,
        resolve: &mut impl FnMut(TypeRef<'source>) -> Result<TraitTypeId, E>,
        error: &impl Fn(TraitGoalError) -> E,
    ) -> Result<ImplementedTraitGoal, E> {
        let (receiver, arguments) = source;
        let receiver = Self::type_in_trait_assumption(receiver, given, parameters, resolve, error)?;
        let mut goal = ImplementedTraitGoal::new(required.id, receiver);
        for argument in arguments.iter().flatten() {
            let argument =
                Self::type_in_trait_assumption(*argument, given, parameters, resolve, error)?;
            goal.push_argument(argument).map_err(error)?;
        }
        for index in arguments.len()..required.generic_parameter_count {
            let default = required.generic_parameter_defaults()[index]
                .ok_or_else(|| error(TraitGoalError::InvalidGoal))?;
            let argument = Self::type_in_trait_assumption(
                default,
                goal,
                required.generic_parameters(),
                resolve,
                error,
            )?;
            goal.push_argument(argument).map_err(error)?;
        }
        Ok(goal)
    }

    fn type_in_trait_assumption<E>(
        source: TypeRef<'source>,
        goal: ImplementedTraitGoal,
        parameters: &[Option<&str>],
        resolve: &mut impl FnMut(TypeRef<'source>) -> Result<TraitTypeId, E>,
        error: &impl Fn(TraitGoalError) -> E,
    ) -> Result<TraitGoalType, E> {
        if is_source_self_type(source.text) {
            return Ok(goal.self_type);
        }
        if let Some(index) = parameters
            .iter()
            .position(|parameter| *parameter == Some(source_parameter_name(source.text)))
        {
            return goal
                .arguments()
                .get(index)
                .copied()
                .flatten()
                .ok_or_else(|| error(TraitGoalError::InvalidGoal));
        }
        resolve(source).map(TraitGoalType::Concrete)
    }

    fn object_ancestor_goals<E>(
        principal: TraitId,
        arguments: &[Option<TraitTypeId>],
        traits: &SourceTraitDeclarationTable<'source>,
        resolve: &mut impl FnMut(TypeRef<'source>) -> Result<TraitTypeId, E>,
        error: &impl Fn(TraitGoalError) -> E,
    ) -> Result<[Option<ImplementedTraitGoal>; MAX_TRAIT_WHERE_CLAUSES], E> {
        // The object has no TypeId until all binding values are known.
        let receiver = TraitGoalType::Placeholder(TraitPlaceholder::new(
            TraitUniverseIndex::new(1),
            TraitPlaceholderId::new(0),
        ));
        let mut root = ImplementedTraitGoal::new(principal, receiver);
        for argument in arguments.iter().flatten() {
            root.push_argument(TraitGoalType::Concrete(*argument))
                .map_err(error)?;
        }
        let mut goals = [None; MAX_TRAIT_WHERE_CLAUSES];
        goals[0] = Some(root);
        for index in 0..goals.len() {
            let Some(given) = goals[index] else { break };
            let declaration = traits
                .get_by_id(given.trait_id)
                .ok_or_else(|| error(TraitGoalError::InvalidGoal))?;
            for parent in declaration.supertraits().iter().flatten() {
                let goal = Self::lower_source_supertrait_with(parent, given, resolve, error)?;
                push_distinct_trait_assumption(&mut goals, goal).map_err(error)?;
            }
            for predicate in declaration.where_predicates().iter().flatten() {
                if !is_source_self_type(predicate.self_type().text) {
                    continue;
                }
                let required = traits
                    .get(predicate.trait_name())
                    .ok_or_else(|| error(TraitGoalError::InvalidGoal))?;
                let goal = Self::lower_source_trait_goal(
                    (predicate.self_type(), predicate.trait_arguments()),
                    given,
                    declaration.generic_parameters(),
                    &required,
                    resolve,
                    error,
                )?;
                push_distinct_trait_assumption(&mut goals, goal).map_err(error)?;
            }
        }
        Ok(goals)
    }

    fn infer_object_associated_binding(
        associated: SourceTraitAssociatedType<'source>,
        ancestry: u64,
        goals: &[Option<ImplementedTraitGoal>; MAX_TRAIT_WHERE_CLAUSES],
        traits: &SourceTraitDeclarationTable<'source>,
        resolve: &mut impl FnMut(
            TypeRef<'source>,
        ) -> Result<TraitTypeId, SourceTraitImplementationError>,
        span: Span,
    ) -> Result<Option<TraitTypeId>, SourceTraitImplementationError> {
        let error = |kind| SourceTraitImplementationError { kind, span };
        let goal_error = |kind| error(SourceTraitImplementationErrorKind::Goal(kind));
        let owner = traits
            .get_by_id(associated.trait_id)
            .ok_or_else(|| goal_error(TraitGoalError::InvalidGoal))?;
        let mut values = [None; MAX_TRAIT_WHERE_CLAUSES];
        for (source, predicate) in traits.implied_object_associated_types(ancestry, associated) {
            let FunctionWherePredicate::ProjectionEquality { expected_type, .. } = predicate else {
                continue;
            };
            let expected = *expected_type;
            let parameter = source
                .generic_parameters()
                .contains(&Some(source_parameter_name(expected.text)));
            if !parameter
                && object_argument_uses_parameter(expected.text, source.generic_parameters())
            {
                continue;
            }
            for given in goals
                .iter()
                .flatten()
                .copied()
                .filter(|goal| goal.trait_id == source.id)
            {
                let target = Self::lower_source_trait_goal(
                    (predicate.self_type(), predicate.trait_arguments()),
                    given,
                    source.generic_parameters(),
                    &owner,
                    resolve,
                    &goal_error,
                )?;
                let index = goals
                    .iter()
                    .position(|goal| *goal == Some(target))
                    .ok_or_else(|| goal_error(TraitGoalError::InvalidGoal))?;
                let value = Self::type_in_trait_assumption(
                    expected,
                    given,
                    source.generic_parameters(),
                    resolve,
                    &goal_error,
                )?;
                let TraitGoalType::Concrete(value) = value else {
                    continue;
                };
                if values[index].is_some_and(|known| known != value) {
                    return Err(error(
                        SourceTraitImplementationErrorKind::ConflictingImplicitTraitObjectAssociatedBinding,
                    ));
                }
                values[index] = Some(value);
            }
        }
        let mut candidates = goals
            .iter()
            .zip(values)
            .filter(|(goal, _)| goal.is_some_and(|goal| goal.trait_id == associated.trait_id))
            .map(|(_, value)| value);
        let missing =
            || error(SourceTraitImplementationErrorKind::MissingTraitObjectAssociatedBindings);
        let first = candidates.next().flatten().ok_or_else(missing)?;
        let mut multiple = false;
        for value in candidates {
            value.ok_or_else(missing)?;
            multiple = true;
        }
        Ok((!multiple).then_some(first))
    }

    fn check_source_associated_type_projections(
        &self,
        projection_checks: &[Option<(Span, u8)>; MAX_TRAIT_ASSOCIATED_TYPE_VALUES],
        traits: &SourceTraitDeclarationTable<'source>,
    ) -> Result<(), SourceTraitImplementationError> {
        for (check, value) in projection_checks
            .iter()
            .zip(&self.generic_associated_types.values)
        {
            let (Some((span, relaxed_sized)), Some(value)) = (*check, *value) else {
                continue;
            };
            let GenericTraitAssociatedTypeTerm::Projection(projection) = value.value else {
                unreachable!();
            };
            let associated = traits.get_associated_type_by_id(value.associated_type_id).unwrap();
            let unresolved = SourceTraitImplementationError {
                kind: SourceTraitImplementationErrorKind::UnresolvedAssociatedTypeProjection,
                span,
            };
            let goal_error = |kind| SourceTraitImplementationError {
                kind: SourceTraitImplementationErrorKind::Goal(kind),
                span,
            };
            let Some(goal) =
                instantiate_concrete_bound_goal(projection.goal).map_err(goal_error)?
            else {
                let mut owner = self
                    .generic_implementations
                    .find(value.implementation_id)
                    .unwrap()
                    .implementation;
                owner.relaxed_sized = relaxed_sized;
                self.check_rigid_associated_projection(
                    projection, owner, traits, associated, span,
                )?;
                continue;
            };
            let solution = normalize_concrete_trait_projection(
                &self.implementations,
                &self.generic_implementations,
                &TraitWhereClauseDatabase::EMPTY,
                &self.associated_types,
                &self.generic_associated_types,
                goal,
                projection.associated_type_id,
            )
            .map_err(goal_error)?;
            let TraitProjectionSolution::Unique(value) = solution else {
                return Err(unresolved);
            };
            self.check_sized_associated_type(
                associated,
                BoundTraitGoalType::Concrete(value),
                span,
                0,
            )?;
        }
        Ok(())
    }

    fn check_rigid_associated_projection(
        &self,
        projection: BoundTraitProjection,
        owner: TraitWhereClause,
        traits: &SourceTraitDeclarationTable<'source>,
        output: SourceTraitAssociatedType<'source>,
        span: Span,
    ) -> Result<(), SourceTraitImplementationError> {
        let unresolved = SourceTraitImplementationError {
            kind: SourceTraitImplementationErrorKind::UnresolvedAssociatedTypeProjection,
            span,
        };
        let goal_error = |kind| SourceTraitImplementationError {
            kind: SourceTraitImplementationErrorKind::Goal(kind),
            span,
        };
        let universe = TraitUniverseIndex::ROOT.next().map_err(goal_error)?;
        let goal = TraitWhereClause::new(owner.parameter_count(), projection.goal)
            .and_then(|clause| clause.instantiate_rigid(universe))
            .map_err(goal_error)?
            .consequence;
        let relaxed_sized = owner.relaxed_sized;
        let owner = owner.instantiate_rigid(universe).map_err(goal_error)?;
        let mut assumptions = self
            .source_trait_assumptions(
                owner.premises.predicates(),
                owner.projection_premises.predicates(),
                traits,
            )
            .map_err(goal_error)?;
        assumptions.relaxed_sized = Some((universe, u16::from(relaxed_sized)));
        let environment = self.rigid_projection_environment(&assumptions);
        if environment.prove_rigid_goal(goal).map_err(goal_error)? != TraitProofSolution::Proven {
            return Err(unresolved);
        }
        let solution = environment
            .normalize_rigid_inner(
                ConcreteTraitProjectionGoal {
                    goal,
                    associated_type_id: projection.associated_type_id,
                },
                &mut [None; MAX_TRAIT_PROJECTION_DEPTH],
                0,
                &mut [None; MAX_TRAIT_PROOF_DEPTH],
                0,
            )
            .map_err(goal_error)?;
        let sized = match solution {
            InferredProjectionValueSolution::Unique(TraitGoalType::Concrete(value)) => {
                self.type_is_sized(value)
            }
            InferredProjectionValueSolution::Unique(TraitGoalType::Placeholder(value)) => {
                !assumptions.may_be_unsized(value)
            }
            // The declaration provides the size bound for an opaque projected type.
            InferredProjectionValueSolution::NoSolution => {
                traits
                    .get_associated_type_by_id(projection.associated_type_id)
                    .unwrap()
                    .requires_sized
            }
            _ => return Err(unresolved),
        };
        if output.requires_sized && !sized {
            return Err(SourceTraitImplementationError {
                kind: SourceTraitImplementationErrorKind::UnsizedAssociatedType,
                span,
            });
        }
        Ok(())
    }

    fn rigid_projection_environment<'a>(
        &'a self,
        assumptions: &'a TraitProofAssumptions,
    ) -> TraitProjectionEnvironment<'a> {
        TraitProjectionEnvironment {
            assumptions: Some(assumptions),
            exact_implementations: &self.implementations,
            generic_implementations: &self.generic_implementations,
            clauses: &TraitWhereClauseDatabase::EMPTY,
            exact_values: &self.associated_types,
            generic_values: &self.generic_associated_types,
        }
    }

    pub fn types(&self) -> &[Option<SourceTraitType<'source>>] {
        &self.types[..self.type_count]
    }

    fn canonical_type_name<'name>(&self, name: &'name str) -> Option<&'name str>
    where
        'source: 'name,
    {
        let name = crate::parser::ungrouped_type(name);
        if let Some(path) = core_primitive_path(name) {
            return path.resolve(self.external_core_visible);
        }
        let Some((member, qualified)) = crate::parser::flat_type_name(name) else {
            return crate::parser::is_unit_type(name).then_some("()");
        };
        self.type_names
            .iter()
            .map_while(Option::as_ref)
            .find_map(|(alias, target)| (*alias == member).then_some(*target))
            .or_else(|| {
                (!qualified && crate::parser::is_primitive_type_name(member)).then_some(member)
            })
    }

    fn function_pointer_operand_type(&self, name: &str) -> Option<FunctionPointerOperandType> {
        let name = self.canonical_type_name(name).unwrap_or(name);
        if let Some(element) = crate::parser::slice_type(name) {
            let element = self.canonical_type_name(element).unwrap_or(element);
            let element = FunctionPointerBuiltinType::from_name(element)?;
            return FunctionPointerOperandType::slice(element);
        }
        FunctionPointerBuiltinType::from_name(name).map(FunctionPointerOperandType::Builtin)
    }

    pub fn get_type(&self, name: &str) -> Option<SourceTraitType<'source>> {
        self.get_type_at_depth(name, 0)
    }

    fn get_type_at_depth(&self, name: &str, depth: usize) -> Option<SourceTraitType<'source>> {
        if depth == MAX_SOURCE_TRAIT_TYPES {
            return None;
        }
        let canonical = self.canonical_type_name(name);
        if let Some(object) = trait_object_type(canonical.unwrap_or(name)) {
            let principal = self
                .trait_names
                .iter()
                .position(|candidate| *candidate == Some(object.principal))
                .map(|index| TraitId::new(index as u32))
                .or_else(|| source_imported_trait_id(&self.trait_imports, object.principal))?;
            let mut arguments = [None; MAX_TRAIT_GOAL_ARGUMENTS];
            for (index, source) in object.arguments().iter().flatten().enumerate() {
                arguments[index] = Some(self.get_type_at_depth(source.text, depth + 1)?.id);
            }
            let defaults = &self.object_argument_defaults[principal.get() as usize];
            for index in object.arguments().len()..defaults.len() {
                arguments[index] = match defaults[index] {
                    Some(BoundTraitGoalType::Concrete(ty)) => Some(ty),
                    Some(BoundTraitGoalType::Parameter(parameter)) => {
                        arguments[parameter.get() as usize]
                    }
                    None => break,
                };
            }
            let mask = self.object_trait_ancestry[principal.get() as usize];
            let mut bindings = [None; MAX_TRAIT_ASSOCIATED_TYPES];
            for (index, binding) in object.bindings().iter().flatten().enumerate() {
                let mut candidates =
                    self.object_associated_names
                        .iter()
                        .flatten()
                        .filter(|(owner, name, _)| {
                            mask & (1u64 << owner.get()) != 0 && *name == binding.name
                        });
                let (_, _, associated) = candidates.next()?;
                if candidates.next().is_some() {
                    return None;
                }
                let ty = self.get_type_at_depth(binding.ty.text, depth + 1)?.id;
                bindings[index] = Some((*associated, ty));
            }
            let mut binding_count = object.bindings().len();
            let mut bindings_by_owner = 0u64;
            for (index, implicit_mask) in self.implicit_object_binding_masks[..self.type_count]
                .iter()
                .copied()
                .enumerate()
            {
                let Some(SourceTraitTypeShape::TraitObject {
                    principal: known_principal,
                    arguments: known_arguments,
                    bindings: known_bindings,
                    bindings_by_owner: known_bindings_by_owner,
                }) = self.type_shapes[index]
                else {
                    continue;
                };
                if known_principal != principal || known_arguments != arguments {
                    continue;
                }
                if bindings[..binding_count]
                    .iter()
                    .flatten()
                    .any(|(id, _)| known_bindings_by_owner & (1u64 << id.get()) != 0)
                {
                    return None;
                }
                bindings_by_owner |= known_bindings_by_owner;
                for (slot, binding) in known_bindings.iter().copied().enumerate() {
                    if implicit_mask & (1u8 << slot) == 0 {
                        continue;
                    }
                    let (id, value) = binding?;
                    if !bindings[..binding_count]
                        .iter()
                        .flatten()
                        .any(|(bound, _)| *bound == id)
                    {
                        *bindings.get_mut(binding_count)? = Some((id, value));
                        binding_count += 1;
                    }
                }
            }
            bindings[..binding_count].sort_unstable_by_key(|binding| binding.map(|value| value.0));
            return self.type_with_shape(SourceTraitTypeShape::TraitObject {
                principal,
                arguments,
                bindings,
                bindings_by_owner,
            });
        }
        if let Some(fields) = crate::parser::tuple_type_fields(canonical.unwrap_or(name)) {
            let mut identity = [None; crate::expression::MAX_TUPLE_ELEMENTS];
            for (index, field) in fields.into_iter().flatten().enumerate() {
                identity[index] = Some(self.get_type_at_depth(field.text, depth + 1)?.id);
            }
            return self.type_with_shape(SourceTraitTypeShape::Tuple(identity));
        }
        if let Some((element, length)) = source_array_type_parts(canonical.unwrap_or(name)) {
            let shape = SourceTraitTypeShape::Array {
                element: self.get_type_at_depth(element, depth + 1)?.id,
                length: self.source_array_length(length)?,
            };
            return self.type_with_shape(shape);
        }
        if let Some(element) = crate::parser::slice_type(canonical.unwrap_or(name)) {
            let element = self.get_type_at_depth(element, depth + 1)?.id;
            return self.type_with_shape(SourceTraitTypeShape::Slice { element });
        }
        if let Some(reference) = source_static_reference_type(canonical.unwrap_or(name)) {
            let pointee = self.get_type_at_depth(reference.pointee, depth + 1)?.id;
            return self.type_with_shape(SourceTraitTypeShape::StaticReference {
                pointee,
                mutable: reference.mutable,
            });
        }
        if let Some(pointer) = source_raw_pointer_type(canonical.unwrap_or(name)) {
            let pointee = self.get_type_at_depth(pointer.pointee, depth + 1)?.id;
            return self.type_with_shape(SourceTraitTypeShape::RawPointer {
                pointee,
                mutable: pointer.mutable,
            });
        }
        let resolve_operand = |operand| self.function_pointer_operand_type(operand);
        if let Some(shape) =
            source_scalar_function_pointer_shape(canonical.unwrap_or(name), resolve_operand)
        {
            return self.type_with_shape(shape);
        }
        self.interned_type(canonical?)
    }

    fn type_with_shape(&self, shape: SourceTraitTypeShape) -> Option<SourceTraitType<'source>> {
        let index = self.type_shapes[..self.type_count]
            .iter()
            .position(|candidate| *candidate == Some(shape))?;
        self.types[index]
    }

    fn interned_type(&self, name: &str) -> Option<SourceTraitType<'source>> {
        self.types()
            .iter()
            .flatten()
            .copied()
            .find(|ty| ty.name == name)
    }

    pub const fn implementations(&self) -> &TraitImplementationDatabase {
        &self.implementations
    }

    pub const fn associated_type_values(&self) -> &TraitAssociatedTypeDatabase {
        &self.associated_types
    }

    pub const fn generic_implementations(&self) -> &GenericTraitImplementationDatabase {
        &self.generic_implementations
    }

    pub const fn generic_associated_type_values(&self) -> &GenericTraitAssociatedTypeDatabase {
        &self.generic_associated_types
    }

    pub fn prove_function<const MAX_PARAMETERS: usize>(
        &self,
        function: &Function<'source, MAX_PARAMETERS>,
        traits: &SourceTraitDeclarationTable<'source>,
    ) -> Result<(), SourceTraitObligationError> {
        self.prove_predicates(
            function.where_predicates(),
            traits,
            SourcePredicateContext::Function,
        )
    }

    fn prove_predicates(
        &self,
        predicates: &[Option<FunctionWherePredicate<'source>>],
        traits: &SourceTraitDeclarationTable<'source>,
        context: SourcePredicateContext<'source, '_>,
    ) -> Result<(), SourceTraitObligationError> {
        let parameters = match context {
            SourcePredicateContext::Function => &[],
            SourcePredicateContext::Declaration(declaration) => declaration.generic_parameters(),
            SourcePredicateContext::Implementation(implementation) => {
                implementation.generic_parameters()
            }
        };
        let context_type = |source| match context {
            SourcePredicateContext::Implementation(implementation) => {
                implementation_context_type(source, implementation)
            }
            _ => source,
        };
        let is_parameter = |source| {
            let name = context_type(source).text;
            (matches!(context, SourcePredicateContext::Declaration(_)) && is_source_self_type(name))
                || parameters.contains(&Some(source_parameter_name(name)))
        };
        let resolve_type = |source| self.get_type(context_type(source).text);
        let sized_scope = match context {
            SourcePredicateContext::Function => Some(traits.sized_marker_scope(&[])),
            SourcePredicateContext::Implementation(implementation) => {
                Some(traits.sized_marker_scope(implementation.generic_parameters()))
            }
            SourcePredicateContext::Declaration(_) => None,
        };
        for predicate in predicates.iter().flatten() {
            if sized_scope.is_some_and(|scope| is_builtin_sized_bound(traits, predicate, scope)) {
                if matches!(context, SourcePredicateContext::Function) {
                    let subject = predicate.self_type();
                    let ty = resolve_type(subject).ok_or(SourceTraitObligationError {
                        kind: SourceTraitObligationErrorKind::UnknownType,
                        span: subject.span,
                    })?;
                    if !self.type_is_sized(ty.id) {
                        return Err(SourceTraitObligationError {
                            kind: SourceTraitObligationErrorKind::UnsatisfiedSizedBound,
                            span: subject.span,
                        });
                    }
                }
                continue;
            }
            let (
                self_type_ref,
                trait_name,
                trait_name_span,
                trait_arguments,
                trait_argument_count,
                projection,
            ) = match predicate {
                FunctionWherePredicate::Implemented {
                    self_type,
                    trait_name,
                    trait_name_span,
                    trait_arguments,
                    trait_argument_count,
                    ..
                } => (
                    *self_type,
                    *trait_name,
                    *trait_name_span,
                    trait_arguments,
                    *trait_argument_count,
                    None,
                ),
                FunctionWherePredicate::ProjectionEquality {
                    self_type,
                    trait_name,
                    trait_name_span,
                    trait_arguments,
                    trait_argument_count,
                    associated_type,
                    associated_type_span,
                    expected_type,
                } => (
                    *self_type,
                    *trait_name,
                    *trait_name_span,
                    trait_arguments,
                    *trait_argument_count,
                    Some((*associated_type, *associated_type_span, *expected_type)),
                ),
            };
            let declaration = traits.get(trait_name).ok_or(SourceTraitObligationError {
                kind: SourceTraitObligationErrorKind::UnknownTrait,
                span: trait_name_span,
            })?;
            if !declaration.supports_argument_count(trait_argument_count) {
                return Err(SourceTraitObligationError {
                    kind: SourceTraitObligationErrorKind::Goal(
                        TraitGoalError::WrongGenericArgumentCount,
                    ),
                    span: trait_name_span,
                });
            }
            if is_parameter(self_type_ref)
                || trait_arguments[..trait_argument_count]
                    .iter()
                    .flatten()
                    .copied()
                    .any(is_parameter)
                || projection.is_some_and(|(_, _, expected)| is_parameter(expected))
            {
                continue;
            }
            let trait_id = declaration.id;
            let self_type = resolve_type(self_type_ref)
                .ok_or(SourceTraitObligationError {
                    kind: SourceTraitObligationErrorKind::UnknownType,
                    span: self_type_ref.span,
                })?
                .id;
            let mut source_goal =
                ImplementedTraitGoal::new(trait_id, TraitGoalType::Concrete(self_type));
            for argument in trait_arguments[..trait_argument_count].iter().flatten() {
                let argument_type = resolve_type(*argument).ok_or(SourceTraitObligationError {
                    kind: SourceTraitObligationErrorKind::UnknownType,
                    span: argument.span,
                })?;
                source_goal
                    .push_argument(TraitGoalType::Concrete(argument_type.id))
                    .map_err(|kind| SourceTraitObligationError {
                        kind: SourceTraitObligationErrorKind::Goal(kind),
                        span: argument.span,
                    })?;
            }
            for argument_index in trait_argument_count..declaration.generic_parameter_count {
                let default = declaration.generic_parameter_defaults()[argument_index].unwrap();
                let argument = if is_source_self_type(default.text) {
                    TraitGoalType::Concrete(self_type)
                } else {
                    declaration
                        .generic_parameters()
                        .iter()
                        .position(|parameter| *parameter == Some(source_parameter_name(default.text)))
                        .map(|parameter_index| source_goal.arguments()[parameter_index].unwrap())
                        .unwrap_or_else(|| {
                            TraitGoalType::Concrete(self.get_type(default.text).unwrap().id)
                        })
                };
                source_goal
                    .push_argument(argument)
                    .map_err(|kind| SourceTraitObligationError {
                        kind: SourceTraitObligationErrorKind::Goal(kind),
                        span: default.span,
                    })?;
            }
            canonicalize_implemented_trait_goal(source_goal).map_err(|kind| {
                SourceTraitObligationError {
                    kind: SourceTraitObligationErrorKind::Goal(kind),
                    span: trait_name_span,
                }
            })?;
            if let Some((associated_name, associated_span, expected_type_ref)) = projection {
                let associated = traits
                    .get_associated_type(trait_id, associated_name)
                    .ok_or(SourceTraitObligationError {
                        kind: SourceTraitObligationErrorKind::UnknownAssociatedType,
                        span: associated_span,
                    })?;
                if associated.receiver_requires_sized && !self.type_is_sized(self_type) {
                    return Err(SourceTraitObligationError {
                        kind: SourceTraitObligationErrorKind::UnsatisfiedSizedBound,
                        span: self_type_ref.span,
                    });
                }
                let expected_type =
                    resolve_type(expected_type_ref).ok_or(SourceTraitObligationError {
                        kind: SourceTraitObligationErrorKind::UnknownType,
                        span: expected_type_ref.span,
                    })?;
                match normalize_concrete_trait_projection(
                    &self.implementations,
                    &self.generic_implementations,
                    &TraitWhereClauseDatabase::EMPTY,
                    &self.associated_types,
                    &self.generic_associated_types,
                    source_goal,
                    associated.id,
                )
                .map_err(|kind| SourceTraitObligationError {
                    kind: SourceTraitObligationErrorKind::Goal(kind),
                    span: associated_span,
                })? {
                    TraitProjectionSolution::Unique(value) if value == expected_type.id => continue,
                    TraitProjectionSolution::Unique(_) => {
                        return Err(SourceTraitObligationError {
                            kind: SourceTraitObligationErrorKind::ProjectionMismatch,
                            span: expected_type_ref.span,
                        });
                    }
                    TraitProjectionSolution::NoSolution => {
                        return Err(SourceTraitObligationError {
                            kind: SourceTraitObligationErrorKind::Unsatisfied,
                            span: associated_span,
                        });
                    }
                    TraitProjectionSolution::Ambiguous => {
                        return Err(SourceTraitObligationError {
                            kind: SourceTraitObligationErrorKind::Ambiguous,
                            span: associated_span,
                        });
                    }
                    TraitProjectionSolution::Cycle => {
                        return Err(SourceTraitObligationError {
                            kind: SourceTraitObligationErrorKind::Goal(TraitGoalError::InvalidGoal),
                            span: associated_span,
                        });
                    }
                    TraitProjectionSolution::Overflow => {
                        return Err(SourceTraitObligationError {
                            kind: SourceTraitObligationErrorKind::Goal(TraitGoalError::InvalidGoal),
                            span: associated_span,
                        });
                    }
                }
            }
            match solve_concrete_trait_goal_with_projection_environment(
                &self.implementations,
                &self.generic_implementations,
                &TraitWhereClauseDatabase::EMPTY,
                &self.associated_types,
                &self.generic_associated_types,
                source_goal,
            )
            .map_err(|kind| SourceTraitObligationError {
                kind: SourceTraitObligationErrorKind::Goal(kind),
                span: trait_name_span,
            })? {
                TraitProofSolution::Proven => {}
                TraitProofSolution::NoSolution => {
                    return Err(SourceTraitObligationError {
                        kind: SourceTraitObligationErrorKind::Unsatisfied,
                        span: trait_name_span,
                    });
                }
                TraitProofSolution::Ambiguous => {
                    return Err(SourceTraitObligationError {
                        kind: SourceTraitObligationErrorKind::Ambiguous,
                        span: trait_name_span,
                    });
                }
                TraitProofSolution::Cycle | TraitProofSolution::Overflow => {
                    return Err(SourceTraitObligationError {
                        kind: SourceTraitObligationErrorKind::Goal(TraitGoalError::InvalidGoal),
                        span: trait_name_span,
                    });
                }
            }
        }
        Ok(())
    }

    pub fn prove_module<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
        &self,
        module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
        traits: &SourceTraitDeclarationTable<'source>,
    ) -> Result<(), SourceTraitObligationError> {
        for item in module.items().iter().flatten() {
            if let Item::Function(function) = item {
                self.prove_function(function, traits)?;
            }
        }
        Ok(())
    }

    fn intern_type_at_depth(
        &mut self,
        source_type: TypeRef<'source>,
        traits: &SourceTraitDeclarationTable<'source>,
        resolve_module_length: &dyn Fn(&str) -> Option<u128>,
        parameters: &[Option<&str>],
        context: TraitObjectContext,
        depth: usize,
    ) -> Result<TraitTypeId, SourceTraitImplementationError> {
        if depth == MAX_SOURCE_TRAIT_TYPES {
            return Err(SourceTraitImplementationError {
                kind: SourceTraitImplementationErrorKind::TooManyTypes,
                span: source_type.span,
            });
        }
        let canonical = self.canonical_type_name(source_type.text);
        let parameters = if canonical.is_some() {
            &[][..]
        } else {
            parameters
        };
        if let Some(object) = trait_object_type(canonical.unwrap_or(source_type.text)) {
            let error = |kind| SourceTraitImplementationError {
                kind,
                span: source_type.span,
            };
            if !object.qualified && parameters.contains(&Some(object.principal)) {
                return Err(error(
                    SourceTraitImplementationErrorKind::TypeParameterTraitObjectPrincipal,
                ));
            }
            let declaration = traits.get(object.principal).ok_or_else(|| {
                error(SourceTraitImplementationErrorKind::UnknownTraitObjectPrincipal)
            })?;
            if !declaration.supports_argument_count(object.arguments().len()) {
                return Err(error(
                    SourceTraitImplementationErrorKind::WrongTraitObjectArgumentCount,
                ));
            }
            let principal = declaration.id;
            let mask = traits.object_trait_mask(principal, source_type.span, context)?;
            let mut arguments = [None; MAX_TRAIT_GOAL_ARGUMENTS];
            for (index, argument) in object.arguments().iter().flatten().enumerate() {
                if object_argument_uses_parameter(argument.text, parameters) {
                    return Err(error(
                        SourceTraitImplementationErrorKind::OpenTraitObjectArgument,
                    ));
                }
                arguments[index] = Some(self.intern_type_at_depth(
                    TypeRef {
                        text: argument.text,
                        span: source_type.span,
                    },
                    traits,
                    resolve_module_length,
                    parameters,
                    context,
                    depth + 1,
                )?);
            }
            for index in object.arguments().len()..declaration.generic_parameter_count {
                let default = declaration.object_argument_default(index);
                arguments[index] = match default {
                    Some(SourceTraitSupertraitArgument::Concrete(ty)) => {
                        Some(self.intern_type_at_depth(
                            ty,
                            traits,
                            resolve_module_length,
                            &[],
                            context,
                            depth + 1,
                        )?)
                    }
                    Some(SourceTraitSupertraitArgument::Parameter(parameter)) => {
                        arguments[parameter as usize]
                    }
                    Some(SourceTraitSupertraitArgument::SelfType) => {
                        return Err(error(
                            SourceTraitImplementationErrorKind::MissingSelfDependentTraitObjectArgument,
                        ));
                    }
                    None => {
                        return Err(error(
                            SourceTraitImplementationErrorKind::WrongTraitObjectArgumentCount,
                        ));
                    }
                };
            }
            let mut bindings = [None; MAX_TRAIT_ASSOCIATED_TYPES];
            for (index, binding) in object.bindings().iter().flatten().enumerate() {
                let mut candidates =
                    traits
                        .associated_types()
                        .iter()
                        .flatten()
                        .filter(|associated| {
                            mask & (1u64 << associated.trait_id.get()) != 0
                                && associated.name == binding.name
                        });
                let associated = candidates.next().ok_or_else(|| {
                    error(SourceTraitImplementationErrorKind::UnknownTraitObjectAssociatedBinding)
                })?;
                if candidates.next().is_some() {
                    return Err(error(
                        SourceTraitImplementationErrorKind::AmbiguousTraitObjectAssociatedBinding,
                    ));
                }
                if bindings[..index]
                    .iter()
                    .flatten()
                    .any(|(known, _)| *known == associated.id)
                {
                    return Err(error(
                        SourceTraitImplementationErrorKind::DuplicateTraitObjectAssociatedBinding,
                    ));
                }
                if object_argument_uses_parameter(binding.ty.text, parameters) {
                    return Err(error(
                        SourceTraitImplementationErrorKind::OpenTraitObjectArgument,
                    ));
                }
                let ty = self.intern_type_at_depth(
                    TypeRef {
                        text: binding.ty.text,
                        span: source_type.span,
                    },
                    traits,
                    resolve_module_length,
                    parameters,
                    context,
                    depth + 1,
                )?;
                bindings[index] = Some((associated.id, ty));
            }
            let mut binding_count = object.bindings().len();
            let mut implicit_ids = 0u64;
            let mut bindings_by_owner = 0u64;
            let mut ancestor_goals = None;
            let mut resolve = |source| {
                self.intern_type_at_depth(
                    source,
                    traits,
                    resolve_module_length,
                    &[],
                    context,
                    depth + 1,
                )
            };
            for associated in traits.associated_types().iter().flatten().copied() {
                if associated.receiver_requires_sized
                    || mask & (1u64 << associated.trait_id.get()) == 0
                    || traits
                        .get_by_id(associated.trait_id)
                        .is_some_and(|owner| owner.self_requires_sized)
                    || bindings[..binding_count]
                        .iter()
                        .flatten()
                        .any(|(id, _)| *id == associated.id)
                {
                    continue;
                }
                if ancestor_goals.is_none() {
                    ancestor_goals = Some(Self::object_ancestor_goals(
                        principal,
                        &arguments,
                        traits,
                        &mut resolve,
                        &|kind| error(SourceTraitImplementationErrorKind::Goal(kind)),
                    )?);
                }
                let goals = ancestor_goals.as_ref().unwrap();
                let Some(value) = Self::infer_object_associated_binding(
                    associated,
                    mask,
                    goals,
                    traits,
                    &mut resolve,
                    source_type.span,
                )?
                else {
                    bindings_by_owner |= 1u64 << associated.id.get();
                    continue;
                };
                let slot = bindings.get_mut(binding_count).ok_or_else(|| {
                    error(SourceTraitImplementationErrorKind::Goal(
                        TraitGoalError::TooManyAssociatedTypeValues,
                    ))
                })?;
                *slot = Some((associated.id, value));
                binding_count += 1;
                implicit_ids |= 1u64 << associated.id.get();
            }
            bindings[..binding_count].sort_unstable_by_key(|binding| binding.map(|value| value.0));
            let id = self.intern_shape(
                source_type,
                SourceTraitTypeShape::TraitObject {
                    principal,
                    arguments,
                    bindings,
                    bindings_by_owner,
                },
            )?;
            self.object_trait_ancestry[principal.get() as usize] = mask;
            for (slot, (associated, _)) in bindings.iter().flatten().enumerate() {
                if implicit_ids & (1u64 << associated.get()) != 0 {
                    self.implicit_object_binding_masks[id.get() as usize] |= 1u8 << slot;
                }
            }
            if matches!(context, TraitObjectContext::Use) {
                self.implementations.object_trait_masks[id.get() as usize] = mask;
            }
            return Ok(id);
        }
        if let Some(fields) = source_type
            .tuple_type_fields()
            .or_else(|| canonical.and_then(crate::parser::tuple_type_fields))
        {
            let mut identity = [None; crate::expression::MAX_TUPLE_ELEMENTS];
            let field_count = fields.iter().flatten().count();
            for (index, field) in fields.into_iter().flatten().enumerate() {
                let ty = self
                    .intern_type_at_depth(
                        field,
                        traits,
                        resolve_module_length,
                        parameters,
                        context,
                        depth + 1,
                    )
                    .map_err(|mut error| {
                        if canonical.is_some() {
                            error.span = source_type.span;
                        }
                        error
                    })?;
                if index + 1 < field_count && !self.type_is_sized(ty) {
                    return Err(SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::UnsizedTupleField,
                        span: if canonical.is_some() {
                            source_type.span
                        } else {
                            field.span
                        },
                    });
                }
                identity[index] = Some(ty);
            }
            return self.intern_shape(source_type, SourceTraitTypeShape::Tuple(identity));
        }
        if let Some((element, length)) =
            source_array_type_parts(canonical.unwrap_or(source_type.text))
        {
            return self.intern_array_type(
                source_type,
                element,
                length,
                traits,
                resolve_module_length,
                parameters,
                context,
                depth,
            );
        }
        if let Some(element) = crate::parser::slice_type(canonical.unwrap_or(source_type.text)) {
            let element = self.intern_type_at_depth(
                TypeRef {
                    text: element,
                    span: source_type.span,
                },
                traits,
                resolve_module_length,
                parameters,
                context,
                depth + 1,
            )?;
            self.check_sized_type(
                BoundTraitGoalType::Concrete(element),
                source_type.span,
                SourceTraitImplementationErrorKind::UnsizedSliceElement,
                0,
            )?;
            return self.intern_shape(source_type, SourceTraitTypeShape::Slice { element });
        }
        if let Some(reference) = source_static_reference_type(canonical.unwrap_or(source_type.text))
        {
            let pointee = self.intern_type_at_depth(
                TypeRef {
                    text: reference.pointee,
                    span: source_type.span,
                },
                traits,
                resolve_module_length,
                parameters,
                context,
                depth + 1,
            )?;
            return self.intern_shape(
                source_type,
                SourceTraitTypeShape::StaticReference {
                    pointee,
                    mutable: reference.mutable,
                },
            );
        }
        if let Some(pointer) = source_raw_pointer_type(canonical.unwrap_or(source_type.text)) {
            let pointee = self.intern_type_at_depth(
                TypeRef {
                    text: pointer.pointee,
                    span: source_type.span,
                },
                traits,
                resolve_module_length,
                parameters,
                context,
                depth + 1,
            )?;
            return self.intern_shape(
                source_type,
                SourceTraitTypeShape::RawPointer {
                    pointee,
                    mutable: pointer.mutable,
                },
            );
        }
        let resolve_operand = |operand| self.function_pointer_operand_type(operand);
        if let Some(shape) =
            source_scalar_function_pointer_shape(canonical.unwrap_or(source_type.text), resolve_operand)
        {
            if object_argument_uses_parameter(source_type.text, parameters) {
                return Err(SourceTraitImplementationError {
                    kind: SourceTraitImplementationErrorKind::UnsupportedSelfType,
                    span: source_type.span,
                });
            }
            return self.intern_shape(source_type, shape);
        }
        if crate::parser::flat_type_name(source_type.text)
            .is_some_and(|(name, _)| traits.get(name).is_some())
        {
            return Err(SourceTraitImplementationError {
                kind: SourceTraitImplementationErrorKind::TraitUsedAsConcreteType,
                span: source_type.span,
            });
        }
        let name = canonical
            .filter(|name| supported_source_trait_type(name))
            .ok_or(SourceTraitImplementationError {
                kind: SourceTraitImplementationErrorKind::UnsupportedSelfType,
                span: source_type.span,
            })?;
        if let Some(known) = self.interned_type(name) {
            return Ok(known.id);
        }
        self.insert_type(name, source_type.span, None)
    }

    fn source_array_length(&self, expression: &str) -> Option<u64> {
        if let Some((_, length)) = self
            .module_array_lengths
            .iter()
            .flatten()
            .find(|(source, _)| *source == expression)
        {
            return Some(*length);
        }
        let length = crate::semantics::resolve_closed_array_length(expression, self.pointer_bits)?;
        self.checked_array_length(length)
    }

    fn checked_array_length(&self, length: u128) -> Option<u64> {
        (length < (1u128 << self.pointer_bits)).then_some(length as u64)
    }

    fn intern_array_type(
        &mut self,
        source_type: TypeRef<'source>,
        element: &'source str,
        length_expression: &'source str,
        traits: &SourceTraitDeclarationTable<'source>,
        resolve_module_length: &dyn Fn(&str) -> Option<u128>,
        parameters: &[Option<&str>],
        context: TraitObjectContext,
        depth: usize,
    ) -> Result<TraitTypeId, SourceTraitImplementationError> {
        let error = SourceTraitImplementationError {
            kind: SourceTraitImplementationErrorKind::UnsupportedSelfType,
            span: source_type.span,
        };
        let length = if let Some(length) = self.source_array_length(length_expression) {
            length
        } else {
            let length = resolve_module_length(length_expression)
                .and_then(|length| self.checked_array_length(length))
                .ok_or(error)?;
            // Later trait lookups use the same checked value without a module resolver.
            let slot = self
                .module_array_lengths
                .iter_mut()
                .find(|slot| slot.is_none())
                .ok_or(SourceTraitImplementationError {
                    kind: SourceTraitImplementationErrorKind::TooManyTypes,
                    span: source_type.span,
                })?;
            *slot = Some((length_expression, length));
            length
        };
        let element = self.intern_type_at_depth(
            TypeRef {
                text: element,
                span: source_type.span,
            },
            traits,
            resolve_module_length,
            parameters,
            context,
            depth + 1,
        )?;
        if !self.type_is_sized(element) {
            return Err(error);
        }
        self.intern_shape(source_type, SourceTraitTypeShape::Array { element, length })
    }

    fn check_trait_type_argument(
        &self,
        declaration: &SourceTraitDeclaration<'source>,
        parameter_index: usize,
        value: BoundTraitGoalType,
        span: Span,
        relaxed_sized: u8,
    ) -> Result<(), SourceTraitImplementationError> {
        if !declaration.parameter_requires_sized(parameter_index) {
            return Ok(());
        }
        self.check_sized_type(
            value,
            span,
            SourceTraitImplementationErrorKind::UnsizedTraitArgument,
            relaxed_sized,
        )
    }

    fn check_trait_receiver(
        &self,
        declaration: &SourceTraitDeclaration<'source>,
        value: BoundTraitGoalType,
        span: Span,
        relaxed_sized: u8,
    ) -> Result<(), SourceTraitImplementationError> {
        if !declaration.self_requires_sized {
            return Ok(());
        }
        self.check_sized_type(
            value,
            span,
            SourceTraitImplementationErrorKind::UnsizedTraitReceiver,
            relaxed_sized,
        )
    }

    fn associated_implementation_relaxed_sized(
        &self,
        associated: SourceTraitAssociatedType<'source>,
        source: &crate::TraitAssociatedTypeImplementation<'source>,
        receiver: BoundTraitGoalType,
        relaxed_sized: u8,
        traits: &SourceTraitDeclarationTable<'source>,
        parameters: &[Option<&str>],
    ) -> Result<u8, SourceTraitImplementationError> {
        if let Some((bound, unqualified)) = source.receiver_bound {
            let scope = traits.sized_marker_scope(parameters);
            if !traits.resolves_sized_reference(scope, bound.text, unqualified) {
                return Err(SourceTraitImplementationError {
                    kind: SourceTraitImplementationErrorKind::UnsupportedAssociatedReceiverBound,
                    span: bound.span,
                });
            }
            if let BoundTraitGoalType::Parameter(parameter) = receiver {
                let bit = 1u8 << parameter.get();
                if relaxed_sized & bit != 0 && !associated.receiver_requires_sized {
                    return Err(SourceTraitImplementationError {
                        kind: SourceTraitImplementationErrorKind::StricterAssociatedReceiverBound,
                        span: bound.span,
                    });
                }
                return Ok(relaxed_sized & !bit);
            }
        }
        if source.receiver_bound.is_some() || associated.receiver_requires_sized {
            self.check_sized_type(
                receiver,
                source.name_span,
                SourceTraitImplementationErrorKind::UnsizedAssociatedReceiver,
                relaxed_sized,
            )?;
        }
        Ok(relaxed_sized)
    }

    fn check_sized_associated_type(
        &self,
        associated: SourceTraitAssociatedType<'source>,
        value: BoundTraitGoalType,
        span: Span,
        relaxed_sized: u8,
    ) -> Result<(), SourceTraitImplementationError> {
        if !associated.requires_sized {
            return Ok(());
        }
        self.check_sized_type(
            value,
            span,
            SourceTraitImplementationErrorKind::UnsizedAssociatedType,
            relaxed_sized,
        )
    }

    fn check_sized_type(
        &self,
        value: BoundTraitGoalType,
        span: Span,
        kind: SourceTraitImplementationErrorKind,
        relaxed_sized: u8,
    ) -> Result<(), SourceTraitImplementationError> {
        let sized = match value {
            BoundTraitGoalType::Concrete(id) => self.type_is_sized(id),
            BoundTraitGoalType::Parameter(parameter) => {
                relaxed_sized & (1u8 << parameter.get()) == 0
            }
        };
        if !sized {
            return Err(SourceTraitImplementationError { kind, span });
        }
        Ok(())
    }

    fn type_is_sized(&self, id: TraitTypeId) -> bool {
        let index = id.get() as usize;
        match self.type_shapes[index] {
            Some(SourceTraitTypeShape::Tuple(fields)) => fields
                .iter()
                .flatten()
                .all(|field| self.type_is_sized(*field)),
            Some(
                SourceTraitTypeShape::Array { .. }
                | SourceTraitTypeShape::StaticReference { .. }
                | SourceTraitTypeShape::RawPointer { .. }
                | SourceTraitTypeShape::ScalarFunctionPointer { .. },
            ) => true,
            Some(SourceTraitTypeShape::Slice { .. } | SourceTraitTypeShape::TraitObject { .. }) => {
                false
            }
            None => self.types[index].is_some_and(|ty| ty.name != "str"),
        }
    }

    fn intern_shape(
        &mut self,
        source_type: TypeRef<'source>,
        shape: SourceTraitTypeShape,
    ) -> Result<TraitTypeId, SourceTraitImplementationError> {
        if let Some(known) = self.type_with_shape(shape) {
            return Ok(known.id);
        }
        self.insert_type(source_type.text, source_type.span, Some(shape))
    }

    fn insert_type(
        &mut self,
        name: &'source str,
        span: Span,
        shape: Option<SourceTraitTypeShape>,
    ) -> Result<TraitTypeId, SourceTraitImplementationError> {
        let slot = self
            .types
            .get_mut(self.type_count)
            .ok_or(SourceTraitImplementationError {
                kind: SourceTraitImplementationErrorKind::TooManyTypes,
                span,
            })?;
        let id = TraitTypeId::new(self.type_count as u32);
        *slot = Some(SourceTraitType { id, name, span });
        self.type_shapes[self.type_count] = shape;
        self.type_count += 1;
        Ok(id)
    }

    fn prove_supertraits(
        &self,
        trait_id: TraitId,
        trait_arguments: &[TraitTypeId],
        self_type: TraitTypeId,
        traits: &SourceTraitDeclarationTable<'source>,
        depth: usize,
    ) -> Result<(), SourceTraitImplementationErrorKind> {
        if depth == MAX_SOURCE_TRAIT_DECLARATIONS {
            return Err(SourceTraitImplementationErrorKind::Goal(
                TraitGoalError::InvalidGoal,
            ));
        }
        let declaration = traits
            .get_by_id(trait_id)
            .ok_or(SourceTraitImplementationErrorKind::UnknownTrait)?;
        for supertrait in declaration.supertraits().iter().flatten() {
            let mut goal =
                ImplementedTraitGoal::new(supertrait.trait_id, TraitGoalType::Concrete(self_type));
            let mut inherited_arguments = [TraitTypeId::new(0); MAX_TRAIT_GOAL_ARGUMENTS];
            for (index, source_argument) in supertrait.arguments().iter().flatten().enumerate() {
                let argument = match source_argument {
                    SourceTraitSupertraitArgument::SelfType => self_type,
                    SourceTraitSupertraitArgument::Parameter(parameter_index) => {
                        trait_arguments[*parameter_index as usize]
                    }
                    SourceTraitSupertraitArgument::Concrete(source_type) => {
                        self.get_type(source_type.text).unwrap().id
                    }
                };
                inherited_arguments[index] = argument;
                goal.push_argument(TraitGoalType::Concrete(argument))
                    .map_err(SourceTraitImplementationErrorKind::Goal)?;
            }
            match solve_concrete_trait_goal_with_projection_environment(
                &self.implementations,
                &self.generic_implementations,
                &TraitWhereClauseDatabase::EMPTY,
                &self.associated_types,
                &self.generic_associated_types,
                goal,
            )
            .map_err(SourceTraitImplementationErrorKind::Goal)?
            {
                TraitProofSolution::Proven => {}
                TraitProofSolution::NoSolution => {
                    return Err(
                        SourceTraitImplementationErrorKind::MissingSupertraitImplementation,
                    );
                }
                TraitProofSolution::Ambiguous => {
                    return Err(
                        SourceTraitImplementationErrorKind::AmbiguousSupertraitImplementation,
                    );
                }
                TraitProofSolution::Cycle | TraitProofSolution::Overflow => {
                    return Err(SourceTraitImplementationErrorKind::Goal(
                        TraitGoalError::InvalidGoal,
                    ));
                }
            }
            self.prove_supertraits(
                supertrait.trait_id,
                &inherited_arguments[..supertrait.argument_count()],
                self_type,
                traits,
                depth + 1,
            )?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum SourceAssociatedTypeReceiver {
    SelfType,
    Parameter(TraitGenericParameterId),
}

#[derive(Clone, Copy)]
struct SourceMethodResult<'source> {
    ty: SourceMethodType<'source>,
    // The bits identify inputs sharing the result's lifetime, including the receiver.
    // Zero indicates that no input shares the result lifetime.
    lifetime_inputs: u16,
    // Retain the name within the method body so an annotation preserves it.
    output_only_lifetime: Option<&'source str>,
}

impl<'source> SourceMethodResult<'source> {
    fn value(ty: SourceMethodBodyType<'source>) -> Self {
        Self::with_inputs(SourceMethodType::Value(ty), 0)
    }

    fn with_inputs(ty: SourceMethodType<'source>, lifetime_inputs: u16) -> Self {
        Self {
            ty,
            lifetime_inputs,
            output_only_lifetime: None,
        }
    }

    fn satisfies(self, declared: Self) -> bool {
        // A named output-only lifetime cannot replace one linked to an input.
        self.ty == declared.ty
            && self.output_only_lifetime.is_some() == declared.output_only_lifetime.is_some()
            && self.lifetime_inputs & !declared.lifetime_inputs == 0
    }

    fn accepts_returned_value(
        self,
        origin: Self,
        type_shapes: &[Option<SourceTraitTypeShape>],
    ) -> bool {
        match (self.ty, origin.ty) {
            (
                SourceMethodType::Borrowed {
                    pointee: result,
                    mutable: needs_mutable,
                    static_lifetime: needs_static,
                },
                SourceMethodType::Borrowed {
                    pointee: input,
                    mutable,
                    static_lifetime,
                },
            ) => {
                let pointee_matches = match (input, result) {
                    (
                        SourceMethodBodyType::Sequence(array),
                        SourceMethodBodyType::Sequence(slice),
                    ) if array != slice => match type_shapes[array.get() as usize] {
                        Some(SourceTraitTypeShape::Array { element, .. }) => {
                            type_shapes[slice.get() as usize]
                                == Some(SourceTraitTypeShape::Slice { element })
                        }
                        _ => false,
                    },
                    _ => result == input,
                };
                pointee_matches
                    && (!needs_mutable || mutable)
                    && (static_lifetime
                        || (!needs_static
                            && (self.lifetime_inputs & origin.lifetime_inputs != 0
                                || self.output_only_lifetime.is_some_and(|name| {
                                    origin.output_only_lifetime == Some(name)
                                }))))
            }
            (result, input) => result == input,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SourceMethodType<'source> {
    Value(SourceMethodBodyType<'source>),
    Borrowed {
        pointee: SourceMethodBodyType<'source>,
        mutable: bool,
        static_lifetime: bool,
    },
}

impl SourceMethodType<'_> {
    fn accepts_input(self, declared: Self) -> bool {
        match (declared, self) {
            (
                Self::Borrowed {
                    pointee: expected_pointee,
                    mutable: expected_mutable,
                    static_lifetime: expected_static,
                },
                Self::Borrowed {
                    pointee: actual_pointee,
                    mutable: actual_mutable,
                    static_lifetime: actual_static,
                },
            ) => {
                expected_pointee == actual_pointee
                    && expected_mutable == actual_mutable
                    && (expected_static || !actual_static)
            }
            (expected, actual) => expected == actual,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SourceMethodBodyType<'source> {
    Concrete(&'source str),
    Sequence(TraitTypeId),
    ImplParameter {
        parameter: TraitGenericParameterId,
        sized: bool,
    },
    Parameter {
        name: &'source str,
        sized: bool,
    },
    Projection {
        goal: ImplementedTraitGoal,
        associated: TraitAssociatedTypeId,
        sized: bool,
    },
}

impl<'source> SourceMethodBodyType<'source> {
    fn concrete_name(self) -> Option<&'source str> {
        match self {
            Self::Concrete(name) => Some(name),
            Self::Sequence(_)
            | Self::ImplParameter { .. }
            | Self::Parameter { .. }
            | Self::Projection { .. } => None,
        }
    }
}

fn is_simple_method_value_type(name: &str) -> bool {
    crate::IntegerType::from_name(name).is_some()
        || crate::parser::is_unit_type(name)
        || matches!(name, "bool" | "char" | "f32" | "f64")
}

enum SourceMethodProjection<'source> {
    Shorthand(TypeRef<'source>),
    Qualified(crate::TraitProjectionTypeRef<'source>),
}

impl<'source> SourceMethodProjection<'source> {
    fn member(&self) -> TypeRef<'source> {
        match self {
            Self::Shorthand(member) => *member,
            Self::Qualified(projection) => TypeRef {
                text: projection.associated_type,
                span: projection.associated_type_span,
            },
        }
    }
}

fn source_method_projection(ty: TypeRef<'_>) -> Option<SourceMethodProjection<'_>> {
    if let Some((receiver, member)) = ty.associated_type_path()
        && is_source_self_type(receiver.text)
    {
        return Some(SourceMethodProjection::Shorthand(member));
    }
    let projection = ty.parse_trait_projection().ok()??;
    is_source_self_type(projection.self_type.text)
        .then_some(SourceMethodProjection::Qualified(projection))
}

fn source_associated_type_path<'source>(
    value: TypeRef<'source>,
    implementation: &crate::TraitImplementation<'source>,
) -> Option<(SourceAssociatedTypeReceiver, TypeRef<'source>)> {
    let (receiver, member) = value.associated_type_path()?;
    let receiver = if is_source_self_type(receiver.text) {
        SourceAssociatedTypeReceiver::SelfType
    } else {
        let index = implementation
            .generic_parameters()
            .iter()
            .position(|name| *name == Some(source_parameter_name(receiver.text)))?;
        SourceAssociatedTypeReceiver::Parameter(TraitGenericParameterId::new(index as u8))
    };
    Some((receiver, member))
}

fn source_implementation_is_exact_fact(
    implementation: &crate::TraitImplementation<'_>,
    traits: &SourceTraitDeclarationTable<'_>,
) -> bool {
    implementation.generic_parameter_count() == 0
        && implementation.where_predicate_count() == 0
        && traits
            .get(implementation.trait_name)
            .is_some_and(|declaration| {
                declaration.where_predicate_count() == 0
                    && !declaration.associated_types().iter().flatten().any(|id| {
                        let associated = traits.get_associated_type_by_id(*id).unwrap();
                        implementation
                            .associated_types()
                            .iter()
                            .flatten()
                            .all(|value| value.name != associated.name)
                            && associated.default.is_some_and(|default| {
                                matches!(default.parse_trait_projection(), Ok(Some(_)))
                            })
                    })
            })
        && !implementation
            .associated_types()
            .iter()
            .flatten()
            .any(|value| {
                source_associated_type_path(value.value, implementation).is_some()
                    || matches!(value.value.parse_trait_projection(), Ok(Some(_)))
            })
}

#[derive(Clone, Copy)]
struct SizedMarkerScope<'scope> {
    prelude: bool,
    relative_core: bool,
    parameters: &'scope [Option<&'scope str>],
}

impl SizedMarkerScope<'_> {
    fn parameter_shadows(self, name: &str) -> bool {
        self.parameters
            .iter()
            .flatten()
            .any(|parameter| source_parameter_name(parameter) == name)
    }

    fn resolves(self, name: &str, unqualified: bool) -> bool {
        match SizedMarkerPath::from_reference(name, unqualified) {
            Some(SizedMarkerPath::Prelude) => self.prelude,
            Some(SizedMarkerPath::RelativeCore) => self.relative_core,
            Some(SizedMarkerPath::AbsoluteCore) => true,
            None => false,
        }
    }

    fn unresolved_span(self, scopes: SizedMarkerScopes) -> Option<Span> {
        scopes
            .prelude
            .filter(|_| !self.prelude)
            .or_else(|| scopes.relative_core.filter(|_| !self.relative_core))
    }
}

fn is_builtin_sized_supertrait(
    traits: &SourceTraitDeclarationTable<'_>,
    supertrait: &crate::parser::TraitSupertrait<'_>,
    scope: SizedMarkerScope<'_>,
) -> bool {
    traits.resolves_sized_reference(scope, supertrait.name, supertrait.unqualified)
}

fn is_builtin_sized_bound(
    traits: &SourceTraitDeclarationTable<'_>,
    predicate: &FunctionWherePredicate<'_>,
    scope: SizedMarkerScope<'_>,
) -> bool {
    matches!(
        predicate,
        FunctionWherePredicate::Implemented {
            trait_name,
            unqualified,
            trait_argument_count: 0,
            ..
        } if traits.resolves_sized_reference(scope, trait_name, *unqualified)
    )
}

fn source_implementation_predicates_same(
    left: &crate::TraitImplementationWherePredicate<'_>,
    right: &crate::TraitImplementationWherePredicate<'_>,
    traits: &SourceTraitDeclarationTable<'_>,
) -> bool {
    let Some(declaration) = traits.get(left.trait_name()) else {
        return false;
    };
    let common = left.self_type().text == right.self_type().text
        && left.trait_name() == right.trait_name()
        && (0..declaration.generic_parameter_count).all(|index| {
            let left = source_effective_trait_argument(
                left.self_type(),
                left.trait_arguments(),
                &declaration,
                index,
            );
            let right = source_effective_trait_argument(
                right.self_type(),
                right.trait_arguments(),
                &declaration,
                index,
            );
            left.zip(right)
                .is_some_and(|(left, right)| left.source.text == right.source.text)
        });
    if !common {
        return false;
    }
    match (left, right) {
        (
            crate::TraitImplementationWherePredicate::Implemented { .. },
            crate::TraitImplementationWherePredicate::Implemented { .. },
        ) => true,
        (
            crate::TraitImplementationWherePredicate::ProjectionEquality {
                associated_type: left_associated,
                expected_type: left_expected,
                ..
            },
            crate::TraitImplementationWherePredicate::ProjectionEquality {
                associated_type: right_associated,
                expected_type: right_expected,
                ..
            },
        ) => left_associated == right_associated && left_expected.text == right_expected.text,
        _ => false,
    }
}

fn implementation_context_type<'source>(
    value: TypeRef<'source>,
    implementation: &crate::TraitImplementation<'source>,
) -> TypeRef<'source> {
    if is_source_self_type(value.text) {
        TypeRef {
            text: implementation.self_type.text,
            span: value.span,
        }
    } else {
        value
    }
}

fn source_bound_type(
    source: TypeRef<'_>,
    implementation: &crate::TraitImplementation<'_>,
    table: &SourceTraitImplementationTable<'_>,
) -> Result<BoundTraitGoalType, SourceTraitImplementationError> {
    if let Some(index) = implementation
        .generic_parameters()
        .iter()
        .position(|parameter| *parameter == Some(source_parameter_name(source.text)))
    {
        return Ok(BoundTraitGoalType::Parameter(TraitGenericParameterId::new(
            index as u8,
        )));
    }
    table
        .get_type(source.text)
        .map(|ty| BoundTraitGoalType::Concrete(ty.id))
        .ok_or(SourceTraitImplementationError {
            kind: SourceTraitImplementationErrorKind::UnsupportedSelfType,
            span: source.span,
        })
}

fn source_declaration_bound_type(
    source: TypeRef<'_>,
    declaration: &SourceTraitDeclaration<'_>,
    consequence: BoundImplementedTraitGoal,
    table: &SourceTraitImplementationTable<'_>,
) -> Result<BoundTraitGoalType, SourceTraitImplementationError> {
    if is_source_self_type(source.text) {
        return Ok(consequence.self_type);
    }
    if let Some(index) = declaration
        .generic_parameters()
        .iter()
        .position(|parameter| *parameter == Some(source_parameter_name(source.text)))
    {
        return Ok(consequence.arguments()[index].unwrap());
    }
    table
        .get_type(source.text)
        .map(|ty| BoundTraitGoalType::Concrete(ty.id))
        .ok_or(SourceTraitImplementationError {
            kind: SourceTraitImplementationErrorKind::UnsupportedSelfType,
            span: source.span,
        })
}

fn source_declaration_implementation_bound_type(
    source: TypeRef<'_>,
    declaration: &SourceTraitDeclaration<'_>,
    implementation: &crate::TraitImplementation<'_>,
    table: &SourceTraitImplementationTable<'_>,
) -> Result<BoundTraitGoalType, SourceTraitImplementationError> {
    if is_source_self_type(source.text) {
        return source_bound_type(implementation.self_type, implementation, table);
    }
    if let Some(index) = declaration
        .generic_parameters()
        .iter()
        .position(|parameter| *parameter == Some(source_parameter_name(source.text)))
    {
        let source_argument =
            source_declaration_implementation_argument(index, declaration, implementation);
        if is_source_self_type(source_argument.text) {
            return source_bound_type(implementation.self_type, implementation, table);
        }
        return source_bound_type(source_argument, implementation, table);
    }
    table
        .get_type(source.text)
        .map(|ty| BoundTraitGoalType::Concrete(ty.id))
        .ok_or(SourceTraitImplementationError {
            kind: SourceTraitImplementationErrorKind::UnsupportedSelfType,
            span: source.span,
        })
}

fn source_declaration_implementation_argument<'source>(
    index: usize,
    declaration: &SourceTraitDeclaration<'source>,
    implementation: &crate::TraitImplementation<'source>,
) -> TypeRef<'source> {
    if let Some(argument) = implementation
        .trait_arguments()
        .get(index)
        .copied()
        .flatten()
    {
        return argument;
    }
    let default = declaration.generic_parameter_defaults()[index].unwrap();
    declaration
        .generic_parameters()
        .iter()
        .position(|parameter| *parameter == Some(source_parameter_name(default.text)))
        .map(|parameter_index| {
            source_declaration_implementation_argument(parameter_index, declaration, implementation)
        })
        .unwrap_or(default)
}

struct EffectiveSourceTraitArgument<'source> {
    source: TypeRef<'source>,
    concrete_default: bool,
}

fn source_effective_trait_argument<'source>(
    receiver: TypeRef<'source>,
    arguments: &[Option<TypeRef<'source>>],
    declaration: &SourceTraitDeclaration<'source>,
    index: usize,
) -> Option<EffectiveSourceTraitArgument<'source>> {
    if let Some(argument) = arguments.get(index).copied().flatten() {
        return Some(EffectiveSourceTraitArgument {
            source: argument,
            concrete_default: false,
        });
    }
    let default = declaration
        .generic_parameter_defaults()
        .get(index)
        .copied()
        .flatten()?;
    if is_source_self_type(default.text) {
        return Some(EffectiveSourceTraitArgument {
            source: receiver,
            concrete_default: false,
        });
    }
    if let Some(parameter_index) = declaration
        .generic_parameters()
        .iter()
        .position(|parameter| *parameter == Some(source_parameter_name(default.text)))
    {
        return source_effective_trait_argument(receiver, arguments, declaration, parameter_index);
    }
    Some(EffectiveSourceTraitArgument {
        source: default,
        concrete_default: true,
    })
}

fn push_source_bound_trait_defaults(
    goal: &mut BoundImplementedTraitGoal,
    declaration: &SourceTraitDeclaration<'_>,
    provided_count: usize,
    table: &SourceTraitImplementationTable<'_>,
    relaxed_sized: u8,
) -> Result<(), SourceTraitImplementationError> {
    for argument_index in provided_count..declaration.generic_parameter_count {
        let default = declaration.generic_parameter_defaults()[argument_index].unwrap();
        let value = if is_source_self_type(default.text) {
            goal.self_type
        } else {
            declaration
                .generic_parameters()
                .iter()
                .position(|parameter| *parameter == Some(source_parameter_name(default.text)))
                .map(|parameter_index| goal.arguments()[parameter_index].unwrap())
                .unwrap_or_else(|| {
                    BoundTraitGoalType::Concrete(table.get_type(default.text).unwrap().id)
                })
        };
        table.check_trait_type_argument(
            declaration,
            argument_index,
            value,
            default.span,
            relaxed_sized,
        )?;
        goal.push_argument(value)
            .map_err(|kind| SourceTraitImplementationError {
                kind: SourceTraitImplementationErrorKind::Goal(kind),
                span: default.span,
            })?;
    }
    Ok(())
}

fn is_source_self_type(spelling: &str) -> bool {
    crate::parser::ungrouped_type(spelling) == "Self"
}

fn source_parameter_name(spelling: &str) -> &str {
    let spelling = crate::parser::ungrouped_type(spelling);
    spelling.strip_prefix("r#").unwrap_or(spelling)
}

fn object_argument_uses_parameter(text: &str, parameters: &[Option<&str>]) -> bool {
    source_type_mentions(text, |name| {
        name == "Self" || parameters.contains(&Some(name))
    })
}

fn source_type_mentions(text: &str, matches: impl Fn(&str) -> bool) -> bool {
    let mut lexer = crate::Lexer::new(text);
    let mut qualified = false;
    while let Ok(Some(token)) = lexer.next_token() {
        let name = token.text.strip_prefix("r#").unwrap_or(token.text);
        if !qualified && matches(name) {
            return true;
        }
        qualified = token.kind == crate::TokenKind::PathSeparator;
    }
    false
}

fn supported_source_trait_type(name: &str) -> bool {
    let name = crate::parser::ungrouped_type(name);
    if let Some(path) = core_primitive_path(name) {
        return path.member.is_some();
    }
    if crate::parser::is_unit_type(name)
        || crate::parser::flat_type_name(name).is_some()
        || crate::parser::tuple_type_fields(name).is_some()
        || source_array_type_parts(name).is_some()
        || crate::parser::slice_type(name).is_some()
        || source_static_reference_type(name).is_some()
        || source_raw_pointer_type(name).is_some()
        || crate::parser::scalar_function_pointer_syntax(name).is_some()
        || trait_object_type(name).is_some()
    {
        return true;
    }
    !name.is_empty()
        && name.split("::").all(|segment| {
            let mut bytes = segment.bytes();
            bytes
                .next()
                .is_some_and(|first| first == b'_' || first.is_ascii_alphabetic())
                && bytes.all(|byte| byte == b'_' || byte.is_ascii_alphanumeric())
        })
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct TraitAssociatedTypeId(u32);

impl TraitAssociatedTypeId {
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct TraitTypeId(u32);

impl TraitTypeId {
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct TraitInferenceVariableId {
    universe: TraitUniverseIndex,
    id: u32,
}

impl TraitInferenceVariableId {
    pub const fn new(value: u32) -> Self {
        Self::in_universe(TraitUniverseIndex::ROOT, value)
    }

    pub const fn in_universe(universe: TraitUniverseIndex, value: u32) -> Self {
        Self {
            universe,
            id: value,
        }
    }

    pub const fn get(self) -> u32 {
        self.id
    }

    pub const fn universe(self) -> TraitUniverseIndex {
        self.universe
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct TraitPlaceholderId(u32);

impl TraitPlaceholderId {
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct TraitUniverseIndex(u16);

impl TraitUniverseIndex {
    pub const ROOT: Self = Self(0);

    pub const fn new(value: u16) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u16 {
        self.0
    }

    pub fn next(self) -> Result<Self, TraitGoalError> {
        self.0
            .checked_add(1)
            .map(Self)
            .ok_or(TraitGoalError::UniverseOverflow)
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct TraitPlaceholder {
    pub universe: TraitUniverseIndex,
    pub id: TraitPlaceholderId,
}

impl TraitPlaceholder {
    pub const fn new(universe: TraitUniverseIndex, id: TraitPlaceholderId) -> Self {
        Self { universe, id }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TraitGoalType {
    Concrete(TraitTypeId),
    InferenceVariable(TraitInferenceVariableId),
    Placeholder(TraitPlaceholder),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraitUniverseAssignment {
    variable: TraitInferenceVariableId,
    value: TraitGoalType,
}

impl TraitUniverseAssignment {
    pub fn new(
        variable: TraitInferenceVariableId,
        value: TraitGoalType,
    ) -> Result<Self, TraitGoalError> {
        let value_universe = match value {
            TraitGoalType::Concrete(_) => TraitUniverseIndex::ROOT,
            TraitGoalType::InferenceVariable(variable) => variable.universe(),
            TraitGoalType::Placeholder(placeholder) => placeholder.universe,
        };
        if value_universe > variable.universe() {
            return Err(TraitGoalError::UniverseLeak);
        }
        Ok(Self { variable, value })
    }

    pub const fn variable(self) -> TraitInferenceVariableId {
        self.variable
    }

    pub const fn value(self) -> TraitGoalType {
        self.value
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct TraitGenericParameterId(u8);

impl TraitGenericParameterId {
    pub const fn new(value: u8) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u8 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BoundTraitGoalType {
    Concrete(TraitTypeId),
    Parameter(TraitGenericParameterId),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CanonicalTraitGoalType {
    Concrete(TraitTypeId),
    BoundVariable(u8),
    Placeholder(TraitPlaceholder),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ImplementedTraitGoal {
    pub trait_id: TraitId,
    pub self_type: TraitGoalType,
    arguments: [Option<TraitGoalType>; MAX_TRAIT_GOAL_ARGUMENTS],
    argument_count: usize,
}

impl ImplementedTraitGoal {
    pub const fn new(trait_id: TraitId, self_type: TraitGoalType) -> Self {
        Self {
            trait_id,
            self_type,
            arguments: [None; MAX_TRAIT_GOAL_ARGUMENTS],
            argument_count: 0,
        }
    }

    pub fn push_argument(&mut self, argument: TraitGoalType) -> Result<(), TraitGoalError> {
        let slot = self
            .arguments
            .get_mut(self.argument_count)
            .ok_or(TraitGoalError::TooManyArguments)?;
        *slot = Some(argument);
        self.argument_count += 1;
        Ok(())
    }

    pub fn arguments(&self) -> &[Option<TraitGoalType>] {
        &self.arguments[..self.argument_count]
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct TraitGoalTermId(u8);

impl TraitGoalTermId {
    pub const fn new(value: u8) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u8 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProjectionBearingTraitGoal {
    pub trait_id: TraitId,
    pub self_type: TraitGoalTermId,
    arguments: [Option<TraitGoalTermId>; MAX_TRAIT_GOAL_ARGUMENTS],
    argument_count: usize,
}

impl ProjectionBearingTraitGoal {
    pub const fn new(trait_id: TraitId, self_type: TraitGoalTermId) -> Self {
        Self {
            trait_id,
            self_type,
            arguments: [None; MAX_TRAIT_GOAL_ARGUMENTS],
            argument_count: 0,
        }
    }

    pub fn push_argument(&mut self, argument: TraitGoalTermId) -> Result<(), TraitGoalError> {
        let slot = self
            .arguments
            .get_mut(self.argument_count)
            .ok_or(TraitGoalError::TooManyArguments)?;
        *slot = Some(argument);
        self.argument_count += 1;
        Ok(())
    }

    pub fn arguments(&self) -> &[Option<TraitGoalTermId>] {
        &self.arguments[..self.argument_count]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TraitGoalTerm {
    Type(TraitGoalType),
    Projection {
        goal: ProjectionBearingTraitGoal,
        associated_type_id: TraitAssociatedTypeId,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraitGoalTermArena {
    terms: [Option<TraitGoalTerm>; MAX_TRAIT_GOAL_TERMS],
    term_count: usize,
}

impl TraitGoalTermArena {
    pub const EMPTY: Self = Self {
        terms: [None; MAX_TRAIT_GOAL_TERMS],
        term_count: 0,
    };

    pub fn intern_type(&mut self, ty: TraitGoalType) -> Result<TraitGoalTermId, TraitGoalError> {
        self.intern(TraitGoalTerm::Type(ty))
    }

    pub fn intern_projection(
        &mut self,
        goal: ProjectionBearingTraitGoal,
        associated_type_id: TraitAssociatedTypeId,
    ) -> Result<TraitGoalTermId, TraitGoalError> {
        validate_projection_bearing_goal(goal, self.term_count)?;
        self.intern(TraitGoalTerm::Projection {
            goal,
            associated_type_id,
        })
    }

    pub fn get(&self, id: TraitGoalTermId) -> Option<TraitGoalTerm> {
        self.terms.get(id.get() as usize).copied().flatten()
    }

    pub fn terms(&self) -> &[Option<TraitGoalTerm>] {
        &self.terms[..self.term_count]
    }

    fn intern(&mut self, term: TraitGoalTerm) -> Result<TraitGoalTermId, TraitGoalError> {
        if let Some((index, _)) = self.terms[..self.term_count]
            .iter()
            .enumerate()
            .find(|(_, existing)| **existing == Some(term))
        {
            return Ok(TraitGoalTermId::new(index as u8));
        }
        let slot = self
            .terms
            .get_mut(self.term_count)
            .ok_or(TraitGoalError::TooManyTraitGoalTerms)?;
        let id = TraitGoalTermId::new(self.term_count as u8);
        *slot = Some(term);
        self.term_count += 1;
        Ok(id)
    }
}

fn validate_projection_bearing_goal(
    goal: ProjectionBearingTraitGoal,
    term_count: usize,
) -> Result<(), TraitGoalError> {
    if goal.argument_count > goal.arguments.len()
        || goal.arguments[..goal.argument_count]
            .iter()
            .any(Option::is_none)
        || goal.arguments[goal.argument_count..]
            .iter()
            .any(Option::is_some)
    {
        return Err(TraitGoalError::InvalidGoal);
    }
    if goal.self_type.get() as usize >= term_count
        || goal.arguments().iter().any(|argument| {
            argument
                .as_ref()
                .is_none_or(|argument| argument.get() as usize >= term_count)
        })
    {
        return Err(TraitGoalError::InvalidTraitGoalTermReference);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BoundProjectionBearingTraitGoal {
    pub trait_id: TraitId,
    pub self_type: TraitGoalTermId,
    arguments: [Option<TraitGoalTermId>; MAX_TRAIT_GOAL_ARGUMENTS],
    argument_count: usize,
}

impl BoundProjectionBearingTraitGoal {
    pub const fn new(trait_id: TraitId, self_type: TraitGoalTermId) -> Self {
        Self {
            trait_id,
            self_type,
            arguments: [None; MAX_TRAIT_GOAL_ARGUMENTS],
            argument_count: 0,
        }
    }

    pub fn push_argument(&mut self, argument: TraitGoalTermId) -> Result<(), TraitGoalError> {
        let slot = self
            .arguments
            .get_mut(self.argument_count)
            .ok_or(TraitGoalError::TooManyArguments)?;
        *slot = Some(argument);
        self.argument_count += 1;
        Ok(())
    }

    pub fn arguments(&self) -> &[Option<TraitGoalTermId>] {
        &self.arguments[..self.argument_count]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BoundTraitGoalTerm {
    Type(BoundTraitGoalType),
    Projection {
        goal: BoundProjectionBearingTraitGoal,
        associated_type_id: TraitAssociatedTypeId,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BoundTraitGoalTermArena {
    terms: [Option<BoundTraitGoalTerm>; MAX_TRAIT_GOAL_TERMS],
    term_count: usize,
}

impl BoundTraitGoalTermArena {
    pub const EMPTY: Self = Self {
        terms: [None; MAX_TRAIT_GOAL_TERMS],
        term_count: 0,
    };

    pub fn intern_type(
        &mut self,
        ty: BoundTraitGoalType,
    ) -> Result<TraitGoalTermId, TraitGoalError> {
        self.intern(BoundTraitGoalTerm::Type(ty))
    }

    pub fn intern_projection(
        &mut self,
        goal: BoundProjectionBearingTraitGoal,
        associated_type_id: TraitAssociatedTypeId,
    ) -> Result<TraitGoalTermId, TraitGoalError> {
        validate_bound_projection_bearing_goal(goal, self.term_count)?;
        self.intern(BoundTraitGoalTerm::Projection {
            goal,
            associated_type_id,
        })
    }

    pub fn get(&self, id: TraitGoalTermId) -> Option<BoundTraitGoalTerm> {
        self.terms.get(id.get() as usize).copied().flatten()
    }

    pub fn terms(&self) -> &[Option<BoundTraitGoalTerm>] {
        &self.terms[..self.term_count]
    }

    fn intern(&mut self, term: BoundTraitGoalTerm) -> Result<TraitGoalTermId, TraitGoalError> {
        if let Some((index, _)) = self.terms[..self.term_count]
            .iter()
            .enumerate()
            .find(|(_, existing)| **existing == Some(term))
        {
            return Ok(TraitGoalTermId::new(index as u8));
        }
        let slot = self
            .terms
            .get_mut(self.term_count)
            .ok_or(TraitGoalError::TooManyTraitGoalTerms)?;
        let id = TraitGoalTermId::new(self.term_count as u8);
        *slot = Some(term);
        self.term_count += 1;
        Ok(id)
    }
}

fn validate_bound_projection_bearing_goal(
    goal: BoundProjectionBearingTraitGoal,
    term_count: usize,
) -> Result<(), TraitGoalError> {
    if goal.argument_count > goal.arguments.len()
        || goal.arguments[..goal.argument_count]
            .iter()
            .any(Option::is_none)
        || goal.arguments[goal.argument_count..]
            .iter()
            .any(Option::is_some)
    {
        return Err(TraitGoalError::InvalidGoal);
    }
    if goal.self_type.get() as usize >= term_count
        || goal.arguments().iter().any(|argument| {
            argument
                .as_ref()
                .is_none_or(|argument| argument.get() as usize >= term_count)
        })
    {
        return Err(TraitGoalError::InvalidTraitGoalTermReference);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InstantiatedProjectionBearingTraitGoal {
    pub arena: TraitGoalTermArena,
    pub goal: ProjectionBearingTraitGoal,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExistsProjectionBearingTraitGoal {
    parameter_count: usize,
    arena: BoundTraitGoalTermArena,
    goal: BoundProjectionBearingTraitGoal,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForAllProjectionBearingTraitGoal {
    parameter_count: usize,
    arena: BoundTraitGoalTermArena,
    goal: BoundProjectionBearingTraitGoal,
}

impl ForAllProjectionBearingTraitGoal {
    pub fn new(
        parameter_count: usize,
        arena: BoundTraitGoalTermArena,
        goal: BoundProjectionBearingTraitGoal,
    ) -> Result<Self, TraitGoalError> {
        if parameter_count > MAX_TRAIT_GENERIC_PARAMETERS {
            return Err(TraitGoalError::TooManyGenericParameters);
        }
        validate_bound_projection_bearing_goal(goal, arena.term_count)?;
        for term in arena.terms().iter().flatten() {
            if let BoundTraitGoalTerm::Type(ty) = term {
                validate_bound_type(*ty, parameter_count)?;
            }
        }
        Ok(Self {
            parameter_count,
            arena,
            goal,
        })
    }

    pub const fn parameter_count(self) -> usize {
        self.parameter_count
    }

    pub fn instantiate_in_universe(
        self,
        universe: TraitUniverseIndex,
    ) -> Result<InstantiatedProjectionBearingTraitGoal, TraitGoalError> {
        let mut arguments = [TraitGoalType::Placeholder(TraitPlaceholder::new(
            universe,
            TraitPlaceholderId::new(0),
        )); MAX_TRAIT_GENERIC_PARAMETERS];
        for (index, argument) in arguments[..self.parameter_count].iter_mut().enumerate() {
            *argument = TraitGoalType::Placeholder(TraitPlaceholder::new(
                universe,
                TraitPlaceholderId::new(index as u32),
            ));
        }
        instantiate_bound_term_goal(&self.arena, self.goal, &arguments[..self.parameter_count])
    }
}

impl ExistsProjectionBearingTraitGoal {
    pub fn new(
        parameter_count: usize,
        arena: BoundTraitGoalTermArena,
        goal: BoundProjectionBearingTraitGoal,
    ) -> Result<Self, TraitGoalError> {
        if parameter_count > MAX_TRAIT_GENERIC_PARAMETERS {
            return Err(TraitGoalError::TooManyGenericParameters);
        }
        validate_bound_projection_bearing_goal(goal, arena.term_count)?;
        for term in arena.terms().iter().flatten() {
            if let BoundTraitGoalTerm::Type(ty) = term {
                validate_bound_type(*ty, parameter_count)?;
            }
        }
        Ok(Self {
            parameter_count,
            arena,
            goal,
        })
    }

    pub fn instantiate_in_universe(
        self,
        universe: TraitUniverseIndex,
    ) -> Result<InstantiatedProjectionBearingTraitGoal, TraitGoalError> {
        let mut arguments =
            [TraitGoalType::InferenceVariable(TraitInferenceVariableId::in_universe(universe, 0));
                MAX_TRAIT_GENERIC_PARAMETERS];
        for (index, argument) in arguments[..self.parameter_count].iter_mut().enumerate() {
            *argument = TraitGoalType::InferenceVariable(TraitInferenceVariableId::in_universe(
                universe,
                index as u32,
            ));
        }
        instantiate_bound_term_goal(&self.arena, self.goal, &arguments[..self.parameter_count])
    }
}

fn instantiate_bound_term_goal(
    bound_arena: &BoundTraitGoalTermArena,
    bound_goal: BoundProjectionBearingTraitGoal,
    arguments: &[TraitGoalType],
) -> Result<InstantiatedProjectionBearingTraitGoal, TraitGoalError> {
    let mut arena = TraitGoalTermArena::EMPTY;
    let mut mapped = [None; MAX_TRAIT_GOAL_TERMS];
    for (index, term) in bound_arena.terms().iter().enumerate() {
        let term = term.as_ref().copied().ok_or(TraitGoalError::InvalidGoal)?;
        let instantiated = match term {
            BoundTraitGoalTerm::Type(ty) => {
                arena.intern_type(instantiate_bound_type(ty, arguments)?)?
            }
            BoundTraitGoalTerm::Projection {
                goal,
                associated_type_id,
            } => arena.intern_projection(
                map_bound_projection_bearing_goal(goal, &mapped[..index])?,
                associated_type_id,
            )?,
        };
        mapped[index] = Some(instantiated);
    }
    Ok(InstantiatedProjectionBearingTraitGoal {
        arena,
        goal: map_bound_projection_bearing_goal(bound_goal, &mapped[..bound_arena.term_count])?,
    })
}

fn map_bound_projection_bearing_goal(
    goal: BoundProjectionBearingTraitGoal,
    mapped: &[Option<TraitGoalTermId>],
) -> Result<ProjectionBearingTraitGoal, TraitGoalError> {
    let self_type = mapped
        .get(goal.self_type.get() as usize)
        .and_then(Option::as_ref)
        .copied()
        .ok_or(TraitGoalError::InvalidTraitGoalTermReference)?;
    let mut instantiated = ProjectionBearingTraitGoal::new(goal.trait_id, self_type);
    for argument in goal.arguments() {
        instantiated.push_argument(
            mapped
                .get(
                    argument
                        .as_ref()
                        .copied()
                        .ok_or(TraitGoalError::InvalidGoal)?
                        .get() as usize,
                )
                .and_then(Option::as_ref)
                .copied()
                .ok_or(TraitGoalError::InvalidTraitGoalTermReference)?,
        )?;
    }
    Ok(instantiated)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ImplementedTraitPredicates {
    predicates: [Option<ImplementedTraitGoal>; MAX_TRAIT_PREDICATES],
    predicate_count: usize,
}

impl ImplementedTraitPredicates {
    pub const EMPTY: Self = Self {
        predicates: [None; MAX_TRAIT_PREDICATES],
        predicate_count: 0,
    };

    pub fn push(&mut self, predicate: ImplementedTraitGoal) -> Result<(), TraitGoalError> {
        let slot = self
            .predicates
            .get_mut(self.predicate_count)
            .ok_or(TraitGoalError::TooManyPredicates)?;
        *slot = Some(predicate);
        self.predicate_count += 1;
        Ok(())
    }

    pub fn predicates(&self) -> &[Option<ImplementedTraitGoal>] {
        &self.predicates[..self.predicate_count]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BoundImplementedTraitGoal {
    pub trait_id: TraitId,
    pub self_type: BoundTraitGoalType,
    arguments: [Option<BoundTraitGoalType>; MAX_TRAIT_GOAL_ARGUMENTS],
    argument_count: usize,
}

impl BoundImplementedTraitGoal {
    pub const fn new(trait_id: TraitId, self_type: BoundTraitGoalType) -> Self {
        Self {
            trait_id,
            self_type,
            arguments: [None; MAX_TRAIT_GOAL_ARGUMENTS],
            argument_count: 0,
        }
    }

    pub fn push_argument(&mut self, argument: BoundTraitGoalType) -> Result<(), TraitGoalError> {
        let slot = self
            .arguments
            .get_mut(self.argument_count)
            .ok_or(TraitGoalError::TooManyArguments)?;
        *slot = Some(argument);
        self.argument_count += 1;
        Ok(())
    }

    pub fn arguments(&self) -> &[Option<BoundTraitGoalType>] {
        &self.arguments[..self.argument_count]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForAllImplementedTraitGoal {
    parameter_count: usize,
    pub goal: BoundImplementedTraitGoal,
}

impl ForAllImplementedTraitGoal {
    pub fn new(
        parameter_count: usize,
        goal: BoundImplementedTraitGoal,
    ) -> Result<Self, TraitGoalError> {
        if parameter_count > MAX_TRAIT_GENERIC_PARAMETERS {
            return Err(TraitGoalError::TooManyGenericParameters);
        }
        validate_bound_goal(goal, parameter_count)?;
        Ok(Self {
            parameter_count,
            goal,
        })
    }

    pub const fn parameter_count(self) -> usize {
        self.parameter_count
    }

    pub fn instantiate_in_universe(
        self,
        universe: TraitUniverseIndex,
    ) -> Result<ImplementedTraitGoal, TraitGoalError> {
        let mut arguments = [TraitGoalType::Placeholder(TraitPlaceholder::new(
            universe,
            TraitPlaceholderId::new(0),
        )); MAX_TRAIT_GENERIC_PARAMETERS];
        for (index, argument) in arguments[..self.parameter_count].iter_mut().enumerate() {
            *argument = TraitGoalType::Placeholder(TraitPlaceholder::new(
                universe,
                TraitPlaceholderId::new(index as u32),
            ));
        }
        instantiate_bound_goal(self.goal, &arguments[..self.parameter_count])
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExistsImplementedTraitGoal {
    parameter_count: usize,
    pub goal: BoundImplementedTraitGoal,
}

impl ExistsImplementedTraitGoal {
    pub fn new(
        parameter_count: usize,
        goal: BoundImplementedTraitGoal,
    ) -> Result<Self, TraitGoalError> {
        if parameter_count > MAX_TRAIT_GENERIC_PARAMETERS {
            return Err(TraitGoalError::TooManyGenericParameters);
        }
        validate_bound_goal(goal, parameter_count)?;
        Ok(Self {
            parameter_count,
            goal,
        })
    }

    pub const fn parameter_count(self) -> usize {
        self.parameter_count
    }

    pub fn instantiate_in_universe(
        self,
        universe: TraitUniverseIndex,
    ) -> Result<ImplementedTraitGoal, TraitGoalError> {
        let mut arguments =
            [TraitGoalType::InferenceVariable(TraitInferenceVariableId::in_universe(universe, 0));
                MAX_TRAIT_GENERIC_PARAMETERS];
        for (index, argument) in arguments[..self.parameter_count].iter_mut().enumerate() {
            *argument = TraitGoalType::InferenceVariable(TraitInferenceVariableId::in_universe(
                universe,
                index as u32,
            ));
        }
        instantiate_bound_goal(self.goal, &arguments[..self.parameter_count])
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InstantiatedTraitWhereClause {
    pub consequence: ImplementedTraitGoal,
    pub premises: ImplementedTraitPredicates,
    pub projection_premises: InferredTraitProjectionPredicates,
}

impl InstantiatedTraitWhereClause {
    pub const fn has_projection_premises(self) -> bool {
        !self.projection_premises.is_empty()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TraitWhereClauseElaboration {
    Unique(InstantiatedTraitWhereClause),
    Ambiguous,
    NoSolution,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraitWhereClause {
    parameter_count: usize,
    unsized_parameter_types: u64,
    relaxed_sized: u8,
    sized_by_projection: u8,
    pub consequence: BoundImplementedTraitGoal,
    premises: [Option<BoundImplementedTraitGoal>; MAX_TRAIT_PREDICATES],
    premise_count: usize,
    projection_premises: [Option<(BoundTraitProjection, BoundTraitGoalType)>; MAX_TRAIT_PREDICATES],
    projection_premise_count: usize,
}

impl TraitWhereClause {
    pub fn new(
        parameter_count: usize,
        consequence: BoundImplementedTraitGoal,
    ) -> Result<Self, TraitGoalError> {
        if parameter_count > MAX_TRAIT_GENERIC_PARAMETERS {
            return Err(TraitGoalError::TooManyGenericParameters);
        }
        validate_bound_goal(consequence, parameter_count)?;
        Ok(Self {
            parameter_count,
            unsized_parameter_types: 0,
            relaxed_sized: 0,
            sized_by_projection: 0,
            consequence,
            premises: [None; MAX_TRAIT_PREDICATES],
            premise_count: 0,
            projection_premises: [None; MAX_TRAIT_PREDICATES],
            projection_premise_count: 0,
        })
    }

    pub const fn parameter_count(&self) -> usize {
        self.parameter_count
    }

    pub fn push_premise(
        &mut self,
        premise: BoundImplementedTraitGoal,
    ) -> Result<(), TraitGoalError> {
        validate_bound_goal(premise, self.parameter_count)?;
        if self.premise_count + self.projection_premise_count >= MAX_TRAIT_PREDICATES {
            return Err(TraitGoalError::TooManyPredicates);
        }
        let slot = self
            .premises
            .get_mut(self.premise_count)
            .ok_or(TraitGoalError::TooManyPredicates)?;
        *slot = Some(premise);
        self.premise_count += 1;
        Ok(())
    }

    pub fn premises(&self) -> &[Option<BoundImplementedTraitGoal>] {
        &self.premises[..self.premise_count]
    }

    pub fn push_projection_premise(
        &mut self,
        projection: BoundTraitProjection,
        expected: BoundTraitGoalType,
    ) -> Result<(), TraitGoalError> {
        validate_bound_goal(projection.goal, self.parameter_count)?;
        validate_bound_type(expected, self.parameter_count)?;
        if self.premise_count + self.projection_premise_count >= MAX_TRAIT_PREDICATES {
            return Err(TraitGoalError::TooManyPredicates);
        }
        let slot = self
            .projection_premises
            .get_mut(self.projection_premise_count)
            .ok_or(TraitGoalError::TooManyPredicates)?;
        *slot = Some((projection, expected));
        self.projection_premise_count += 1;
        Ok(())
    }

    pub fn projection_premises(&self) -> &[Option<(BoundTraitProjection, BoundTraitGoalType)>] {
        &self.projection_premises[..self.projection_premise_count]
    }

    pub fn instantiate(
        self,
        arguments: &[TraitTypeId],
    ) -> Result<InstantiatedTraitWhereClause, TraitGoalError> {
        if arguments.len() != self.parameter_count {
            return Err(TraitGoalError::WrongGenericArgumentCount);
        }
        let mut goal_arguments =
            [TraitGoalType::Concrete(TraitTypeId::new(0)); MAX_TRAIT_GENERIC_PARAMETERS];
        for (index, argument) in arguments.iter().copied().enumerate() {
            goal_arguments[index] = TraitGoalType::Concrete(argument);
        }
        self.instantiate_goal_types(&goal_arguments[..arguments.len()])
    }

    pub fn instantiate_rigid(
        self,
        universe: TraitUniverseIndex,
    ) -> Result<InstantiatedTraitWhereClause, TraitGoalError> {
        let mut arguments = [TraitGoalType::Placeholder(TraitPlaceholder::new(
            universe,
            TraitPlaceholderId::new(0),
        )); MAX_TRAIT_GENERIC_PARAMETERS];
        for (index, argument) in arguments[..self.parameter_count].iter_mut().enumerate() {
            *argument = TraitGoalType::Placeholder(TraitPlaceholder::new(
                universe,
                TraitPlaceholderId::new(index as u32),
            ));
        }
        self.instantiate_goal_types(&arguments[..self.parameter_count])
    }

    fn instantiate_goal_types(
        self,
        arguments: &[TraitGoalType],
    ) -> Result<InstantiatedTraitWhereClause, TraitGoalError> {
        if arguments.len() != self.parameter_count {
            return Err(TraitGoalError::WrongGenericArgumentCount);
        }
        let consequence = instantiate_bound_goal(self.consequence, arguments)?;
        let mut premises = ImplementedTraitPredicates::EMPTY;
        for premise in self.premises().iter() {
            premises.push(instantiate_bound_goal(
                premise
                    .as_ref()
                    .copied()
                    .ok_or(TraitGoalError::InvalidGoal)?,
                arguments,
            )?)?;
        }
        let mut projection_premises = InferredTraitProjectionPredicates::EMPTY;
        for premise in self.projection_premises() {
            let (projection, expected) = premise
                .as_ref()
                .copied()
                .ok_or(TraitGoalError::InvalidGoal)?;
            projection_premises.push(InferredTraitProjectionEquality {
                goal: instantiate_bound_goal(projection.goal, arguments)?,
                associated_type_id: projection.associated_type_id,
                expected: instantiate_bound_type(expected, arguments)?,
            })?;
        }
        Ok(InstantiatedTraitWhereClause {
            consequence,
            premises,
            projection_premises,
        })
    }

    pub fn elaborate(
        self,
        consequence: ImplementedTraitGoal,
    ) -> Result<TraitWhereClauseElaboration, TraitGoalError> {
        validate_concrete_goal(consequence)?;
        self.elaborate_rigid(consequence)
    }

    fn allows_parameter_type(
        &self,
        parameter: usize,
        ty: TraitGoalType,
        assumptions: Option<&TraitProofAssumptions>,
    ) -> bool {
        let bit = 1u8 << parameter;
        match ty {
            TraitGoalType::Concrete(ty) => {
                (self.relaxed_sized & !self.sized_by_projection & bit != 0)
                    || 1u64
                        .checked_shl(ty.get())
                        .is_none_or(|bit| self.unsized_parameter_types & bit == 0)
            }
            TraitGoalType::Placeholder(placeholder) => {
                self.relaxed_sized & bit != 0
                    || !assumptions.is_some_and(|bounds| bounds.may_be_unsized(placeholder))
            }
            TraitGoalType::InferenceVariable(_) => true,
        }
    }

    fn rigid_bindings(
        self,
        consequence: ImplementedTraitGoal,
        assumptions: Option<&TraitProofAssumptions>,
    ) -> Result<Option<[Option<TraitGoalType>; MAX_TRAIT_GENERIC_PARAMETERS]>, TraitGoalError> {
        validate_rigid_goal(consequence)?;
        if self.consequence.trait_id != consequence.trait_id
            || self.consequence.argument_count != consequence.argument_count
        {
            return Ok(None);
        }
        let mut bindings = [None; MAX_TRAIT_GENERIC_PARAMETERS];
        if !bound_type_matches_rigid(
            self.consequence.self_type,
            rigid_goal_type(consequence.self_type)?,
            &mut bindings,
        ) {
            return Ok(None);
        }
        for (bound, concrete) in self
            .consequence
            .arguments()
            .iter()
            .zip(consequence.arguments())
        {
            let bound = bound.as_ref().copied().ok_or(TraitGoalError::InvalidGoal)?;
            let rigid = concrete
                .as_ref()
                .copied()
                .ok_or(TraitGoalError::InvalidGoal)?;
            if !bound_type_matches_rigid(bound, rigid_goal_type(rigid)?, &mut bindings) {
                return Ok(None);
            }
        }
        if bindings.iter().enumerate().any(|(index, binding)| {
            binding.is_some_and(|ty| !self.allows_parameter_type(index, ty, assumptions))
        }) {
            return Ok(None);
        }
        Ok(Some(bindings))
    }

    pub fn elaborate_rigid(
        self,
        consequence: ImplementedTraitGoal,
    ) -> Result<TraitWhereClauseElaboration, TraitGoalError> {
        self.elaborate_rigid_in_scope(consequence, None)
    }

    fn elaborate_rigid_in_scope(
        self,
        consequence: ImplementedTraitGoal,
        assumptions: Option<&TraitProofAssumptions>,
    ) -> Result<TraitWhereClauseElaboration, TraitGoalError> {
        let Some(bindings) = self.rigid_bindings(consequence, assumptions)? else {
            return Ok(TraitWhereClauseElaboration::NoSolution);
        };
        let mut arguments =
            [TraitGoalType::Concrete(TraitTypeId::new(0)); MAX_TRAIT_GENERIC_PARAMETERS];
        for (index, binding) in bindings[..self.parameter_count].iter().enumerate() {
            let Some(binding) = binding else {
                return Ok(TraitWhereClauseElaboration::Ambiguous);
            };
            arguments[index] = *binding;
        }
        self.instantiate_goal_types(&arguments[..self.parameter_count])
            .map(TraitWhereClauseElaboration::Unique)
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct GenericTraitImplementationId(u32);

impl GenericTraitImplementationId {
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct IdentifiedGenericTraitImplementation {
    id: GenericTraitImplementationId,
    implementation: TraitWhereClause,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GenericTraitImplementationAnswer {
    pub implementation_id: GenericTraitImplementationId,
    pub instantiated: InstantiatedTraitWhereClause,
    arguments: [Option<TraitGoalType>; MAX_TRAIT_GENERIC_PARAMETERS],
    argument_count: usize,
}

impl GenericTraitImplementationAnswer {
    pub fn arguments(&self) -> &[Option<TraitGoalType>] {
        &self.arguments[..self.argument_count]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GenericTraitImplementationSolution {
    Unique(GenericTraitImplementationAnswer),
    Ambiguous,
    NoSolution,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SymbolicTraitGoalSubstitution {
    bindings: [Option<TraitUniverseAssignment>; MAX_CANONICAL_TRAIT_VARIABLES],
    binding_count: usize,
}

impl SymbolicTraitGoalSubstitution {
    pub fn bindings(&self) -> &[Option<TraitUniverseAssignment>] {
        &self.bindings[..self.binding_count]
    }

    pub fn binding(&self, variable: TraitInferenceVariableId) -> Option<TraitGoalType> {
        self.bindings()
            .iter()
            .flatten()
            .find(|binding| binding.variable() == variable)
            .map(|binding| binding.value())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GenericExistentialTraitGoalAnswer {
    pub implementation_id: GenericTraitImplementationId,
    pub instantiated: InstantiatedTraitWhereClause,
    pub substitution: SymbolicTraitGoalSubstitution,
    arguments: [TraitGoalType; MAX_TRAIT_GENERIC_PARAMETERS],
    argument_count: usize,
}

impl GenericExistentialTraitGoalAnswer {
    pub fn arguments(&self) -> &[TraitGoalType] {
        &self.arguments[..self.argument_count]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GenericExistentialTraitGoalSolution {
    Unique(GenericExistentialTraitGoalAnswer),
    Ambiguous,
    NoSolution,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InferredTraitGoalAnswer {
    pub substitution: SymbolicTraitGoalSubstitution,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InferredTraitGoalSolution {
    Unique(InferredTraitGoalAnswer),
    Ambiguous,
    NoSolution,
    Cycle,
    Overflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InferredTraitProjectionAnswer {
    pub substitution: SymbolicTraitGoalSubstitution,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InferredTraitProjectionSolution {
    Unique(InferredTraitProjectionAnswer),
    Ambiguous,
    NoSolution,
    Cycle,
    Overflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraitGoalTermNormalizationAnswer {
    pub value: TraitGoalType,
    pub substitution: SymbolicTraitGoalSubstitution,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TraitGoalTermNormalizationSolution {
    Unique(TraitGoalTermNormalizationAnswer),
    Ambiguous,
    NoSolution,
    Cycle,
    Overflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GenericTraitImplementationDatabase {
    implementations:
        [Option<IdentifiedGenericTraitImplementation>; MAX_GENERIC_TRAIT_IMPLEMENTATIONS],
    implementation_count: usize,
}

impl GenericTraitImplementationDatabase {
    pub const EMPTY: Self = Self {
        implementations: [None; MAX_GENERIC_TRAIT_IMPLEMENTATIONS],
        implementation_count: 0,
    };

    pub fn insert(
        &mut self,
        id: GenericTraitImplementationId,
        implementation: TraitWhereClause,
    ) -> Result<(), TraitGoalError> {
        for existing in self.implementations[..self.implementation_count]
            .iter()
            .flatten()
            .copied()
        {
            if existing.id == id {
                return Err(TraitGoalError::DuplicateGenericImplementationId);
            }
            if generic_trait_implementation_heads_overlap(existing.implementation, implementation) {
                return Err(TraitGoalError::OverlappingGenericImplementation);
            }
        }
        let slot = self
            .implementations
            .get_mut(self.implementation_count)
            .ok_or(TraitGoalError::TooManyGenericImplementations)?;
        *slot = Some(IdentifiedGenericTraitImplementation { id, implementation });
        self.implementation_count += 1;
        Ok(())
    }

    pub fn insert_coherent_with_exact(
        &mut self,
        exact: &TraitImplementationDatabase,
        id: GenericTraitImplementationId,
        implementation: TraitWhereClause,
    ) -> Result<(), TraitGoalError> {
        if exact.implementations[..exact.implementation_count]
            .iter()
            .flatten()
            .copied()
            .any(|header| generic_trait_implementation_overlaps_exact(implementation, header))
        {
            return Err(TraitGoalError::OverlappingExactAndGenericImplementation);
        }
        self.insert(id, implementation)
    }

    pub fn select(
        &self,
        goal: ImplementedTraitGoal,
    ) -> Result<GenericTraitImplementationSolution, TraitGoalError> {
        validate_concrete_goal(goal)?;
        let mut selected = None;
        for implementation in self.implementations[..self.implementation_count]
            .iter()
            .flatten()
            .copied()
        {
            match implementation.implementation.elaborate(goal)? {
                TraitWhereClauseElaboration::Unique(instantiated) => {
                    if selected.is_some() {
                        return Ok(GenericTraitImplementationSolution::Ambiguous);
                    }
                    let arguments = implementation
                        .implementation
                        .rigid_bindings(goal, None)?
                        .ok_or(TraitGoalError::InvalidGoal)?;
                    selected = Some(GenericTraitImplementationAnswer {
                        implementation_id: implementation.id,
                        instantiated,
                        arguments,
                        argument_count: implementation.implementation.parameter_count,
                    });
                }
                TraitWhereClauseElaboration::Ambiguous => {
                    return Ok(GenericTraitImplementationSolution::Ambiguous);
                }
                TraitWhereClauseElaboration::NoSolution => {}
            }
        }
        Ok(selected.map_or(
            GenericTraitImplementationSolution::NoSolution,
            GenericTraitImplementationSolution::Unique,
        ))
    }

    pub fn select_rigid(
        &self,
        goal: ImplementedTraitGoal,
    ) -> Result<GenericTraitImplementationSolution, TraitGoalError> {
        self.select_rigid_in_scope(goal, None)
    }

    fn select_rigid_in_scope(
        &self,
        goal: ImplementedTraitGoal,
        assumptions: Option<&TraitProofAssumptions>,
    ) -> Result<GenericTraitImplementationSolution, TraitGoalError> {
        validate_rigid_goal(goal)?;
        let mut selected = None;
        for implementation in self.implementations[..self.implementation_count]
            .iter()
            .flatten()
            .copied()
        {
            match implementation
                .implementation
                .elaborate_rigid_in_scope(goal, assumptions)?
            {
                TraitWhereClauseElaboration::Unique(instantiated) => {
                    if selected.is_some() {
                        return Ok(GenericTraitImplementationSolution::Ambiguous);
                    }
                    let arguments = implementation
                        .implementation
                        .rigid_bindings(goal, assumptions)?
                        .ok_or(TraitGoalError::InvalidGoal)?;
                    selected = Some(GenericTraitImplementationAnswer {
                        implementation_id: implementation.id,
                        instantiated,
                        arguments,
                        argument_count: implementation.implementation.parameter_count,
                    });
                }
                TraitWhereClauseElaboration::Ambiguous => {
                    return Ok(GenericTraitImplementationSolution::Ambiguous);
                }
                TraitWhereClauseElaboration::NoSolution => {}
            }
        }
        Ok(selected.map_or(
            GenericTraitImplementationSolution::NoSolution,
            GenericTraitImplementationSolution::Unique,
        ))
    }

    pub fn select_existential(
        &self,
        goal: ImplementedTraitGoal,
    ) -> Result<GenericExistentialTraitGoalSolution, TraitGoalError> {
        validate_existential_goal(goal)?;
        let canonicalized = canonicalize_implemented_trait_goal_with_variables(goal)?;
        let mut selected = None;
        for implementation in self.implementations[..self.implementation_count]
            .iter()
            .flatten()
            .copied()
        {
            match match_generic_existential_head(implementation.implementation, canonicalized)? {
                GenericExistentialHeadMatch::Unique {
                    arguments,
                    substitution,
                } => {
                    if selected.is_some() {
                        return Ok(GenericExistentialTraitGoalSolution::Ambiguous);
                    }
                    selected = Some(GenericExistentialTraitGoalAnswer {
                        implementation_id: implementation.id,
                        instantiated: implementation.implementation.instantiate_goal_types(
                            &arguments[..implementation.implementation.parameter_count],
                        )?,
                        substitution,
                        arguments,
                        argument_count: implementation.implementation.parameter_count,
                    });
                }
                GenericExistentialHeadMatch::Ambiguous => {
                    return Ok(GenericExistentialTraitGoalSolution::Ambiguous);
                }
                GenericExistentialHeadMatch::NoSolution => {}
            }
        }
        Ok(selected.map_or(
            GenericExistentialTraitGoalSolution::NoSolution,
            GenericExistentialTraitGoalSolution::Unique,
        ))
    }

    fn find(
        &self,
        id: GenericTraitImplementationId,
    ) -> Option<IdentifiedGenericTraitImplementation> {
        self.implementations[..self.implementation_count]
            .iter()
            .flatten()
            .copied()
            .find(|implementation| implementation.id == id)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GenericExistentialHeadMatch {
    Unique {
        arguments: [TraitGoalType; MAX_TRAIT_GENERIC_PARAMETERS],
        substitution: SymbolicTraitGoalSubstitution,
    },
    Ambiguous,
    NoSolution,
}

fn match_generic_existential_head(
    implementation: TraitWhereClause,
    query: CanonicalizedImplementedTraitGoal,
) -> Result<GenericExistentialHeadMatch, TraitGoalError> {
    if implementation.consequence.trait_id != query.goal.trait_id
        || implementation.consequence.argument_count != query.goal.argument_count
    {
        return Ok(GenericExistentialHeadMatch::NoSolution);
    }
    let mut unifier = FlatExistentialHeadUnifier::NEW;
    if !unifier.unify(implementation.consequence.self_type, query.goal.self_type)? {
        return Ok(GenericExistentialHeadMatch::NoSolution);
    }
    for (implementation, query) in implementation
        .consequence
        .arguments()
        .iter()
        .zip(query.goal.arguments())
    {
        let implementation = implementation
            .as_ref()
            .copied()
            .ok_or(TraitGoalError::InvalidGoal)?;
        let query = query.as_ref().copied().ok_or(TraitGoalError::InvalidGoal)?;
        if !unifier.unify(implementation, query)? {
            return Ok(GenericExistentialHeadMatch::NoSolution);
        }
    }

    let mut arguments =
        [TraitGoalType::Concrete(TraitTypeId::new(0)); MAX_TRAIT_GENERIC_PARAMETERS];
    for (index, argument) in arguments[..implementation.parameter_count]
        .iter_mut()
        .enumerate()
    {
        let root = unifier.root(index);
        *argument = if let Some(concrete) = unifier.concrete[root] {
            if !implementation.allows_parameter_type(index, TraitGoalType::Concrete(concrete), None)
            {
                return Ok(GenericExistentialHeadMatch::NoSolution);
            }
            TraitGoalType::Concrete(concrete)
        } else if let Some(variable) = existential_root_representative(unifier, root, query) {
            TraitGoalType::InferenceVariable(variable)
        } else {
            return Ok(GenericExistentialHeadMatch::Ambiguous);
        };
    }

    let mut bindings = [None; MAX_CANONICAL_TRAIT_VARIABLES];
    for (index, variable) in query.variables().iter().enumerate() {
        let variable = variable
            .as_ref()
            .copied()
            .ok_or(TraitGoalError::InvalidGoal)?;
        let root = unifier.root(MAX_TRAIT_GENERIC_PARAMETERS + index);
        let value = unifier.concrete[root]
            .map(TraitGoalType::Concrete)
            .or_else(|| {
                existential_root_representative(unifier, root, query)
                    .map(TraitGoalType::InferenceVariable)
            })
            .ok_or(TraitGoalError::InvalidGoal)?;
        bindings[index] = Some(TraitUniverseAssignment::new(variable, value)?);
    }
    Ok(GenericExistentialHeadMatch::Unique {
        arguments,
        substitution: SymbolicTraitGoalSubstitution {
            bindings,
            binding_count: query.variable_count,
        },
    })
}

fn existential_root_representative(
    unifier: FlatExistentialHeadUnifier,
    root: usize,
    query: CanonicalizedImplementedTraitGoal,
) -> Option<TraitInferenceVariableId> {
    query
        .variables()
        .iter()
        .enumerate()
        .filter_map(|(index, variable)| {
            (unifier.root(MAX_TRAIT_GENERIC_PARAMETERS + index) == root)
                .then(|| variable.as_ref().copied())
                .flatten()
        })
        .min()
}

#[derive(Clone, Copy)]
struct FlatExistentialHeadUnifier {
    parents: [u8; MAX_TRAIT_GENERIC_PARAMETERS + MAX_CANONICAL_TRAIT_VARIABLES],
    concrete: [Option<TraitTypeId>; MAX_TRAIT_GENERIC_PARAMETERS + MAX_CANONICAL_TRAIT_VARIABLES],
}

impl FlatExistentialHeadUnifier {
    const NEW: Self = Self {
        parents: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        concrete: [None; MAX_TRAIT_GENERIC_PARAMETERS + MAX_CANONICAL_TRAIT_VARIABLES],
    };

    fn unify(
        &mut self,
        implementation: BoundTraitGoalType,
        query: CanonicalTraitGoalType,
    ) -> Result<bool, TraitGoalError> {
        match (implementation, query) {
            (
                BoundTraitGoalType::Concrete(implementation),
                CanonicalTraitGoalType::Concrete(query),
            ) => Ok(implementation == query),
            (
                BoundTraitGoalType::Concrete(implementation),
                CanonicalTraitGoalType::BoundVariable(query),
            ) => Ok(self.constrain(
                MAX_TRAIT_GENERIC_PARAMETERS + query as usize,
                implementation,
            )),
            (
                BoundTraitGoalType::Parameter(implementation),
                CanonicalTraitGoalType::Concrete(query),
            ) => Ok(self.constrain(implementation.get() as usize, query)),
            (
                BoundTraitGoalType::Parameter(implementation),
                CanonicalTraitGoalType::BoundVariable(query),
            ) => Ok(self.union(
                implementation.get() as usize,
                MAX_TRAIT_GENERIC_PARAMETERS + query as usize,
            )),
            (_, CanonicalTraitGoalType::Placeholder(_)) => {
                Err(TraitGoalError::NonExistentialClauseQuery)
            }
        }
    }

    fn root(self, mut variable: usize) -> usize {
        while self.parents[variable] as usize != variable {
            variable = self.parents[variable] as usize;
        }
        variable
    }

    fn constrain(&mut self, variable: usize, concrete: TraitTypeId) -> bool {
        let root = self.root(variable);
        match self.concrete[root] {
            Some(existing) => existing == concrete,
            None => {
                self.concrete[root] = Some(concrete);
                true
            }
        }
    }

    fn union(&mut self, left: usize, right: usize) -> bool {
        let left = self.root(left);
        let right = self.root(right);
        if left == right {
            return true;
        }
        match (self.concrete[left], self.concrete[right]) {
            (Some(left), Some(right)) if left != right => return false,
            _ => {}
        }
        self.parents[right] = left as u8;
        if self.concrete[left].is_none() {
            self.concrete[left] = self.concrete[right];
        }
        true
    }
}

pub fn generic_trait_implementation_heads_overlap(
    left: TraitWhereClause,
    right: TraitWhereClause,
) -> bool {
    if left.consequence.trait_id != right.consequence.trait_id
        || left.consequence.argument_count != right.consequence.argument_count
    {
        return false;
    }
    let mut unifier = FlatGenericHeadUnifier::NEW;
    if !unifier.unify(left.consequence.self_type, right.consequence.self_type) {
        return false;
    }
    if !left
        .consequence
        .arguments()
        .iter()
        .zip(right.consequence.arguments())
        .all(|(left, right)| {
            left.zip(*right)
                .is_some_and(|(left, right)| unifier.unify(left, right))
        })
    {
        return false;
    }
    [(0, left), (MAX_TRAIT_GENERIC_PARAMETERS, right)]
        .into_iter()
        .all(|(offset, clause)| {
            (0..clause.parameter_count).all(|parameter| {
                unifier.concrete[unifier.root(offset + parameter)].is_none_or(|ty| {
                    clause.allows_parameter_type(parameter, TraitGoalType::Concrete(ty), None)
                })
            })
        })
}

pub fn generic_trait_implementation_overlaps_exact(
    generic: TraitWhereClause,
    exact: TraitImplementationHeader,
) -> bool {
    if generic.consequence.trait_id != exact.trait_id
        || generic.consequence.argument_count != exact.argument_count
    {
        return false;
    }
    let mut bindings = [None; MAX_TRAIT_GENERIC_PARAMETERS];
    if !bound_type_matches_exact(
        generic.consequence.self_type,
        exact.self_type,
        &mut bindings,
    ) {
        return false;
    }
    generic
        .consequence
        .arguments()
        .iter()
        .zip(exact.arguments())
        .all(|(generic, exact)| {
            generic.zip(*exact).is_some_and(|(generic, exact)| {
                bound_type_matches_exact(generic, exact, &mut bindings)
            })
        })
        && bindings.into_iter().enumerate().all(|(parameter, ty)| {
            ty.is_none_or(|ty| {
                generic.allows_parameter_type(parameter, TraitGoalType::Concrete(ty), None)
            })
        })
}

fn bound_type_matches_exact(
    generic: BoundTraitGoalType,
    exact: TraitTypeId,
    bindings: &mut [Option<TraitTypeId>; MAX_TRAIT_GENERIC_PARAMETERS],
) -> bool {
    match generic {
        BoundTraitGoalType::Concrete(generic) => generic == exact,
        BoundTraitGoalType::Parameter(parameter) => {
            let Some(binding) = bindings.get_mut(parameter.get() as usize) else {
                return false;
            };
            match *binding {
                Some(generic) => generic == exact,
                None => {
                    *binding = Some(exact);
                    true
                }
            }
        }
    }
}

const FLAT_GENERIC_HEAD_VARIABLES: usize = MAX_TRAIT_GENERIC_PARAMETERS * 2;

#[derive(Clone, Copy)]
struct FlatGenericHeadUnifier {
    parents: [u8; FLAT_GENERIC_HEAD_VARIABLES],
    concrete: [Option<TraitTypeId>; FLAT_GENERIC_HEAD_VARIABLES],
}

impl FlatGenericHeadUnifier {
    const NEW: Self = Self {
        parents: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        concrete: [None; FLAT_GENERIC_HEAD_VARIABLES],
    };

    fn unify(&mut self, left: BoundTraitGoalType, right: BoundTraitGoalType) -> bool {
        match (left, right) {
            (BoundTraitGoalType::Concrete(left), BoundTraitGoalType::Concrete(right)) => {
                left == right
            }
            (BoundTraitGoalType::Parameter(left), BoundTraitGoalType::Concrete(right)) => {
                self.constrain(left.get() as usize, right)
            }
            (BoundTraitGoalType::Concrete(left), BoundTraitGoalType::Parameter(right)) => {
                self.constrain(MAX_TRAIT_GENERIC_PARAMETERS + right.get() as usize, left)
            }
            (BoundTraitGoalType::Parameter(left), BoundTraitGoalType::Parameter(right)) => self
                .union(
                    left.get() as usize,
                    MAX_TRAIT_GENERIC_PARAMETERS + right.get() as usize,
                ),
        }
    }

    fn root(&self, mut variable: usize) -> usize {
        while self.parents[variable] as usize != variable {
            variable = self.parents[variable] as usize;
        }
        variable
    }

    fn constrain(&mut self, variable: usize, concrete: TraitTypeId) -> bool {
        let root = self.root(variable);
        match self.concrete[root] {
            Some(existing) => existing == concrete,
            None => {
                self.concrete[root] = Some(concrete);
                true
            }
        }
    }

    fn union(&mut self, left: usize, right: usize) -> bool {
        let left = self.root(left);
        let right = self.root(right);
        if left == right {
            return true;
        }
        match (self.concrete[left], self.concrete[right]) {
            (Some(left), Some(right)) if left != right => return false,
            _ => {}
        }
        self.parents[right] = left as u8;
        if self.concrete[left].is_none() {
            self.concrete[left] = self.concrete[right];
        }
        true
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct TraitWhereClauseId(u32);

impl TraitWhereClauseId {
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraitWhereClauseAnswer {
    pub clause_id: TraitWhereClauseId,
    pub instantiated: InstantiatedTraitWhereClause,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TraitWhereClauseSolution {
    Unique(TraitWhereClauseAnswer),
    Ambiguous,
    NoSolution,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InferredTraitWhereClauseAnswer {
    pub clause_id: TraitWhereClauseId,
    pub instantiated: InstantiatedTraitWhereClause,
    pub substitution: SymbolicTraitGoalSubstitution,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InferredTraitWhereClauseSolution {
    Unique(InferredTraitWhereClauseAnswer),
    Ambiguous,
    NoSolution,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TraitProofSolution {
    Proven,
    Ambiguous,
    NoSolution,
    Cycle,
    Overflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CoinductiveTraitDatabase {
    traits: [Option<TraitId>; MAX_COINDUCTIVE_TRAITS],
    trait_count: usize,
}

impl CoinductiveTraitDatabase {
    pub const EMPTY: Self = Self {
        traits: [None; MAX_COINDUCTIVE_TRAITS],
        trait_count: 0,
    };

    pub fn insert(&mut self, trait_id: TraitId) -> Result<(), TraitGoalError> {
        if self.traits[..self.trait_count].contains(&Some(trait_id)) {
            return Err(TraitGoalError::DuplicateCoinductiveTrait);
        }
        let slot = self
            .traits
            .get_mut(self.trait_count)
            .ok_or(TraitGoalError::TooManyCoinductiveTraits)?;
        *slot = Some(trait_id);
        self.trait_count += 1;
        Ok(())
    }

    pub fn contains(self, trait_id: TraitId) -> bool {
        self.traits[..self.trait_count].contains(&Some(trait_id))
    }

    pub const fn trait_count(self) -> usize {
        self.trait_count
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct IdentifiedTraitWhereClause {
    id: TraitWhereClauseId,
    clause: TraitWhereClause,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraitWhereClauseDatabase {
    clauses: [Option<IdentifiedTraitWhereClause>; MAX_TRAIT_WHERE_CLAUSES],
    clause_count: usize,
}

impl TraitWhereClauseDatabase {
    pub const EMPTY: Self = Self {
        clauses: [None; MAX_TRAIT_WHERE_CLAUSES],
        clause_count: 0,
    };

    pub fn insert(
        &mut self,
        id: TraitWhereClauseId,
        clause: TraitWhereClause,
    ) -> Result<(), TraitGoalError> {
        for existing in self.clauses[..self.clause_count].iter().flatten().copied() {
            if existing.id == id {
                return Err(TraitGoalError::DuplicateWhereClauseId);
            }
            if existing.clause == clause {
                return Err(TraitGoalError::DuplicateWhereClause);
            }
        }
        let slot = self
            .clauses
            .get_mut(self.clause_count)
            .ok_or(TraitGoalError::TooManyWhereClauses)?;
        *slot = Some(IdentifiedTraitWhereClause { id, clause });
        self.clause_count += 1;
        Ok(())
    }

    pub fn elaborate(
        &self,
        consequence: ImplementedTraitGoal,
    ) -> Result<TraitWhereClauseSolution, TraitGoalError> {
        validate_concrete_goal(consequence)?;
        let mut selected = None;
        for candidate in self.clauses[..self.clause_count].iter().flatten().copied() {
            match candidate.clause.elaborate(consequence)? {
                TraitWhereClauseElaboration::Unique(instantiated) => {
                    if selected.is_some() {
                        return Ok(TraitWhereClauseSolution::Ambiguous);
                    }
                    selected = Some(TraitWhereClauseAnswer {
                        clause_id: candidate.id,
                        instantiated,
                    });
                }
                TraitWhereClauseElaboration::Ambiguous => {
                    return Ok(TraitWhereClauseSolution::Ambiguous);
                }
                TraitWhereClauseElaboration::NoSolution => {}
            }
        }
        Ok(selected.map_or(
            TraitWhereClauseSolution::NoSolution,
            TraitWhereClauseSolution::Unique,
        ))
    }

    pub fn elaborate_rigid(
        &self,
        consequence: ImplementedTraitGoal,
    ) -> Result<TraitWhereClauseSolution, TraitGoalError> {
        validate_rigid_goal(consequence)?;
        let mut selected = None;
        for candidate in self.clauses[..self.clause_count].iter().flatten().copied() {
            match candidate.clause.elaborate_rigid(consequence)? {
                TraitWhereClauseElaboration::Unique(instantiated) => {
                    if selected.is_some() {
                        return Ok(TraitWhereClauseSolution::Ambiguous);
                    }
                    selected = Some(TraitWhereClauseAnswer {
                        clause_id: candidate.id,
                        instantiated,
                    });
                }
                TraitWhereClauseElaboration::Ambiguous => {
                    return Ok(TraitWhereClauseSolution::Ambiguous);
                }
                TraitWhereClauseElaboration::NoSolution => {}
            }
        }
        Ok(selected.map_or(
            TraitWhereClauseSolution::NoSolution,
            TraitWhereClauseSolution::Unique,
        ))
    }

    pub fn elaborate_existential(
        &self,
        consequence: ImplementedTraitGoal,
    ) -> Result<InferredTraitWhereClauseSolution, TraitGoalError> {
        validate_existential_goal(consequence)?;
        let canonicalized = canonicalize_implemented_trait_goal_with_variables(consequence)?;
        let mut selected = None;
        for candidate in self.clauses[..self.clause_count].iter().flatten().copied() {
            match match_generic_existential_head(candidate.clause, canonicalized)? {
                GenericExistentialHeadMatch::Unique {
                    arguments,
                    substitution,
                } => {
                    if selected.is_some() {
                        return Ok(InferredTraitWhereClauseSolution::Ambiguous);
                    }
                    selected = Some(InferredTraitWhereClauseAnswer {
                        clause_id: candidate.id,
                        instantiated: candidate.clause.instantiate_goal_types(
                            &arguments[..candidate.clause.parameter_count],
                        )?,
                        substitution,
                    });
                }
                GenericExistentialHeadMatch::Ambiguous => {
                    return Ok(InferredTraitWhereClauseSolution::Ambiguous);
                }
                GenericExistentialHeadMatch::NoSolution => {}
            }
        }
        Ok(selected.map_or(
            InferredTraitWhereClauseSolution::NoSolution,
            InferredTraitWhereClauseSolution::Unique,
        ))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProjectionBearingTraitClause {
    parameter_count: usize,
    arena: BoundTraitGoalTermArena,
    consequence: BoundProjectionBearingTraitGoal,
    premises: [Option<BoundImplementedTraitGoal>; MAX_TRAIT_PREDICATES],
    premise_count: usize,
    term_premises: [Option<BoundProjectionBearingTraitGoal>; MAX_TRAIT_PREDICATES],
    term_premise_count: usize,
}

impl ProjectionBearingTraitClause {
    pub fn new(
        parameter_count: usize,
        arena: BoundTraitGoalTermArena,
        consequence: BoundProjectionBearingTraitGoal,
    ) -> Result<Self, TraitGoalError> {
        let bound = ExistsProjectionBearingTraitGoal::new(parameter_count, arena, consequence)?;
        Ok(Self {
            parameter_count: bound.parameter_count,
            arena: bound.arena,
            consequence: bound.goal,
            premises: [None; MAX_TRAIT_PREDICATES],
            premise_count: 0,
            term_premises: [None; MAX_TRAIT_PREDICATES],
            term_premise_count: 0,
        })
    }

    pub fn push_premise(
        &mut self,
        premise: BoundImplementedTraitGoal,
    ) -> Result<(), TraitGoalError> {
        validate_bound_goal(premise, self.parameter_count)?;
        if self.premise_count + self.term_premise_count >= MAX_TRAIT_PREDICATES {
            return Err(TraitGoalError::TooManyPredicates);
        }
        let slot = self
            .premises
            .get_mut(self.premise_count)
            .ok_or(TraitGoalError::TooManyPredicates)?;
        *slot = Some(premise);
        self.premise_count += 1;
        Ok(())
    }

    pub fn premises(&self) -> &[Option<BoundImplementedTraitGoal>] {
        &self.premises[..self.premise_count]
    }

    pub fn push_projection_bearing_premise(
        &mut self,
        premise: BoundProjectionBearingTraitGoal,
    ) -> Result<(), TraitGoalError> {
        validate_bound_projection_bearing_goal(premise, self.arena.term_count)?;
        if self.premise_count + self.term_premise_count >= MAX_TRAIT_PREDICATES {
            return Err(TraitGoalError::TooManyPredicates);
        }
        let slot = self
            .term_premises
            .get_mut(self.term_premise_count)
            .ok_or(TraitGoalError::TooManyPredicates)?;
        *slot = Some(premise);
        self.term_premise_count += 1;
        Ok(())
    }

    pub fn projection_bearing_premises(&self) -> &[Option<BoundProjectionBearingTraitGoal>] {
        &self.term_premises[..self.term_premise_count]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct IdentifiedProjectionBearingTraitClause {
    id: TraitWhereClauseId,
    clause: ProjectionBearingTraitClause,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProjectionBearingTraitClauseAnswer {
    pub clause_id: TraitWhereClauseId,
    pub substitution: SymbolicTraitGoalSubstitution,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProjectionBearingTraitClauseSolution {
    Unique(ProjectionBearingTraitClauseAnswer),
    Ambiguous,
    NoSolution,
    Cycle,
    Overflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProjectionBearingTraitClauseDatabase {
    clauses: [Option<IdentifiedProjectionBearingTraitClause>; MAX_TRAIT_WHERE_CLAUSES],
    clause_count: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct IdentifiedProjectionBearingGenericTraitImplementation {
    id: GenericTraitImplementationId,
    implementation: ProjectionBearingTraitClause,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProjectionBearingGenericTraitImplementationDatabase {
    implementations: [Option<IdentifiedProjectionBearingGenericTraitImplementation>;
        MAX_GENERIC_TRAIT_IMPLEMENTATIONS],
    implementation_count: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProjectionBearingGenericTraitImplementationAnswer {
    pub implementation_id: GenericTraitImplementationId,
    pub substitution: SymbolicTraitGoalSubstitution,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProjectionBearingGenericTraitImplementationSolution {
    Unique(ProjectionBearingGenericTraitImplementationAnswer),
    Ambiguous,
    NoSolution,
    Cycle,
    Overflow,
}

impl ProjectionBearingGenericTraitImplementationDatabase {
    pub const EMPTY: Self = Self {
        implementations: [None; MAX_GENERIC_TRAIT_IMPLEMENTATIONS],
        implementation_count: 0,
    };

    pub fn insert(
        &mut self,
        id: GenericTraitImplementationId,
        implementation: ProjectionBearingTraitClause,
    ) -> Result<(), TraitGoalError> {
        for existing in self.implementations[..self.implementation_count]
            .iter()
            .flatten()
        {
            if existing.id == id {
                return Err(TraitGoalError::DuplicateGenericImplementationId);
            }
            if projection_bearing_heads_may_overlap(existing.implementation, implementation)? {
                return Err(TraitGoalError::OverlappingGenericImplementation);
            }
        }
        let slot = self
            .implementations
            .get_mut(self.implementation_count)
            .ok_or(TraitGoalError::TooManyGenericImplementations)?;
        *slot = Some(IdentifiedProjectionBearingGenericTraitImplementation { id, implementation });
        self.implementation_count += 1;
        Ok(())
    }

    pub fn insert_coherent(
        &mut self,
        exact: &TraitImplementationDatabase,
        flat: &GenericTraitImplementationDatabase,
        id: GenericTraitImplementationId,
        implementation: ProjectionBearingTraitClause,
    ) -> Result<(), TraitGoalError> {
        if exact.implementations[..exact.implementation_count]
            .iter()
            .flatten()
            .any(|header| projection_bearing_head_may_overlap_exact(implementation, *header))
            || flat.implementations[..flat.implementation_count]
                .iter()
                .flatten()
                .any(|candidate| {
                    projection_bearing_head_may_overlap_flat(
                        implementation,
                        candidate.implementation,
                    )
                })
        {
            return Err(TraitGoalError::OverlappingExactAndGenericImplementation);
        }
        self.insert(id, implementation)
    }

    pub fn select_existential(
        &self,
        exact_implementations: &TraitImplementationDatabase,
        generic_implementations: &GenericTraitImplementationDatabase,
        clauses: &TraitWhereClauseDatabase,
        exact_values: &TraitAssociatedTypeDatabase,
        generic_values: &GenericTraitAssociatedTypeDatabase,
        query: ImplementedTraitGoal,
    ) -> Result<ProjectionBearingGenericTraitImplementationSolution, TraitGoalError> {
        validate_existential_goal(query)?;
        let canonicalized = canonicalize_implemented_trait_goal_with_variables(query)?;
        let mut state = InferenceConstraintState::new(canonicalized)?;
        let environment = TraitProjectionEnvironment {
            assumptions: None,
            exact_implementations,
            generic_implementations,
            clauses,
            exact_values,
            generic_values,
        };
        let mut stack = [None; MAX_TRAIT_PROOF_DEPTH];
        let (solution, implementation_id) =
            self.solve_in_state(environment, None, query, &mut state, &mut stack, 0)?;
        Ok(match solution {
            TraitProofSolution::Proven => {
                ProjectionBearingGenericTraitImplementationSolution::Unique(
                    ProjectionBearingGenericTraitImplementationAnswer {
                        implementation_id: implementation_id.ok_or(TraitGoalError::InvalidGoal)?,
                        substitution: state.substitution()?,
                    },
                )
            }
            TraitProofSolution::Ambiguous => {
                ProjectionBearingGenericTraitImplementationSolution::Ambiguous
            }
            TraitProofSolution::NoSolution => {
                ProjectionBearingGenericTraitImplementationSolution::NoSolution
            }
            TraitProofSolution::Cycle => ProjectionBearingGenericTraitImplementationSolution::Cycle,
            TraitProofSolution::Overflow => {
                ProjectionBearingGenericTraitImplementationSolution::Overflow
            }
        })
    }

    fn solve_in_state(
        &self,
        environment: TraitProjectionEnvironment<'_>,
        projection_clauses: Option<&ProjectionBearingTraitClauseDatabase>,
        query: ImplementedTraitGoal,
        state: &mut InferenceConstraintState,
        stack: &mut [Option<ImplementedTraitGoal>; MAX_TRAIT_PROOF_DEPTH],
        depth: usize,
    ) -> Result<(TraitProofSolution, Option<GenericTraitImplementationId>), TraitGoalError> {
        let initial = *state;
        let mut selected = None;
        for candidate in self.implementations[..self.implementation_count]
            .iter()
            .flatten()
        {
            let mut state = initial;
            match elaborate_projection_bearing_clause(
                candidate.implementation,
                query,
                environment,
                &mut state,
                projection_clauses,
                Some(self),
                stack,
                depth,
            )? {
                TraitProofSolution::Proven => {
                    if selected.is_some() {
                        return Ok((TraitProofSolution::Ambiguous, None));
                    }
                    selected = Some((candidate.id, state));
                }
                TraitProofSolution::Ambiguous => {
                    return Ok((TraitProofSolution::Ambiguous, None));
                }
                TraitProofSolution::NoSolution => {}
                TraitProofSolution::Cycle => {
                    return Ok((TraitProofSolution::Cycle, None));
                }
                TraitProofSolution::Overflow => {
                    return Ok((TraitProofSolution::Overflow, None));
                }
            }
        }
        let Some((id, selected_state)) = selected else {
            return Ok((TraitProofSolution::NoSolution, None));
        };
        *state = selected_state;
        Ok((TraitProofSolution::Proven, Some(id)))
    }
}

fn projection_bearing_heads_may_overlap(
    left: ProjectionBearingTraitClause,
    right: ProjectionBearingTraitClause,
) -> Result<bool, TraitGoalError> {
    if left.consequence.trait_id != right.consequence.trait_id
        || left.consequence.argument_count != right.consequence.argument_count
    {
        return Ok(false);
    }
    let mut unifier = FlatGenericHeadUnifier::NEW;
    if !bound_term_pair_may_overlap(
        &left.arena,
        left.consequence.self_type,
        &right.arena,
        right.consequence.self_type,
        &mut unifier,
    )? {
        return Ok(false);
    }
    for (left_term, right_term) in left
        .consequence
        .arguments()
        .iter()
        .zip(right.consequence.arguments())
    {
        if !bound_term_pair_may_overlap(
            &left.arena,
            left_term
                .as_ref()
                .copied()
                .ok_or(TraitGoalError::InvalidGoal)?,
            &right.arena,
            right_term
                .as_ref()
                .copied()
                .ok_or(TraitGoalError::InvalidGoal)?,
            &mut unifier,
        )? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn bound_term_pair_may_overlap(
    left_arena: &BoundTraitGoalTermArena,
    left: TraitGoalTermId,
    right_arena: &BoundTraitGoalTermArena,
    right: TraitGoalTermId,
    unifier: &mut FlatGenericHeadUnifier,
) -> Result<bool, TraitGoalError> {
    let left = left_arena
        .get(left)
        .ok_or(TraitGoalError::InvalidTraitGoalTermReference)?;
    let right = right_arena
        .get(right)
        .ok_or(TraitGoalError::InvalidTraitGoalTermReference)?;
    Ok(match (left, right) {
        (BoundTraitGoalTerm::Type(left), BoundTraitGoalTerm::Type(right)) => {
            unifier.unify(left, right)
        }
        _ => true,
    })
}

fn projection_bearing_head_may_overlap_exact(
    projection: ProjectionBearingTraitClause,
    exact: TraitImplementationHeader,
) -> bool {
    if projection.consequence.trait_id != exact.trait_id
        || projection.consequence.argument_count != exact.argument_count
    {
        return false;
    }
    let mut bindings = [None; MAX_TRAIT_GENERIC_PARAMETERS];
    if !bound_term_may_match_concrete(
        &projection.arena,
        projection.consequence.self_type,
        exact.self_type,
        &mut bindings,
    ) {
        return false;
    }
    projection
        .consequence
        .arguments()
        .iter()
        .zip(exact.arguments())
        .all(|(term, exact)| {
            term.zip(*exact).is_some_and(|(term, exact)| {
                bound_term_may_match_concrete(&projection.arena, term, exact, &mut bindings)
            })
        })
}

fn projection_bearing_head_may_overlap_flat(
    projection: ProjectionBearingTraitClause,
    flat: TraitWhereClause,
) -> bool {
    if projection.consequence.trait_id != flat.consequence.trait_id
        || projection.consequence.argument_count != flat.consequence.argument_count
    {
        return false;
    }
    let mut unifier = FlatGenericHeadUnifier::NEW;
    if !bound_term_may_match_bound_leaf(
        &projection.arena,
        projection.consequence.self_type,
        flat.consequence.self_type,
        &mut unifier,
    ) {
        return false;
    }
    projection
        .consequence
        .arguments()
        .iter()
        .zip(flat.consequence.arguments())
        .all(|(term, flat)| {
            term.zip(*flat).is_some_and(|(term, flat)| {
                bound_term_may_match_bound_leaf(&projection.arena, term, flat, &mut unifier)
            })
        })
}

fn bound_term_may_match_concrete(
    arena: &BoundTraitGoalTermArena,
    term: TraitGoalTermId,
    concrete: TraitTypeId,
    bindings: &mut [Option<TraitTypeId>; MAX_TRAIT_GENERIC_PARAMETERS],
) -> bool {
    match arena.get(term) {
        Some(BoundTraitGoalTerm::Type(term)) => bound_type_matches_exact(term, concrete, bindings),
        Some(BoundTraitGoalTerm::Projection { .. }) => true,
        None => false,
    }
}

fn bound_term_may_match_bound_leaf(
    arena: &BoundTraitGoalTermArena,
    term: TraitGoalTermId,
    flat: BoundTraitGoalType,
    unifier: &mut FlatGenericHeadUnifier,
) -> bool {
    match arena.get(term) {
        Some(BoundTraitGoalTerm::Type(term)) => unifier.unify(term, flat),
        Some(BoundTraitGoalTerm::Projection { .. }) => true,
        None => false,
    }
}

impl ProjectionBearingTraitClauseDatabase {
    pub const EMPTY: Self = Self {
        clauses: [None; MAX_TRAIT_WHERE_CLAUSES],
        clause_count: 0,
    };

    pub fn insert(
        &mut self,
        id: TraitWhereClauseId,
        clause: ProjectionBearingTraitClause,
    ) -> Result<(), TraitGoalError> {
        for existing in self.clauses[..self.clause_count].iter().flatten() {
            if existing.id == id {
                return Err(TraitGoalError::DuplicateWhereClauseId);
            }
            if existing.clause == clause {
                return Err(TraitGoalError::DuplicateWhereClause);
            }
        }
        let slot = self
            .clauses
            .get_mut(self.clause_count)
            .ok_or(TraitGoalError::TooManyWhereClauses)?;
        *slot = Some(IdentifiedProjectionBearingTraitClause { id, clause });
        self.clause_count += 1;
        Ok(())
    }

    pub fn elaborate_existential(
        &self,
        exact_implementations: &TraitImplementationDatabase,
        generic_implementations: &GenericTraitImplementationDatabase,
        clauses: &TraitWhereClauseDatabase,
        exact_values: &TraitAssociatedTypeDatabase,
        generic_values: &GenericTraitAssociatedTypeDatabase,
        query: ImplementedTraitGoal,
    ) -> Result<ProjectionBearingTraitClauseSolution, TraitGoalError> {
        validate_existential_goal(query)?;
        let canonicalized = canonicalize_implemented_trait_goal_with_variables(query)?;
        let mut state = InferenceConstraintState::new(canonicalized)?;
        let environment = TraitProjectionEnvironment {
            assumptions: None,
            exact_implementations,
            generic_implementations,
            clauses,
            exact_values,
            generic_values,
        };
        let mut stack = [None; MAX_TRAIT_PROOF_DEPTH];
        let (solution, clause_id) =
            self.solve_in_state(environment, query, &mut state, &mut stack, 0)?;
        Ok(match solution {
            TraitProofSolution::Proven => {
                ProjectionBearingTraitClauseSolution::Unique(ProjectionBearingTraitClauseAnswer {
                    clause_id: clause_id.ok_or(TraitGoalError::InvalidGoal)?,
                    substitution: state.substitution()?,
                })
            }
            TraitProofSolution::Ambiguous => ProjectionBearingTraitClauseSolution::Ambiguous,
            TraitProofSolution::NoSolution => ProjectionBearingTraitClauseSolution::NoSolution,
            TraitProofSolution::Cycle => ProjectionBearingTraitClauseSolution::Cycle,
            TraitProofSolution::Overflow => ProjectionBearingTraitClauseSolution::Overflow,
        })
    }

    fn solve_in_state(
        &self,
        environment: TraitProjectionEnvironment<'_>,
        query: ImplementedTraitGoal,
        state: &mut InferenceConstraintState,
        stack: &mut [Option<ImplementedTraitGoal>; MAX_TRAIT_PROOF_DEPTH],
        depth: usize,
    ) -> Result<(TraitProofSolution, Option<TraitWhereClauseId>), TraitGoalError> {
        let initial = *state;
        let mut selected = None;
        for candidate in self.clauses[..self.clause_count].iter().flatten() {
            let mut state = initial;
            match elaborate_projection_bearing_clause(
                candidate.clause,
                query,
                environment,
                &mut state,
                Some(self),
                None,
                stack,
                depth,
            )? {
                TraitProofSolution::Proven => {
                    if selected.is_some() {
                        return Ok((TraitProofSolution::Ambiguous, None));
                    }
                    selected = Some((candidate.id, state));
                }
                TraitProofSolution::Ambiguous => {
                    return Ok((TraitProofSolution::Ambiguous, None));
                }
                TraitProofSolution::NoSolution => {}
                TraitProofSolution::Cycle => {
                    return Ok((TraitProofSolution::Cycle, None));
                }
                TraitProofSolution::Overflow => {
                    return Ok((TraitProofSolution::Overflow, None));
                }
            }
        }
        let Some((id, selected_state)) = selected else {
            return Ok((TraitProofSolution::NoSolution, None));
        };
        *state = selected_state;
        Ok((TraitProofSolution::Proven, Some(id)))
    }
}

fn elaborate_projection_bearing_clause(
    clause: ProjectionBearingTraitClause,
    query: ImplementedTraitGoal,
    environment: TraitProjectionEnvironment<'_>,
    state: &mut InferenceConstraintState,
    projection_clauses: Option<&ProjectionBearingTraitClauseDatabase>,
    projection_implementations: Option<&ProjectionBearingGenericTraitImplementationDatabase>,
    stack: &mut [Option<ImplementedTraitGoal>; MAX_TRAIT_PROOF_DEPTH],
    depth: usize,
) -> Result<TraitProofSolution, TraitGoalError> {
    if clause.consequence.trait_id != query.trait_id
        || clause.consequence.argument_count != query.argument_count
    {
        return Ok(TraitProofSolution::NoSolution);
    }
    let mut arguments = [None; MAX_TRAIT_GENERIC_PARAMETERS];
    if !bind_direct_bound_term(
        &clause.arena,
        clause.consequence.self_type,
        query.self_type,
        clause.parameter_count,
        &mut arguments,
        state,
    )? {
        return Ok(TraitProofSolution::NoSolution);
    }
    for (bound, query) in clause.consequence.arguments().iter().zip(query.arguments()) {
        if !bind_direct_bound_term(
            &clause.arena,
            bound.as_ref().copied().ok_or(TraitGoalError::InvalidGoal)?,
            query.as_ref().copied().ok_or(TraitGoalError::InvalidGoal)?,
            clause.parameter_count,
            &mut arguments,
            state,
        )? {
            return Ok(TraitProofSolution::NoSolution);
        }
    }
    if arguments[..clause.parameter_count]
        .iter()
        .any(Option::is_none)
    {
        return Ok(TraitProofSolution::Ambiguous);
    }
    let mut instantiated_arguments =
        [TraitGoalType::Concrete(TraitTypeId::new(0)); MAX_TRAIT_GENERIC_PARAMETERS];
    for (index, argument) in arguments[..clause.parameter_count].iter().enumerate() {
        instantiated_arguments[index] = argument.ok_or(TraitGoalError::InvalidGoal)?;
    }
    let instantiated = instantiate_bound_term_goal(
        &clause.arena,
        clause.consequence,
        &instantiated_arguments[..clause.parameter_count],
    )?;
    let normalized = match environment.normalize_projection_bearing_goal(
        &instantiated.arena,
        instantiated.goal,
        state,
    )? {
        ProjectionBearingGoalNormalizationSolution::Unique(goal) => goal,
        ProjectionBearingGoalNormalizationSolution::Ambiguous => {
            return Ok(TraitProofSolution::Ambiguous);
        }
        ProjectionBearingGoalNormalizationSolution::NoSolution => {
            return Ok(TraitProofSolution::NoSolution);
        }
        ProjectionBearingGoalNormalizationSolution::Cycle => {
            return Ok(TraitProofSolution::Cycle);
        }
        ProjectionBearingGoalNormalizationSolution::Overflow => {
            return Ok(TraitProofSolution::Overflow);
        }
    };
    if normalized.trait_id != query.trait_id
        || normalized.argument_count != query.argument_count
        || !state.unify_types(normalized.self_type, query.self_type)?
    {
        return Ok(TraitProofSolution::NoSolution);
    }
    for (normalized, query) in normalized.arguments().iter().zip(query.arguments()) {
        if !state.unify_types(
            normalized
                .as_ref()
                .copied()
                .ok_or(TraitGoalError::InvalidGoal)?,
            query.as_ref().copied().ok_or(TraitGoalError::InvalidGoal)?,
        )? {
            return Ok(TraitProofSolution::NoSolution);
        }
    }
    let mut premises = ImplementedTraitPredicates::EMPTY;
    for premise in clause.premises() {
        premises.push(instantiate_bound_goal(
            premise
                .as_ref()
                .copied()
                .ok_or(TraitGoalError::InvalidGoal)?,
            &instantiated_arguments[..clause.parameter_count],
        )?)?;
    }
    solve_projection_clause_mixed_premises(
        clause,
        &instantiated_arguments[..clause.parameter_count],
        premises,
        query,
        environment,
        projection_clauses,
        projection_implementations,
        state,
        stack,
        depth,
    )
}

fn solve_projection_clause_mixed_premises(
    clause: ProjectionBearingTraitClause,
    arguments: &[TraitGoalType],
    flat_premises: ImplementedTraitPredicates,
    query: ImplementedTraitGoal,
    environment: TraitProjectionEnvironment<'_>,
    projection_clauses: Option<&ProjectionBearingTraitClauseDatabase>,
    projection_implementations: Option<&ProjectionBearingGenericTraitImplementationDatabase>,
    state: &mut InferenceConstraintState,
    stack: &mut [Option<ImplementedTraitGoal>; MAX_TRAIT_PROOF_DEPTH],
    depth: usize,
) -> Result<TraitProofSolution, TraitGoalError> {
    if flat_premises.predicates().is_empty() && clause.projection_bearing_premises().is_empty() {
        return Ok(TraitProofSolution::Proven);
    }
    let goal = state.apply_goal(query)?;
    if stack[..depth].contains(&Some(goal)) {
        return Ok(TraitProofSolution::Cycle);
    }
    if depth >= MAX_TRAIT_PROOF_DEPTH {
        return Ok(TraitProofSolution::Overflow);
    }
    stack[depth] = Some(goal);
    let mut pending_flat = flat_premises;
    let mut pending_terms = clause.term_premises;
    let mut pending_term_count = clause.term_premise_count;
    let result = 'solve: loop {
        if pending_flat.predicates().is_empty() && pending_term_count == 0 {
            break TraitProofSolution::Proven;
        }
        let mut next_flat = ImplementedTraitPredicates::EMPTY;
        let mut next_terms = [None; MAX_TRAIT_PREDICATES];
        let mut next_term_count = 0usize;
        let mut proven_count = 0usize;
        for premise in pending_flat.predicates() {
            let premise = premise
                .as_ref()
                .copied()
                .ok_or(TraitGoalError::InvalidGoal)?;
            let saved = *state;
            match solve_inferred_trait_goal_inner(
                environment.exact_implementations,
                environment.generic_implementations,
                environment.clauses,
                projection_clauses,
                projection_implementations,
                Some(environment),
                None,
                0,
                premise,
                state,
                stack,
                depth + 1,
            )? {
                TraitProofSolution::Proven => proven_count += 1,
                TraitProofSolution::Ambiguous => {
                    *state = saved;
                    next_flat.push(premise)?;
                }
                other => break 'solve other,
            }
        }
        for premise in pending_terms[..pending_term_count].iter().copied() {
            let premise = premise.ok_or(TraitGoalError::InvalidGoal)?;
            let saved = *state;
            let instantiated = instantiate_bound_term_goal(&clause.arena, premise, arguments)?;
            let normalized = match environment.normalize_projection_bearing_goal(
                &instantiated.arena,
                instantiated.goal,
                state,
            )? {
                ProjectionBearingGoalNormalizationSolution::Unique(goal) => goal,
                ProjectionBearingGoalNormalizationSolution::Ambiguous => {
                    *state = saved;
                    next_terms[next_term_count] = Some(premise);
                    next_term_count += 1;
                    continue;
                }
                ProjectionBearingGoalNormalizationSolution::NoSolution => {
                    break 'solve TraitProofSolution::NoSolution;
                }
                ProjectionBearingGoalNormalizationSolution::Cycle => {
                    break 'solve TraitProofSolution::Cycle;
                }
                ProjectionBearingGoalNormalizationSolution::Overflow => {
                    break 'solve TraitProofSolution::Overflow;
                }
            };
            match solve_inferred_trait_goal_inner(
                environment.exact_implementations,
                environment.generic_implementations,
                environment.clauses,
                projection_clauses,
                projection_implementations,
                Some(environment),
                None,
                0,
                normalized,
                state,
                stack,
                depth + 1,
            )? {
                TraitProofSolution::Proven => proven_count += 1,
                TraitProofSolution::Ambiguous => {
                    *state = saved;
                    next_terms[next_term_count] = Some(premise);
                    next_term_count += 1;
                }
                other => break 'solve other,
            }
        }
        if proven_count == 0 {
            break TraitProofSolution::Ambiguous;
        }
        pending_flat = next_flat;
        pending_terms = next_terms;
        pending_term_count = next_term_count;
    };
    stack[depth] = None;
    Ok(result)
}

fn bind_direct_bound_term(
    arena: &BoundTraitGoalTermArena,
    term_id: TraitGoalTermId,
    query: TraitGoalType,
    parameter_count: usize,
    arguments: &mut [Option<TraitGoalType>; MAX_TRAIT_GENERIC_PARAMETERS],
    state: &mut InferenceConstraintState,
) -> Result<bool, TraitGoalError> {
    match arena
        .get(term_id)
        .ok_or(TraitGoalError::InvalidTraitGoalTermReference)?
    {
        BoundTraitGoalTerm::Projection { .. } => Ok(true),
        BoundTraitGoalTerm::Type(BoundTraitGoalType::Concrete(concrete)) => {
            state.unify_types(TraitGoalType::Concrete(concrete), query)
        }
        BoundTraitGoalTerm::Type(BoundTraitGoalType::Parameter(parameter)) => {
            let index = parameter.get() as usize;
            if index >= parameter_count {
                return Err(TraitGoalError::UnboundGenericParameter);
            }
            match arguments[index] {
                Some(existing) => state.unify_types(existing, query),
                None => {
                    arguments[index] = Some(state.apply_type(query)?);
                    Ok(true)
                }
            }
        }
    }
}

pub fn solve_concrete_trait_goal(
    implementations: &TraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    goal: ImplementedTraitGoal,
) -> Result<TraitProofSolution, TraitGoalError> {
    let mut stack = [None; MAX_TRAIT_PROOF_DEPTH];
    solve_concrete_trait_goal_inner(implementations, clauses, goal, &mut stack, 0)
}

fn solve_concrete_trait_goal_inner(
    implementations: &TraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    goal: ImplementedTraitGoal,
    stack: &mut [Option<ImplementedTraitGoal>; MAX_TRAIT_PROOF_DEPTH],
    depth: usize,
) -> Result<TraitProofSolution, TraitGoalError> {
    validate_concrete_goal(goal)?;
    match implementations.solve(canonicalize_implemented_trait_goal(goal)?) {
        TraitGoalSolution::Unique(_) => return Ok(TraitProofSolution::Proven),
        TraitGoalSolution::Ambiguous => return Ok(TraitProofSolution::Ambiguous),
        TraitGoalSolution::NoSolution => {}
    }
    if stack[..depth].contains(&Some(goal)) {
        return Ok(TraitProofSolution::Cycle);
    }
    if depth >= MAX_TRAIT_PROOF_DEPTH {
        return Ok(TraitProofSolution::Overflow);
    }
    stack[depth] = Some(goal);
    let solution = match clauses.elaborate(goal)? {
        TraitWhereClauseSolution::Unique(answer) => {
            if answer.instantiated.has_projection_premises() {
                return Ok(TraitProofSolution::NoSolution);
            }
            let mut result = TraitProofSolution::Proven;
            for premise in answer.instantiated.premises.predicates().iter() {
                let premise = premise
                    .as_ref()
                    .copied()
                    .ok_or(TraitGoalError::InvalidGoal)?;
                let premise = solve_concrete_trait_goal_inner(
                    implementations,
                    clauses,
                    premise,
                    stack,
                    depth + 1,
                )?;
                if premise != TraitProofSolution::Proven {
                    result = premise;
                    break;
                }
            }
            result
        }
        TraitWhereClauseSolution::Ambiguous => TraitProofSolution::Ambiguous,
        TraitWhereClauseSolution::NoSolution => TraitProofSolution::NoSolution,
    };
    stack[depth] = None;
    Ok(solution)
}

pub fn solve_rigid_trait_goal(
    implementations: &TraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    goal: ImplementedTraitGoal,
) -> Result<TraitProofSolution, TraitGoalError> {
    let mut stack = [None; MAX_TRAIT_PROOF_DEPTH];
    solve_rigid_trait_goal_inner(implementations, clauses, goal, &mut stack, 0)
}

pub fn solve_concrete_trait_goal_with_generics(
    implementations: &TraitImplementationDatabase,
    generic_implementations: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    goal: ImplementedTraitGoal,
) -> Result<TraitProofSolution, TraitGoalError> {
    let mut stack = [None; MAX_TRAIT_PROOF_DEPTH];
    solve_concrete_trait_goal_with_generics_inner(
        implementations,
        generic_implementations,
        clauses,
        goal,
        &mut stack,
        0,
    )
}

fn solve_concrete_trait_goal_with_generics_inner(
    implementations: &TraitImplementationDatabase,
    generic_implementations: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    goal: ImplementedTraitGoal,
    stack: &mut [Option<ImplementedTraitGoal>; MAX_TRAIT_PROOF_DEPTH],
    depth: usize,
) -> Result<TraitProofSolution, TraitGoalError> {
    validate_concrete_goal(goal)?;
    if implementations.has_object_trait(goal) {
        return TraitProjectionEnvironment::without_values(
            implementations,
            generic_implementations,
            clauses,
        )
        .prove_object_trait(goal, None, stack, depth);
    }
    let exact = implementations.solve(canonicalize_implemented_trait_goal(goal)?);
    let generic = generic_implementations.select(goal)?;
    match (exact, generic) {
        (TraitGoalSolution::Unique(_), GenericTraitImplementationSolution::NoSolution) => {
            return Ok(TraitProofSolution::Proven);
        }
        (TraitGoalSolution::Unique(_), _)
        | (TraitGoalSolution::Ambiguous, _)
        | (_, GenericTraitImplementationSolution::Ambiguous) => {
            return Ok(TraitProofSolution::Ambiguous);
        }
        (TraitGoalSolution::NoSolution, GenericTraitImplementationSolution::Unique(answer)) => {
            if answer.instantiated.has_projection_premises() {
                return Ok(TraitProofSolution::NoSolution);
            }
            if stack[..depth].contains(&Some(goal)) {
                return Ok(TraitProofSolution::Cycle);
            }
            if depth >= MAX_TRAIT_PROOF_DEPTH {
                return Ok(TraitProofSolution::Overflow);
            }
            stack[depth] = Some(goal);
            let result = solve_generic_premises(
                implementations,
                generic_implementations,
                clauses,
                answer.instantiated.premises,
                stack,
                depth + 1,
            )?;
            stack[depth] = None;
            return Ok(result);
        }
        (TraitGoalSolution::NoSolution, GenericTraitImplementationSolution::NoSolution) => {}
    }
    if stack[..depth].contains(&Some(goal)) {
        return Ok(TraitProofSolution::Cycle);
    }
    if depth >= MAX_TRAIT_PROOF_DEPTH {
        return Ok(TraitProofSolution::Overflow);
    }
    stack[depth] = Some(goal);
    let solution = match clauses.elaborate(goal)? {
        TraitWhereClauseSolution::Unique(answer) => {
            if answer.instantiated.has_projection_premises() {
                TraitProofSolution::NoSolution
            } else {
                solve_generic_premises(
                    implementations,
                    generic_implementations,
                    clauses,
                    answer.instantiated.premises,
                    stack,
                    depth + 1,
                )?
            }
        }
        TraitWhereClauseSolution::Ambiguous => TraitProofSolution::Ambiguous,
        TraitWhereClauseSolution::NoSolution => TraitProofSolution::NoSolution,
    };
    stack[depth] = None;
    Ok(solution)
}

fn solve_generic_premises(
    implementations: &TraitImplementationDatabase,
    generic_implementations: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    premises: ImplementedTraitPredicates,
    stack: &mut [Option<ImplementedTraitGoal>; MAX_TRAIT_PROOF_DEPTH],
    depth: usize,
) -> Result<TraitProofSolution, TraitGoalError> {
    for premise in premises.predicates().iter() {
        let premise = premise
            .as_ref()
            .copied()
            .ok_or(TraitGoalError::InvalidGoal)?;
        let result = solve_concrete_trait_goal_with_generics_inner(
            implementations,
            generic_implementations,
            clauses,
            premise,
            stack,
            depth,
        )?;
        if result != TraitProofSolution::Proven {
            return Ok(result);
        }
    }
    Ok(TraitProofSolution::Proven)
}

pub fn solve_rigid_trait_goal_with_generics(
    implementations: &TraitImplementationDatabase,
    generic_implementations: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    goal: ImplementedTraitGoal,
) -> Result<TraitProofSolution, TraitGoalError> {
    let mut stack = [None; MAX_TRAIT_PROOF_DEPTH];
    solve_rigid_trait_goal_with_generics_inner(
        implementations,
        generic_implementations,
        clauses,
        None,
        None,
        goal,
        &mut stack,
        0,
    )
}

pub fn solve_rigid_trait_goal_with_coinduction(
    implementations: &TraitImplementationDatabase,
    generic_implementations: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    coinductive_traits: &CoinductiveTraitDatabase,
    goal: ImplementedTraitGoal,
) -> Result<TraitProofSolution, TraitGoalError> {
    let mut stack = [None; MAX_TRAIT_PROOF_DEPTH];
    solve_rigid_trait_goal_with_coinduction_inner(
        implementations,
        generic_implementations,
        clauses,
        coinductive_traits,
        goal,
        &mut stack,
        0,
    )
}

fn solve_rigid_trait_goal_with_coinduction_inner(
    implementations: &TraitImplementationDatabase,
    generic_implementations: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    coinductive_traits: &CoinductiveTraitDatabase,
    goal: ImplementedTraitGoal,
    stack: &mut [Option<ImplementedTraitGoal>; MAX_TRAIT_PROOF_DEPTH],
    depth: usize,
) -> Result<TraitProofSolution, TraitGoalError> {
    validate_rigid_goal(goal)?;
    let exact = implementations.solve(canonicalize_implemented_trait_goal(goal)?);
    let generic = generic_implementations.select_rigid(goal)?;
    match (exact, generic) {
        (TraitGoalSolution::Unique(_), GenericTraitImplementationSolution::NoSolution) => {
            return Ok(TraitProofSolution::Proven);
        }
        (TraitGoalSolution::Unique(_), _)
        | (TraitGoalSolution::Ambiguous, _)
        | (_, GenericTraitImplementationSolution::Ambiguous) => {
            return Ok(TraitProofSolution::Ambiguous);
        }
        (TraitGoalSolution::NoSolution, GenericTraitImplementationSolution::Unique(answer)) => {
            if let Some(cycle_start) = stack[..depth].iter().position(|entry| *entry == Some(goal))
            {
                return Ok(classify_coinductive_cycle(
                    coinductive_traits,
                    stack,
                    cycle_start,
                    depth,
                ));
            }
            if depth >= MAX_TRAIT_PROOF_DEPTH {
                return Ok(TraitProofSolution::Overflow);
            }
            stack[depth] = Some(goal);
            let result = solve_coinductive_rigid_premises(
                implementations,
                generic_implementations,
                clauses,
                coinductive_traits,
                answer.instantiated,
                stack,
                depth + 1,
            )?;
            stack[depth] = None;
            return Ok(result);
        }
        (TraitGoalSolution::NoSolution, GenericTraitImplementationSolution::NoSolution) => {}
    }
    if let Some(cycle_start) = stack[..depth].iter().position(|entry| *entry == Some(goal)) {
        return Ok(classify_coinductive_cycle(
            coinductive_traits,
            stack,
            cycle_start,
            depth,
        ));
    }
    if depth >= MAX_TRAIT_PROOF_DEPTH {
        return Ok(TraitProofSolution::Overflow);
    }
    stack[depth] = Some(goal);
    let solution = match clauses.elaborate_rigid(goal)? {
        TraitWhereClauseSolution::Unique(answer) => solve_coinductive_rigid_premises(
            implementations,
            generic_implementations,
            clauses,
            coinductive_traits,
            answer.instantiated,
            stack,
            depth + 1,
        )?,
        TraitWhereClauseSolution::Ambiguous => TraitProofSolution::Ambiguous,
        TraitWhereClauseSolution::NoSolution => TraitProofSolution::NoSolution,
    };
    stack[depth] = None;
    Ok(solution)
}

fn solve_coinductive_rigid_premises(
    implementations: &TraitImplementationDatabase,
    generic_implementations: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    coinductive_traits: &CoinductiveTraitDatabase,
    instantiated: InstantiatedTraitWhereClause,
    stack: &mut [Option<ImplementedTraitGoal>; MAX_TRAIT_PROOF_DEPTH],
    depth: usize,
) -> Result<TraitProofSolution, TraitGoalError> {
    if instantiated.has_projection_premises() {
        return Ok(TraitProofSolution::NoSolution);
    }
    for premise in instantiated.premises.predicates() {
        let premise = premise
            .as_ref()
            .copied()
            .ok_or(TraitGoalError::InvalidGoal)?;
        let result = solve_rigid_trait_goal_with_coinduction_inner(
            implementations,
            generic_implementations,
            clauses,
            coinductive_traits,
            premise,
            stack,
            depth,
        )?;
        if result != TraitProofSolution::Proven {
            return Ok(result);
        }
    }
    Ok(TraitProofSolution::Proven)
}

fn classify_coinductive_cycle(
    coinductive_traits: &CoinductiveTraitDatabase,
    stack: &[Option<ImplementedTraitGoal>; MAX_TRAIT_PROOF_DEPTH],
    cycle_start: usize,
    depth: usize,
) -> TraitProofSolution {
    if stack[cycle_start..depth]
        .iter()
        .all(|entry| entry.is_some_and(|goal| coinductive_traits.contains(goal.trait_id)))
    {
        TraitProofSolution::Proven
    } else {
        TraitProofSolution::Cycle
    }
}

fn classify_optional_coinductive_cycle(
    coinductive_traits: Option<&CoinductiveTraitDatabase>,
    stack: &[Option<ImplementedTraitGoal>; MAX_TRAIT_PROOF_DEPTH],
    cycle_start: usize,
    depth: usize,
) -> TraitProofSolution {
    coinductive_traits.map_or(TraitProofSolution::Cycle, |coinductive_traits| {
        classify_coinductive_cycle(coinductive_traits, stack, cycle_start, depth)
    })
}

pub fn solve_rigid_trait_goal_with_projection_environment(
    implementations: &TraitImplementationDatabase,
    generic_implementations: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    exact_values: &TraitAssociatedTypeDatabase,
    generic_values: &GenericTraitAssociatedTypeDatabase,
    goal: ImplementedTraitGoal,
) -> Result<TraitProofSolution, TraitGoalError> {
    let mut stack = [None; MAX_TRAIT_PROOF_DEPTH];
    let environment = TraitProjectionEnvironment {
        assumptions: None,
        exact_implementations: implementations,
        generic_implementations,
        clauses,
        exact_values,
        generic_values,
    };
    solve_rigid_trait_goal_with_generics_inner(
        implementations,
        generic_implementations,
        clauses,
        Some(environment),
        None,
        goal,
        &mut stack,
        0,
    )
}

pub fn solve_rigid_trait_goal_with_coinductive_projection_environment(
    implementations: &TraitImplementationDatabase,
    generic_implementations: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    exact_values: &TraitAssociatedTypeDatabase,
    generic_values: &GenericTraitAssociatedTypeDatabase,
    coinductive_traits: &CoinductiveTraitDatabase,
    goal: ImplementedTraitGoal,
) -> Result<TraitProofSolution, TraitGoalError> {
    let mut stack = [None; MAX_TRAIT_PROOF_DEPTH];
    let environment = TraitProjectionEnvironment {
        assumptions: None,
        exact_implementations: implementations,
        generic_implementations,
        clauses,
        exact_values,
        generic_values,
    };
    solve_rigid_trait_goal_with_generics_inner(
        implementations,
        generic_implementations,
        clauses,
        Some(environment),
        Some(coinductive_traits),
        goal,
        &mut stack,
        0,
    )
}

pub fn solve_rigid_trait_goal_with_concrete_projection_environment(
    implementations: &TraitImplementationDatabase,
    generic_implementations: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    exact_values: &TraitAssociatedTypeDatabase,
    generic_values: &GenericTraitAssociatedTypeDatabase,
    goal: ImplementedTraitGoal,
) -> Result<TraitProofSolution, TraitGoalError> {
    solve_rigid_trait_goal_with_projection_environment(
        implementations,
        generic_implementations,
        clauses,
        exact_values,
        generic_values,
        goal,
    )
}

pub fn solve_for_all_trait_goal_with_generics(
    implementations: &TraitImplementationDatabase,
    generic_implementations: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    parent_universe: TraitUniverseIndex,
    goal: ForAllImplementedTraitGoal,
) -> Result<TraitProofSolution, TraitGoalError> {
    let universe = parent_universe.next()?;
    solve_rigid_trait_goal_with_generics(
        implementations,
        generic_implementations,
        clauses,
        goal.instantiate_in_universe(universe)?,
    )
}

fn solve_rigid_trait_goal_with_generics_inner(
    implementations: &TraitImplementationDatabase,
    generic_implementations: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    environment: Option<TraitProjectionEnvironment<'_>>,
    coinductive_traits: Option<&CoinductiveTraitDatabase>,
    goal: ImplementedTraitGoal,
    stack: &mut [Option<ImplementedTraitGoal>; MAX_TRAIT_PROOF_DEPTH],
    depth: usize,
) -> Result<TraitProofSolution, TraitGoalError> {
    validate_rigid_goal(goal)?;
    let assumptions = environment.and_then(|environment| environment.assumptions);
    if assumptions.is_some_and(|assumptions| assumptions.implemented.contains(&Some(goal))) {
        return Ok(TraitProofSolution::Proven);
    }
    if implementations.has_object_trait(goal) {
        let scope = environment.unwrap_or_else(|| {
            TraitProjectionEnvironment::without_values(
                implementations,
                generic_implementations,
                clauses,
            )
        });
        return scope.prove_object_trait(goal, coinductive_traits, stack, depth);
    }
    let exact = implementations.solve(canonicalize_implemented_trait_goal(goal)?);
    let generic = generic_implementations.select_rigid_in_scope(goal, assumptions)?;
    match (exact, generic) {
        (TraitGoalSolution::Unique(_), GenericTraitImplementationSolution::NoSolution) => {
            return Ok(TraitProofSolution::Proven);
        }
        (TraitGoalSolution::Unique(_), _)
        | (TraitGoalSolution::Ambiguous, _)
        | (_, GenericTraitImplementationSolution::Ambiguous) => {
            return Ok(TraitProofSolution::Ambiguous);
        }
        (TraitGoalSolution::NoSolution, GenericTraitImplementationSolution::Unique(answer)) => {
            if let Some(cycle_start) = stack[..depth].iter().position(|entry| *entry == Some(goal))
            {
                return Ok(classify_optional_coinductive_cycle(
                    coinductive_traits,
                    stack,
                    cycle_start,
                    depth,
                ));
            }
            if depth >= MAX_TRAIT_PROOF_DEPTH {
                return Ok(TraitProofSolution::Overflow);
            }
            stack[depth] = Some(goal);
            let result = solve_rigid_generic_premises(
                implementations,
                generic_implementations,
                clauses,
                environment,
                coinductive_traits,
                answer.instantiated,
                stack,
                depth + 1,
            )?;
            stack[depth] = None;
            return Ok(result);
        }
        (TraitGoalSolution::NoSolution, GenericTraitImplementationSolution::NoSolution) => {}
    }
    if let Some(cycle_start) = stack[..depth].iter().position(|entry| *entry == Some(goal)) {
        return Ok(classify_optional_coinductive_cycle(
            coinductive_traits,
            stack,
            cycle_start,
            depth,
        ));
    }
    if depth >= MAX_TRAIT_PROOF_DEPTH {
        return Ok(TraitProofSolution::Overflow);
    }
    stack[depth] = Some(goal);
    let solution = match clauses.elaborate_rigid(goal)? {
        TraitWhereClauseSolution::Unique(answer) => solve_rigid_generic_premises(
            implementations,
            generic_implementations,
            clauses,
            environment,
            coinductive_traits,
            answer.instantiated,
            stack,
            depth + 1,
        )?,
        TraitWhereClauseSolution::Ambiguous => TraitProofSolution::Ambiguous,
        TraitWhereClauseSolution::NoSolution => TraitProofSolution::NoSolution,
    };
    stack[depth] = None;
    Ok(solution)
}

fn solve_rigid_generic_premises(
    implementations: &TraitImplementationDatabase,
    generic_implementations: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    environment: Option<TraitProjectionEnvironment<'_>>,
    coinductive_traits: Option<&CoinductiveTraitDatabase>,
    instantiated: InstantiatedTraitWhereClause,
    stack: &mut [Option<ImplementedTraitGoal>; MAX_TRAIT_PROOF_DEPTH],
    depth: usize,
) -> Result<TraitProofSolution, TraitGoalError> {
    if instantiated.has_projection_premises() && environment.is_none() {
        return Ok(TraitProofSolution::NoSolution);
    }
    for premise in instantiated.premises.predicates().iter() {
        let premise = premise
            .as_ref()
            .copied()
            .ok_or(TraitGoalError::InvalidGoal)?;
        let result = solve_rigid_trait_goal_with_generics_inner(
            implementations,
            generic_implementations,
            clauses,
            environment,
            coinductive_traits,
            premise,
            stack,
            depth,
        )?;
        if result != TraitProofSolution::Proven {
            return Ok(result);
        }
    }
    let Some(environment) = environment else {
        return Ok(TraitProofSolution::Proven);
    };
    for premise in instantiated.projection_premises.predicates() {
        let premise = premise
            .as_ref()
            .copied()
            .ok_or(TraitGoalError::InvalidGoal)?;
        let goal = match validate_rigid_goal(premise.goal) {
            Ok(()) => ConcreteTraitProjectionGoal {
                goal: premise.goal,
                associated_type_id: premise.associated_type_id,
            },
            Err(TraitGoalError::NonRigidClauseQuery) => {
                return Ok(TraitProofSolution::NoSolution);
            }
            Err(error) => return Err(error),
        };
        let expected = match premise.expected {
            TraitGoalType::Concrete(_) | TraitGoalType::Placeholder(_) => premise.expected,
            TraitGoalType::InferenceVariable(_) => {
                return Ok(TraitProofSolution::NoSolution);
            }
        };
        let mut projection_stack = [None; MAX_TRAIT_PROJECTION_DEPTH];
        match environment.normalize_rigid_inner(goal, &mut projection_stack, 0, stack, depth)? {
            InferredProjectionValueSolution::Unique(actual) if actual == expected => {}
            InferredProjectionValueSolution::Unique(_)
            | InferredProjectionValueSolution::NoSolution => {
                return Ok(TraitProofSolution::NoSolution);
            }
            InferredProjectionValueSolution::Ambiguous => {
                return Ok(TraitProofSolution::Ambiguous);
            }
            InferredProjectionValueSolution::Cycle => return Ok(TraitProofSolution::Cycle),
            InferredProjectionValueSolution::Overflow => return Ok(TraitProofSolution::Overflow),
        }
    }
    Ok(TraitProofSolution::Proven)
}

fn solve_rigid_trait_goal_inner(
    implementations: &TraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    goal: ImplementedTraitGoal,
    stack: &mut [Option<ImplementedTraitGoal>; MAX_TRAIT_PROOF_DEPTH],
    depth: usize,
) -> Result<TraitProofSolution, TraitGoalError> {
    validate_rigid_goal(goal)?;
    match implementations.solve(canonicalize_implemented_trait_goal(goal)?) {
        TraitGoalSolution::Unique(_) => return Ok(TraitProofSolution::Proven),
        TraitGoalSolution::Ambiguous => return Ok(TraitProofSolution::Ambiguous),
        TraitGoalSolution::NoSolution => {}
    }
    if stack[..depth].contains(&Some(goal)) {
        return Ok(TraitProofSolution::Cycle);
    }
    if depth >= MAX_TRAIT_PROOF_DEPTH {
        return Ok(TraitProofSolution::Overflow);
    }
    stack[depth] = Some(goal);
    let solution = match clauses.elaborate_rigid(goal)? {
        TraitWhereClauseSolution::Unique(answer) => {
            if answer.instantiated.has_projection_premises() {
                return Ok(TraitProofSolution::NoSolution);
            }
            let mut result = TraitProofSolution::Proven;
            for premise in answer.instantiated.premises.predicates().iter() {
                let premise = premise
                    .as_ref()
                    .copied()
                    .ok_or(TraitGoalError::InvalidGoal)?;
                let premise = solve_rigid_trait_goal_inner(
                    implementations,
                    clauses,
                    premise,
                    stack,
                    depth + 1,
                )?;
                if premise != TraitProofSolution::Proven {
                    result = premise;
                    break;
                }
            }
            result
        }
        TraitWhereClauseSolution::Ambiguous => TraitProofSolution::Ambiguous,
        TraitWhereClauseSolution::NoSolution => TraitProofSolution::NoSolution,
    };
    stack[depth] = None;
    Ok(solution)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CanonicalImplementedTraitGoal {
    pub trait_id: TraitId,
    pub self_type: CanonicalTraitGoalType,
    arguments: [Option<CanonicalTraitGoalType>; MAX_TRAIT_GOAL_ARGUMENTS],
    argument_count: usize,
    variable_count: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CanonicalizedImplementedTraitGoal {
    pub goal: CanonicalImplementedTraitGoal,
    variables: [Option<TraitInferenceVariableId>; MAX_CANONICAL_TRAIT_VARIABLES],
    variable_count: usize,
}

impl CanonicalizedImplementedTraitGoal {
    pub fn variables(&self) -> &[Option<TraitInferenceVariableId>] {
        &self.variables[..self.variable_count]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CanonicalizedImplementedTraitPredicates {
    predicates: [Option<CanonicalImplementedTraitGoal>; MAX_TRAIT_PREDICATES],
    predicate_count: usize,
    variables: [Option<TraitInferenceVariableId>; MAX_CANONICAL_TRAIT_VARIABLES],
    variable_count: usize,
}

impl CanonicalizedImplementedTraitPredicates {
    pub fn predicates(&self) -> &[Option<CanonicalImplementedTraitGoal>] {
        &self.predicates[..self.predicate_count]
    }

    pub fn variables(&self) -> &[Option<TraitInferenceVariableId>] {
        &self.variables[..self.variable_count]
    }
}

impl CanonicalImplementedTraitGoal {
    pub fn arguments(&self) -> &[Option<CanonicalTraitGoalType>] {
        &self.arguments[..self.argument_count]
    }

    pub const fn variable_count(&self) -> usize {
        self.variable_count
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TraitGoalError {
    TooManyArguments,
    TooManyCanonicalVariables,
    TooManyGenericParameters,
    TooManyBinderLevels,
    TooManyCoinductiveTraits,
    DuplicateCoinductiveTrait,
    TooManyPredicates,
    TooManyTraitGoalTerms,
    InvalidTraitGoalTermReference,
    TooManyWhereClauses,
    DuplicateWhereClauseId,
    DuplicateWhereClause,
    TooManyAssociatedTypeValues,
    DuplicateAssociatedTypeValue,
    DuplicateGenericAssociatedTypeValue,
    UnknownImplementationId,
    UnknownGenericImplementationId,
    UniverseOverflow,
    UniverseLeak,
    NonRigidClauseQuery,
    NonExistentialClauseQuery,
    TooManyGenericImplementations,
    DuplicateGenericImplementationId,
    OverlappingGenericImplementation,
    OverlappingExactAndGenericImplementation,
    NonConcreteClauseQuery,
    UnboundGenericParameter,
    WrongGenericArgumentCount,
    InvalidGoal,
    TooManyImplementations,
    DuplicateImplementationId,
    OverlappingImplementation,
}

fn validate_bound_goal(
    goal: BoundImplementedTraitGoal,
    parameter_count: usize,
) -> Result<(), TraitGoalError> {
    if goal.argument_count > goal.arguments.len()
        || goal.arguments[..goal.argument_count]
            .iter()
            .any(Option::is_none)
        || goal.arguments[goal.argument_count..]
            .iter()
            .any(Option::is_some)
    {
        return Err(TraitGoalError::InvalidGoal);
    }
    validate_bound_type(goal.self_type, parameter_count)?;
    for argument in goal.arguments().iter() {
        validate_bound_type(
            argument
                .as_ref()
                .copied()
                .ok_or(TraitGoalError::InvalidGoal)?,
            parameter_count,
        )?;
    }
    Ok(())
}

fn validate_concrete_goal(goal: ImplementedTraitGoal) -> Result<(), TraitGoalError> {
    if goal.argument_count > goal.arguments.len()
        || goal.arguments[..goal.argument_count]
            .iter()
            .any(Option::is_none)
        || goal.arguments[goal.argument_count..]
            .iter()
            .any(Option::is_some)
    {
        return Err(TraitGoalError::InvalidGoal);
    }
    concrete_goal_type(goal.self_type)?;
    for argument in goal.arguments().iter() {
        concrete_goal_type(
            argument
                .as_ref()
                .copied()
                .ok_or(TraitGoalError::InvalidGoal)?,
        )?;
    }
    Ok(())
}

fn validate_existential_goal(goal: ImplementedTraitGoal) -> Result<(), TraitGoalError> {
    canonicalize_implemented_trait_goal(goal)?;
    if matches!(goal.self_type, TraitGoalType::Placeholder(_))
        || goal
            .arguments()
            .iter()
            .flatten()
            .any(|argument| matches!(argument, TraitGoalType::Placeholder(_)))
    {
        return Err(TraitGoalError::NonExistentialClauseQuery);
    }
    Ok(())
}

fn validate_rigid_goal(goal: ImplementedTraitGoal) -> Result<(), TraitGoalError> {
    if goal.argument_count > goal.arguments.len()
        || goal.arguments[..goal.argument_count]
            .iter()
            .any(Option::is_none)
        || goal.arguments[goal.argument_count..]
            .iter()
            .any(Option::is_some)
    {
        return Err(TraitGoalError::InvalidGoal);
    }
    rigid_goal_type(goal.self_type)?;
    for argument in goal.arguments().iter() {
        rigid_goal_type(
            argument
                .as_ref()
                .copied()
                .ok_or(TraitGoalError::InvalidGoal)?,
        )?;
    }
    Ok(())
}

fn rigid_goal_type(ty: TraitGoalType) -> Result<TraitGoalType, TraitGoalError> {
    match ty {
        TraitGoalType::Concrete(_) | TraitGoalType::Placeholder(_) => Ok(ty),
        TraitGoalType::InferenceVariable(_) => Err(TraitGoalError::NonRigidClauseQuery),
    }
}

fn concrete_goal_type(ty: TraitGoalType) -> Result<TraitTypeId, TraitGoalError> {
    match ty {
        TraitGoalType::Concrete(ty) => Ok(ty),
        TraitGoalType::InferenceVariable(_) | TraitGoalType::Placeholder(_) => {
            Err(TraitGoalError::NonConcreteClauseQuery)
        }
    }
}

fn bound_type_matches_rigid(
    bound: BoundTraitGoalType,
    rigid: TraitGoalType,
    bindings: &mut [Option<TraitGoalType>; MAX_TRAIT_GENERIC_PARAMETERS],
) -> bool {
    match bound {
        BoundTraitGoalType::Concrete(bound) => rigid == TraitGoalType::Concrete(bound),
        BoundTraitGoalType::Parameter(parameter) => {
            let Some(binding) = bindings.get_mut(parameter.get() as usize) else {
                return false;
            };
            match *binding {
                Some(bound) => bound == rigid,
                None => {
                    *binding = Some(rigid);
                    true
                }
            }
        }
    }
}

fn validate_bound_type(
    ty: BoundTraitGoalType,
    parameter_count: usize,
) -> Result<(), TraitGoalError> {
    if let BoundTraitGoalType::Parameter(parameter) = ty {
        if parameter.get() as usize >= parameter_count {
            return Err(TraitGoalError::UnboundGenericParameter);
        }
    }
    Ok(())
}

fn instantiate_concrete_bound_goal(
    goal: BoundImplementedTraitGoal,
) -> Result<Option<ImplementedTraitGoal>, TraitGoalError> {
    match instantiate_bound_goal(goal, &[]) {
        Ok(goal) => Ok(Some(goal)),
        Err(TraitGoalError::UnboundGenericParameter) => Ok(None),
        Err(error) => Err(error),
    }
}

fn instantiate_bound_goal(
    goal: BoundImplementedTraitGoal,
    arguments: &[TraitGoalType],
) -> Result<ImplementedTraitGoal, TraitGoalError> {
    validate_bound_goal(goal, arguments.len())?;
    let mut instantiated = ImplementedTraitGoal::new(
        goal.trait_id,
        instantiate_bound_type(goal.self_type, arguments)?,
    );
    for argument in goal.arguments().iter() {
        instantiated.push_argument(instantiate_bound_type(
            argument
                .as_ref()
                .copied()
                .ok_or(TraitGoalError::InvalidGoal)?,
            arguments,
        )?)?;
    }
    Ok(instantiated)
}

fn instantiate_bound_type(
    ty: BoundTraitGoalType,
    arguments: &[TraitGoalType],
) -> Result<TraitGoalType, TraitGoalError> {
    match ty {
        BoundTraitGoalType::Concrete(ty) => Ok(TraitGoalType::Concrete(ty)),
        BoundTraitGoalType::Parameter(parameter) => arguments
            .get(parameter.get() as usize)
            .copied()
            .ok_or(TraitGoalError::UnboundGenericParameter),
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct TraitImplementationId(u32);

impl TraitImplementationId {
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraitAssociatedTypeValue {
    pub implementation_id: TraitImplementationId,
    pub associated_type_id: TraitAssociatedTypeId,
    pub value: TraitTypeId,
}

impl TraitAssociatedTypeValue {
    pub const fn new(
        implementation_id: TraitImplementationId,
        associated_type_id: TraitAssociatedTypeId,
        value: TraitTypeId,
    ) -> Self {
        Self {
            implementation_id,
            associated_type_id,
            value,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TraitProjectionSolution {
    Unique(TraitTypeId),
    Ambiguous,
    NoSolution,
    Cycle,
    Overflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraitAssociatedTypeDatabase {
    values: [Option<TraitAssociatedTypeValue>; MAX_TRAIT_ASSOCIATED_TYPE_VALUES],
    value_count: usize,
}

impl TraitAssociatedTypeDatabase {
    pub const EMPTY: Self = Self {
        values: [None; MAX_TRAIT_ASSOCIATED_TYPE_VALUES],
        value_count: 0,
    };

    pub fn insert(
        &mut self,
        implementations: &TraitImplementationDatabase,
        value: TraitAssociatedTypeValue,
    ) -> Result<(), TraitGoalError> {
        if !implementations.contains_id(value.implementation_id) {
            return Err(TraitGoalError::UnknownImplementationId);
        }
        if self.values[..self.value_count]
            .iter()
            .flatten()
            .any(|existing| {
                existing.implementation_id == value.implementation_id
                    && existing.associated_type_id == value.associated_type_id
            })
        {
            return Err(TraitGoalError::DuplicateAssociatedTypeValue);
        }
        let slot = self
            .values
            .get_mut(self.value_count)
            .ok_or(TraitGoalError::TooManyAssociatedTypeValues)?;
        *slot = Some(value);
        self.value_count += 1;
        Ok(())
    }

    pub fn normalize(
        &self,
        implementations: &TraitImplementationDatabase,
        goal: CanonicalImplementedTraitGoal,
        associated_type_id: TraitAssociatedTypeId,
    ) -> TraitProjectionSolution {
        let answer = match implementations.solve(goal) {
            TraitGoalSolution::Unique(answer) => answer,
            TraitGoalSolution::Ambiguous => return TraitProjectionSolution::Ambiguous,
            TraitGoalSolution::NoSolution => return TraitProjectionSolution::NoSolution,
        };
        self.values[..self.value_count]
            .iter()
            .flatten()
            .find(|value| {
                value.implementation_id == answer.implementation_id
                    && value.associated_type_id == associated_type_id
            })
            .map_or(TraitProjectionSolution::NoSolution, |value| {
                TraitProjectionSolution::Unique(value.value)
            })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GenericTraitAssociatedTypeValue {
    pub implementation_id: GenericTraitImplementationId,
    pub associated_type_id: TraitAssociatedTypeId,
    pub value: GenericTraitAssociatedTypeTerm,
}

impl GenericTraitAssociatedTypeValue {
    pub const fn new(
        implementation_id: GenericTraitImplementationId,
        associated_type_id: TraitAssociatedTypeId,
        value: BoundTraitGoalType,
    ) -> Self {
        Self {
            implementation_id,
            associated_type_id,
            value: GenericTraitAssociatedTypeTerm::Type(value),
        }
    }

    pub const fn new_projection(
        implementation_id: GenericTraitImplementationId,
        associated_type_id: TraitAssociatedTypeId,
        projection: BoundTraitProjection,
    ) -> Self {
        Self {
            implementation_id,
            associated_type_id,
            value: GenericTraitAssociatedTypeTerm::Projection(projection),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GenericTraitAssociatedTypeTerm {
    Type(BoundTraitGoalType),
    Projection(BoundTraitProjection),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BoundTraitProjection {
    pub goal: BoundImplementedTraitGoal,
    pub associated_type_id: TraitAssociatedTypeId,
}

impl BoundTraitProjection {
    pub const fn new(
        goal: BoundImplementedTraitGoal,
        associated_type_id: TraitAssociatedTypeId,
    ) -> Self {
        Self {
            goal,
            associated_type_id,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExistsTraitProjectionEquality {
    parameter_count: usize,
    pub projection: BoundTraitProjection,
    pub expected: BoundTraitGoalType,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForAllTraitProjectionEquality {
    parameter_count: usize,
    pub projection: BoundTraitProjection,
    pub expected: BoundTraitGoalType,
}

impl ForAllTraitProjectionEquality {
    pub fn new(
        parameter_count: usize,
        projection: BoundTraitProjection,
        expected: BoundTraitGoalType,
    ) -> Result<Self, TraitGoalError> {
        if parameter_count > MAX_TRAIT_GENERIC_PARAMETERS {
            return Err(TraitGoalError::TooManyGenericParameters);
        }
        validate_bound_goal(projection.goal, parameter_count)?;
        validate_bound_type(expected, parameter_count)?;
        Ok(Self {
            parameter_count,
            projection,
            expected,
        })
    }

    pub const fn parameter_count(self) -> usize {
        self.parameter_count
    }

    pub fn instantiate_in_universe(
        self,
        universe: TraitUniverseIndex,
    ) -> Result<InferredTraitProjectionEquality, TraitGoalError> {
        let mut arguments = [TraitGoalType::Placeholder(TraitPlaceholder::new(
            universe,
            TraitPlaceholderId::new(0),
        )); MAX_TRAIT_GENERIC_PARAMETERS];
        for (index, argument) in arguments[..self.parameter_count].iter_mut().enumerate() {
            *argument = TraitGoalType::Placeholder(TraitPlaceholder::new(
                universe,
                TraitPlaceholderId::new(index as u32),
            ));
        }
        Ok(InferredTraitProjectionEquality {
            goal: instantiate_bound_goal(self.projection.goal, &arguments[..self.parameter_count])?,
            associated_type_id: self.projection.associated_type_id,
            expected: instantiate_bound_type(self.expected, &arguments[..self.parameter_count])?,
        })
    }
}

impl ExistsTraitProjectionEquality {
    pub fn new(
        parameter_count: usize,
        projection: BoundTraitProjection,
        expected: BoundTraitGoalType,
    ) -> Result<Self, TraitGoalError> {
        if parameter_count > MAX_TRAIT_GENERIC_PARAMETERS {
            return Err(TraitGoalError::TooManyGenericParameters);
        }
        validate_bound_goal(projection.goal, parameter_count)?;
        validate_bound_type(expected, parameter_count)?;
        Ok(Self {
            parameter_count,
            projection,
            expected,
        })
    }

    pub const fn parameter_count(self) -> usize {
        self.parameter_count
    }

    pub fn instantiate_in_universe(
        self,
        universe: TraitUniverseIndex,
    ) -> Result<InferredTraitProjectionEquality, TraitGoalError> {
        let mut arguments =
            [TraitGoalType::InferenceVariable(TraitInferenceVariableId::in_universe(universe, 0));
                MAX_TRAIT_GENERIC_PARAMETERS];
        for (index, argument) in arguments[..self.parameter_count].iter_mut().enumerate() {
            *argument = TraitGoalType::InferenceVariable(TraitInferenceVariableId::in_universe(
                universe,
                index as u32,
            ));
        }
        Ok(InferredTraitProjectionEquality {
            goal: instantiate_bound_goal(self.projection.goal, &arguments[..self.parameter_count])?,
            associated_type_id: self.projection.associated_type_id,
            expected: instantiate_bound_type(self.expected, &arguments[..self.parameter_count])?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InferredTraitProjectionEquality {
    pub goal: ImplementedTraitGoal,
    pub associated_type_id: TraitAssociatedTypeId,
    pub expected: TraitGoalType,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InferredTraitProjectionPredicates {
    predicates: [Option<InferredTraitProjectionEquality>; MAX_TRAIT_PREDICATES],
    predicate_count: usize,
}

impl InferredTraitProjectionPredicates {
    pub const EMPTY: Self = Self {
        predicates: [None; MAX_TRAIT_PREDICATES],
        predicate_count: 0,
    };

    pub fn push(
        &mut self,
        predicate: InferredTraitProjectionEquality,
    ) -> Result<(), TraitGoalError> {
        let slot = self
            .predicates
            .get_mut(self.predicate_count)
            .ok_or(TraitGoalError::TooManyPredicates)?;
        *slot = Some(predicate);
        self.predicate_count += 1;
        Ok(())
    }

    pub fn predicates(&self) -> &[Option<InferredTraitProjectionEquality>] {
        &self.predicates[..self.predicate_count]
    }

    pub const fn is_empty(self) -> bool {
        self.predicate_count == 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BoundTraitPredicate {
    Implemented(BoundImplementedTraitGoal),
    ProjectionEquality {
        projection: BoundTraitProjection,
        expected: BoundTraitGoalType,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum InferredTraitPredicate {
    Implemented(ImplementedTraitGoal),
    ProjectionEquality(InferredTraitProjectionEquality),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExistsTraitPredicateConjunction {
    parameter_count: usize,
    predicates: [Option<BoundTraitPredicate>; MAX_TRAIT_PREDICATES],
    predicate_count: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForAllTraitPredicateConjunction {
    parameter_count: usize,
    predicates: [Option<BoundTraitPredicate>; MAX_TRAIT_PREDICATES],
    predicate_count: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NestedForAllTraitPredicateConjunction {
    binder_parameter_counts: [usize; MAX_TRAIT_GENERIC_PARAMETERS],
    binder_count: usize,
    total_parameter_count: usize,
    predicates: [Option<BoundTraitPredicate>; MAX_TRAIT_PREDICATES],
    predicate_count: usize,
}

impl NestedForAllTraitPredicateConjunction {
    pub fn new(outer_parameter_count: usize) -> Result<Self, TraitGoalError> {
        if outer_parameter_count > MAX_TRAIT_GENERIC_PARAMETERS {
            return Err(TraitGoalError::TooManyGenericParameters);
        }
        let mut binder_parameter_counts = [0; MAX_TRAIT_GENERIC_PARAMETERS];
        binder_parameter_counts[0] = outer_parameter_count;
        Ok(Self {
            binder_parameter_counts,
            binder_count: 1,
            total_parameter_count: outer_parameter_count,
            predicates: [None; MAX_TRAIT_PREDICATES],
            predicate_count: 0,
        })
    }

    pub fn push_binder(&mut self, parameter_count: usize) -> Result<(), TraitGoalError> {
        if self.predicate_count != 0 {
            return Err(TraitGoalError::InvalidGoal);
        }
        let total = self
            .total_parameter_count
            .checked_add(parameter_count)
            .ok_or(TraitGoalError::TooManyGenericParameters)?;
        if total > MAX_TRAIT_GENERIC_PARAMETERS {
            return Err(TraitGoalError::TooManyGenericParameters);
        }
        if self.binder_count >= MAX_TRAIT_GENERIC_PARAMETERS {
            return Err(TraitGoalError::TooManyBinderLevels);
        }
        self.binder_parameter_counts[self.binder_count] = parameter_count;
        self.binder_count += 1;
        self.total_parameter_count = total;
        Ok(())
    }

    pub const fn binder_count(self) -> usize {
        self.binder_count
    }

    pub const fn total_parameter_count(self) -> usize {
        self.total_parameter_count
    }

    pub fn push(&mut self, predicate: BoundTraitPredicate) -> Result<(), TraitGoalError> {
        match predicate {
            BoundTraitPredicate::Implemented(goal) => {
                validate_bound_goal(goal, self.total_parameter_count)?;
            }
            BoundTraitPredicate::ProjectionEquality {
                projection,
                expected,
            } => {
                validate_bound_goal(projection.goal, self.total_parameter_count)?;
                validate_bound_type(expected, self.total_parameter_count)?;
            }
        }
        let slot = self
            .predicates
            .get_mut(self.predicate_count)
            .ok_or(TraitGoalError::TooManyPredicates)?;
        *slot = Some(predicate);
        self.predicate_count += 1;
        Ok(())
    }

    pub fn predicates(&self) -> &[Option<BoundTraitPredicate>] {
        &self.predicates[..self.predicate_count]
    }

    fn instantiate_arguments(
        self,
        parent_universe: TraitUniverseIndex,
    ) -> Result<([TraitGoalType; MAX_TRAIT_GENERIC_PARAMETERS], usize), TraitGoalError> {
        let mut arguments =
            [TraitGoalType::Concrete(TraitTypeId::new(0)); MAX_TRAIT_GENERIC_PARAMETERS];
        let mut universe = parent_universe;
        let mut offset = 0usize;
        for parameter_count in self.binder_parameter_counts[..self.binder_count]
            .iter()
            .copied()
        {
            universe = universe.next()?;
            for local_index in 0..parameter_count {
                arguments[offset + local_index] = TraitGoalType::Placeholder(
                    TraitPlaceholder::new(universe, TraitPlaceholderId::new(local_index as u32)),
                );
            }
            offset += parameter_count;
        }
        Ok((arguments, offset))
    }

    fn advance_universe(
        self,
        mut parent_universe: TraitUniverseIndex,
    ) -> Result<TraitUniverseIndex, TraitGoalError> {
        for _ in 0..self.binder_count {
            parent_universe = parent_universe.next()?;
        }
        Ok(parent_universe)
    }

    fn instantiate_predicate(
        self,
        predicate: BoundTraitPredicate,
        arguments: &[TraitGoalType],
    ) -> Result<InferredTraitPredicate, TraitGoalError> {
        match predicate {
            BoundTraitPredicate::Implemented(goal) => Ok(InferredTraitPredicate::Implemented(
                instantiate_bound_goal(goal, arguments)?,
            )),
            BoundTraitPredicate::ProjectionEquality {
                projection,
                expected,
            } => Ok(InferredTraitPredicate::ProjectionEquality(
                InferredTraitProjectionEquality {
                    goal: instantiate_bound_goal(projection.goal, arguments)?,
                    associated_type_id: projection.associated_type_id,
                    expected: instantiate_bound_type(expected, arguments)?,
                },
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForAllTraitPredicateBranchForest {
    branches: [Option<NestedForAllTraitPredicateConjunction>; MAX_TRAIT_PREDICATES],
    branch_count: usize,
    total_binder_count: usize,
    total_predicate_count: usize,
}

impl ForAllTraitPredicateBranchForest {
    pub const EMPTY: Self = Self {
        branches: [None; MAX_TRAIT_PREDICATES],
        branch_count: 0,
        total_binder_count: 0,
        total_predicate_count: 0,
    };

    pub fn push_branch(
        &mut self,
        branch: NestedForAllTraitPredicateConjunction,
    ) -> Result<(), TraitGoalError> {
        let binder_count = self
            .total_binder_count
            .checked_add(branch.binder_count)
            .ok_or(TraitGoalError::TooManyBinderLevels)?;
        if binder_count > MAX_TRAIT_PROOF_DEPTH {
            return Err(TraitGoalError::TooManyBinderLevels);
        }
        let predicate_count = self
            .total_predicate_count
            .checked_add(branch.predicate_count)
            .ok_or(TraitGoalError::TooManyPredicates)?;
        if predicate_count > MAX_TRAIT_PREDICATES {
            return Err(TraitGoalError::TooManyPredicates);
        }
        let slot = self
            .branches
            .get_mut(self.branch_count)
            .ok_or(TraitGoalError::TooManyPredicates)?;
        *slot = Some(branch);
        self.branch_count += 1;
        self.total_binder_count = binder_count;
        self.total_predicate_count = predicate_count;
        Ok(())
    }

    pub fn branches(&self) -> &[Option<NestedForAllTraitPredicateConjunction>] {
        &self.branches[..self.branch_count]
    }

    pub const fn branch_count(self) -> usize {
        self.branch_count
    }

    pub const fn total_binder_count(self) -> usize {
        self.total_binder_count
    }

    pub const fn total_predicate_count(self) -> usize {
        self.total_predicate_count
    }
}

impl ForAllTraitPredicateConjunction {
    pub fn new(parameter_count: usize) -> Result<Self, TraitGoalError> {
        if parameter_count > MAX_TRAIT_GENERIC_PARAMETERS {
            return Err(TraitGoalError::TooManyGenericParameters);
        }
        Ok(Self {
            parameter_count,
            predicates: [None; MAX_TRAIT_PREDICATES],
            predicate_count: 0,
        })
    }

    pub const fn parameter_count(self) -> usize {
        self.parameter_count
    }

    pub fn push(&mut self, predicate: BoundTraitPredicate) -> Result<(), TraitGoalError> {
        match predicate {
            BoundTraitPredicate::Implemented(goal) => {
                validate_bound_goal(goal, self.parameter_count)?;
            }
            BoundTraitPredicate::ProjectionEquality {
                projection,
                expected,
            } => {
                validate_bound_goal(projection.goal, self.parameter_count)?;
                validate_bound_type(expected, self.parameter_count)?;
            }
        }
        let slot = self
            .predicates
            .get_mut(self.predicate_count)
            .ok_or(TraitGoalError::TooManyPredicates)?;
        *slot = Some(predicate);
        self.predicate_count += 1;
        Ok(())
    }

    pub fn predicates(&self) -> &[Option<BoundTraitPredicate>] {
        &self.predicates[..self.predicate_count]
    }

    fn instantiate_predicate(
        self,
        predicate: BoundTraitPredicate,
        universe: TraitUniverseIndex,
    ) -> Result<InferredTraitPredicate, TraitGoalError> {
        let mut arguments = [TraitGoalType::Placeholder(TraitPlaceholder::new(
            universe,
            TraitPlaceholderId::new(0),
        )); MAX_TRAIT_GENERIC_PARAMETERS];
        for (index, argument) in arguments[..self.parameter_count].iter_mut().enumerate() {
            *argument = TraitGoalType::Placeholder(TraitPlaceholder::new(
                universe,
                TraitPlaceholderId::new(index as u32),
            ));
        }
        match predicate {
            BoundTraitPredicate::Implemented(goal) => Ok(InferredTraitPredicate::Implemented(
                instantiate_bound_goal(goal, &arguments[..self.parameter_count])?,
            )),
            BoundTraitPredicate::ProjectionEquality {
                projection,
                expected,
            } => Ok(InferredTraitPredicate::ProjectionEquality(
                InferredTraitProjectionEquality {
                    goal: instantiate_bound_goal(
                        projection.goal,
                        &arguments[..self.parameter_count],
                    )?,
                    associated_type_id: projection.associated_type_id,
                    expected: instantiate_bound_type(expected, &arguments[..self.parameter_count])?,
                },
            )),
        }
    }
}

impl ExistsTraitPredicateConjunction {
    pub fn new(parameter_count: usize) -> Result<Self, TraitGoalError> {
        if parameter_count > MAX_TRAIT_GENERIC_PARAMETERS {
            return Err(TraitGoalError::TooManyGenericParameters);
        }
        Ok(Self {
            parameter_count,
            predicates: [None; MAX_TRAIT_PREDICATES],
            predicate_count: 0,
        })
    }

    pub const fn parameter_count(self) -> usize {
        self.parameter_count
    }

    pub fn push(&mut self, predicate: BoundTraitPredicate) -> Result<(), TraitGoalError> {
        match predicate {
            BoundTraitPredicate::Implemented(goal) => {
                validate_bound_goal(goal, self.parameter_count)?;
            }
            BoundTraitPredicate::ProjectionEquality {
                projection,
                expected,
            } => {
                validate_bound_goal(projection.goal, self.parameter_count)?;
                validate_bound_type(expected, self.parameter_count)?;
            }
        }
        let slot = self
            .predicates
            .get_mut(self.predicate_count)
            .ok_or(TraitGoalError::TooManyPredicates)?;
        *slot = Some(predicate);
        self.predicate_count += 1;
        Ok(())
    }

    pub fn predicates(&self) -> &[Option<BoundTraitPredicate>] {
        &self.predicates[..self.predicate_count]
    }

    fn instantiate_predicate(
        self,
        predicate: BoundTraitPredicate,
        universe: TraitUniverseIndex,
    ) -> Result<InferredTraitPredicate, TraitGoalError> {
        let mut arguments =
            [TraitGoalType::InferenceVariable(TraitInferenceVariableId::in_universe(universe, 0));
                MAX_TRAIT_GENERIC_PARAMETERS];
        for (index, argument) in arguments[..self.parameter_count].iter_mut().enumerate() {
            *argument = TraitGoalType::InferenceVariable(TraitInferenceVariableId::in_universe(
                universe,
                index as u32,
            ));
        }
        match predicate {
            BoundTraitPredicate::Implemented(goal) => Ok(InferredTraitPredicate::Implemented(
                instantiate_bound_goal(goal, &arguments[..self.parameter_count])?,
            )),
            BoundTraitPredicate::ProjectionEquality {
                projection,
                expected,
            } => Ok(InferredTraitPredicate::ProjectionEquality(
                InferredTraitProjectionEquality {
                    goal: instantiate_bound_goal(
                        projection.goal,
                        &arguments[..self.parameter_count],
                    )?,
                    associated_type_id: projection.associated_type_id,
                    expected: instantiate_bound_type(expected, &arguments[..self.parameter_count])?,
                },
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GenericTraitAssociatedTypeDatabase {
    values: [Option<GenericTraitAssociatedTypeValue>; MAX_TRAIT_ASSOCIATED_TYPE_VALUES],
    value_count: usize,
}

impl GenericTraitAssociatedTypeDatabase {
    pub const EMPTY: Self = Self {
        values: [None; MAX_TRAIT_ASSOCIATED_TYPE_VALUES],
        value_count: 0,
    };

    pub fn insert(
        &mut self,
        implementations: &GenericTraitImplementationDatabase,
        value: GenericTraitAssociatedTypeValue,
    ) -> Result<(), TraitGoalError> {
        let implementation = implementations
            .find(value.implementation_id)
            .ok_or(TraitGoalError::UnknownGenericImplementationId)?;
        match value.value {
            GenericTraitAssociatedTypeTerm::Type(BoundTraitGoalType::Parameter(parameter))
                if parameter.get() as usize >= implementation.implementation.parameter_count =>
            {
                return Err(TraitGoalError::UnboundGenericParameter);
            }
            GenericTraitAssociatedTypeTerm::Projection(projection) => validate_bound_goal(
                projection.goal,
                implementation.implementation.parameter_count,
            )?,
            GenericTraitAssociatedTypeTerm::Type(_) => {}
        }
        if self.values[..self.value_count]
            .iter()
            .flatten()
            .any(|existing| {
                existing.implementation_id == value.implementation_id
                    && existing.associated_type_id == value.associated_type_id
            })
        {
            return Err(TraitGoalError::DuplicateGenericAssociatedTypeValue);
        }
        let slot = self
            .values
            .get_mut(self.value_count)
            .ok_or(TraitGoalError::TooManyAssociatedTypeValues)?;
        *slot = Some(value);
        self.value_count += 1;
        Ok(())
    }

    pub fn normalize(
        &self,
        exact: &TraitImplementationDatabase,
        implementations: &GenericTraitImplementationDatabase,
        clauses: &TraitWhereClauseDatabase,
        goal: ImplementedTraitGoal,
        associated_type_id: TraitAssociatedTypeId,
    ) -> Result<TraitProjectionSolution, TraitGoalError> {
        normalize_concrete_trait_projection(
            exact,
            implementations,
            clauses,
            &TraitAssociatedTypeDatabase::EMPTY,
            self,
            goal,
            associated_type_id,
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ConcreteTraitProjectionGoal {
    goal: ImplementedTraitGoal,
    associated_type_id: TraitAssociatedTypeId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum InferredProjectionValueSolution {
    Unique(TraitGoalType),
    Ambiguous,
    NoSolution,
    Cycle,
    Overflow,
}

impl TraitProjectionSolution {
    fn into_inferred(self) -> InferredProjectionValueSolution {
        match self {
            Self::Unique(ty) => {
                InferredProjectionValueSolution::Unique(TraitGoalType::Concrete(ty))
            }
            Self::Ambiguous => InferredProjectionValueSolution::Ambiguous,
            Self::NoSolution => InferredProjectionValueSolution::NoSolution,
            Self::Cycle => InferredProjectionValueSolution::Cycle,
            Self::Overflow => InferredProjectionValueSolution::Overflow,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ProjectionBearingGoalNormalizationSolution {
    Unique(ImplementedTraitGoal),
    Ambiguous,
    NoSolution,
    Cycle,
    Overflow,
}

#[derive(Clone, Copy)]
struct TraitProofAssumptions {
    implemented: [Option<ImplementedTraitGoal>; MAX_TRAIT_WHERE_CLAUSES],
    projections: [Option<InferredTraitProjectionEquality>; MAX_TRAIT_WHERE_CLAUSES],
    relaxed_sized: Option<(TraitUniverseIndex, u16)>,
}

impl TraitProofAssumptions {
    const EMPTY: Self = Self {
        implemented: [None; MAX_TRAIT_WHERE_CLAUSES],
        projections: [None; MAX_TRAIT_WHERE_CLAUSES],
        relaxed_sized: None,
    };

    fn may_be_unsized(&self, placeholder: TraitPlaceholder) -> bool {
        self.relaxed_sized.is_some_and(|(universe, mask)| {
            placeholder.universe == universe
                && 1u16
                    .checked_shl(placeholder.id.get())
                    .is_some_and(|bit| mask & bit != 0)
        })
    }

    fn push_requirement(
        &mut self,
        requirement: LoweredSourceTraitRequirement,
    ) -> Result<(), TraitGoalError> {
        match requirement {
            LoweredSourceTraitRequirement::Implemented(goal) => self.push_implemented(goal),
            LoweredSourceTraitRequirement::Projection(projection) => {
                self.push_projection(projection)
            }
            LoweredSourceTraitRequirement::Unsatisfied => Err(TraitGoalError::InvalidGoal),
        }
    }

    fn push_implemented(&mut self, goal: ImplementedTraitGoal) -> Result<(), TraitGoalError> {
        push_distinct_trait_assumption(&mut self.implemented, goal)
    }

    fn push_projection(
        &mut self,
        projection: InferredTraitProjectionEquality,
    ) -> Result<(), TraitGoalError> {
        self.push_implemented(projection.goal)?;
        push_distinct_trait_assumption(&mut self.projections, projection)
    }

    fn resolve_associated_member<'source>(
        &self,
        receiver: TraitGoalType,
        member: TypeRef<'source>,
        traits: &SourceTraitDeclarationTable<'source>,
    ) -> Result<(ImplementedTraitGoal, TraitAssociatedTypeId), SourceTraitImplementationError> {
        let mut matches = self
            .implemented
            .iter()
            .flatten()
            .filter(|goal| goal.self_type == receiver)
            .filter_map(|goal| {
                traits
                    .get_associated_type(goal.trait_id, member.text)
                    .map(|associated| (*goal, associated.id))
            });
        let binding = matches.next().ok_or(SourceTraitImplementationError {
            kind: SourceTraitImplementationErrorKind::UnknownAssociatedType,
            span: member.span,
        })?;
        if matches.next().is_some() {
            return Err(SourceTraitImplementationError {
                kind: SourceTraitImplementationErrorKind::AmbiguousAssociatedTypeProjection,
                span: member.span,
            });
        }
        Ok(binding)
    }

    fn projection_value(
        &self,
        goal: ConcreteTraitProjectionGoal,
    ) -> Option<InferredProjectionValueSolution> {
        let mut matches = self.projections.iter().flatten().filter(|assumption| {
            assumption.goal == goal.goal && assumption.associated_type_id == goal.associated_type_id
        });
        let expected = matches.next()?.expected;
        let solution = if matches.any(|assumption| assumption.expected != expected) {
            InferredProjectionValueSolution::Ambiguous
        } else {
            InferredProjectionValueSolution::Unique(expected)
        };
        Some(solution)
    }
}

fn push_distinct_trait_assumption<T: Copy + Eq>(
    assumptions: &mut [Option<T>; MAX_TRAIT_WHERE_CLAUSES],
    value: T,
) -> Result<(), TraitGoalError> {
    if assumptions.contains(&Some(value)) {
        return Ok(());
    }
    let slot = assumptions
        .iter_mut()
        .find(|entry| entry.is_none())
        .ok_or(TraitGoalError::TooManyPredicates)?;
    *slot = Some(value);
    Ok(())
}

#[derive(Clone, Copy)]
struct TraitProjectionEnvironment<'a> {
    assumptions: Option<&'a TraitProofAssumptions>,
    exact_implementations: &'a TraitImplementationDatabase,
    generic_implementations: &'a GenericTraitImplementationDatabase,
    clauses: &'a TraitWhereClauseDatabase,
    exact_values: &'a TraitAssociatedTypeDatabase,
    generic_values: &'a GenericTraitAssociatedTypeDatabase,
}

impl<'a> TraitProjectionEnvironment<'a> {
    fn without_values(
        exact_implementations: &'a TraitImplementationDatabase,
        generic_implementations: &'a GenericTraitImplementationDatabase,
        clauses: &'a TraitWhereClauseDatabase,
    ) -> Self {
        Self {
            assumptions: None,
            exact_implementations,
            generic_implementations,
            clauses,
            exact_values: &TraitAssociatedTypeDatabase::EMPTY,
            generic_values: &GenericTraitAssociatedTypeDatabase::EMPTY,
        }
    }

    fn prove_object_trait(
        self,
        goal: ImplementedTraitGoal,
        coinductive_traits: Option<&CoinductiveTraitDatabase>,
        stack: &mut [Option<ImplementedTraitGoal>; MAX_TRAIT_PROOF_DEPTH],
        depth: usize,
    ) -> Result<TraitProofSolution, TraitGoalError> {
        let mut requirements = self
            .exact_implementations
            .object_trait_requirements
            .iter()
            .map_while(Option::as_ref)
            .filter(|(object, _)| *object == goal)
            .map(|(_, requirement)| *requirement)
            .peekable();
        if requirements.peek().is_none() {
            return Ok(TraitProofSolution::Proven);
        }
        if depth >= MAX_TRAIT_PROOF_DEPTH {
            return Ok(TraitProofSolution::Overflow);
        }
        if let Some(cycle_start) = stack[..depth].iter().position(|entry| *entry == Some(goal)) {
            return Ok(classify_optional_coinductive_cycle(
                coinductive_traits,
                stack,
                cycle_start,
                depth,
            ));
        }
        stack[depth] = Some(goal);
        let solution = (|| {
            for requirement in requirements {
                let proof = requirement.prove(self, coinductive_traits, stack, depth + 1)?;
                if proof != TraitProofSolution::Proven {
                    return Ok(proof);
                }
            }
            Ok(TraitProofSolution::Proven)
        })();
        stack[depth] = None;
        solution
    }

    fn prove_rigid_goal(
        self,
        goal: ImplementedTraitGoal,
    ) -> Result<TraitProofSolution, TraitGoalError> {
        solve_rigid_trait_goal_with_generics_inner(
            self.exact_implementations,
            self.generic_implementations,
            self.clauses,
            Some(self),
            None,
            goal,
            &mut [None; MAX_TRAIT_PROOF_DEPTH],
            0,
        )
    }

    fn normalize_object_associated_type(
        self,
        projection: ConcreteTraitProjectionGoal,
        stack: &mut [Option<ImplementedTraitGoal>; MAX_TRAIT_PROOF_DEPTH],
        depth: usize,
    ) -> Result<Option<TraitProjectionSolution>, TraitGoalError> {
        let Some((_, value)) = self
            .exact_implementations
            .object_associated_values
            .iter()
            .map_while(Option::as_ref)
            .find(|(known, _)| *known == projection)
        else {
            return Ok(None);
        };
        let solution = match self.prove_object_trait(projection.goal, None, stack, depth)? {
            TraitProofSolution::Proven => TraitProjectionSolution::Unique(*value),
            TraitProofSolution::Ambiguous => TraitProjectionSolution::Ambiguous,
            TraitProofSolution::NoSolution => TraitProjectionSolution::NoSolution,
            TraitProofSolution::Cycle => TraitProjectionSolution::Cycle,
            TraitProofSolution::Overflow => TraitProjectionSolution::Overflow,
        };
        Ok(Some(solution))
    }

    fn associated_receiver_sized(
        self,
        associated: TraitAssociatedTypeId,
        receiver: TraitGoalType,
    ) -> Option<bool> {
        let requires_sized = 1u64
            .checked_shl(associated.get())
            .is_some_and(|bit| self.exact_implementations.sized_associated_receivers & bit != 0);
        if !requires_sized {
            return Some(true);
        }
        match receiver {
            TraitGoalType::Concrete(id) => Some(
                !1u64
                    .checked_shl(id.get())
                    .is_some_and(|bit| self.exact_implementations.unsized_source_types & bit != 0),
            ),
            TraitGoalType::Placeholder(placeholder) => Some(
                !self
                    .assumptions
                    .is_some_and(|assumptions| assumptions.may_be_unsized(placeholder)),
            ),
            TraitGoalType::InferenceVariable(_) => None,
        }
    }

    fn normalize_rigid_inner(
        self,
        projection: ConcreteTraitProjectionGoal,
        stack: &mut [Option<ConcreteTraitProjectionGoal>; MAX_TRAIT_PROJECTION_DEPTH],
        depth: usize,
        proof_stack: &mut [Option<ImplementedTraitGoal>; MAX_TRAIT_PROOF_DEPTH],
        proof_depth: usize,
    ) -> Result<InferredProjectionValueSolution, TraitGoalError> {
        validate_rigid_goal(projection.goal)?;
        if self.associated_receiver_sized(projection.associated_type_id, projection.goal.self_type)
            != Some(true)
        {
            return Ok(InferredProjectionValueSolution::NoSolution);
        }
        if let Some(value) = self
            .assumptions
            .and_then(|assumptions| assumptions.projection_value(projection))
        {
            return Ok(value);
        }
        if stack[..depth].contains(&Some(projection)) {
            return Ok(InferredProjectionValueSolution::Cycle);
        }
        if depth >= MAX_TRAIT_PROJECTION_DEPTH {
            return Ok(InferredProjectionValueSolution::Overflow);
        }
        stack[depth] = Some(projection);
        let result =
            self.normalize_rigid_selected(projection, stack, depth, proof_stack, proof_depth);
        stack[depth] = None;
        result
    }

    fn normalize_rigid_selected(
        self,
        projection: ConcreteTraitProjectionGoal,
        stack: &mut [Option<ConcreteTraitProjectionGoal>; MAX_TRAIT_PROJECTION_DEPTH],
        depth: usize,
        proof_stack: &mut [Option<ImplementedTraitGoal>; MAX_TRAIT_PROOF_DEPTH],
        proof_depth: usize,
    ) -> Result<InferredProjectionValueSolution, TraitGoalError> {
        if let Some(value) =
            self.normalize_object_associated_type(projection, proof_stack, proof_depth)?
        {
            return Ok(value.into_inferred());
        }
        let canonical = canonicalize_implemented_trait_goal(projection.goal)?;
        let exact = self.exact_implementations.solve(canonical);
        let generic = self
            .generic_implementations
            .select_rigid_in_scope(projection.goal, self.assumptions)?;
        let answer = match (exact, generic) {
            (TraitGoalSolution::Unique(answer), GenericTraitImplementationSolution::NoSolution) => {
                let Some(value) = self.exact_values.values[..self.exact_values.value_count]
                    .iter()
                    .flatten()
                    .find(|value| {
                        value.implementation_id == answer.implementation_id
                            && value.associated_type_id == projection.associated_type_id
                    })
                else {
                    return Ok(InferredProjectionValueSolution::NoSolution);
                };
                return Ok(InferredProjectionValueSolution::Unique(
                    TraitGoalType::Concrete(value.value),
                ));
            }
            (TraitGoalSolution::NoSolution, GenericTraitImplementationSolution::Unique(answer)) => {
                answer
            }
            (TraitGoalSolution::NoSolution, GenericTraitImplementationSolution::NoSolution) => {
                return Ok(InferredProjectionValueSolution::NoSolution);
            }
            (TraitGoalSolution::Unique(_), _)
            | (TraitGoalSolution::Ambiguous, _)
            | (_, GenericTraitImplementationSolution::Ambiguous) => {
                return Ok(InferredProjectionValueSolution::Ambiguous);
            }
        };
        if !answer.instantiated.premises.predicates().is_empty()
            || answer.instantiated.has_projection_premises()
        {
            if proof_stack[..proof_depth].contains(&Some(projection.goal)) {
                return Ok(InferredProjectionValueSolution::Cycle);
            }
            if proof_depth >= MAX_TRAIT_PROOF_DEPTH {
                return Ok(InferredProjectionValueSolution::Overflow);
            }
            proof_stack[proof_depth] = Some(projection.goal);
            let proof = solve_rigid_generic_premises(
                self.exact_implementations,
                self.generic_implementations,
                self.clauses,
                Some(self),
                None,
                answer.instantiated,
                proof_stack,
                proof_depth + 1,
            )?;
            proof_stack[proof_depth] = None;
            match proof {
                TraitProofSolution::Proven => {}
                TraitProofSolution::Ambiguous => {
                    return Ok(InferredProjectionValueSolution::Ambiguous);
                }
                TraitProofSolution::NoSolution => {
                    return Ok(InferredProjectionValueSolution::NoSolution);
                }
                TraitProofSolution::Cycle => return Ok(InferredProjectionValueSolution::Cycle),
                TraitProofSolution::Overflow => {
                    return Ok(InferredProjectionValueSolution::Overflow);
                }
            }
        }
        let Some(value) = self.generic_values.values[..self.generic_values.value_count]
            .iter()
            .flatten()
            .find(|value| {
                value.implementation_id == answer.implementation_id
                    && value.associated_type_id == projection.associated_type_id
            })
        else {
            return Ok(InferredProjectionValueSolution::NoSolution);
        };
        match value.value {
            GenericTraitAssociatedTypeTerm::Type(value) => {
                Ok(InferredProjectionValueSolution::Unique(
                    instantiate_generic_associated_type_rigid(value, answer)?,
                ))
            }
            GenericTraitAssociatedTypeTerm::Projection(nested) => {
                let goal = instantiate_generic_projection_goal(nested.goal, answer)?;
                self.normalize_rigid_inner(
                    ConcreteTraitProjectionGoal {
                        goal,
                        associated_type_id: nested.associated_type_id,
                    },
                    stack,
                    depth + 1,
                    proof_stack,
                    proof_depth,
                )
            }
        }
    }

    fn normalize_inner(
        self,
        projection: ConcreteTraitProjectionGoal,
        stack: &mut [Option<ConcreteTraitProjectionGoal>; MAX_TRAIT_PROJECTION_DEPTH],
        depth: usize,
    ) -> Result<TraitProjectionSolution, TraitGoalError> {
        validate_concrete_goal(projection.goal)?;
        if self.associated_receiver_sized(projection.associated_type_id, projection.goal.self_type)
            != Some(true)
        {
            return Ok(TraitProjectionSolution::NoSolution);
        }
        if stack[..depth].contains(&Some(projection)) {
            return Ok(TraitProjectionSolution::Cycle);
        }
        if depth >= MAX_TRAIT_PROJECTION_DEPTH {
            return Ok(TraitProjectionSolution::Overflow);
        }
        stack[depth] = Some(projection);
        let result = self.normalize_selected(projection, stack, depth);
        stack[depth] = None;
        result
    }

    fn normalize_selected(
        self,
        projection: ConcreteTraitProjectionGoal,
        stack: &mut [Option<ConcreteTraitProjectionGoal>; MAX_TRAIT_PROJECTION_DEPTH],
        depth: usize,
    ) -> Result<TraitProjectionSolution, TraitGoalError> {
        if let Some(value) = self.normalize_object_associated_type(
            projection,
            &mut [None; MAX_TRAIT_PROOF_DEPTH],
            0,
        )? {
            return Ok(value);
        }
        let canonical = canonicalize_implemented_trait_goal(projection.goal)?;
        let exact = self.exact_implementations.solve(canonical);
        let generic = self.generic_implementations.select(projection.goal)?;
        let answer = match (exact, generic) {
            (TraitGoalSolution::Unique(_), GenericTraitImplementationSolution::NoSolution) => {
                return Ok(self.exact_values.normalize(
                    self.exact_implementations,
                    canonical,
                    projection.associated_type_id,
                ));
            }
            (TraitGoalSolution::NoSolution, GenericTraitImplementationSolution::Unique(answer)) => {
                answer
            }
            (TraitGoalSolution::NoSolution, GenericTraitImplementationSolution::NoSolution) => {
                return Ok(TraitProjectionSolution::NoSolution);
            }
            (TraitGoalSolution::Unique(_), _)
            | (TraitGoalSolution::Ambiguous, _)
            | (_, GenericTraitImplementationSolution::Ambiguous) => {
                return Ok(TraitProjectionSolution::Ambiguous);
            }
        };
        match self.prove_rigid_goal(projection.goal)? {
            TraitProofSolution::Proven => {}
            TraitProofSolution::Ambiguous => return Ok(TraitProjectionSolution::Ambiguous),
            TraitProofSolution::NoSolution => return Ok(TraitProjectionSolution::NoSolution),
            TraitProofSolution::Cycle => return Ok(TraitProjectionSolution::Cycle),
            TraitProofSolution::Overflow => return Ok(TraitProjectionSolution::Overflow),
        }
        let Some(value) = self.generic_values.values[..self.generic_values.value_count]
            .iter()
            .flatten()
            .find(|value| {
                value.implementation_id == answer.implementation_id
                    && value.associated_type_id == projection.associated_type_id
            })
        else {
            return Ok(TraitProjectionSolution::NoSolution);
        };
        match value.value {
            GenericTraitAssociatedTypeTerm::Type(value) => Ok(TraitProjectionSolution::Unique(
                instantiate_generic_associated_type(value, answer)?,
            )),
            GenericTraitAssociatedTypeTerm::Projection(nested) => {
                let goal = instantiate_generic_projection_goal(nested.goal, answer)?;
                self.normalize_inner(
                    ConcreteTraitProjectionGoal {
                        goal,
                        associated_type_id: nested.associated_type_id,
                    },
                    stack,
                    depth + 1,
                )
            }
        }
    }

    fn normalize_inferred_inner(
        self,
        projection: ConcreteTraitProjectionGoal,
        state: &mut InferenceConstraintState,
        stack: &mut [Option<ConcreteTraitProjectionGoal>; MAX_TRAIT_PROJECTION_DEPTH],
        depth: usize,
        premise_depth: usize,
    ) -> Result<InferredProjectionValueSolution, TraitGoalError> {
        let projection = ConcreteTraitProjectionGoal {
            goal: state.apply_goal(projection.goal)?,
            associated_type_id: projection.associated_type_id,
        };
        if stack[..depth].contains(&Some(projection)) {
            return Ok(InferredProjectionValueSolution::Cycle);
        }
        if depth >= MAX_TRAIT_PROJECTION_DEPTH {
            return Ok(InferredProjectionValueSolution::Overflow);
        }
        stack[depth] = Some(projection);
        let result =
            self.normalize_inferred_selected(projection, state, stack, depth, premise_depth);
        stack[depth] = None;
        result
    }

    fn normalize_inferred_selected(
        self,
        projection: ConcreteTraitProjectionGoal,
        state: &mut InferenceConstraintState,
        stack: &mut [Option<ConcreteTraitProjectionGoal>; MAX_TRAIT_PROJECTION_DEPTH],
        depth: usize,
        premise_depth: usize,
    ) -> Result<InferredProjectionValueSolution, TraitGoalError> {
        if premise_depth >= MAX_TRAIT_PROJECTION_DEPTH {
            return Ok(InferredProjectionValueSolution::Overflow);
        }
        let mut proof_stack = [None; MAX_TRAIT_PROOF_DEPTH];
        if let Some(value) =
            self.normalize_object_associated_type(projection, &mut proof_stack, 0)?
        {
            return Ok(value.into_inferred());
        }
        match solve_inferred_trait_goal_inner(
            self.exact_implementations,
            self.generic_implementations,
            self.clauses,
            None,
            None,
            Some(self),
            None,
            premise_depth + 1,
            projection.goal,
            state,
            &mut proof_stack,
            0,
        )? {
            TraitProofSolution::Proven => {}
            TraitProofSolution::Ambiguous => {
                return Ok(InferredProjectionValueSolution::Ambiguous);
            }
            TraitProofSolution::NoSolution => {
                return Ok(InferredProjectionValueSolution::NoSolution);
            }
            TraitProofSolution::Cycle => return Ok(InferredProjectionValueSolution::Cycle),
            TraitProofSolution::Overflow => return Ok(InferredProjectionValueSolution::Overflow),
        }
        let goal = state.apply_goal(projection.goal)?;
        match self.associated_receiver_sized(projection.associated_type_id, goal.self_type) {
            Some(true) => {}
            Some(false) => return Ok(InferredProjectionValueSolution::NoSolution),
            None => return Ok(InferredProjectionValueSolution::Ambiguous),
        }
        let canonicalized = canonicalize_implemented_trait_goal_with_variables(goal)?;
        let exact = self.exact_implementations.solve(canonicalized.goal);
        let generic = self.generic_implementations.select_existential(goal)?;
        match (exact, generic) {
            (
                TraitGoalSolution::Unique(answer),
                GenericExistentialTraitGoalSolution::NoSolution,
            ) => {
                let Some(value) = self.exact_values.values[..self.exact_values.value_count]
                    .iter()
                    .flatten()
                    .find(|value| {
                        value.implementation_id == answer.implementation_id
                            && value.associated_type_id == projection.associated_type_id
                    })
                else {
                    return Ok(InferredProjectionValueSolution::NoSolution);
                };
                Ok(InferredProjectionValueSolution::Unique(
                    TraitGoalType::Concrete(value.value),
                ))
            }
            (
                TraitGoalSolution::NoSolution,
                GenericExistentialTraitGoalSolution::Unique(answer),
            ) => {
                state.merge_symbolic(answer.substitution)?;
                let Some(value) = self.generic_values.values[..self.generic_values.value_count]
                    .iter()
                    .flatten()
                    .find(|value| {
                        value.implementation_id == answer.implementation_id
                            && value.associated_type_id == projection.associated_type_id
                    })
                else {
                    return Ok(InferredProjectionValueSolution::NoSolution);
                };
                match value.value {
                    GenericTraitAssociatedTypeTerm::Type(value) => {
                        Ok(InferredProjectionValueSolution::Unique(state.apply_type(
                            instantiate_bound_type(value, answer.arguments())?,
                        )?))
                    }
                    GenericTraitAssociatedTypeTerm::Projection(nested) => {
                        let goal = instantiate_bound_goal(nested.goal, answer.arguments())?;
                        self.normalize_inferred_inner(
                            ConcreteTraitProjectionGoal {
                                goal,
                                associated_type_id: nested.associated_type_id,
                            },
                            state,
                            stack,
                            depth + 1,
                            premise_depth,
                        )
                    }
                }
            }
            (TraitGoalSolution::NoSolution, GenericExistentialTraitGoalSolution::NoSolution) => {
                Ok(InferredProjectionValueSolution::NoSolution)
            }
            (TraitGoalSolution::Unique(_), _)
            | (TraitGoalSolution::Ambiguous, _)
            | (_, GenericExistentialTraitGoalSolution::Ambiguous) => {
                Ok(InferredProjectionValueSolution::Ambiguous)
            }
        }
    }

    fn normalize_goal_term_inner(
        self,
        arena: &TraitGoalTermArena,
        term_id: TraitGoalTermId,
        state: &mut InferenceConstraintState,
        stack: &mut [Option<TraitGoalTermId>; MAX_TRAIT_PROJECTION_DEPTH],
        depth: usize,
    ) -> Result<InferredProjectionValueSolution, TraitGoalError> {
        if stack[..depth].contains(&Some(term_id)) {
            return Ok(InferredProjectionValueSolution::Cycle);
        }
        if depth >= MAX_TRAIT_PROJECTION_DEPTH {
            return Ok(InferredProjectionValueSolution::Overflow);
        }
        let term = arena
            .get(term_id)
            .ok_or(TraitGoalError::InvalidTraitGoalTermReference)?;
        stack[depth] = Some(term_id);
        let result = (|| match term {
            TraitGoalTerm::Type(ty) => Ok(InferredProjectionValueSolution::Unique(
                state.apply_type(ty)?,
            )),
            TraitGoalTerm::Projection {
                goal,
                associated_type_id,
            } => {
                let self_type = match self.normalize_goal_term_inner(
                    arena,
                    goal.self_type,
                    state,
                    stack,
                    depth + 1,
                )? {
                    InferredProjectionValueSolution::Unique(value) => value,
                    other => return Ok(other),
                };
                let mut normalized = ImplementedTraitGoal::new(goal.trait_id, self_type);
                for argument in goal.arguments() {
                    let argument = argument
                        .as_ref()
                        .copied()
                        .ok_or(TraitGoalError::InvalidGoal)?;
                    let argument = match self.normalize_goal_term_inner(
                        arena,
                        argument,
                        state,
                        stack,
                        depth + 1,
                    )? {
                        InferredProjectionValueSolution::Unique(value) => value,
                        other => return Ok(other),
                    };
                    normalized.push_argument(argument)?;
                }
                let mut projection_stack = [None; MAX_TRAIT_PROJECTION_DEPTH];
                self.normalize_inferred_inner(
                    ConcreteTraitProjectionGoal {
                        goal: normalized,
                        associated_type_id,
                    },
                    state,
                    &mut projection_stack,
                    0,
                    0,
                )
            }
        })();
        stack[depth] = None;
        result
    }

    fn normalize_rigid_goal_term_inner(
        self,
        arena: &TraitGoalTermArena,
        term_id: TraitGoalTermId,
        term_stack: &mut [Option<TraitGoalTermId>; MAX_TRAIT_PROJECTION_DEPTH],
        term_depth: usize,
        proof_stack: &mut [Option<ImplementedTraitGoal>; MAX_TRAIT_PROOF_DEPTH],
        proof_depth: usize,
    ) -> Result<InferredProjectionValueSolution, TraitGoalError> {
        if term_stack[..term_depth].contains(&Some(term_id)) {
            return Ok(InferredProjectionValueSolution::Cycle);
        }
        if term_depth >= MAX_TRAIT_PROJECTION_DEPTH {
            return Ok(InferredProjectionValueSolution::Overflow);
        }
        let term = arena
            .get(term_id)
            .ok_or(TraitGoalError::InvalidTraitGoalTermReference)?;
        term_stack[term_depth] = Some(term_id);
        let result = (|| match term {
            TraitGoalTerm::Type(ty) => {
                rigid_goal_type(ty)?;
                Ok(InferredProjectionValueSolution::Unique(ty))
            }
            TraitGoalTerm::Projection {
                goal,
                associated_type_id,
            } => {
                let self_type = match self.normalize_rigid_goal_term_inner(
                    arena,
                    goal.self_type,
                    term_stack,
                    term_depth + 1,
                    proof_stack,
                    proof_depth,
                )? {
                    InferredProjectionValueSolution::Unique(value) => value,
                    other => return Ok(other),
                };
                let mut normalized = ImplementedTraitGoal::new(goal.trait_id, self_type);
                for argument in goal.arguments() {
                    let argument = argument
                        .as_ref()
                        .copied()
                        .ok_or(TraitGoalError::InvalidGoal)?;
                    let argument = match self.normalize_rigid_goal_term_inner(
                        arena,
                        argument,
                        term_stack,
                        term_depth + 1,
                        proof_stack,
                        proof_depth,
                    )? {
                        InferredProjectionValueSolution::Unique(value) => value,
                        other => return Ok(other),
                    };
                    normalized.push_argument(argument)?;
                }
                let mut projection_stack = [None; MAX_TRAIT_PROJECTION_DEPTH];
                self.normalize_rigid_inner(
                    ConcreteTraitProjectionGoal {
                        goal: normalized,
                        associated_type_id,
                    },
                    &mut projection_stack,
                    0,
                    proof_stack,
                    proof_depth,
                )
            }
        })();
        term_stack[term_depth] = None;
        result
    }

    fn normalize_rigid_projection_bearing_goal(
        self,
        arena: &TraitGoalTermArena,
        goal: ProjectionBearingTraitGoal,
        proof_stack: &mut [Option<ImplementedTraitGoal>; MAX_TRAIT_PROOF_DEPTH],
    ) -> Result<ProjectionBearingGoalNormalizationSolution, TraitGoalError> {
        validate_projection_bearing_goal(goal, arena.term_count)?;
        let mut term_stack = [None; MAX_TRAIT_PROJECTION_DEPTH];
        let self_type = match self.normalize_rigid_goal_term_inner(
            arena,
            goal.self_type,
            &mut term_stack,
            0,
            proof_stack,
            0,
        )? {
            InferredProjectionValueSolution::Unique(value) => value,
            InferredProjectionValueSolution::Ambiguous => {
                return Ok(ProjectionBearingGoalNormalizationSolution::Ambiguous);
            }
            InferredProjectionValueSolution::NoSolution => {
                return Ok(ProjectionBearingGoalNormalizationSolution::NoSolution);
            }
            InferredProjectionValueSolution::Cycle => {
                return Ok(ProjectionBearingGoalNormalizationSolution::Cycle);
            }
            InferredProjectionValueSolution::Overflow => {
                return Ok(ProjectionBearingGoalNormalizationSolution::Overflow);
            }
        };
        let mut normalized = ImplementedTraitGoal::new(goal.trait_id, self_type);
        for argument in goal.arguments() {
            let mut term_stack = [None; MAX_TRAIT_PROJECTION_DEPTH];
            let argument = match self.normalize_rigid_goal_term_inner(
                arena,
                argument
                    .as_ref()
                    .copied()
                    .ok_or(TraitGoalError::InvalidGoal)?,
                &mut term_stack,
                0,
                proof_stack,
                0,
            )? {
                InferredProjectionValueSolution::Unique(value) => value,
                InferredProjectionValueSolution::Ambiguous => {
                    return Ok(ProjectionBearingGoalNormalizationSolution::Ambiguous);
                }
                InferredProjectionValueSolution::NoSolution => {
                    return Ok(ProjectionBearingGoalNormalizationSolution::NoSolution);
                }
                InferredProjectionValueSolution::Cycle => {
                    return Ok(ProjectionBearingGoalNormalizationSolution::Cycle);
                }
                InferredProjectionValueSolution::Overflow => {
                    return Ok(ProjectionBearingGoalNormalizationSolution::Overflow);
                }
            };
            normalized.push_argument(argument)?;
        }
        Ok(ProjectionBearingGoalNormalizationSolution::Unique(
            normalized,
        ))
    }

    fn normalize_projection_bearing_goal(
        self,
        arena: &TraitGoalTermArena,
        goal: ProjectionBearingTraitGoal,
        state: &mut InferenceConstraintState,
    ) -> Result<ProjectionBearingGoalNormalizationSolution, TraitGoalError> {
        validate_projection_bearing_goal(goal, arena.term_count)?;
        let mut stack = [None; MAX_TRAIT_PROJECTION_DEPTH];
        let self_type =
            match self.normalize_goal_term_inner(arena, goal.self_type, state, &mut stack, 0)? {
                InferredProjectionValueSolution::Unique(value) => value,
                InferredProjectionValueSolution::Ambiguous => {
                    return Ok(ProjectionBearingGoalNormalizationSolution::Ambiguous);
                }
                InferredProjectionValueSolution::NoSolution => {
                    return Ok(ProjectionBearingGoalNormalizationSolution::NoSolution);
                }
                InferredProjectionValueSolution::Cycle => {
                    return Ok(ProjectionBearingGoalNormalizationSolution::Cycle);
                }
                InferredProjectionValueSolution::Overflow => {
                    return Ok(ProjectionBearingGoalNormalizationSolution::Overflow);
                }
            };
        let mut normalized = ImplementedTraitGoal::new(goal.trait_id, self_type);
        for argument in goal.arguments() {
            let mut stack = [None; MAX_TRAIT_PROJECTION_DEPTH];
            let argument = match self.normalize_goal_term_inner(
                arena,
                argument
                    .as_ref()
                    .copied()
                    .ok_or(TraitGoalError::InvalidGoal)?,
                state,
                &mut stack,
                0,
            )? {
                InferredProjectionValueSolution::Unique(value) => value,
                InferredProjectionValueSolution::Ambiguous => {
                    return Ok(ProjectionBearingGoalNormalizationSolution::Ambiguous);
                }
                InferredProjectionValueSolution::NoSolution => {
                    return Ok(ProjectionBearingGoalNormalizationSolution::NoSolution);
                }
                InferredProjectionValueSolution::Cycle => {
                    return Ok(ProjectionBearingGoalNormalizationSolution::Cycle);
                }
                InferredProjectionValueSolution::Overflow => {
                    return Ok(ProjectionBearingGoalNormalizationSolution::Overflow);
                }
            };
            normalized.push_argument(argument)?;
        }
        Ok(ProjectionBearingGoalNormalizationSolution::Unique(
            normalized,
        ))
    }
}

fn instantiate_generic_associated_type(
    value: BoundTraitGoalType,
    answer: GenericTraitImplementationAnswer,
) -> Result<TraitTypeId, TraitGoalError> {
    match value {
        BoundTraitGoalType::Concrete(value) => Ok(value),
        BoundTraitGoalType::Parameter(parameter) => answer
            .arguments()
            .get(parameter.get() as usize)
            .and_then(Option::as_ref)
            .copied()
            .ok_or(TraitGoalError::UnboundGenericParameter)
            .and_then(concrete_goal_type),
    }
}

fn instantiate_generic_associated_type_rigid(
    value: BoundTraitGoalType,
    answer: GenericTraitImplementationAnswer,
) -> Result<TraitGoalType, TraitGoalError> {
    match value {
        BoundTraitGoalType::Concrete(value) => Ok(TraitGoalType::Concrete(value)),
        BoundTraitGoalType::Parameter(parameter) => answer
            .arguments()
            .get(parameter.get() as usize)
            .and_then(Option::as_ref)
            .copied()
            .ok_or(TraitGoalError::UnboundGenericParameter)
            .and_then(rigid_goal_type),
    }
}

fn instantiate_generic_projection_goal(
    goal: BoundImplementedTraitGoal,
    answer: GenericTraitImplementationAnswer,
) -> Result<ImplementedTraitGoal, TraitGoalError> {
    let mut arguments =
        [TraitGoalType::Concrete(TraitTypeId::new(0)); MAX_TRAIT_GENERIC_PARAMETERS];
    for (index, argument) in answer.arguments().iter().enumerate() {
        arguments[index] = argument
            .as_ref()
            .copied()
            .ok_or(TraitGoalError::UnboundGenericParameter)?;
    }
    instantiate_bound_goal(goal, &arguments[..answer.argument_count])
}

pub fn normalize_concrete_trait_projection(
    exact_implementations: &TraitImplementationDatabase,
    generic_implementations: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    exact_values: &TraitAssociatedTypeDatabase,
    generic_values: &GenericTraitAssociatedTypeDatabase,
    goal: ImplementedTraitGoal,
    associated_type_id: TraitAssociatedTypeId,
) -> Result<TraitProjectionSolution, TraitGoalError> {
    let environment = TraitProjectionEnvironment {
        assumptions: None,
        exact_implementations,
        generic_implementations,
        clauses,
        exact_values,
        generic_values,
    };
    let mut stack = [None; MAX_TRAIT_PROJECTION_DEPTH];
    environment.normalize_inner(
        ConcreteTraitProjectionGoal {
            goal,
            associated_type_id,
        },
        &mut stack,
        0,
    )
}

pub fn normalize_inferred_trait_goal_term(
    exact_implementations: &TraitImplementationDatabase,
    generic_implementations: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    exact_values: &TraitAssociatedTypeDatabase,
    generic_values: &GenericTraitAssociatedTypeDatabase,
    arena: &TraitGoalTermArena,
    term_id: TraitGoalTermId,
) -> Result<TraitGoalTermNormalizationSolution, TraitGoalError> {
    let mut state = InferenceConstraintState::from_term_arena(arena)?;
    let environment = TraitProjectionEnvironment {
        assumptions: None,
        exact_implementations,
        generic_implementations,
        clauses,
        exact_values,
        generic_values,
    };
    let mut stack = [None; MAX_TRAIT_PROJECTION_DEPTH];
    match environment.normalize_goal_term_inner(arena, term_id, &mut state, &mut stack, 0)? {
        InferredProjectionValueSolution::Unique(value) => Ok(
            TraitGoalTermNormalizationSolution::Unique(TraitGoalTermNormalizationAnswer {
                value: state.apply_type(value)?,
                substitution: state.substitution()?,
            }),
        ),
        InferredProjectionValueSolution::Ambiguous => {
            Ok(TraitGoalTermNormalizationSolution::Ambiguous)
        }
        InferredProjectionValueSolution::NoSolution => {
            Ok(TraitGoalTermNormalizationSolution::NoSolution)
        }
        InferredProjectionValueSolution::Cycle => Ok(TraitGoalTermNormalizationSolution::Cycle),
        InferredProjectionValueSolution::Overflow => {
            Ok(TraitGoalTermNormalizationSolution::Overflow)
        }
    }
}

pub fn solve_projection_bearing_trait_goal(
    exact_implementations: &TraitImplementationDatabase,
    generic_implementations: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    exact_values: &TraitAssociatedTypeDatabase,
    generic_values: &GenericTraitAssociatedTypeDatabase,
    arena: &TraitGoalTermArena,
    goal: ProjectionBearingTraitGoal,
) -> Result<InferredTraitGoalSolution, TraitGoalError> {
    let mut state = InferenceConstraintState::from_term_arena(arena)?;
    let environment = TraitProjectionEnvironment {
        assumptions: None,
        exact_implementations,
        generic_implementations,
        clauses,
        exact_values,
        generic_values,
    };
    let goal = match environment.normalize_projection_bearing_goal(arena, goal, &mut state)? {
        ProjectionBearingGoalNormalizationSolution::Unique(goal) => goal,
        ProjectionBearingGoalNormalizationSolution::Ambiguous => {
            return Ok(InferredTraitGoalSolution::Ambiguous);
        }
        ProjectionBearingGoalNormalizationSolution::NoSolution => {
            return Ok(InferredTraitGoalSolution::NoSolution);
        }
        ProjectionBearingGoalNormalizationSolution::Cycle => {
            return Ok(InferredTraitGoalSolution::Cycle);
        }
        ProjectionBearingGoalNormalizationSolution::Overflow => {
            return Ok(InferredTraitGoalSolution::Overflow);
        }
    };
    let mut stack = [None; MAX_TRAIT_PROOF_DEPTH];
    match solve_inferred_trait_goal_inner(
        exact_implementations,
        generic_implementations,
        clauses,
        None,
        None,
        Some(environment),
        None,
        0,
        goal,
        &mut state,
        &mut stack,
        0,
    )? {
        TraitProofSolution::Proven => {
            Ok(InferredTraitGoalSolution::Unique(InferredTraitGoalAnswer {
                substitution: state.substitution()?,
            }))
        }
        TraitProofSolution::Ambiguous => Ok(InferredTraitGoalSolution::Ambiguous),
        TraitProofSolution::NoSolution => Ok(InferredTraitGoalSolution::NoSolution),
        TraitProofSolution::Cycle => Ok(InferredTraitGoalSolution::Cycle),
        TraitProofSolution::Overflow => Ok(InferredTraitGoalSolution::Overflow),
    }
}

pub fn solve_exists_projection_bearing_trait_goal(
    exact_implementations: &TraitImplementationDatabase,
    generic_implementations: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    exact_values: &TraitAssociatedTypeDatabase,
    generic_values: &GenericTraitAssociatedTypeDatabase,
    universe: TraitUniverseIndex,
    goal: ExistsProjectionBearingTraitGoal,
) -> Result<InferredTraitGoalSolution, TraitGoalError> {
    let instantiated = goal.instantiate_in_universe(universe)?;
    solve_projection_bearing_trait_goal(
        exact_implementations,
        generic_implementations,
        clauses,
        exact_values,
        generic_values,
        &instantiated.arena,
        instantiated.goal,
    )
}

pub fn solve_for_all_projection_bearing_trait_goal(
    exact_implementations: &TraitImplementationDatabase,
    generic_implementations: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    exact_values: &TraitAssociatedTypeDatabase,
    generic_values: &GenericTraitAssociatedTypeDatabase,
    parent_universe: TraitUniverseIndex,
    goal: ForAllProjectionBearingTraitGoal,
) -> Result<TraitProofSolution, TraitGoalError> {
    let universe = parent_universe.next()?;
    let instantiated = goal.instantiate_in_universe(universe)?;
    let environment = TraitProjectionEnvironment {
        assumptions: None,
        exact_implementations,
        generic_implementations,
        clauses,
        exact_values,
        generic_values,
    };
    let mut stack = [None; MAX_TRAIT_PROOF_DEPTH];
    let goal = match environment.normalize_rigid_projection_bearing_goal(
        &instantiated.arena,
        instantiated.goal,
        &mut stack,
    )? {
        ProjectionBearingGoalNormalizationSolution::Unique(goal) => goal,
        ProjectionBearingGoalNormalizationSolution::Ambiguous => {
            return Ok(TraitProofSolution::Ambiguous);
        }
        ProjectionBearingGoalNormalizationSolution::NoSolution => {
            return Ok(TraitProofSolution::NoSolution);
        }
        ProjectionBearingGoalNormalizationSolution::Cycle => {
            return Ok(TraitProofSolution::Cycle);
        }
        ProjectionBearingGoalNormalizationSolution::Overflow => {
            return Ok(TraitProofSolution::Overflow);
        }
    };
    solve_rigid_trait_goal_with_generics_inner(
        exact_implementations,
        generic_implementations,
        clauses,
        Some(environment),
        None,
        goal,
        &mut stack,
        0,
    )
}

pub fn solve_for_all_trait_projection_equality(
    exact_implementations: &TraitImplementationDatabase,
    generic_implementations: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    exact_values: &TraitAssociatedTypeDatabase,
    generic_values: &GenericTraitAssociatedTypeDatabase,
    parent_universe: TraitUniverseIndex,
    query: ForAllTraitProjectionEquality,
) -> Result<TraitProofSolution, TraitGoalError> {
    let universe = parent_universe.next()?;
    let query = query.instantiate_in_universe(universe)?;
    validate_rigid_goal(query.goal)?;
    rigid_goal_type(query.expected)?;
    let environment = TraitProjectionEnvironment {
        assumptions: None,
        exact_implementations,
        generic_implementations,
        clauses,
        exact_values,
        generic_values,
    };
    let mut projection_stack = [None; MAX_TRAIT_PROJECTION_DEPTH];
    let mut proof_stack = [None; MAX_TRAIT_PROOF_DEPTH];
    match environment.normalize_rigid_inner(
        ConcreteTraitProjectionGoal {
            goal: query.goal,
            associated_type_id: query.associated_type_id,
        },
        &mut projection_stack,
        0,
        &mut proof_stack,
        0,
    )? {
        InferredProjectionValueSolution::Unique(actual) if actual == query.expected => {
            Ok(TraitProofSolution::Proven)
        }
        InferredProjectionValueSolution::Unique(_)
        | InferredProjectionValueSolution::NoSolution => Ok(TraitProofSolution::NoSolution),
        InferredProjectionValueSolution::Ambiguous => Ok(TraitProofSolution::Ambiguous),
        InferredProjectionValueSolution::Cycle => Ok(TraitProofSolution::Cycle),
        InferredProjectionValueSolution::Overflow => Ok(TraitProofSolution::Overflow),
    }
}

pub fn solve_exists_trait_projection_equality(
    exact_implementations: &TraitImplementationDatabase,
    generic_implementations: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    exact_values: &TraitAssociatedTypeDatabase,
    generic_values: &GenericTraitAssociatedTypeDatabase,
    universe: TraitUniverseIndex,
    query: ExistsTraitProjectionEquality,
) -> Result<InferredTraitProjectionSolution, TraitGoalError> {
    let variable_count = query.parameter_count();
    let query = query.instantiate_in_universe(universe)?;
    let mut state = InferenceConstraintState::from_universe(universe, variable_count)?;
    let environment = TraitProjectionEnvironment {
        assumptions: None,
        exact_implementations,
        generic_implementations,
        clauses,
        exact_values,
        generic_values,
    };
    let mut stack = [None; MAX_TRAIT_PROJECTION_DEPTH];
    match environment.normalize_inferred_inner(
        ConcreteTraitProjectionGoal {
            goal: query.goal,
            associated_type_id: query.associated_type_id,
        },
        &mut state,
        &mut stack,
        0,
        0,
    )? {
        InferredProjectionValueSolution::Unique(value) => {
            if !state.unify_types(value, query.expected)? {
                return Ok(InferredTraitProjectionSolution::NoSolution);
            }
            Ok(InferredTraitProjectionSolution::Unique(
                InferredTraitProjectionAnswer {
                    substitution: state.substitution()?,
                },
            ))
        }
        InferredProjectionValueSolution::Ambiguous => {
            Ok(InferredTraitProjectionSolution::Ambiguous)
        }
        InferredProjectionValueSolution::NoSolution => {
            Ok(InferredTraitProjectionSolution::NoSolution)
        }
        InferredProjectionValueSolution::Cycle => Ok(InferredTraitProjectionSolution::Cycle),
        InferredProjectionValueSolution::Overflow => Ok(InferredTraitProjectionSolution::Overflow),
    }
}

fn solve_inferred_trait_predicate_with_stack(
    environment: Option<TraitProjectionEnvironment<'_>>,
    coinductive_traits: Option<&CoinductiveTraitDatabase>,
    premise_depth: usize,
    exact: &TraitImplementationDatabase,
    generic: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    projection_clauses: Option<&ProjectionBearingTraitClauseDatabase>,
    projection_implementations: Option<&ProjectionBearingGenericTraitImplementationDatabase>,
    predicate: InferredTraitPredicate,
    state: &mut InferenceConstraintState,
    proof_stack: &mut [Option<ImplementedTraitGoal>; MAX_TRAIT_PROOF_DEPTH],
    proof_depth: usize,
) -> Result<TraitProofSolution, TraitGoalError> {
    match predicate {
        InferredTraitPredicate::Implemented(goal) => solve_inferred_trait_goal_inner(
            exact,
            generic,
            clauses,
            projection_clauses,
            projection_implementations,
            environment,
            coinductive_traits,
            premise_depth,
            goal,
            state,
            proof_stack,
            proof_depth,
        ),
        InferredTraitPredicate::ProjectionEquality(projection) => {
            let Some(environment) = environment else {
                return Ok(TraitProofSolution::NoSolution);
            };
            let mut stack = [None; MAX_TRAIT_PROJECTION_DEPTH];
            match environment.normalize_inferred_inner(
                ConcreteTraitProjectionGoal {
                    goal: projection.goal,
                    associated_type_id: projection.associated_type_id,
                },
                state,
                &mut stack,
                0,
                premise_depth,
            )? {
                InferredProjectionValueSolution::Unique(value) => {
                    if state.unify_types(value, projection.expected)? {
                        Ok(TraitProofSolution::Proven)
                    } else {
                        Ok(TraitProofSolution::NoSolution)
                    }
                }
                InferredProjectionValueSolution::Ambiguous => Ok(TraitProofSolution::Ambiguous),
                InferredProjectionValueSolution::NoSolution => Ok(TraitProofSolution::NoSolution),
                InferredProjectionValueSolution::Cycle => Ok(TraitProofSolution::Cycle),
                InferredProjectionValueSolution::Overflow => Ok(TraitProofSolution::Overflow),
            }
        }
    }
}

pub fn solve_exists_trait_predicate_conjunction(
    exact_implementations: &TraitImplementationDatabase,
    generic_implementations: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    exact_values: &TraitAssociatedTypeDatabase,
    generic_values: &GenericTraitAssociatedTypeDatabase,
    universe: TraitUniverseIndex,
    query: ExistsTraitPredicateConjunction,
) -> Result<InferredTraitGoalSolution, TraitGoalError> {
    let mut state = InferenceConstraintState::from_universe(universe, query.parameter_count())?;
    let environment = TraitProjectionEnvironment {
        assumptions: None,
        exact_implementations,
        generic_implementations,
        clauses,
        exact_values,
        generic_values,
    };
    let mut pending = [None; MAX_TRAIT_PREDICATES];
    let mut pending_count = 0usize;
    for predicate in query.predicates() {
        pending[pending_count] = Some(
            query.instantiate_predicate(
                predicate
                    .as_ref()
                    .copied()
                    .ok_or(TraitGoalError::InvalidGoal)?,
                universe,
            )?,
        );
        pending_count += 1;
    }

    while pending_count != 0 {
        let mut next = [None; MAX_TRAIT_PREDICATES];
        let mut next_count = 0usize;
        let mut proven_count = 0usize;
        for predicate in pending[..pending_count].iter().copied() {
            let predicate = predicate.ok_or(TraitGoalError::InvalidGoal)?;
            let saved = state;
            let mut proof_stack = [None; MAX_TRAIT_PROOF_DEPTH];
            match solve_inferred_trait_predicate_with_stack(
                Some(environment),
                None,
                0,
                exact_implementations,
                generic_implementations,
                clauses,
                None,
                None,
                predicate,
                &mut state,
                &mut proof_stack,
                0,
            )? {
                TraitProofSolution::Proven => proven_count += 1,
                TraitProofSolution::Ambiguous => {
                    state = saved;
                    next[next_count] = Some(predicate);
                    next_count += 1;
                }
                TraitProofSolution::NoSolution => {
                    return Ok(InferredTraitGoalSolution::NoSolution);
                }
                TraitProofSolution::Cycle => return Ok(InferredTraitGoalSolution::Cycle),
                TraitProofSolution::Overflow => return Ok(InferredTraitGoalSolution::Overflow),
            }
        }
        if proven_count == 0 {
            return Ok(InferredTraitGoalSolution::Ambiguous);
        }
        pending = next;
        pending_count = next_count;
    }

    Ok(InferredTraitGoalSolution::Unique(InferredTraitGoalAnswer {
        substitution: state.substitution()?,
    }))
}

fn solve_rigid_trait_predicate(
    exact_implementations: &TraitImplementationDatabase,
    generic_implementations: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    environment: TraitProjectionEnvironment<'_>,
    coinductive_traits: Option<&CoinductiveTraitDatabase>,
    predicate: InferredTraitPredicate,
) -> Result<TraitProofSolution, TraitGoalError> {
    let mut proof_stack = [None; MAX_TRAIT_PROOF_DEPTH];
    match predicate {
        InferredTraitPredicate::Implemented(goal) => solve_rigid_trait_goal_with_generics_inner(
            exact_implementations,
            generic_implementations,
            clauses,
            Some(environment),
            coinductive_traits,
            goal,
            &mut proof_stack,
            0,
        ),
        InferredTraitPredicate::ProjectionEquality(projection) => {
            validate_rigid_goal(projection.goal)?;
            rigid_goal_type(projection.expected)?;
            let mut projection_stack = [None; MAX_TRAIT_PROJECTION_DEPTH];
            match environment.normalize_rigid_inner(
                ConcreteTraitProjectionGoal {
                    goal: projection.goal,
                    associated_type_id: projection.associated_type_id,
                },
                &mut projection_stack,
                0,
                &mut proof_stack,
                0,
            )? {
                InferredProjectionValueSolution::Unique(actual)
                    if actual == projection.expected =>
                {
                    Ok(TraitProofSolution::Proven)
                }
                InferredProjectionValueSolution::Unique(_)
                | InferredProjectionValueSolution::NoSolution => Ok(TraitProofSolution::NoSolution),
                InferredProjectionValueSolution::Ambiguous => Ok(TraitProofSolution::Ambiguous),
                InferredProjectionValueSolution::Cycle => Ok(TraitProofSolution::Cycle),
                InferredProjectionValueSolution::Overflow => Ok(TraitProofSolution::Overflow),
            }
        }
    }
}

pub fn solve_for_all_trait_predicate_conjunction(
    exact_implementations: &TraitImplementationDatabase,
    generic_implementations: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    exact_values: &TraitAssociatedTypeDatabase,
    generic_values: &GenericTraitAssociatedTypeDatabase,
    parent_universe: TraitUniverseIndex,
    query: ForAllTraitPredicateConjunction,
) -> Result<TraitProofSolution, TraitGoalError> {
    let universe = parent_universe.next()?;
    let environment = TraitProjectionEnvironment {
        assumptions: None,
        exact_implementations,
        generic_implementations,
        clauses,
        exact_values,
        generic_values,
    };
    for predicate in query.predicates() {
        let predicate = query.instantiate_predicate(
            predicate
                .as_ref()
                .copied()
                .ok_or(TraitGoalError::InvalidGoal)?,
            universe,
        )?;
        let result = solve_rigid_trait_predicate(
            exact_implementations,
            generic_implementations,
            clauses,
            environment,
            None,
            predicate,
        )?;
        if result != TraitProofSolution::Proven {
            return Ok(result);
        }
    }
    Ok(TraitProofSolution::Proven)
}

pub fn solve_nested_for_all_trait_predicate_conjunction(
    exact_implementations: &TraitImplementationDatabase,
    generic_implementations: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    exact_values: &TraitAssociatedTypeDatabase,
    generic_values: &GenericTraitAssociatedTypeDatabase,
    parent_universe: TraitUniverseIndex,
    query: NestedForAllTraitPredicateConjunction,
) -> Result<TraitProofSolution, TraitGoalError> {
    solve_nested_for_all_trait_predicate_conjunction_inner(
        exact_implementations,
        generic_implementations,
        clauses,
        exact_values,
        generic_values,
        None,
        parent_universe,
        query,
    )
}

pub fn solve_nested_for_all_trait_predicate_conjunction_with_coinduction(
    exact_implementations: &TraitImplementationDatabase,
    generic_implementations: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    exact_values: &TraitAssociatedTypeDatabase,
    generic_values: &GenericTraitAssociatedTypeDatabase,
    coinductive_traits: &CoinductiveTraitDatabase,
    parent_universe: TraitUniverseIndex,
    query: NestedForAllTraitPredicateConjunction,
) -> Result<TraitProofSolution, TraitGoalError> {
    solve_nested_for_all_trait_predicate_conjunction_inner(
        exact_implementations,
        generic_implementations,
        clauses,
        exact_values,
        generic_values,
        Some(coinductive_traits),
        parent_universe,
        query,
    )
}

fn solve_nested_for_all_trait_predicate_conjunction_inner(
    exact_implementations: &TraitImplementationDatabase,
    generic_implementations: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    exact_values: &TraitAssociatedTypeDatabase,
    generic_values: &GenericTraitAssociatedTypeDatabase,
    coinductive_traits: Option<&CoinductiveTraitDatabase>,
    parent_universe: TraitUniverseIndex,
    query: NestedForAllTraitPredicateConjunction,
) -> Result<TraitProofSolution, TraitGoalError> {
    let (arguments, argument_count) = query.instantiate_arguments(parent_universe)?;
    let environment = TraitProjectionEnvironment {
        assumptions: None,
        exact_implementations,
        generic_implementations,
        clauses,
        exact_values,
        generic_values,
    };
    for predicate in query.predicates() {
        let predicate = query.instantiate_predicate(
            predicate
                .as_ref()
                .copied()
                .ok_or(TraitGoalError::InvalidGoal)?,
            &arguments[..argument_count],
        )?;
        let result = solve_rigid_trait_predicate(
            exact_implementations,
            generic_implementations,
            clauses,
            environment,
            coinductive_traits,
            predicate,
        )?;
        if result != TraitProofSolution::Proven {
            return Ok(result);
        }
    }
    Ok(TraitProofSolution::Proven)
}

pub fn solve_for_all_trait_predicate_branch_forest_with_coinduction(
    exact_implementations: &TraitImplementationDatabase,
    generic_implementations: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    exact_values: &TraitAssociatedTypeDatabase,
    generic_values: &GenericTraitAssociatedTypeDatabase,
    coinductive_traits: &CoinductiveTraitDatabase,
    parent_universe: TraitUniverseIndex,
    forest: ForAllTraitPredicateBranchForest,
) -> Result<TraitProofSolution, TraitGoalError> {
    let mut branch_parent = parent_universe;
    for branch in forest.branches() {
        let branch = branch
            .as_ref()
            .copied()
            .ok_or(TraitGoalError::InvalidGoal)?;
        let result = solve_nested_for_all_trait_predicate_conjunction_with_coinduction(
            exact_implementations,
            generic_implementations,
            clauses,
            exact_values,
            generic_values,
            coinductive_traits,
            branch_parent,
            branch,
        )?;
        if result != TraitProofSolution::Proven {
            return Ok(result);
        }
        branch_parent = branch.advance_universe(branch_parent)?;
    }
    Ok(TraitProofSolution::Proven)
}

pub fn solve_for_all_trait_predicate_branch_forest(
    exact_implementations: &TraitImplementationDatabase,
    generic_implementations: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    exact_values: &TraitAssociatedTypeDatabase,
    generic_values: &GenericTraitAssociatedTypeDatabase,
    parent_universe: TraitUniverseIndex,
    forest: ForAllTraitPredicateBranchForest,
) -> Result<TraitProofSolution, TraitGoalError> {
    let mut branch_parent = parent_universe;
    for branch in forest.branches() {
        let branch = branch
            .as_ref()
            .copied()
            .ok_or(TraitGoalError::InvalidGoal)?;
        let result = solve_nested_for_all_trait_predicate_conjunction(
            exact_implementations,
            generic_implementations,
            clauses,
            exact_values,
            generic_values,
            branch_parent,
            branch,
        )?;
        if result != TraitProofSolution::Proven {
            return Ok(result);
        }
        branch_parent = branch.advance_universe(branch_parent)?;
    }
    Ok(TraitProofSolution::Proven)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraitImplementationHeader {
    pub id: TraitImplementationId,
    pub trait_id: TraitId,
    pub self_type: TraitTypeId,
    arguments: [Option<TraitTypeId>; MAX_TRAIT_GOAL_ARGUMENTS],
    argument_count: usize,
}

impl TraitImplementationHeader {
    pub const fn new(id: TraitImplementationId, trait_id: TraitId, self_type: TraitTypeId) -> Self {
        Self {
            id,
            trait_id,
            self_type,
            arguments: [None; MAX_TRAIT_GOAL_ARGUMENTS],
            argument_count: 0,
        }
    }

    pub fn push_argument(&mut self, argument: TraitTypeId) -> Result<(), TraitGoalError> {
        let slot = self
            .arguments
            .get_mut(self.argument_count)
            .ok_or(TraitGoalError::TooManyArguments)?;
        *slot = Some(argument);
        self.argument_count += 1;
        Ok(())
    }

    pub fn arguments(&self) -> &[Option<TraitTypeId>] {
        &self.arguments[..self.argument_count]
    }

    fn head_matches(self, other: Self) -> bool {
        self.trait_id == other.trait_id
            && self.self_type == other.self_type
            && self.arguments() == other.arguments()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraitGoalAnswer {
    pub implementation_id: TraitImplementationId,
    bindings: [Option<TraitTypeId>; MAX_CANONICAL_TRAIT_VARIABLES],
    binding_count: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraitInferenceBinding {
    pub variable: TraitInferenceVariableId,
    pub concrete_type: TraitTypeId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraitGoalSubstitution {
    bindings: [Option<TraitInferenceBinding>; MAX_CANONICAL_TRAIT_VARIABLES],
    binding_count: usize,
}

impl TraitGoalSubstitution {
    pub fn bindings(&self) -> &[Option<TraitInferenceBinding>] {
        &self.bindings[..self.binding_count]
    }

    pub fn binding(&self, variable: TraitInferenceVariableId) -> Option<TraitTypeId> {
        self.bindings()
            .iter()
            .flatten()
            .find(|binding| binding.variable == variable)
            .map(|binding| binding.concrete_type)
    }
}

impl TraitGoalAnswer {
    pub fn bindings(&self) -> &[Option<TraitTypeId>] {
        &self.bindings[..self.binding_count]
    }

    pub fn binding(&self, variable: u8) -> Option<TraitTypeId> {
        self.bindings().get(variable as usize).copied().flatten()
    }

    pub fn substitute(
        &self,
        canonicalized: CanonicalizedImplementedTraitGoal,
    ) -> Option<TraitGoalSubstitution> {
        if self.binding_count != canonicalized.variable_count {
            return None;
        }
        let mut bindings = [None; MAX_CANONICAL_TRAIT_VARIABLES];
        for (index, variable) in canonicalized.variables().iter().enumerate() {
            bindings[index] = Some(TraitInferenceBinding {
                variable: variable.as_ref().copied()?,
                concrete_type: self.bindings[index]?,
            });
        }
        Some(TraitGoalSubstitution {
            bindings,
            binding_count: self.binding_count,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TraitGoalSolution {
    Unique(TraitGoalAnswer),
    Ambiguous,
    NoSolution,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExistentialTraitGoalAnswer {
    pub implementation_id: TraitImplementationId,
    pub substitution: TraitGoalSubstitution,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExistentialTraitGoalSolution {
    Unique(ExistentialTraitGoalAnswer),
    Ambiguous,
    NoSolution,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraitImplementationDatabase {
    implementations: [Option<TraitImplementationHeader>; MAX_TRAIT_IMPLEMENTATIONS],
    implementation_count: usize,
    object_trait_masks: [u64; MAX_SOURCE_TRAIT_TYPES],
    parameterized_object_trait_ids: u64,
    unsized_source_types: u64,
    sized_associated_receivers: u64,
    parameterized_object_goals: [Option<ImplementedTraitGoal>; MAX_TRAIT_WHERE_CLAUSES],
    object_trait_requirements:
        [Option<(ImplementedTraitGoal, LoweredSourceTraitRequirement)>; MAX_TRAIT_WHERE_CLAUSES],
    object_associated_values:
        [Option<(ConcreteTraitProjectionGoal, TraitTypeId)>; MAX_TRAIT_ASSOCIATED_TYPE_VALUES],
}

impl TraitImplementationDatabase {
    pub const EMPTY: Self = Self {
        implementations: [None; MAX_TRAIT_IMPLEMENTATIONS],
        implementation_count: 0,
        object_trait_masks: [0; MAX_SOURCE_TRAIT_TYPES],
        parameterized_object_trait_ids: 0,
        unsized_source_types: 0,
        sized_associated_receivers: 0,
        parameterized_object_goals: [None; MAX_TRAIT_WHERE_CLAUSES],
        object_trait_requirements: [None; MAX_TRAIT_WHERE_CLAUSES],
        object_associated_values: [None; MAX_TRAIT_ASSOCIATED_TYPE_VALUES],
    };

    fn object_implements_trait(&self, receiver: TraitTypeId, trait_id: TraitId) -> bool {
        let Some(bit) = 1u64.checked_shl(trait_id.get()) else {
            return false;
        };
        self.object_trait_masks
            .get(receiver.get() as usize)
            .is_some_and(|mask| *mask & bit != 0)
    }

    fn has_object_trait(&self, goal: ImplementedTraitGoal) -> bool {
        if !goal.arguments().is_empty() {
            return self.parameterized_object_goals.contains(&Some(goal));
        }
        matches!(
            goal.self_type,
            TraitGoalType::Concrete(receiver)
                if self.object_implements_trait(receiver, goal.trait_id)
                    && self.parameterized_object_trait_ids & (1u64 << goal.trait_id.get()) == 0
        )
    }

    pub fn insert(
        &mut self,
        implementation: TraitImplementationHeader,
    ) -> Result<(), TraitGoalError> {
        if implementation.argument_count > implementation.arguments.len()
            || implementation.arguments[..implementation.argument_count]
                .iter()
                .any(Option::is_none)
            || implementation.arguments[implementation.argument_count..]
                .iter()
                .any(Option::is_some)
        {
            return Err(TraitGoalError::InvalidGoal);
        }
        for existing in self.implementations[..self.implementation_count]
            .iter()
            .flatten()
            .copied()
        {
            if existing.id == implementation.id {
                return Err(TraitGoalError::DuplicateImplementationId);
            }
            if existing.head_matches(implementation) {
                return Err(TraitGoalError::OverlappingImplementation);
            }
        }
        let slot = self
            .implementations
            .get_mut(self.implementation_count)
            .ok_or(TraitGoalError::TooManyImplementations)?;
        *slot = Some(implementation);
        self.implementation_count += 1;
        Ok(())
    }

    pub fn insert_coherent_with_generics(
        &mut self,
        generic: &GenericTraitImplementationDatabase,
        implementation: TraitImplementationHeader,
    ) -> Result<(), TraitGoalError> {
        if generic.implementations[..generic.implementation_count]
            .iter()
            .flatten()
            .copied()
            .any(|candidate| {
                generic_trait_implementation_overlaps_exact(
                    candidate.implementation,
                    implementation,
                )
            })
        {
            return Err(TraitGoalError::OverlappingExactAndGenericImplementation);
        }
        self.insert(implementation)
    }

    pub fn solve(&self, goal: CanonicalImplementedTraitGoal) -> TraitGoalSolution {
        let mut selected = None;
        for implementation in self.implementations[..self.implementation_count]
            .iter()
            .flatten()
            .copied()
        {
            let Some(bindings) = implementation_matches_goal(implementation, goal) else {
                continue;
            };
            if selected.is_some() {
                return TraitGoalSolution::Ambiguous;
            }
            selected = Some(TraitGoalAnswer {
                implementation_id: implementation.id,
                bindings,
                binding_count: goal.variable_count,
            });
        }
        selected.map_or(TraitGoalSolution::NoSolution, TraitGoalSolution::Unique)
    }

    fn contains_id(&self, id: TraitImplementationId) -> bool {
        self.implementations[..self.implementation_count]
            .iter()
            .flatten()
            .any(|implementation| implementation.id == id)
    }
}

pub fn solve_exists_trait_goal_exact(
    implementations: &TraitImplementationDatabase,
    universe: TraitUniverseIndex,
    goal: ExistsImplementedTraitGoal,
) -> Result<ExistentialTraitGoalSolution, TraitGoalError> {
    let instantiated = goal.instantiate_in_universe(universe)?;
    let canonicalized = canonicalize_implemented_trait_goal_with_variables(instantiated)?;
    match implementations.solve(canonicalized.goal) {
        TraitGoalSolution::Unique(answer) => Ok(ExistentialTraitGoalSolution::Unique(
            ExistentialTraitGoalAnswer {
                implementation_id: answer.implementation_id,
                substitution: answer
                    .substitute(canonicalized)
                    .ok_or(TraitGoalError::InvalidGoal)?,
            },
        )),
        TraitGoalSolution::Ambiguous => Ok(ExistentialTraitGoalSolution::Ambiguous),
        TraitGoalSolution::NoSolution => Ok(ExistentialTraitGoalSolution::NoSolution),
    }
}

pub fn solve_exists_trait_goal_generic(
    implementations: &GenericTraitImplementationDatabase,
    universe: TraitUniverseIndex,
    goal: ExistsImplementedTraitGoal,
) -> Result<GenericExistentialTraitGoalSolution, TraitGoalError> {
    implementations.select_existential(goal.instantiate_in_universe(universe)?)
}

pub fn solve_exists_trait_goal_with_generics(
    exact: &TraitImplementationDatabase,
    generic: &GenericTraitImplementationDatabase,
    universe: TraitUniverseIndex,
    goal: ExistsImplementedTraitGoal,
) -> Result<InferredTraitGoalSolution, TraitGoalError> {
    solve_exists_trait_goal_with_environment(
        exact,
        generic,
        &TraitWhereClauseDatabase::EMPTY,
        universe,
        goal,
    )
}

pub fn solve_exists_trait_goal_with_environment(
    exact: &TraitImplementationDatabase,
    generic: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    universe: TraitUniverseIndex,
    goal: ExistsImplementedTraitGoal,
) -> Result<InferredTraitGoalSolution, TraitGoalError> {
    let goal = goal.instantiate_in_universe(universe)?;
    let canonicalized = canonicalize_implemented_trait_goal_with_variables(goal)?;
    let mut state = InferenceConstraintState::new(canonicalized)?;
    let mut stack = [None; MAX_TRAIT_PROOF_DEPTH];
    match solve_inferred_trait_goal_inner(
        exact, generic, clauses, None, None, None, None, 0, goal, &mut state, &mut stack, 0,
    )? {
        TraitProofSolution::Proven => {
            Ok(InferredTraitGoalSolution::Unique(InferredTraitGoalAnswer {
                substitution: state.substitution()?,
            }))
        }
        TraitProofSolution::Ambiguous => Ok(InferredTraitGoalSolution::Ambiguous),
        TraitProofSolution::NoSolution => Ok(InferredTraitGoalSolution::NoSolution),
        TraitProofSolution::Cycle => Ok(InferredTraitGoalSolution::Cycle),
        TraitProofSolution::Overflow => Ok(InferredTraitGoalSolution::Overflow),
    }
}

pub fn solve_exists_trait_goal_with_projection_environment(
    exact: &TraitImplementationDatabase,
    generic: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    exact_values: &TraitAssociatedTypeDatabase,
    generic_values: &GenericTraitAssociatedTypeDatabase,
    universe: TraitUniverseIndex,
    goal: ExistsImplementedTraitGoal,
) -> Result<InferredTraitGoalSolution, TraitGoalError> {
    let goal = goal.instantiate_in_universe(universe)?;
    let canonicalized = canonicalize_implemented_trait_goal_with_variables(goal)?;
    let mut state = InferenceConstraintState::new(canonicalized)?;
    let mut stack = [None; MAX_TRAIT_PROOF_DEPTH];
    let environment = TraitProjectionEnvironment {
        assumptions: None,
        exact_implementations: exact,
        generic_implementations: generic,
        clauses,
        exact_values,
        generic_values,
    };
    match solve_inferred_trait_goal_inner(
        exact,
        generic,
        clauses,
        None,
        None,
        Some(environment),
        None,
        0,
        goal,
        &mut state,
        &mut stack,
        0,
    )? {
        TraitProofSolution::Proven => {
            Ok(InferredTraitGoalSolution::Unique(InferredTraitGoalAnswer {
                substitution: state.substitution()?,
            }))
        }
        TraitProofSolution::Ambiguous => Ok(InferredTraitGoalSolution::Ambiguous),
        TraitProofSolution::NoSolution => Ok(InferredTraitGoalSolution::NoSolution),
        TraitProofSolution::Cycle => Ok(InferredTraitGoalSolution::Cycle),
        TraitProofSolution::Overflow => Ok(InferredTraitGoalSolution::Overflow),
    }
}

pub fn solve_exists_trait_goal_with_coinduction(
    exact: &TraitImplementationDatabase,
    generic: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    coinductive_traits: &CoinductiveTraitDatabase,
    universe: TraitUniverseIndex,
    goal: ExistsImplementedTraitGoal,
) -> Result<InferredTraitGoalSolution, TraitGoalError> {
    let goal = goal.instantiate_in_universe(universe)?;
    let canonicalized = canonicalize_implemented_trait_goal_with_variables(goal)?;
    let mut state = InferenceConstraintState::new(canonicalized)?;
    let mut stack = [None; MAX_TRAIT_PROOF_DEPTH];
    match solve_inferred_trait_goal_inner(
        exact,
        generic,
        clauses,
        None,
        None,
        None,
        Some(coinductive_traits),
        0,
        goal,
        &mut state,
        &mut stack,
        0,
    )? {
        TraitProofSolution::Proven => {
            Ok(InferredTraitGoalSolution::Unique(InferredTraitGoalAnswer {
                substitution: state.substitution()?,
            }))
        }
        TraitProofSolution::Ambiguous => Ok(InferredTraitGoalSolution::Ambiguous),
        TraitProofSolution::NoSolution => Ok(InferredTraitGoalSolution::NoSolution),
        TraitProofSolution::Cycle => Ok(InferredTraitGoalSolution::Cycle),
        TraitProofSolution::Overflow => Ok(InferredTraitGoalSolution::Overflow),
    }
}

pub fn solve_exists_trait_goal_with_coinductive_projection_environment(
    exact: &TraitImplementationDatabase,
    generic: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    exact_values: &TraitAssociatedTypeDatabase,
    generic_values: &GenericTraitAssociatedTypeDatabase,
    coinductive_traits: &CoinductiveTraitDatabase,
    universe: TraitUniverseIndex,
    goal: ExistsImplementedTraitGoal,
) -> Result<InferredTraitGoalSolution, TraitGoalError> {
    let goal = goal.instantiate_in_universe(universe)?;
    let canonicalized = canonicalize_implemented_trait_goal_with_variables(goal)?;
    let mut state = InferenceConstraintState::new(canonicalized)?;
    let mut stack = [None; MAX_TRAIT_PROOF_DEPTH];
    let environment = TraitProjectionEnvironment {
        assumptions: None,
        exact_implementations: exact,
        generic_implementations: generic,
        clauses,
        exact_values,
        generic_values,
    };
    match solve_inferred_trait_goal_inner(
        exact,
        generic,
        clauses,
        None,
        None,
        Some(environment),
        Some(coinductive_traits),
        0,
        goal,
        &mut state,
        &mut stack,
        0,
    )? {
        TraitProofSolution::Proven => {
            Ok(InferredTraitGoalSolution::Unique(InferredTraitGoalAnswer {
                substitution: state.substitution()?,
            }))
        }
        TraitProofSolution::Ambiguous => Ok(InferredTraitGoalSolution::Ambiguous),
        TraitProofSolution::NoSolution => Ok(InferredTraitGoalSolution::NoSolution),
        TraitProofSolution::Cycle => Ok(InferredTraitGoalSolution::Cycle),
        TraitProofSolution::Overflow => Ok(InferredTraitGoalSolution::Overflow),
    }
}

pub fn solve_concrete_trait_goal_with_projection_environment(
    exact: &TraitImplementationDatabase,
    generic: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    exact_values: &TraitAssociatedTypeDatabase,
    generic_values: &GenericTraitAssociatedTypeDatabase,
    goal: ImplementedTraitGoal,
) -> Result<TraitProofSolution, TraitGoalError> {
    validate_concrete_goal(goal)?;
    let canonicalized = canonicalize_implemented_trait_goal_with_variables(goal)?;
    let mut state = InferenceConstraintState::new(canonicalized)?;
    let mut stack = [None; MAX_TRAIT_PROOF_DEPTH];
    let environment = TraitProjectionEnvironment {
        assumptions: None,
        exact_implementations: exact,
        generic_implementations: generic,
        clauses,
        exact_values,
        generic_values,
    };
    solve_inferred_trait_goal_inner(
        exact,
        generic,
        clauses,
        None,
        None,
        Some(environment),
        None,
        0,
        goal,
        &mut state,
        &mut stack,
        0,
    )
}

pub fn solve_exists_trait_goal_with_projection_clauses(
    exact: &TraitImplementationDatabase,
    generic: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    projection_clauses: &ProjectionBearingTraitClauseDatabase,
    exact_values: &TraitAssociatedTypeDatabase,
    generic_values: &GenericTraitAssociatedTypeDatabase,
    universe: TraitUniverseIndex,
    goal: ExistsImplementedTraitGoal,
) -> Result<InferredTraitGoalSolution, TraitGoalError> {
    let goal = goal.instantiate_in_universe(universe)?;
    let canonicalized = canonicalize_implemented_trait_goal_with_variables(goal)?;
    let mut state = InferenceConstraintState::new(canonicalized)?;
    let mut stack = [None; MAX_TRAIT_PROOF_DEPTH];
    let environment = TraitProjectionEnvironment {
        assumptions: None,
        exact_implementations: exact,
        generic_implementations: generic,
        clauses,
        exact_values,
        generic_values,
    };
    match solve_inferred_trait_goal_inner(
        exact,
        generic,
        clauses,
        Some(projection_clauses),
        None,
        Some(environment),
        None,
        0,
        goal,
        &mut state,
        &mut stack,
        0,
    )? {
        TraitProofSolution::Proven => {
            Ok(InferredTraitGoalSolution::Unique(InferredTraitGoalAnswer {
                substitution: state.substitution()?,
            }))
        }
        TraitProofSolution::Ambiguous => Ok(InferredTraitGoalSolution::Ambiguous),
        TraitProofSolution::NoSolution => Ok(InferredTraitGoalSolution::NoSolution),
        TraitProofSolution::Cycle => Ok(InferredTraitGoalSolution::Cycle),
        TraitProofSolution::Overflow => Ok(InferredTraitGoalSolution::Overflow),
    }
}

pub fn solve_exists_trait_goal_with_projection_implementations(
    exact: &TraitImplementationDatabase,
    generic: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    projection_clauses: &ProjectionBearingTraitClauseDatabase,
    projection_implementations: &ProjectionBearingGenericTraitImplementationDatabase,
    exact_values: &TraitAssociatedTypeDatabase,
    generic_values: &GenericTraitAssociatedTypeDatabase,
    universe: TraitUniverseIndex,
    goal: ExistsImplementedTraitGoal,
) -> Result<InferredTraitGoalSolution, TraitGoalError> {
    let goal = goal.instantiate_in_universe(universe)?;
    let canonicalized = canonicalize_implemented_trait_goal_with_variables(goal)?;
    let mut state = InferenceConstraintState::new(canonicalized)?;
    let mut stack = [None; MAX_TRAIT_PROOF_DEPTH];
    let environment = TraitProjectionEnvironment {
        assumptions: None,
        exact_implementations: exact,
        generic_implementations: generic,
        clauses,
        exact_values,
        generic_values,
    };
    match solve_inferred_trait_goal_inner(
        exact,
        generic,
        clauses,
        Some(projection_clauses),
        Some(projection_implementations),
        Some(environment),
        None,
        0,
        goal,
        &mut state,
        &mut stack,
        0,
    )? {
        TraitProofSolution::Proven => {
            Ok(InferredTraitGoalSolution::Unique(InferredTraitGoalAnswer {
                substitution: state.substitution()?,
            }))
        }
        TraitProofSolution::Ambiguous => Ok(InferredTraitGoalSolution::Ambiguous),
        TraitProofSolution::NoSolution => Ok(InferredTraitGoalSolution::NoSolution),
        TraitProofSolution::Cycle => Ok(InferredTraitGoalSolution::Cycle),
        TraitProofSolution::Overflow => Ok(InferredTraitGoalSolution::Overflow),
    }
}

fn solve_inferred_trait_goal_inner(
    exact: &TraitImplementationDatabase,
    generic: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    projection_clauses: Option<&ProjectionBearingTraitClauseDatabase>,
    projection_implementations: Option<&ProjectionBearingGenericTraitImplementationDatabase>,
    environment: Option<TraitProjectionEnvironment<'_>>,
    coinductive_traits: Option<&CoinductiveTraitDatabase>,
    premise_depth: usize,
    goal: ImplementedTraitGoal,
    state: &mut InferenceConstraintState,
    stack: &mut [Option<ImplementedTraitGoal>; MAX_TRAIT_PROOF_DEPTH],
    depth: usize,
) -> Result<TraitProofSolution, TraitGoalError> {
    let goal = state.apply_goal(goal)?;
    validate_existential_goal(goal)?;
    if exact.has_object_trait(goal) {
        let scope = environment
            .unwrap_or_else(|| TraitProjectionEnvironment::without_values(exact, generic, clauses));
        return scope.prove_object_trait(goal, coinductive_traits, stack, depth);
    }
    let canonicalized = canonicalize_implemented_trait_goal_with_variables(goal)?;
    let exact_solution = exact.solve(canonicalized.goal);
    let generic_solution = generic.select_existential(goal)?;
    match (exact_solution, generic_solution) {
        (TraitGoalSolution::Unique(answer), GenericExistentialTraitGoalSolution::NoSolution) => {
            let substitution = answer
                .substitute(canonicalized)
                .ok_or(TraitGoalError::InvalidGoal)?;
            state.merge_concrete(substitution)?;
            Ok(TraitProofSolution::Proven)
        }
        (TraitGoalSolution::NoSolution, GenericExistentialTraitGoalSolution::Unique(answer)) => {
            if answer.instantiated.has_projection_premises() && environment.is_none() {
                return Ok(TraitProofSolution::NoSolution);
            }
            state.merge_symbolic(answer.substitution)?;
            solve_inferred_premises(
                exact,
                generic,
                clauses,
                projection_clauses,
                projection_implementations,
                environment,
                coinductive_traits,
                premise_depth,
                goal,
                answer.instantiated,
                state,
                stack,
                depth,
            )
        }
        (TraitGoalSolution::NoSolution, GenericExistentialTraitGoalSolution::NoSolution) => {
            match clauses.elaborate_existential(goal)? {
                InferredTraitWhereClauseSolution::Unique(answer) => {
                    if answer.instantiated.has_projection_premises() && environment.is_none() {
                        return Ok(TraitProofSolution::NoSolution);
                    }
                    state.merge_symbolic(answer.substitution)?;
                    solve_inferred_premises(
                        exact,
                        generic,
                        clauses,
                        projection_clauses,
                        projection_implementations,
                        environment,
                        coinductive_traits,
                        premise_depth,
                        goal,
                        answer.instantiated,
                        state,
                        stack,
                        depth,
                    )
                }
                InferredTraitWhereClauseSolution::Ambiguous => Ok(TraitProofSolution::Ambiguous),
                InferredTraitWhereClauseSolution::NoSolution => {
                    let Some(environment) = environment else {
                        return Ok(TraitProofSolution::NoSolution);
                    };
                    if let Some(projection_implementations) = projection_implementations {
                        let (solution, _) = projection_implementations.solve_in_state(
                            environment,
                            projection_clauses,
                            goal,
                            state,
                            stack,
                            depth,
                        )?;
                        if solution != TraitProofSolution::NoSolution {
                            return Ok(solution);
                        }
                    }
                    let Some(projection_clauses) = projection_clauses else {
                        return Ok(TraitProofSolution::NoSolution);
                    };
                    projection_clauses
                        .solve_in_state(environment, goal, state, stack, depth)
                        .map(|(solution, _)| solution)
                }
            }
        }
        (TraitGoalSolution::Unique(_), _)
        | (TraitGoalSolution::Ambiguous, _)
        | (_, GenericExistentialTraitGoalSolution::Ambiguous) => Ok(TraitProofSolution::Ambiguous),
    }
}

fn solve_inferred_premises(
    exact: &TraitImplementationDatabase,
    generic: &GenericTraitImplementationDatabase,
    clauses: &TraitWhereClauseDatabase,
    projection_clauses: Option<&ProjectionBearingTraitClauseDatabase>,
    projection_implementations: Option<&ProjectionBearingGenericTraitImplementationDatabase>,
    environment: Option<TraitProjectionEnvironment<'_>>,
    coinductive_traits: Option<&CoinductiveTraitDatabase>,
    premise_depth: usize,
    goal: ImplementedTraitGoal,
    instantiated: InstantiatedTraitWhereClause,
    state: &mut InferenceConstraintState,
    stack: &mut [Option<ImplementedTraitGoal>; MAX_TRAIT_PROOF_DEPTH],
    depth: usize,
) -> Result<TraitProofSolution, TraitGoalError> {
    let goal = state.apply_goal(goal)?;
    if let Some(cycle_start) = find_inferred_cycle_start(state, stack, depth, goal)? {
        return classify_inferred_coinductive_cycle(
            coinductive_traits,
            state,
            stack,
            cycle_start,
            depth,
        );
    }
    if depth >= MAX_TRAIT_PROOF_DEPTH {
        return Ok(TraitProofSolution::Overflow);
    }
    stack[depth] = Some(goal);
    let mut pending = [None; MAX_TRAIT_PREDICATES];
    let mut pending_count = 0usize;
    for premise in instantiated.premises.predicates() {
        if pending_count >= MAX_TRAIT_PREDICATES {
            return Err(TraitGoalError::TooManyPredicates);
        }
        pending[pending_count] = Some(InferredTraitPredicate::Implemented(
            premise
                .as_ref()
                .copied()
                .ok_or(TraitGoalError::InvalidGoal)?,
        ));
        pending_count += 1;
    }
    for premise in instantiated.projection_premises.predicates() {
        if pending_count >= MAX_TRAIT_PREDICATES {
            return Err(TraitGoalError::TooManyPredicates);
        }
        pending[pending_count] = Some(InferredTraitPredicate::ProjectionEquality(
            premise
                .as_ref()
                .copied()
                .ok_or(TraitGoalError::InvalidGoal)?,
        ));
        pending_count += 1;
    }

    let result = 'solve: loop {
        if pending_count == 0 {
            break TraitProofSolution::Proven;
        }
        let mut next = [None; MAX_TRAIT_PREDICATES];
        let mut next_count = 0usize;
        let mut proven_count = 0usize;
        let mut deferred_cycle_count = 0usize;
        for predicate in pending[..pending_count].iter().copied() {
            let predicate = predicate.ok_or(TraitGoalError::InvalidGoal)?;
            let saved = *state;
            match solve_inferred_trait_predicate_with_stack(
                environment,
                coinductive_traits,
                premise_depth,
                exact,
                generic,
                clauses,
                projection_clauses,
                projection_implementations,
                predicate,
                state,
                stack,
                depth + 1,
            )? {
                TraitProofSolution::Proven => proven_count += 1,
                TraitProofSolution::Ambiguous => {
                    *state = saved;
                    next[next_count] = Some(predicate);
                    next_count += 1;
                }
                TraitProofSolution::Cycle
                    if coinductive_traits.is_some()
                        && match predicate {
                            InferredTraitPredicate::Implemented(goal) => {
                                validate_rigid_goal(state.apply_goal(goal)?).is_err()
                            }
                            InferredTraitPredicate::ProjectionEquality(_) => false,
                        } =>
                {
                    *state = saved;
                    next[next_count] = Some(predicate);
                    next_count += 1;
                    deferred_cycle_count += 1;
                }
                other => break 'solve other,
            }
        }
        if proven_count == 0 {
            break if deferred_cycle_count != 0 {
                TraitProofSolution::Cycle
            } else {
                TraitProofSolution::Ambiguous
            };
        }
        pending = next;
        pending_count = next_count;
    };
    stack[depth] = None;
    Ok(result)
}

fn find_inferred_cycle_start(
    state: &InferenceConstraintState,
    stack: &[Option<ImplementedTraitGoal>; MAX_TRAIT_PROOF_DEPTH],
    depth: usize,
    goal: ImplementedTraitGoal,
) -> Result<Option<usize>, TraitGoalError> {
    for (index, entry) in stack[..depth].iter().enumerate() {
        let entry = entry.as_ref().copied().ok_or(TraitGoalError::InvalidGoal)?;
        if state.apply_goal(entry)? == goal {
            return Ok(Some(index));
        }
    }
    Ok(None)
}

fn classify_inferred_coinductive_cycle(
    coinductive_traits: Option<&CoinductiveTraitDatabase>,
    state: &InferenceConstraintState,
    stack: &[Option<ImplementedTraitGoal>; MAX_TRAIT_PROOF_DEPTH],
    cycle_start: usize,
    depth: usize,
) -> Result<TraitProofSolution, TraitGoalError> {
    let Some(coinductive_traits) = coinductive_traits else {
        return Ok(TraitProofSolution::Cycle);
    };
    for entry in &stack[cycle_start..depth] {
        let goal = state.apply_goal(entry.as_ref().copied().ok_or(TraitGoalError::InvalidGoal)?)?;
        if validate_rigid_goal(goal).is_err() || !coinductive_traits.contains(goal.trait_id) {
            return Ok(TraitProofSolution::Cycle);
        }
    }
    Ok(TraitProofSolution::Proven)
}

#[derive(Clone, Copy)]
struct InferenceConstraintState {
    variables: [Option<TraitInferenceVariableId>; MAX_CANONICAL_TRAIT_VARIABLES],
    parents: [u8; MAX_CANONICAL_TRAIT_VARIABLES],
    concrete: [Option<TraitTypeId>; MAX_CANONICAL_TRAIT_VARIABLES],
    variable_count: usize,
}

impl InferenceConstraintState {
    fn new(goal: CanonicalizedImplementedTraitGoal) -> Result<Self, TraitGoalError> {
        let mut variables = [None; MAX_CANONICAL_TRAIT_VARIABLES];
        for (index, variable) in goal.variables().iter().enumerate() {
            variables[index] = Some(
                variable
                    .as_ref()
                    .copied()
                    .ok_or(TraitGoalError::InvalidGoal)?,
            );
        }
        Ok(Self {
            variables,
            parents: [0, 1, 2, 3, 4, 5, 6, 7],
            concrete: [None; MAX_CANONICAL_TRAIT_VARIABLES],
            variable_count: goal.variable_count,
        })
    }

    fn from_universe(
        universe: TraitUniverseIndex,
        variable_count: usize,
    ) -> Result<Self, TraitGoalError> {
        if variable_count > MAX_CANONICAL_TRAIT_VARIABLES {
            return Err(TraitGoalError::TooManyCanonicalVariables);
        }
        let mut variables = [None; MAX_CANONICAL_TRAIT_VARIABLES];
        for (index, variable) in variables[..variable_count].iter_mut().enumerate() {
            *variable = Some(TraitInferenceVariableId::in_universe(
                universe,
                index as u32,
            ));
        }
        Ok(Self {
            variables,
            parents: [0, 1, 2, 3, 4, 5, 6, 7],
            concrete: [None; MAX_CANONICAL_TRAIT_VARIABLES],
            variable_count,
        })
    }

    fn from_term_arena(arena: &TraitGoalTermArena) -> Result<Self, TraitGoalError> {
        let mut variables = [None; MAX_CANONICAL_TRAIT_VARIABLES];
        let mut variable_count = 0usize;
        for term in arena.terms().iter().flatten() {
            let TraitGoalTerm::Type(TraitGoalType::InferenceVariable(variable)) = term else {
                continue;
            };
            if variables[..variable_count].contains(&Some(*variable)) {
                continue;
            }
            let slot = variables
                .get_mut(variable_count)
                .ok_or(TraitGoalError::TooManyCanonicalVariables)?;
            *slot = Some(*variable);
            variable_count += 1;
        }
        Ok(Self {
            variables,
            parents: [0, 1, 2, 3, 4, 5, 6, 7],
            concrete: [None; MAX_CANONICAL_TRAIT_VARIABLES],
            variable_count,
        })
    }

    fn merge_concrete(
        &mut self,
        substitution: TraitGoalSubstitution,
    ) -> Result<(), TraitGoalError> {
        for binding in substitution.bindings().iter().flatten() {
            let index = self
                .variable_index(binding.variable)
                .ok_or(TraitGoalError::InvalidGoal)?;
            if !self.constrain(index, binding.concrete_type) {
                return Err(TraitGoalError::InvalidGoal);
            }
        }
        Ok(())
    }

    fn merge_symbolic(
        &mut self,
        substitution: SymbolicTraitGoalSubstitution,
    ) -> Result<(), TraitGoalError> {
        for assignment in substitution.bindings().iter().flatten() {
            let variable = self
                .variable_index(assignment.variable())
                .ok_or(TraitGoalError::InvalidGoal)?;
            let accepted = match assignment.value() {
                TraitGoalType::Concrete(concrete) => self.constrain(variable, concrete),
                TraitGoalType::InferenceVariable(other) => {
                    let other = self
                        .variable_index(other)
                        .ok_or(TraitGoalError::InvalidGoal)?;
                    self.union(variable, other)
                }
                TraitGoalType::Placeholder(_) => return Err(TraitGoalError::UniverseLeak),
            };
            if !accepted {
                return Err(TraitGoalError::InvalidGoal);
            }
        }
        Ok(())
    }

    fn apply_goal(
        &self,
        goal: ImplementedTraitGoal,
    ) -> Result<ImplementedTraitGoal, TraitGoalError> {
        let mut applied =
            ImplementedTraitGoal::new(goal.trait_id, self.apply_type(goal.self_type)?);
        for argument in goal.arguments().iter() {
            applied.push_argument(
                self.apply_type(
                    argument
                        .as_ref()
                        .copied()
                        .ok_or(TraitGoalError::InvalidGoal)?,
                )?,
            )?;
        }
        Ok(applied)
    }

    fn apply_type(&self, ty: TraitGoalType) -> Result<TraitGoalType, TraitGoalError> {
        let TraitGoalType::InferenceVariable(variable) = ty else {
            return Ok(ty);
        };
        let index = self
            .variable_index(variable)
            .ok_or(TraitGoalError::InvalidGoal)?;
        let root = self.root(index);
        Ok(self.concrete[root].map(TraitGoalType::Concrete).unwrap_or(
            TraitGoalType::InferenceVariable(
                self.representative(root)
                    .ok_or(TraitGoalError::InvalidGoal)?,
            ),
        ))
    }

    fn unify_types(
        &mut self,
        left: TraitGoalType,
        right: TraitGoalType,
    ) -> Result<bool, TraitGoalError> {
        let left = self.apply_type(left)?;
        let right = self.apply_type(right)?;
        match (left, right) {
            (TraitGoalType::Concrete(left), TraitGoalType::Concrete(right)) => Ok(left == right),
            (TraitGoalType::InferenceVariable(left), TraitGoalType::Concrete(right))
            | (TraitGoalType::Concrete(right), TraitGoalType::InferenceVariable(left)) => {
                let left = self
                    .variable_index(left)
                    .ok_or(TraitGoalError::InvalidGoal)?;
                Ok(self.constrain(left, right))
            }
            (TraitGoalType::InferenceVariable(left), TraitGoalType::InferenceVariable(right)) => {
                let left = self
                    .variable_index(left)
                    .ok_or(TraitGoalError::InvalidGoal)?;
                let right = self
                    .variable_index(right)
                    .ok_or(TraitGoalError::InvalidGoal)?;
                Ok(self.union(left, right))
            }
            (TraitGoalType::Placeholder(_), _) | (_, TraitGoalType::Placeholder(_)) => {
                Err(TraitGoalError::NonExistentialClauseQuery)
            }
        }
    }

    fn substitution(self) -> Result<SymbolicTraitGoalSubstitution, TraitGoalError> {
        let mut bindings = [None; MAX_CANONICAL_TRAIT_VARIABLES];
        for (index, variable) in self.variables[..self.variable_count].iter().enumerate() {
            let variable = variable
                .as_ref()
                .copied()
                .ok_or(TraitGoalError::InvalidGoal)?;
            bindings[index] = Some(TraitUniverseAssignment::new(
                variable,
                self.apply_type(TraitGoalType::InferenceVariable(variable))?,
            )?);
        }
        Ok(SymbolicTraitGoalSubstitution {
            bindings,
            binding_count: self.variable_count,
        })
    }

    fn variable_index(self, variable: TraitInferenceVariableId) -> Option<usize> {
        self.variables[..self.variable_count]
            .iter()
            .position(|candidate| *candidate == Some(variable))
    }

    fn root(self, mut variable: usize) -> usize {
        while self.parents[variable] as usize != variable {
            variable = self.parents[variable] as usize;
        }
        variable
    }

    fn representative(self, root: usize) -> Option<TraitInferenceVariableId> {
        self.variables[..self.variable_count]
            .iter()
            .enumerate()
            .filter_map(|(index, variable)| {
                (self.root(index) == root).then_some(*variable).flatten()
            })
            .min()
    }

    fn constrain(&mut self, variable: usize, concrete: TraitTypeId) -> bool {
        let root = self.root(variable);
        match self.concrete[root] {
            Some(existing) => existing == concrete,
            None => {
                self.concrete[root] = Some(concrete);
                true
            }
        }
    }

    fn union(&mut self, left: usize, right: usize) -> bool {
        let left = self.root(left);
        let right = self.root(right);
        if left == right {
            return true;
        }
        match (self.concrete[left], self.concrete[right]) {
            (Some(left), Some(right)) if left != right => return false,
            _ => {}
        }
        self.parents[right] = left as u8;
        if self.concrete[left].is_none() {
            self.concrete[left] = self.concrete[right];
        }
        true
    }
}

fn implementation_matches_goal(
    implementation: TraitImplementationHeader,
    goal: CanonicalImplementedTraitGoal,
) -> Option<[Option<TraitTypeId>; MAX_CANONICAL_TRAIT_VARIABLES]> {
    let mut bindings = [None; MAX_CANONICAL_TRAIT_VARIABLES];
    if implementation.trait_id != goal.trait_id
        || implementation.argument_count != goal.argument_count
        || !canonical_type_matches_concrete(goal.self_type, implementation.self_type, &mut bindings)
    {
        return None;
    }
    let matches =
        goal.arguments()
            .iter()
            .zip(implementation.arguments())
            .all(|(goal, implementation)| {
                goal.zip(*implementation)
                    .is_some_and(|(goal, implementation)| {
                        canonical_type_matches_concrete(goal, implementation, &mut bindings)
                    })
            });
    matches.then_some(bindings)
}

fn canonical_type_matches_concrete(
    goal: CanonicalTraitGoalType,
    implementation: TraitTypeId,
    bindings: &mut [Option<TraitTypeId>; MAX_CANONICAL_TRAIT_VARIABLES],
) -> bool {
    match goal {
        CanonicalTraitGoalType::Concrete(goal) => goal.0 == implementation.0,
        CanonicalTraitGoalType::BoundVariable(variable) => {
            let Some(binding) = bindings.get_mut(variable as usize) else {
                return false;
            };
            match *binding {
                Some(bound) => bound == implementation,
                None => {
                    *binding = Some(implementation);
                    true
                }
            }
        }
        CanonicalTraitGoalType::Placeholder(_) => false,
    }
}

pub fn canonicalize_implemented_trait_goal(
    goal: ImplementedTraitGoal,
) -> Result<CanonicalImplementedTraitGoal, TraitGoalError> {
    Ok(canonicalize_implemented_trait_goal_with_variables(goal)?.goal)
}

pub fn canonicalize_implemented_trait_goal_with_variables(
    goal: ImplementedTraitGoal,
) -> Result<CanonicalizedImplementedTraitGoal, TraitGoalError> {
    let mut variables = [None; MAX_CANONICAL_TRAIT_VARIABLES];
    let mut variable_count = 0usize;
    let goal = canonicalize_goal(goal, &mut variables, &mut variable_count)?;
    Ok(CanonicalizedImplementedTraitGoal {
        goal,
        variables,
        variable_count,
    })
}

pub fn canonicalize_implemented_trait_predicates(
    predicates: ImplementedTraitPredicates,
) -> Result<CanonicalizedImplementedTraitPredicates, TraitGoalError> {
    if predicates.predicate_count > predicates.predicates.len()
        || predicates.predicates[..predicates.predicate_count]
            .iter()
            .any(Option::is_none)
        || predicates.predicates[predicates.predicate_count..]
            .iter()
            .any(Option::is_some)
    {
        return Err(TraitGoalError::InvalidGoal);
    }
    let mut variables = [None; MAX_CANONICAL_TRAIT_VARIABLES];
    let mut variable_count = 0usize;
    let mut canonical = [None; MAX_TRAIT_PREDICATES];
    for (index, predicate) in predicates.predicates().iter().enumerate() {
        canonical[index] = Some(canonicalize_goal(
            predicate
                .as_ref()
                .copied()
                .ok_or(TraitGoalError::InvalidGoal)?,
            &mut variables,
            &mut variable_count,
        )?);
    }
    Ok(CanonicalizedImplementedTraitPredicates {
        predicates: canonical,
        predicate_count: predicates.predicate_count,
        variables,
        variable_count,
    })
}

fn canonicalize_goal(
    goal: ImplementedTraitGoal,
    variables: &mut [Option<TraitInferenceVariableId>; MAX_CANONICAL_TRAIT_VARIABLES],
    variable_count: &mut usize,
) -> Result<CanonicalImplementedTraitGoal, TraitGoalError> {
    if goal.argument_count > goal.arguments.len()
        || goal.arguments[..goal.argument_count]
            .iter()
            .any(Option::is_none)
        || goal.arguments[goal.argument_count..]
            .iter()
            .any(Option::is_some)
    {
        return Err(TraitGoalError::InvalidGoal);
    }
    let self_type = canonicalize_type(goal.self_type, variables, variable_count)?;
    let mut arguments = [None; MAX_TRAIT_GOAL_ARGUMENTS];
    for (index, argument) in goal.arguments().iter().enumerate() {
        arguments[index] = Some(canonicalize_type(
            argument.ok_or(TraitGoalError::InvalidGoal)?,
            variables,
            variable_count,
        )?);
    }
    Ok(CanonicalImplementedTraitGoal {
        trait_id: goal.trait_id,
        self_type,
        arguments,
        argument_count: goal.argument_count,
        variable_count: *variable_count,
    })
}

fn canonicalize_type(
    ty: TraitGoalType,
    variables: &mut [Option<TraitInferenceVariableId>; MAX_CANONICAL_TRAIT_VARIABLES],
    variable_count: &mut usize,
) -> Result<CanonicalTraitGoalType, TraitGoalError> {
    match ty {
        TraitGoalType::Concrete(id) => Ok(CanonicalTraitGoalType::Concrete(id)),
        TraitGoalType::Placeholder(id) => Ok(CanonicalTraitGoalType::Placeholder(id)),
        TraitGoalType::InferenceVariable(id) => {
            let index = variables[..*variable_count]
                .iter()
                .position(|variable| *variable == Some(id))
                .unwrap_or(*variable_count);
            if index == *variable_count {
                let slot = variables
                    .get_mut(index)
                    .ok_or(TraitGoalError::TooManyCanonicalVariables)?;
                *slot = Some(id);
                *variable_count += 1;
            }
            let bound =
                u8::try_from(index).map_err(|_| TraitGoalError::TooManyCanonicalVariables)?;
            Ok(CanonicalTraitGoalType::BoundVariable(bound))
        }
    }
}
