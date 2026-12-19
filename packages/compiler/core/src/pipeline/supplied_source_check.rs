use super::{Item, Module, SourceSession, TargetLayout, parse_source_session_into};
use crate::SourceFeatures;

/// An explicit declaration edge using caller-supplied unit ordinals.
#[derive(Clone, Copy)]
pub struct SourceAssociation<'source> {
    pub declaring: usize,
    pub name: &'source str,
    pub child: usize,
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum SourceSetError {
    TooManyUnits,
    TooManyAssociations,
    SourceByteLimit,
    MissingDeclaringUnit(usize),
    MissingChildUnit(usize),
    SelfAssociation(usize),
    DuplicateAssociation(usize),
    MissingAssociation,
}

pub(super) struct SuppliedSourceSet<'source> {
    pub(super) units: &'source [&'source str],
    pub(super) associations: &'source [SourceAssociation<'source>],
    target: TargetLayout,
    features: SourceFeatures<'source>,
}

impl<'source> SuppliedSourceSet<'source> {
    pub(super) fn new<
        const MAX_UNITS: usize,
        const MAX_ASSOCIATIONS: usize,
        const MAX_SOURCE_BYTES: usize,
    >(
        units: &'source [&'source str],
        associations: &'source [SourceAssociation<'source>],
        target: TargetLayout,
        features: SourceFeatures<'source>,
    ) -> Result<Self, SourceSetError> {
        if units.len() > MAX_UNITS {
            return Err(SourceSetError::TooManyUnits);
        }
        if associations.len() > MAX_ASSOCIATIONS {
            return Err(SourceSetError::TooManyAssociations);
        }
        let bytes = units
            .iter()
            .try_fold(0usize, |total, unit| total.checked_add(unit.len()));
        if bytes.is_none_or(|total| total > MAX_SOURCE_BYTES) {
            return Err(SourceSetError::SourceByteLimit);
        }
        validate_source_associations(units.len(), associations)?;
        Ok(Self {
            units,
            associations,
            target,
            features,
        })
    }

    pub(super) fn child_session(
        &self,
        declaring: usize,
        name: &str,
    ) -> Result<(usize, SourceSession<'source>), SourceSetError> {
        if declaring >= self.units.len() {
            return Err(SourceSetError::MissingDeclaringUnit(declaring));
        }
        let association = self
            .associations
            .iter()
            .find(|association| association.declaring == declaring && association.name == name)
            .ok_or(SourceSetError::MissingAssociation)?;
        let source = self
            .units
            .get(association.child)
            .copied()
            .ok_or(SourceSetError::MissingChildUnit(association.child))?;
        Ok((
            association.child,
            SourceSession {
                source,
                target: self.target,
                features: self.features,
            },
        ))
    }
}

fn validate_source_associations(
    unit_count: usize,
    associations: &[SourceAssociation<'_>],
) -> Result<(), SourceSetError> {
    for (index, association) in associations.iter().enumerate() {
        if association.declaring >= unit_count {
            return Err(SourceSetError::MissingDeclaringUnit(association.declaring));
        }
        if association.child >= unit_count {
            return Err(SourceSetError::MissingChildUnit(association.child));
        }
        if association.declaring == association.child {
            return Err(SourceSetError::SelfAssociation(association.declaring));
        }
        if associations[..index].iter().any(|earlier| {
            earlier.declaring == association.declaring && earlier.name == association.name
        }) {
            return Err(SourceSetError::DuplicateAssociation(index));
        }
    }
    Ok(())
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct ResolvedSourceFunction<'source> {
    pub(super) unit: usize,
    pub(super) item: usize,
    pub(super) body: &'source str,
    parameter_name: &'source str,
    pub(super) parameter_type: crate::ScalarType,
    pub(super) return_type: crate::ScalarType,
}

#[inline(never)]
pub(super) fn resolve_source_function<'source>(
    unit: usize,
    session: SourceSession<'source>,
    name: &str,
    argument_count: usize,
    require_crate_visibility: bool,
) -> Option<ResolvedSourceFunction<'source>> {
    let target = session.target;
    let mut module = Module::<2, 1>::empty();
    let crate_function = if require_crate_visibility {
        Some(
            super::Parser::new(session.source)
                .with_target_layout(target)
                .with_source_features(session.features)
                .parse_module_observing_crate_function(&mut module, name)
                .ok()??,
        )
    } else {
        parse_source_session_into(session, &mut module, None).ok()?;
        None
    };
    let constants = super::analyze_constants::<1, 8, 2, 1>(&module, target).ok()?;
    let resolver = super::PipelineResolver { module: &module, constants: &constants, target };
    let function = resolver.local_runtime_function(name, argument_count)?;
    if function.name != name || module.items().iter().flatten().any(|item| {
        matches!(item, Item::Function(other)
            if other.name == name && !core::ptr::eq(other, function))
    }) {
        return None;
    }
    let item = module.items().iter().position(|item| {
        matches!(item, Some(Item::Function(candidate)) if core::ptr::eq(candidate, function))
    })?;
    if crate_function.is_some_and(|observed| observed != (item, function.name_span)) {
        return None;
    }
    let signature = crate::ConstantResolver::resolve_runtime_call::<1>(&resolver, name, argument_count)?;
    Some(ResolvedSourceFunction {
        unit,
        item,
        body: function.body_expression,
        parameter_name: function.parameters().first()?.as_ref()?.name,
        parameter_type: signature.parameters[0]?.ty,
        return_type: signature.return_type,
    })
}

fn split_crate_child_call(callee: &str) -> Option<(&str, &str)> {
    let (child, function) = callee.strip_prefix("crate::")?.split_once("::")?;
    (!function.contains("::")).then_some((child, function))
}

fn resolve_sibling_function<'source>(
    supplied: &SuppliedSourceSet<'source>,
    caller: usize,
    module: &str,
    function: &str,
    argument_count: usize,
) -> Option<ResolvedSourceFunction<'source>> {
    let (owner, session) = supplied.child_session(0, module).ok()?;
    if owner == caller {
        return None;
    }
    resolve_source_function(owner, session, function, argument_count, true)
}

pub(super) fn resolve_declared_sibling<'source>(
    supplied: &SuppliedSourceSet<'source>,
    caller: usize,
    callee: &str,
    argument_count: usize,
    caller_module: &str,
    provider_module: &str,
) -> Option<ResolvedSourceFunction<'source>> {
    let (child, function) = split_crate_child_call(callee)?;
    let (caller_unit, _) = supplied.child_session(0, caller_module).ok()?;
    if caller_unit != caller || provider_module != child {
        return None;
    }
    resolve_sibling_function(supplied, caller, child, function, argument_count)
}

#[inline(never)]
fn check_source_caller<const NODES: usize>(
    session: SourceSession<'_>,
    local: &ResolvedSourceFunction<'_>,
    tree: &crate::ExpressionTree<'_, NODES>,
    target: crate::codegen::qualified_call_check::BoundQualifiedCall<'_>,
) -> Result<(usize, usize), crate::CodegenErrorKind> {
    let unsupported = crate::CodegenErrorKind::RuntimeExpressionUnsupported;
    let mut module = Module::<2, 1>::empty();
    let parsed = parse_source_session_into(session, &mut module, None).map_err(|_| unsupported)?;
    let Some(Some(Item::Function(caller))) = parsed.module.items().get(local.item) else {
        return Err(unsupported);
    };
    if !core::ptr::eq(caller.body_expression, local.body) {
        return Err(unsupported);
    }
    crate::codegen::qualified_call_check::check_bound_call(caller, tree, target)
}

pub(super) fn check_source_call_with<'source>(
    supplied: &SuppliedSourceSet<'source>,
    caller_module: &str,
    caller_function: &str,
    resolve_sibling: impl FnOnce(usize, &str, usize) -> Option<ResolvedSourceFunction<'source>>,
) -> Result<(usize, usize), crate::CodegenErrorKind> {
    let unsupported = crate::CodegenErrorKind::RuntimeExpressionUnsupported;
    let (caller, session) = supplied.child_session(0, caller_module).map_err(|_| unsupported)?;
    let local = resolve_source_function(caller, session, caller_function, 1, false)
        .ok_or(unsupported)?;
    let tree = crate::expression::parse_crate_child_call(local.body)
        .map_err(|_| unsupported)?;
    let Some(crate::ExprKind::Call { callee, argument_count, .. }) =
        tree.expression(tree.root()).map(|expression| expression.kind)
    else {
        return Err(unsupported);
    };
    let sibling = resolve_sibling(caller, callee, argument_count).ok_or(unsupported)?;
    let bound = crate::codegen::qualified_call_check::BoundQualifiedCall {
        owner: (sibling.unit, sibling.item),
        callee,
        parameter: crate::RuntimeCallParameter {
            name: sibling.parameter_name,
            ty: sibling.parameter_type,
        },
        result: sibling.return_type,
        body: sibling.body,
    };
    let (_, session) = supplied.child_session(0, caller_module).map_err(|_| unsupported)?;
    check_source_caller(session, &local, &tree, bound)
}

/// Maximum combined UTF-8 source size for a hosted sibling-call check.
pub const HOSTED_PACKAGE_CHECK_MAX_SOURCE_BYTES: usize = 1024 * 1024;

const CALLER_MODULE: &str = "component_resolution";
const PROVIDER_MODULE: &str = "system_generation";
const CALLER_FUNCTION: &str = "package_identifier";
const QUALIFIED_CALLEE: &str = "crate::system_generation::package_identifier";
const MAX_SOURCE_CHECK_NAME_BYTES: usize = 4096;

#[derive(Clone, Copy)]
struct CallerSelection<'source> {
    module: &'source str,
    function: &'source str,
}

impl<'source> CallerSelection<'source> {
    fn parse(selector: &'source str) -> Option<Self> {
        if selector.len() > MAX_SOURCE_CHECK_NAME_BYTES {
            return None;
        }
        let (module, function) = selector.split_once("::")?;
        (is_bare_name(module) && is_bare_name(function)).then_some(Self { module, function })
    }
}

fn is_bare_name(source: &str) -> bool {
    if source.len() > MAX_SOURCE_CHECK_NAME_BYTES {
        return false;
    }
    let mut lexer = crate::lexer::Lexer::new(source);
    let Ok(Some(token)) = lexer.next_token() else {
        return false;
    };
    token.kind == crate::lexer::TokenKind::Identifier
        && token.span.start == 0
        && token.span.end == source.len()
        && token.text != "_"
        && token.value_identifier().is_some()
}

/// Refusals from the experimental check-only sibling-call profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedPackageCheckError {
    UnsupportedTarget,
    InvalidEdges,
    InvalidCaller,
    SourceByteLimit,
    UnsupportedRoot,
    Call(crate::CodegenErrorKind),
}

/// An explicit three-unit, two-edge sibling-call check on a hosted x86-64 target.
///
/// Unit 0 supplies the complete declaration-only root. The edges assign distinct
/// supplied units to the caller and provider. The check returns the provider unit
/// and item for the one supported qualified call.
pub struct HostedPackageCheck<'source> {
    associations: [SourceAssociation<'source>; 2],
    target: TargetLayout,
    features: SourceFeatures<'source>,
    caller: Option<CallerSelection<'source>>,
}

impl<'source> HostedPackageCheck<'source> {
    /// Use the original reduced package-format profile.
    pub fn new(
        associations: [SourceAssociation<'source>; 2],
        target: TargetLayout,
        features: SourceFeatures<'source>,
    ) -> Result<Self, HostedPackageCheckError> {
        Self::with_selection(associations, target, features, None)
    }

    /// Select a caller by a bare `MODULE::FUNCTION` in one of the two supplied children.
    pub fn for_caller(
        associations: [SourceAssociation<'source>; 2],
        target: TargetLayout,
        features: SourceFeatures<'source>,
        selector: &'source str,
    ) -> Result<Self, HostedPackageCheckError> {
        let caller = CallerSelection::parse(selector).ok_or(HostedPackageCheckError::InvalidCaller)?;
        Self::with_selection(associations, target, features, Some(caller))
    }

    fn with_selection(
        associations: [SourceAssociation<'source>; 2],
        target: TargetLayout,
        features: SourceFeatures<'source>,
        caller: Option<CallerSelection<'source>>,
    ) -> Result<Self, HostedPackageCheckError> {
        validate_hosted_selection(&associations, 3, target, caller.map(|selection| selection.module))?;
        Ok(Self { associations, target, features, caller })
    }

    /// Check the selected call's argument and result using the resolved signature.
    pub fn check(&self, units: [&str; 3]) -> Result<(usize, usize), HostedPackageCheckError> {
        let supplied = SuppliedSourceSet::new::<3, 2, HOSTED_PACKAGE_CHECK_MAX_SOURCE_BYTES>(
            &units, &self.associations, self.target, self.features,
        )
        .map_err(source_set_check_error)?;
        if let Some(caller) = self.caller {
            return check_explicit_closed_root::<2>(&supplied, caller);
        }

        let [component, generation] =
            closed_package_format_root(units[0]).ok_or(HostedPackageCheckError::UnsupportedRoot)?;
        check_declared_package_format_call(&supplied, component.name, generation.name)
            .map_err(HostedPackageCheckError::Call)
    }
}

fn distinct_root_children(associations: &[SourceAssociation<'_>]) -> bool {
    associations.iter().enumerate().all(|(index, edge)| {
        edge.declaring == 0
            && !associations[..index].iter().any(|prior| prior.child == edge.child)
    })
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RootAssociationError {
    MissingRoot,
    RootParse(crate::ParseError),
    InvalidRootEdges,
    MissingChild(crate::Span),
    InactiveChild(crate::Span),
    ExtraEdge,
    UnattachedUnit,
}

#[cfg(test)]
#[derive(Clone, Copy)]
pub(super) struct AssociatedRootEntry<'source> {
    pub(super) observation: crate::parser::ObservedRootItem<'source>,
    pub(super) child: Option<(usize, &'source str)>,
}

#[cfg(test)]
impl<'source> SuppliedSourceSet<'source> {
    /// Associates all active modules with distinct explicitly supplied units.
    /// The returned observations stay in source order, including inactive modules.
    pub(super) fn associate_complete_root<const ITEMS: usize>(
        &self,
    ) -> Result<[Option<AssociatedRootEntry<'source>>; ITEMS], RootAssociationError> {
        use crate::parser::ObservedRootItem;
        use RootAssociationError as Error;

        let root = self.units.first().copied().ok_or(Error::MissingRoot)?;
        let observations = super::Parser::new(root)
            .observe_complete_non_test_root::<ITEMS>()
            .map_err(Error::RootParse)?;
        if !distinct_root_children(self.associations) {
            return Err(Error::InvalidRootEdges);
        }

        let mut entries = [None; ITEMS];
        let mut attached = 0;
        for (entry, observation) in entries.iter_mut().zip(observations) {
            let Some(observation) = observation else {
                break;
            };
            let child = if let ObservedRootItem::Module { declaration, inactive_test_attribute } =
                observation
            {
                let edge = self.associations.iter().find(|edge| edge.name == declaration.name);
                match (inactive_test_attribute, edge) {
                    (Some(_), Some(_)) => return Err(Error::InactiveChild(declaration.name_span)),
                    (Some(_), None) => None,
                    (None, None) => return Err(Error::MissingChild(declaration.name_span)),
                    (None, Some(edge)) => {
                        let source = self.units.get(edge.child).copied()
                            .ok_or(Error::InvalidRootEdges)?;
                        attached += 1;
                        Some((edge.child, source))
                    }
                }
            } else {
                None
            };
            *entry = Some(AssociatedRootEntry { observation, child });
        }

        if attached != self.associations.len() {
            return Err(Error::ExtraEdge);
        }
        if self.units.len().checked_sub(1) != Some(attached) {
            return Err(Error::UnattachedUnit);
        }
        Ok(entries)
    }
}

fn validate_hosted_selection(
    associations: &[SourceAssociation<'_>],
    unit_count: usize,
    target: TargetLayout,
    selected_module: Option<&str>,
) -> Result<(), HostedPackageCheckError> {
    if !target.operating_system().is_some_and(|os| target == TargetLayout::hosted_x86_64(os)) {
        return Err(HostedPackageCheckError::UnsupportedTarget);
    }
    let names_valid = match selected_module {
        Some(_) => associations.iter().all(|edge| is_bare_name(edge.name)),
        None => matches!(
            associations,
            [first, second] if matches!(
                (first.name, second.name),
                (CALLER_MODULE, PROVIDER_MODULE) | (PROVIDER_MODULE, CALLER_MODULE)
            )
        ),
    };
    if !names_valid || !distinct_root_children(associations) {
        return Err(HostedPackageCheckError::InvalidEdges);
    }
    validate_source_associations(unit_count, associations)
        .map_err(|_| HostedPackageCheckError::InvalidEdges)?;
    if selected_module.is_some_and(|module| !associations.iter().any(|edge| edge.name == module)) {
        return Err(HostedPackageCheckError::InvalidCaller);
    }
    Ok(())
}

fn source_set_check_error(error: SourceSetError) -> HostedPackageCheckError {
    match error {
        SourceSetError::SourceByteLimit => HostedPackageCheckError::SourceByteLimit,
        _ => HostedPackageCheckError::InvalidEdges,
    }
}

fn check_explicit_closed_root<const CHILDREN: usize>(
    supplied: &SuppliedSourceSet<'_>,
    caller: CallerSelection<'_>,
) -> Result<(usize, usize), HostedPackageCheckError> {
    let root = supplied.units.first().ok_or(HostedPackageCheckError::UnsupportedRoot)?;
    let declarations = super::Parser::new(root)
        .observe_complete_bare_modules::<CHILDREN>()
        .ok_or(HostedPackageCheckError::UnsupportedRoot)?;
    if supplied.units.len().checked_sub(1) != Some(CHILDREN)
        || supplied.associations.len() != CHILDREN
        || !distinct_root_children(supplied.associations)
        || !declarations.iter().all(|decl| {
            supplied.associations.iter().any(|edge| edge.name == decl.name)
        })
    {
        return Err(HostedPackageCheckError::InvalidEdges);
    }
    if !declarations.iter().any(|decl| decl.name == caller.module) {
        return Err(HostedPackageCheckError::InvalidCaller);
    }

    check_source_call_with(supplied, caller.module, caller.function, |caller_unit, callee, count| {
        let (provider, function) = split_crate_child_call(callee)?;
        if !declarations.iter().any(|decl| decl.name == provider) {
            return None;
        }
        resolve_sibling_function(supplied, caller_unit, provider, function, count)
    })
    .map_err(HostedPackageCheckError::Call)
}

/// An explicit four-unit, three-edge check on a hosted x86-64 target.
///
/// Unit zero is the complete declaration-only root. The selector identifies one
/// caller in a child unit. Its qualified call determines which child provides
/// the signature.
pub struct HostedThreeSiblingCheck<'source> {
    associations: [SourceAssociation<'source>; 3],
    target: TargetLayout,
    features: SourceFeatures<'source>,
    caller: CallerSelection<'source>,
}

impl<'source> HostedThreeSiblingCheck<'source> {
    /// Validate the complete request metadata before reading any source.
    pub fn new(
        associations: [SourceAssociation<'source>; 3],
        target: TargetLayout,
        features: SourceFeatures<'source>,
        selector: &'source str,
    ) -> Result<Self, HostedPackageCheckError> {
        let caller = CallerSelection::parse(selector).ok_or(HostedPackageCheckError::InvalidCaller)?;
        validate_hosted_selection(&associations, 4, target, Some(caller.module))?;
        Ok(Self { associations, target, features, caller })
    }

    /// Check the selected sibling call against the four supplied units.
    pub fn check(&self, units: [&str; 4]) -> Result<(usize, usize), HostedPackageCheckError> {
        let supplied = SuppliedSourceSet::new::<4, 3, HOSTED_PACKAGE_CHECK_MAX_SOURCE_BYTES>(
            &units, &self.associations, self.target, self.features,
        )
        .map_err(source_set_check_error)?;
        check_explicit_closed_root::<3>(&supplied, self.caller)
    }
}

#[cfg(test)]
pub(super) fn check_three_declared_siblings(
    units: [&str; 4],
    associations: &[SourceAssociation<'_>],
    os: crate::HostedTargetOs,
    features: SourceFeatures<'_>,
    selector: &str,
) -> Result<(usize, usize), HostedPackageCheckError> {
    let edges = associations.try_into().map_err(|_| HostedPackageCheckError::InvalidEdges)?;
    HostedThreeSiblingCheck::new(edges, TargetLayout::hosted_x86_64(os), features, selector)?
        .check(units)
}

pub(super) fn closed_package_format_root(
    source: &str,
) -> Option<[crate::parser::InspectedModuleDeclaration<'_>; 2]> {
    let [component, generation] = super::Parser::new(source).observe_complete_bare_module_pair()?;
    ((component.name, generation.name) == (CALLER_MODULE, PROVIDER_MODULE))
        .then_some([component, generation])
}

pub(super) fn check_declared_package_format_call(
    supplied: &SuppliedSourceSet<'_>,
    component: &str,
    generation: &str,
) -> Result<(usize, usize), crate::CodegenErrorKind> {
    let caller = CallerSelection { module: component, function: CALLER_FUNCTION };
    check_declared_sibling_call(supplied, caller, generation, Some(QUALIFIED_CALLEE))
}

fn check_declared_sibling_call(
    supplied: &SuppliedSourceSet<'_>,
    caller: CallerSelection<'_>,
    provider_module: &str,
    required_callee: Option<&str>,
) -> Result<(usize, usize), crate::CodegenErrorKind> {
    check_source_call_with(supplied, caller.module, caller.function, |caller_unit, callee, count| {
        if required_callee.is_some_and(|required| required != callee) {
            return None;
        }
        resolve_declared_sibling(supplied, caller_unit, callee, count, caller.module, provider_module)
    })
}

#[cfg(test)]
#[derive(Debug, Eq, PartialEq)]
pub(super) enum SameCrateImportError {
    UnsupportedRoot,
    InvalidEdges,
    MissingImport,
    UnprovenImport(crate::Span),
    ShadowedImport,
    ConsumerParse(crate::ParseError),
    ProviderParse(crate::ParseError),
    MissingProvider,
}

#[cfg(test)]
#[derive(Debug, Eq, PartialEq)]
pub(super) struct BoundSameCrateValueImport {
    pub(super) consumer_unit: usize,
    pub(super) import_span: crate::Span,
    pub(super) provider_unit: usize,
    pub(super) provider_item: usize,
    pub(super) provider_name_span: crate::Span,
    pub(super) parameter_type: crate::ScalarType,
    pub(super) result_type: crate::ScalarType,
}

#[cfg(test)]
pub(super) fn check_same_crate_value_import(
    units: [&str; 3],
    associations: &[SourceAssociation<'_>],
    consumer_module: &str,
    target: TargetLayout,
    features: SourceFeatures<'_>,
) -> Result<BoundSameCrateValueImport, SameCrateImportError> {
    use SameCrateImportError as Error;

    let supplied = SuppliedSourceSet::new::<3, 2, HOSTED_PACKAGE_CHECK_MAX_SOURCE_BYTES>(
        &units, associations, target, features,
    ).map_err(|_| Error::InvalidEdges)?;
    let (declarations, export) = super::Parser::new(units[0])
        .observe_closed_named_value_export()
        .ok_or(Error::UnsupportedRoot)?;
    if associations.len() != 2
        || !distinct_root_children(associations)
        || !declarations.iter().all(|decl| associations.iter().any(|edge| edge.name == decl.name))
        || !declarations.iter().any(|decl| decl.name == export.owner)
    {
        return Err(Error::InvalidEdges);
    }

    let (consumer_unit, consumer) = supplied.child_session(0, consumer_module)
        .map_err(|_| Error::InvalidEdges)?;
    let (provider_unit, provider) = supplied.child_session(0, export.owner)
        .map_err(|_| Error::InvalidEdges)?;
    if consumer_unit == provider_unit {
        return Err(Error::InvalidEdges);
    }
    let import_span = observe_consumer_import(consumer, export.name)?;
    let (provider_item, provider_name_span, parameter_type, result_type) =
        resolve_public_import_provider(provider, export.name)?;
    Ok(BoundSameCrateValueImport {
        consumer_unit,
        import_span,
        provider_unit,
        provider_item,
        provider_name_span,
        parameter_type,
        result_type,
    })
}

#[cfg(test)]
#[inline(never)]
fn observe_consumer_import(
    session: SourceSession<'_>,
    exported_name: &str,
) -> Result<crate::Span, SameCrateImportError> {
    use SameCrateImportError as Error;

    let mut module = Module::<4, 1>::empty();
    let imports = super::Parser::new(session.source)
        .with_target_layout(session.target)
        .with_source_features(session.features)
        .parse_module_observing_same_crate_imports(&mut module)
        .map_err(Error::ConsumerParse)?
        .ok_or(Error::MissingImport)?;
    let import = imports.names.iter().flatten().find(|import| import.name == exported_name)
        .ok_or(Error::MissingImport)?;
    // The checked root names exactly one value export. Other group members
    // require their own declaration proof before any of the group can bind.
    if let Some(unproven) = imports.names.iter().flatten().find(|name| name.name != exported_name) {
        return Err(Error::UnprovenImport(unproven.name_span));
    }
    if module.declares_value(import.name)
        || module.type_item(import.name).is_some_and(|(_, item)| {
            matches!(item, Item::Struct(declaration) if declaration.has_value_constructor)
        })
        || module.members().any(|(_, member)| {
            matches!(member, crate::parser::ModuleMember::Import(alias) if alias.name == import.name)
        })
    {
        return Err(Error::ShadowedImport);
    }
    Ok(import.name_span)
}

#[cfg(test)]
#[inline(never)]
fn resolve_public_import_provider(
    session: SourceSession<'_>,
    name: &str,
) -> Result<(usize, crate::Span, crate::ScalarType, crate::ScalarType), SameCrateImportError> {
    use SameCrateImportError as Error;

    let mut module = Module::<4, 1>::empty();
    let proof = super::Parser::new(session.source)
        .with_target_layout(session.target)
        .with_source_features(session.features)
        .parse_module_observing_public_declaration(
            &mut module, name, crate::parser::DeclarationNamespace::Value,
        )
        .map_err(Error::ProviderParse)?
        .ok_or(Error::MissingProvider)?;
    let Some(Some(Item::Function(function))) = module.items().get(proof.item) else {
        return Err(Error::MissingProvider);
    };
    let constants = super::analyze_constants::<1, 8, 4, 1>(&module, session.target)
        .map_err(|_| Error::MissingProvider)?;
    let resolver = super::PipelineResolver { module: &module, constants: &constants, target: session.target };
    let resolved = resolver.local_runtime_function(name, 1).ok_or(Error::MissingProvider)?;
    if !core::ptr::eq(resolved, function) {
        return Err(Error::MissingProvider);
    }
    let signature = crate::ConstantResolver::resolve_runtime_call::<1>(&resolver, name, 1)
        .ok_or(Error::MissingProvider)?;
    let [Some(parameter)] = signature.parameters else {
        return Err(Error::MissingProvider);
    };
    Ok((proof.item, proof.name_span, parameter.ty, signature.return_type))
}

#[derive(Debug, Eq, PartialEq)]
pub enum RootTypeExportError {
    UnsupportedRoot,
    InvalidEdges,
    ProviderParse { unit: usize, error: super::CompileError },
    UnprovenProvider(usize),
    UnprovenNamedMember { unit: usize, span: crate::Span },
    MissingType,
    MissingValue,
    AmbiguousType { first_unit: usize, second_unit: usize },
    AmbiguousValue { first_unit: usize, second_unit: usize },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ResolvedRootExport {
    pub(super) unit: usize,
    pub(super) declaration: crate::parser::PublicDeclarationObservation,
    pub(super) export_span: crate::Span,
}

#[cfg(test)]
pub(super) fn resolve_closed_root_enum_export(
    units: [&str; 3],
    associations: &[SourceAssociation<'_>],
    name: &str,
    target: TargetLayout,
    features: SourceFeatures<'_>,
) -> Result<ResolvedRootExport, RootTypeExportError> {
    resolve_closed_root_export(
        units, associations, name, crate::parser::DeclarationNamespace::Type, target, features,
    )
}

#[cfg(test)]
pub(super) fn resolve_closed_root_export(
    units: [&str; 3],
    associations: &[SourceAssociation<'_>],
    name: &str,
    namespace: crate::parser::DeclarationNamespace,
    target: TargetLayout,
    features: SourceFeatures<'_>,
) -> Result<ResolvedRootExport, RootTypeExportError> {
    use crate::parser::DeclarationNamespace;
    use RootTypeExportError as Error;

    let supplied = SuppliedSourceSet::new::<3, 2, HOSTED_PACKAGE_CHECK_MAX_SOURCE_BYTES>(
        &units, associations, target, features,
    ).map_err(|_| Error::InvalidEdges)?;
    prove_closed_root_exports::<2>(&supplied)?.into_iter().flatten()
        .find(|(candidate_name, candidate)| {
            *candidate_name == name && candidate.declaration.namespace == namespace
        })
        .map(|(_, candidate)| candidate)
        .ok_or(match namespace {
            DeclarationNamespace::Type => Error::MissingType,
            DeclarationNamespace::Value => Error::MissingValue,
        })
}

type ClosedRootExports<'source> = [Option<(&'source str, ResolvedRootExport)>; 8];

fn prove_closed_root_exports<'source, const CHILDREN: usize>(
    supplied: &SuppliedSourceSet<'source>,
) -> Result<ClosedRootExports<'source>, RootTypeExportError> {
    use RootTypeExportError as Error;

    let root = supplied.units.first().ok_or(Error::UnsupportedRoot)?;
    let (heads, exports) = super::Parser::new(root)
        .observe_closed_root_exports_with_children::<CHILDREN>()
        .ok_or(Error::UnsupportedRoot)?;
    let associations = supplied.associations;
    if supplied.units.len().checked_sub(1) != Some(CHILDREN)
        || associations.len() != CHILDREN
        || !distinct_root_children(associations)
        || !heads.iter().all(|head| associations.iter().any(|edge| edge.name == head.name))
    {
        return Err(Error::InvalidEdges);
    }

    prove_root_exports(exports.into_iter().flatten(), |owner| {
        supplied.child_session(0, owner).map_err(|_| Error::InvalidEdges)
    })
}

fn prove_root_exports<'source>(
    exports: impl Iterator<Item = crate::parser::RootPublicExport<'source>>,
    mut provider_session: impl FnMut(&str) -> Result<(usize, SourceSession<'source>), RootTypeExportError>,
) -> Result<ClosedRootExports<'source>, RootTypeExportError> {
    use crate::parser::DeclarationNamespace;
    use RootTypeExportError as Error;

    // Complete every export path and check conflicts before satisfying any query.
    let mut merged: ClosedRootExports<'source> = [None; 8];
    for export in exports {
        let (unit, session) = provider_session(export.owner)?;
        for member in prove_closed_export_provider(session, unit, export.selection)?
            .into_iter().flatten()
        {
            let declaration = member.observation;
            if let Some((_, earlier)) = merged.iter().flatten().find(|(key, earlier)| {
                *key == member.name && earlier.declaration.namespace == declaration.namespace
            }) {
                return Err(match declaration.namespace {
                    DeclarationNamespace::Type =>
                        Error::AmbiguousType { first_unit: earlier.unit, second_unit: unit },
                    DeclarationNamespace::Value =>
                        Error::AmbiguousValue { first_unit: earlier.unit, second_unit: unit },
                });
            }
            let slot = merged.iter_mut().find(|entry| entry.is_none())
                .ok_or(Error::UnprovenProvider(unit))?;
            *slot = Some((member.name, ResolvedRootExport { unit, declaration, export_span: export.span }));
        }
    }
    Ok(merged)
}

#[derive(Clone, Copy)]
struct ProvedRootExport<'source> {
    name: &'source str,
    public: bool,
    observation: crate::parser::PublicDeclarationObservation,
}

#[inline(never)]
fn prove_closed_export_provider<'source>(
    session: SourceSession<'source>,
    unit: usize,
    selection: crate::parser::RootExportSelection<'_>,
) -> Result<[Option<ProvedRootExport<'source>>; 4], RootTypeExportError> {
    use crate::parser::{DeclarationNamespace, ModuleMember, PublicDeclarationObservation, RootExportSelection};
    use RootTypeExportError as Error;

    let mut module = Module::<4, 0>::empty();
    let parsed = parse_source_session_into(session, &mut module, None)
        .map_err(|error| Error::ProviderParse { unit, error })?;

    let mut declarations: [Option<ProvedRootExport<'source>>; 4] = [None; 4];
    for (item, member) in parsed.module.members() {
        let (name, name_span, public, namespace) = match member {
            ModuleMember::Item(Item::Enum(decl)) =>
                (decl.name, decl.name_span, decl.public, DeclarationNamespace::Type),
            ModuleMember::Item(Item::Const(decl)) =>
                (decl.name, decl.name_span, decl.public, DeclarationNamespace::Value),
            ModuleMember::Item(Item::Struct(decl))
                if matches!(selection, RootExportSelection::Named(_)) && !decl.has_value_constructor =>
                (decl.name, decl.name_span, decl.public, DeclarationNamespace::Type),
            _ => return Err(Error::UnprovenProvider(unit)),
        };
        if declarations.iter().flatten().any(|prior| {
            prior.name == name && prior.observation.namespace == namespace
        }) {
            return Err(Error::UnprovenProvider(unit));
        }
        let slot = declarations.get_mut(item).ok_or(Error::UnprovenProvider(unit))?;
        *slot = Some(ProvedRootExport {
            name, public, observation: PublicDeclarationObservation { item, namespace, name_span },
        });
    }

    let RootExportSelection::Named(members) = selection else {
        return Ok(declarations.map(|entry| entry.filter(|declaration| declaration.public)));
    };
    let mut proved = [None; 4];
    for (index, member) in members.into_iter().flatten().enumerate() {
        let mut matches = declarations.iter().flatten()
            .filter(|declaration| declaration.public && declaration.name == member.name);
        let error = || Error::UnprovenNamedMember { unit, span: member.name_span };
        let declaration = matches.next().copied().ok_or_else(&error)?;
        if matches.next().is_some() {
            return Err(error());
        }
        proved[index] = Some(declaration);
    }
    Ok(proved)
}

#[cfg(test)]
#[derive(Debug, Eq, PartialEq)]
pub(super) enum AttachedNamedExportError {
    Association(RootAssociationError),
    MissingNamedExport,
    Proof(RootTypeExportError),
}

#[cfg(test)]
impl<'source> SuppliedSourceSet<'source> {
    /// Proves one explicit named re-export after completing root attachment.
    pub(super) fn prove_attached_named_export<const ITEMS: usize>(
        &self,
        owner: &str,
    ) -> Result<[Option<ResolvedRootExport>; 4], AttachedNamedExportError> {
        use crate::parser::{ObservedRootItem, RootExportSelection};
        use AttachedNamedExportError as Error;

        let attached = self.associate_complete_root::<ITEMS>().map_err(Error::Association)?;
        let export = attached.iter().flatten().find_map(|entry| match entry.observation {
            ObservedRootItem::Export(export)
                if export.owner == owner && matches!(export.selection, RootExportSelection::Named(_)) =>
            {
                Some(export)
            }
            _ => None,
        }).ok_or(Error::MissingNamedExport)?;
        let (unit, source) = attached.iter().flatten().find_map(|entry| match entry.observation {
            ObservedRootItem::Module { declaration, .. } if declaration.name == export.owner =>
                entry.child,
            _ => None,
        }).ok_or(Error::Proof(RootTypeExportError::InvalidEdges))?;
        let session = SourceSession { source, target: self.target, features: self.features };
        let proved = prove_closed_export_provider(session, unit, export.selection).map_err(Error::Proof)?;
        Ok(proved.map(|member| member.map(|member| ResolvedRootExport {
            unit,
            declaration: member.observation,
            export_span: export.span,
        })))
    }
}

#[cfg(test)]
#[derive(Debug, Eq, PartialEq)]
pub(super) enum AttachedRootValueImportError {
    Association(RootAssociationError),
    InactiveOrMissingConsumer,
}

#[cfg(test)]
pub(super) struct AttachedRootValueImportObservation<'source> {
    pub(super) consumer_unit: usize,
    pub(super) syntax: crate::parser::RootValueImportObservation<'source>,
}

#[cfg(test)]
impl<'source> SuppliedSourceSet<'source> {
    pub(super) fn observe_attached_root_value_import<const ITEMS: usize>(
        &self,
        consumer: &str,
        expected_name: &str,
    ) -> Result<AttachedRootValueImportObservation<'source>, AttachedRootValueImportError> {
        use crate::parser::ObservedRootItem;
        use AttachedRootValueImportError as Error;

        let attached = self.associate_complete_root::<ITEMS>().map_err(Error::Association)?;
        let (consumer_unit, source) = attached.iter().flatten().find_map(|entry| match entry.observation {
            ObservedRootItem::Module { declaration, .. } if declaration.name == consumer =>
                entry.child,
            _ => None,
        }).ok_or(Error::InactiveOrMissingConsumer)?;
        let mut module = Module::<6, 0>::empty();
        let syntax = super::Parser::new(source)
            .with_target_layout(self.target)
            .with_source_features(self.features)
            .parse_module_observing_unbound_root_value_import(&mut module, expected_name);
        Ok(AttachedRootValueImportObservation { consumer_unit, syntax })
    }
}

#[cfg(test)]
#[derive(Debug, Eq, PartialEq)]
pub(super) enum AttachedFunctionDeclarationError {
    Association(RootAssociationError),
    InactiveOrMissingOwner,
    Declaration { unit: usize, error: crate::ParseError },
}

#[cfg(test)]
pub(super) struct AttachedPublicFunctionDeclaration<'source, const MAX_PARAMETERS: usize> {
    pub(super) unit: usize,
    pub(super) owner: crate::parser::InspectedModuleDeclaration<'source>,
    pub(super) syntax: crate::parser::PublicFunctionDeclarationSyntax<'source, MAX_PARAMETERS>,
    source: &'source str,
}

#[cfg(test)]
impl<'source> SuppliedSourceSet<'source> {
    pub(super) fn observe_attached_public_function_declaration<
        const ITEMS: usize,
        const MAX_PARAMETERS: usize,
    >(
        &self,
        owner_name: &str,
        span: crate::Span,
        name: &str,
    ) -> Result<AttachedPublicFunctionDeclaration<'source, MAX_PARAMETERS>, AttachedFunctionDeclarationError> {
        use crate::parser::ObservedRootItem;
        use AttachedFunctionDeclarationError as Error;

        let attached = self.associate_complete_root::<ITEMS>().map_err(Error::Association)?;
        let (owner, (unit, source)) = attached.iter().flatten().find_map(|entry| match entry.observation {
            ObservedRootItem::Module { declaration, .. } if declaration.name == owner_name =>
                entry.child.map(|child| (declaration, child)),
            _ => None,
        }).ok_or(Error::InactiveOrMissingOwner)?;
        let syntax = super::Parser::new(source)
            .with_target_layout(self.target)
            .with_source_features(self.features)
            .observe_public_function_declaration::<MAX_PARAMETERS>(span, name)
            .map_err(|error| Error::Declaration { unit, error })?;
        Ok(AttachedPublicFunctionDeclaration { unit, owner, syntax, source })
    }
}

#[cfg(test)]
#[derive(Debug, Eq, PartialEq)]
pub(super) enum AttachedResultArgumentError {
    Function(AttachedFunctionDeclarationError),
    UnsupportedResultShape,
    Candidate { unit: usize, error: crate::ParseError },
    CandidateMismatch(crate::Span),
}

#[cfg(test)]
#[derive(Debug, Eq, PartialEq)]
pub(super) enum LocalResultArgumentScopeError {
    ProviderParse { unit: usize, error: super::CompileError },
    Name { span: crate::Span, error: crate::parser::LocalNominalTypeError },
    DifferentDeclaration(crate::Span),
}

/// Nominal evidence for the arguments of a syntactic Result application.
/// The constructor and the lifetime term still need independent resolution.
#[cfg(test)]
pub(super) struct AttachedResultArgumentEvidence<'source> {
    pub(super) unit: usize,
    pub(super) constructor: crate::parser::TypeRef<'source>,
    pub(super) lifetime_term: crate::parser::TypeRef<'source>,
    pub(super) artifact: crate::parser::PublicNominalTypeCandidate<'source>,
    pub(super) error: crate::parser::PublicNominalTypeCandidate<'source>,
    pub(super) local_scope: Result<
        [crate::parser::PublicDeclarationObservation; 2],
        LocalResultArgumentScopeError,
    >,
}

#[cfg(test)]
impl<'source> SuppliedSourceSet<'source> {
    pub(super) fn observe_attached_result_arguments<const ITEMS: usize>(
        &self,
        owner: &str,
        function_span: crate::Span,
        function: &str,
        declaration_spans: [crate::Span; 2],
    ) -> Result<AttachedResultArgumentEvidence<'source>, AttachedResultArgumentError> {
        use crate::parser::{NominalTypeKind, flat_type_name};
        use AttachedResultArgumentError as Error;

        let observed = self.observe_attached_public_function_declaration::<ITEMS, 1>(
            owner, function_span, function,
        ).map_err(Error::Function)?;
        let application = observed.syntax.function.return_type
            .and_then(|ty| ty.observe_named_type_application::<2>())
            .filter(|application| application.name.text == "Result")
            .ok_or(Error::UnsupportedResultShape)?;
        let [artifact, error] = application.arguments;
        let artifact = artifact.observe_named_type_application::<1>()
            .ok_or(Error::UnsupportedResultShape)?;
        let [lifetime_term] = artifact.arguments;
        if lifetime_term.text != "'_" || flat_type_name(error.text).is_none() {
            return Err(Error::UnsupportedResultShape);
        }
        let [artifact_span, error_span] = declaration_spans;
        let candidate = |name: crate::parser::TypeRef<'source>, span, kind, lifetimes| {
            let declaration = super::Parser::new(observed.source)
                .observe_public_nominal_candidate(observed.owner.name, span, kind, self.target)
                .map_err(|error| Error::Candidate { unit: observed.unit, error })?;
            if declaration.name.text != name.text || declaration.lifetime_parameters != lifetimes {
                return Err(Error::CandidateMismatch(name.span));
            }
            Ok(declaration)
        };
        let artifact = candidate(artifact.name, artifact_span, NominalTypeKind::Record, 1)?;
        let error = candidate(error, error_span, NominalTypeKind::Enum, 0)?;
        let local_scope = prove_local_result_argument_scope(
            SourceSession { source: observed.source, target: self.target, features: self.features },
            observed.unit,
            [artifact, error],
        );
        Ok(AttachedResultArgumentEvidence {
            unit: observed.unit,
            constructor: application.name,
            lifetime_term,
            artifact,
            error,
            local_scope,
        })
    }
}

#[cfg(test)]
#[inline(never)]
fn prove_local_result_argument_scope<'source>(
    session: SourceSession<'source>,
    unit: usize,
    [artifact, error]: [crate::parser::PublicNominalTypeCandidate<'source>; 2],
) -> Result<[crate::parser::PublicDeclarationObservation; 2], LocalResultArgumentScopeError> {
    use LocalResultArgumentScopeError as Error;

    let mut module = Module::<8, 0>::empty();
    let parsed = parse_source_session_into(session, &mut module, None)
        .map_err(|error| Error::ProviderParse { unit, error })?;
    let bind = |candidate: crate::parser::PublicNominalTypeCandidate<'source>| {
        let proof = parsed.module.resolve_public_local_nominal_type(candidate.name.text, candidate.kind)
            .map_err(|error| Error::Name { span: candidate.name.span, error })?;
        if proof.name_span != candidate.name.span {
            return Err(Error::DifferentDeclaration(candidate.name.span));
        }
        Ok(proof)
    };
    Ok([bind(artifact)?, bind(error)?])
}

#[derive(Debug, Eq, PartialEq)]
pub enum RootImportGroupError {
    UnsupportedTarget,
    SourceByteLimit,
    Root(RootTypeExportError),
    InvalidConsumer,
    ConsumerParse(crate::ParseError),
    MissingGroup,
    MissingMember(crate::Span),
    AmbiguousMember(crate::Span),
    ShadowedMember(crate::Span),
}

/// One declaration proved by an explicit import in a closed consumer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BoundRootImport {
    pub(super) import_span: crate::Span,
    pub(super) provider: ResolvedRootExport,
}

impl BoundRootImport {
    pub const fn import_span(&self) -> crate::Span {
        self.import_span
    }

    pub const fn namespace(&self) -> crate::parser::DeclarationNamespace {
        self.provider.declaration.namespace
    }

    pub const fn provider_unit(&self) -> usize {
        self.provider.unit
    }

    pub const fn provider_item(&self) -> usize {
        self.provider.declaration.item
    }
}

/// The complete set of proved import identities, in consumer source order.
#[derive(Debug, Eq, PartialEq)]
pub struct CheckedRootImportGroup {
    pub(super) consumer_unit: usize,
    pub(super) members: [Option<BoundRootImport>; 6],
}

impl CheckedRootImportGroup {
    pub const fn consumer_unit(&self) -> usize {
        self.consumer_unit
    }

    pub fn members(&self) -> impl Iterator<Item = &BoundRootImport> {
        self.members.iter().flatten()
    }
}

/// Check one grouped same-crate import in a supported closed four-unit source set.
pub struct HostedImportGroupCheck<'source> {
    associations: [SourceAssociation<'source>; 3],
    target: TargetLayout,
    features: SourceFeatures<'source>,
    consumer_module: &'source str,
}

impl<'source> HostedImportGroupCheck<'source> {
    /// Validate the target, complete edge metadata and selected consumer before reading any source.
    pub fn new(
        associations: [SourceAssociation<'source>; 3],
        target: TargetLayout,
        features: SourceFeatures<'source>,
        consumer_module: &'source str,
    ) -> Result<Self, RootImportGroupError> {
        use RootImportGroupError as Error;

        validate_hosted_selection(&associations, 4, target, Some(consumer_module))
            .map_err(|error| match error {
                HostedPackageCheckError::UnsupportedTarget => Error::UnsupportedTarget,
                HostedPackageCheckError::InvalidCaller => Error::InvalidConsumer,
                _ => Error::Root(RootTypeExportError::InvalidEdges),
            })?;
        Ok(Self { associations, target, features, consumer_module })
    }

    /// Return identities only after all members of the consumer's group are proved.
    pub fn check(&self, units: [&str; 4]) -> Result<CheckedRootImportGroup, RootImportGroupError> {
        use RootImportGroupError as Error;

        let supplied = SuppliedSourceSet::new::<4, 3, HOSTED_PACKAGE_CHECK_MAX_SOURCE_BYTES>(
            &units, &self.associations, self.target, self.features,
        ).map_err(|error| match error {
            SourceSetError::SourceByteLimit => Error::SourceByteLimit,
            _ => Error::Root(RootTypeExportError::InvalidEdges),
        })?;
        let exports = prove_closed_root_exports::<3>(&supplied).map_err(Error::Root)?;
        let (consumer_unit, consumer) = supplied.child_session(0, self.consumer_module)
            .map_err(|_| Error::InvalidConsumer)?;
        let members = bind_root_import_group(consumer, &exports)?;
        Ok(CheckedRootImportGroup { consumer_unit, members })
    }
}

#[cfg(test)]
pub(super) fn check_closed_root_import_group(
    units: [&str; 4],
    associations: &[SourceAssociation<'_>],
    consumer_module: &str,
    target: TargetLayout,
    features: SourceFeatures<'_>,
) -> Result<CheckedRootImportGroup, RootImportGroupError> {
    let associations = associations.try_into()
        .map_err(|_| RootImportGroupError::Root(RootTypeExportError::InvalidEdges))?;
    HostedImportGroupCheck::new(associations, target, features, consumer_module)?.check(units)
}

#[cfg(test)]
#[derive(Debug, Eq, PartialEq)]
pub(super) enum AttachedRootImportGroupError {
    Association(RootAssociationError),
    Check(RootImportGroupError),
}

#[cfg(test)]
impl<'source> SuppliedSourceSet<'source> {
    /// Plans one grouped import using the completed root and its explicitly attached children.
    /// Every root export must be proved before returning any member identity.
    pub(super) fn check_attached_root_import_group<const ITEMS: usize>(
        &self,
        consumer_module: &str,
    ) -> Result<CheckedRootImportGroup, AttachedRootImportGroupError> {
        use crate::parser::ObservedRootItem;
        use AttachedRootImportGroupError as Error;

        let attached = self.associate_complete_root::<ITEMS>().map_err(Error::Association)?;
        let child_session = |name: &str| {
            attached.iter().flatten().find_map(|entry| match entry.observation {
                ObservedRootItem::Module { declaration, .. } if declaration.name == name =>
                    entry.child.map(|(unit, source)| {
                        (unit, SourceSession { source, target: self.target, features: self.features })
                    }),
                _ => None,
            })
        };
        let (consumer_unit, consumer) = child_session(consumer_module)
            .ok_or(Error::Check(RootImportGroupError::InvalidConsumer))?;
        let exports = attached.iter().flatten().filter_map(|entry| match entry.observation {
            ObservedRootItem::Export(export) => Some(export),
            _ => None,
        });
        let proved = prove_root_exports(exports, |owner| {
            child_session(owner).ok_or(RootTypeExportError::InvalidEdges)
        }).map_err(RootImportGroupError::Root).map_err(Error::Check)?;
        let members = bind_root_import_group(consumer, &proved).map_err(Error::Check)?;
        Ok(CheckedRootImportGroup { consumer_unit, members })
    }
}

#[inline(never)]
fn bind_root_import_group(
    session: SourceSession<'_>,
    exports: &ClosedRootExports<'_>,
) -> Result<[Option<BoundRootImport>; 6], RootImportGroupError> {
    use crate::parser::{DeclarationNamespace, ModuleMember};
    use RootImportGroupError as Error;

    let mut module = Module::<4, 1>::empty();
    let imports = super::Parser::new(session.source)
        .with_target_layout(session.target)
        .with_source_features(session.features)
        .parse_module_observing_same_crate_imports(&mut module)
        .map_err(Error::ConsumerParse)?
        .filter(|imports| imports.grouped)
        .ok_or(Error::MissingGroup)?;

    let mut bound = [None; 6];
    for (slot, import) in bound.iter_mut().zip(imports.names.into_iter().flatten()) {
        let mut candidates = exports.iter().flatten()
            .filter(|(name, _)| *name == import.name);
        let (_, provider) = candidates.next().ok_or(Error::MissingMember(import.name_span))?;
        if candidates.next().is_some() {
            return Err(Error::AmbiguousMember(import.name_span));
        }

        let local_type = module.type_item(import.name);
        let shadows = match provider.declaration.namespace {
            DeclarationNamespace::Type => local_type.is_some(),
            DeclarationNamespace::Value => module.declares_value(import.name)
                || local_type.is_some_and(|(_, item)| {
                    matches!(item, Item::Struct(decl) if decl.has_value_constructor)
                }),
        };
        if shadows || module.members().any(|(_, member)| {
            matches!(member, ModuleMember::Import(alias) if alias.binds_name() && alias.name == import.name)
        }) {
            return Err(Error::ShadowedMember(import.name_span));
        }

        *slot = Some(BoundRootImport { import_span: import.name_span, provider: *provider });
    }
    Ok(bound)
}
