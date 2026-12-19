use super::{Item, Module, SourceSession, TargetLayout, parse_source_session_into};
use crate::SourceFeatures;

#[derive(Clone, Copy)]
struct SourceAssociation<'source> {
    declaring: usize,
    name: &'source str,
    child: usize,
}

#[derive(Debug, Eq, PartialEq)]
enum SourceSetError {
    TooManyUnits,
    TooManyAssociations,
    SourceByteLimit,
    MissingDeclaringUnit(usize),
    MissingChildUnit(usize),
    SelfAssociation(usize),
    DuplicateAssociation(usize),
    MissingAssociation,
}

struct SuppliedSourceSet<'source> {
    units: &'source [&'source str],
    associations: &'source [SourceAssociation<'source>],
    target: TargetLayout,
    features: SourceFeatures<'source>,
}

impl<'source> SuppliedSourceSet<'source> {
    fn new<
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
        for (index, association) in associations.iter().enumerate() {
            if association.declaring >= units.len() {
                return Err(SourceSetError::MissingDeclaringUnit(association.declaring));
            }
            if association.child >= units.len() {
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
        Ok(Self {
            units,
            associations,
            target,
            features,
        })
    }

    fn child_session(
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

// The exact three sources in the Windows package-format sibling fixture.
const PACKAGE_FORMAT_UNITS: [&str; 3] = [
    r#"mod component_resolution;
mod system_generation;
pub use component_resolution::package_identifier_probe;
"#,
    r#"fn package_identifier(value: &str) -> bool {
    crate::system_generation::package_identifier(value)
}

#[mrml_abi::export(version = 1)]
pub fn package_identifier_probe(value: &str) -> bool {
    package_identifier(value)
}
"#,
    r#"pub const MAX_PACKAGE_ID_BYTES: usize = 255;

pub(crate) fn package_identifier(value: &str) -> bool {
    value.len() <= MAX_PACKAGE_ID_BYTES
        && value.starts_with("org.mrml.")
        && value.split('.').all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
                && segment
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_lowercase)
                && segment
                    .as_bytes()
                    .last()
                    .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
}
"#,
];

const PACKAGE_FORMAT_ASSOCIATIONS: [SourceAssociation<'static>; 2] = [
    SourceAssociation { declaring: 0, name: "component_resolution", child: 1 },
    SourceAssociation { declaring: 0, name: "system_generation", child: 2 },
];

const PACKAGE_FORMAT_BYTES: usize =
    PACKAGE_FORMAT_UNITS[0].len() + PACKAGE_FORMAT_UNITS[1].len() + PACKAGE_FORMAT_UNITS[2].len();

fn package_format_source_set<'source>(
    units: &'source [&'source str],
    associations: &'source [SourceAssociation<'source>],
) -> Result<SuppliedSourceSet<'source>, SourceSetError> {
    SuppliedSourceSet::new::<3, 2, PACKAGE_FORMAT_BYTES>(
        units,
        associations,
        TargetLayout::hosted_x86_64(crate::HostedTargetOs::Windows),
        SourceFeatures::new(&[]).unwrap(),
    )
}

#[test]
fn supplied_source_set_parses_the_explicit_package_format_children() {
    let units = PACKAGE_FORMAT_UNITS;
    let [component, generation] = PACKAGE_FORMAT_ASSOCIATIONS;
    let associations = [generation, component];
    let supplied = package_format_source_set(&units, &associations).unwrap();
    for (edge, function_count) in [(component, 2), (generation, 1)] {
        let (unit, session) = supplied.child_session(edge.declaring, edge.name).unwrap();
        assert_eq!(unit, edge.child);
        assert_eq!(session.source, units[unit]);
        let mut module = Module::<2, 1>::empty();
        let parsed = parse_source_session_into(session, &mut module, None).unwrap();
        assert_eq!(parsed.module.item_count(), 2);
        assert_eq!(
            parsed
                .module
                .items()
                .iter()
                .flatten()
                .filter(|item| matches!(item, Item::Function(_)))
                .count(),
            function_count,
        );
    }
}

#[test]
fn supplied_source_set_requires_associations_and_supplied_children() {
    let units = PACKAGE_FORMAT_UNITS;
    let associations = PACKAGE_FORMAT_ASSOCIATIONS;
    let supplied = package_format_source_set(&units, &associations[..1]).unwrap();
    assert_eq!(
        supplied.child_session(0, "system_generation").err(),
        Some(SourceSetError::MissingAssociation),
    );
    assert_eq!(
        supplied.child_session(2, "component_resolution").err(),
        Some(SourceSetError::MissingAssociation),
    );
    assert_eq!(
        package_format_source_set(&units[..2], &associations).err(),
        Some(SourceSetError::MissingChildUnit(2)),
    );
}

#[test]
fn supplied_source_set_rejects_duplicate_keys_and_invalid_owners() {
    let units = PACKAGE_FORMAT_UNITS;
    let component = PACKAGE_FORMAT_ASSOCIATIONS[0];
    for child in [1, 2] {
        let second = SourceAssociation { child, ..component };
        assert_eq!(
            package_format_source_set(&units, &[component, second]).err(),
            Some(SourceSetError::DuplicateAssociation(1)),
        );
    }
    let self_association = SourceAssociation { child: 0, ..component };
    assert_eq!(
        package_format_source_set(&units, &[self_association]).err(),
        Some(SourceSetError::SelfAssociation(0)),
    );
    let missing_declaring = SourceAssociation { declaring: 3, ..component };
    assert_eq!(
        package_format_source_set(&units, &[missing_declaring]).err(),
        Some(SourceSetError::MissingDeclaringUnit(3)),
    );
}

#[test]
fn supplied_source_set_checks_bounds_before_lookup() {
    let units = PACKAGE_FORMAT_UNITS;
    let associations = PACKAGE_FORMAT_ASSOCIATIONS;
    let target = TargetLayout::hosted_x86_64(crate::HostedTargetOs::Windows);
    let features = SourceFeatures::new(&[]).unwrap();
    assert_eq!(
        SuppliedSourceSet::new::<2, 2, PACKAGE_FORMAT_BYTES>(
            &units, &associations, target, features,
        )
        .err(),
        Some(SourceSetError::TooManyUnits),
    );
    assert_eq!(
        SuppliedSourceSet::new::<3, 1, PACKAGE_FORMAT_BYTES>(
            &units, &associations, target, features,
        )
        .err(),
        Some(SourceSetError::TooManyAssociations),
    );
    assert_eq!(
        SuppliedSourceSet::new::<3, 2, { PACKAGE_FORMAT_BYTES - 1 }>(
            &units, &associations, target, features,
        )
        .err(),
        Some(SourceSetError::SourceByteLimit),
    );
}

#[derive(Debug, Eq, PartialEq)]
struct FixtureFunction<'source> {
    unit: usize,
    item: usize,
    body: &'source str,
    parameter_name: &'source str,
    parameter_type: crate::ScalarType,
    return_type: crate::ScalarType,
}

#[inline(never)]
fn resolve_fixture_function<'source>(
    unit: usize,
    session: SourceSession<'source>,
    name: &str,
    argument_count: usize,
    require_crate_visibility: bool,
) -> Option<FixtureFunction<'source>> {
    let target = session.target;
    let mut module = Module::<2, 1>::empty();
    let crate_function = if require_crate_visibility {
        Some(
            super::Parser::new(session.source)
                .with_target_layout(target)
                .with_source_features(session.features)
                .parse_module_observing_crate_function_for_test(&mut module, name)
                .ok()??,
        )
    } else {
        parse_source_session_into(session, &mut module, None).ok()?;
        None
    };
    let constants = super::analyze_constants::<1, 8, 2, 1>(&module, target).ok()?;
    let resolver = super::PipelineResolver { module: &module, constants: &constants, target };
    let function = resolver.local_runtime_function(name, argument_count)?;
    let item = module.items().iter().position(|item| {
        matches!(item, Some(Item::Function(candidate)) if core::ptr::eq(candidate, function))
    })?;
    if crate_function.is_some_and(|observed| observed != (item, function.name_span)) {
        return None;
    }
    let signature = crate::ConstantResolver::resolve_runtime_call::<1>(&resolver, name, argument_count)?;
    Some(FixtureFunction {
        unit,
        item,
        body: function.body_expression,
        parameter_name: function.parameters().first()?.as_ref()?.name,
        parameter_type: signature.parameters[0]?.ty,
        return_type: signature.return_type,
    })
}

fn resolve_package_format_sibling<'source>(
    supplied: &SuppliedSourceSet<'source>,
    caller: usize,
    callee: &str,
    argument_count: usize,
) -> Option<FixtureFunction<'source>> {
    let (&root_source, _) = supplied.units.split_first()?;
    if root_source != PACKAGE_FORMAT_UNITS[0] {
        return None;
    }
    let [Some(component), Some(generation)] = super::inspect_leading_module_declarations(root_source) else {
        return None;
    };
    resolve_declared_package_format_sibling(
        supplied, caller, callee, argument_count, component.name, generation.name,
    )
}

fn resolve_declared_package_format_sibling<'source>(
    supplied: &SuppliedSourceSet<'source>,
    caller: usize,
    callee: &str,
    argument_count: usize,
    component: &str,
    generation: &str,
) -> Option<FixtureFunction<'source>> {
    let (child_name, function_name) = callee.strip_prefix("crate::")?.split_once("::")?;
    if function_name.contains("::") {
        return None;
    }
    let (caller_unit, _) = supplied.child_session(0, component).ok()?;
    if caller_unit != caller || generation != child_name {
        return None;
    }
    let (owner, session) = supplied.child_session(0, generation).ok()?;
    if owner == caller {
        return None;
    }
    resolve_fixture_function(owner, session, function_name, argument_count, true)
}

#[test]
fn supplied_package_format_call_binds_only_the_crate_visible_sibling() {
    let units = PACKAGE_FORMAT_UNITS;
    let associations = PACKAGE_FORMAT_ASSOCIATIONS;
    let supplied = package_format_source_set(&units, &associations).unwrap();
    let (caller, caller_session) = supplied.child_session(0, "component_resolution").unwrap();
    let local = resolve_fixture_function(caller, caller_session, "package_identifier", 1, false)
        .unwrap();
    assert_eq!((local.unit, local.item), (1, 0));
    assert_eq!(local.parameter_type, crate::ScalarType::StrReference { mutable: false });
    assert_eq!(local.return_type, crate::ScalarType::Bool);

    let expression = crate::expression::tests::parse_crate_child_call_for_test(local.body)
        .unwrap();
    let call = expression.expression(expression.root()).unwrap();
    let crate::ExprKind::Call { callee, argument_count, .. } = call.kind else {
        panic!("expected the package-format sibling call");
    };
    assert_eq!(callee, "crate::system_generation::package_identifier");
    assert_eq!(argument_count, 1);

    let sibling = resolve_package_format_sibling(&supplied, caller, callee, argument_count).unwrap();
    assert_eq!((sibling.unit, sibling.item), (2, 1));
    let (_, provider_body) = units[2].split_once("-> bool {").unwrap();
    assert_eq!(sibling.body, provider_body.strip_suffix("}\n").unwrap().trim());
    assert_ne!(sibling.body, local.body);
    assert_eq!(sibling.parameter_type, local.parameter_type);
    assert_eq!(sibling.return_type, local.return_type);

    let missing = package_format_source_set(&units, &associations[..1]).unwrap();
    assert!(resolve_package_format_sibling(&missing, caller, callee, argument_count).is_none());

    let mut self_source = [0; PACKAGE_FORMAT_UNITS[2].len() - 1];
    let (prefix, tail) = units[2].split_once("pub(crate)").unwrap();
    let (before, rest) = self_source.split_at_mut(prefix.len());
    before.copy_from_slice(prefix.as_bytes());
    let (visibility, after) = rest.split_at_mut(b"pub(self)".len());
    visibility.copy_from_slice(b"pub(self)");
    after.copy_from_slice(tail.as_bytes());
    let self_units = [units[0], units[1], core::str::from_utf8(&self_source).unwrap()];
    let self_supplied = package_format_source_set(&self_units, &associations).unwrap();
    let (owner, owner_session) = self_supplied.child_session(0, "system_generation").unwrap();
    assert_eq!(
        resolve_fixture_function(owner, owner_session, "package_identifier", 1, false),
        Some(sibling),
    );
    assert!(resolve_package_format_sibling(&self_supplied, caller, callee, argument_count).is_none());
}

#[inline(never)]
fn check_fixture_caller<const NODES: usize>(
    session: SourceSession<'_>,
    local: &FixtureFunction<'_>,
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

fn check_package_format_sibling_call(
    supplied: &SuppliedSourceSet<'_>,
) -> Result<(usize, usize), crate::CodegenErrorKind> {
    check_package_format_call_with(supplied, |caller, callee, count| {
        resolve_package_format_sibling(supplied, caller, callee, count)
    })
}

fn check_package_format_call_with<'source>(
    supplied: &SuppliedSourceSet<'source>,
    resolve_sibling: impl FnOnce(usize, &str, usize) -> Option<FixtureFunction<'source>>,
) -> Result<(usize, usize), crate::CodegenErrorKind> {
    let unsupported = crate::CodegenErrorKind::RuntimeExpressionUnsupported;
    let (caller, session) = supplied.child_session(0, "component_resolution").map_err(|_| unsupported)?;
    let local = resolve_fixture_function(caller, session, "package_identifier", 1, false)
        .ok_or(unsupported)?;
    let tree = crate::expression::tests::parse_crate_child_call_for_test(local.body)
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
    let (_, session) = supplied.child_session(0, "component_resolution").map_err(|_| unsupported)?;
    check_fixture_caller(session, &local, &tree, bound)
}

#[test]
fn supplied_package_format_qualified_call_uses_the_runtime_type_checker() {
    let units = PACKAGE_FORMAT_UNITS;
    let associations = PACKAGE_FORMAT_ASSOCIATIONS;
    let supplied = package_format_source_set(&units, &associations).unwrap();
    assert_eq!(check_package_format_sibling_call(&supplied), Ok((2, 1)));

    let unsupported = crate::CodegenErrorKind::RuntimeExpressionUnsupported;
    let missing = package_format_source_set(&units, &associations[..1]).unwrap();
    assert_eq!(check_package_format_sibling_call(&missing), Err(unsupported));

    let original = associations[1];
    let conflicting = SourceAssociation { child: 1, ..original };
    assert_eq!(
        package_format_source_set(&units, &[original, conflicting]).err(),
        Some(SourceSetError::DuplicateAssociation(1)),
    );

    let mut self_source = [0; PACKAGE_FORMAT_UNITS[2].len() - 1];
    let (prefix, suffix) = units[2].split_once("pub(crate)").unwrap();
    let (before, rest) = self_source.split_at_mut(prefix.len());
    before.copy_from_slice(prefix.as_bytes());
    let (visibility, after) = rest.split_at_mut(b"pub(self)".len());
    visibility.copy_from_slice(b"pub(self)");
    after.copy_from_slice(suffix.as_bytes());
    let self_units = [units[0], units[1], core::str::from_utf8(&self_source).unwrap()];
    let self_supplied = package_format_source_set(&self_units, &associations).unwrap();
    assert_eq!(check_package_format_sibling_call(&self_supplied), Err(unsupported));

    let mut bad_caller = [0; PACKAGE_FORMAT_UNITS[1].len()];
    bad_caller.copy_from_slice(units[1].as_bytes());
    let parameter_type = units[1].find("&str").unwrap();
    bad_caller[parameter_type..parameter_type + b"bool".len()].copy_from_slice(b"bool");
    let bad_units = [units[0], core::str::from_utf8(&bad_caller).unwrap(), units[2]];
    let bad_supplied = package_format_source_set(&bad_units, &associations).unwrap();
    assert_eq!(
        check_package_format_sibling_call(&bad_supplied),
        Err(crate::CodegenErrorKind::RuntimeTypeMismatch),
    );
}

fn check_closed_package_format_sibling_call(
    supplied: &SuppliedSourceSet<'_>,
) -> Result<(usize, usize), crate::CodegenErrorKind> {
    let unsupported = crate::CodegenErrorKind::RuntimeExpressionUnsupported;
    let [root, _, _] = supplied.units else {
        return Err(unsupported);
    };
    let [component, generation] = super::Parser::new(root)
        .observe_complete_bare_module_pair_for_test()
        .ok_or(unsupported)?;
    if (component.name, generation.name) != ("component_resolution", "system_generation")
        || supplied.associations.len() != 2
    {
        return Err(unsupported);
    }
    check_package_format_call_with(supplied, |caller, callee, count| {
        resolve_declared_package_format_sibling(
            supplied, caller, callee, count, component.name, generation.name,
        )
    })
}

#[test]
fn closed_root_consumes_exact_edges_before_checking_the_real_sibling_call() {
    let (root, _) = PACKAGE_FORMAT_UNITS[0].split_once("pub use ").unwrap();
    assert_eq!(root, "mod component_resolution;\nmod system_generation;\n");
    let [component, generation] = super::Parser::new(root)
        .observe_complete_bare_module_pair_for_test()
        .unwrap();
    assert_eq!(component.name_span, crate::Span { start: 4, end: 24 });
    assert_eq!(component.span, crate::Span { start: 0, end: 25 });
    assert_eq!(generation.name_span, crate::Span { start: 30, end: 47 });
    assert_eq!(generation.span, crate::Span { start: 26, end: 48 });
    let units = [root, PACKAGE_FORMAT_UNITS[1], PACKAGE_FORMAT_UNITS[2]];
    let [caller, provider] = PACKAGE_FORMAT_ASSOCIATIONS;
    let associations = [provider, caller];
    let supplied = package_format_source_set(&units, &associations).unwrap();
    assert_eq!(check_closed_package_format_sibling_call(&supplied), Ok((2, 1)));

    let unsupported = crate::CodegenErrorKind::RuntimeExpressionUnsupported;
    let missing = package_format_source_set(&units, &associations[1..]).unwrap();
    assert_eq!(check_closed_package_format_sibling_call(&missing), Err(unsupported));
    assert_eq!(
        package_format_source_set(&units, &[caller, caller]).err(),
        Some(SourceSetError::DuplicateAssociation(1)),
    );
    let duplicate_child = SourceAssociation { child: caller.child, ..provider };
    let shared_child = [caller, duplicate_child];
    let supplied_alias = package_format_source_set(&units, &shared_child).unwrap();
    assert_eq!(check_closed_package_format_sibling_call(&supplied_alias), Err(unsupported));

    for root in [
        PACKAGE_FORMAT_UNITS[0],
        "mod component_resolution; mod system_generation; mod extra;",
        "mod component_resolution; mod component_resolution;",
        "mod component_resolution;",
        "mod component_resolution; pub mod system_generation;",
        "mod component_resolution; mod system_generation {}",
        "mod component_resolution; mod system_generation; /// trailing doc comment",
    ] {
        let units = [root, PACKAGE_FORMAT_UNITS[1], PACKAGE_FORMAT_UNITS[2]];
        let supplied = package_format_source_set(&units, &associations).unwrap();
        assert_eq!(check_closed_package_format_sibling_call(&supplied), Err(unsupported), "{root}");
    }
}
