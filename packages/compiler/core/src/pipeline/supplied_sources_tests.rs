use super::{Item, Module, TargetLayout, parse_source_session_into};
use super::supplied_source_check::{
    SourceSetError, SuppliedSourceSet, ResolvedSourceFunction as FixtureFunction,
    check_declared_package_format_call, check_source_call_with, closed_package_format_root,
    resolve_declared_sibling, resolve_source_function as resolve_fixture_function,
};
use super::SourceAssociation;
use crate::SourceFeatures;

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
    resolve_declared_sibling(
        supplied, caller, callee, argument_count, component.name, generation.name,
    )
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

    let expression = crate::expression::parse_crate_child_call(local.body)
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

fn check_package_format_sibling_call(
    supplied: &SuppliedSourceSet<'_>,
) -> Result<(usize, usize), crate::CodegenErrorKind> {
    check_source_call_with(supplied, "component_resolution", "package_identifier", |caller, callee, count| {
        resolve_package_format_sibling(supplied, caller, callee, count)
    })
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
    let [component, generation] = closed_package_format_root(root).ok_or(unsupported)?;
    if supplied.associations.len() != 2 {
        return Err(unsupported);
    }
    check_declared_package_format_call(supplied, component.name, generation.name)
}
#[test]
fn closed_root_consumes_exact_edges_before_checking_the_real_sibling_call() {
    let (root, _) = PACKAGE_FORMAT_UNITS[0].split_once("pub use ").unwrap();
    assert_eq!(root, "mod component_resolution;\nmod system_generation;\n");
    let [component, generation] = super::Parser::new(root)
        .observe_complete_bare_module_pair()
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

#[test]
fn hosted_package_check_checks_the_real_call_and_refuses_unsupported_inputs() {
    use super::{HostedPackageCheck, HostedPackageCheckError};

    let (root, _) = PACKAGE_FORMAT_UNITS[0].split_once("pub use ").unwrap();
    let [caller, provider] = PACKAGE_FORMAT_ASSOCIATIONS;
    let target = TargetLayout::hosted_x86_64(crate::HostedTargetOs::Windows);
    let features = SourceFeatures::new(&[]).unwrap();
    let units = [root, PACKAGE_FORMAT_UNITS[1], PACKAGE_FORMAT_UNITS[2]];
    let check = HostedPackageCheck::new([provider, caller], target, features).unwrap();
    assert_eq!(check.check(units), Ok((2, 1)));
    let explicit = HostedPackageCheck::for_caller(
        [provider, caller], target, features, "component_resolution::package_identifier",
    ).unwrap();
    assert_eq!(explicit.check(units), Ok((2, 1)));
    let swapped = HostedPackageCheck::new(
        [SourceAssociation { child: 2, ..caller }, SourceAssociation { child: 1, ..provider }],
        target, features,
    ).unwrap();
    assert_eq!(swapped.check([root, units[2], units[1]]), Ok((1, 1)));
    assert_eq!(check.check(PACKAGE_FORMAT_UNITS), Err(HostedPackageCheckError::UnsupportedRoot));
    assert_eq!(
        HostedPackageCheck::new([caller, caller], target, features).err(),
        Some(HostedPackageCheckError::InvalidEdges),
    );
    let same_child = SourceAssociation { child: caller.child, ..provider };
    assert_eq!(
        HostedPackageCheck::new([caller, same_child], target, features).err(),
        Some(HostedPackageCheckError::InvalidEdges),
    );

    assert_eq!(
        HostedPackageCheck::new([provider, caller], TargetLayout::X86_64, features).err(),
        Some(HostedPackageCheckError::UnsupportedTarget),
    );

    let self_provider = PACKAGE_FORMAT_UNITS[2].replacen("pub(crate)", "pub(self)", 1);
    assert_eq!(
        check.check([root, units[1], &self_provider]),
        Err(HostedPackageCheckError::Call(crate::CodegenErrorKind::RuntimeExpressionUnsupported)),
    );
    let wrong_arg = PACKAGE_FORMAT_UNITS[1].replacen("value: &str", "value: bool", 1);
    assert_eq!(
        check.check([root, &wrong_arg, units[2]]),
        Err(HostedPackageCheckError::Call(crate::CodegenErrorKind::RuntimeTypeMismatch)),
    );
}

const NEUTRAL_CHECK_UNITS: [&str; 3] = [
    r#"mod readings;
mod gateway;
"#,
    r#"fn unrelated(value: &str) -> bool { false }
pub(crate) fn sample(value: &str) -> bool { value.is_empty() }
"#,
    r#"fn route(value: &str) -> bool { crate::readings::sample(value) }
fn sample(value: &str) -> bool { false }
"#,
];

#[test]
fn hosted_explicit_caller_checks_the_parser_proven_sibling() {
    use super::{HostedPackageCheck, HostedPackageCheckError as Error};

    let target = TargetLayout::hosted_x86_64(crate::HostedTargetOs::Windows);
    let features = SourceFeatures::new(&[]).unwrap();
    let edges = [
        SourceAssociation { declaring: 0, name: "gateway", child: 2 },
        SourceAssociation { declaring: 0, name: "readings", child: 1 },
    ];
    let [root, provider, caller] = NEUTRAL_CHECK_UNITS;
    let check = HostedPackageCheck::for_caller(edges, target, features, "gateway::route").unwrap();
    assert_eq!(check.check(NEUTRAL_CHECK_UNITS), Ok((1, 1)));
    let [gateway, readings] = edges;
    let reordered = HostedPackageCheck::for_caller(
        [readings, gateway], target, features, "gateway::route",
    ).unwrap();
    assert_eq!(reordered.check(["mod gateway; mod readings;", provider, caller]), Ok((1, 1)));

    assert_eq!(
        check.check(["mod gateway; mod unrelated;", provider, caller]),
        Err(Error::InvalidEdges),
    );
    assert_eq!(
        check.check(["mod gateway; mod readings; pub use readings::sample;", provider, caller]),
        Err(Error::UnsupportedRoot),
    );
    let unsupported = Error::Call(crate::CodegenErrorKind::RuntimeExpressionUnsupported);
    let self_call = "fn route(value: &str) -> bool { crate::gateway::sample(value) }";
    assert_eq!(check.check([root, provider, self_call]), Err(unsupported));
    let duplicate_caller = "fn route(value: &str) -> bool { crate::readings::sample(value) }
fn route(value: &str) -> bool { crate::readings::sample(value) }";
    assert_eq!(check.check([root, provider, duplicate_caller]), Err(unsupported));
    let self_provider = "pub(self) fn sample(value: &str) -> bool { value.is_empty() }";
    assert_eq!(check.check([root, self_provider, caller]), Err(unsupported));

    for selector in ["gateway", "gateway::route::extra", "gateway::fn", " gateway::route", "other::route"] {
        assert_eq!(
            HostedPackageCheck::for_caller(edges, target, features, selector).err(),
            Some(Error::InvalidCaller),
        );
    }
    let duplicated_edge = SourceAssociation { child: 1, ..gateway };
    assert_eq!(
        HostedPackageCheck::for_caller([gateway, duplicated_edge], target, features, "gateway::route").err(),
        Some(Error::InvalidEdges),
    );
}

const THREE_DECLARED_SIBLINGS: [&str; 4] = [
    "mod reserve;\nmod gateway;\nmod readings;\n",
    "pub(crate) fn sample(value: &str) -> bool { true }",
    "fn route(value: &str) -> bool { crate::readings::sample(value) }",
    "fn marker(value: &str) -> bool { false }\npub(crate) fn sample(value: &str) -> bool { value.is_empty() }",
];

#[test]
fn complete_three_declarations_keep_exact_names_and_spans() {
    let root = THREE_DECLARED_SIBLINGS[0];
    let [reserve, gateway, readings] = super::Parser::new(root)
        .observe_complete_bare_modules::<3>()
        .unwrap();
    assert_eq!([reserve.name, gateway.name, readings.name], ["reserve", "gateway", "readings"]);
    assert_eq!(reserve.name_span, crate::Span { start: 4, end: 11 });
    assert_eq!(gateway.name_span, crate::Span { start: 17, end: 24 });
    assert_eq!(readings.name_span, crate::Span { start: 30, end: 38 });
    assert_eq!(readings.span, crate::Span { start: 26, end: 39 });
    assert!(super::Parser::new(root).observe_complete_bare_module_pair().is_none());

    for unsupported in [
        "mod reserve; mod gateway;",
        "mod reserve; mod gateway; mod reserve;",
        "mod reserve; mod gateway; pub mod readings;",
        "mod reserve; mod gateway; mod readings {}",
        "mod reserve; mod gateway; mod readings; mod extra;",
        "mod reserve; mod gateway; mod readings; pub use readings::sample;",
        "mod reserve; mod gateway; mod readings; /// trailing",
        "mod reserve; mod gateway; mod /* hidden */ readings;",
    ] {
        assert!(super::Parser::new(unsupported).observe_complete_bare_modules::<3>().is_none());
    }
}

#[test]
fn three_declared_siblings_select_the_exact_qualified_provider() {
    use super::HostedPackageCheckError as Error;
    use super::supplied_source_check::check_three_declared_siblings;

    let features = SourceFeatures::new(&[]).unwrap();
    let os = crate::HostedTargetOs::Windows;
    let reserve = SourceAssociation { declaring: 0, name: "reserve", child: 1 };
    let gateway = SourceAssociation { declaring: 0, name: "gateway", child: 2 };
    let readings = SourceAssociation { declaring: 0, name: "readings", child: 3 };
    let edges = [readings, reserve, gateway];
    let [root, spare, caller, provider] = THREE_DECLARED_SIBLINGS;
    assert_eq!(check_three_declared_siblings(
        THREE_DECLARED_SIBLINGS, &edges, os, features, "gateway::route",
    ), Ok((3, 1)));
    let alternate = "fn route(value: &str) -> bool { crate::reserve::sample(value) }";
    assert_eq!(check_three_declared_siblings(
        [root, spare, alternate, provider], &[gateway, readings, reserve], os, features, "gateway::route",
    ), Ok((1, 0)));

    let unmatched = SourceAssociation { name: "unmatched", ..readings };
    let shared = SourceAssociation { child: reserve.child, ..readings };
    for invalid_edges in [&[reserve, gateway][..], &[reserve, gateway, unmatched], &[reserve, gateway, shared]] {
        assert_eq!(check_three_declared_siblings(
            THREE_DECLARED_SIBLINGS, invalid_edges, os, features, "gateway::route",
        ), Err(Error::InvalidEdges));
    }

    let unsupported = Error::Call(crate::CodegenErrorKind::RuntimeExpressionUnsupported);
    let unknown_qualifier = "fn route(value: &str) -> bool { crate::unmatched::sample(value) }";
    assert_eq!(check_three_declared_siblings(
        [root, spare, unknown_qualifier, provider], &edges, os, features, "gateway::route",
    ), Err(unsupported));
    let missing_function = "pub(crate) fn other(value: &str) -> bool { false }";
    assert_eq!(check_three_declared_siblings(
        [root, spare, caller, missing_function], &edges, os, features, "gateway::route",
    ), Err(unsupported));

    let over_budget = " ".repeat(super::HOSTED_PACKAGE_CHECK_MAX_SOURCE_BYTES);
    assert_eq!(check_three_declared_siblings(
        [root, spare, caller, &over_budget], &edges, os, features, "gateway::route",
    ), Err(Error::SourceByteLimit));
}

#[test]
fn same_crate_import_requires_one_explicit_public_provider() {
    use super::supplied_source_check::{SameCrateImportError as Error, check_same_crate_value_import};

    let root = "mod online; mod system_release; pub use system_release::parse_system_release;";
    let consumer = "use crate::parse_system_release; pub fn inspect() -> bool { true }";
    let provider = "const SEED: usize = 7; pub fn parse_system_release(value: &str) -> bool { value.is_empty() }";
    let online = SourceAssociation { declaring: 0, name: "online", child: 2 };
    let system = SourceAssociation { declaring: 0, name: "system_release", child: 1 };
    let edges = [online, system];
    let target = TargetLayout::hosted_x86_64(crate::HostedTargetOs::Windows);
    let features = SourceFeatures::new(&[]).unwrap();

    let checked = check_same_crate_value_import(
        [root, provider, consumer], &edges, "online", target, features,
    ).unwrap();
    assert_eq!(checked.consumer_unit, 2);
    assert_eq!((checked.provider_unit, checked.provider_item), (1, 1));
    let name = "parse_system_release";
    let import_start = consumer.find(name).unwrap();
    let provider_start = provider.find(name).unwrap();
    assert_eq!(checked.import_span, crate::Span { start: import_start, end: import_start + name.len() });
    assert_eq!(checked.provider_name_span, crate::Span { start: provider_start, end: provider_start + name.len() });
    assert_eq!(checked.parameter_type, crate::ScalarType::StrReference { mutable: false });
    assert_eq!(checked.result_type, crate::ScalarType::Bool);

    for bad_provider in [
        "pub fn other(value: &str) -> bool { false }",
        "pub(crate) fn parse_system_release(value: &str) -> bool { false }",
        "pub(self) fn parse_system_release(value: &str) -> bool { false }",
        "pub fn parse_system_release(value: &str) -> bool { true }
         fn parse_system_release(value: &str) -> bool { false }",
    ] {
        assert_eq!(check_same_crate_value_import(
            [root, bad_provider, consumer], &edges, "online", target, features,
        ), Err(Error::MissingProvider));
    }
    assert_eq!(check_same_crate_value_import(
        [root, provider, consumer], &[online], "online", target, features,
    ), Err(Error::InvalidEdges));
    let wrong_owner = "mod online; mod system_release; pub use unknown::parse_system_release;";
    assert_eq!(check_same_crate_value_import(
        [wrong_owner, provider, consumer], &edges, "online", target, features,
    ), Err(Error::InvalidEdges));

    let shadowed = "use crate::parse_system_release; fn parse_system_release(value: &str) -> bool { false }";
    assert_eq!(check_same_crate_value_import(
        [root, provider, shadowed], &edges, "online", target, features,
    ), Err(Error::ShadowedImport));
    let refused = "use crate::parse_system_release; mod unsupported;";
    assert!(matches!(check_same_crate_value_import(
        [root, provider, refused], &edges, "online", target, features,
    ), Err(Error::ConsumerParse(_))));
}

#[test]
fn grouped_same_crate_binding_requires_proof_for_every_member() {
    use super::supplied_source_check::{SameCrateImportError as Error, check_same_crate_value_import};

    let root = "mod online; mod system_release; pub use system_release::parse_system_release;";
    let provider = "const SEED: usize = 7; pub fn parse_system_release(value: &str) -> bool { value.is_empty() }";
    let edges = [
        SourceAssociation { declaring: 0, name: "online", child: 2 },
        SourceAssociation { declaring: 0, name: "system_release", child: 1 },
    ];
    let target = TargetLayout::hosted_x86_64(crate::HostedTargetOs::Windows);
    let features = SourceFeatures::new(&[]).unwrap();
    let check = |consumer| {
        check_same_crate_value_import([root, provider, consumer], &edges, "online", target, features)
    };

    let name = "parse_system_release";
    let grouped = "use crate::{parse_system_release,}; pub fn inspect() -> bool { true }";
    let result = check(grouped).unwrap();
    let start = grouped.find(name).unwrap();
    assert_eq!((result.consumer_unit, result.provider_unit, result.provider_item), (2, 1, 1));
    assert_eq!(result.import_span, crate::Span { start, end: start + name.len() });
    assert_eq!(result.parameter_type, crate::ScalarType::StrReference { mutable: false });
    assert_eq!(result.result_type, crate::ScalarType::Bool);

    let mixed = "use crate::{parse_system_release, InterfaceCatalogError};";
    let unproven = "InterfaceCatalogError";
    let start = mixed.find(unproven).unwrap();
    assert_eq!(check(mixed), Err(Error::UnprovenImport(crate::Span { start, end: start + unproven.len() })));

    let shadowed = "use crate::{parse_system_release}; fn parse_system_release(value: &str) -> bool { false }";
    assert_eq!(check(shadowed), Err(Error::ShadowedImport));
    let alias = "use crate::{parse_system_release}; use core::mem::size_of as parse_system_release;";
    assert_eq!(check(alias), Err(Error::ShadowedImport));

    let refused = "use crate::{parse_system_release}; mod unsupported;";
    assert!(matches!(check(refused), Err(Error::ConsumerParse(_))));
}

#[test]
fn closed_root_globs_resolve_the_exact_catalog_type_or_refuse() {
    use super::supplied_source_check::{RootTypeExportError as Error, resolve_closed_root_enum_export};
    use crate::parser::{DeclarationNamespace, PublicDeclarationObservation};

    let root = "mod interface_catalog; mod spare; pub use interface_catalog::*; pub use spare::*;";
    let catalog = "const SEED: usize = 7; pub enum InterfaceCatalogError { Format }";
    let spare = "pub const InterfaceCatalogError: usize = 0; pub enum Other { Format }";
    let edges = [
        SourceAssociation { declaring: 0, name: "spare", child: 1 },
        SourceAssociation { declaring: 0, name: "interface_catalog", child: 2 },
    ];
    let name = "InterfaceCatalogError";
    let target = TargetLayout::hosted_x86_64(crate::HostedTargetOs::Windows);
    let features = SourceFeatures::new(&[]).unwrap();
    let check = |root, spare| resolve_closed_root_enum_export([root, spare, catalog], &edges, name, target, features);

    let found = check(root, spare).unwrap();
    assert_eq!(found.unit, 2);
    let start = catalog.find(name).unwrap();
    assert_eq!(found.declaration, PublicDeclarationObservation {
        item: 1,
        namespace: DeclarationNamespace::Type,
        name_span: crate::Span { start, end: start + name.len() },
    });
    assert_eq!(
        &root[found.export_span.start..found.export_span.end],
        "pub use interface_catalog::*;",
    );

    let competitor = "pub enum InterfaceCatalogError { Other }";
    assert_eq!(
        check(root, competitor),
        Err(Error::AmbiguousType { first_unit: 2, second_unit: 1 }),
    );
    let unexported = "mod interface_catalog; mod spare; pub use spare::*;";
    assert_eq!(check(unexported, spare), Err(Error::MissingType));
    assert_eq!(check(root, "pub type InterfaceCatalogError = u8;"), Err(Error::UnprovenProvider(1)));
    assert!(matches!(check(root, "pub enum Other {"), Err(Error::ProviderParse { unit: 1, .. })));

    let unresolved_glob = "mod interface_catalog; mod spare; pub use interface_catalog::*; pub use absent::*;";
    assert_eq!(check(unresolved_glob, spare), Err(Error::UnsupportedRoot));
    let trailing = "mod interface_catalog; mod spare; pub use interface_catalog::*; const T: u8 = 0;";
    assert_eq!(check(trailing, spare), Err(Error::UnsupportedRoot));
    assert_eq!(resolve_closed_root_enum_export(
        [root, spare, catalog], &edges[..1], name, target, features,
    ), Err(Error::InvalidEdges));
}

const MIXED_PACKAGE_FORMAT_ROOT: &str = concat!(
    "mod interface_catalog; mod online_statement; ",
    "pub use interface_catalog::*; ",
    "pub use online_statement::{ONLINE_STATEMENT_PREFIX, StatementError, UnverifiedUpdateStatement};",
);
const MIXED_CATALOG: &str = "pub enum InterfaceCatalogError { Format }";
const MIXED_STATEMENT: &str = concat!(
    "pub const ONLINE_STATEMENT_PREFIX: usize = 7; ",
    "pub enum StatementError { Format, Channel, Release, Validity, Artifacts } ",
    "pub struct UnverifiedUpdateStatement { tag: u8 }",
);
const MIXED_ROOT_EDGES: [SourceAssociation<'static>; 2] = [
    SourceAssociation { declaring: 0, child: 1, name: "interface_catalog" },
    SourceAssociation { declaring: 0, child: 2, name: "online_statement" },
];

#[test]
fn mixed_root_parses_the_exact_online_statement_group() {
    use crate::parser::RootExportSelection;

    let actual = include_str!("../../../../libraries/package-format/src/lib.rs");
    let prefix = "pub use online_statement::{";
    let start = actual.find(prefix).unwrap();
    let end = start + actual[start..].find(';').unwrap() + 1;
    let (_, [glob, group]) = super::Parser::new(MIXED_PACKAGE_FORMAT_ROOT)
        .observe_closed_root_exports().unwrap();
    assert!(matches!(glob.unwrap().selection, RootExportSelection::Wildcard));
    let group = group.unwrap();
    let RootExportSelection::Named(members) = group.selection else {
        panic!("expected the parsed named group");
    };
    assert_eq!(group.owner, "online_statement");
    let statement = &MIXED_PACKAGE_FORMAT_ROOT[group.span.start..group.span.end];
    assert_eq!(statement, &actual[start..end]);
    for (member, name) in members.into_iter().zip([
        "ONLINE_STATEMENT_PREFIX", "StatementError", "UnverifiedUpdateStatement",
    ]) {
        let member = member.unwrap();
        let begin = member.name_span.start - group.span.start;
        let end = member.name_span.end - group.span.start;
        assert_eq!(member.name, name);
        assert_eq!(&actual[start + begin..start + end], name);
    }
    assert!(super::Parser::new(actual).observe_closed_root_exports().is_none());
    assert_complete_package_format_root(actual);
}

fn assert_complete_package_format_root(source: &str) {
    use crate::{ParseError, ParseErrorKind, Span};
    use crate::parser::{ObservedRootItem, RootExportSelection};

    let items = super::Parser::new(source).observe_complete_non_test_root::<32>().unwrap();
    let expected = [
        ("header", "no_std", 0, 10),
        ("module", "activation", 12, 27),
        ("module", "admission", 28, 42),
        ("module", "component_launch", 43, 64),
        ("module", "component_resolution", 65, 90),
        ("module", "core", 91, 100),
        ("module", "interface_catalog", 101, 123),
        ("module", "release", 124, 136),
        ("module", "runtime_inventory", 137, 159),
        ("module", "system_generation", 160, 182),
        ("module", "system_release", 183, 202),
        ("wildcard", "activation", 204, 226),
        ("wildcard", "admission", 227, 248),
        ("wildcard", "component_launch", 249, 277),
        ("wildcard", "component_resolution", 278, 310),
        ("wildcard", "core", 311, 327),
        ("wildcard", "interface_catalog", 328, 357),
        ("wildcard", "release", 358, 377),
        ("wildcard", "runtime_inventory", 378, 407),
        ("wildcard", "system_generation", 408, 437),
        ("wildcard", "system_release", 438, 464),
        ("module", "online_statement", 465, 486),
        ("named", "online_statement", 487, 582),
        ("inactive", "gigafs_boot_source_fixture", 597, 628),
    ];
    assert_eq!(source.len(), 629);
    assert_eq!(items.iter().flatten().count(), expected.len());
    for (item, expected) in items.into_iter().flatten().zip(expected) {
        let (kind, name, span) = match item {
            ObservedRootItem::NoStd(span) => ("header", "no_std", span),
            ObservedRootItem::Module { declaration, inactive_test_attribute } => {
                assert_eq!(
                    &source[declaration.name_span.start..declaration.name_span.end],
                    declaration.name,
                );
                let kind = if let Some(attribute) = inactive_test_attribute {
                    assert_eq!(attribute, Span { start: 584, end: 596 });
                    assert_eq!(declaration.name_span, Span { start: 601, end: 627 });
                    "inactive"
                } else {
                    "module"
                };
                (kind, declaration.name, declaration.span)
            }
            ObservedRootItem::Export(export) => match export.selection {
                RootExportSelection::Wildcard => ("wildcard", export.owner, export.span),
                RootExportSelection::Named(members) => {
                    for (member, (name, start, end)) in members.into_iter().zip([
                        ("ONLINE_STATEMENT_PREFIX", 514, 537),
                        ("StatementError", 539, 553),
                        ("UnverifiedUpdateStatement", 555, 580),
                    ]) {
                        let member = member.unwrap();
                        assert_eq!(member.name, name);
                        assert_eq!(member.name_span, Span { start, end });
                    }
                    ("named", export.owner, export.span)
                }
            },
        };
        assert_eq!((kind, name, span.start, span.end), expected);
    }
    assert_eq!(
        super::Parser::new(source).parse_module::<1, 0>().err(),
        Some(ParseError { kind: ParseErrorKind::ExpectedItem, span: Span { start: 12, end: 15 } }),
    );
}

#[test]
fn complete_non_test_root_refuses_unsupported_and_over_capacity_input() {
    use crate::{ParseError, ParseErrorKind::*, Span};

    for (source, kind, start, end) in [
        ("mod a; fn unsupported() {}", ExpectedItem, 7, 9),
        ("#[cfg(unix)] mod native;", UnsupportedConfigurationPredicate, 6, 10),
        ("#[cfg(test)] pub mod tests;", ExpectedItem, 13, 16),
        ("#[cfg(test)] mod tests {}", ExpectedSemicolon, 23, 24),
        ("mod a; mod a;", ExpectedItem, 11, 12),
        ("mod a; pub use b::*;", UnsupportedPublicUseTarget, 7, 20),
        ("#[cfg(test)] mod tests; pub use tests::*;", UnsupportedPublicUseTarget, 24, 41),
        ("mod a; pub use a::*; pub use a::*;", UnsupportedPublicUseTarget, 21, 34),
    ] {
        assert_eq!(
            super::Parser::new(source).observe_complete_non_test_root::<4>().err(),
            Some(ParseError { kind, span: Span { start, end } }),
        );
    }

    let root = "mod a; mod b; mod c;";
    assert_eq!(
        super::Parser::new(root).observe_complete_non_test_root::<2>().err(),
        Some(ParseError { kind: TooManyDeclarations, span: Span { start: 14, end: 17 } }),
    );
}


#[test]
fn mixed_root_proves_every_named_member_before_merging() {
    use super::supplied_source_check::{RootTypeExportError as Error, resolve_closed_root_export};
    use crate::parser::{DeclarationNamespace::{Type, Value}, PublicDeclarationObservation};

    let target = TargetLayout::hosted_x86_64(crate::HostedTargetOs::Windows);
    let features = SourceFeatures::new(&[]).unwrap();
    let check = |root, catalog, statement, name, namespace| resolve_closed_root_export(
        [root, catalog, statement], &MIXED_ROOT_EDGES, name, namespace, target, features,
    );
    for (source, unit, item, name, namespace) in [
        (MIXED_CATALOG, 1, 0, "InterfaceCatalogError", Type),
        (MIXED_STATEMENT, 2, 0, "ONLINE_STATEMENT_PREFIX", Value),
        (MIXED_STATEMENT, 2, 1, "StatementError", Type),
        (MIXED_STATEMENT, 2, 2, "UnverifiedUpdateStatement", Type),
    ] {
        let found = check(MIXED_PACKAGE_FORMAT_ROOT, MIXED_CATALOG, MIXED_STATEMENT, name, namespace).unwrap();
        let start = source.find(name).unwrap();
        assert_eq!(found.unit, unit);
        assert_eq!(found.declaration, PublicDeclarationObservation {
            item, namespace, name_span: crate::Span { start, end: start + name.len() },
        });
        let statement = if unit == 1 {
            "pub use interface_catalog::*;"
        } else {
            "pub use online_statement::{ONLINE_STATEMENT_PREFIX, StatementError, UnverifiedUpdateStatement};"
        };
        assert_eq!(&MIXED_PACKAGE_FORMAT_ROOT[found.export_span.start..found.export_span.end], statement);
    }
    assert_eq!(check(
        MIXED_PACKAGE_FORMAT_ROOT, MIXED_CATALOG, MIXED_STATEMENT, "ONLINE_STATEMENT_PREFIX", Type,
    ), Err(Error::MissingType));

    let query_catalog = |root, catalog, statement| {
        check(root, catalog, statement, "InterfaceCatalogError", Type)
    };
    let last = "UnverifiedUpdateStatement";
    let start = MIXED_PACKAGE_FORMAT_ROOT.find(last).unwrap();
    let error = Error::UnprovenNamedMember { unit: 2, span: crate::Span { start, end: start + last.len() } };
    assert_eq!(query_catalog(MIXED_PACKAGE_FORMAT_ROOT, MIXED_CATALOG,
        "pub const ONLINE_STATEMENT_PREFIX: usize = 7; pub enum StatementError { Format }",
    ), Err(error));
    assert_eq!(query_catalog(MIXED_PACKAGE_FORMAT_ROOT,
        "pub enum InterfaceCatalogError { Format } pub enum StatementError { Other }", MIXED_STATEMENT,
    ), Err(Error::AmbiguousType { first_unit: 1, second_unit: 2 }));
    assert_eq!(query_catalog(MIXED_PACKAGE_FORMAT_ROOT,
        "pub enum InterfaceCatalogError { Format } pub const ONLINE_STATEMENT_PREFIX: usize = 8;", MIXED_STATEMENT,
    ), Err(Error::AmbiguousValue { first_unit: 1, second_unit: 2 }));

    let same_spelling_other_namespace =
        "pub enum InterfaceCatalogError { Format } pub const StatementError: usize = 8;";
    assert_eq!(check(
        MIXED_PACKAGE_FORMAT_ROOT, same_spelling_other_namespace, MIXED_STATEMENT, "StatementError", Type,
    ).unwrap().unit, 2);
    assert_eq!(check(
        MIXED_PACKAGE_FORMAT_ROOT, same_spelling_other_namespace, MIXED_STATEMENT, "StatementError", Value,
    ).unwrap().unit, 1);

    for refused in [
        "mod interface_catalog; mod online_statement; pub use interface_catalog::*; pub use online_statement::{StatementError, StatementError};",
        "mod interface_catalog; mod online_statement; pub use interface_catalog::{InterfaceCatalogError}; pub use online_statement::{StatementError};",
        "mod interface_catalog; mod online_statement; pub use interface_catalog::*; pub use online_statement::{StatementError, *};",
    ] {
        assert_eq!(query_catalog(refused, MIXED_CATALOG, MIXED_STATEMENT), Err(Error::UnsupportedRoot));
    }
}

#[test]
fn closed_consumer_group_binds_exact_namespaces_and_refuses_partial_groups() {
    use super::supplied_source_check::{RootImportGroupError as Error, check_closed_root_import_group};
    use crate::parser::DeclarationNamespace::{Type, Value};

    const ROOT: &str = concat!(
        "mod interface_catalog; mod online_statement; mod consumer; ",
        "pub use interface_catalog::*; ",
        "pub use online_statement::{ONLINE_STATEMENT_PREFIX, StatementError, UnverifiedUpdateStatement};",
    );
    let edges = [
        MIXED_ROOT_EDGES[0],
        MIXED_ROOT_EDGES[1],
        SourceAssociation { declaring: 0, child: 3, name: "consumer" },
    ];
    let target = TargetLayout::hosted_x86_64(crate::HostedTargetOs::Windows);
    let features = SourceFeatures::new(&[]).unwrap();
    let check = |catalog, consumer| check_closed_root_import_group(
        [ROOT, catalog, MIXED_STATEMENT, consumer], &edges, "consumer", target, features,
    );

    let consumer = concat!(
        "use crate::{InterfaceCatalogError, ONLINE_STATEMENT_PREFIX, StatementError, UnverifiedUpdateStatement}; ",
        "const InterfaceCatalogError: usize = 5; fn check() -> bool { true }",
    );
    let found = check(MIXED_CATALOG, consumer).unwrap();
    assert_eq!(found.consumer_unit, 3);
    assert_eq!(found.members.iter().flatten().count(), 4);
    for (bound, (source, unit, item, name, namespace)) in found.members.iter().flatten().zip([
        (MIXED_CATALOG, 1, 0, "InterfaceCatalogError", Type),
        (MIXED_STATEMENT, 2, 0, "ONLINE_STATEMENT_PREFIX", Value),
        (MIXED_STATEMENT, 2, 1, "StatementError", Type),
        (MIXED_STATEMENT, 2, 2, "UnverifiedUpdateStatement", Type),
    ]) {
        assert_eq!(&consumer[bound.import_span.start..bound.import_span.end], name);
        let provider = bound.provider;
        assert_eq!((provider.unit, provider.declaration.item, provider.declaration.namespace), (unit, item, namespace));
        let span = provider.declaration.name_span;
        assert_eq!(&source[span.start..span.end], name);
    }

    let member_span = |source: &str, member: &str| {
        let start = source.find(member).unwrap();
        crate::Span { start, end: start + member.len() }
    };
    let missing = "use crate::{InterfaceCatalogError, Absent};";
    assert_eq!(check(MIXED_CATALOG, missing), Err(Error::MissingMember(member_span(missing, "Absent"))));

    let dual_namespace = concat!(
        "pub enum InterfaceCatalogError { Format } ",
        "pub const StatementError: usize = 8;",
    );
    let ambiguous = "use crate::{InterfaceCatalogError, StatementError};";
    assert_eq!(
        check(dual_namespace, ambiguous),
        Err(Error::AmbiguousMember(member_span(ambiguous, "StatementError"))),
    );

    let shadowed = "use crate::{InterfaceCatalogError, ONLINE_STATEMENT_PREFIX}; const ONLINE_STATEMENT_PREFIX: usize = 1;";
    assert_eq!(
        check(MIXED_CATALOG, shadowed),
        Err(Error::ShadowedMember(member_span(shadowed, "ONLINE_STATEMENT_PREFIX"))),
    );
    let incomplete = "use crate::{InterfaceCatalogError, StatementError}; mod unsupported;";
    assert!(matches!(check(MIXED_CATALOG, incomplete), Err(Error::ConsumerParse(_))));
    assert_eq!(
        check(MIXED_CATALOG, "use crate::InterfaceCatalogError;"),
        Err(Error::MissingGroup),
    );
}

#[test]
fn attached_root_group_returns_only_a_complete_import_plan() {
    use super::supplied_source_check::{
        AttachedRootImportGroupError as AttachedError, HOSTED_PACKAGE_CHECK_MAX_SOURCE_BYTES,
        RootImportGroupError as Error, RootTypeExportError, SuppliedSourceSet,
    };
    use crate::parser::DeclarationNamespace::{Type, Value};
    use crate::Span;

    const ROOT: &str = concat!(
        "#![no_std]\n",
        "mod catalog; mod timeline; mod inventory; mod consumer;\n",
        "pub use catalog::*; pub use timeline::*; pub use inventory::{MARKER};\n",
        "#[cfg(test)]\nmod test_support;\n",
    );
    const CATALOG: &str = "const RESERVED: usize = 1; pub enum CatalogError { Format }";
    const TIMELINE: &str = "pub enum GenerationError { Format }";
    const INVENTORY: &str = "pub const MARKER: usize = 3;";
    const CONSUMER: &str = "use crate::{CatalogError, GenerationError, MARKER};";
    let edges = [
        SourceAssociation { declaring: 0, child: 3, name: "inventory" },
        SourceAssociation { declaring: 0, child: 2, name: "consumer" },
        SourceAssociation { declaring: 0, child: 4, name: "catalog" },
        SourceAssociation { declaring: 0, child: 1, name: "timeline" },
    ];
    let target = TargetLayout::hosted_x86_64(crate::HostedTargetOs::Windows);
    let features = SourceFeatures::new(&[]).unwrap();
    let check = |catalog, timeline, consumer| {
        let units = [ROOT, timeline, consumer, INVENTORY, catalog];
        let supplied = SuppliedSourceSet::new::<5, 4, HOSTED_PACKAGE_CHECK_MAX_SOURCE_BYTES>(
            &units, &edges, target, features,
        ).unwrap();
        supplied.check_attached_root_import_group::<9>("consumer")
    };

    let found = check(CATALOG, TIMELINE, CONSUMER).unwrap();
    assert_eq!(found.consumer_unit(), 2);
    assert_eq!(found.members().count(), 3);
    for (bound, (source, unit, item, name, namespace, export)) in found.members().zip([
        (CATALOG, 4, 1, "CatalogError", Type, "pub use catalog::*;"),
        (TIMELINE, 1, 0, "GenerationError", Type, "pub use timeline::*;"),
        (INVENTORY, 3, 0, "MARKER", Value, "pub use inventory::{MARKER};"),
    ]) {
        assert_eq!(
            (bound.provider_unit(), bound.provider_item(), bound.namespace()),
            (unit, item, namespace),
        );
        let import = bound.import_span();
        assert_eq!(&CONSUMER[import.start..import.end], name);
        let declaration = bound.provider.declaration.name_span;
        assert_eq!(&source[declaration.start..declaration.end], name);
        let export_span = bound.provider.export_span;
        assert_eq!(&ROOT[export_span.start..export_span.end], export);
    }

    let missing = "use crate::{CatalogError, Absent};";
    assert_eq!(
        check(CATALOG, TIMELINE, missing),
        Err(AttachedError::Check(Error::MissingMember(Span { start: 26, end: 32 }))),
    );

    let competing_catalog = "pub enum CatalogError { Format } pub const GenerationError: usize = 7;";
    assert_eq!(
        check(competing_catalog, TIMELINE, CONSUMER),
        Err(AttachedError::Check(Error::AmbiguousMember(Span { start: 26, end: 41 }))),
    );

    let incomplete = "pub enum GenerationError { Format } mod unproved;";
    assert!(matches!(
        check(CATALOG, incomplete, "use crate::{CatalogError, MARKER};"),
        Err(AttachedError::Check(Error::Root(RootTypeExportError::ProviderParse { unit: 1, .. }))),
    ));
}

const PACKAGE_FORMAT_ASSOCIATION_UNITS: [&str; 12] = [
    include_str!("../../../../libraries/package-format/src/lib.rs"),
    include_str!("../../../../libraries/package-format/src/system_release.rs"),
    include_str!("../../../../libraries/package-format/src/online_statement.rs"),
    include_str!("../../../../libraries/package-format/src/interface_catalog.rs"),
    include_str!("../../../../libraries/package-format/src/activation.rs"),
    include_str!("../../../../libraries/package-format/src/release.rs"),
    include_str!("../../../../libraries/package-format/src/admission.rs"),
    include_str!("../../../../libraries/package-format/src/runtime_inventory.rs"),
    include_str!("../../../../libraries/package-format/src/core.rs"),
    include_str!("../../../../libraries/package-format/src/component_launch.rs"),
    include_str!("../../../../libraries/package-format/src/system_generation.rs"),
    include_str!("../../../../libraries/package-format/src/component_resolution.rs"),
];

const PACKAGE_FORMAT_ACTIVE_MODULES: [(&str, usize); 11] = [
    ("activation", 4),
    ("admission", 6),
    ("component_launch", 9),
    ("component_resolution", 11),
    ("core", 8),
    ("interface_catalog", 3),
    ("release", 5),
    ("runtime_inventory", 7),
    ("system_generation", 10),
    ("system_release", 1),
    ("online_statement", 2),
];

fn package_format_association_edges() -> [SourceAssociation<'static>; 11] {
    PACKAGE_FORMAT_ACTIVE_MODULES.map(|(name, child)| SourceAssociation {
        declaring: 0,
        name,
        child,
    })
}

#[test]
fn complete_package_format_root_associates_explicit_children_in_source_order() {
    use super::supplied_source_check::HOSTED_PACKAGE_CHECK_MAX_SOURCE_BYTES;
    use crate::parser::ObservedRootItem;

    let units = PACKAGE_FORMAT_ASSOCIATION_UNITS;
    assert_eq!(units[0].len(), 629);
    let target = TargetLayout::hosted_x86_64(crate::HostedTargetOs::Windows);
    let features = SourceFeatures::new(&[]).unwrap();
    let edges = package_format_association_edges();
    let mut reordered = edges;
    reordered.reverse();
    for associations in [&edges, &reordered] {
        let supplied = SuppliedSourceSet::new::<32, 32, HOSTED_PACKAGE_CHECK_MAX_SOURCE_BYTES>(
            &units, associations, target, features,
        ).unwrap();
        let attached = supplied.associate_complete_root::<32>().unwrap();
        assert_eq!(attached.iter().flatten().count(), 24);

        let mut active = PACKAGE_FORMAT_ACTIVE_MODULES.into_iter();
        let mut inactive = 0;
        let mut exports = 0;
        for entry in attached.into_iter().flatten() {
            match entry.observation {
                ObservedRootItem::Module { declaration, inactive_test_attribute: None } => {
                    let (name, expected_unit) = active.next().unwrap();
                    assert_eq!(declaration.name, name);
                    assert_eq!(&units[0][declaration.name_span.start..declaration.name_span.end], name);
                    let (unit, source) = entry.child.unwrap();
                    assert_eq!(unit, expected_unit);
                    assert!(core::ptr::eq(source, units[expected_unit]));
                }
                ObservedRootItem::Module { declaration, inactive_test_attribute: Some(attribute) } => {
                    assert_eq!(declaration.name, "gigafs_boot_source_fixture");
                    assert_eq!(attribute, crate::Span { start: 584, end: 596 });
                    assert!(entry.child.is_none());
                    inactive += 1;
                }
                ObservedRootItem::Export(_) => {
                    assert!(entry.child.is_none());
                    exports += 1;
                }
                ObservedRootItem::NoStd(_) => assert!(entry.child.is_none()),
            }
        }
        assert_eq!(active.next(), None);
        assert_eq!(inactive, 1);
        assert_eq!(exports, 11);
    }
}

#[test]
fn complete_package_format_root_refuses_incomplete_or_invalid_associations() {
    use super::supplied_source_check::{HOSTED_PACKAGE_CHECK_MAX_SOURCE_BYTES, RootAssociationError as Error};
    use crate::Span;

    let units = PACKAGE_FORMAT_ASSOCIATION_UNITS;
    let target = TargetLayout::hosted_x86_64(crate::HostedTargetOs::Windows);
    let features = SourceFeatures::new(&[]).unwrap();
    let edges = package_format_association_edges();
    let check = |units: &[&str], edges: &[SourceAssociation<'_>]| {
        SuppliedSourceSet::new::<32, 32, HOSTED_PACKAGE_CHECK_MAX_SOURCE_BYTES>(
            units, edges, target, features,
        ).unwrap().associate_complete_root::<32>().err()
    };
    assert_eq!(check(&units, &edges[..10]), Some(Error::MissingChild(Span { start: 469, end: 485 })));

    let mut bad = edges;
    bad[10].child = bad[0].child;
    assert_eq!(check(&units, &bad), Some(Error::InvalidRootEdges));

    bad = edges;
    bad[10].declaring = 1;
    assert_eq!(check(&units, &bad), Some(Error::InvalidRootEdges));

    bad = edges;
    bad[10].name = bad[0].name;
    assert_eq!(
        SuppliedSourceSet::new::<32, 32, HOSTED_PACKAGE_CHECK_MAX_SOURCE_BYTES>(
            &units, &bad, target, features,
        ).err(),
        Some(SourceSetError::DuplicateAssociation(10)),
    );

    bad = edges;
    bad[10].child = 0;
    assert_eq!(
        SuppliedSourceSet::new::<32, 32, HOSTED_PACKAGE_CHECK_MAX_SOURCE_BYTES>(
            &units, &bad, target, features,
        ).err(),
        Some(SourceSetError::SelfAssociation(0)),
    );

    bad[10].child = units.len();
    assert_eq!(
        SuppliedSourceSet::new::<32, 32, HOSTED_PACKAGE_CHECK_MAX_SOURCE_BYTES>(
            &units, &bad, target, features,
        ).err(),
        Some(SourceSetError::MissingChildUnit(units.len())),
    );

    let mut extra_units = [""; 13];
    extra_units[..units.len()].copy_from_slice(&units);
    assert_eq!(check(&extra_units, &edges), Some(Error::UnattachedUnit));

    let mut extra_edges = [SourceAssociation { declaring: 0, name: "unknown", child: 12 }; 12];
    extra_edges[..edges.len()].copy_from_slice(&edges);
    assert_eq!(check(&extra_units, &extra_edges), Some(Error::ExtraEdge));
    extra_edges[11].name = "gigafs_boot_source_fixture";
    assert_eq!(
        check(&extra_units, &extra_edges),
        Some(Error::InactiveChild(Span { start: 601, end: 627 })),
    );

    let tiny = ["mod a;", "data"];
    let tiny_edge = [SourceAssociation { declaring: 0, name: "a", child: 1 }];
    assert_eq!(
        SuppliedSourceSet::new::<2, 1, 9>(&tiny, &tiny_edge, target, features).err(),
        Some(SourceSetError::SourceByteLimit),
    );
    let at_limit = SuppliedSourceSet::new::<2, 1, 10>(&tiny, &tiny_edge, target, features).unwrap();
    let attached = at_limit.associate_complete_root::<2>().unwrap();
    assert_eq!(attached[0].unwrap().child, Some((1, "data")));
}

const ALTERNATE_ONLINE_STATEMENT: &str = concat!(
    "pub struct UnverifiedUpdateStatement { tag: u8 }\n",
    "pub const ONLINE_STATEMENT_PREFIX: usize = 7;\n",
    "pub enum StatementError { Format }\n",
    "mod unsupported;",
);

fn prove_package_format_statement_export(
    source: &str,
) -> Result<
    [Option<super::supplied_source_check::ResolvedRootExport>; 4],
    super::supplied_source_check::AttachedNamedExportError,
> {
    use super::supplied_source_check::HOSTED_PACKAGE_CHECK_MAX_SOURCE_BYTES;

    let mut units = PACKAGE_FORMAT_ASSOCIATION_UNITS;
    units[2] = source;
    let edges = package_format_association_edges();
    let target = TargetLayout::hosted_x86_64(crate::HostedTargetOs::Windows);
    let features = SourceFeatures::new(&[]).unwrap();
    let supplied = SuppliedSourceSet::new::<32, 32, HOSTED_PACKAGE_CHECK_MAX_SOURCE_BYTES>(
        &units, &edges, target, features,
    ).unwrap();
    supplied.prove_attached_named_export::<32>("online_statement")
}

#[test]
fn attached_package_root_proves_the_complete_named_statement_export() {
    use crate::parser::{DeclarationNamespace::{Type, Value}, PublicDeclarationObservation};
    use crate::Span;

    let end = ALTERNATE_ONLINE_STATEMENT.find("mod unsupported;").unwrap();
    let complete = &ALTERNATE_ONLINE_STATEMENT[..end];
    let exports = prove_package_format_statement_export(complete).unwrap();
    assert_eq!(exports.iter().flatten().count(), 3);
    for (export, (name, namespace, item)) in exports.into_iter().flatten().zip([
        ("ONLINE_STATEMENT_PREFIX", Value, 1),
        ("StatementError", Type, 2),
        ("UnverifiedUpdateStatement", Type, 0),
    ]) {
        let start = complete.find(name).unwrap();
        assert_eq!(export.unit, 2);
        assert_eq!(export.export_span, Span { start: 487, end: 582 });
        assert_eq!(export.declaration, PublicDeclarationObservation {
            item,
            namespace,
            name_span: Span { start, end: start + name.len() },
        });
    }
}

#[test]
fn attached_package_root_refuses_partial_or_unparsed_statement_exports() {
    use super::supplied_source_check::{AttachedNamedExportError as Error, RootTypeExportError as Proof};
    use crate::{CompileError, CompileErrorKind, ParseErrorKind, Span};

    let signed_provider = PACKAGE_FORMAT_ASSOCIATION_UNITS[2];
    assert_eq!(&signed_provider[148..149], ";");
    assert_eq!(
        prove_package_format_statement_export(signed_provider),
        Err(Error::Proof(Proof::ProviderParse {
            unit: 2,
            error: CompileError {
                kind: CompileErrorKind::Parse(ParseErrorKind::UnsupportedUsePath),
                span: Some(Span { start: 148, end: 149 }),
            },
        })),
    );

    let start = ALTERNATE_ONLINE_STATEMENT.find("pub const ONLINE_STATEMENT_PREFIX").unwrap();
    let end = ALTERNATE_ONLINE_STATEMENT.find("mod unsupported;").unwrap();
    assert_eq!(
        prove_package_format_statement_export(&ALTERNATE_ONLINE_STATEMENT[start..end]),
        Err(Error::Proof(Proof::UnprovenNamedMember {
            unit: 2,
            span: Span { start: 555, end: 580 },
        })),
    );
    assert_eq!(
        prove_package_format_statement_export(ALTERNATE_ONLINE_STATEMENT),
        Err(Error::Proof(Proof::ProviderParse {
            unit: 2,
            error: CompileError {
                kind: CompileErrorKind::Parse(ParseErrorKind::ExpectedItem),
                span: Some(Span { start: end, end: end + 3 }),
            },
        })),
    );
}

fn unbound_root_import_fixture() -> (&'static str, &'static str, crate::Span, crate::ParseError) {
    use crate::{ParseError, ParseErrorKind, Span};
    let source = concat!(
        "use core::primitive::u8;\n",
        "use core::primitive::u16;\n",
        "use crate::parse_system_release;\n",
        "const LIMIT: usize = 7;",
    );
    let name = "parse_system_release";
    let begin = source.find(name).unwrap();
    let end = begin + name.len();
    let expected = ParseError {
        kind: ParseErrorKind::UnsupportedUsePath,
        span: Span { start: end, end: end + 1 },
    };
    (source, name, Span { start: begin, end }, expected)
}

#[test]
fn unbound_root_import_complete() {
    use crate::parser::{ModuleMember, UnboundRootValueImport};
    let (source, name, name_span, _) = unbound_root_import_fixture();
    let mut module = Module::<6, 0>::empty();
    let observed = super::Parser::new(source)
        .parse_module_observing_unbound_root_value_import(&mut module, name);
    assert_eq!(observed.parse_result, Ok(()));
    assert_eq!(observed.request, Some(UnboundRootValueImport {
        name,
        name_span,
    }));
    assert!(module.members().filter_map(|(_, member)| match member {
        ModuleMember::Import(alias) => Some(alias.name),
        _ => None,
    }).eq(["u8", "u16"]));
    assert!(!module.declares_value(name));
}

#[test]
fn unbound_root_import_wrong_name() {
    let (source, _, _, expected) = unbound_root_import_fixture();
    let mut module = Module::<6, 0>::empty();
    let wrong = super::Parser::new(source)
        .parse_module_observing_unbound_root_value_import(&mut module, "other");
    assert_eq!(wrong.request, None);
    assert_eq!(wrong.parse_result, Err(expected));
}

#[test]
fn unbound_root_import_ordinary() {
    let (source, _, _, expected) = unbound_root_import_fixture();
    let mut module = Module::<6, 0>::empty();
    assert_eq!(super::Parser::new(source).parse_empty_module_into(&mut module), Err(expected));
}

#[test]
fn unbound_root_import_legacy() {
    use crate::{ParseError, ParseErrorKind, Span};
    let (source, _, _, _) = unbound_root_import_fixture();
    let mut module = Module::<6, 0>::empty();
    let legacy = super::Parser::new(source).parse_module_observing_same_crate_imports(&mut module);
    assert_eq!(legacy.err(), Some(ParseError {
        kind: ParseErrorKind::UnsupportedUsePath,
        span: Span { start: 4, end: 8 },
    }));
}

#[test]
fn attached_statement_observes_unbound_import_before_the_next_provider_refusal() {
    use super::supplied_source_check::HOSTED_PACKAGE_CHECK_MAX_SOURCE_BYTES;
    use crate::parser::UnboundRootValueImport;
    use crate::{ParseError, ParseErrorKind, Span};

    let units = PACKAGE_FORMAT_ASSOCIATION_UNITS;
    let edges = package_format_association_edges();
    let target = TargetLayout::hosted_x86_64(crate::HostedTargetOs::Windows);
    let features = SourceFeatures::new(&[]).unwrap();
    let supplied = SuppliedSourceSet::new::<32, 32, HOSTED_PACKAGE_CHECK_MAX_SOURCE_BYTES>(
        &units, &edges, target, features,
    ).unwrap();
    let observed = supplied.observe_attached_root_value_import::<32>(
        "online_statement", "parse_system_release",
    ).unwrap();
    assert_eq!(observed.consumer_unit, 2);
    assert_eq!(&units[2][128..148], "parse_system_release");
    assert_eq!(observed.syntax.request, Some(UnboundRootValueImport {
        name: "parse_system_release",
        name_span: Span { start: 128, end: 148 },
    }));
    assert_eq!(&units[2][277..283], "derive");
    assert_eq!(observed.syntax.parse_result, Err(ParseError {
        kind: ParseErrorKind::UnsupportedDeriveExpansion,
        span: Span { start: 277, end: 283 },
    }));
}

#[test]
fn attached_release_declaration_keeps_slice_result_and_lifetime_spans() {
    use super::supplied_source_check::HOSTED_PACKAGE_CHECK_MAX_SOURCE_BYTES;
    use crate::parser::TypeRef;
    use crate::{Lexer, Span};

    let units = PACKAGE_FORMAT_ASSOCIATION_UNITS;
    let edges = package_format_association_edges();
    let target = TargetLayout::hosted_x86_64(crate::HostedTargetOs::Windows);
    let features = SourceFeatures::new(&[]).unwrap();
    let supplied = SuppliedSourceSet::new::<32, 32, HOSTED_PACKAGE_CHECK_MAX_SOURCE_BYTES>(
        &units, &edges, target, features,
    ).unwrap();
    let declaration_span = Span { start: 8974, end: 14714 };
    let observed = supplied.observe_attached_public_function_declaration::<32, 1>(
        "system_release", declaration_span, "parse_system_release",
    ).unwrap();
    assert_eq!(observed.unit, 1);
    assert_eq!(observed.owner.name, "system_release");
    assert_eq!(observed.owner.span, Span { start: 183, end: 202 });
    assert_eq!(observed.syntax.span, declaration_span);

    let function = observed.syntax.function;
    assert!(function.public);
    assert_eq!(function.name, "parse_system_release");
    assert_eq!(function.name_span, Span { start: 8981, end: 9001 });
    assert_eq!(function.body, Span { start: 9073, end: 14714 });
    let [Some(parameter)] = function.parameters() else {
        panic!("expected the declared slice parameter");
    };
    let check_type = |ty: TypeRef<'_>, text: &str, start, end| {
        assert_eq!(ty.text, text);
        assert_eq!(ty.span, Span { start, end });
        assert_eq!(&units[1][start..end], text);
    };
    assert_eq!(parameter.name, "bytes");
    check_type(parameter.ty, "&[u8]", 9009, 9014);
    let slice = parameter.ty.observe_borrowed_slice().unwrap();
    assert_eq!(slice.ampersand, Span { start: 9009, end: 9010 });
    assert_eq!(&units[1][slice.ampersand.start..slice.ampersand.end], "&");
    check_type(slice.slice, "[u8]", 9010, 9014);
    check_type(slice.element, "u8", 9011, 9013);

    let result = function.return_type.unwrap();
    check_type(result, "Result<SystemReleaseArtifact<'_>, SystemReleaseError>", 9019, 9072);
    let application = result.observe_named_type_application::<2>().unwrap();
    check_type(application.name, "Result", 9019, 9025);
    let [artifact, error] = application.arguments;
    check_type(artifact, "SystemReleaseArtifact<'_>", 9026, 9051);
    check_type(error, "SystemReleaseError", 9053, 9071);
    let argument = artifact.observe_named_type_application::<1>().unwrap();
    check_type(argument.name, "SystemReleaseArtifact", 9026, 9047);
    let [lifetime] = argument.arguments;
    check_type(lifetime, "'_", 9048, 9050);
    let mut tokens = Lexer::new(lifetime.text);
    assert_eq!(tokens.next_token().unwrap().unwrap().reference_lifetime_name(), Some("_"));
    assert!(tokens.next_token().unwrap().is_none());
}

#[test]
fn public_function_declaration_syntax_requires_bare_top_level_complete_span() {
    use crate::Span;

    const DECLARATION: &str = "pub fn example(bytes: &[u8]) -> Result<View<'_>, Error> {}";
    let exact = Span { start: 0, end: DECLARATION.len() };
    assert!(super::Parser::new(DECLARATION)
        .observe_public_function_declaration::<1>(exact, "example")
        .is_ok());
    assert!(super::Parser::new(DECLARATION)
        .observe_public_function_declaration::<1>(exact, "other")
        .is_err());
    assert!(super::Parser::new(DECLARATION)
        .observe_public_function_declaration::<1>(Span { start: 0, end: exact.end - 1 }, "example")
        .is_err());

    for (source, prefix) in [
        (
            "mod child { pub fn example(bytes: &[u8]) -> Result<View<'_>, Error> {} }",
            "mod child { ",
        ),
        (
            "#[cfg(test)] pub fn example(bytes: &[u8]) -> Result<View<'_>, Error> {}",
            "#[cfg(test)] ",
        ),
    ] {
        let start = prefix.len();
        let span = Span { start, end: start + DECLARATION.len() };
        assert!(super::Parser::new(source)
            .observe_public_function_declaration::<1>(span, "example")
            .is_err());
    }
}

#[test]
fn attached_release_result_keeps_nominal_candidates_without_a_complete_type_scope() {
    use super::supplied_source_check::{
        HOSTED_PACKAGE_CHECK_MAX_SOURCE_BYTES, LocalResultArgumentScopeError,
    };
    use crate::parser::{NominalTypeKind, TypeRef};
    use crate::{CompileError, CompileErrorKind, ParseErrorKind, Span};

    let units = PACKAGE_FORMAT_ASSOCIATION_UNITS;
    let edges = package_format_association_edges();
    let target = TargetLayout::hosted_x86_64(crate::HostedTargetOs::Windows);
    let features = SourceFeatures::new(&[]).unwrap();
    let supplied = SuppliedSourceSet::new::<32, 32, HOSTED_PACKAGE_CHECK_MAX_SOURCE_BYTES>(
        &units, &edges, target, features,
    ).unwrap();
    let artifact_span = Span { start: 8098, end: 8358 };
    let error_span = Span { start: 890, end: 1224 };
    let evidence = supplied.observe_attached_result_arguments::<32>(
        "system_release",
        Span { start: 8974, end: 14714 },
        "parse_system_release",
        [artifact_span, error_span],
    ).unwrap();

    assert_eq!(evidence.unit, 1);
    assert_eq!(evidence.constructor, TypeRef { text: "Result", span: Span { start: 9019, end: 9025 } });
    assert_eq!(evidence.lifetime_term, TypeRef { text: "'_", span: Span { start: 9048, end: 9050 } });
    assert_eq!(evidence.artifact.name, TypeRef {
        text: "SystemReleaseArtifact", span: Span { start: 8154, end: 8175 },
    });
    assert_eq!(evidence.artifact.declaration, artifact_span);
    assert_eq!(evidence.artifact.kind, NominalTypeKind::Record);
    assert_eq!(evidence.artifact.lifetime_parameters, 1);
    assert_eq!(evidence.error.name, TypeRef {
        text: "SystemReleaseError", span: Span { start: 944, end: 962 },
    });
    assert_eq!(evidence.error.declaration, error_span);
    assert_eq!(evidence.error.kind, NominalTypeKind::Enum);
    assert_eq!(evidence.error.lifetime_parameters, 0);
    assert_eq!(evidence.local_scope, Err(LocalResultArgumentScopeError::ProviderParse {
        unit: 1,
        error: CompileError {
            kind: CompileErrorKind::Parse(ParseErrorKind::UnsupportedUsePath),
            span: Some(Span { start: 207, end: 208 }),
        },
    }));
}

#[test]
fn complete_local_type_scope_proves_only_unique_public_nominal_owners() {
    use crate::parser::{DeclarationNamespace, NominalTypeKind};
    use crate::Span;

    let mut module = Module::<4, 0>::empty();
    super::Parser::new("const View: usize = 1; pub struct View { tag: u8 }")
        .parse_empty_module_into(&mut module).unwrap();
    let proof = module.resolve_public_local_nominal_type("View", NominalTypeKind::Record).unwrap();
    assert_eq!(proof.item, 1);
    assert_eq!(proof.namespace, DeclarationNamespace::Type);
    assert_eq!(proof.name_span, Span { start: 34, end: 38 });
}

#[test]
fn complete_local_type_scope_refuses_unproved_nominal_names() {
    use crate::parser::{LocalNominalTypeError as Error, NominalTypeKind};

    for (source, expected) in [
        ("const View: usize = 1;", Error::Missing),
        ("struct View { tag: u8 }", Error::Private),
        ("pub enum View { Empty }", Error::WrongKind),
        ("pub struct View { tag: u8 } pub struct View { other: u8 }", Error::Duplicate),
        ("use self::Other as View; pub struct Other { tag: u8 } pub struct View { tag: u8 }", Error::Shadowed),
    ] {
        let mut module = Module::<4, 0>::empty();
        super::Parser::new(source).parse_empty_module_into(&mut module).unwrap();
        assert_eq!(module.resolve_public_local_nominal_type("View", NominalTypeKind::Record), Err(expected));
    }
}
