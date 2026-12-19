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
