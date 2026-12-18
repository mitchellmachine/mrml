use super::{CDataLayout, CStructLayout, HostedTargetOs, TargetLayout, scalar_byte_size};
use crate::{
    ExternalRecord, ExternalUnitEnum, IntegerType, expression::array_byte_size,
    parser::flat_type_name,
};

const MAX_ARRAY_DESCRIPTORS: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ArrayDescriptor<'a> {
    pub(crate) crate_name: &'a str,
    pub(crate) name: &'a str,
    pub(crate) element: IntegerType,
    pub(crate) length: u128,
    pub(crate) target: TargetLayout,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum DescriptorError {
    TooMany,
    InvalidName,
    WrongTarget,
    UnsupportedLayout,
    OutOfBounds,
    DuplicateTypeKey,
}

impl<'a> ArrayDescriptor<'a> {
    pub(crate) fn key(self) -> (&'a str, &'a str) {
        (self.crate_name, self.name)
    }

    pub(super) fn layout_for(self, target: TargetLayout) -> Option<CStructLayout> {
        if self.target != target {
            return None;
        }
        self.layout().ok()
    }

    fn layout(self) -> Result<CStructLayout, DescriptorError> {
        ResolvedPrimitiveArray {
            element: self.element,
            count: self.length,
        }
        .layout(self.target)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ResolvedPrimitiveArray {
    element: IntegerType,
    count: u128,
}

impl ResolvedPrimitiveArray {
    fn layout(self, target: TargetLayout) -> Result<CStructLayout, DescriptorError> {
        if target.c_data_layout != CDataLayout::X86_64 || target.operating_system().is_none() {
            return Err(DescriptorError::UnsupportedLayout);
        }
        let element_size = scalar_byte_size(self.element.name(), target.pointer_bits())
            .ok_or(DescriptorError::UnsupportedLayout)?;
        CStructLayout { size: element_size, alignment: element_size }
            .array_layout(|size| array_byte_size(size, self.count, target.pointer_bits()))
            .ok_or(DescriptorError::OutOfBounds)
    }
}

#[derive(Debug)]
pub(crate) struct ArrayDescriptors<'a>(&'a [ArrayDescriptor<'a>]);

impl<'a> ArrayDescriptors<'a> {
    pub(crate) fn validate<'key>(
        arrays: &'a [ArrayDescriptor<'a>],
        mut enum_keys: impl Iterator<Item = (&'key str, &'key str)>,
        records: &[ExternalRecord<'_>],
        target: TargetLayout,
    ) -> Result<Self, DescriptorError> {
        if arrays.len() > MAX_ARRAY_DESCRIPTORS {
            return Err(DescriptorError::TooMany);
        }
        for (index, array) in arrays.iter().copied().enumerate() {
            let (crate_name, name) = array.key();
            if crate_name == "core"
                || flat_type_name(crate_name) != Some((crate_name, false))
                || flat_type_name(name) != Some((name, false))
            {
                return Err(DescriptorError::InvalidName);
            }
            if array.target != target {
                return Err(DescriptorError::WrongTarget);
            }
            array.layout()?;
            let key = array.key();
            if arrays[..index].iter().any(|earlier| earlier.key() == key)
                || records.iter().any(|item| (item.crate_name, item.declaration.name) == key)
            {
                return Err(DescriptorError::DuplicateTypeKey);
            }
        }
        if enum_keys.any(|key| arrays.iter().any(|array| array.key() == key)) {
            return Err(DescriptorError::DuplicateTypeKey);
        }
        Ok(Self(arrays))
    }

    pub(crate) fn as_slice(&self) -> &'a [ArrayDescriptor<'a>] {
        self.0
    }

    fn get(&self, crate_name: &str, name: &str) -> Option<ArrayDescriptor<'a>> {
        self.0.iter().copied().find(|item| item.key() == (crate_name, name))
    }

    fn resolve_bound(
        module: &crate::Module<'_, 4, 0>,
        local_name: &str,
        target: TargetLayout,
    ) -> Result<Option<ResolvedPrimitiveArray>, DescriptorError> {
        let Some(descriptor) = module.bound_array_alias_for_test(local_name) else {
            return Ok(None);
        };
        if descriptor.target != target {
            return Err(DescriptorError::WrongTarget);
        }
        Ok(Some(ResolvedPrimitiveArray {
            element: descriptor.element,
            count: descriptor.length,
        }))
    }
}

const ARRAY_LAYOUT_IMPORT: &str = "use ::dep::Words as Buffer;";

fn windows_array_descriptor() -> ArrayDescriptor<'static> {
    ArrayDescriptor {
        crate_name: "dep",
        name: "Words",
        element: IntegerType::U16,
        length: 3,
        target: TargetLayout::hosted_x86_64(HostedTargetOs::Windows),
    }
}

fn queried_array_layout(
    module: &crate::Module<'_, 1, 0>,
    name: &str,
    target: TargetLayout,
) -> (Option<u128>, Option<u128>) {
    (
        super::resolve_module_type_size(module, name, target, &|_| None),
        super::resolve_module_type_alignment(module, name, target, &|_| None),
    )
}

#[test]
fn local_alias_preserves_installed_array_layout_and_target() {
    let descriptors = [windows_array_descriptor()];
    let windows = descriptors[0].target;
    let linux = TargetLayout::hosted_x86_64(HostedTargetOs::Linux);
    let mut module = crate::Module::<2, 0>::empty();
    module
        .install_external_array_aliases_for_test(&descriptors, windows)
        .unwrap();
    crate::Parser::new("use ::dep::Words as Buffer; type Alias = Buffer;")
        .with_target_layout(windows)
        .parse_empty_module_into(&mut module)
        .unwrap();

    let resolve = |name| {
        super::resolve_imported_array_layout_alias(&module, name)
            .unwrap()
            .unwrap()
    };
    assert_eq!(resolve("Alias"), resolve("Buffer"));
    assert_eq!(resolve("Alias"), descriptors[0]);

    let layout = |name, target| {
        (
            super::resolve_module_type_size(&module, name, target, &|_| None),
            super::resolve_module_type_alignment(&module, name, target, &|_| None),
        )
    };
    let direct = layout("Buffer", windows);
    assert_eq!(direct, (Some(6), Some(2)));
    assert_eq!(layout("Alias", windows), direct);
    assert_eq!(layout("Alias", linux), (None, None));
    assert_eq!(layout("Missing", windows), (None, None));
}

#[test]
fn array_layout_alias_walk_refuses_a_local_cycle() {
    let target = TargetLayout::hosted_x86_64(HostedTargetOs::Windows);
    let module = crate::Parser::new("type Left = Right; type Right = Left;")
        .with_target_layout(target)
        .parse_module::<2, 0>()
        .unwrap();

    assert_eq!(
        super::resolve_imported_array_layout_alias(&module, "Left"),
        Err(crate::SemanticErrorKind::CyclicTypeAlias),
    );
    assert_eq!(
        super::resolve_module_type_size(&module, "Left", target, &|_| None),
        None,
    );
    assert_eq!(
        super::resolve_module_type_alignment(&module, "Left", target, &|_| None),
        None,
    );
}

#[test]
fn installed_array_descriptor_reaches_hosted_layout_queries() {
    let descriptors = [windows_array_descriptor()];
    let windows = descriptors[0].target;
    let mut module = crate::Module::<1, 0>::empty();
    module
        .install_external_array_aliases_for_test(&descriptors, windows)
        .unwrap();
    crate::Parser::new(ARRAY_LAYOUT_IMPORT)
        .with_target_layout(windows)
        .parse_empty_module_into(&mut module)
        .unwrap();

    assert_eq!(queried_array_layout(&module, "Buffer", windows), (Some(6), Some(2)));
    assert_eq!(queried_array_layout(&module, "Missing", windows), (None, None));
}

#[test]
fn absent_array_descriptor_refuses_the_import() {
    let windows = TargetLayout::hosted_x86_64(HostedTargetOs::Windows);
    let mut module = crate::Module::<1, 0>::empty();
    let error = crate::Parser::new(ARRAY_LAYOUT_IMPORT)
        .with_target_layout(windows)
        .parse_empty_module_into(&mut module)
        .unwrap_err();
    assert_eq!(error.kind, crate::ParseErrorKind::UnsupportedUsePath);
}

#[test]
fn installed_array_descriptor_refuses_a_wrong_target_query() {
    let descriptors = [windows_array_descriptor()];
    let windows = descriptors[0].target;
    let linux = TargetLayout::hosted_x86_64(HostedTargetOs::Linux);
    let mut module = crate::Module::<1, 0>::empty();
    module
        .install_external_array_aliases_for_test(&descriptors, windows)
        .unwrap();
    crate::Parser::new(ARRAY_LAYOUT_IMPORT)
        .with_target_layout(windows)
        .parse_empty_module_into(&mut module)
        .unwrap();

    assert_eq!(queried_array_layout(&module, "Buffer", linux), (None, None));
}

#[test]
fn refused_array_descriptor_install_preserves_the_previous_slice() {
    let descriptor = windows_array_descriptor();
    let windows = descriptor.target;
    let linux = TargetLayout::hosted_x86_64(HostedTargetOs::Linux);
    let original = [ArrayDescriptor { crate_name: "other", ..descriptor }];
    let duplicate = [original[0], descriptor];
    let mut module = crate::Module::<1, 0>::empty();
    module.external_unit_enum = Some(
        ExternalUnitEnum::parse("dep", "pub enum Words { First, Second }", windows).unwrap(),
    );
    module
        .install_external_array_aliases_for_test(&original, windows)
        .unwrap();

    assert_eq!(
        module.install_external_array_aliases_for_test(&duplicate, windows),
        Err(DescriptorError::DuplicateTypeKey),
    );
    assert_eq!(module.external_array_aliases_for_test(), &original[..]);

    assert_eq!(
        module.install_external_array_aliases_for_test(&original, linux),
        Err(DescriptorError::WrongTarget),
    );
    assert_eq!(module.external_array_aliases_for_test(), &original[..]);
    assert_eq!(module.item_count(), 0);
}

const IMPORTED_ARRAY_CONSTANTS: &str = concat!(
    "use ::dep::Words as Buffer;\n",
    "const SIZE: usize = core::mem::size_of::<Buffer>();\n",
    "const ALIGN: usize = core::mem::align_of::<Buffer>();\n",
);

const LOCAL_ARRAY_CONSTANTS: &str = concat!(
    "type Buffer = [u16; 3];\n",
    "const SIZE: usize = core::mem::size_of::<Buffer>();\n",
    "const ALIGN: usize = core::mem::align_of::<Buffer>();\n",
);

fn assert_array_constants(module: &crate::Module<'_, 3, 0>, target: TargetLayout) {
    let constants = super::analyze_constants::<2, 16, 3, 0>(module, target).unwrap();
    assert_eq!(
        (
            crate::ConstantResolver::resolve(&constants, "SIZE"),
            crate::ConstantResolver::resolve(&constants, "ALIGN"),
        ),
        (Some(6), Some(2)),
    );
}

#[test]
fn analyzes_constants_for_an_installed_array_descriptor() {
    let descriptors = [windows_array_descriptor()];
    let target = descriptors[0].target;
    let mut module = crate::Module::<3, 0>::empty();
    module
        .install_external_array_aliases_for_test(&descriptors, target)
        .unwrap();
    crate::Parser::new(IMPORTED_ARRAY_CONSTANTS)
        .with_target_layout(target)
        .parse_empty_module_into(&mut module)
        .unwrap();

    assert_array_constants(&module, target);
}

#[test]
fn analyzes_constants_for_the_equivalent_local_array_alias() {
    let target = TargetLayout::hosted_x86_64(HostedTargetOs::Windows);
    let module = crate::Parser::new(LOCAL_ARRAY_CONSTANTS)
        .with_target_layout(target)
        .parse_module::<3, 0>()
        .unwrap();

    assert_array_constants(&module, target);
}

#[test]
fn unsupplied_array_descriptor_refuses_constant_source_before_analysis() {
    let target = TargetLayout::hosted_x86_64(HostedTargetOs::Windows);
    let mut module = crate::Module::<3, 0>::empty();
    let error = crate::Parser::new(IMPORTED_ARRAY_CONSTANTS)
        .with_target_layout(target)
        .parse_empty_module_into(&mut module)
        .unwrap_err();

    assert_eq!(error.kind, crate::ParseErrorKind::UnsupportedUsePath);
    assert_eq!(
        &IMPORTED_ARRAY_CONSTANTS[error.span.start..error.span.end],
        "dep",
    );
}

#[test]
fn wrong_target_array_descriptor_refuses_install_before_constant_analysis() {
    let descriptors = [windows_array_descriptor()];
    let target = TargetLayout::hosted_x86_64(HostedTargetOs::Linux);
    let mut module = crate::Module::<0, 0>::empty();

    assert_eq!(
        module.install_external_array_aliases_for_test(&descriptors, target),
        Err(DescriptorError::WrongTarget),
    );
    assert_eq!(module.item_count(), 0);
}

#[test]
fn local_nested_array_layout_keeps_element_alignment_when_empty() {
    let target = TargetLayout::hosted_x86_64(HostedTargetOs::Windows);
    let module = crate::Parser::new("type Buffer = [u16; 3]; type Empty = [Buffer; 0];")
        .with_target_layout(target)
        .parse_module::<4, 0>()
        .unwrap();
    let unknown = |_: &str| None;
    for (name, size) in [("Buffer", 6), ("Empty", 0)] {
        assert_eq!(super::resolve_module_type_size(&module, name, target, &unknown), Some(size));
        assert_eq!(super::resolve_module_type_alignment(&module, name, target, &unknown), Some(2));
    }
}

#[test]
fn bound_primitive_arrays_keep_shape_and_element_alignment() {
    let target = TargetLayout::hosted_x86_64(HostedTargetOs::Windows);
    let words = ArrayDescriptor {
        crate_name: "dep",
        name: "Words",
        element: IntegerType::U16,
        length: 3,
        target,
    };
    let arrays = [
        words,
        ArrayDescriptor { crate_name: "other", ..words },
        ArrayDescriptor { name: "Signed", element: IntegerType::I16, ..words },
        ArrayDescriptor { name: "Empty", length: 0, ..words },
    ];
    let mut module = crate::Module::<4, 0>::empty();
    module.install_external_array_aliases_for_test(&arrays, target).unwrap();
    crate::Parser::new(concat!(
        "use ::dep::Words as A; use ::other::Words as B; ",
        "use ::dep::Signed as S; use ::dep::Empty as Z;",
    ))
    .parse_empty_module_into(&mut module)
    .unwrap();

    let resolve = |name| ArrayDescriptors::resolve_bound(&module, name, target).unwrap().unwrap();
    let a = resolve("A");
    let signed = resolve("S");
    assert_eq!(a, ResolvedPrimitiveArray { element: IntegerType::U16, count: 3 });
    assert_eq!(a, resolve("B"));
    assert_eq!(signed, ResolvedPrimitiveArray { element: IntegerType::I16, count: 3 });
    assert_ne!(a, signed);
    assert_eq!(a.layout(target).unwrap(), CStructLayout { size: 6, alignment: 2 });
    assert_eq!(signed.layout(target).unwrap(), a.layout(target).unwrap());
    assert_eq!(
        resolve("Z").layout(target).unwrap(),
        CStructLayout { size: 0, alignment: 2 },
    );
    assert_eq!(ArrayDescriptors::resolve_bound(&module, "Missing", target), Ok(None));
    assert_eq!(
        ArrayDescriptors::resolve_bound(&module, "A", TargetLayout::hosted_x86_64(HostedTargetOs::Linux)),
        Err(DescriptorError::WrongTarget),
    );
}

#[test]
fn hosted_array_descriptor_keys_and_bounds() {
    let target = TargetLayout::hosted_x86_64(HostedTargetOs::Windows);
    let array = ArrayDescriptor {
        crate_name: "types",
        name: "Words",
        element: IntegerType::U16,
        length: 3,
        target,
    };
    let arrays = [array, ArrayDescriptor { crate_name: "other", ..array }];
    let table = ArrayDescriptors::validate(&arrays, core::iter::empty(), &[], target).unwrap();
    assert_eq!(table.get("types", "Words"), Some(array));
    assert_eq!(table.get("other", "Words"), Some(arrays[1]));
    assert_eq!(table.get("missing", "Words"), None);
    assert_eq!(array.layout().unwrap(), CStructLayout { size: 6, alignment: 2 });
    assert_eq!(
        (ArrayDescriptor { length: 0, ..array }).layout().unwrap(),
        CStructLayout { size: 0, alignment: 2 },
    );

    let enumeration =
        ExternalUnitEnum::parse("types", "pub enum Words { A, B }", target).unwrap();
    let record = ExternalRecord::parse(
        "types",
        "#[derive(Clone, Copy)] pub struct Words { low: u16, high: u16 }",
        target,
    )
    .unwrap();
    assert_eq!(
        ArrayDescriptors::validate(&[array, array], core::iter::empty(), &[], target).unwrap_err(),
        DescriptorError::DuplicateTypeKey,
    );
    assert_eq!(
        ArrayDescriptors::validate(&[array], core::iter::once((enumeration.crate_name, enumeration.declaration.name)), &[], target).unwrap_err(),
        DescriptorError::DuplicateTypeKey,
    );
    assert_eq!(
        ArrayDescriptors::validate(&[array], core::iter::empty(), &[record], target).unwrap_err(),
        DescriptorError::DuplicateTypeKey,
    );
    assert_eq!(
        ArrayDescriptors::validate(
            &[array], core::iter::empty(), &[], TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
        )
        .unwrap_err(),
        DescriptorError::WrongTarget,
    );
    assert_eq!(
        ArrayDescriptors::validate(
            &[ArrayDescriptor { name: "self::Words", ..array }], core::iter::empty(), &[], target,
        )
        .unwrap_err(),
        DescriptorError::InvalidName,
    );
    assert_eq!(
        ArrayDescriptors::validate(&[array; MAX_ARRAY_DESCRIPTORS + 1], core::iter::empty(), &[], target)
            .unwrap_err(),
        DescriptorError::TooMany,
    );
    for length in [1u128 << 62, 1u128 << 64] {
        assert_eq!(
            ArrayDescriptors::validate(
                &[ArrayDescriptor { length, ..array }], core::iter::empty(), &[], target,
            )
            .unwrap_err(),
            DescriptorError::OutOfBounds,
        );
    }
}
