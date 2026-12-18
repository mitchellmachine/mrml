use super::{CDataLayout, CStructLayout, HostedTargetOs, TargetLayout, scalar_byte_size};
use crate::{
    ExternalRecord, ExternalUnitEnum, IntegerType, expression::array_byte_size,
    parser::flat_type_name,
};

const MAX_ARRAY_DESCRIPTORS: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ArrayDescriptor<'a> {
    crate_name: &'a str,
    name: &'a str,
    element: IntegerType,
    length: u128,
    target: TargetLayout,
}

#[derive(Debug, Eq, PartialEq)]
enum DescriptorError {
    TooMany,
    InvalidName,
    WrongTarget,
    UnsupportedLayout,
    OutOfBounds,
    DuplicateTypeKey,
}

impl<'a> ArrayDescriptor<'a> {
    fn key(self) -> (&'a str, &'a str) {
        (self.crate_name, self.name)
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
struct ArrayDescriptors<'a>(&'a [ArrayDescriptor<'a>]);

impl<'a> ArrayDescriptors<'a> {
    fn validate(
        arrays: &'a [ArrayDescriptor<'a>],
        enums: &[ExternalUnitEnum<'_>],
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
                || enums.iter().any(|item| (item.crate_name, item.declaration.name) == key)
                || records.iter().any(|item| (item.crate_name, item.declaration.name) == key)
            {
                return Err(DescriptorError::DuplicateTypeKey);
            }
        }
        Ok(Self(arrays))
    }

    fn get(&self, crate_name: &str, name: &str) -> Option<ArrayDescriptor<'a>> {
        self.0.iter().copied().find(|item| item.key() == (crate_name, name))
    }

    fn resolve_bound(
        &self,
        module: &crate::Module<'_, 4, 0>,
        local_name: &str,
        target: TargetLayout,
    ) -> Result<Option<ResolvedPrimitiveArray>, DescriptorError> {
        let Some((defining_crate, declaration)) = module.bound_array_alias_key_for_test(local_name)
        else {
            return Ok(None);
        };
        let Some(descriptor) = self.get(defining_crate, declaration) else {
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
    let keys = arrays.map(ArrayDescriptor::key);
    let table = ArrayDescriptors::validate(&arrays, &[], &[], target).unwrap();

    let mut module = crate::Module::<4, 0>::empty();
    module.set_external_array_alias_keys_for_test(&keys).unwrap();
    crate::Parser::new(concat!(
        "use ::dep::Words as A; use ::other::Words as B; ",
        "use ::dep::Signed as S; use ::dep::Empty as Z;",
    ))
    .parse_empty_module_into(&mut module)
    .unwrap();

    let resolve = |name| table.resolve_bound(&module, name, target).unwrap().unwrap();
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
    assert_eq!(table.resolve_bound(&module, "Missing", target), Ok(None));
    assert_eq!(
        table.resolve_bound(&module, "A", TargetLayout::hosted_x86_64(HostedTargetOs::Linux)),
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
    let table = ArrayDescriptors::validate(&arrays, &[], &[], target).unwrap();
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
        ArrayDescriptors::validate(&[array, array], &[], &[], target).unwrap_err(),
        DescriptorError::DuplicateTypeKey,
    );
    assert_eq!(
        ArrayDescriptors::validate(&[array], &[enumeration], &[], target).unwrap_err(),
        DescriptorError::DuplicateTypeKey,
    );
    assert_eq!(
        ArrayDescriptors::validate(&[array], &[], &[record], target).unwrap_err(),
        DescriptorError::DuplicateTypeKey,
    );
    assert_eq!(
        ArrayDescriptors::validate(
            &[array], &[], &[], TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
        )
        .unwrap_err(),
        DescriptorError::WrongTarget,
    );
    assert_eq!(
        ArrayDescriptors::validate(
            &[ArrayDescriptor { name: "self::Words", ..array }], &[], &[], target,
        )
        .unwrap_err(),
        DescriptorError::InvalidName,
    );
    assert_eq!(
        ArrayDescriptors::validate(&[array; MAX_ARRAY_DESCRIPTORS + 1], &[], &[], target)
            .unwrap_err(),
        DescriptorError::TooMany,
    );
    for length in [1u128 << 62, 1u128 << 64] {
        assert_eq!(
            ArrayDescriptors::validate(
                &[ArrayDescriptor { length, ..array }], &[], &[], target,
            )
            .unwrap_err(),
            DescriptorError::OutOfBounds,
        );
    }
}
