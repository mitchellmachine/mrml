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
        if self.target.c_data_layout != CDataLayout::X86_64
            || self.target.operating_system().is_none()
        {
            return Err(DescriptorError::UnsupportedLayout);
        }
        // The existing hosted x86-64 scalar C layout aligns these integer types to size.
        let element_size = scalar_byte_size(self.element.name(), self.target.pointer_bits())
            .ok_or(DescriptorError::UnsupportedLayout)?;
        let alignment = element_size;
        let size = array_byte_size(element_size, self.length, self.target.pointer_bits())
            .ok_or(DescriptorError::OutOfBounds)?;
        Ok(CStructLayout { size, alignment })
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
