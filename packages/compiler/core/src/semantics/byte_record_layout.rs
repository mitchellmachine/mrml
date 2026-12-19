use crate::{Item, Module, StructDeclaration, TargetLayout};

/// Checked layout for a local C-layout record containing only built-in byte fields.
pub(crate) struct CheckedByteRecordLayout<'module, 'source> {
    declaration: &'module StructDeclaration<'source>,
    fields: [(&'source str, usize); 3],
    size: usize,
    alignment: usize,
}

impl<'module, 'source> CheckedByteRecordLayout<'module, 'source> {
    pub(crate) fn resolve<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
        module: &'module Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
        ty: &'source str,
        target: TargetLayout,
    ) -> Option<Self> {
        // Local declarations on this frontend reject lifetime parameters.
        // Imported and unresolved types cannot resolve to a local record.
        let declaration = module.local_record(ty)?;
        if !declaration.c_repr || declaration.repr_transparent
            || declaration.repr_align.is_some() || declaration.repr_pack.is_some()
            || module.items().iter().flatten().any(|item| {
                matches!(item, Item::TraitImplementation(implementation)
                    if module.local_record(implementation.self_type.text)
                        .is_some_and(|owner| core::ptr::eq(owner, declaration)))
            })
        {
            return None;
        }
        let size = declaration.fields().len();
        let alignment = usize::try_from(super::resolve_module_type_alignment(
            module, ty, target, &|_| None,
        )?).ok()?;
        if !matches!(size, 2 | 3)
            || super::resolve_module_type_size(module, ty, target, &|_| None)? != size as u128
            || alignment != 1
        {
            return None;
        }
        let mut fields = [("", 0); 3];
        let mut seen_offsets = [false; 3];
        for (slot, field) in fields.iter_mut().zip(declaration.fields()) {
            let field = field.as_ref()?;
            if field.ty.text != "u8" || module.type_item("u8").is_some()
                || module.imported_primitive("u8").is_some()
                || module.imported_external_type("u8")
            {
                return None;
            }
            let name = field.name?;
            let offset = super::resolve_module_field_offset(module, ty, name, target, &|_| None)?;
            let offset = usize::try_from(offset).ok().filter(|offset| *offset < size)?;
            if seen_offsets[offset] {
                return None;
            }
            seen_offsets[offset] = true;
            *slot = (name, offset);
        }
        Some(Self { declaration, fields, size, alignment })
    }

    pub(crate) const fn declaration(&self) -> &'module StructDeclaration<'source> {
        self.declaration
    }

    pub(crate) const fn size(&self) -> usize {
        self.size
    }

    pub(crate) const fn alignment(&self) -> usize {
        self.alignment
    }

    pub(crate) fn fields(&self) -> &[(&'source str, usize)] {
        &self.fields[..self.size]
    }

    pub(crate) fn field_offset(&self, name: &str) -> Option<usize> {
        self.fields().iter().find(|(field, _)| *field == name).map(|&(_, offset)| offset)
    }
}
