use super::{CompileError, CompileErrorKind, runtime_type_name};
use crate::expression::{
    ClosedRecordBinding, MAX_CLOSED_RECORD_BINDINGS, MAX_CLOSED_RECORD_CONDITION_NODES,
};
use crate::{
    CodegenErrorKind, ExpressionError, ExpressionErrorKind, ExpressionParser, Function,
    FunctionAbi, IntegerType, Item, Lexer, Module, Span, StructDeclaration,
};

// These outcomes describe placement for the checked Windows x64 C layout.
// Two bytes are returned in AX. Three bytes use the hidden result pointer.
pub(super) enum WindowsCRecordValue {
    Direct(u16),
    Indirect([u8; 3]),
}

pub(super) struct WindowsCRecordReturn<'module, 'source> {
    declaration: &'module StructDeclaration<'source>,
    fields: [(&'source str, usize); 3],
    size: usize,
    alignment: usize,
}

struct WindowsCRecordResultSlot<'module, 'source> {
    record: WindowsCRecordReturn<'module, 'source>,
    offset: usize,
    frame_size: usize,
}

impl WindowsCRecordResultSlot<'_, '_> {
    fn field_stack_offset(&self, name: &str) -> Option<usize> {
        let &(_, field_offset) = self.record.fields[..self.record.size]
            .iter()
            .find(|(field, _)| *field == name)?;
        Some(self.offset + field_offset).filter(|offset| *offset < self.frame_size)
    }
}

impl<'module, 'source> WindowsCRecordReturn<'module, 'source> {
    pub(super) fn resolve<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
        module: &'module Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
        function: &Function<'source, MAX_PARAMETERS>,
        format: crate::ObjectFormat,
        target: crate::TargetLayout,
    ) -> Option<Self> {
        if function.abi != FunctionAbi::C
            || !function.has_native_export_name()
            || function.parameter_count() != 0
            || function.naked
        {
            return None;
        }
        Self::resolve_type(module, function.return_type?.text, format, target)
    }

    fn resolve_type<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
        module: &'module Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
        ty: &'source str,
        format: crate::ObjectFormat,
        target: crate::TargetLayout,
    ) -> Option<Self> {
        if format != crate::ObjectFormat::Coff
            || target != crate::TargetLayout::hosted_x86_64(crate::HostedTargetOs::Windows)
        {
            return None;
        }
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
        let alignment = usize::try_from(crate::semantics::resolve_module_type_alignment(
            module, ty, target, &|_| None,
        )?).ok()?;
        if !matches!(size, 2 | 3)
            || crate::semantics::resolve_module_type_size(module, ty, target, &|_| None)? != size as u128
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
            let offset = crate::semantics::resolve_module_field_offset(module, ty, name, target, &|_| None)?;
            let offset = usize::try_from(offset).ok().filter(|offset| *offset < size)?;
            if seen_offsets[offset] {
                return None;
            }
            seen_offsets[offset] = true;
            *slot = (name, offset);
        }
        Some(Self { declaration, fields, size, alignment })
    }

    fn caller_result_slot(self) -> Option<WindowsCRecordResultSlot<'module, 'source>> {
        if self.size != 3 {
            return None;
        }
        // Four register home slots precede caller-owned storage. The incoming
        // return address accounts for eight bytes of the stack alignment.
        const HOME_BYTES: usize = 32;
        const RETURN_ADDRESS_BYTES: usize = 8;
        const STACK_ALIGNMENT: usize = 16;
        let offset = HOME_BYTES.next_multiple_of(self.alignment);
        let frame_size = (offset + self.size + RETURN_ADDRESS_BYTES)
            .next_multiple_of(STACK_ALIGNMENT) - RETURN_ADDRESS_BYTES;
        Some(WindowsCRecordResultSlot { record: self, offset, frame_size })
    }

    pub(super) fn constant_value<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
        &self,
        module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
        function: &Function<'source, MAX_PARAMETERS>,
    ) -> Option<Result<WindowsCRecordValue, CompileError>> {
        let mut lexer = Lexer::new(function.body_expression);
        let mut next = || lexer.next_token().ok();
        let constructor = next()??.value_identifier()?;
        if !module.local_record(constructor.text).is_some_and(|owner| core::ptr::eq(owner, self.declaration))
            || next()??.text != "{"
        {
            return None;
        }
        let mut values = [None; 3];
        let mut mismatch = None;
        for index in 0..self.size {
            let name = next()??.value_identifier()?.text;
            let (_, offset) = self.fields[..self.size].iter().find(|(field, _)| *field == name)?;
            if values[*offset].is_some() || next()??.text != ":" {
                return None;
            }
            let value = next()??;
            values[*offset] = Some(match value.text.parse::<u8>() {
                Ok(byte) => Ok(byte),
                Err(_) if matches!(value.text, "true" | "false") => {
                    mismatch.get_or_insert(value.span);
                    Err(())
                }
                Err(_) => return None,
            });
            let separator = next()??.text;
            if index + 1 < self.size {
                if separator != "," {
                    return None;
                }
            } else if separator != "}" && (separator != "," || next()??.text != "}") {
                return None;
            }
        }
        if next()?.is_some() {
            return None;
        }
        if let Some(span) = mismatch {
            let origin = function.body_expression_span;
            let start = origin.start.checked_add(span.start)?;
            let end = origin.start.checked_add(span.end)?;
            if end > origin.end {
                return None;
            }
            return Some(Err(CompileError {
                kind: CompileErrorKind::Codegen(CodegenErrorKind::ClosedRecordFieldValueTypeMismatch),
                span: Some(Span { start, end }),
            }));
        }
        match values[..self.size] {
            [Some(Ok(first)), Some(Ok(second))] =>
                Some(Ok(WindowsCRecordValue::Direct(u16::from_le_bytes([first, second])))),
            [Some(Ok(first)), Some(Ok(second)), Some(Ok(third))] =>
                Some(Ok(WindowsCRecordValue::Indirect([first, second, third]))),
            _ => None,
        }
    }
}

pub(super) struct WindowsCRecordFieldCall<'source> {
    pub(super) callee: &'source str,
    pub(super) result_offset: usize,
    pub(super) field_offset: usize,
    pub(super) frame_size: usize,
    pub(super) span: Span,
}

#[inline(never)]
pub(super) fn checked_indirect_call<'source, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    function: &Function<'source, MAX_PARAMETERS>,
    format: crate::ObjectFormat,
    target: crate::TargetLayout,
) -> Option<WindowsCRecordFieldCall<'source>> {
    if function.naked || function.parameter_count() != 0 || function.abi != FunctionAbi::C
        || !function.has_native_export_name()
        || !module.items().iter().flatten().any(|item| matches!(item, Item::ForeignCFunction(_)))
    {
        return None;
    }
    let body = function.parse_body::<1>().ok()?;
    if body.statement_count() != 1 || function.return_type?.text != "u8" {
        return None;
    }
    let [Some(local)] = body.locals() else { return None };
    if !local.initialized || local.mutable || module.binding_conflicts_with_value(local.name) {
        return None;
    }
    let initializer = ExpressionParser::<1>::new(local.initializer).parse().ok()?;
    let crate::ExprKind::Call { callee, argument_count: 0, .. } =
        initializer.expression(initializer.root())?.kind
    else {
        return None;
    };
    let Item::ForeignCFunction(callee) = module.value_item(module.value_name(callee)?)? else {
        return None;
    };
    if callee.name == function.object_symbol() {
        return None;
    }
    let descriptor = WindowsCRecordReturn::resolve_type(module, callee.return_type.text, format, target)?;
    if !core::ptr::eq(module.local_record(local.ty?.text)?, descriptor.declaration) {
        return None;
    }
    let slot = descriptor.caller_result_slot()?;
    let mut tail = Lexer::new(body.tail_expression);
    if tail.next_token().ok()??.value_identifier()?.text != local.name
        || tail.next_token().ok()??.text != "."
    {
        return None;
    }
    let field = tail.next_token().ok()??.value_identifier()?;
    let field_offset = slot.field_stack_offset(field.text)?;
    if tail.next_token().ok()?.is_some() {
        return None;
    }
    let start = function.body_expression_span.start;
    Some(WindowsCRecordFieldCall {
        callee: callee.name,
        result_offset: slot.offset,
        field_offset,
        frame_size: slot.frame_size,
        span: Span {
            start: start + local.initializer_span.start,
            end: start + local.initializer_span.end,
        },
    })
}

fn error(start: usize, error: ExpressionError) -> CompileError {
    CompileError {
        kind: CompileErrorKind::Codegen(CodegenErrorKind::Expression(error.kind)),
        span: Some(Span { start: start + error.span.start, end: start + error.span.end }),
    }
}

pub(super) fn fold<'source, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    function: &Function<'source, MAX_PARAMETERS>,
) -> Result<Option<u128>, CompileError> {
    if function.abi != FunctionAbi::C
        || !function.has_native_export_name()
        || function.parameter_count() != 0
        || (module.external_records.iter().all(|record| record.implementation.is_none())
            && !module.items().iter().flatten().any(|item| matches!(item, Item::InherentRecordImpl(_))))
        || !Lexer::new(function.body_expression).next_token().ok().flatten()
            .is_some_and(|token| token.text == "let")
    {
        return Ok(None);
    }
    let Some(result_type) = function.return_type
        .and_then(|ty| IntegerType::from_name(runtime_type_name(module, ty.text)))
        .filter(|ty| ty.bits(64).is_some_and(|bits| bits <= 64))
    else {
        return Ok(None);
    };
    fold_body(module, function, result_type)
}

fn record_type<'module, 'source, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    module: &'module Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    path: &'source str,
) -> Option<&'module StructDeclaration<'source>> {
    module.external_record_declaration(path)
        .filter(|external| external.implementation.is_some())
        .map(|external| &external.declaration)
        .or_else(|| module.local_record(path))
}

#[inline(never)]
fn fold_body<'source, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    function: &Function<'source, MAX_PARAMETERS>,
    result_type: IntegerType,
) -> Result<Option<u128>, CompileError> {
    let Ok(body) = function.parse_body::<MAX_PARAMETERS>() else { return Ok(None) };
    if body.local_count() == 0 || body.statement_count() != body.local_count()
        || !Lexer::new(body.tail_expression).next_token().ok().flatten()
            .is_some_and(|token| token.text == "if")
    {
        return Ok(None);
    }

    let start = function.body_expression_span.start;
    let mut bindings = [None; MAX_CLOSED_RECORD_BINDINGS];
    let mut count = 0;
    for local in body.locals().iter().flatten() {
        if !local.initialized || local.mutable || module.binding_conflicts_with_value(local.name) {
            return Ok(None);
        }
        let Some((path, associated)) = ExpressionParser::<1>::new(local.initializer)
            .parse_associated_constant_path()
            .map_err(|failure| error(start + local.initializer_span.start, failure))?
        else {
            return Ok(None);
        };
        let Some(record) = record_type(module, path) else { return Ok(None) };
        let member = if let Some(external) = module.external_record_declaration(path) {
            external.implementation.as_ref().and_then(|implementation| {
                implementation.constants.iter().flatten()
                    .find(|member| member.public && member.name.text == associated.text)
            })
        } else {
            // A local record with an explicit implementation may require destruction.
            if module.items().iter().flatten().any(|item| {
                matches!(item, Item::TraitImplementation(implementation)
                    if module.local_record(implementation.self_type.text)
                        .is_some_and(|owner| owner.name == record.name))
            }) {
                return Ok(None);
            }
            module.items().iter().flatten().find_map(|item| match item {
                Item::InherentRecordImpl(implementation)
                    if module.local_record(implementation.owner.text)
                        .is_some_and(|owner| owner.name == record.name) =>
                {
                    implementation.constants.iter().flatten()
                        .find(|member| member.name.text == associated.text)
                }
                _ => None,
            })
        };
        let Some(member) = member else {
            return Err(error(start + local.initializer_span.start, ExpressionError {
                kind: ExpressionErrorKind::UnknownInherentConstant,
                span: associated.span,
            }));
        };
        if let Some(ty) = local.ty
            && !record_type(module, ty.text).is_some_and(|owner| core::ptr::eq(owner, record))
        {
            return Err(error(start, ExpressionError {
                kind: ExpressionErrorKind::MismatchedClosedRecord,
                span: ty.span,
            }));
        }
        if local.name == "_" {
            continue;
        }
        let Some(slot) = bindings.get_mut(count) else {
            return Err(error(start, ExpressionError {
                kind: ExpressionErrorKind::NestingLimitExceeded,
                span: local.name_span,
            }));
        };
        *slot = Some(ClosedRecordBinding { local: local.name, field: member.field.text, value: member.value });
        count += 1;
    }
    ExpressionParser::<MAX_CLOSED_RECORD_CONDITION_NODES>::new(body.tail_expression)
        .fold_closed_record_if(&bindings[..count], result_type)
        .map(Some)
        .map_err(|failure| error(start + body.tail_span.start, failure))
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ObjectFormat, ParseErrorKind, TargetLayout, compile_source_function};

    const RECORD: &str = concat!(
        "struct Options { flag: bool } ",
        "type Alias = Options; ",
        "impl self::Options { const ON: Self = Self { flag: true }; } ",
        "impl Alias { pub const OFF: Self = Self { flag: false, }; } ",
        "#[cfg(any())] impl Options { fn disabled(&self) {} } ",
        "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
    );
    const BODY: &str = concat!(
        "{ let on = Alias::ON; let off: self::Options = crate::Alias::OFF; ",
        "if on.flag && !off.flag { 42i32 } else { -1 } }",
    );

    #[test]
    fn windows_indirect_record_result_is_outside_the_register_home_area() {
        let source = concat!(
            "#[repr(C)] struct Reading { level: u8, status: u8, channel: u8 } ",
            "#[repr(C)] struct Pair { first: u8, second: u8 }",
        );
        let module = crate::Parser::new(source).parse_module::<4, 1>().unwrap();
        let target = TargetLayout::hosted_x86_64(crate::HostedTargetOs::Windows);
        let resolve = |name| WindowsCRecordReturn::resolve_type(&module, name, ObjectFormat::Coff, target);
        let slot = resolve("Reading").unwrap().caller_result_slot().unwrap();
        assert_eq!((slot.record.size, slot.record.alignment), (3, 1));
        assert_eq!((slot.offset, slot.frame_size), (32, 40));
        assert_eq!(slot.field_stack_offset("level"), Some(32));
        assert_eq!(slot.field_stack_offset("channel"), Some(34));
        assert_eq!(slot.field_stack_offset("unknown"), None);
        assert!(resolve("Pair").unwrap().caller_result_slot().is_none());
    }

    #[test]
    fn option_layout_uses_a_discriminant_for_imported_integer_records() {
        use crate::{
            CodegenOptions, ExternalRecord, HostedTypeImports, SemanticErrorKind,
            compile_hosted_source_function_with_type_imports,
        };
        const HEADER: &str = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ";
        const BODY: &str = concat!(
            "const SIZE: usize = core::mem::size_of::<Option<Alias>>(); ",
            "const ALIGN: usize = core::mem::align_of::<Option<Alias,>>(); ",
        );
        let target = TargetLayout::X86_64;
        let span = ExternalRecord::parse(
            "library", "#[derive(Clone, Copy)] pub struct Span { start: usize, end: usize }", target,
        ).unwrap();
        let bits = ExternalRecord::parse(
            "library", "#[derive(Clone, Copy)] pub struct Bits { left: bool, right: bool }", target,
        ).unwrap();
        let records = [span, bits];
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let compile = |source: &str| {
                compile_hosted_source_function_with_type_imports::<1024, 256, 12, 4, 8, 32>(
                    source, "answer", format, target, CodegenOptions::CHECKED,
                    HostedTypeImports { unit_enums: &[], records: &records },
                ).map(|(object, _)| object)
            };
            let source = [
                "use library::Span as Alias; ", BODY, HEADER, "{ (SIZE * 10 + ALIGN) as i32 }",
            ].concat();
            assert_eq!(
                compile(&source).unwrap().bytes(),
                compile(&[HEADER, "{ 248 }"].concat()).unwrap().bytes(),
            );
            for prefix in [
                "struct Option; use library::Span as Alias; ",
                "use library::Span as Option; use library::Span as Alias; ",
                "use library::Bits as Alias; ",
            ] {
                let refused = [prefix, BODY, HEADER, "{ SIZE as i32 }"].concat();
                assert_eq!(
                    compile(&refused).unwrap_err().kind,
                    CompileErrorKind::Semantic(SemanticErrorKind::UnsupportedSizeOfType),
                );
            }
        }
    }

    #[test]
    fn imported_record_fields_preserve_enclosing_layout_and_privacy() {
        use crate::{
            CodegenOptions, ExternalRecord, HostedTypeImports, SemanticErrorKind,
            compile_hosted_source_function_with_type_imports,
        };
        const DECLARATION: &str =
            "#[derive(Clone, Copy)] pub struct Pair { low: u16, high: u16 }";
        const IMPORT: &str = "use library::Pair as Foreign; type Alias = Foreign; ";
        const ENTRY: &str = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ";
        let target = TargetLayout::X86_64;
        let records = [ExternalRecord::parse("library", DECLARATION, target).unwrap()];
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let compile = |source: &str| {
                compile_hosted_source_function_with_type_imports::<1024, 256, 12, 4, 8, 32>(
                    source, "answer", format, target, CodegenOptions::CHECKED,
                    HostedTypeImports { unit_enums: &[], records: &records },
                ).map(|(object, _)| object)
            };
            let queries = concat!(
                "const S: usize = core::mem::size_of::<Outer>(); ",
                "const A: usize = core::mem::align_of::<Outer>(); ",
            );
            let default = [
                IMPORT, "struct Outer { first: Alias, second: Foreign } ",
                queries, ENTRY, "{ (S * 10 + A) as i32 }",
            ].concat();
            let c_declaration = "#[repr(C)] struct Outer { tag: u16, item: Alias } ";
            let c_placement = [
                IMPORT, c_declaration, queries,
                "const O: usize = core::mem::offset_of!(Outer, item); ",
                ENTRY, "{ (S * 6 + A * 2 + O) as i32 }",
            ].concat();
            for (source, literal) in [(default, "{ 82 }"), (c_placement, "{ 42 }")] {
                assert_eq!(
                    compile(&source).unwrap().bytes(),
                    compile(&[ENTRY, literal].concat()).unwrap().bytes(),
                );
            }
            let private_offset = [
                IMPORT, c_declaration,
                "const O: usize = core::mem::offset_of!(Outer, item.low); ",
                ENTRY, "{ O as i32 }",
            ].concat();
            assert_eq!(
                compile(&private_offset).unwrap_err().kind,
                CompileErrorKind::Semantic(SemanticErrorKind::UnsupportedOffsetOfField),
            );
        }
    }

    #[test]
    fn imported_private_scalar_records_have_nominal_layouts() {
        use crate::{
            CodegenOptions, ExternalRecord, HostedTypeImports, MAX_HOSTED_EXTERNAL_RECORDS,
            SemanticErrorKind, compile_hosted_source_function_with_type_imports,
        };
        const DECLARATION: &str =
            "#[derive(Clone, Copy)] pub struct Pair { low: u16, high: u16 }";
        const IMPORTS: &str =
            "use first::Pair as Wide; use second::Pair as Narrow; type WideAlias = Wide; ";
        const ENTRY: &str = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32";
        let target = TargetLayout::X86_64;
        let wide = ExternalRecord::parse("first", DECLARATION, target).unwrap();
        let narrow = ExternalRecord::parse(
            "second", "#[derive(Clone, Copy)] pub struct Pair { low: u8, high: u8 }", target,
        ).unwrap();
        let records = [wide, narrow];

        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let compile = |source: &str, records: &[ExternalRecord<'_>]| {
                compile_hosted_source_function_with_type_imports::<1024, 256, 12, 4, 8, 32>(
                    source, "answer", format, target, CodegenOptions::CHECKED,
                    HostedTypeImports { unit_enums: &[], records },
                ).map(|(object, _)| object)
            };
            let dimensions = concat!(
                "const S: usize = core::mem::size_of::<WideAlias>(); ",
                "const A: usize = core::mem::align_of::<[Narrow; 2]>(); ",
            );
            let source = [IMPORTS, dimensions, ENTRY, " { (S * 10 + A + 1) as i32 }"].concat();
            let expected = [ENTRY, " { 42 }"].concat();
            for records in [records, [narrow, wide]] {
                assert_eq!(
                    compile(&source, &records).unwrap().bytes(),
                    compile(&expected, &[]).unwrap().bytes(),
                );
            }
            let private_offset = [
                IMPORTS, "const OFFSET: usize = core::mem::offset_of!(WideAlias, low); ",
                ENTRY, " { OFFSET as i32 }",
            ].concat();
            assert_eq!(
                compile(&private_offset, &records).unwrap_err().kind,
                CompileErrorKind::Semantic(SemanticErrorKind::UnsupportedOffsetOfField),
            );
            let private_literal = [
                IMPORTS, ENTRY, " { let _ = WideAlias { low: 1, high: 2 }; 42 }",
            ].concat();
            assert!(matches!(
                compile(&private_literal, &records).unwrap_err().kind,
                CompileErrorKind::Codegen(_),
            ));
            assert_eq!(
                compile(&expected, &[wide, wide]).unwrap_err().kind,
                CompileErrorKind::Parse(ParseErrorKind::DuplicateExternalTypeInput),
            );
            assert_eq!(
                compile(&expected, &[wide; MAX_HOSTED_EXTERNAL_RECORDS + 1]).unwrap_err().kind,
                CompileErrorKind::Parse(ParseErrorKind::TooManyExternalRecordInputs),
            );
        }
        assert_eq!(
            ExternalRecord::parse(
                "first", &DECLARATION.replace("high: u16", "high: u32"), target,
            ).unwrap_err().kind,
            ParseErrorKind::UnsupportedExternalRecordDeclaration,
        );
    }

    #[test]
    fn hosted_record_imports_resolve_the_ninth_descriptor() {
        use crate::{
            CodegenOptions, ExternalRecord, HostedTypeImports,
            compile_hosted_source_function_with_type_imports,
        };
        const FIRST: &str = "#[derive(Clone, Copy)] pub struct Pair { low: u16, high: u16 }";
        const LAST: &str = "#[derive(Clone, Copy)] pub struct Pair { low: u8, high: u8 }";
        const ENTRY: &str = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ";
        let target = TargetLayout::X86_64;
        let mut records = ["one", "two", "three", "four", "five", "six", "seven", "eight", "nine"]
            .map(|name| ExternalRecord::parse(name, FIRST, target).unwrap());
        records[8] = ExternalRecord::parse("nine", LAST, target).unwrap();
        let source = [
            "use one::Pair as First; use nine::Pair as Last; ",
            "const A: usize = core::mem::size_of::<First>(); ",
            "const B: usize = core::mem::size_of::<Last>(); ",
            ENTRY, "{ (A * 10 + B) as i32 }",
        ].concat();
        let expected = [ENTRY, "{ 42 }"].concat();

        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let compile = |input, records| compile_hosted_source_function_with_type_imports::<
                1024, 256, 8, 1, 2, 32,
            >(
                input, "answer", format, target, CodegenOptions::CHECKED,
                HostedTypeImports { unit_enums: &[], records },
            ).map(|(object, _)| object);
            assert_eq!(
                compile(&source, &records).unwrap().bytes(),
                compile(&expected, &[]).unwrap().bytes(),
            );
        }
    }

    #[test]
    fn imported_records_accept_default_and_three_declared_lifetimes() {
        use crate::{
            CodegenOptions, ExternalRecord, HostedTypeImports, SemanticErrorKind,
            compile_hosted_source_function_with_type_imports,
        };
        const OPTIONS: &str = concat!(
            "#[derive(Clone, Copy, Default)] pub struct Options<'a> { pub items: &'a [Entry<'a>] }",
        );
        const VIEW: &str = concat!(
            "#[derive(Clone, Copy)] pub struct View<'a, 'b, 'c> { ",
            "pub items: &'a [Entry<'b>], pub value: &'c u32 }",
        );
        const ALIASES: &str = concat!(
            "use library::{Options, View}; type Settings = Options<'static>; ",
            "type Label = View<'static, 'static, 'static>; ",
        );
        const ENTRY: &str = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ";
        let target = TargetLayout::X86_64;
        let records = [
            ExternalRecord::parse("library", OPTIONS, target).unwrap(),
            ExternalRecord::parse("library", VIEW, target).unwrap(),
        ];
        assert!(ExternalRecord::parse("library", &VIEW.replace("'b, 'c", "'b, 'c, 'd"), target).is_err());
        assert!(ExternalRecord::parse("library", &OPTIONS.replace("Default", "Default, Default"), target).is_err());
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let compile = |source: &str| compile_hosted_source_function_with_type_imports::<
                1024, 256, 12, 4, 8, 32,
            >(
                source, "answer", format, target, CodegenOptions::CHECKED,
                HostedTypeImports { unit_enums: &[], records: &records },
            ).map(|(object, _)| object);
            let expected = [ENTRY, "{ 42 }"].concat();
            assert_eq!(
                compile(&[ALIASES, &expected].concat()).unwrap().bytes(),
                compile(&expected).unwrap().bytes(),
            );
            let query = [
                ALIASES, "const N: usize = core::mem::size_of::<Settings>(); ", ENTRY, "{ N as i32 }",
            ].concat();
            assert_eq!(
                compile(&query).unwrap_err().kind,
                CompileErrorKind::Semantic(SemanticErrorKind::UnsupportedSizeOfType),
            );
        }
    }

    #[test]
    fn imported_lifetime_records_resolve_explicit_static_arguments() {
        use crate::{
            CodegenOptions, ExternalRecord, HostedTypeImports, SemanticErrorKind,
            compile_hosted_source_function_with_type_imports,
        };
        const DECLARATION: &str = concat!(
            "#[derive(Clone, Copy)] pub struct Borrowed<'a, 'b> { ",
            "items: [Part<'a>; N], chosen: &'b u8 }",
        );
        const ENTRY: &str = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ";
        let target = TargetLayout::X86_64;
        let records = [ExternalRecord::parse("library", DECLARATION, target).unwrap()];

        for descriptor in [
            DECLARATION.replace("'a, 'b", "'a, 'a"),
            DECLARATION.replace("'a, 'b", "'a: 'b, 'b"),
            DECLARATION.replace("'a, 'b", "'a, 'b, 'c"),
            DECLARATION.replace("'a, 'b", "'a, T"),
            DECLARATION.replace("Part<'a>", "Part<'other>"),
            DECLARATION.replace("&'b u8", "&'static u8"),
            DECLARATION.replace("pub struct", "struct"),
        ] {
            assert!(ExternalRecord::parse("library", &descriptor, target).is_err(), "{descriptor}");
        }

        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let compile = |source: &str| compile_hosted_source_function_with_type_imports::<
                1024, 256, 12, 4, 8, 32,
            >(
                source, "answer", format, target, CodegenOptions::CHECKED,
                HostedTypeImports { unit_enums: &[], records: &records },
            ).map(|(object, _)| object);
            let source = |ty, body| [
                "use library::Borrowed as Imported; type Alias = ", ty, "; ", ENTRY, body,
            ].concat();
            let expected = [ENTRY, "{ 42 }"].concat();
            assert_eq!(
                compile(&source("Imported<'static, 'static,>", "{ 42 }")).unwrap().bytes(),
                compile(&expected).unwrap().bytes(),
            );
            for ty in ["Imported", "Imported<'static>", "Imported<'static, 'static, 'static>",
                "Imported<'static, '_>", "Imported<'static, 'other>"]
            {
                assert_eq!(
                    compile(&source(ty, "{ 42 }")).unwrap_err().kind,
                    CompileErrorKind::Semantic(SemanticErrorKind::UnknownScalarTypeAliasTarget),
                    "{ty}",
                );
            }
            let query = concat!(
                "use library::Borrowed as Imported; type Alias = Imported<'static, 'static>; ",
                "const N: usize = core::mem::size_of::<Alias>(); ",
                "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { N as i32 }",
            );
            assert_eq!(
                compile(query).unwrap_err().kind,
                CompileErrorKind::Semantic(SemanticErrorKind::UnsupportedSizeOfType),
            );
            let same_name = concat!(
                "use library::Borrowed as Imported; type Alias = Imported<'static, 'static>; ",
                "struct Borrowed; trait Mark {} impl Mark for Borrowed {} ",
                "fn needs_mark() where Alias: Mark {} ",
                "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }",
            );
            let error = compile(same_name).unwrap_err();
            assert!(matches!(error.kind, CompileErrorKind::TraitImplementation(_)));
            let span = error.span.unwrap();
            assert_eq!(&same_name[span.start..span.end], "Alias");
        }
    }

    #[test]
    fn imported_records_with_named_fields_resolve_without_a_layout() {
        use crate::{
            CodegenOptions, ExternalRecord, HostedTypeImports, SemanticErrorKind,
            compile_hosted_source_function_with_type_imports,
        };

        const DECLARATION: &str = concat!(
            "#[derive(Clone, Copy, Debug, Eq, PartialEq)] ",
            "pub struct Report { pub kind: Kind, pub location: Option<Span> }",
        );
        const IMPORTS: &str = "use library::Report as Imported; type Alias = Imported; ";
        const ENTRY: &str = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32";
        let target = TargetLayout::X86_64;
        let records = [ExternalRecord::parse("library", DECLARATION, target).unwrap()];

        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let compile = |source: &str| {
                compile_hosted_source_function_with_type_imports::<1024, 256, 12, 4, 8, 32>(
                    source, "answer", format, target, CodegenOptions::CHECKED,
                    HostedTypeImports { unit_enums: &[], records: &records },
                ).map(|(object, _)| object)
            };
            let expected = [ENTRY, " { 42 }"].concat();
            assert_eq!(
                compile(&[IMPORTS, &expected].concat()).unwrap().bytes(),
                compile(&expected).unwrap().bytes(),
            );
            assert_eq!(
                compile(&[IMPORTS.replace("Report", "Missing").as_str(), &expected].concat())
                    .unwrap_err().kind,
                CompileErrorKind::Parse(ParseErrorKind::UnsupportedUsePath),
            );
            for name in ["Alias", "*const Alias"] {
                let source = [
                    IMPORTS, "const N: usize = core::mem::size_of::<", name, ">(); ",
                    ENTRY, " { N as i32 }",
                ].concat();
                assert_eq!(
                    compile(&source).unwrap_err().kind,
                    CompileErrorKind::Semantic(SemanticErrorKind::UnsupportedSizeOfType),
                );
            }
            let enclosing = [IMPORTS, "struct Outer { inner: Alias } ", &expected].concat();
            assert_eq!(
                compile(&enclosing).unwrap_err().kind,
                CompileErrorKind::Semantic(SemanticErrorKind::UnsupportedStructFieldType),
            );
        }
    }

    #[test]
    fn imported_record_constants_use_a_public_nominal_type() {
        use crate::{
            CodegenOptions, ExternalRecord, ExternalUnitEnum, HostedTypeImports,
            compile_hosted_source_function_with_type_imports,
        };

        const DECLARATION: &str = concat!(
            "#[derive(Clone, Copy, PartialEq, Eq)] pub struct Options { pub flag: bool } ",
            "impl Options { pub const ON: Self = Self { flag: true }; ",
            "const PRIVATE: Self = Self { flag: false }; }",
        );
        const SOURCE: &str = concat!(
            "use library::{Options as Settings, Mode}; ",
            "type Alias = Settings; struct Other { flag: bool } ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
            "{ let selected: Alias = Settings::ON; if selected.flag { 42 } else { 7 } }",
        );
        let target = TargetLayout::X86_64;
        let external = ExternalRecord::parse("library", DECLARATION, target).unwrap();
        let enum_source = "#[derive(Clone, Copy)] pub enum Mode { Default, Alternate }";
        let unit_enum = ExternalUnitEnum::parse("library", enum_source, target).unwrap();
        let enums = [unit_enum];
        let records = [external];
        let imports = HostedTypeImports { unit_enums: &enums, records: &records };

        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let compile = |source: &str| {
                compile_hosted_source_function_with_type_imports::<1024, 256, 12, 4, 8, 32>(
                    source, "answer", format, target, CodegenOptions::CHECKED, imports,
                ).map(|(object, _)| object)
            };
            let expected = compile_source_function::<1024, 256, 12, 4, 8, 32>(
                "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }",
                "answer", format, target,
            ).unwrap();
            assert_eq!(compile(SOURCE).unwrap().bytes(), expected.bytes());
            assert_eq!(
                compile(&SOURCE.replace("Settings::ON", "Settings::PRIVATE")).unwrap_err().kind,
                CompileErrorKind::Codegen(CodegenErrorKind::Expression(
                    ExpressionErrorKind::UnknownInherentConstant,
                )),
            );
            assert_eq!(
                compile(&SOURCE.replace("selected: Alias", "selected: Other")).unwrap_err().kind,
                CompileErrorKind::Codegen(CodegenErrorKind::Expression(
                    ExpressionErrorKind::MismatchedClosedRecord,
                )),
            );
            assert_eq!(
                compile(&SOURCE.replace(", Mode", ", Missing")).unwrap_err().kind,
                CompileErrorKind::Parse(ParseErrorKind::UnsupportedUsePath),
            );
            let relative = ["struct library; ", SOURCE].concat();
            assert_eq!(
                compile(&relative).unwrap_err().kind,
                CompileErrorKind::Parse(ParseErrorKind::UnsupportedUsePath),
            );
            assert_eq!(
                compile(&relative.replace("use library::", "use ::library::")).unwrap().bytes(),
                expected.bytes(),
            );
        }
        for input in [
            DECLARATION.replace("Clone, Copy, ", ""),
            DECLARATION.replace("pub flag", "flag"),
            DECLARATION.replace("PartialEq, ", ""),
        ] {
            assert_eq!(
                ExternalRecord::parse("library", &input, target).unwrap_err().kind,
                ParseErrorKind::UnsupportedExternalRecordDeclaration,
            );
        }
    }

    #[test]
    fn inherent_boolean_record_constants_fold_only_checked_fields() {
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let compile = |source: &str| {
                compile_source_function::<1024, 256, 12, 4, 8, 32>(
                    source, "answer", format, TargetLayout::X86_64,
                )
            };
            for (from, to, value) in [
                ("on.flag", "on.flag", "42"),
                ("!off.flag", "off.flag", "-1"),
                ("if on.flag", "if (on).flag", "42"),
                ("if on.flag", "if (on.flag == true)", "42"),
            ] {
                let source = [RECORD, BODY].concat().replace(from, to);
                let expected = [RECORD, "{ ", value, " }"].concat();
                assert_eq!(
                    compile(&source).unwrap().bytes(),
                    compile(&expected).unwrap().bytes(),
                    "{source}",
                );
            }

            for (from, to, expected) in [
                ("Alias::ON", "Alias::ABSENT", ExpressionErrorKind::UnknownInherentConstant),
                ("off: self::Options", "off: i32", ExpressionErrorKind::MismatchedClosedRecord),
                ("!off.flag", "!off.absent", ExpressionErrorKind::UnknownClosedRecordField),
                ("on.flag && !off.flag", "true || on", ExpressionErrorKind::UnsupportedClosedRecordCondition),
                ("else { -1 }", "else { 1u8 }", ExpressionErrorKind::UnsupportedClosedRecordBranch),
                ("else { -1 }", "else { 2147483648 }", ExpressionErrorKind::UnsupportedClosedRecordBranch),
            ] {
                let source = [RECORD, BODY].concat().replace(from, to);
                assert_eq!(
                    compile(&source).unwrap_err().kind,
                    CompileErrorKind::Codegen(CodegenErrorKind::Expression(expected)),
                    "{source}",
                );
            }
            for (from, to, expected) in [
                ("const OFF", "const ON", ParseErrorKind::DuplicateInherentConstant),
                ("flag: true", "other: true", ParseErrorKind::UnsupportedInherentRecordField),
                ("flag: bool", "flag: i32", ParseErrorKind::UnsupportedInherentRecordField),
                ("impl Alias", "impl Missing", ParseErrorKind::UnsupportedInherentRecordOwner),
                ("pub const OFF: Self = Self { flag: false, };", "fn method(&self) {}", ParseErrorKind::UnsupportedInherentRecordImpl),
            ] {
                let source = [RECORD, BODY].concat().replace(from, to);
                assert_eq!(
                    compile(&source).unwrap_err().kind,
                    CompileErrorKind::Parse(expected),
                    "{source}",
                );
            }
        }
    }
}
