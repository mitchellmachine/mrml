use super::{CompileError, CompileErrorKind, runtime_type_name};
use crate::expression::{
    ClosedEnumName, ClosedEnumType, ClosedEnumVariant, MAX_CLOSED_ENUM_BINDINGS,
};
use crate::semantics::{ResolvedSourceType, resolve_module_type_name};
use crate::{
    CodegenErrorKind, EnumDeclaration, ExpressionError, ExpressionErrorKind, ExpressionParser,
    Function, FunctionAbi, IntegerType, Item, Lexer, Module, Span,
};

fn declaration<'module, 'source, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    module: &'module Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    path: &'source str,
) -> Option<(ClosedEnumName<'source>, &'module EnumDeclaration<'source>)> {
    if let Some(external) = module.external_unit_enum_declaration(path) {
        return external.derives_copy.then_some((ClosedEnumName::External {
            crate_name: external.crate_name,
            enum_name: external.declaration.name,
        }, &external.declaration));
    }
    let ResolvedSourceType::Enum(declaration) = resolve_module_type_name(module, path).ok()? else {
        return None;
    };
    // The closed path has no calls or destruction. A local enum with
    // an explicit implementation stays with the general compiler.
    let has_implementation = module.items().iter().flatten().any(|item| {
        let Item::TraitImplementation(implementation) = item else { return false };
        matches!(
            resolve_module_type_name(module, implementation.self_type.text),
            Ok(ResolvedSourceType::Enum(owner)) if owner.name == declaration.name
        )
    });
    (!has_implementation).then_some((ClosedEnumName::Local(declaration.name), declaration))
}

fn resolve_variant<'source, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    path: &'source str,
    variant: &str,
) -> Option<ClosedEnumVariant<'source>> {
    let (name, enumeration) = declaration(module, path)?;
    let variant = enumeration.native_byte_variant(variant)?;
    let field = if let Some(path) = variant.payload {
        let (name @ ClosedEnumName::External { .. }, enumeration) = declaration(module, path)? else {
            return None;
        };
        Some(ClosedEnumType { name, variants: enumeration.native_byte_unit_variants()? })
    } else {
        None
    };
    Some(ClosedEnumVariant {
        ty: ClosedEnumType { name, variants: variant.count },
        index: variant.index,
        field,
    })
}

fn error(source_start: usize, error: ExpressionError) -> CompileError {
    CompileError {
        kind: CompileErrorKind::Codegen(CodegenErrorKind::Expression(error.kind)),
        span: Some(Span {
            start: source_start + error.span.start,
            end: source_start + error.span.end,
        }),
    }
}

/// Fold a local-only match once its whole body is known to be pure.
/// The ordinary runtime compiler handles other function bodies.
pub(super) fn fold<'source, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    function: &Function<'source, MAX_PARAMETERS>,
) -> Result<Option<u128>, CompileError> {
    if function.abi != FunctionAbi::C
        || !function.has_native_export_name()
        || function.parameter_count() != 0
        || !module.items().iter().flatten().any(|item| matches!(item, Item::Enum(_)))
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

#[inline(never)]
fn fold_body<'source, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
    module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    function: &Function<'source, MAX_PARAMETERS>,
    result_type: IntegerType,
) -> Result<Option<u128>, CompileError> {
    let Ok(body) = function.parse_body::<MAX_PARAMETERS>() else {
        return Ok(None);
    };
    if body.local_count() == 0 || body.statement_count() != body.local_count()
        || !Lexer::new(body.tail_expression).next_token().ok().flatten()
            .is_some_and(|token| token.text == "match")
    {
        return Ok(None);
    }
    let start = function.body_expression_span.start;
    let resolve = |path, name: &str| resolve_variant(module, path, name);
    let mut bindings = [None; MAX_CLOSED_ENUM_BINDINGS];
    let mut count = 0;
    for local in body.locals().iter().flatten() {
        if !local.initialized || local.mutable || module.binding_conflicts_with_value(local.name) {
            return Ok(None);
        }
        let value = ExpressionParser::<1>::new(local.initializer)
            .parse_closed_enum_constructor(&resolve)
            .map_err(|failure| error(start + local.initializer_span.start, failure))?;
        let Some(value) = value else { return Ok(None) };
        if let Some(ty) = local.ty
            && declaration(module, ty.text).map(|(name, _)| name) != Some(value.ty.name)
        {
            return Err(error(start, ExpressionError {
                kind: ExpressionErrorKind::InvalidClosedEnumConstructor,
                span: ty.span,
            }));
        }
        if local.name != "_" {
            let Some(slot) = bindings.get_mut(count) else {
                return Err(error(start, ExpressionError {
                    kind: ExpressionErrorKind::NestingLimitExceeded,
                    span: local.name_span,
                }));
            };
            *slot = Some((local.name, value));
            count += 1;
        }
    }
    ExpressionParser::<1>::new(body.tail_expression)
        .fold_closed_enum_match(&mut bindings, count, &resolve, result_type)
        .map(Some)
        .map_err(|failure| error(start + body.tail_span.start, failure))
}

#[cfg(test)]
pub(super) fn check_object_format_closed_matches(declaration: &str) {
    use crate::{
        CodegenOptions, ObjectFormat, TargetLayout, compile_hosted_source_function_with_enum_import,
        compile_source_function,
    };

    const HEADER: &str = concat!(
        "use mrml_rustc::ObjectFormat as Format; type Alias = Format; ",
        "enum EmitKind { Pe, Object(Alias), ElfExecutable } ",
        "enum Other { Elf64, Coff } ",
        "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
    );
    const MATCH: &str = concat!(
        "match kind { EmitKind::Object(format) => match format { ",
        "Alias::Elf64 => -1, Alias::Coff => 42i32, }, ",
        "EmitKind::Pe => 2, EmitKind::ElfExecutable => 3, }",
    );
    let cases = [
        ("EmitKind::Object(Alias::Elf64)", "-1"),
        ("EmitKind::Object(Alias::Coff)", "42"),
        ("EmitKind::Pe", "2"),
        ("EmitKind::ElfExecutable", "3"),
    ];
    for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
        let target = TargetLayout::X86_64;
        let external = crate::ExternalUnitEnum::parse("mrml_rustc", declaration, target).unwrap();
        let compile = |source: &str| compile_hosted_source_function_with_enum_import::<
            1024, 256, 8, 4, 8, 32,
        >(source, "answer", format, target, CodegenOptions::CHECKED, Some(external)).map(|(object, _)| object);
        for (constructor, expected) in cases {
            let source = [HEADER, "{ let kind: EmitKind = ", constructor, "; ", MATCH, " }"].concat();
            let control = [HEADER, "{ ", expected, " }"].concat();
            let object = compile(&source).unwrap();
            let expected = compile(&control).unwrap();
            assert_eq!(object.bytes(), expected.bytes(), "{constructor}");
        }

        let selected = [HEADER, "{ let kind = EmitKind::Object(Alias::Coff); ", MATCH, " }"].concat();
        for (from, to, expected) in [
            ("Object(Alias::Coff)", "Object(Other::Coff)", ExpressionErrorKind::InvalidClosedEnumConstructor),
            ("Alias::Elf64 => -1", "Other::Elf64 => -1", ExpressionErrorKind::InvalidClosedEnumPattern),
            ("Alias::Elf64 => -1, ", "", ExpressionErrorKind::NonExhaustiveMatch),
            ("Alias::Elf64 => -1", "Alias::Elf64 => 2147483648", ExpressionErrorKind::UnsupportedClosedEnumMatchArm),
            ("Alias::Elf64 => -1", "Alias::Elf64 => 1u8", ExpressionErrorKind::UnsupportedClosedEnumMatchArm),
        ] {
            let invalid = selected.replace(from, to);
            assert_eq!(
                compile(&invalid).unwrap_err().kind,
                CompileErrorKind::Codegen(CodegenErrorKind::Expression(expected)),
                "{invalid}",
            );
        }

        let scalar = concat!(
            "enum Unused { Yes, No } ",
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ",
            "{ let value = 40; match value { 40 => 42, _ => 1 } }",
        );
        compile_source_function::<1024, 256, 8, 4, 8, 32>(scalar, "answer", format, target)
            .unwrap();
    }
}


#[cfg(test)]
#[test]
fn hosted_lifetime_enum_imports_are_nominal() {
    use crate::{CodegenOptions, ExternalUnitEnum, HostedTypeImports, ObjectFormat, TargetLayout,
        compile_hosted_source_function_with_type_imports};

    let target = TargetLayout::X86_64;
    let declaration = "#[derive(Clone, Copy)] pub enum Notice<'a> {
        Text(&'a str), Cached { state: State<'a>, bytes: usize }, Missing,
    }";
    let enumeration = ExternalUnitEnum::parse_hosted("document", declaration, target).unwrap();
    assert!(ExternalUnitEnum::parse("document", declaration, target).is_err());
    for invalid in [
        declaration.replace("&'a str", "&'b str"),
        declaration.replace("State<'a>", "State<'b>"),
        declaration.replace("'a> {", "'a, 'b> {"),
        declaration.replace("&'a str", "&'a mut str"),
        declaration.replace("&'a str", "u8").replace("State<'a>", "u8"),
    ] {
        assert!(ExternalUnitEnum::parse_hosted("document", &invalid, target).is_err());
    }
    let enums = [enumeration];
    for application in ["View<'static>", "View", "View<'static, 'static>"] {
        let source = ["use document::Notice as View; type Named = ", application,
            "; #[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }"].concat();
        let result = compile_hosted_source_function_with_type_imports::<1024, 256, 12, 4, 8, 32>(
            &source, "answer", ObjectFormat::Elf64, target, CodegenOptions::CHECKED,
            HostedTypeImports { unit_enums: &enums, records: &[] },
        );
        assert_eq!(result.is_ok(), application == "View<'static>", "{application}");
    }
}

#[test]
fn hosted_mixed_payload_enum_imports_are_nominal() {
    use crate::{
        CodegenOptions, ExternalUnitEnum, HostedTypeImports, ParseErrorKind, SemanticErrorKind,
        TargetLayout, ObjectFormat, compile_hosted_source_function_with_type_imports,
    };

    const DECLARATION: &str = concat!(
        "#[derive(Clone, Copy)] pub enum Notice { ",
        "Read(ReadFailure), Write(WriteFailure), Cached { bytes: usize, state: CacheState }, ",
        "Unavailable }",
    );
    const IMPORT: &str = "use document::Notice as Diagnostic; type Alias = Diagnostic; ";
    const ENTRY: &str = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 ";
    let target = TargetLayout::X86_64;
    let tuple_only = DECLARATION.replace("Cached { bytes: usize, state: CacheState }, ", "");
    assert_eq!(
        ExternalUnitEnum::parse("document", &tuple_only, target).unwrap_err().kind,
        ParseErrorKind::UnsupportedExternalEnumDeclaration,
    );
    assert_eq!(
        ExternalUnitEnum::parse("document", DECLARATION, target).unwrap_err().kind,
        ParseErrorKind::UnsupportedEnumDeclaration,
    );
    for descriptor in [
        DECLARATION.replace("pub enum", "enum"),
        DECLARATION.replace("Clone, Copy", "Clone"),
        DECLARATION.replace("ReadFailure", "Result<u8, u16>"),
        DECLARATION.replace("Read(ReadFailure)", "Read(ReadFailure, ReadFailure)"),
        DECLARATION.replace("Write(WriteFailure)", "Read(WriteFailure)"),
        DECLARATION.replace("state: CacheState", "bytes: CacheState"),
    ] {
        assert!(ExternalUnitEnum::parse_hosted("document", &descriptor, target).is_err());
    }
    let enumeration = ExternalUnitEnum::parse_hosted("document", DECLARATION, target).unwrap();
    let enums = [enumeration];

    for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
        let compile = |source: &str| compile_hosted_source_function_with_type_imports::<
            1024, 256, 12, 4, 8, 32,
        >(
            source, "answer", format, target, CodegenOptions::CHECKED,
            HostedTypeImports { unit_enums: &enums, records: &[] },
        ).map(|(object, _)| object);
        let expected = [ENTRY, "{ 42 }"].concat();
        assert_eq!(
            compile(&[IMPORT, &expected].concat()).unwrap().bytes(),
            compile(&expected).unwrap().bytes(),
        );
        assert_eq!(
            compile(&[IMPORT.replace("Notice", "Hidden").as_str(), &expected].concat())
                .unwrap_err().kind,
            CompileErrorKind::Parse(ParseErrorKind::UnsupportedUsePath),
        );
        for name in ["Alias", "*const Alias"] {
            let source = [
                IMPORT, "const N: usize = core::mem::size_of::<", name, ">(); ",
                ENTRY, "{ N as i32 }",
            ].concat();
            assert_eq!(
                compile(&source).unwrap_err().kind,
                CompileErrorKind::Semantic(SemanticErrorKind::UnsupportedSizeOfType),
            );
        }
        let enclosing = [IMPORT, "struct Outer { inner: Alias } ", &expected].concat();
        assert_eq!(
            compile(&enclosing).unwrap_err().kind,
            CompileErrorKind::Semantic(SemanticErrorKind::UnsupportedStructFieldType),
        );
        let construct = [
            IMPORT, "enum Trigger { Off, On } ", ENTRY,
            "{ let selected: Alias = Alias::Unavailable; ",
            "match selected { Alias::Unavailable => 42, _ => 1 } }",
        ].concat();
        assert!(matches!(compile(&construct).unwrap_err().kind, CompileErrorKind::Codegen(_)));
        let same_name = [
            IMPORT,
            "struct Notice; trait Mark {} impl Mark for Notice {} ",
            "fn needs_mark() where Alias: Mark {} ",
            &expected,
        ].concat();
        let error = compile(&same_name).unwrap_err();
        assert!(matches!(error.kind, CompileErrorKind::TraitImplementation(_)));
        let span = error.span.unwrap();
        assert_eq!(&same_name[span.start..span.end], "Alias");
    }
}

#[cfg(test)]
#[test]
fn hosted_enum_imports_preserve_declaration_identity() {
    use crate::{
        CodegenOptions, ExternalUnitEnum, HostedTypeImports, MAX_HOSTED_EXTERNAL_ENUMS,
        ObjectFormat, ParseErrorKind, TargetLayout, compile_hosted_source_function_with_type_imports,
        compile_source_function,
    };

    const FIRST: &str = "#[derive(Clone, Copy)] pub enum Format { Text, Binary }";
    const SECOND: &str = "#[derive(Clone, Copy)] pub enum Mode { Text, Binary }";
    const SOURCE: &str = concat!(
        "use library::{Format as F, Mode as M}; type Alias = F; ",
        "enum Job { Write(Alias), Skip } ",
        "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { ",
        "let job = Job::Write(F::Binary); let mode = M::Text; ",
        "match job { Job::Skip => 1, Job::Write(format) => ",
        "match mode { M::Binary => 2, M::Text => ",
        "match format { F::Text => 3, F::Binary => 42, }, }, } }",
    );
    let target = TargetLayout::X86_64;
    let first = ExternalUnitEnum::parse("library", FIRST, target).unwrap();
    let second = ExternalUnitEnum::parse("library", SECOND, target).unwrap();
    for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
        let compile = |source: &str, unit_enums: &[ExternalUnitEnum<'_>]| {
            compile_hosted_source_function_with_type_imports::<1024, 256, 12, 4, 8, 32>(
                source, "answer", format, target, CodegenOptions::CHECKED,
                HostedTypeImports { unit_enums, records: &[] },
            ).map(|(object, _)| object)
        };
        let expected = compile_source_function::<1024, 256, 12, 4, 8, 32>(
            "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> i32 { 42 }",
            "answer", format, target,
        ).unwrap();
        assert_eq!(compile(SOURCE, &[first, second]).unwrap().bytes(), expected.bytes());
        assert_eq!(compile(SOURCE, &[second, first]).unwrap().bytes(), expected.bytes());
        assert_eq!(
            compile(&SOURCE.replace("M::Text =>", "F::Text =>"), &[first, second]).unwrap_err().kind,
            CompileErrorKind::Codegen(CodegenErrorKind::Expression(
                ExpressionErrorKind::InvalidClosedEnumPattern,
            )),
        );
        assert_eq!(
            compile(SOURCE, &[first, first]).unwrap_err().kind,
            CompileErrorKind::Parse(ParseErrorKind::DuplicateExternalTypeInput),
        );
        assert_eq!(
            compile(SOURCE, &[first; MAX_HOSTED_EXTERNAL_ENUMS + 1]).unwrap_err().kind,
            CompileErrorKind::Parse(ParseErrorKind::TooManyExternalEnumInputs),
        );
        let across_crates = SOURCE.replace(
            "use library::{Format as F, Mode as M};",
            "use {library::Format as F, other::Format as M};",
        );
        let same_name = ExternalUnitEnum::parse("other", FIRST, target).unwrap();
        assert_eq!(
            compile(&across_crates, &[first, same_name]).unwrap().bytes(), expected.bytes(),
        );
    }
}
