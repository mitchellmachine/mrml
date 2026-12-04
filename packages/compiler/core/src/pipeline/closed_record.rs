use super::{CompileError, CompileErrorKind, runtime_type_name};
use crate::expression::{
    ClosedRecordBinding, MAX_CLOSED_RECORD_BINDINGS, MAX_CLOSED_RECORD_CONDITION_NODES,
};
use crate::{
    CodegenErrorKind, ExpressionError, ExpressionErrorKind, ExpressionParser, Function,
    FunctionAbi, IntegerType, Item, Lexer, Module, Span, StructDeclaration,
};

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
        || (module.external_bool_record.is_none()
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
    module.external_bool_record_declaration(path)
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
        let member = if let Some(external) = module.external_bool_record_declaration(path) {
            external.implementation.constants.iter().flatten()
                .find(|member| member.public && member.name.text == associated.text)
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
    fn imported_record_constants_use_a_public_nominal_type() {
        use crate::{
            CodegenOptions, ExternalBoolRecord, ExternalUnitEnum, HostedTypeImports,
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
        let external = ExternalBoolRecord::parse("library", DECLARATION, target).unwrap();
        let enum_source = "#[derive(Clone, Copy)] pub enum Mode { Default, Alternate }";
        let unit_enum = ExternalUnitEnum::parse("library", enum_source, target).unwrap();
        let enums = [unit_enum];
        let imports = HostedTypeImports { unit_enums: &enums, bool_record: Some(&external) };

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
                ExternalBoolRecord::parse("library", &input, target).unwrap_err().kind,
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
