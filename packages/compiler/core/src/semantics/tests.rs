#[cfg(test)]
mod tests {
    use super::*;
    use crate::Parser;

    #[test]
    fn resolves_constants_in_declaration_order() {
        let source = "const PAGE: usize = 4096; const ARENA: usize = PAGE * 8; fn boot() {}";
        let module = Parser::new(source).parse_module::<4, 2>().unwrap();
        let table = analyze_constants::<4, 16, 4, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(table.len(), 2);
        assert_eq!(table.get("PAGE").unwrap().value, 4096);
        assert_eq!(table.get("ARENA").unwrap().value, 32768);
        assert_eq!(table.resolve("boot"), None);
    }

    #[test]
    fn rejects_duplicate_names_across_item_kinds() {
        let source = "const VALUE: u32 = 1; fn VALUE() {}";
        let module = Parser::new(source).parse_module::<4, 2>().unwrap();
        let error = analyze_constants::<4, 8, 4, 2>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::DuplicateDefinition);
        assert_eq!(&source[error.span.start..error.span.end], "VALUE");
    }

    #[test]
    fn tracks_module_type_and_value_names_separately() {
        let source = "trait Value {} const Value: u32 = 42;";
        let module = Parser::new(source).parse_module::<4, 2>().unwrap();
        let table = analyze_constants::<4, 8, 4, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(table.resolve("Value"), Some(42));

        let source = "trait Value {} trait Value {}";
        let module = Parser::new(source).parse_module::<4, 2>().unwrap();
        let error = analyze_constants::<4, 8, 4, 2>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::DuplicateDefinition);
        assert_eq!(&source[error.span.start..error.span.end], "Value");
        assert_eq!(error.span.start, source.rfind("Value").unwrap());
    }

    #[test]
    fn resolves_direct_forward_constant_dependencies_in_source_order() {
        let source = "const FIRST: usize = self::SECOND; const SECOND: usize = LAST; \
            const BASE: usize = 40; const LAST: usize = BASE + 2; \
            const DOWNSTREAM: usize = FIRST + 1;";
        let module = Parser::new(source).parse_module::<6, 2>().unwrap();
        let table = analyze_constants::<6, 16, 6, 2>(&module, TargetLayout::X86_64).unwrap();
        for (entry, (name, value)) in table.constants().iter().zip([
            ("FIRST", 42),
            ("SECOND", 42),
            ("BASE", 40),
            ("LAST", 42),
            ("DOWNSTREAM", 43),
        ]) {
            let entry = entry.unwrap();
            assert_eq!((entry.name, entry.value), (name, value));
        }
        assert_eq!(table.len(), 5);
        let error = analyze_constants::<2, 16, 6, 2>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::TooManyConstants);

        let cycle = Parser::new("const A: usize = B; const B: usize = A;")
            .parse_module::<2, 2>()
            .unwrap();
        let error = analyze_constants::<2, 8, 2, 2>(&cycle, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::CyclicConstant);
    }

    #[test]
    fn waits_for_scalar_constant_expression_dependencies() {
        let source = "const RESULT: u16 = LEFT + RIGHT; const CHOSEN: u16 = if READY { RESULT } else { 0 }; \
            const READY: bool = FLAG && (RESULT == 42u16); const FLAG: bool = true; \
            const RIGHT: u16 = 2; const LEFT: u16 = crate::BYTE as u16; const BYTE: u8 = 40;";
        let module = Parser::new(source).parse_module::<8, 2>().unwrap();
        let table = analyze_constants::<8, 32, 8, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(table.resolve("RESULT"), Some(42));
        assert_eq!(table.resolve("CHOSEN"), Some(42));
        assert_eq!(table.resolve("READY"), Some(1));
        assert_eq!(table.constants()[0].unwrap().name, "RESULT");

        for source in [
            "const A: u16 = B + 1; const B: u16 = A - 1;",
            "const A: u16 = if true { 42 } else { B }; const B: u16 = A;",
            "const A: bool = false && B; const B: bool = A;",
        ] {
            let module = Parser::new(source).parse_module::<2, 2>().unwrap();
            let error =
                analyze_constants::<2, 24, 2, 2>(&module, TargetLayout::X86_64).unwrap_err();
            assert_eq!(error.kind, SemanticErrorKind::CyclicConstant);
        }
    }

    #[test]
    fn waits_for_module_constants_in_scalar_call_arguments() {
        let source = "use self::DELTA as EXTRA; \
            const RESULT: i32 = select(READY, plus(crate::BASE, EXTRA)); \
            const BASE: i32 = 40; const DELTA: i32 = 2; const READY: bool = true; \
            const fn select(flag: bool, value: i32) -> i32 { if flag { value } else { 0 } } \
            const fn plus(left: i32, right: i32) -> i32 { left + right }";
        let module = Parser::new(source).parse_module::<8, 2>().unwrap();
        let table = analyze_constants::<8, 32, 8, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(table.resolve("RESULT"), Some(42));

        for (source, expected) in [
            (
                "const A: i32 = identity(B); const B: i32 = A; \
                    const fn identity(value: i32) -> i32 { value }",
                SemanticErrorKind::CyclicConstant,
            ),
            (
                "const A: i32 = identity(B); const B: u32 = 42; \
                    const fn identity(value: i32) -> i32 { value }",
                SemanticErrorKind::ScalarConstCallArgumentTypeMismatch,
            ),
            (
                "const A: i32 = identity(B, 0); const B: i32 = 42; \
                    const fn identity(value: i32) -> i32 { value }",
                SemanticErrorKind::ScalarConstCallArityMismatch,
            ),
            (
                "const A: i32 = identity(B); const B: i32 = 42; \
                    fn identity(value: i32) -> i32 { value }",
                SemanticErrorKind::InvalidScalarConstCallTarget,
            ),
        ] {
            let module = Parser::new(source).parse_module::<4, 2>().unwrap();
            let error =
                analyze_constants::<4, 32, 4, 2>(&module, TargetLayout::X86_64).unwrap_err();
            assert_eq!(error.kind, expected);
        }
    }

    #[test]
    fn resolves_names_in_unevaluated_scalar_constant_branches() {
        for (source, unresolved) in [
            ("const A: u16 = if true { 42 } else { MISSING };", "MISSING"),
            ("const A: bool = false && crate::MISSING;", "crate::MISSING"),
            (
                "const A: u16 = if true { 42 } else { missing(0) };",
                "missing",
            ),
        ] {
            let module = Parser::new(source).parse_module::<1, 2>().unwrap();
            let error =
                analyze_constants::<1, 16, 1, 2>(&module, TargetLayout::X86_64).unwrap_err();
            assert_eq!(error.kind, SemanticErrorKind::UnresolvedConstantName);
            assert_eq!(&source[error.span.start..error.span.end], unresolved);
        }

        let source = "use self::VALUE as ALIAS; \
            const A: u16 = if true { 42 } else { self::quotient(crate::ALIAS) }; \
            const VALUE: u16 = 0; \
            const fn quotient(denominator: u16) -> u16 { 1 / denominator }";
        let module = Parser::new(source).parse_module::<4, 2>().unwrap();
        let table = analyze_constants::<4, 16, 4, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(table.resolve("A"), Some(42));
    }

    #[test]
    fn checks_both_operands_of_scalar_constant_short_circuit_operators() {
        for (source, operand) in [
            ("const A: bool = true || 1u8;", "1u8"),
            (
                "const A: bool = false && crate::NUMBER; const NUMBER: u8 = 1;",
                "crate::NUMBER",
            ),
            (
                "const A: bool = true || number(); const fn number() -> u8 { 1 }",
                "number()",
            ),
        ] {
            let module = Parser::new(source).parse_module::<2, 2>().unwrap();
            let error =
                analyze_constants::<2, 16, 2, 2>(&module, TargetLayout::X86_64).unwrap_err();
            assert_eq!(error.kind, SemanticErrorKind::ExpectedBooleanOperand);
            assert_eq!(&source[error.span.start..error.span.end], operand);
        }

        let source = "use self::FLAG as ENABLED; \
            const A: bool = true || if crate::ENABLED { false } else { test(0) }; \
            static FLAG: bool = false; \
            const fn test(denominator: u16) -> bool { 1 / denominator == 1 }";
        let module = Parser::new(source).parse_module::<4, 2>().unwrap();
        let table = analyze_constants::<4, 16, 4, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(table.resolve("A"), Some(1));
    }

    #[test]
    fn checks_scalar_constant_conditional_types_before_evaluation() {
        let mixed_arms = SemanticErrorKind::ConditionalConstantTypeMismatch;
        let declared_type = SemanticErrorKind::ConditionalConstantResultTypeMismatch;
        for (source, span, expected) in [
            (
                "const A: u16 = if true { 42 } else { false };",
                "false",
                mixed_arms,
            ),
            (
                "const A: u16 = if false { 1u8 } else { 42u16 };",
                "42u16",
                mixed_arms,
            ),
            (
                "const A: u16 = if true { 42 } else { smaller() }; const fn smaller() -> u8 { 0 }",
                "if true { 42 } else { smaller() }",
                declared_type,
            ),
            (
                "const A: u16 = if true { 42 } else { 1u8 == 2 };",
                "1u8 == 2",
                mixed_arms,
            ),
        ] {
            let module = Parser::new(source).parse_module::<2, 2>().unwrap();
            let error =
                analyze_constants::<2, 16, 2, 2>(&module, TargetLayout::X86_64).unwrap_err();
            assert_eq!(error.kind, expected);
            assert_eq!(&source[error.span.start..error.span.end], span);
        }

        let source = "const A: u16 = if true { 42u16 } else { 64 >> 3u8 }; \
            const B: u16 = if true { 42 } else { crate::ZERO }; const ZERO: u16 = 0;";
        let module = Parser::new(source).parse_module::<3, 2>().unwrap();
        let table = analyze_constants::<3, 16, 3, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(table.resolve("A"), Some(42));
        assert_eq!(table.resolve("B"), Some(42));
    }

    #[test]
    fn checks_nested_scalar_constant_conditions_before_evaluation() {
        for (source, span) in [
            (
                "const A: u16 = if true { 42 } else { if 0u8 { 1 } else { 2 } };",
                "0u8",
            ),
            (
                "const A: u16 = if true { 42 } else { if crate::NUMBER { 1 } else { 2 } }; \
                    const NUMBER: u8 = 0;",
                "crate::NUMBER",
            ),
            (
                "const A: u16 = if true { 42 } else { if number() { 1 } else { 2 } }; \
                    const fn number() -> u8 { 0 }",
                "number()",
            ),
        ] {
            let module = Parser::new(source).parse_module::<2, 2>().unwrap();
            let error =
                analyze_constants::<2, 24, 2, 2>(&module, TargetLayout::X86_64).unwrap_err();
            assert_eq!(error.kind, SemanticErrorKind::ExpectedBooleanCondition);
            assert_eq!(&source[error.span.start..error.span.end], span);
        }

        let source = "const A: u16 = if true { 42 } else { if check(0) { 1 } else { 2 } }; \
            const fn check(divisor: u16) -> bool { 1 / divisor == 1 }";
        let module = Parser::new(source).parse_module::<2, 2>().unwrap();
        let table = analyze_constants::<2, 24, 2, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(table.resolve("A"), Some(42));
    }

    #[test]
    fn checks_scalar_binary_types_inside_unevaluated_branches() {
        let incompatible = SemanticErrorKind::IncompatibleScalarBinaryOperands;
        let integer = SemanticErrorKind::ExpectedIntegerBinaryOperand;
        for (source, span, expected) in [
            (
                "const A: u16 = if true { 42 } else { 1u8 + 2u16 };",
                "2u16",
                incompatible,
            ),
            ("const A: bool = true || (true + false);", "true", integer),
            (
                "const A: bool = true || (false == 1u8);",
                "1u8",
                incompatible,
            ),
            (
                "const A: u16 = if true { 42 } else { 8u16 >> true };",
                "true",
                integer,
            ),
            (
                "const A: u16 = if true { 42 } else { true & 1u16 };",
                "1u16",
                incompatible,
            ),
        ] {
            let module = Parser::new(source).parse_module::<1, 2>().unwrap();
            let error =
                analyze_constants::<1, 16, 1, 2>(&module, TargetLayout::X86_64).unwrap_err();
            assert_eq!(error.kind, expected);
            assert_eq!(&source[error.span.start..error.span.end], span);
        }

        let source = "const A: u16 = if true { 42 } else { 8u16 >> 1u8 }; \
            const B: bool = true || (false & true); \
            const C: bool = true || ('a' < 'b');";
        let module = Parser::new(source).parse_module::<3, 2>().unwrap();
        let table = analyze_constants::<3, 16, 3, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(table.resolve("A"), Some(42));
        assert_eq!(table.resolve("B"), Some(1));
        assert_eq!(table.resolve("C"), Some(1));
    }

    #[test]
    fn waits_for_module_constants_used_in_scalar_const_helper_bodies() {
        let source = "const RESULT: i32 = combine(1); const READY: bool = test(); \
            const BASE: i32 = 41; const FLAG: bool = true; \
            const fn combine(input: i32) -> i32 { let offset: i32 = read(); input + offset } \
            const fn read() -> i32 { self::BASE } const fn test() -> bool { FLAG }";
        let module = Parser::new(source).parse_module::<8, 2>().unwrap();
        let table = analyze_constants::<4, 24, 8, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(table.resolve("RESULT"), Some(42));
        assert_eq!(table.resolve("READY"), Some(1));

        for source in [
            "const FIRST: u16 = value(); const SECOND: u16 = FIRST; \
                const fn value() -> u16 { SECOND }",
            "const FIRST: u16 = value(); const SECOND: u16 = FIRST; \
                const fn value() -> u16 { if true { 42 } else { SECOND } }",
        ] {
            let module = Parser::new(source).parse_module::<4, 2>().unwrap();
            let error =
                analyze_constants::<2, 24, 4, 2>(&module, TargetLayout::X86_64).unwrap_err();
            assert_eq!(error.kind, SemanticErrorKind::CyclicConstant);
        }
    }

    #[test]
    fn checks_scalar_const_call_targets_and_arguments_before_evaluation() {
        for (source, span, expected) in [
            (
                "const A: u16 = if true { 42 } else { ordinary() }; fn ordinary() -> u16 { 0 }",
                "ordinary",
                SemanticErrorKind::InvalidScalarConstCallTarget,
            ),
            (
                "const A: u16 = if true { 42 } else { step() }; const fn step(value: u16) -> u16 { value }",
                "step()",
                SemanticErrorKind::ScalarConstCallArityMismatch,
            ),
            (
                "const A: u16 = if true { 42 } else { step(1u32) }; const fn step(value: u16) -> u16 { value }",
                "1u32",
                SemanticErrorKind::ScalarConstCallArgumentTypeMismatch,
            ),
            (
                "const A: bool = true || is_ready(1); const fn is_ready(value: bool) -> bool { value }",
                "1",
                SemanticErrorKind::ScalarConstCallArgumentTypeMismatch,
            ),
        ] {
            let module = Parser::new(source).parse_module::<2, 2>().unwrap();
            let error =
                analyze_constants::<2, 16, 2, 2>(&module, TargetLayout::X86_64).unwrap_err();
            assert_eq!(error.kind, expected);
            assert_eq!(&source[error.span.start..error.span.end], span);
        }

        let source = "const A: u16 = if true { self::add(40, 2) } else { divide(0) }; \
            const fn divide(denominator: u16) -> u16 { 1 / denominator } \
            const fn add(left: u16, right: u16) -> u16 { left + right }";
        let module = Parser::new(source).parse_module::<3, 2>().unwrap();
        let table = analyze_constants::<3, 16, 3, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(table.resolve("A"), Some(42));
    }

    #[test]
    fn resolves_flat_scalar_aliases_to_their_underlying_types() {
        let source = "type Word = crate::Later; const Word: self::Word = 42; \
            type Later = u16; type Ready = bool; const ENABLED: Ready = true; \
            static OUTPUT: Word = if ENABLED { Word } else { 0 };";
        let module = Parser::new(source).parse_module::<6, 2>().unwrap();
        let table = analyze_constants::<3, 16, 6, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(table.get("Word").unwrap().ty, "u16");
        assert_eq!(table.get("ENABLED").unwrap().ty, "bool");
        assert_eq!(table.resolve("OUTPUT"), Some(42));

        for (source, expected) in [
            (
                "type Word = Missing;",
                SemanticErrorKind::UnknownScalarTypeAliasTarget,
            ),
            (
                "type First = Second; type Second = First;",
                SemanticErrorKind::CyclicTypeAlias,
            ),
            (
                "type Word = u16; type Word = u8;",
                SemanticErrorKind::DuplicateDefinition,
            ),
            (
                "type Word = u16; trait Word {}",
                SemanticErrorKind::DuplicateDefinition,
            ),
            (
                "type Word = u16; const BAD: Word = 42u32;",
                SemanticErrorKind::Execution(ExecutionError::IntegerResultTypeMismatch),
            ),
        ] {
            let module = Parser::new(source).parse_module::<3, 2>().unwrap();
            let error =
                analyze_constants::<2, 16, 3, 2>(&module, TargetLayout::X86_64).unwrap_err();
            assert_eq!(error.kind, expected);
        }
    }

    #[test]
    fn scalar_aliases_share_trait_implementation_identity() {
        let source = "type Word = u16; trait Mark {} impl Mark for Word {} \
            extern \"C\" fn probe() -> i32 where u16: Mark { 42 }";
        let module = Parser::new(source).parse_module::<4, 2>().unwrap();
        let traits = crate::SourceTraitDeclarationTable::from_module(&module).unwrap();
        let implementations =
            crate::SourceTraitImplementationTable::from_module(&module, &traits).unwrap();
        assert_eq!(
            implementations.get_type("Word"),
            implementations.get_type("u16")
        );
        implementations.prove_module(&module, &traits).unwrap();

        let source = "type Word = u16; trait Mark {} impl Mark for Word {} impl Mark for u16 {}";
        let module = Parser::new(source).parse_module::<4, 2>().unwrap();
        let traits = crate::SourceTraitDeclarationTable::from_module(&module).unwrap();
        assert!(crate::SourceTraitImplementationTable::from_module(&module, &traits).is_err());
    }

    #[test]
    fn evaluates_const_calls_with_scalar_alias_signatures() {
        let source = "type Number = Later; type Flag = bool; \
            const READY: Flag = invert(false); const RESULT: Number = choose(READY, 42); \
            type Later = i32; const fn invert(value: Flag) -> Flag { !value } \
            const fn choose(ready: Flag, value: crate::Number) -> self::Number { \
                if ready { value } else { 0 } \
            }";
        let module = Parser::new(source).parse_module::<8, 2>().unwrap();
        let table = analyze_constants::<2, 24, 8, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(table.resolve("READY"), Some(1));
        assert_eq!(table.resolve("RESULT"), Some(42));
        assert_eq!(
            evaluate_scalar_const_function(
                &module,
                &table,
                TargetLayout::X86_64,
                "choose",
                &[1, 42]
            ),
            Some(42)
        );
        assert_eq!(
            evaluate_scalar_const_function(
                &module,
                &table,
                TargetLayout::X86_64,
                "choose",
                &[2, 42]
            ),
            None
        );
    }

    #[test]
    fn evaluates_alias_annotated_const_locals_without_losing_tail_inference() {
        let source = "type Word = u16; type Flag = bool; \
            const RESULT: Word = build(); const READY: Flag = ready(); \
            const fn build() -> Word { \
                let initial = 42; let final_value: crate::Word = initial; final_value \
            } \
            const fn ready() -> Flag { let value: self::Flag = true; value }";
        let module = Parser::new(source).parse_module::<8, 2>().unwrap();
        let table = analyze_constants::<2, 24, 8, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(table.resolve("RESULT"), Some(42));
        assert_eq!(table.resolve("READY"), Some(1));

        for source in [
            "type Word = u16; type Small = u8; \
                const RESULT: Word = build(); const fn build() -> Word { let value: Small = 42; value }",
            "type Word = u16; const RESULT: Word = build(); \
                const fn build() -> Word { let value: Word = 42u32; value }",
            "const RESULT: u16 = build(); const fn build() -> u16 { let value: u16 = 42u32; value }",
        ] {
            let module = Parser::new(source).parse_module::<4, 2>().unwrap();
            let error =
                analyze_constants::<1, 16, 4, 2>(&module, TargetLayout::X86_64).unwrap_err();
            assert_eq!(
                error.kind,
                SemanticErrorKind::Execution(ExecutionError::IntegerResultTypeMismatch)
            );
        }
    }

    #[test]
    fn infers_boolean_const_locals_from_bindings_and_helper_results() {
        let source = "type Flag = bool; const RESULT: Flag = build(false); \
            const AVAILABLE: bool = true; \
            const fn invert(value: Flag) -> Flag { !value } \
            const fn build(flag: bool) -> Flag { \
                let available = crate::AVAILABLE; let copied = flag; \
                let inverted = invert(copied); \
                let selection = if available { inverted } else { copied }; selection \
            }";
        let module = Parser::new(source).parse_module::<6, 4>().unwrap();
        let table = analyze_constants::<2, 24, 6, 4>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(table.resolve("RESULT"), Some(1));

        let source = "const RESULT: bool = build(); \
            const fn number() -> u16 { 42 } \
            const fn build() -> bool { let value = number(); value }";
        let module = Parser::new(source).parse_module::<3, 2>().unwrap();
        assert!(analyze_constants::<1, 16, 3, 2>(&module, TargetLayout::X86_64).is_err());
    }

    #[test]
    fn infers_const_local_shift_types_from_the_left_operand() {
        let source = "const FIRST: u8 = shifted(); const DEFAULT: u8 = defaulted(); \
            const fn shifted() -> u8 { let lhs = 21; let value = lhs << 1u32; value } \
            const fn defaulted() -> u8 { \
                let value = 84 >> 1u32; if value == 42i32 { 42 } else { 0 } \
            }";
        let module = Parser::new(source).parse_module::<4, 3>().unwrap();
        let table = analyze_constants::<2, 16, 4, 3>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(table.resolve("FIRST"), Some(42));
        assert_eq!(table.resolve("DEFAULT"), Some(42));

        for source in [
            "const RESULT: u8 = build(); \
                const fn build() -> u8 { let value = 84u32 >> 1u8; value }",
            "const RESULT: u8 = build(); \
                const fn build() -> u8 { let value = 1 << 8u32; value }",
        ] {
            let module = Parser::new(source).parse_module::<2, 2>().unwrap();
            assert!(analyze_constants::<1, 16, 2, 2>(&module, TargetLayout::X86_64).is_err());
        }
    }

    #[test]
    fn rejects_unsupported_constant_types() {
        let unsupported = Parser::new("const A: f32 = 1;")
            .parse_module::<2, 2>()
            .unwrap();
        let error =
            analyze_constants::<2, 8, 2, 2>(&unsupported, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::UnsupportedConstantType);
    }

    #[test]
    fn resolves_signed_literal_constants_with_declared_ranges() {
        let module = Parser::new(
            "const NEGATIVE: i8 = -128; static POSITIVE: i32 = 2147483647; const WORD: isize = -1;",
        )
        .parse_module::<4, 2>()
        .unwrap();
        let values = analyze_constants::<4, 16, 4, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("NEGATIVE"), Some(128));
        assert_eq!(values.resolve("POSITIVE"), Some(i32::MAX as u128));
        assert_eq!(values.resolve("WORD"), Some(u64::MAX as u128));
        assert_eq!(
            values.resolve_type("NEGATIVE"),
            Some(crate::IntegerType::I8)
        );

        for source in ["const BAD: i8 = -129;", "const BAD: i8 = 128;"] {
            let module = Parser::new(source).parse_module::<2, 2>().unwrap();
            assert_eq!(
                analyze_constants::<2, 8, 2, 2>(&module, TargetLayout::X86_64)
                    .unwrap_err()
                    .kind,
                SemanticErrorKind::ConstantOutOfRange
            );
        }
    }

    #[test]
    fn checks_declared_integer_types_of_constant_results() {
        let source = "const BASE: u8 = 42; const EXACT: u8 = BASE; \
            const WIDE: u16 = BASE as u16; const FROM_BOOL: u16 = true as u16 + 41;";
        let module = Parser::new(source).parse_module::<4, 2>().unwrap();
        let table = analyze_constants::<4, 16, 4, 2>(&module, TargetLayout::X86_64).unwrap();
        for name in ["EXACT", "WIDE", "FROM_BOOL"] {
            assert_eq!(table.resolve(name), Some(42));
        }

        for source in [
            "const BAD: u16 = 42u8;",
            "const BASE: u8 = 42; use self::BASE as source; const BAD: u16 = source;",
            "const BAD: u16 = true;",
        ] {
            let module = Parser::new(source).parse_module::<4, 2>().unwrap();
            let error =
                analyze_constants::<4, 16, 4, 2>(&module, TargetLayout::X86_64).unwrap_err();
            assert_eq!(
                error.kind,
                SemanticErrorKind::Execution(ExecutionError::IntegerResultTypeMismatch)
            );
        }
    }

    #[test]
    fn preserves_character_types_in_constant_integer_ir() {
        let source = "const SCALAR: u32 = '\u{03BB}' as u32; const BYTE: u8 = b'*'; \
            const COMPARED: u16 = ('b' == 'b') as u16 + 41;";
        let module = Parser::new(source).parse_module::<4, 2>().unwrap();
        let table = analyze_constants::<4, 24, 4, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(table.resolve("SCALAR"), Some(955));
        assert_eq!(table.resolve("BYTE"), Some(42));
        assert_eq!(table.resolve("COMPARED"), Some(42));

        for (source, expected) in [
            (
                "const BAD: u16 = '*';",
                SemanticErrorKind::Execution(ExecutionError::IntegerResultTypeMismatch),
            ),
            (
                "const BAD: u16 = if true { '*' } else { '+' };",
                SemanticErrorKind::ConditionalConstantResultTypeMismatch,
            ),
        ] {
            let module = Parser::new(source).parse_module::<2, 2>().unwrap();
            let error =
                analyze_constants::<2, 24, 2, 2>(&module, TargetLayout::X86_64).unwrap_err();
            assert_eq!(error.kind, expected);
        }

        let module = Parser::new("const BAD: u16 = '*' + 0u16;")
            .parse_module::<2, 2>()
            .unwrap();
        let error = analyze_constants::<2, 24, 2, 2>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::ExpectedIntegerBinaryOperand);
    }

    #[test]
    fn integer_constant_initializers_check_boolean_types() {
        let source = "const FLAG: bool = true; \
            const SELECTED: u16 = if FLAG && 'b' == 'b' { 42 } else { 0 };";
        let module = Parser::new(source).parse_module::<2, 2>().unwrap();
        let table = analyze_constants::<2, 24, 2, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(table.resolve("SELECTED"), Some(42));

        let invalid_condition = SemanticErrorKind::ExpectedBooleanCondition;
        let invalid_operand = SemanticErrorKind::ExpectedBooleanOperand;
        for (source, expected) in [
            (
                "const FLAG: u8 = 1; const BAD: u16 = if FLAG { 42 } else { 0 };",
                invalid_condition,
            ),
            (
                "const BAD: u16 = if '*' { 42 } else { 0 };",
                invalid_condition,
            ),
            (
                "const BAD: u16 = (1u8 && true) as u16 + 41;",
                invalid_operand,
            ),
            (
                "const BAD: u16 = (true && '*') as u16 + 41;",
                invalid_operand,
            ),
        ] {
            let module = Parser::new(source).parse_module::<2, 2>().unwrap();
            let error =
                analyze_constants::<2, 24, 2, 2>(&module, TargetLayout::X86_64).unwrap_err();
            assert_eq!(error.kind, expected);
        }
    }

    #[test]
    fn evaluates_signed_constant_arithmetic_in_the_declared_type() {
        let module = Parser::new(
            "const A: isize = -4 + 3; const B: isize = 3 - 4; const C: isize = -3 * 3; const D: isize = 3 / -1; const E: isize = 1024 >> 4; const F: i8 = -8 | 3;",
        )
        .parse_module::<8, 2>()
        .unwrap();
        let values = analyze_constants::<8, 32, 8, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("A"), Some(u64::MAX as u128));
        assert_eq!(values.resolve("B"), Some(u64::MAX as u128));
        assert_eq!(values.resolve("C"), Some((u64::MAX - 8) as u128));
        assert_eq!(values.resolve("D"), Some((u64::MAX - 2) as u128));
        assert_eq!(values.resolve("E"), Some(64));
        assert_eq!(values.resolve("F"), Some(251));

        for source in [
            "const BAD: i8 = 127 + 1;",
            "const BAD: i8 = -128 - 1;",
            "const BAD: i8 = 64 * 2;",
        ] {
            let module = Parser::new(source).parse_module::<2, 2>().unwrap();
            assert_eq!(
                analyze_constants::<2, 16, 2, 2>(&module, TargetLayout::X86_64)
                    .unwrap_err()
                    .kind,
                SemanticErrorKind::ConstantOutOfRange
            );
        }
    }

    #[test]
    fn evaluates_boolean_constants_and_integer_comparisons() {
        let module = Parser::new(
            "const A: bool = true && false; const B: bool = true || A; const C: bool = -1 < 2; const D: bool = 3 == 3; const E: bool = B ^ C;",
        )
        .parse_module::<8, 2>()
        .unwrap();
        let values = analyze_constants::<8, 32, 8, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("A"), Some(0));
        assert_eq!(values.resolve("B"), Some(1));
        assert_eq!(values.resolve("C"), Some(1));
        assert_eq!(values.resolve("D"), Some(1));
        assert_eq!(values.resolve("E"), Some(0));
        assert!(values.resolves_bool("E"));

        let invalid = Parser::new("const BAD: bool = 1 + 2;")
            .parse_module::<2, 2>()
            .unwrap();
        assert_eq!(
            analyze_constants::<2, 8, 2, 2>(&invalid, TargetLayout::X86_64)
                .unwrap_err()
                .kind,
            SemanticErrorKind::Execution(ExecutionError::Arithmetic(ConstEvalError::InvalidCast))
        );
    }

    #[test]
    fn evaluates_signed_constant_casts_and_conditionals_lazily() {
        let module = Parser::new(
            "const WIDE: i32 = -1i8 as i32; const NARROW: i8 = 255u16 as i8; const CHOICE: i32 = if -1 < 2 { WIDE - 6 } else { 1 / 0 }; const FLAG: bool = if false { 1 == 2 } else { CHOICE == -7 };",
        )
        .parse_module::<8, 2>()
        .unwrap();
        let values = analyze_constants::<8, 48, 8, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("WIDE"), Some(u32::MAX as u128));
        assert_eq!(values.resolve("NARROW"), Some(u8::MAX as u128));
        assert_eq!(values.resolve("CHOICE"), Some((u32::MAX - 6) as u128));
        assert_eq!(values.resolve("FLAG"), Some(1));

        let mismatch = Parser::new("const BAD: i16 = 1i8 as i32;")
            .parse_module::<2, 2>()
            .unwrap();
        assert_eq!(
            analyze_constants::<2, 8, 2, 2>(&mismatch, TargetLayout::X86_64)
                .unwrap_err()
                .kind,
            SemanticErrorKind::Execution(ExecutionError::Arithmetic(ConstEvalError::InvalidCast))
        );
    }

    #[test]
    fn compares_named_and_compound_typed_constant_operands() {
        let module = Parser::new(
            "const BASE: i32 = -4; const LIMIT: u8 = 9; const A: bool = BASE + 3 == -1; const B: bool = (LIMIT - 1) * 2 > 15; const C: bool = 1 < LIMIT; const D: bool = if A { BASE * 2 <= -8 } else { 1 / 0 == 0 };",
        )
        .parse_module::<8, 2>()
        .unwrap();
        let values = analyze_constants::<8, 64, 8, 2>(&module, TargetLayout::X86_64).unwrap();
        for name in ["A", "B", "C", "D"] {
            assert_eq!(values.resolve(name), Some(1));
        }

        let mixed = Parser::new("const BAD: bool = 1u8 < 2u16;")
            .parse_module::<2, 2>()
            .unwrap();
        assert_eq!(
            analyze_constants::<2, 8, 2, 2>(&mixed, TargetLayout::X86_64)
                .unwrap_err()
                .kind,
            SemanticErrorKind::IncompatibleScalarBinaryOperands
        );

        let overflow = Parser::new("const BAD: bool = 255u8 + 1 > 0;")
            .parse_module::<2, 2>()
            .unwrap();
        assert_eq!(
            analyze_constants::<2, 16, 2, 2>(&overflow, TargetLayout::X86_64)
                .unwrap_err()
                .kind,
            SemanticErrorKind::Execution(ExecutionError::Arithmetic(ConstEvalError::Overflow))
        );
    }

    #[test]
    fn evaluates_bounded_integer_const_function_calls() {
        let module = Parser::new(
            "const fn add(left: usize, right: usize) -> usize { left + right } const BASE: usize = 40; const SUM: usize = add(BASE, 2);",
        )
        .parse_module::<4, 4>()
        .unwrap();
        let values = analyze_constants::<4, 32, 4, 4>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SUM"), Some(42));

        for (source, expected) in [
            (
                "fn add(a: usize, b: usize) -> usize { a + b } const BAD: usize = add(1, 2);",
                SemanticErrorKind::InvalidScalarConstCallTarget,
            ),
            (
                "const fn add(a: usize, b: usize) -> usize { a + b } const BAD: usize = add(1);",
                SemanticErrorKind::ScalarConstCallArityMismatch,
            ),
            (
                "const fn signed(a: i32) -> i32 { a } const BAD: i64 = signed(1);",
                SemanticErrorKind::UnsupportedConstCall,
            ),
        ] {
            let module = Parser::new(source).parse_module::<4, 4>().unwrap();
            assert_eq!(
                analyze_constants::<4, 32, 4, 4>(&module, TargetLayout::X86_64)
                    .unwrap_err()
                    .kind,
                expected
            );
        }

        let signed = Parser::new(
            "const fn adjust(value: i32, offset: i32) -> i32 { value + offset } const ANSWER: i32 = adjust(-8, 50); const fn minimum(value: i8) -> i8 { value } const MINIMUM: i8 = minimum(-128);",
        )
        .parse_module::<4, 4>()
        .unwrap();
        let values = analyze_constants::<4, 32, 4, 4>(&signed, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("ANSWER"), Some(42));
        assert_eq!(values.resolve("MINIMUM"), Some(128));
    }

    #[test]
    fn inline_const_resolves_items_but_rejects_const_function_captures() {
        let module = Parser::new(
            "const ITEM: u32 = 42; const fn item() -> u32 { const { ITEM } } const RESULT: u32 = item();",
        )
        .parse_module::<4, 2>()
        .unwrap();
        let values = analyze_constants::<4, 32, 4, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("RESULT"), Some(42));

        for source in [
            "const fn captured(value: u32) -> u32 { const { value } } const BAD: u32 = captured(42);",
            "const fn captured() -> u32 { let value: u32 = 42; const { value } } const BAD: u32 = captured();",
        ] {
            let module = Parser::new(source).parse_module::<4, 2>().unwrap();
            assert_eq!(
                analyze_constants::<4, 32, 4, 2>(&module, TargetLayout::X86_64)
                    .unwrap_err()
                    .kind,
                SemanticErrorKind::UnsupportedConstCall
            );
        }
    }

    #[test]
    fn inline_const_evaluates_bounded_scalar_const_function_calls() {
        let module = Parser::new(
            "const fn offset() -> u32 { 2 } const fn enabled() -> bool { true } const OFFSET: u32 = const { offset() }; const ENABLED: bool = const { enabled() };",
        )
        .parse_module::<6, 2>()
        .unwrap();
        let values = analyze_constants::<4, 48, 6, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("OFFSET"), Some(2));
        assert_eq!(values.resolve("ENABLED"), Some(1));

        let non_const =
            Parser::new("fn offset() -> u32 { 2 } const BAD: u32 = const { offset() };")
                .parse_module::<4, 2>()
                .unwrap();
        assert_eq!(
            analyze_constants::<4, 32, 4, 2>(&non_const, TargetLayout::X86_64)
                .unwrap_err()
                .kind,
            SemanticErrorKind::UnsupportedConstCall
        );
    }

    #[test]
    fn evaluates_nested_prior_integer_const_function_calls_with_a_depth_bound() {
        let module = Parser::new(
            "const fn sub(left: u32, right: u32) -> u32 { left - right } const fn halve(value: u32) -> u32 { sub(value, 22) } const DIRECT: u32 = sub(sub(88, 44), 22); const THROUGH_BODY: u32 = halve(44);",
        )
        .parse_module::<8, 4>()
        .unwrap();
        let values = analyze_constants::<4, 64, 8, 4>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("DIRECT"), Some(22));
        assert_eq!(values.resolve("THROUGH_BODY"), Some(22));

        let shadowing = Parser::new(
            "const fn value() -> u32 { 99 } const fn identity(value: u32) -> u32 { value } const RESULT: u32 = identity(42);",
        )
        .parse_module::<4, 2>()
        .unwrap();
        let values = analyze_constants::<4, 32, 4, 2>(&shadowing, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("RESULT"), Some(42));

        let refutable_parameter = Parser::new(
            "const value: u32 = 99; const fn identity(value: u32) -> u32 { value } const RESULT: u32 = identity(42);",
        )
        .parse_module::<4, 2>()
        .unwrap();
        assert_eq!(
            analyze_constants::<4, 32, 4, 2>(&refutable_parameter, TargetLayout::X86_64)
                .unwrap_err()
                .kind,
            SemanticErrorKind::UnsupportedParameterPattern
        );

        let too_deep = Parser::new(
            "const fn id(value: u8) -> u8 { value } const BAD: u8 = id(id(id(id(id(id(id(id(id(1)))))))));",
        )
        .parse_module::<4, 2>()
        .unwrap();
        assert_eq!(
            analyze_constants::<2, 64, 4, 2>(&too_deep, TargetLayout::X86_64)
                .unwrap_err()
                .kind,
            SemanticErrorKind::UnsupportedConstCall
        );
    }

    #[test]
    fn resolves_const_functions_independently_of_declaration_order() {
        let source = "const RESULT: usize = outer(41); const READY: bool = ready(42); \
            const fn outer(value: usize) -> usize { increment(value) } \
            const fn ready(value: usize) -> bool { increment(value) == 43 } \
            const fn increment(value: usize) -> usize { value + 1 }";
        let module = Parser::new(source).parse_module::<8, 2>().unwrap();
        let table = analyze_constants::<4, 32, 8, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(table.resolve("RESULT"), Some(42));
        assert_eq!(table.resolve("READY"), Some(1));

        let source = "const BAD: i32 = identity(42); \
            const unsafe fn identity(value: i32) -> i32 { value }";
        let module = Parser::new(source).parse_module::<4, 2>().unwrap();
        let error = analyze_constants::<4, 32, 4, 2>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::InvalidScalarConstCallTarget);
    }

    #[test]
    fn const_functions_cannot_read_callers_local_bindings() {
        for source in [
            concat!(
                "const fn read() -> i32 { amount } ",
                "const fn build() -> i32 { let amount: i32 = 42; read() } ",
                "const RESULT: i32 = build();",
            ),
            concat!(
                "const fn read() -> bool { ready } ",
                "const fn build() -> bool { let ready: bool = true; read() } ",
                "const RESULT: bool = build();",
            ),
            concat!(
                "const fn read() -> i32 { amount } ",
                "const fn build(amount: i32) -> i32 { read() } ",
                "const RESULT: i32 = build(42);",
            ),
        ] {
            let module = Parser::new(source).parse_module::<4, 2>().unwrap();
            let error =
                analyze_constants::<4, 32, 4, 2>(&module, TargetLayout::X86_64).unwrap_err();
            assert_eq!(error.kind, SemanticErrorKind::UnresolvedConstantName);
        }
    }

    #[test]
    fn evaluates_integer_const_calls_as_composed_expression_operands() {
        let module = Parser::new(
            "const fn add(left: u8, right: u8) -> u8 { left + right } const fn adjust(value: i32, offset: i32) -> i32 { value + offset } const COMPOSED: u8 = add(20, 1) * 2; const LAZY: u8 = if add(1, 1) < 3 { add(40, 2) } else { add(255, 1) }; const SIGNED: i32 = adjust(-8, 50) - 84; const WIDE: u16 = add(254, 1) as u16 + 1; const PASS: bool = add(20, 22) == 42;",
        )
        .parse_module::<8, 4>()
        .unwrap();
        let values = analyze_constants::<8, 96, 8, 4>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("COMPOSED"), Some(42));
        assert_eq!(values.resolve("LAZY"), Some(42));
        assert_eq!(values.resolve("SIGNED"), Some((u32::MAX - 41) as u128));
        assert_eq!(values.resolve("WIDE"), Some(256));
        assert_eq!(values.resolve("PASS"), Some(1));

        let overflow =
            Parser::new("const fn maximum() -> u8 { 255 } const BAD: u8 = maximum() + 1;")
                .parse_module::<4, 2>()
                .unwrap();
        assert_eq!(
            analyze_constants::<2, 32, 4, 2>(&overflow, TargetLayout::X86_64)
                .unwrap_err()
                .kind,
            SemanticErrorKind::ConstantOutOfRange
        );
    }

    #[test]
    fn evaluates_typed_shift_distances_in_wide_const_functions() {
        let module = Parser::new(
            "const fn unsigned(value: u128, distance: u32) -> u128 { value >> distance } const fn signed(value: i128, distance: u32) -> i128 { value >> distance } const fn unsigned_assign(value: u128, distance: u32) -> u128 { let mut result: u128 = value; result >>= distance; result } const fn signed_assign(value: i128, distance: u32) -> i128 { let mut result: i128 = value; result >>= distance; result } const fn unsigned_matches(value: u128, distance: u32, expected: u128) -> bool { (value >> distance) == expected } const fn signed_matches(value: i128, distance: u32, expected: i128) -> bool { (value >> distance) == expected }",
        )
        .parse_module::<10, 4>()
        .unwrap();
        let values = analyze_constants::<2, 32, 10, 4>(&module, TargetLayout::X86_64).unwrap();
        let unsigned = 1512366075204170947332355369683137040u128;
        let signed = -1512366075204170947332355369683137040i128;
        assert_eq!(
            evaluate_scalar_const_function(
                &module,
                &values,
                TargetLayout::X86_64,
                "unsigned",
                &[unsigned, 65],
            ),
            Some(unsigned >> 65)
        );
        assert_eq!(
            evaluate_scalar_const_function(
                &module,
                &values,
                TargetLayout::X86_64,
                "signed",
                &[signed as u128, 65],
            ),
            Some((signed >> 65) as u128)
        );
        assert_eq!(
            evaluate_scalar_const_function(
                &module,
                &values,
                TargetLayout::X86_64,
                "unsigned_matches",
                &[unsigned, 65, unsigned >> 65],
            ),
            Some(1)
        );
        assert_eq!(
            evaluate_scalar_const_function(
                &module,
                &values,
                TargetLayout::X86_64,
                "signed_matches",
                &[signed as u128, 65, (signed >> 65) as u128],
            ),
            Some(1)
        );
        assert_eq!(
            evaluate_scalar_const_function(
                &module,
                &values,
                TargetLayout::X86_64,
                "unsigned_assign",
                &[unsigned, 65],
            ),
            Some(unsigned >> 65)
        );
        assert_eq!(
            evaluate_scalar_const_function(
                &module,
                &values,
                TargetLayout::X86_64,
                "signed_assign",
                &[signed as u128, 65],
            ),
            Some((signed >> 65) as u128)
        );
    }

    #[test]
    fn evaluates_typed_shift_distances_in_named_wide_constants() {
        let module = Parser::new(
            "const DISTANCE: u32 = 65; const UNSIGNED: u128 = 1512366075204170947332355369683137040u128 >> DISTANCE; const SIGNED: i128 = -1512366075204170947332355369683137040i128 >> DISTANCE; const UNSIGNED_MATCH: bool = (1512366075204170947332355369683137040u128 >> DISTANCE) == UNSIGNED; const SIGNED_MATCH: bool = (-1512366075204170947332355369683137040i128 >> DISTANCE) == SIGNED;",
        )
        .parse_module::<8, 2>()
        .unwrap();
        let values = analyze_constants::<8, 64, 8, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(
            values.resolve("UNSIGNED"),
            Some(1512366075204170947332355369683137040u128 >> 65)
        );
        assert_eq!(
            values.resolve("SIGNED"),
            Some((-1512366075204170947332355369683137040i128 >> 65) as u128)
        );
        assert_eq!(values.resolve("UNSIGNED_MATCH"), Some(1));
        assert_eq!(values.resolve("SIGNED_MATCH"), Some(1));
    }

    #[test]
    fn evaluates_unconditional_early_returns_in_const_functions() {
        let module = Parser::new(
            "const fn integer(value: u8) -> u8 { let adjusted = value + 1; return adjusted; let ignored = 255 / 0; ignored } const fn boolean() -> bool { return true; false } const VALUE: u8 = integer(41); const FLAG: bool = boolean();",
        )
        .parse_module::<8, 2>()
        .unwrap();
        let values = analyze_constants::<4, 64, 8, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("VALUE"), Some(42));
        assert_eq!(values.resolve("FLAG"), Some(1));
    }

    #[test]
    fn evaluates_exhaustive_conditional_returns_lazily_in_const_functions() {
        let module = Parser::new(
            "const fn choose(value: u8) -> u8 { if value == 0 { return 42; } else if value == 1 { return value + 41; } else if value == 2 { return 84 / value; } else { return 126 / value; } } const fn invert(select: bool) -> bool { if select { return false; } else { return true; } } const FIRST: u8 = choose(0); const MIDDLE: u8 = choose(1); const LATER: u8 = choose(2); const FALLBACK: u8 = choose(3); const FLAG: bool = invert(false);",
        )
        .parse_module::<10, 2>()
        .unwrap();
        let values = analyze_constants::<8, 96, 10, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("FIRST"), Some(42));
        assert_eq!(values.resolve("MIDDLE"), Some(42));
        assert_eq!(values.resolve("LATER"), Some(42));
        assert_eq!(values.resolve("FALLBACK"), Some(42));
        assert_eq!(values.resolve("FLAG"), Some(1));
    }

    #[test]
    fn evaluates_non_exhaustive_return_chains_and_fallthrough_in_const_functions() {
        let module = Parser::new(
            "const fn choose(value: u8) -> u8 { if value == 0 { return 42; } else if value == 1 { return 42 / value; } 84 / value } const FIRST: u8 = choose(0); const SECOND: u8 = choose(1); const FALLTHROUGH: u8 = choose(2);",
        )
        .parse_module::<6, 2>()
        .unwrap();
        let values = analyze_constants::<4, 64, 6, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("FIRST"), Some(42));
        assert_eq!(values.resolve("SECOND"), Some(42));
        assert_eq!(values.resolve("FALLTHROUGH"), Some(42));
    }

    #[test]
    fn const_tail_locals_receive_the_declared_integer_type() {
        let source = "const fn value() -> u8 { let mut result = 41; result += 1; \
            let result = result; result } \
            const fn shifted() -> u8 { let first = 21 << 1u32; let second = first; second } \
            const RESULT: u8 = value(); const SHIFTED: u8 = shifted();";
        let module = Parser::new(source).parse_module::<4, 4>().unwrap();
        let table = analyze_constants::<4, 32, 4, 4>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(table.resolve("RESULT"), Some(42));
        assert_eq!(table.resolve("SHIFTED"), Some(42));

        for source in [
            "const fn value() -> u8 { let mut result = 255; result += 1; \
                result -= 1; result } const RESULT: u8 = value();",
            "const fn value() -> u8 { let mut first = 255; first += 1; \
                first -= 1; let second = first; second } const RESULT: u8 = value();",
        ] {
            let module = Parser::new(source).parse_module::<4, 4>().unwrap();
            let error =
                analyze_constants::<4, 32, 4, 4>(&module, TargetLayout::X86_64).unwrap_err();
            assert_eq!(error.kind, SemanticErrorKind::ConstantOutOfRange);
        }

        let source = "const fn value() -> u8 { let result = 42u16; result } \
            const RESULT: u8 = value();";
        let module = Parser::new(source).parse_module::<4, 4>().unwrap();
        let error = analyze_constants::<4, 32, 4, 4>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(
            error.kind,
            SemanticErrorKind::Execution(ExecutionError::IntegerResultTypeMismatch)
        );
    }

    #[test]
    fn evaluates_conditional_const_assignments_lazily() {
        let module = Parser::new(
            "const fn choose(value: u8) -> u8 { let mut result = value; if value == 0 { result = 40; value + 1; result += 2; return result; } else if value == 1 { result = 40; 84 / value; result += 2; return result; } else if value == 2 { result = 40; 42 / value; result += 2; return result; } else { result = 40; value + 10; result += 2; return result; } 1 / value } const FIRST: u8 = choose(0); const MIDDLE: u8 = choose(1); const LATER: u8 = choose(2); const FALLBACK: u8 = choose(3); const fn optional(value: u8) -> u8 { let mut result = 40; if value == 0 { result += 1; value + 1; result += 1; } else if value == 1 { result += 3; value + 1; result -= 1; } result } const UNSELECTED: u8 = optional(2);",
        )
        .parse_module::<8, 2>()
        .unwrap();
        let values = analyze_constants::<8, 96, 8, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("FIRST"), Some(42));
        assert_eq!(values.resolve("MIDDLE"), Some(42));
        assert_eq!(values.resolve("LATER"), Some(42));
        assert_eq!(values.resolve("FALLBACK"), Some(42));
        assert_eq!(values.resolve("UNSELECTED"), Some(40));

        let selected_failure = Parser::new(
            "const fn fail(value: u8) -> u8 { let mut result = value; if value == 0 { result = 1; 1 / value; result += 1; } result } const BAD: u8 = fail(0);",
        )
        .parse_module::<4, 2>()
        .unwrap();
        assert!(analyze_constants::<2, 48, 4, 2>(&selected_failure, TargetLayout::X86_64).is_err());
    }

    #[test]
    fn evaluates_scoped_conditional_locals_in_const_functions() {
        let module = Parser::new(
            "const fn choose(value: u8, select: bool) -> u8 { let mut result = value; if select { let mut result: u8 = 40; result += 2; return result; } else { let selected: u8 = 84 / value; selected + 1; result = selected; } result } const SELECTED: u8 = choose(0, true); const FALLBACK: u8 = choose(2, false);",
        )
        .parse_module::<6, 4>()
        .unwrap();
        let values = analyze_constants::<4, 64, 6, 4>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SELECTED"), Some(42));
        assert_eq!(values.resolve("FALLBACK"), Some(42));
    }

    #[test]
    fn evaluates_scoped_loop_locals_and_expressions_in_const_functions() {
        let module = Parser::new(
            "const fn count(limit: u8, stop: u8) -> u8 { let mut i: u8 = 0; let mut total: u8 = 0; while i < limit { loop { break; } let current: u8 = i + 1; current + 10; i = current; if i % 3 == 0 { let selected: u8 = current; total += selected; } else if i % 2 == 0 { let even: u8 = 2; total += even; } else { let fallback: u8 = 1; total += fallback; } if i % 2 == 0 { let skipped: u8 = current; skipped + 10; continue; } if i == stop { let selected: u8 = current; selected + 20; break; } total + current; } total } const STOPPED: u8 = count(5, 3); const COMPLETE: u8 = count(4, 99); const fn choose(value: u8) -> u8 { loop { if value == 0 { let selected: u8 = 42; selected + 1; return selected; } return value; } } const RETURNED: u8 = choose(0);",
        )
        .parse_module::<6, 4>()
        .unwrap();
        let values = analyze_constants::<4, 96, 6, 4>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("STOPPED"), Some(6));
        assert_eq!(values.resolve("COMPLETE"), Some(8));
        assert_eq!(values.resolve("RETURNED"), Some(42));
    }

    #[test]
    fn evaluates_terminal_control_from_loop_alternative_arms() {
        let module = Parser::new(
            "const fn probe(limit: u8, mode: u8) -> u8 { let mut i: u8 = 0; let mut total: u8 = 0; while i < limit { i += 1; if mode == 0 { let selected: u8 = i; total += selected; break; } else if mode == 1 { let repeated: u8 = 2; total += repeated; continue; } else if mode == 2 { let stopped: u8 = 3; total += stopped; break; } else { let returned: u8 = i + 40; return returned; } } total } const ZERO: u8 = probe(0, 99); const PRIMARY: u8 = probe(5, 0); const REPEATED: u8 = probe(5, 1); const LATER: u8 = probe(5, 2); const RETURNED: u8 = probe(5, 99);",
        )
        .parse_module::<8, 4>()
        .unwrap();
        let values = analyze_constants::<5, 96, 8, 4>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("ZERO"), Some(0));
        assert_eq!(values.resolve("PRIMARY"), Some(1));
        assert_eq!(values.resolve("REPEATED"), Some(10));
        assert_eq!(values.resolve("LATER"), Some(3));
        assert_eq!(values.resolve("RETURNED"), Some(41));
    }

    #[test]
    fn evaluates_scoped_actions_before_an_inner_loop_break() {
        let module = Parser::new(
            "const fn sum(limit: u16) -> u32 { let mut i: u16 = 0; let mut total: u32 = 0; while i < limit { loop { let selected: u32 = i as u32 + 1; selected + 10; total += selected; break; } i += 1; } total } const ZERO: u32 = sum(0); const ONE: u32 = sum(1); const FIVE: u32 = sum(5);",
        )
        .parse_module::<5, 2>()
        .unwrap();
        let values = analyze_constants::<3, 64, 5, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("ZERO"), Some(0));
        assert_eq!(values.resolve("ONE"), Some(1));
        assert_eq!(values.resolve("FIVE"), Some(15));
    }

    #[test]
    fn evaluates_repeated_inner_iterations_until_a_conditional_break() {
        let module = Parser::new(
            "const fn sum(limit: u8) -> u16 { let mut outer: u8 = 0; let mut inner: u8 = 0; let mut total: u16 = 0; while outer < limit { loop { let selected: u8 = inner + 1; inner = selected; total += selected as u16; if selected == 3 { break; } } outer += 1; inner = 0; } total } const ZERO: u16 = sum(0); const ONE: u16 = sum(1); const FIVE: u16 = sum(5);",
        )
        .parse_module::<5, 4>()
        .unwrap();
        let values = analyze_constants::<3, 96, 5, 4>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("ZERO"), Some(0));
        assert_eq!(values.resolve("ONE"), Some(6));
        assert_eq!(values.resolve("FIVE"), Some(30));
    }

    #[test]
    fn evaluates_conditional_continue_inside_a_repeated_inner_loop() {
        let module = Parser::new(
            "const fn sum(limit: u8) -> u16 { let mut outer: u8 = 0; let mut inner: u8 = 0; let mut total: u16 = 0; while outer < limit { loop { let selected: u8 = inner + 1; inner = selected; if selected % 2 == 0 { continue; } total += selected as u16; if selected == 5 { break; } } outer += 1; inner = 0; } total } const ZERO: u16 = sum(0); const ONE: u16 = sum(1); const FIVE: u16 = sum(5);",
        )
        .parse_module::<5, 4>()
        .unwrap();
        let values = analyze_constants::<3, 96, 5, 4>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("ZERO"), Some(0));
        assert_eq!(values.resolve("ONE"), Some(9));
        assert_eq!(values.resolve("FIVE"), Some(45));
    }

    #[test]
    fn evaluates_ordered_continues_and_returns_inside_an_inner_loop() {
        let module = Parser::new(
            "const fn sum(limit: u8, first: u8, second: u8) -> u16 { let mut outer: u8 = 0; let mut inner: u8 = 0; let mut total: u16 = 0; while outer < limit { while inner < 5 { inner += 1; if inner == first { continue; } if inner == second { continue; } total += inner as u16; } outer += 1; inner = 0; } total } const fn choose(limit: u8, skip: u8, stop: u8) -> u8 { let mut outer: u8 = 0; let mut inner: u8 = 0; while outer < limit { while inner < 3 { inner += 1; if inner == skip { continue; } if inner == stop { return outer + 40; } } outer += 1; inner = 0; } outer } const TWO_SKIPS: u16 = sum(1, 1, 2); const SAME_SKIP: u16 = sum(1, 2, 2); const CONTINUE_WINS: u8 = choose(5, 1, 1); const RETURN_WINS: u8 = choose(5, 4, 1);",
        )
        .parse_module::<8, 4>()
        .unwrap();
        let values = analyze_constants::<4, 192, 8, 4>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("TWO_SKIPS"), Some(12));
        assert_eq!(values.resolve("SAME_SKIP"), Some(13));
        assert_eq!(values.resolve("CONTINUE_WINS"), Some(5));
        assert_eq!(values.resolve("RETURN_WINS"), Some(40));
    }

    #[test]
    fn evaluates_positioned_conditional_breaks_inside_an_inner_loop() {
        let module = Parser::new(
            "const fn sum(limit: u8, first: u8, second: u8) -> u16 { let mut outer: u8 = 0; let mut inner: u8 = 0; let mut total: u16 = 0; while outer < limit { while inner < 5 { inner += 1; if inner == first { break; } total += inner as u16; if inner == second { break; } } outer += 1; inner = 0; } total } const FIRST: u16 = sum(1, 1, 2); const SECOND: u16 = sum(1, 4, 2); const LATE: u16 = sum(1, 4, 4); const NATURAL: u16 = sum(1, 6, 7);",
        )
        .parse_module::<6, 4>()
        .unwrap();
        let values = analyze_constants::<4, 128, 6, 4>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("FIRST"), Some(0));
        assert_eq!(values.resolve("SECOND"), Some(3));
        assert_eq!(values.resolve("LATE"), Some(6));
        assert_eq!(values.resolve("NATURAL"), Some(15));
    }

    #[test]
    fn evaluates_actions_before_nested_branch_terminals() {
        let module = Parser::new(
            "const fn choose(mode: u8) -> u8 { let mut inner: u8 = 0; loop { loop { inner += 1; if mode == 0 { let result: u8 = inner + 40; result + 1; return result; } if mode == 1 && inner < 3 { inner += 1; continue; } if mode == 2 { inner += 4; break; } break; } return inner; } } const fn choose_else(primary: bool) -> u8 { loop { loop { if primary { let result: u8 = 40; return result; } else { let result: u8 = 50; return result; } } } } const fn choose_else_if(primary: bool, alternative: bool) -> u8 { let mut outer: u8 = 0; let mut inner: u8 = 0; while outer < 1 { loop { if primary { let selected: u8 = 60; return selected; } else if alternative { let result: u8 = 70; return result; } inner += 1; if inner == 1 { break; } } outer += 1; } 80 } const fn choose_chain(primary: bool, first: bool, second: bool) -> u8 { loop { loop { if primary { return 90; } else if first { return 91; } else if second { return 92; } else { return 93; } } } } const RETURNED: u8 = choose(0); const CONTINUED: u8 = choose(1); const BROKEN: u8 = choose(2); const FALLTHROUGH: u8 = choose(3); const PRIMARY: u8 = choose_else(true); const ELSE: u8 = choose_else(false); const ELSE_IF_PRIMARY: u8 = choose_else_if(true, false); const ELSE_IF_ALTERNATIVE: u8 = choose_else_if(false, true); const ELSE_IF_FALLTHROUGH: u8 = choose_else_if(false, false); const CHAIN_PRIMARY: u8 = choose_chain(true, true, true); const CHAIN_FIRST: u8 = choose_chain(false, true, true); const CHAIN_SECOND: u8 = choose_chain(false, false, true); const CHAIN_ELSE: u8 = choose_chain(false, false, false);",
        )
        .parse_module::<17, 4>()
        .unwrap();
        let values = analyze_constants::<13, 128, 17, 4>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("RETURNED"), Some(41));
        assert_eq!(values.resolve("CONTINUED"), Some(3));
        assert_eq!(values.resolve("BROKEN"), Some(5));
        assert_eq!(values.resolve("FALLTHROUGH"), Some(1));
        assert_eq!(values.resolve("PRIMARY"), Some(40));
        assert_eq!(values.resolve("ELSE"), Some(50));
        assert_eq!(values.resolve("ELSE_IF_PRIMARY"), Some(60));
        assert_eq!(values.resolve("ELSE_IF_ALTERNATIVE"), Some(70));
        assert_eq!(values.resolve("ELSE_IF_FALLTHROUGH"), Some(80));
        assert_eq!(values.resolve("CHAIN_PRIMARY"), Some(90));
        assert_eq!(values.resolve("CHAIN_FIRST"), Some(91));
        assert_eq!(values.resolve("CHAIN_SECOND"), Some(92));
        assert_eq!(values.resolve("CHAIN_ELSE"), Some(93));
    }

    #[test]
    fn evaluates_unconditional_continue_inside_an_inner_while_loop() {
        let module = Parser::new(
            "const fn count(limit: u8) -> u8 { let mut outer: u8 = 0; let mut inner: u8 = 0; while outer < limit { while inner < 3 { let selected: u8 = inner + 1; inner = selected; continue; let unreachable: u8 = 255 + 1; return unreachable; } outer += 1; inner = 0; } outer } const ZERO: u8 = count(0); const ONE: u8 = count(1); const FIVE: u8 = count(5);",
        )
        .parse_module::<5, 4>()
        .unwrap();
        let values = analyze_constants::<3, 96, 5, 4>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("ZERO"), Some(0));
        assert_eq!(values.resolve("ONE"), Some(1));
        assert_eq!(values.resolve("FIVE"), Some(5));
    }

    #[test]
    fn evaluates_inner_loop_with_only_conditional_continue_and_return() {
        let module = Parser::new(
            "const fn spin(enter: bool, stop: u16) -> u16 { let mut inner: u16 = 0; while enter { loop { inner += 1; if inner < stop { continue; } if inner == stop { return inner; } } } 0 } const SKIP: u16 = spin(false, 200); const ONE: u16 = spin(true, 1); const TWO_HUNDRED: u16 = spin(true, 200);",
        )
        .parse_module::<5, 4>()
        .unwrap();
        let values = analyze_constants::<3, 96, 5, 4>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SKIP"), Some(0));
        assert_eq!(values.resolve("ONE"), Some(1));
        assert_eq!(values.resolve("TWO_HUNDRED"), Some(200));
    }

    #[test]
    fn bounds_empty_and_action_only_inner_loops() {
        let skipped = Parser::new(
            "const fn spin(enter: bool) -> u8 { while enter { loop {} } 42 } const VALUE: u8 = spin(false);",
        )
        .parse_module::<3, 2>()
        .unwrap();
        let values = analyze_constants::<2, 48, 3, 2>(&skipped, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("VALUE"), Some(42));

        for source in [
            "const fn spin() -> u8 { while true { loop {} } 0 } const BAD: u8 = spin();",
            "const fn spin() -> u8 { while true { loop { 1; } } 0 } const BAD: u8 = spin();",
        ] {
            let module = Parser::new(source).parse_module::<3, 2>().unwrap();
            assert_eq!(
                analyze_constants::<2, 48, 3, 2>(&module, TargetLayout::X86_64)
                    .unwrap_err()
                    .kind,
                SemanticErrorKind::ConstLoopLimitExceeded
            );
        }
    }

    #[test]
    fn evaluates_empty_while_and_bounds_top_level_diverging_loops() {
        let skipped = Parser::new(
            "const fn probe(enter: bool) -> u8 { while enter {} 42 } const VALUE: u8 = probe(false);",
        )
        .parse_module::<3, 2>()
        .unwrap();
        let values = analyze_constants::<2, 48, 3, 2>(&skipped, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("VALUE"), Some(42));

        for source in [
            "const fn spin() -> u8 { loop {} } const BAD: u8 = spin();",
            "const fn spin() -> u8 { loop { 1; } } const BAD: u8 = spin();",
        ] {
            let module = Parser::new(source).parse_module::<3, 2>().unwrap();
            assert_eq!(
                analyze_constants::<2, 48, 3, 2>(&module, TargetLayout::X86_64)
                    .unwrap_err()
                    .kind,
                SemanticErrorKind::ConstLoopLimitExceeded
            );
        }
    }

    #[test]
    fn evaluates_matching_labels_on_statement_loop_controls() {
        let module = Parser::new(
            "const fn sum(limit: u8, stop: u8) -> u16 { let mut i: u8 = 0; let mut total: u16 = 0; 'count: while i < limit { i += 1; if i % 2 == 0 { continue 'count; } else if i == stop { break 'count; } total += i as u16; } 'once: loop { break 'once; } total } const EARLY: u16 = sum(5, 3); const COMPLETE: u16 = sum(5, 99);",
        )
        .parse_module::<4, 4>()
        .unwrap();
        let values = analyze_constants::<3, 128, 4, 4>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("EARLY"), Some(1));
        assert_eq!(values.resolve("COMPLETE"), Some(9));
    }

    #[test]
    fn evaluates_labeled_controls_targeting_inner_and_outer_loops() {
        let module = Parser::new(
            "const fn sum(limit: u8) -> u16 { let mut outer: u8 = 0; let mut total: u16 = 0; 'outer: while outer < limit { outer += 1; 'inner: loop { let selected: u8 = outer; if selected == 0 { continue 'inner; } if selected % 2 == 0 { continue 'outer; } if selected == 5 { break 'outer; } break 'inner; } total += outer as u16; } total } const ZERO: u16 = sum(0); const FOUR: u16 = sum(4); const TEN: u16 = sum(10);",
        )
        .parse_module::<5, 4>()
        .unwrap();
        let values = analyze_constants::<3, 160, 5, 4>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("ZERO"), Some(0));
        assert_eq!(values.resolve("FOUR"), Some(4));
        assert_eq!(values.resolve("TEN"), Some(4));

        let direct = Parser::new(
            "const fn count(limit: u8) -> u8 { let mut outer: u8 = 0; 'outer: while outer < limit { outer += 1; 'inner: loop { continue 'outer; } } outer } const fn once(enter: bool) -> u8 { let mut outer: u8 = 0; 'outer: while enter { outer += 1; 'inner: loop { break 'outer; } } outer } const COUNT: u8 = count(5); const BREAK: u8 = once(true); const SKIP: u8 = once(false);",
        )
        .parse_module::<7, 4>()
        .unwrap();
        let values = analyze_constants::<4, 160, 7, 4>(&direct, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("COUNT"), Some(5));
        assert_eq!(values.resolve("BREAK"), Some(1));
        assert_eq!(values.resolve("SKIP"), Some(0));
    }

    #[test]
    fn evaluates_condition_headed_inner_while_loops() {
        let module = Parser::new(
            "const fn sum(limit: u8) -> u16 { let mut outer: u8 = 0; let mut inner: u8 = 0; let mut total: u16 = 0; while outer < limit { while inner < 3 { inner += 1; total += inner as u16; } outer += 1; inner = 0; } total } const ZERO: u16 = sum(0); const ONE: u16 = sum(1); const FIVE: u16 = sum(5);",
        )
        .parse_module::<5, 4>()
        .unwrap();
        let values = analyze_constants::<3, 96, 5, 4>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("ZERO"), Some(0));
        assert_eq!(values.resolve("ONE"), Some(6));
        assert_eq!(values.resolve("FIVE"), Some(30));
    }

    #[test]
    fn evaluates_nested_while_with_continue_and_break_controls() {
        let module = Parser::new(
            "const fn sum(outer_limit: u8, inner_limit: u8) -> u16 { let mut outer: u8 = 0; let mut inner: u8 = 0; let mut total: u16 = 0; while outer < outer_limit { while inner < inner_limit { let selected: u8 = inner + 1; inner = selected; if selected % 2 == 0 { continue; } total += selected as u16; if selected == 5 { break; } } outer += 1; inner = 0; } total } const ZERO: u16 = sum(0, 7); const HEAD_EXIT: u16 = sum(1, 0); const NATURAL: u16 = sum(1, 4); const BREAK: u16 = sum(1, 7); const FIVE: u16 = sum(5, 7);",
        )
        .parse_module::<7, 4>()
        .unwrap();
        let values = analyze_constants::<5, 128, 7, 4>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("ZERO"), Some(0));
        assert_eq!(values.resolve("HEAD_EXIT"), Some(0));
        assert_eq!(values.resolve("NATURAL"), Some(4));
        assert_eq!(values.resolve("BREAK"), Some(9));
        assert_eq!(values.resolve("FIVE"), Some(45));
    }

    #[test]
    fn distinguishes_unconditional_inner_break_from_while_fallthrough() {
        let module = Parser::new(
            "const fn count(limit: u8, enter: bool) -> u8 { let mut i: u8 = 0; while i < limit { while enter { break; } i += 1; } i } const FALSE_HEAD: u8 = count(5, false); const TRUE_BREAK: u8 = count(5, true);",
        )
        .parse_module::<4, 2>()
        .unwrap();
        let values = analyze_constants::<2, 48, 4, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("FALSE_HEAD"), Some(5));
        assert_eq!(values.resolve("TRUE_BREAK"), Some(5));
    }

    #[test]
    fn evaluates_typed_return_from_an_inner_loop_body() {
        let module = Parser::new(
            "const fn probe(limit: u8, enter: bool) -> u8 { let mut i: u8 = 0; while i < limit { while enter { let selected: u8 = i + 40; return selected; } i += 1; } i } const FALSE_HEAD: u8 = probe(5, false); const TRUE_RETURN: u8 = probe(5, true);",
        )
        .parse_module::<4, 2>()
        .unwrap();
        let values = analyze_constants::<2, 64, 4, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("FALSE_HEAD"), Some(5));
        assert_eq!(values.resolve("TRUE_RETURN"), Some(40));
    }

    #[test]
    fn evaluates_bounded_boolean_const_function_calls_and_parameters() {
        let module = Parser::new(
            "const fn invert(value: bool) -> bool { !value } const fn both(left: bool, right: bool) -> bool { left && right } const fn positive(value: i32) -> bool { value > 0 } const fn choose(condition: bool, left: u8, right: u8) -> u8 { if condition { left } else { right } } const FLAG: bool = invert(false) && both(true, positive(42)); const VALUE: u8 = choose(FLAG, 42, 0);",
        )
        .parse_module::<8, 4>()
        .unwrap();
        let values = analyze_constants::<4, 96, 8, 4>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("FLAG"), Some(1));
        assert_eq!(values.resolve("VALUE"), Some(42));

        let lazy = Parser::new(
            "const fn dangerous(value: u8) -> bool { value / 0 == 0 } const SAFE: bool = true || dangerous(1);",
        )
        .parse_module::<4, 2>()
        .unwrap();
        assert_eq!(
            analyze_constants::<2, 48, 4, 2>(&lazy, TargetLayout::X86_64)
                .unwrap()
                .resolve("SAFE"),
            Some(1)
        );

        for (source, expected) in [
            (
                "const fn integer() -> u8 { 1 } const BAD: bool = integer();",
                SemanticErrorKind::UnsupportedConstCall,
            ),
            (
                "const fn boolean() -> bool { true } const BAD: u8 = boolean();",
                SemanticErrorKind::UnsupportedConstCall,
            ),
            (
                "const fn boolean(value: bool) -> bool { value } const BAD: bool = boolean(1);",
                SemanticErrorKind::ScalarConstCallArgumentTypeMismatch,
            ),
        ] {
            let module = Parser::new(source).parse_module::<4, 2>().unwrap();
            assert_eq!(
                analyze_constants::<2, 32, 4, 2>(&module, TargetLayout::X86_64)
                    .unwrap_err()
                    .kind,
                expected
            );
        }
    }

    #[test]
    fn evaluates_terminating_self_recursive_const_functions_with_a_hard_limit() {
        let module = Parser::new(
            "const fn gcd(left: u32, right: u32) -> u32 { if right == 0 { left } else { gcd(right, left % right) } } const fn descend(value: i32) -> i32 { if value == 0 { -42 } else { descend(value - 1) } } const fn even(value: u8) -> bool { if value == 0 { true } else { !even(value - 1) } } const GCD: u32 = gcd(48, 18); const SIGNED: i32 = descend(4); const EVEN: bool = even(4);",
        )
        .parse_module::<8, 4>()
        .unwrap();
        let values = analyze_constants::<4, 128, 8, 4>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("GCD"), Some(6));
        assert_eq!(values.resolve("SIGNED"), Some((u32::MAX - 41) as u128));
        assert_eq!(values.resolve("EVEN"), Some(1));

        for source in [
            "const fn forever(value: u8) -> u8 { forever(value) } const BAD: u8 = forever(1);",
            "const fn first(value: u8) -> u8 { second(value) } const fn second(value: u8) -> u8 { first(value) } const BAD: u8 = first(1);",
        ] {
            let module = Parser::new(source).parse_module::<4, 2>().unwrap();
            assert_eq!(
                analyze_constants::<2, 64, 4, 2>(&module, TargetLayout::X86_64)
                    .unwrap_err()
                    .kind,
                SemanticErrorKind::UnsupportedConstCall
            );
        }
    }

    #[test]
    fn evaluates_const_function_locals_and_conditional_returns() {
        let module = Parser::new(
            "const fn adjust(value: i32) -> i32 { let offset: i32 = 2; if value < 0 { return -value + offset; } value + offset } const fn enabled(value: bool) -> bool { let inverted: bool = !value; if inverted { return true; } false } const fn identity(value: usize) -> usize { return value; } const ADJUSTED: i32 = adjust(-40); const ENABLED: bool = enabled(false); const IDENTITY: usize = identity(42);",
        )
        .parse_module::<8, 4>()
        .unwrap();
        let values = analyze_constants::<4, 96, 8, 4>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("ADJUSTED"), Some(42));
        assert_eq!(values.resolve("ENABLED"), Some(1));
        assert_eq!(values.resolve("IDENTITY"), Some(42));

        let guarded_local = Parser::new(
            "const fn guarded(value: u8, stop: bool) -> u8 { if stop { return 7; } let adjusted: u8 = value + 1; adjusted * 2 } const EARLY: u8 = guarded(255, true); const FALLTHROUGH: u8 = guarded(20, false);",
        )
        .parse_module::<3, 2>()
        .unwrap();
        let values =
            analyze_constants::<2, 64, 3, 2>(&guarded_local, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("EARLY"), Some(7));
        assert_eq!(values.resolve("FALLTHROUGH"), Some(42));

        let guarded_assignment = Parser::new(
            "const fn guarded(value: u8, stop: bool) -> u8 { let mut adjusted: u8 = value; if stop { return 7; } adjusted += 1; adjusted * 2 } const EARLY: u8 = guarded(255, true); const FALLTHROUGH: u8 = guarded(20, false);",
        )
        .parse_module::<3, 2>()
        .unwrap();
        let values =
            analyze_constants::<2, 64, 3, 2>(&guarded_assignment, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("EARLY"), Some(7));
        assert_eq!(values.resolve("FALLTHROUGH"), Some(42));

        let fibonacci = Parser::new(
            "const fn fibonacci(n: u32) -> u32 { if n == 0 { return 0; } let mut previous: u32 = 0; let mut current: u32 = 1; let mut index: u32 = 1; while index < n { current += previous; previous = current - previous; index += 1; } current } const ZERO: u32 = fibonacci(0); const ONE: u32 = fibonacci(1); const TEN: u32 = fibonacci(10);",
        )
        .parse_module::<4, 4>()
        .unwrap();
        let values = analyze_constants::<4, 96, 4, 4>(&fibonacci, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("ZERO"), Some(0));
        assert_eq!(values.resolve("ONE"), Some(1));
        assert_eq!(values.resolve("TEN"), Some(55));

        let alternating_guards = Parser::new(
            "const fn classify(value: u32, first: bool, second: bool) -> u32 { let mut result: u32 = value; if first { return 1; } result += 1; if second { return 2; } result *= 2; result } const FIRST: u32 = classify(4294967295, true, false); const SECOND: u32 = classify(20, false, true); const FALLTHROUGH: u32 = classify(20, false, false);",
        )
        .parse_module::<4, 4>()
        .unwrap();
        let values =
            analyze_constants::<4, 96, 4, 4>(&alternating_guards, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("FIRST"), Some(1));
        assert_eq!(values.resolve("SECOND"), Some(2));
        assert_eq!(values.resolve("FALLTHROUGH"), Some(42));

        let assignment = Parser::new(
            "const fn mutate() -> u8 { let mut value: u8 = 1; value += 1; value } const fn toggle() -> bool { let mut value: bool = false; value ^= true; value } const fn swap() -> u8 { let mut left: u8 = 1; let mut right: u8 = 2; left ^= right; right ^= left; left ^= right; left } const MUTATED: u8 = mutate(); const TOGGLED: bool = toggle(); const SWAPPED: u8 = swap();",
        )
        .parse_module::<8, 4>()
        .unwrap();
        let values = analyze_constants::<4, 64, 8, 4>(&assignment, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("MUTATED"), Some(2));
        assert_eq!(values.resolve("TOGGLED"), Some(1));
        assert_eq!(values.resolve("SWAPPED"), Some(2));

        for (source, expected) in [
            (
                "const fn immutable() -> u8 { let value: u8 = 1; value += 1; value } const BAD: u8 = immutable();",
                SemanticErrorKind::UnsupportedConstCall,
            ),
            (
                "const fn overflow() -> u8 { let mut value: u8 = 255; value += 1; value } const BAD: u8 = overflow();",
                SemanticErrorKind::ConstantOutOfRange,
            ),
            (
                "const fn divide() -> i32 { let mut value: i32 = 42; value /= 0; value } const BAD: i32 = divide();",
                SemanticErrorKind::Execution(ExecutionError::Arithmetic(
                    ConstEvalError::DivisionByZero,
                )),
            ),
        ] {
            let module = Parser::new(source).parse_module::<4, 2>().unwrap();
            assert_eq!(
                analyze_constants::<2, 48, 4, 2>(&module, TargetLayout::X86_64)
                    .unwrap_err()
                    .kind,
                expected
            );
        }
    }

    #[test]
    fn evaluates_bounded_const_function_statement_loops() {
        let module = Parser::new(
            "const fn count(limit: u32) -> u32 { let mut index: u32 = 0; while index < limit { index += 1; } index } const fn even_sum(limit: u32) -> u32 { let mut index: u32 = 0; let mut total: u32 = 0; while index < limit { index += 1; if index % 2 != 0 { continue; } total += index; if total >= 42 { break; } } total } const fn until() -> u32 { let mut value: u32 = 0; loop { value += 1; if value == 42 { break; } } value } const fn immediate() -> u32 { loop { return 42; } } const COUNT: u32 = count(35); const SUM: u32 = even_sum(20); const UNTIL: u32 = until(); const IMMEDIATE: u32 = immediate();",
        )
        .parse_module::<8, 4>()
        .unwrap();
        let values = analyze_constants::<4, 96, 8, 4>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("COUNT"), Some(35));
        assert_eq!(values.resolve("SUM"), Some(42));
        assert_eq!(values.resolve("UNTIL"), Some(42));
        assert_eq!(values.resolve("IMMEDIATE"), Some(42));

        let staged = Parser::new(
            "const fn staged(limit: u32) -> u32 { let mut value: u32 = 0; while value < limit { value += 1; } value *= 2; value } const STAGED: u32 = staged(21);",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let values = analyze_constants::<2, 64, 2, 2>(&staged, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("STAGED"), Some(42));

        let post_loop_return = Parser::new(
            "const fn classify(limit: u32) -> u32 { let mut value: u32 = 0; while value < limit { value += 1; } if value == 42 { return 7; } value += 1; value } const HIT: u32 = classify(42); const MISS: u32 = classify(3);",
        )
        .parse_module::<3, 2>()
        .unwrap();
        let values =
            analyze_constants::<2, 64, 3, 2>(&post_loop_return, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("HIT"), Some(7));
        assert_eq!(values.resolve("MISS"), Some(4));

        let post_loop_guards = Parser::new(
            "const fn classify(value: u32, limit: u32, first: bool, second: bool) -> u32 { let mut index: u32 = 0; let mut result: u32 = value; while index < limit { index += 1; } if first && index == limit { return 1; } result += 1; if second && index == limit { return 2; } result *= 2; result } const FIRST: u32 = classify(4294967295, 3, true, false); const SECOND: u32 = classify(20, 3, false, true); const FALLTHROUGH: u32 = classify(20, 3, false, false);",
        )
        .parse_module::<4, 4>()
        .unwrap();
        let values =
            analyze_constants::<4, 96, 4, 4>(&post_loop_guards, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("FIRST"), Some(1));
        assert_eq!(values.resolve("SECOND"), Some(2));
        assert_eq!(values.resolve("FALLTHROUGH"), Some(42));

        let sequential = Parser::new(
            "const fn traverse(first: u32, second: u32) -> u32 { let mut value: u32 = 0; while value < first { value += 1; } while value < second { value += 1; } value } const FORWARD: u32 = traverse(17, 42); const ALREADY_PAST: u32 = traverse(42, 17);",
        )
        .parse_module::<3, 2>()
        .unwrap();
        let values = analyze_constants::<2, 64, 3, 2>(&sequential, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("FORWARD"), Some(42));
        assert_eq!(values.resolve("ALREADY_PAST"), Some(42));

        let post_loop_local = Parser::new(
            "const fn finish(limit: u32) -> u32 { let mut value: u32 = 0; while value < limit { value += 1; } let offset: u32 = value + 2; offset * 2 } const FINISHED: u32 = finish(19);",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let values =
            analyze_constants::<2, 64, 2, 2>(&post_loop_local, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("FINISHED"), Some(42));

        let primes = Parser::new(
            "const fn prime(value: u32) -> bool { let mut divisor: u32 = 3; if value % 2 == 0 { return false; } loop { if value % divisor == 0 { return false; } if divisor * divisor > value { return true; } divisor += 2; } false } const PRIME: bool = prime(113); const COMPOSITE: bool = prime(117);",
        )
        .parse_module::<4, 4>()
        .unwrap();
        let values = analyze_constants::<4, 96, 4, 4>(&primes, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("PRIME"), Some(1));
        assert_eq!(values.resolve("COMPOSITE"), Some(0));

        let endless = Parser::new(
            "const fn endless() -> u8 { let mut value: u8 = 0; while true { value += 0; } value } const BAD: u8 = endless();",
        )
        .parse_module::<4, 2>()
        .unwrap();
        assert_eq!(
            analyze_constants::<2, 48, 4, 2>(&endless, TargetLayout::X86_64)
                .unwrap_err()
                .kind,
            SemanticErrorKind::ConstLoopLimitExceeded
        );

        let overflow = Parser::new(
            "const fn overflow() -> u8 { let mut value: u8 = 255; while true { value += 1; } value } const BAD: u8 = overflow();",
        )
        .parse_module::<4, 2>()
        .unwrap();
        assert_eq!(
            analyze_constants::<2, 48, 4, 2>(&overflow, TargetLayout::X86_64)
                .unwrap_err()
                .kind,
            SemanticErrorKind::ConstantOutOfRange
        );
    }

    #[test]
    fn translates_expression_errors_to_module_spans() {
        let source = "const VALUE: usize = 1 + ;";
        let module = Parser::new(source).parse_module::<2, 2>().unwrap();
        let error = analyze_constants::<2, 8, 2, 2>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(
            error.kind,
            SemanticErrorKind::Expression(ExpressionErrorKind::ExpectedExpression)
        );
        let Some(Item::Const(constant)) = module.items()[0] else {
            panic!("expected constant")
        };
        assert_eq!(error.span.start, constant.initializer_span.end);
    }

    #[test]
    fn enforces_constant_capacity() {
        let module = Parser::new("const A: u8 = 1; const B: u8 = 2;")
            .parse_module::<2, 2>()
            .unwrap();
        let error = analyze_constants::<1, 8, 2, 2>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::TooManyConstants);
    }

    #[test]
    fn resolves_immutable_statics_with_constants() {
        let module = Parser::new(
            "const BASE: usize = { 10 }; static SHIFTED: usize = { BASE << 4 }; const SELECTED: u32 = if { true } { { 42 } } else { { 1 / 0 } };",
        )
        .parse_module::<4, 2>()
        .unwrap();
        let values = analyze_constants::<4, 24, 4, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("BASE"), Some(10));
        assert_eq!(values.resolve("SHIFTED"), Some(160));
        assert_eq!(values.resolve("SELECTED"), Some(42));
    }

    #[test]
    fn enforces_declared_integer_and_target_pointer_ranges() {
        let byte = Parser::new("const VALUE: u8 = 256;")
            .parse_module::<2, 2>()
            .unwrap();
        let error = analyze_constants::<2, 8, 2, 2>(&byte, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::ConstantOutOfRange);

        let pointer = Parser::new("const VALUE: usize = 4294967296;")
            .parse_module::<2, 2>()
            .unwrap();
        let target = TargetLayout::new(32).unwrap();
        let error = analyze_constants::<2, 8, 2, 2>(&pointer, target).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::ConstantOutOfRange);
        assert_eq!(TargetLayout::new(24), None);
    }

    #[test]
    fn evaluates_integer_size_of_with_the_target_pointer_width() {
        let module = Parser::new(concat!(
            "const PTR: usize = ::core::mem::size_of::<isize>(); ",
            "const WIDE: usize = ::core::mem::size_of::<u128,>();",
        ))
        .parse_module::<2, 1>()
        .unwrap();
        for (bits, pointer_bytes) in [(16, 2), (32, 4), (64, 8)] {
            let target = TargetLayout::new(bits).unwrap();
            let values = analyze_constants::<2, 8, 2, 1>(&module, target).unwrap();
            assert_eq!(values.resolve("PTR"), Some(pointer_bytes));
            assert_eq!(values.resolve("WIDE"), Some(16));
            assert_eq!(values.resolve_type("PTR"), Some(crate::IntegerType::Usize));
            assert_eq!(values.resolve_type("WIDE"), Some(crate::IntegerType::Usize));
        }
        let wrong_type = Parser::new("const BYTES: u16 = ::core::mem::size_of::<u16>();")
            .parse_module::<1, 1>()
            .unwrap();
        assert!(analyze_constants::<1, 8, 1, 1>(&wrong_type, TargetLayout::X86_64).is_err());
    }

    #[test]
    fn evaluates_size_of_for_bool_char_and_unit() {
        let module = Parser::new(concat!(
            "const BYTES_BOOL: usize = ::core::mem::size_of::<bool>(); ",
            "const BYTES_CHAR: usize = ::core::mem::size_of::<char>(); ",
            "const BYTES_UNIT: usize = ::core::mem::size_of::<(),>();",
        ))
        .parse_module::<3, 1>()
        .unwrap();
        for bits in [16, 32, 64] {
            let target = TargetLayout::new(bits).unwrap();
            let values = analyze_constants::<3, 8, 3, 1>(&module, target).unwrap();
            for (name, value) in [("BYTES_BOOL", 1), ("BYTES_CHAR", 4), ("BYTES_UNIT", 0)] {
                assert_eq!(values.resolve(name), Some(value));
                assert_eq!(values.resolve_type(name), Some(crate::IntegerType::Usize));
            }
        }
    }

    #[test]
    fn evaluates_integer_array_size_of_with_layout_bounds() {
        let module = Parser::new(concat!(
            "const PTRS: usize = ::core::mem::size_of::<[usize; 3usize]>(); ",
            "const EMPTY: usize = ::core::mem::size_of::<[u128; 0],>();",
        ))
        .parse_module::<2, 1>()
        .unwrap();
        for (bits, pointer_bytes) in [(16, 2), (32, 4), (64, 8)] {
            let target = TargetLayout::new(bits).unwrap();
            let values = analyze_constants::<2, 8, 2, 1>(&module, target).unwrap();
            assert_eq!(values.resolve("PTRS"), Some(3 * pointer_bytes));
            assert_eq!(values.resolve("EMPTY"), Some(0));
            assert_eq!(values.resolve_type("PTRS"), Some(crate::IntegerType::Usize));
        }

        let too_large = Parser::new("const BYTES: usize = ::core::mem::size_of::<[u16; 16384]>();")
            .parse_module::<1, 1>()
            .unwrap();
        assert!(analyze_constants::<1, 8, 1, 1>(&too_large, TargetLayout::new(16).unwrap()).is_err());
        let wrong_length = Parser::new("const BYTES: usize = ::core::mem::size_of::<[u16; 3u8]>();")
            .parse_module::<1, 1>()
            .unwrap();
        assert!(analyze_constants::<1, 8, 1, 1>(&wrong_length, TargetLayout::X86_64).is_err());
    }

    #[test]
    fn named_size_of_uses_the_type_namespace_and_checks_unchosen_branches() {
        let module = Parser::new(concat!(
            "const PTR_BYTES: usize = ::core::mem::size_of::<crate::Word>(); ",
            "type Word = usize; const Word: u8 = 1; ",
            "struct Empty; use self::Empty as Tag; ",
            "const EMPTY_BYTES: usize = ::core::mem::size_of::<Tag>();",
        ))
        .parse_module::<6, 1>()
        .unwrap();
        for (bits, pointer_bytes) in [(16, 2), (32, 4), (64, 8)] {
            let target = TargetLayout::new(bits).unwrap();
            let values = analyze_constants::<3, 8, 6, 1>(&module, target).unwrap();
            assert_eq!(values.resolve("PTR_BYTES"), Some(pointer_bytes));
            assert_eq!(values.resolve_type("PTR_BYTES"), Some(crate::IntegerType::Usize));
            assert_eq!(values.resolve("EMPTY_BYTES"), Some(0));
        }

        const INVALID: &str =
            "const BYTES: usize = if false { ::core::mem::size_of::<Missing>() } else { 42 };";
        let module = Parser::new(INVALID).parse_module::<1, 1>().unwrap();
        let error = analyze_constants::<1, 8, 1, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::UnsupportedSizeOfType);
        assert_eq!(&INVALID[error.span.start..error.span.end], "Missing");
    }

    #[test]
    fn relative_size_of_resolves_core_in_the_type_namespace() {
        let module = Parser::new(concat!(
            "const core: u8 = 7; ",
            "const BYTES: usize = core::mem::size_of::<[u16; 3]>();",
        ))
        .parse_module::<2, 1>()
        .unwrap();
        let values = analyze_constants::<2, 8, 2, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("BYTES"), Some(6));

        let module = Parser::new(concat!(
            "struct core; ",
            "const BYTES: usize = ::core::mem::size_of::<u16>();",
        ))
        .parse_module::<2, 1>()
        .unwrap();
        let values = analyze_constants::<1, 8, 2, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("BYTES"), Some(2));

        const SHADOWED: &str = concat!(
            "type Local = u8; use self::Local as core; ",
            "const BYTES: usize = if false { core::mem::size_of::<u16>() } else { 42 };",
        );
        let module = Parser::new(SHADOWED).parse_module::<3, 1>().unwrap();
        let error = analyze_constants::<1, 8, 3, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::ShadowedCoreLayoutPath);
        assert_eq!(&SHADOWED[error.span.start..error.span.end], "core");
        assert_eq!(error.span.start, SHADOWED.rfind("core").unwrap());
    }

    #[test]
    fn evaluates_c_struct_size_with_field_alignment_and_padding() {
        let module = Parser::new(concat!(
            "#[repr(C)] struct Inner { short: u16, tag: i8 } ",
            "#[repr(C,)] struct Outer(u8, Inner, u16); ",
            "#[repr(C)] struct Wide { first: u8, value: u128, last: u8 } ",
            "type Alias = Outer; ",
            "const NESTED: usize = core::mem::size_of::<Alias>(); ",
            "const WIDE: usize = ::core::mem::size_of::<Wide>();",
        ))
        .parse_module::<6, 1>()
        .unwrap();
        let values = analyze_constants::<2, 8, 6, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("NESTED"), Some(8));
        assert_eq!(values.resolve("WIDE"), Some(48));

        let error = analyze_constants::<2, 8, 6, 1>(&module, TargetLayout::NVPTX64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::UnsupportedSizeOfType);
        let unspecified = TargetLayout::new(64).unwrap();
        let error = analyze_constants::<2, 8, 6, 1>(&module, unspecified).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::UnsupportedSizeOfType);

        let misplaced = Parser::new("#[repr(C)] const VALUE: u8 = 0;")
            .parse_module::<1, 1>()
            .unwrap_err();
        assert_eq!(misplaced.kind, crate::ParseErrorKind::RepresentationRequiresStruct);
    }

    #[test]
    fn evaluates_align_of_with_the_same_native_layout_as_size_of() {
        let module = Parser::new(concat!(
            "#[repr(C)] struct Header(u8, u128); ",
            "const HEADER_ALIGN: usize = core::mem::align_of::<Header>(); ",
            "const HEADER_SIZE: usize = ::core::mem::size_of::<Header>(); ",
            "const ARRAY_ALIGN: usize = ::core::mem::align_of::<[usize; 0]>(); ",
            "const UNIT_ALIGN: usize = core::mem::align_of::<()>();",
        ))
        .parse_module::<5, 1>()
        .unwrap();
        let values = analyze_constants::<4, 8, 5, 1>(&module, TargetLayout::X86_64).unwrap();
        for (name, value) in [
            ("HEADER_ALIGN", 16),
            ("HEADER_SIZE", 32),
            ("ARRAY_ALIGN", 8),
            ("UNIT_ALIGN", 1),
        ] {
            assert_eq!(values.resolve(name), Some(value));
            assert_eq!(values.resolve_type(name), Some(crate::IntegerType::Usize));
        }
        let target = TargetLayout::new(64).unwrap();
        let error = analyze_constants::<4, 8, 5, 1>(&module, target).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::UnsupportedAlignOfType);
    }

    #[test]
    fn evaluates_offset_of_for_nested_and_tuple_c_fields() {
        let module = Parser::new(concat!(
            "#[repr(C)] struct Inner { tag: u8, value: u32 } ",
            "#[repr(C)] struct Outer { tag: u8, inner: Inner } ",
            "#[repr(C)] struct Pair(u8, u64); type Alias = Outer; ",
            "const NESTED: usize = core::mem::offset_of!{Alias, inner.value,}; ",
            "const TUPLE: usize = ::core::mem::offset_of![Pair, 1];",
        ))
        .parse_module::<6, 1>()
        .unwrap();
        let values = analyze_constants::<2, 8, 6, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("NESTED"), Some(8));
        assert_eq!(values.resolve("TUPLE"), Some(8));
        assert_eq!(values.resolve_type("NESTED"), Some(crate::IntegerType::Usize));

        const MISSING: &str = concat!(
            "#[repr(C)] struct Header { tag: u8 } ",
            "const OFFSET: usize = core::mem::offset_of!(Header, missing);",
        );
        let module = Parser::new(MISSING).parse_module::<2, 1>().unwrap();
        let error = analyze_constants::<1, 8, 2, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::UnsupportedOffsetOfField);
        assert_eq!(&MISSING[error.span.start..error.span.end], "missing");
    }

    #[test]
    fn single_field_default_struct_layouts_compose_with_c_fields() {
        let module = Parser::new(concat!(
            "struct Key(u32); ",
            "#[repr(align(16))] struct Raised(Key); ",
            "#[repr(C)] struct Entry { tag: u8, key: Raised } ",
            "const WRAPPED: usize = core::mem::size_of::<Key>(); ",
            "const SIZE: usize = core::mem::size_of::<Entry>(); ",
            "const ALIGNMENT: usize = core::mem::align_of::<Raised>(); ",
            "const OFFSET: usize = core::mem::offset_of!(Entry, key.0);",
        ))
        .parse_module::<7, 1>()
        .unwrap();
        let values = analyze_constants::<4, 12, 7, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("WRAPPED"), Some(4));
        assert_eq!(values.resolve("SIZE"), Some(32));
        assert_eq!(values.resolve("ALIGNMENT"), Some(16));
        assert_eq!(values.resolve("OFFSET"), Some(16));

        const MISSING: &str = concat!(
            "struct Key(u32); ",
            "const OFFSET: usize = core::mem::offset_of!(Key, 1);",
        );
        let module = Parser::new(MISSING).parse_module::<2, 1>().unwrap();
        let error = analyze_constants::<1, 8, 2, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::UnsupportedOffsetOfField);
        assert_eq!(&MISSING[error.span.start..error.span.end], "1");
    }

    #[test]
    fn transparent_struct_layout_inherits_one_field_and_places_markers_at_its_end() {
        let module = Parser::new(concat!(
            "#[repr(transparent)] struct Word { before: (), value: u32, after: [u8; 0] } ",
            "#[repr(transparent)] struct Marker([u64; 0], ()); ",
            "const SIZE: usize = core::mem::size_of::<Word>(); ",
            "const ALIGNMENT: usize = core::mem::align_of::<Word>(); ",
            "const BEFORE: usize = core::mem::offset_of!(Word, before); ",
            "const VALUE: usize = core::mem::offset_of!(Word, value); ",
            "const AFTER: usize = core::mem::offset_of!(Word, after); ",
            "const MARKER: usize = core::mem::align_of::<Marker>();",
        ))
        .parse_module::<8, 1>()
        .unwrap();
        let values = analyze_constants::<6, 12, 8, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(4));
        assert_eq!(values.resolve("ALIGNMENT"), Some(4));
        assert_eq!(values.resolve("BEFORE"), Some(4));
        assert_eq!(values.resolve("VALUE"), Some(0));
        assert_eq!(values.resolve("AFTER"), Some(4));
        assert_eq!(values.resolve("MARKER"), Some(8));

        const INVALID: &str = "#[repr(transparent)] struct Word(u16, [u64; 0]);";
        let module = Parser::new(INVALID).parse_module::<1, 1>().unwrap();
        let error = analyze_constants::<1, 8, 1, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::TooManyTransparentLayoutFields);
        assert_eq!(&INVALID[error.span.start..error.span.end], "[u64; 0]");

        let error = Parser::new("#[repr(C, transparent)] struct Word(u16);")
            .parse_module::<1, 1>()
            .unwrap_err();
        assert_eq!(error.kind, crate::ParseErrorKind::ConflictingTransparentRepresentation);
    }

    #[test]
    fn c_struct_layout_applies_explicit_alignment_as_a_minimum() {
        let module = Parser::new(concat!(
            "#[repr(align(4096))] struct Marker; ",
            "#[repr(C)] struct Outer { tag: u8, marker: Marker } ",
            "#[repr(C, align(1))] struct Wide(u128); ",
            "const SIZE: usize = core::mem::size_of::<Outer>(); ",
            "const OFFSET: usize = core::mem::offset_of!(Outer, marker); ",
            "const MARKER: usize = core::mem::align_of::<Marker>(); ",
            "const WIDE: usize = core::mem::align_of::<Wide>();",
        ))
        .parse_module::<7, 1>()
        .unwrap();
        let values = analyze_constants::<4, 8, 7, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(4096));
        assert_eq!(values.resolve("OFFSET"), Some(4096));
        assert_eq!(values.resolve("MARKER"), Some(4096));
        assert_eq!(values.resolve("WIDE"), Some(16));

        const INVALID: &str = "#[repr(C, align(3))] struct Packet(u8);";
        let error = Parser::new(INVALID).parse_module::<1, 1>().unwrap_err();
        assert_eq!(error.kind, crate::ParseErrorKind::InvalidRepresentationAlignment);
        assert_eq!(&INVALID[error.span.start..error.span.end], "3");
    }

    #[test]
    fn c_struct_layout_preserves_array_element_stride_and_alignment() {
        let module = Parser::new(concat!(
            "#[repr(C)] struct Header { tag: u8, value: u32 } ",
            "#[repr(C)] struct Buffer { tag: u16, items: [Header; 2usize], empty: [u64; 0], tail: u8 } ",
            "const SIZE: usize = core::mem::size_of::<Buffer>(); ",
            "const ALIGNMENT: usize = core::mem::align_of::<Buffer>(); ",
            "const ITEMS: usize = core::mem::offset_of!(Buffer, items); ",
            "const TAIL: usize = core::mem::offset_of!(Buffer, tail);",
        ))
        .parse_module::<6, 1>()
        .unwrap();
        let values = analyze_constants::<4, 8, 6, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(32));
        assert_eq!(values.resolve("ALIGNMENT"), Some(8));
        assert_eq!(values.resolve("ITEMS"), Some(4));
        assert_eq!(values.resolve("TAIL"), Some(24));

        const RECURSIVE: &str = "struct Node { children: [Node; 0] }";
        let module = Parser::new(RECURSIVE).parse_module::<1, 1>().unwrap();
        let error = analyze_constants::<1, 8, 1, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::RecursiveStructFieldType);
        assert_eq!(&RECURSIVE[error.span.start..error.span.end], "[Node; 0]");
    }

    #[test]
    fn c_struct_layout_caps_field_alignment_for_packed_structs() {
        let module = Parser::new(concat!(
            "#[repr(C)] struct Header(u8, u32); ",
            "#[repr(C, packed(2))] struct Record { tag: u8, inner: Header, tail: u32 } ",
            "const SIZE: usize = core::mem::size_of::<Record>(); ",
            "const ALIGNMENT: usize = core::mem::align_of::<Record>(); ",
            "const VALUE: usize = core::mem::offset_of!(Record, inner.1); ",
            "const TAIL: usize = core::mem::offset_of!(Record, tail);",
        ))
        .parse_module::<6, 1>()
        .unwrap();
        let values = analyze_constants::<4, 8, 6, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(14));
        assert_eq!(values.resolve("ALIGNMENT"), Some(2));
        assert_eq!(values.resolve("VALUE"), Some(6));
        assert_eq!(values.resolve("TAIL"), Some(10));

        const INVALID: &str = concat!(
            "#[repr(align(1))] struct Marker; ",
            "struct Wrapper { field: Marker } ",
            "#[repr(packed)] struct Record(Wrapper);",
        );
        let module = Parser::new(INVALID).parse_module::<3, 1>().unwrap();
        let error = analyze_constants::<1, 8, 3, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::PackedStructContainsAlignedStruct);
        assert_eq!(&INVALID[error.span.start..error.span.end], "Wrapper");
    }

    #[test]
    fn array_layout_queries_resolve_scalar_aliases_and_struct_elements() {
        let module = Parser::new(concat!(
            "#[repr(C, packed)] struct Header(u8, u32); ",
            "#[repr(align(4096))] struct Marker; ",
            "type Word = u16; ",
            "const WORDS: usize = core::mem::size_of::<[self::Word; 3usize]>(); ",
            "const HEADERS: usize = ::core::mem::size_of::<[Header; 2]>(); ",
            "const MARKER: usize = core::mem::align_of::<[Marker; 0]>(); ",
            "const TEXT: usize = core::mem::size_of::<[char; 3]>();",
        ))
        .parse_module::<7, 1>()
        .unwrap();
        let values = analyze_constants::<4, 8, 7, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("WORDS"), Some(6));
        assert_eq!(values.resolve("HEADERS"), Some(10));
        assert_eq!(values.resolve("MARKER"), Some(4096));
        assert_eq!(values.resolve("TEXT"), Some(12));

        const INVALID: &str =
            "const SIZE: usize = core::mem::size_of::<[Missing; 0]>();";
        let module = Parser::new(INVALID).parse_module::<1, 1>().unwrap();
        let error = analyze_constants::<1, 8, 1, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::UnsupportedSizeOfType);
        assert_eq!(&INVALID[error.span.start..error.span.end], "[Missing; 0]");
    }

    #[test]
    fn nested_fixed_arrays_check_each_dimension_and_support_unit_elements() {
        let module = Parser::new(concat!(
            "#[repr(C)] struct Cell(u8, u32); ",
            "#[repr(C)] struct Grid { prefix: u8, unit: ( /* empty */ ), cells: [[Cell; 2]; 3] } ",
            "const SIZE: usize = core::mem::size_of::<Grid>(); ",
            "const CELLS: usize = core::mem::offset_of!(Grid, cells); ",
            "const UNIT_ARRAY: usize = ::core::mem::size_of::<[[(); 2]; 3]>(); ",
            "const UNIT_ALIGN: usize = core::mem::align_of::<[[(); 2]; 0]>();",
        ))
        .parse_module::<6, 1>()
        .unwrap();
        let values = analyze_constants::<4, 8, 6, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(52));
        assert_eq!(values.resolve("CELLS"), Some(4));
        assert_eq!(values.resolve("UNIT_ARRAY"), Some(0));
        assert_eq!(values.resolve("UNIT_ALIGN"), Some(1));

        const INVALID: &str =
            "const SIZE: usize = core::mem::size_of::<[[u64; 1152921504606846976]; 0]>();";
        let module = Parser::new(INVALID).parse_module::<1, 1>().unwrap();
        let error = analyze_constants::<1, 8, 1, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::UnsupportedSizeOfType);
        assert_eq!(&INVALID[error.span.start..error.span.end], "[[u64; 1152921504606846976]; 0]");
    }

    #[test]
    fn array_type_aliases_keep_layouts_and_reject_recursive_expansion() {
        let module = Parser::new(concat!(
            "#[repr(C)] struct Cell(u8, u32); ",
            "type Row = [Cell; 2]; type Matrix = [Row; 2]; ",
            "type Glyph = char; type Empty = (); ",
            "#[repr(C)] struct Grid { tag: u8, empty: Empty, cells: Matrix, glyph: Glyph } ",
            "const SIZE: usize = core::mem::size_of::<Grid>(); ",
            "const CELLS: usize = core::mem::offset_of!(Grid, cells); ",
            "const GLYPHS: usize = ::core::mem::size_of::<[Glyph; 2]>();",
        ))
        .parse_module::<9, 1>()
        .unwrap();
        let values = analyze_constants::<3, 8, 9, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(40));
        assert_eq!(values.resolve("CELLS"), Some(4));
        assert_eq!(values.resolve("GLYPHS"), Some(8));

        let portable = Parser::new(concat!(
            "type Row = [usize; 3]; type Grid = [Row; 2]; ",
            "const SIZE: usize = ::core::mem::size_of::<Grid>();",
        ))
        .parse_module::<3, 1>()
        .unwrap();
        let values = analyze_constants::<1, 8, 3, 1>(&portable, TargetLayout::new(16).unwrap())
            .unwrap();
        assert_eq!(values.resolve("SIZE"), Some(12));

        const RECURSIVE: &str = "type Table = [Row; 0]; type Row = Table;";
        let module = Parser::new(RECURSIVE).parse_module::<2, 1>().unwrap();
        let error = analyze_constants::<1, 8, 2, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::CyclicTypeAlias);
        assert_eq!(&RECURSIVE[error.span.start..error.span.end], "[Row; 0]");
    }

    #[test]
    fn fieldless_repr_u8_enum_keeps_layout_through_aliases_and_fields() {
        let module = Parser::new(concat!(
            "#[repr(u8)] enum Mode { Low = 3, High, Idle = 1 } ",
            "use self::Mode as Signal; ",
            "#[repr(C)] struct Record { tag: u8, mode: Signal, words: [Signal; 2], tail: u16 } ",
            "const SIZE: usize = ::core::mem::size_of::<Record>(); ",
            "const ALIGNMENT: usize = core::mem::align_of::<Signal>(); ",
            "const OFFSET: usize = core::mem::offset_of!(Record, tail);",
        ))
        .parse_module::<6, 1>()
        .unwrap();
        let values = analyze_constants::<3, 8, 6, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(6));
        assert_eq!(values.resolve("ALIGNMENT"), Some(1));
        assert_eq!(values.resolve("OFFSET"), Some(4));

        const DUPLICATE: &str = "#[repr(u8)] enum Mode { Low = 3, High, Again = 4 }";
        let error = Parser::new(DUPLICATE).parse_module::<1, 1>().unwrap_err();
        assert_eq!(error.kind, crate::ParseErrorKind::DuplicateEnumDiscriminant);
        assert_eq!(&DUPLICATE[error.span.start..error.span.end], "Again");
    }

    #[test]
    fn fieldless_integer_representations_check_signed_and_wide_discriminants() {
        let module = Parser::new(concat!(
            "#[repr(i8)] enum Mode { Low = -128i8, Next, Zero = -0, End = 127 } ",
            "#[repr(u128)] enum Wide { Last = 340282366920938463463374607431768211455u128 } ",
            "#[repr(C)] struct Record { tag: Mode, wide: Wide } ",
            "const SIZE: usize = core::mem::size_of::<Record>(); ",
            "const ALIGNMENT: usize = core::mem::align_of::<Wide>(); ",
            "const OFFSET: usize = core::mem::offset_of!(Record, wide);",
        ))
        .parse_module::<6, 1>()
        .unwrap();
        let values = analyze_constants::<3, 8, 6, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(32));
        assert_eq!(values.resolve("ALIGNMENT"), Some(16));
        assert_eq!(values.resolve("OFFSET"), Some(16));

        const INVALID: &str = "#[repr(i8)] enum Mode { Negative = -1, Zero, Same = -0 }";
        let error = Parser::new(INVALID).parse_module::<1, 1>().unwrap_err();
        assert_eq!(error.kind, crate::ParseErrorKind::DuplicateEnumDiscriminant);
        assert_eq!(&INVALID[error.span.start..error.span.end], "Same");
    }

    #[test]
    fn pointer_sized_enum_discriminants_follow_the_selected_target() {
        const SIGNED: &str = concat!(
            "#[repr(isize)] enum Mode { Min = -32768isize, Last = 32767isize, After } ",
            "const SIZE: usize = core::mem::size_of::<Mode>();",
        );
        let module = Parser::new(SIGNED).parse_module::<2, 1>().unwrap();
        let bits16 = TargetLayout::new(16).unwrap();
        let bits32 = TargetLayout::new(32).unwrap();
        let values = analyze_constants::<1, 8, 2, 1>(&module, bits32).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(4));
        let error = analyze_constants::<1, 8, 2, 1>(&module, bits16).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::EnumDiscriminantTargetWidth);
        assert_eq!(&SIGNED[error.span.start..error.span.end], "After");

        let bounded = Parser::new(concat!(
            "#[repr(isize)] enum Mode { Min = -32768isize } ",
            "#[repr(usize)] enum Limit { Max = 65535usize } ",
            "const SIZE: usize = core::mem::size_of::<[Limit; 2]>();",
        ))
        .parse_module::<3, 1>()
        .unwrap();
        let values = analyze_constants::<1, 8, 3, 1>(&bounded, bits16).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(4));

        const TOO_LOW: &str = "#[repr(isize)] enum Mode { Low = -32769 }";
        let module = Parser::new(TOO_LOW).parse_module::<1, 1>().unwrap();
        let error = analyze_constants::<1, 8, 1, 1>(&module, bits16).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::EnumDiscriminantTargetWidth);
        assert_eq!(&TOO_LOW[error.span.start..error.span.end], "Low");
    }

    #[test]
    fn c_enum_layout_uses_the_native_c_integer_range() {
        let module = Parser::new(concat!(
            "#[repr(C)] enum Mode { Low = -2147483648isize, High = 2147483647 } ",
            "#[repr(C)] enum Range { High = 4294967295 } ",
            "#[repr(C)] struct Record { tag: u8, mode: Mode } ",
            "const SIZE: usize = core::mem::size_of::<Record>(); ",
            "const ALIGNMENT: usize = core::mem::align_of::<Range>(); ",
            "const OFFSET: usize = core::mem::offset_of!(Record, mode);",
        ))
        .parse_module::<6, 1>()
        .unwrap();
        let values = analyze_constants::<3, 8, 6, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(8));
        assert_eq!(values.resolve("ALIGNMENT"), Some(4));
        assert_eq!(values.resolve("OFFSET"), Some(4));

        const INVALID: &str = "#[repr(C)] enum Mode { Low = -1, TooHigh = 2147483648 }";
        let error = Parser::new(INVALID).parse_module::<1, 1>().unwrap_err();
        assert_eq!(error.kind, crate::ParseErrorKind::UnsupportedCEnumDiscriminant);
        assert_eq!(&INVALID[error.span.start..error.span.end], "TooHigh");
    }

    #[test]
    fn native_fieldless_enum_layout_uses_discriminant_range_and_isize_values() {
        let module = Parser::new(concat!(
            "enum Empty {} enum Single { Only = 255 } ",
            "enum Byte { A = 0, B = 255 } enum Wide { Low = -129, Next } ",
            "const EMPTY: usize = core::mem::size_of::<Empty>(); ",
            "const SINGLE: usize = core::mem::align_of::<Single>(); ",
            "const SMALL: usize = core::mem::size_of::<Byte>(); ",
            "const LARGE: usize = core::mem::size_of::<Wide>(); ",
            "const NEXT: i32 = Wide::Next as i32;",
        ))
        .parse_module::<9, 1>()
        .unwrap();
        for target in [TargetLayout::new(16).unwrap(), TargetLayout::X86_64] {
            let values = analyze_constants::<5, 12, 9, 1>(&module, target).unwrap();
            assert_eq!(values.resolve("EMPTY"), Some(0));
            assert_eq!(values.resolve("SINGLE"), Some(1));
            assert_eq!(values.resolve("SMALL"), Some(1));
            assert_eq!(values.resolve("LARGE"), Some(2));
            assert_eq!(values.resolve("NEXT"), Some(u128::from((-128i32) as u32)));
        }

        const TOO_WIDE: &str = "enum Single { High = 32768 }";
        let module = Parser::new(TOO_WIDE).parse_module::<1, 1>().unwrap();
        let error = analyze_constants::<1, 8, 1, 1>(&module, TargetLayout::new(16).unwrap())
            .unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::EnumDiscriminantTargetWidth);
        assert_eq!(&TOO_WIDE[error.span.start..error.span.end], "High");
    }

    #[test]
    fn native_uniform_integer_payloads_have_hosted_layouts() {
        let source = concat!(
            "enum Reply { Pending(Word), Complete(u16), Empty } type Word = u16; ",
            "const W: usize = core::mem::size_of::<Reply>(); ",
            "const A: usize = core::mem::align_of::<Reply>();",
        );
        let module = Parser::new(source).parse_module::<4, 0>().unwrap();
        let values = analyze_constants::<2, 12, 4, 0>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("W"), Some(4));
        assert_eq!(values.resolve("A"), Some(2));

        for (from, to, token) in [
            ("Complete(u16)", "Complete(u32)", "u32"),
            ("type Word = u16", "type Word = bool", "Word"),
        ] {
            let invalid = source.replace(from, to);
            let error = Parser::new(&invalid).parse_module::<4, 0>().unwrap_err();
            assert_eq!(error.kind, crate::ParseErrorKind::UnsupportedNativeEnumPayload);
            assert_eq!(&invalid[error.span.start..error.span.end], token);
        }
    }

    #[test]
    fn scalar_tuple_payload_enums_use_integer_tags_and_checked_variant_layout() {
        let module = Parser::new(concat!(
            "#[repr(u8)] enum Small { Word(u16), Empty } ",
            "#[repr(i8)] enum Wide { Data(u128) = -2, Next } ",
            "#[repr(u16)] enum Zero { Data(()), Empty } ",
            "const SMALL: usize = core::mem::size_of::<Small>(); ",
            "const WIDE: usize = core::mem::size_of::<Wide>(); ",
            "const ALIGNMENT: usize = core::mem::align_of::<Wide>(); ",
            "const ZERO: usize = core::mem::size_of::<Zero>();",
        ))
        .parse_module::<7, 1>()
        .unwrap();
        let values = analyze_constants::<4, 12, 7, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SMALL"), Some(4));
        assert_eq!(values.resolve("WIDE"), Some(32));
        assert_eq!(values.resolve("ALIGNMENT"), Some(16));
        assert_eq!(values.resolve("ZERO"), Some(2));

        const INVALID: &str = concat!(
            "#[repr(u8)] enum Data { Word(u16), Empty } ",
            "const VALUE: u8 = Data::Empty as u8;",
        );
        let module = Parser::new(INVALID).parse_module::<2, 1>().unwrap();
        let error = analyze_constants::<1, 8, 2, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::EnumVariantCastRequiresFieldlessEnum);
        assert_eq!(&INVALID[error.span.start..error.span.end], "Data::Empty");
    }

    #[test]
    fn c_enum_scalar_payloads_use_the_hosted_tag_and_implicit_discriminants() {
        let module = Parser::new(concat!(
            "#[repr(C)] enum Payload { Small(u8), Wide(u64), Empty } ",
            "#[repr(C)] enum Marker { Unit(()) } ",
            "#[repr(C)] struct Record { tag: u8, payload: Payload } ",
            "const SIZE: usize = core::mem::size_of::<Payload>(); ",
            "const ALIGNMENT: usize = core::mem::align_of::<Payload>(); ",
            "const MARKER: usize = core::mem::size_of::<Marker>(); ",
            "const OFFSET: usize = core::mem::offset_of!(Record, payload);",
        ))
        .parse_module::<7, 1>()
        .unwrap();
        let values = analyze_constants::<4, 12, 7, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(16));
        assert_eq!(values.resolve("ALIGNMENT"), Some(8));
        assert_eq!(values.resolve("MARKER"), Some(4));
        assert_eq!(values.resolve("OFFSET"), Some(8));

        for source in [
            "#[repr(C)] enum Payload { Word(u16) = 7, Empty }",
            "#[repr(C)] enum Payload { Empty = 7, Word(u16) }",
            "#[repr(C)] enum Payload { Word(u16), Empty = 7 }",
        ] {
            let error = Parser::new(source).parse_module::<1, 1>().unwrap_err();
            assert_eq!(
                error.kind,
                crate::ParseErrorKind::ExplicitEnumDiscriminantRequiresIntegerRepresentation,
            );
            assert_eq!(&source[error.span.start..error.span.end], "=");
        }
    }

    #[test]
    fn named_scalar_enum_fields_use_the_same_layout_as_tuple_fields() {
        let module = Parser::new(concat!(
            "#[repr(u8)] enum Mixed { Word { r#type: u16, }, Small(u8), Empty } ",
            "#[repr(C)] enum Wide { Word { value: u64 }, Empty } ",
            "#[repr(C)] struct Outer { tag: u8, payload: Wide } ",
            "const SIZE: usize = core::mem::size_of::<Mixed>(); ",
            "const OUTER: usize = core::mem::size_of::<Outer>(); ",
            "const OFFSET: usize = core::mem::offset_of!(Outer, payload);",
        ))
        .parse_module::<6, 1>()
        .unwrap();
        let values = analyze_constants::<3, 12, 6, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(4));
        assert_eq!(values.resolve("OUTER"), Some(24));
        assert_eq!(values.resolve("OFFSET"), Some(8));

        const INVALID: &str = "#[repr(u8)] enum Bad { Word { value u16 }, Empty }";
        let error = Parser::new(INVALID).parse_module::<1, 1>().unwrap_err();
        assert_eq!(error.kind, crate::ParseErrorKind::ExpectedStructFieldColon);
        assert_eq!(&INVALID[error.span.start..error.span.end], "u16");
    }

    #[test]
    fn combined_c_and_integer_enum_repr_uses_the_explicit_tag_for_payloads() {
        let module = Parser::new(concat!(
            "#[repr(C, u8)] enum Narrow { Empty = 0u8, Word(u16) = 255u8 } ",
            "#[repr(u16)] #[repr(C)] enum Wide { Letter { value: char }, Empty } ",
            "const NARROW: usize = core::mem::size_of::<Narrow>(); ",
            "const WIDE: usize = core::mem::size_of::<Wide>(); ",
            "const ALIGNMENT: usize = core::mem::align_of::<Wide>();",
        ))
        .parse_module::<5, 1>()
        .unwrap();
        let values = analyze_constants::<3, 12, 5, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("NARROW"), Some(4));
        assert_eq!(values.resolve("WIDE"), Some(8));
        assert_eq!(values.resolve("ALIGNMENT"), Some(4));

        const INVALID: &str = "#[repr(C, u8)] enum Fieldless { A, B }";
        let error = Parser::new(INVALID).parse_module::<1, 1>().unwrap_err();
        assert_eq!(error.kind, crate::ParseErrorKind::ConflictingEnumRepresentation);
        assert_eq!(&INVALID[error.span.start..error.span.end], "u8");
    }

    #[test]
    fn represented_enum_layouts_align_each_scalar_field_and_pad_the_union() {
        let module = Parser::new(concat!(
            "#[repr(u8)] enum Integer { Pair(u8, u16), Empty } ",
            "#[repr(C, u8)] enum Combined { Pair(u8, u16), Empty } ",
            "#[repr(C)] enum COnly { Pair(u8, u16), Empty } ",
            "#[repr(u8)] enum Mixed { Wide(u64), Row { a:u32, b:u32, c:u32, d:u32 }, Empty } ",
            "const INTEGER: usize = core::mem::size_of::<Integer>(); ",
            "const COMBINED: usize = core::mem::size_of::<Combined>(); ",
            "const C_ONLY: usize = core::mem::size_of::<COnly>(); ",
            "const MIXED: usize = core::mem::size_of::<Mixed>(); ",
            "const ALIGNMENT: usize = core::mem::align_of::<Mixed>();",
        ))
        .parse_module::<9, 1>()
        .unwrap();
        let values = analyze_constants::<5, 12, 9, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("INTEGER"), Some(4));
        assert_eq!(values.resolve("COMBINED"), Some(6));
        assert_eq!(values.resolve("C_ONLY"), Some(8));
        assert_eq!(values.resolve("MIXED"), Some(24));
        assert_eq!(values.resolve("ALIGNMENT"), Some(8));

        for (source, expected) in [
            (
                "#[repr(u8)] enum Bad { Row { value:u8, r#value:u16 } }",
                crate::ParseErrorKind::DuplicateStructField,
            ),
            (
                "#[repr(C)] enum Bad { Row(u8,u8,u8,u8,u8,u8,u8,u8,u8) }",
                crate::ParseErrorKind::TooManyStructFields,
            ),
            (
                "#[repr(u16)] enum Bad { Row(u8,Unknown) }",
                crate::ParseErrorKind::UnsupportedEnumPayload,
            ),
        ] {
            let error = Parser::new(source).parse_module::<1, 1>().unwrap_err();
            assert_eq!(error.kind, expected);
        }
    }

    #[test]
    fn enum_minimum_alignment_preserves_tags_and_raises_outer_stride() {
        let module = Parser::new(concat!(
            "#[repr(align(16))] enum Fieldless { A, B } ",
            "#[repr(u8, align(8))] enum Integer { Row(u8, u16) = 14, Empty } ",
            "#[repr(C, u8, align(32))] enum Combined { Row(u8, u16), Empty } ",
            "#[repr(C)] struct Outer { first:u8, payload:Combined, last:u16 } ",
            "#[repr(C, packed)] struct Packed { first:u8, payload:Fieldless } ",
            "const FIELDLESS: usize = core::mem::size_of::<Fieldless>(); ",
            "const TAG: isize = Fieldless::B as isize; ",
            "const INTEGER: usize = core::mem::align_of::<Integer>(); ",
            "const ARRAY: usize = core::mem::size_of::<[Combined;2]>(); ",
            "const OFFSET: usize = core::mem::offset_of!(Outer, last); ",
            "const PACKED_SIZE: usize = core::mem::size_of::<Packed>(); ",
            "const PACKED_OFFSET: usize = core::mem::offset_of!(Packed, payload);",
        ))
        .parse_module::<12, 1>()
        .unwrap();
        let values = analyze_constants::<7, 12, 12, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("FIELDLESS"), Some(16));
        assert_eq!(values.resolve("TAG"), Some(1));
        assert_eq!(values.resolve("INTEGER"), Some(8));
        assert_eq!(values.resolve("ARRAY"), Some(64));
        assert_eq!(values.resolve("OFFSET"), Some(64));

        assert_eq!(values.resolve("PACKED_SIZE"), Some(17));
        assert_eq!(values.resolve("PACKED_OFFSET"), Some(1));

        const INVALID: &str = "#[repr(align(8))] enum Empty {}";
        let error = Parser::new(INVALID).parse_module::<1, 1>().unwrap_err();
        assert_eq!(error.kind, crate::ParseErrorKind::EmptyRepresentedEnum);
    }

    #[test]
    fn transparent_enum_layout_comes_from_its_single_variant() {
        let module = Parser::new(concat!(
            "#[repr(transparent)] enum Word { Value { first: (), field: u32, last: () } } ",
            "#[repr(transparent)] enum Marker { Only = 7 } ",
            "#[repr(C)] struct Outer { tag: u8, value: Word } ",
            "const SIZE: usize = core::mem::size_of::<[Word;3]>(); ",
            "const ALIGNMENT: usize = core::mem::align_of::<Word>(); ",
            "const MARKER: usize = core::mem::size_of::<Marker>(); ",
            "const TAG: isize = Marker::Only as isize; ",
            "const OFFSET: usize = core::mem::offset_of!(Outer, value);",
        ))
        .parse_module::<8, 1>()
        .unwrap();
        let values = analyze_constants::<5, 8, 8, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(12));
        assert_eq!(values.resolve("ALIGNMENT"), Some(4));
        assert_eq!(values.resolve("MARKER"), Some(0));
        assert_eq!(values.resolve("TAG"), Some(7));
        assert_eq!(values.resolve("OFFSET"), Some(4));

        for (source, expected) in [
            (
                "#[repr(transparent)] enum Bad { First, Second }",
                crate::ParseErrorKind::TransparentEnumRequiresOneVariant,
            ),
            (
                "#[repr(transparent)] enum Bad { Pair(u8, (), u16) }",
                crate::ParseErrorKind::TooManyTransparentEnumFields,
            ),
        ] {
            let error = Parser::new(source).parse_module::<1, 1>().unwrap_err();
            assert_eq!(error.kind, expected);
        }
    }

    #[test]
    fn represented_enum_discriminants_evaluate_checked_integer_expressions() {
        let module = Parser::new(concat!(
            "#[repr(u8)] enum State { Start = 1 + 2, Next, Other = (137u8 << 1) | 0 } ",
            "#[repr(i8)] enum Delta { Low = -(2 + 3), Next, ",
            "High = (127i8 << 1) + ((6i8 / 2i8) >> (160 - 158)) } ",
            "#[repr(u16)] enum Limit { First = u16::MAX - 1, Last } ",
            "const START: u8 = State::Start as u8; ",
            "const NEXT: u8 = State::Next as u8; ",
            "const OTHER: u8 = State::Other as u8; ",
            "const NEGATIVE: i32 = Delta::Next as i32; ",
            "const SHIFTED: i8 = Delta::High as i8; ",
            "const MAXIMUM: u16 = Limit::Last as u16;",
        ))
        .parse_module::<9, 1>()
        .unwrap();
        let values = analyze_constants::<6, 12, 9, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("START"), Some(3));
        assert_eq!(values.resolve("NEXT"), Some(4));
        assert_eq!(values.resolve("OTHER"), Some(18));
        assert_eq!(values.resolve("NEGATIVE"), Some(u128::from((-4i32) as u32)));
        assert_eq!(values.resolve("SHIFTED"), Some(254));
        assert_eq!(values.resolve("MAXIMUM"), Some(65535));

        for invalid in [
            "#[repr(u8)] enum Bad { A = (255 + 1) - 1 }",
            "#[repr(i8)] enum Bad { A = (-128i8) / -1i8 }",
            "#[repr(u8)] enum Bad { A = 1u16 + 2u16 }",
            "#[repr(u8)] enum Bad { A = 7 / 0 }",
            "#[repr(i8)] enum Bad { A = 1i8 >> 256 }",
            "#[repr(i8)] enum Bad { A = 1i8 >> 256u16 }",
        ] {
            let error = Parser::new(invalid).parse_module::<1, 1>().unwrap_err();
            assert_eq!(error.kind, crate::ParseErrorKind::InvalidEnumDiscriminantExpression);
        }
    }

    #[test]
    fn represented_enum_discriminants_accept_closed_inline_const() {
        let module = Parser::new(concat!(
            "#[repr(u8)] enum Count { Answer = const { 21 * 2 } } ",
            "#[repr(i16)] enum Delta { Answer = const { -2i16 } + 44 } ",
            "#[repr(u16)] enum Bits { Answer = const { u8::BITS } as u16 * 5 + 2 } ",
            "const COUNT: i32 = Count::Answer as i32; ",
            "const SIGNED: i32 = Delta::Answer as i32; ",
            "const BITS: i32 = Bits::Answer as i32;",
        ))
        .parse_module::<6, 1>()
        .unwrap();
        let values = analyze_constants::<3, 12, 6, 1>(&module, TargetLayout::X86_64).unwrap();
        for name in ["COUNT", "SIGNED", "BITS"] {
            assert_eq!(values.resolve(name), Some(42));
        }

        for invalid in [
            "#[repr(u8)] enum Bad { A = const { 42u16 } }",
            "#[repr(u8)] enum Bad { A = const { 255u8 + 1u8 } }",
        ] {
            let error = Parser::new(invalid).parse_module::<1, 1>().unwrap_err();
            assert_eq!(
                error.kind,
                crate::ParseErrorKind::InvalidEnumDiscriminantExpression
            );
        }
    }

    #[test]
    fn u8_enum_discriminants_accept_byte_characters() {
        let module = Parser::new(concat!(
            "#[repr(u8)] enum Bytes { First = b')', Next, Last = b'\\xff' } ",
            "const NEXT: u8 = Bytes::Next as u8; ",
            "const LAST: u8 = Bytes::Last as u8;",
        ))
        .parse_module::<3, 1>()
        .unwrap();
        let values = analyze_constants::<2, 8, 3, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("NEXT"), Some(42));
        assert_eq!(values.resolve("LAST"), Some(255));

        const WRONG_TYPE: &str = "#[repr(i8)] enum Tag { Value = b'*' }";
        let error = Parser::new(WRONG_TYPE).parse_module::<1, 1>().unwrap_err();
        assert_eq!(error.kind, crate::ParseErrorKind::InvalidEnumDiscriminant);
        assert_eq!(&WRONG_TYPE[error.span.start..error.span.end], "b'*'");
    }

    #[test]
    fn represented_enum_discriminants_use_known_fixed_width_cast_operands() {
        let module = Parser::new(concat!(
            "#[repr(u8)] enum Count { Answer = 298u16 as u8 } ",
            "#[repr(i16)] enum Delta { Answer = (-2i8) as i16 + 44 } ",
            "#[repr(u16)] enum Bits { Answer = u8::BITS as u16 * 5 + 2 } ",
            "const NARROW: i32 = Count::Answer as i32; ",
            "const SIGNED: i32 = Delta::Answer as i32; ",
            "const BITS: i32 = Bits::Answer as i32;",
        ))
        .parse_module::<6, 1>()
        .unwrap();
        let values = analyze_constants::<3, 12, 6, 1>(&module, TargetLayout::X86_64).unwrap();
        for name in ["NARROW", "SIGNED", "BITS"] {
            assert_eq!(values.resolve(name), Some(42));
        }

        const POINTER_CAST: &str = concat!(
            "#[repr(u8)] enum Bad { A = 42usize as u8 } ",
            "const VALUE: i32 = Bad::A as i32;",
        );
        let module = Parser::new(POINTER_CAST).parse_module::<2, 1>().unwrap();
        let values = analyze_constants::<1, 12, 2, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("VALUE"), Some(42));
        let error =
            analyze_constants::<1, 12, 2, 1>(&module, TargetLayout::new(32).unwrap()).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::EnumDiscriminantTargetWidth);
        assert_eq!(&POINTER_CAST[error.span.start..error.span.end], "A");

        for invalid in [
            "#[repr(u8)] enum Bad { A = 42u8 as u16 }",
            "#[repr(u8)] enum Bad { A = 298u8 as u8 }",
        ] {
            let error = Parser::new(invalid).parse_module::<1, 1>().unwrap_err();
            assert_eq!(
                error.kind,
                crate::ParseErrorKind::InvalidEnumDiscriminantExpression
            );
        }
    }

    #[test]
    fn layout_prelude_respects_the_value_namespace_in_module_initializers() {
        let module = Parser::new(concat!(
            "#![no_std] type size_of = u16; ",
            "#[repr(C)] struct Pair { tag: u8, value: u32 } ",
            "const SIZE: usize = r#size_of::<Pair>(); ",
            "const ALIGNMENT: usize = align_of::<size_of>();",
        ))
        .parse_module::<4, 1>()
        .unwrap();
        let values = analyze_constants::<2, 8, 4, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(8));
        assert_eq!(values.resolve("ALIGNMENT"), Some(2));

        for source in [
            "const fn size_of() -> usize { 42 } const OUT: usize = size_of::<u16>();",
            "struct size_of(u16); const OUT: usize = size_of::<u16>();",
            concat!(
                "const fn measure() -> usize { 42 } use self::measure as align_of; ",
                "const OUT: usize = align_of::<u16>();",
            ),
        ] {
            let module = Parser::new(source).parse_module::<3, 1>().unwrap();
            let error = analyze_constants::<1, 8, 3, 1>(&module, TargetLayout::X86_64).unwrap_err();
            assert!(matches!(error.kind, SemanticErrorKind::Expression(_)));
        }
    }

    #[test]
    fn core_memory_imports_bind_layout_functions_in_the_value_namespace() {
        let module = Parser::new(concat!(
            "use self::width as measure; ",
            "use ::core::mem::{size_of as width, align_of}; ",
            "type width = u16; ",
            "const OUT: usize = measure::<measure>() + align_of::<u32>();",
        ))
        .parse_module::<5, 1>()
        .unwrap();
        let values = analyze_constants::<1, 8, 5, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("OUT"), Some(6));

        const INVALID: &str = concat!(
            "const fn size_of() -> usize { 42 } ",
            "use core::mem::size_of as width; ",
            "const OUT: usize = width();",
        );
        let module = Parser::new(INVALID).parse_module::<3, 1>().unwrap();
        assert!(analyze_constants::<1, 8, 3, 1>(&module, TargetLayout::X86_64).is_err());

        const SHADOWED: &str = "struct core; use core::mem::size_of;";
        let module = Parser::new(SHADOWED).parse_module::<2, 1>().unwrap();
        let error = analyze_constants::<1, 8, 2, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::ShadowedCoreLayoutPath);
        assert_eq!(&SHADOWED[error.span.start..error.span.end], "core");
    }

    #[test]
    fn imported_offset_of_macros_use_a_separate_namespace() {
        let module = Parser::new(concat!(
            "use self::layout as measure; ",
            "use ::core::mem::{offset_of as layout, size_of as layout}; ",
            "#[repr(C)] struct Pair { first:u8, last:u32 } ",
            "const OUT: usize = measure![Pair,last,] + measure::<Pair>();",
        ))
        .parse_module::<5, 1>()
        .unwrap();
        let values = analyze_constants::<1, 8, 5, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("OUT"), Some(12));

        const DUPLICATE: &str = "use core::mem::{offset_of, offset_of as offset_of};";
        let module = Parser::new(DUPLICATE).parse_module::<2, 1>().unwrap();
        let error = analyze_constants::<1, 8, 2, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::DuplicateDefinition);

        const INVALID: &str = concat!(
            "const fn offset_of() -> usize { 42 } ",
            "use core::mem::offset_of as at; ",
            "const OUT: usize = at();",
        );
        let module = Parser::new(INVALID).parse_module::<3, 1>().unwrap();
        assert!(analyze_constants::<1, 8, 3, 1>(&module, TargetLayout::X86_64).is_err());
    }

    #[test]
    fn qualified_layout_queries_resolve_module_imports() {
        let module = Parser::new(concat!(
            "use core::mem::{size_of as layout, offset_of as layout}; ",
            "#[repr(C)] struct Pair { first:u8, last:u32 } ",
            "const OUT: usize = self /* local */ :: r#layout::<Pair>() + crate::layout!(Pair,last);",
        ))
        .parse_module::<4, 1>()
        .unwrap();
        let values = analyze_constants::<1, 8, 4, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("OUT"), Some(12));

        let module = Parser::new("const OUT: usize = crate::size_of::<u16>();")
            .parse_module::<1, 1>()
            .unwrap();
        assert!(analyze_constants::<1, 8, 1, 1>(&module, TargetLayout::X86_64).is_err());
    }

    #[test]
    fn const_helper_tail_layout_calls_resolve_names_and_dependencies() {
        let module = Parser::new(concat!(
            "use core::mem::offset_of as offset; ",
            "#[repr(C)] struct Pair { first:u8, last:u32 } ",
            "type Data = [u16; LENGTH]; ",
            "const fn measure(offset:usize) -> usize { ",
            "offset!(Pair,last) + size_of::<Data>() + offset } ",
            "const OUT: usize = measure(2); ",
            "const LENGTH: usize = 3;",
        ))
        .parse_module::<6, 1>()
        .unwrap();
        let values = analyze_constants::<2, 12, 6, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("OUT"), Some(12));

        let module = Parser::new(concat!(
            "const fn fail() -> usize { if false { size_of::<Missing>() } else { 42 } } ",
            "const OUT: usize = fail();",
        ))
        .parse_module::<2, 1>()
        .unwrap();
        let error = analyze_constants::<1, 12, 2, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::UnsupportedSizeOfType);

        let module = Parser::new(concat!(
            "const fn fail() -> u8 { if false { size_of::<u16>() } else { 2u8 } } ",
            "const OUT: u8 = fail();",
        ))
        .parse_module::<2, 1>()
        .unwrap();
        let error = analyze_constants::<1, 12, 2, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::ConditionalConstantTypeMismatch);
    }

    #[test]
    fn const_local_layout_calls_use_the_scope_before_the_binding() {
        let module = Parser::new(concat!(
            "type Words = [u16; LENGTH]; ",
            "const fn measure() -> usize { let size_of = size_of::<Words>(); size_of } ",
            "const OUT: usize = measure(); ",
            "const LENGTH: usize = 4;",
        ))
        .parse_module::<4, 1>()
        .unwrap();
        let values = analyze_constants::<2, 12, 4, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("OUT"), Some(8));

        let module = Parser::new(concat!(
            "const fn fail() -> usize { ",
            "let out = if false { size_of::<Missing>() } else { 42 }; out } ",
            "const OUT: usize = fail();",
        ))
        .parse_module::<2, 1>()
        .unwrap();
        let error = analyze_constants::<1, 12, 2, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::UnsupportedSizeOfType);
    }

    #[test]
    fn explicit_const_returns_resolve_layout_names_and_forward_lengths() {
        let module = Parser::new(concat!(
            "type Words = [u16; LENGTH]; ",
            "const fn measure() -> usize { ",
            "let base:usize = EXTRA; return size_of::<Words>() + base; } ",
            "const OUT: usize = measure(); ",
            "const EXTRA: usize = 2; ",
            "const LENGTH: usize = 3;",
        ))
        .parse_module::<5, 1>()
        .unwrap();
        let values = analyze_constants::<3, 12, 5, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("OUT"), Some(8));

        let module = Parser::new(concat!(
            "const fn fail() -> u8 { return if false { size_of::<u16>() } else { 42u8 }; } ",
            "const OUT: u8 = fail();",
        ))
        .parse_module::<2, 1>()
        .unwrap();
        let error = analyze_constants::<1, 12, 2, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::ConditionalConstantTypeMismatch);

        let module = Parser::new(concat!(
            "const OUT: usize = measure(); ",
            "const fn measure() -> usize { return size_of::<u16>(); return OUT; }",
        ))
        .parse_module::<2, 1>()
        .unwrap();
        let values = analyze_constants::<1, 12, 2, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("OUT"), Some(2));
    }

    #[test]
    fn const_conditional_returns_check_layouts_before_selecting_a_value() {
        let module = Parser::new(concat!(
            "type Data = [u8; LENGTH]; ",
            "const fn measure() -> usize { ",
            "if size_of::<u16>() == 2 { return size_of::<Data>(); } return 0; } ",
            "const OUT: usize = measure(); ",
            "const LENGTH: usize = 4;",
        ))
        .parse_module::<4, 1>()
        .unwrap();
        let values = analyze_constants::<2, 12, 4, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("OUT"), Some(4));

        let module = Parser::new(concat!(
            "const fn fail() -> usize { ",
            "if false { return size_of::<Missing>(); } return 42; } ",
            "const OUT: usize = fail();",
        ))
        .parse_module::<2, 1>()
        .unwrap();
        let error = analyze_constants::<1, 12, 2, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::UnsupportedSizeOfType);
    }

    #[test]
    fn const_return_chains_check_all_branches_and_stop_after_an_exhaustive_return() {
        let module = Parser::new(concat!(
            "type Data = [u8; LENGTH]; ",
            "const fn measure(flag: bool) -> usize { ",
            "if flag { return size_of::<u16>(); } ",
            "else if align_of::<u8>() == 1 { return size_of::<Data>(); } ",
            "else { return 0; } return OUT; } ",
            "const OUT: usize = measure(false); ",
            "const LENGTH: usize = 5;",
        ))
        .parse_module::<4, 1>()
        .unwrap();
        let values = analyze_constants::<2, 12, 4, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("OUT"), Some(5));

        let module = Parser::new(concat!(
            "const fn fail() -> u8 { ",
            "if true { return 42u8; } else { return align_of::<u16>(); } } ",
            "const OUT: u8 = fail();",
        ))
        .parse_module::<2, 1>()
        .unwrap();
        let error = analyze_constants::<1, 12, 2, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(
            error.kind,
            SemanticErrorKind::Execution(ExecutionError::IntegerResultTypeMismatch)
        );
    }

    #[test]
    fn const_assignments_resolve_layouts_and_check_the_destination_type() {
        let module = Parser::new(concat!(
            "type Data = [u8; LENGTH]; ",
            "const fn measure() -> usize { ",
            "let mut n = 1; n += size_of::<Data>(); n } ",
            "const OUT: usize = measure(); ",
            "const LENGTH: usize = 5;",
        ))
        .parse_module::<4, 1>()
        .unwrap();
        let values = analyze_constants::<2, 12, 4, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("OUT"), Some(6));

        let module = Parser::new(concat!(
            "const fn fail() -> u8 { ",
            "let mut n = 0u8; n = size_of::<u8>(); n } ",
            "const OUT: u8 = fail();",
        ))
        .parse_module::<2, 1>()
        .unwrap();
        let error = analyze_constants::<1, 12, 2, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(
            error.kind,
            SemanticErrorKind::Execution(ExecutionError::IntegerResultTypeMismatch)
        );
    }

    #[test]
    fn const_expression_statements_resolve_layouts_and_evaluate_discarded_values() {
        let module = Parser::new(concat!(
            "type Data = [u8; LENGTH]; ",
            "const fn measure() -> usize { size_of::<Data>(); 42 } ",
            "const OUT: usize = measure(); ",
            "const LENGTH: usize = 5;",
        ))
        .parse_module::<4, 1>()
        .unwrap();
        let values = analyze_constants::<2, 12, 4, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("OUT"), Some(42));

        let module = Parser::new(concat!(
            "const fn fail() -> usize { false && size_of::<u8>(); 42 } ",
            "const OUT: usize = fail();",
        ))
        .parse_module::<2, 1>()
        .unwrap();
        let error = analyze_constants::<1, 12, 2, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::ExpectedBooleanOperand);
    }

    #[test]
    fn const_helper_type_checks_resolve_flat_names_in_skipped_returns() {
        let module = Parser::new(concat!(
            "const TARGET: usize = 42; use self::TARGET as ALIAS; ",
            "const fn measure(flag: bool, n: usize) -> usize { ",
            "let local = n; if flag { return local; } else { return self::ALIAS; } } ",
            "const OUT: usize = measure(false, 0);",
        ))
        .parse_module::<4, 2>()
        .unwrap();
        let values = analyze_constants::<2, 12, 4, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("OUT"), Some(42));

        let module = Parser::new(concat!(
            "const fn fail() -> usize { if false { return MISSING; } return 42; } ",
            "const OUT: usize = fail();",
        ))
        .parse_module::<2, 1>()
        .unwrap();
        let error = analyze_constants::<1, 12, 2, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::UnresolvedConstantName);
    }

    #[test]
    fn const_action_branches_resolve_layouts_and_scope_dependencies() {
        let module = Parser::new(concat!(
            "type Data = [u8; LENGTH]; ",
            "const fn measure() -> usize { let mut n = 37usize; ",
            "if align_of::<u8>() == 1 { let length = size_of::<Data>(); n += length; } n } ",
            "const OUT: usize = measure(); ",
            "const LENGTH: usize = 5;",
        ))
        .parse_module::<4, 2>()
        .unwrap();
        let values = analyze_constants::<2, 12, 4, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("OUT"), Some(42));

        let module = Parser::new(concat!(
            "const fn fail() -> usize { let mut n = 0usize; ",
            "if true { n = 42; } else if size_of::<Missing>() == 1 { n = 1; } n } ",
            "const OUT: usize = fail();",
        ))
        .parse_module::<2, 2>()
        .unwrap();
        let error = analyze_constants::<1, 12, 2, 2>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::UnsupportedSizeOfType);
    }

    #[test]
    fn const_while_guards_resolve_layouts_against_the_outer_scope() {
        let module = Parser::new(concat!(
            "type Data = [u8; LENGTH]; ",
            "const fn measure() -> usize { let mut n = 0usize; ",
            "while n < size_of::<Data>() { n += 1; } n } ",
            "const OUT: usize = measure(); const LENGTH: usize = 5;",
        ))
        .parse_module::<4, 2>()
        .unwrap();
        let values = analyze_constants::<2, 12, 4, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("OUT"), Some(5));

        let module = Parser::new(concat!(
            "const fn fail() -> usize { while size_of::<Missing>() == 0 { return 1; } 42 } ",
            "const OUT: usize = fail();",
        ))
        .parse_module::<2, 2>()
        .unwrap();
        let error = analyze_constants::<1, 12, 2, 2>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::UnsupportedSizeOfType);
    }

    #[test]
    fn sized_reference_layout_checks_declaration_lifetimes_and_pointee_types() {
        let module = Parser::new(concat!(
            "#[repr(C)] struct Node { first: u8, next: &'static Node } ",
            "type Loans = [&'static Node; 3]; ",
            "const ALIGN: usize = align_of::<&mut Node>(); ",
            "const SIZE: usize = size_of::<Node>(); ",
            "const ARRAY: usize = size_of::<Loans>();",
        ))
        .parse_module::<5, 1>()
        .unwrap();
        let values = analyze_constants::<3, 12, 5, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("ALIGN"), Some(8));
        assert_eq!(values.resolve("SIZE"), Some(16));
        assert_eq!(values.resolve("ARRAY"), Some(24));

        let module = Parser::new("#[repr(C)] struct Invalid { field: &u8 }")
            .parse_module::<1, 1>()
            .unwrap();
        let error = analyze_constants::<1, 12, 1, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::UnsupportedStructFieldType);
    }

    #[test]
    fn string_and_slice_layouts_include_metadata_only_for_unsized_pointees() {
        let module = Parser::new(concat!(
            "type Bytes = [u8]; type View = &'static Bytes; ",
            "const DIRECT: usize = size_of::<View>(); ",
            "const NESTED: usize = size_of::<&&str>(); ",
            "const ALIGN: usize = align_of::<*mut [[u16; 2]]>();",
        ))
        .parse_module::<5, 1>()
        .unwrap();
        let values = analyze_constants::<3, 12, 5, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("DIRECT"), Some(16));
        assert_eq!(values.resolve("NESTED"), Some(8));
        assert_eq!(values.resolve("ALIGN"), Some(8));

        let module = Parser::new("const SIZE: usize = size_of::<&[str]>();")
            .parse_module::<1, 1>()
            .unwrap();
        let error = analyze_constants::<1, 12, 1, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::UnsupportedSizeOfType);
    }

    #[test]
    fn fixed_enum_payload_arrays_preserve_stride_alignment_and_size_bounds() {
        let module = Parser::new(concat!(
            "#[repr(C)] enum Packet { Data([u8; 70000]), Empty } ",
            "#[repr(transparent)] enum Aligned { Empty([u32; 0], ()) } ",
            "const SIZE: usize = size_of::<Packet>(); ",
            "const ALIGN: usize = align_of::<Aligned>();",
        ))
        .parse_module::<4, 1>()
        .unwrap();
        let values = analyze_constants::<2, 12, 4, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(70004));
        assert_eq!(values.resolve("ALIGN"), Some(4));

        let error = Parser::new("#[repr(transparent)] enum Packet { Data([u32; 0], u8) }")
            .parse_module::<1, 1>()
            .unwrap_err();
        assert_eq!(error.kind, crate::ParseErrorKind::TooManyTransparentEnumFields);

        let error = Parser::new(
            "#[repr(C)] enum Packet { Data([u8; 1152921504606846976], [u8; 1152921504606846976]) }",
        )
        .parse_module::<1, 1>()
        .unwrap_err();
        assert_eq!(error.kind, crate::ParseErrorKind::EnumPayloadLayoutOverflow);
    }

    #[test]
    fn enum_payload_arrays_evaluate_checked_closed_usize_lengths() {
        let module = Parser::new(concat!(
            "#[repr(transparent)] enum Matrix { Data([[u16; 1 + 1]; usize::MAX & 3]) } ",
            "const SIZE: usize = size_of::<Matrix>(); ",
            "const ALIGN: usize = align_of::<Matrix>();",
        ))
        .parse_module::<3, 1>()
        .unwrap();
        let values = analyze_constants::<2, 12, 3, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(12));
        assert_eq!(values.resolve("ALIGN"), Some(2));

        for source in [
            "#[repr(C)] enum Invalid { Data([u8; 1usize << 64u32]) }",
            "#[repr(C)] enum Invalid { Data([u8; 2u8 + 3u8]) }",
        ] {
            let error = Parser::new(source).parse_module::<1, 1>().unwrap_err();
            assert_eq!(error.kind, crate::ParseErrorKind::UnsupportedEnumPayload);
        }
    }

    #[test]
    fn array_length_integer_casts_require_a_usize_result() {
        let module = Parser::new(concat!(
            "type Buffer = [u16; (u32::BITS as usize) / 8]; ",
            "const SIZE: usize = size_of::<Buffer>(); ",
            "const BYTE: usize = size_of::<[u8; ((-1i8) as u8) as usize]>();",
        ))
        .parse_module::<3, 1>()
        .unwrap();
        let values = analyze_constants::<2, 12, 3, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(8));
        assert_eq!(values.resolve("BYTE"), Some(255));

        let module = Parser::new("type Invalid = [u8; 3usize as u8];")
            .parse_module::<1, 1>()
            .unwrap();
        let error = analyze_constants::<1, 12, 1, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::UnknownScalarTypeAliasTarget);
    }

    #[test]
    fn named_array_length_operands_preserve_their_integer_type() {
        let module = Parser::new(concat!(
            "type Buffer = [u16; (COUNT + 1) as usize]; ",
            "const SIZE: usize = size_of::<Buffer>(); ",
            "const COUNT: u8 = 3;",
        ))
        .parse_module::<3, 1>()
        .unwrap();
        let values = analyze_constants::<2, 12, 3, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(8));

        let module = Parser::new("const COUNT: u8 = 3; type Invalid = [u8; COUNT + 1];")
            .parse_module::<2, 1>()
            .unwrap();
        let error = analyze_constants::<1, 12, 2, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::UnknownScalarTypeAliasTarget);
    }

    #[test]
    fn named_signed_array_lengths_check_negation_before_casting() {
        let module = Parser::new(concat!(
            "type Buffer = [u16; (-(COUNT + 1)) as usize]; ",
            "const SIZE: usize = size_of::<Buffer>(); ",
            "const COUNT: i8 = -5;",
        ))
        .parse_module::<3, 1>()
        .unwrap();
        let values = analyze_constants::<2, 12, 3, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(8));

        let module = Parser::new("const COUNT: u8 = 3; type Invalid = [u8; (-COUNT) as usize];")
            .parse_module::<2, 1>()
            .unwrap();
        let error = analyze_constants::<1, 12, 2, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::UnknownScalarTypeAliasTarget);
    }

    #[test]
    fn conditional_array_lengths_check_both_arms_and_wait_for_named_values() {
        let module = Parser::new(concat!(
            "type Buffer = [u16; if WIDE { 4 } else { 2 }]; ",
            "const SIZE: usize = size_of::<Buffer>(); ",
            "const WIDE: bool = true;",
        ))
        .parse_module::<3, 1>()
        .unwrap();
        let values = analyze_constants::<2, 12, 3, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(8));

        let module = Parser::new("type Invalid = [u8; if true { 4 } else { false }];")
            .parse_module::<1, 1>()
            .unwrap();
        let error = analyze_constants::<1, 12, 1, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::UnknownScalarTypeAliasTarget);
    }

    #[test]
    fn array_length_blocks_evaluate_discarded_expressions_and_type_the_tail() {
        let module = Parser::new(concat!(
            "type Buffer = [u16; const { 1 + 1; if WIDE { 4 } else { 2 } }]; ",
            "const SIZE: usize = size_of::<Buffer>(); ",
            "const WIDE: bool = true;",
        ))
        .parse_module::<3, 1>()
        .unwrap();
        let values = analyze_constants::<2, 12, 3, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(8));

        for source in [
            "type Invalid = [u8; const { 1 / 0; 4 }];",
            "type Invalid = [u8; const { 4u8 }];",
            "type Invalid = [u8; const { let _unused = 1 / 0; 4 }];",
        ] {
            let module = Parser::new(source).parse_module::<1, 1>().unwrap();
            let error = analyze_constants::<1, 12, 1, 1>(&module, TargetLayout::X86_64).unwrap_err();
            assert_eq!(error.kind, SemanticErrorKind::UnknownScalarTypeAliasTarget);
        }
    }

    #[test]
    fn array_length_literal_casts_preserve_character_values_and_byte_width() {
        let module = Parser::new(concat!(
            "type Buffer = [u8; ('\\u{1234}' as u8) as usize]; ",
            "const SIZE: usize = size_of::<Buffer>(); ",
            "const BYTE: usize = size_of::<[u8; (b'\\x06' + 2) as usize]>();",
        ))
        .parse_module::<3, 1>()
        .unwrap();
        let values = analyze_constants::<2, 12, 3, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(52));
        assert_eq!(values.resolve("BYTE"), Some(8));

        for source in ["type Invalid = [u8; 'A'];", "type Invalid = [u8; b'A'];"] {
            let module = Parser::new(source).parse_module::<1, 1>().unwrap();
            let error = analyze_constants::<1, 12, 1, 1>(&module, TargetLayout::X86_64).unwrap_err();
            assert_eq!(error.kind, SemanticErrorKind::UnknownScalarTypeAliasTarget);
        }
    }

    #[test]
    fn array_length_cast_targets_resolve_integer_aliases() {
        let module = Parser::new(concat!(
            "type Buffer = [u16; (259u16 as Narrow) as self::Len]; ",
            "const SIZE: usize = size_of::<Buffer>(); ",
            "type Narrow = u8; type Count = usize; use self::Count as Len;",
        ))
        .parse_module::<5, 1>()
        .unwrap();
        let values = analyze_constants::<1, 12, 5, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(6));

        let module = Parser::new("type Narrow = u8; type Invalid = [u8; 3usize as Narrow];")
            .parse_module::<2, 1>()
            .unwrap();
        let error = analyze_constants::<1, 12, 2, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::UnknownScalarTypeAliasTarget);
    }

    #[test]
    fn declared_array_lengths_can_cast_fieldless_enum_variants() {
        let source = concat!(
            "#[repr(i8)] enum Delta { Offset = -2 } ",
            "use self::Delta as Adjustment; ",
            "type Data = [u8; (crate::Adjustment::Offset as i16 + 44) as usize]; ",
            "const SIZE: usize = core::mem::size_of::<Data>();",
        );
        let module = Parser::new(source).parse_module::<4, 1>().unwrap();
        let values = analyze_constants::<1, 24, 4, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(42));

        for invalid in [
            source.replace("Adjustment::Offset", "Adjustment::Missing"),
            source.replace("44) as usize", "44) as u32"),
        ] {
            let module = Parser::new(&invalid).parse_module::<4, 1>().unwrap();
            let error =
                analyze_constants::<1, 24, 4, 1>(&module, TargetLayout::X86_64).unwrap_err();
            assert_eq!(error.kind, SemanticErrorKind::UnknownScalarTypeAliasTarget);
        }
    }

    #[test]
    fn declared_array_lengths_can_query_scalar_layouts() {
        let module = Parser::new(concat!(
            "use core::mem::{align_of as align, size_of as size}; ",
            "type Items = [u16; self::align::<Word>() + size::<()>()]; ",
            "const SIZE: usize = size_of::<Items>(); type Word = u32;",
        ))
        .parse_module::<5, 1>()
        .unwrap();
        let values = analyze_constants::<1, 24, 5, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(8));

        for source in [
            "type Bad = [u8; if true { 3 } else { align_of::<str>() }];",
            "type Bad = [u8; core::mem::size_of::<Bad>()];",
            "struct core; type Bad = [u8; core::mem::size_of::<u32>()];",
        ] {
            let module = Parser::new(source).parse_module::<2, 1>().unwrap();
            let error = analyze_constants::<1, 24, 2, 1>(&module, TargetLayout::X86_64).unwrap_err();
            assert_eq!(error.kind, SemanticErrorKind::UnknownScalarTypeAliasTarget, "{source}");
        }
    }

    #[test]
    fn declared_array_lengths_resolve_forward_values_and_report_cycles() {
        let module = Parser::new(concat!(
            "const OFFSET: usize = core::mem::offset_of!(Record, tail); ",
            "type Data = [u16; self::LENGTH]; ",
            "#[repr(C)] struct Record { tag: u8, data: Data, tail: u8 } ",
            "use crate::COUNT as LENGTH; ",
            "const COUNT: usize = 3; ",
            "const SIZE: usize = ::core::mem::size_of::<Record>();",
        ))
        .parse_module::<6, 1>()
        .unwrap();
        let values = analyze_constants::<3, 8, 6, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("OFFSET"), Some(8));
        assert_eq!(values.resolve("COUNT"), Some(3));
        assert_eq!(values.resolve("SIZE"), Some(10));

        let cyclic = Parser::new(concat!(
            "const COUNT: usize = core::mem::size_of::<Data>(); ",
            "type Data = [u8; COUNT];",
        ))
        .parse_module::<2, 1>()
        .unwrap();
        let error = analyze_constants::<1, 8, 2, 1>(&cyclic, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::CyclicConstant);
    }

    #[test]
    fn declared_array_length_arithmetic_uses_checked_target_width() {
        let module = Parser::new(concat!(
            "type Data = [[u16; (1 + 2) * 2]; 2usize]; ",
            "const SIZE: usize = core::mem::size_of::<Data>();",
        ))
        .parse_module::<2, 1>()
        .unwrap();
        for target in [TargetLayout::new(16).unwrap(), TargetLayout::X86_64] {
            let values = analyze_constants::<1, 8, 2, 1>(&module, target).unwrap();
            assert_eq!(values.resolve("SIZE"), Some(24));
        }

        let overflow = Parser::new("type Data = [(); 65535usize + 1usize];")
            .parse_module::<1, 1>()
            .unwrap();
        assert!(analyze_constants::<1, 8, 1, 1>(&overflow, TargetLayout::X86_64).is_ok());
        let error = analyze_constants::<1, 8, 1, 1>(&overflow, TargetLayout::new(16).unwrap())
            .unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::UnknownScalarTypeAliasTarget);

        let wrong_type = Parser::new("type Data = [u8; 1u16 + 2u16];")
            .parse_module::<1, 1>()
            .unwrap();
        let error = analyze_constants::<1, 8, 1, 1>(&wrong_type, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::UnknownScalarTypeAliasTarget);
    }

    #[test]
    fn direct_array_layout_queries_resolve_qualified_named_lengths() {
        let module = Parser::new(concat!(
            "const SIZE: usize = ::core::mem::size_of::<[[u16; crate::COUNT]; 2]>(); ",
            "const COUNT: usize = 3; ",
            "const ALIGNMENT: usize = core::mem::align_of::<[u16; self::COUNT]>();",
        ))
        .parse_module::<3, 1>()
        .unwrap();
        let values = analyze_constants::<3, 8, 3, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(12));
        assert_eq!(values.resolve("ALIGNMENT"), Some(2));

        const INVALID: &str =
            "const SIZE: usize = core::mem::size_of::<[u8; crate::MISSING]>();";
        let module = Parser::new(INVALID).parse_module::<1, 1>().unwrap();
        let error = analyze_constants::<1, 8, 1, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::UnsupportedSizeOfType);
        assert_eq!(&INVALID[error.span.start..error.span.end], "[u8; crate::MISSING]");
    }

    #[test]
    fn direct_array_layout_queries_resolve_unqualified_named_lengths() {
        let module = Parser::new(concat!(
            "const SIZE: usize = core::mem::size_of::<[[u16; COLS]; r#type]>(); ",
            "use crate::COUNT as COLS; ",
            "const r#type: usize = 3; ",
            "const COUNT: usize = 2; ",
            "const ALIGNMENT: usize = core::mem::align_of::<[u16; COUNT]>();",
        ))
        .parse_module::<5, 1>()
        .unwrap();
        let values = analyze_constants::<4, 8, 5, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(12));
        assert_eq!(values.resolve("ALIGNMENT"), Some(2));

        const INVALID: &str = concat!(
            "const COUNT: u16 = 2; ",
            "const SIZE: usize = core::mem::size_of::<[u8; COUNT]>();",
        );
        let module = Parser::new(INVALID).parse_module::<2, 1>().unwrap();
        let error = analyze_constants::<2, 8, 2, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::UnsupportedSizeOfType);
        assert_eq!(&INVALID[error.span.start..error.span.end], "[u8; COUNT]");
    }

    #[test]
    fn direct_array_layout_queries_evaluate_checked_length_arithmetic() {
        let module = Parser::new(concat!(
            "const SIZE: usize = core::mem::size_of::<[[u16; (1 + 2) * 2]; 2usize]>(); ",
            "const ALIGNMENT: usize = core::mem::align_of::<[bool; 84usize / 2]>(); ",
            "const POINTER: usize = core::mem::size_of::<*const [u16; 1usize << 3u32]>();",
        ))
        .parse_module::<3, 1>()
        .unwrap();
        for target in [TargetLayout::new(16).unwrap(), TargetLayout::X86_64] {
            let values = analyze_constants::<3, 8, 3, 1>(&module, target).unwrap();
            assert_eq!(values.resolve("SIZE"), Some(24));
            assert_eq!(values.resolve("ALIGNMENT"), Some(1));
            assert_eq!(values.resolve("POINTER"), Some(u128::from(target.pointer_bits() / 8)));
        }

        const INVALID: &str =
            "const SIZE: usize = core::mem::size_of::<[u8; 1usize / 0usize]>();";
        let module = Parser::new(INVALID).parse_module::<1, 1>().unwrap();
        let error = analyze_constants::<1, 8, 1, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::UnsupportedSizeOfType);
        assert_eq!(&INVALID[error.span.start..error.span.end], "[u8; 1usize / 0usize]");
    }

    #[test]
    fn array_length_arithmetic_resolves_names_and_defers_unused_alias_values() {
        let module = Parser::new(concat!(
            "type Data = [u16; N * 2]; ",
            "const SIZE: usize = core::mem::size_of::<Data>() + ",
            "core::mem::size_of::<[u8; crate::N + r#type]>(); ",
            "const r#type: usize = 5; use crate::COUNT as N; ",
            "const COUNT: usize = 3;",
        ))
        .parse_module::<5, 1>()
        .unwrap();
        let values = analyze_constants::<3, 16, 5, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(20));

        let bits16 = TargetLayout::new(16).unwrap();
        let unused = Parser::new("const N: usize = 65535; type Data = [(); N + 1];")
            .parse_module::<2, 1>()
            .unwrap();
        assert!(analyze_constants::<1, 8, 2, 1>(&unused, bits16).is_ok());

        const OVERFLOW: &str = concat!(
            "const N: usize = 65535; ",
            "#[repr(C)] struct Data { bytes: [(); N + 1] }",
        );
        let module = Parser::new(OVERFLOW).parse_module::<2, 1>().unwrap();
        assert!(analyze_constants::<1, 8, 2, 1>(&module, TargetLayout::X86_64).is_ok());
        let error = analyze_constants::<1, 8, 2, 1>(&module, bits16).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::UnsupportedStructFieldType);
        assert_eq!(&OVERFLOW[error.span.start..error.span.end], "[(); N + 1]");
    }

    #[test]
    fn arrays_with_inline_function_pointer_elements_use_target_pointer_size() {
        let module = Parser::new(concat!(
            "type Callbacks = [unsafe extern \"C\" fn(value: u8) -> bool; COUNT + 1]; ",
            "const COUNT: usize = 2; ",
            "const SIZE: usize = core::mem::size_of::<Callbacks>(); ",
            "const NESTED: usize = core::mem::size_of::<[[fn(i16) -> i32; 2]; 3]>();",
        ))
        .parse_module::<4, 1>()
        .unwrap();
        for target in [TargetLayout::new(16).unwrap(), TargetLayout::X86_64] {
            let values = analyze_constants::<3, 12, 4, 1>(&module, target).unwrap();
            let pointer_size = u128::from(target.pointer_bits() / 8);
            assert_eq!(values.resolve("SIZE"), Some(3 * pointer_size));
            assert_eq!(values.resolve("NESTED"), Some(6 * pointer_size));
        }

        const INVALID: &str = "type Callbacks = [extern \"invalid\" fn(); 2];";
        let error = Parser::new(INVALID).parse_module::<1, 1>().unwrap_err();
        assert_eq!(error.kind, crate::ParseErrorKind::UnsupportedScalarTypeAlias);
        assert_eq!(&INVALID[error.span.start..error.span.end], "[extern \"invalid\" fn(); 2]");
    }

    #[test]
    fn float_layout_queries_resolve_aliases_and_c_fields() {
        let module = Parser::new(concat!(
            "type Real = f64; use self::Real as Coordinate; ",
            "#[repr(C, packed(2))] struct Record { tag: u8, value: Coordinate } ",
            "const SIZE: usize = core::mem::size_of::<Record>(); ",
            "const ALIGNMENT: usize = ::core::mem::align_of::<Record>(); ",
            "const OFFSET: usize = core::mem::offset_of!(Record, value); ",
            "const MATRIX: usize = core::mem::size_of::<[[f32; 3]; 2]>();",
        ))
        .parse_module::<7, 1>()
        .unwrap();
        let values = analyze_constants::<4, 8, 7, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(10));
        assert_eq!(values.resolve("ALIGNMENT"), Some(2));
        assert_eq!(values.resolve("OFFSET"), Some(2));
        assert_eq!(values.resolve("MATRIX"), Some(24));

        let portable = Parser::new("const SIZE: usize = ::core::mem::size_of::<f64>();")
            .parse_module::<1, 1>()
            .unwrap();
        let values = analyze_constants::<1, 8, 1, 1>(&portable, TargetLayout::new(16).unwrap())
            .unwrap();
        assert_eq!(values.resolve("SIZE"), Some(8));

        const INVALID: &str = "const SIZE: usize = core::mem::size_of::<crate::f32>();";
        let module = Parser::new(INVALID).parse_module::<1, 1>().unwrap();
        let error = analyze_constants::<1, 8, 1, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::UnsupportedSizeOfType);
        assert_eq!(&INVALID[error.span.start..error.span.end], "crate::f32");
    }

    #[test]
    fn thin_pointer_layout_allows_recursive_fields_and_checks_alias_cycles() {
        let module = Parser::new(concat!(
            "type Link = *const Node; ",
            "#[repr(C)] struct Node { tag: u32, next: Link } ",
            "const SIZE: usize = core::mem::size_of::<Node>(); ",
            "const OFFSET: usize = core::mem::offset_of!(Node, next); ",
            "const ALIGNMENT: usize = ::core::mem::align_of::<*mut Node>();",
        ))
        .parse_module::<5, 1>()
        .unwrap();
        let values = analyze_constants::<3, 8, 5, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(16));
        assert_eq!(values.resolve("OFFSET"), Some(8));
        assert_eq!(values.resolve("ALIGNMENT"), Some(8));

        let portable = Parser::new("const SIZE: usize = core::mem::size_of::<*const ()>();")
            .parse_module::<1, 1>()
            .unwrap();
        let values = analyze_constants::<1, 8, 1, 1>(&portable, TargetLayout::new(16).unwrap())
            .unwrap();
        assert_eq!(values.resolve("SIZE"), Some(2));

        const INVALID: &str = "type Link = *const Link;";
        let module = Parser::new(INVALID).parse_module::<1, 1>().unwrap();
        let error = analyze_constants::<1, 8, 1, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::CyclicTypeAlias);
        assert_eq!(&INVALID[error.span.start..error.span.end], "*const Link");

        let nominal = Parser::new(concat!(
            "#[repr(C)] struct Data { bytes: [u8; COUNT] } ",
            "const COUNT: usize = core::mem::size_of::<*const Data>();",
        ))
        .parse_module::<2, 1>()
        .unwrap();
        let values = analyze_constants::<1, 8, 2, 1>(&nominal, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("COUNT"), Some(8));

        let cyclic = Parser::new(concat!(
            "type Data = [u8; COUNT]; ",
            "const COUNT: usize = core::mem::size_of::<*const Data>();",
        ))
        .parse_module::<2, 1>()
        .unwrap();
        let error = analyze_constants::<1, 8, 2, 1>(&cyclic, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::CyclicConstant);
    }

    #[test]
    fn compound_thin_pointer_types_resolve_pointees_and_length_dependencies() {
        let module = Parser::new(concat!(
            "const SIZE: usize = ::core::mem::size_of::<*const *mut [u16; crate::COUNT]>(); ",
            "const COUNT: usize = 3;",
        ))
        .parse_module::<2, 1>()
        .unwrap();
        let values = analyze_constants::<2, 8, 2, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(8));

        let deep = Parser::new(
            "const SIZE: usize = core::mem::size_of::<*const *mut *const *const *const u8>();",
        )
        .parse_module::<1, 1>()
        .unwrap();
        let values = analyze_constants::<1, 8, 1, 1>(&deep, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(8));

        let cyclic = Parser::new("type Link = *const *const Link;")
            .parse_module::<1, 1>()
            .unwrap();
        let error = analyze_constants::<1, 8, 1, 1>(&cyclic, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::CyclicTypeAlias);
    }

    #[test]
    fn arrays_of_inline_pointers_preserve_stride_and_pointee_dependencies() {
        let module = Parser::new(concat!(
            "#[repr(C)] struct Node { tag: u8, children: [*const Node; 2] } ",
            "const SIZE: usize = core::mem::size_of::<Node>(); ",
            "const OFFSET: usize = core::mem::offset_of!(Node, children); ",
            "const TABLE: usize = core::mem::size_of::<[*const [u8; crate::COUNT]; 2]>(); ",
            "const COUNT: usize = 3;",
        ))
        .parse_module::<5, 1>()
        .unwrap();
        let values = analyze_constants::<4, 8, 5, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(24));
        assert_eq!(values.resolve("OFFSET"), Some(8));
        assert_eq!(values.resolve("TABLE"), Some(16));

        let cyclic = Parser::new(
            "const COUNT: usize = core::mem::size_of::<[*const [u8; crate::COUNT]; 1]>();",
        )
        .parse_module::<1, 1>()
        .unwrap();
        let error = analyze_constants::<1, 8, 1, 1>(&cyclic, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::CyclicConstant);
    }

    #[test]
    fn scalar_function_pointer_layout_matches_native_pointer_size() {
        let module = Parser::new(concat!(
            "type Callback = unsafe extern \"C\" fn(u8, f64) -> u32; ",
            "#[repr(C)] struct Record { tag: u8, callback: Callback } ",
            "const SIZE: usize = core::mem::size_of::<Record>(); ",
            "const OFFSET: usize = core::mem::offset_of!(Record, callback); ",
            "const ALIGNMENT: usize = ::core::mem::align_of::<fn() -> !>();",
        ))
        .parse_module::<5, 1>()
        .unwrap();
        let values = analyze_constants::<3, 8, 5, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIZE"), Some(16));
        assert_eq!(values.resolve("OFFSET"), Some(8));
        assert_eq!(values.resolve("ALIGNMENT"), Some(8));

        let portable = Parser::new("const SIZE: usize = core::mem::size_of::<fn(u8)>();")
            .parse_module::<1, 1>()
            .unwrap();
        let values = analyze_constants::<1, 8, 1, 1>(&portable, TargetLayout::new(16).unwrap())
            .unwrap();
        assert_eq!(values.resolve("SIZE"), Some(2));

        let invalid = Parser::new("type Callback = extern \"invalid\" fn();");
        assert_eq!(
            invalid.parse_module::<1, 1>().unwrap_err().kind,
            crate::ParseErrorKind::UnsupportedScalarTypeAlias,
        );
    }

    #[test]
    fn unsigned_enum_constant_casts_keep_integer_types_and_resolve_variant_paths() {
        let module = Parser::new(concat!(
            "const SIGNED: i8 = crate::Alias::r#type as i8; ",
            "#[repr(u8)] enum Mode { Init = 254, r#type } type Alias = Mode; ",
            "#[repr(u8)] enum core { Mem = 2 } ",
            "#[repr(u8)] enum Default { Ready = 3 } ",
            "const TOTAL: u8 = (core::Mem as u8) + (Default::Ready as u8);",
        ))
        .parse_module::<6, 1>()
        .unwrap();
        let values = analyze_constants::<2, 16, 6, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SIGNED"), Some(255));
        assert_eq!(values.resolve("TOTAL"), Some(5));

        const INVALID: &str = concat!(
            "#[repr(u8)] enum Mode { Ready } ",
            "const CODE: u8 = Mode::Missing as u8;",
        );
        let module = Parser::new(INVALID).parse_module::<2, 1>().unwrap();
        let error = analyze_constants::<1, 8, 2, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::UnknownEnumVariant);
        assert_eq!(&INVALID[error.span.start..error.span.end], "Mode::Missing");
    }

    #[test]
    fn enum_discriminant_casts_extend_signed_values_at_the_selected_width() {
        let module = Parser::new(concat!(
            "const SIGNED: i32 = Signed::Next as i32; ",
            "#[repr(isize)] enum Signed { Low = -32768, Next } ",
            "#[repr(usize)] enum Unsigned { High = 65535 } ",
            "const UNSIGNED: u32 = Unsigned::High as u32; ",
            "#[repr(i128)] enum Wide { Low = -170141183460469231731687303715884105728 } ",
            "const WIDE: i128 = Wide::Low as i128; ",
            "const AS_BITS: u32 = Signed::Next as u32; ",
            "const PLAIN: i32 = i8::MIN as i32;",
        ))
        .parse_module::<8, 1>()
        .unwrap();
        for target in [TargetLayout::new(16).unwrap(), TargetLayout::X86_64] {
            let values = analyze_constants::<5, 12, 8, 1>(&module, target).unwrap();
            assert_eq!(values.resolve("SIGNED"), Some(u128::from((-32767i32) as u32)));
            assert_eq!(values.resolve("UNSIGNED"), Some(65535));
            assert_eq!(values.resolve("WIDE"), Some(1u128 << 127));
            assert_eq!(values.resolve("AS_BITS"), values.resolve("SIGNED"));
            assert_eq!(values.resolve("PLAIN"), Some(u128::from((-128i32) as u32)));
        }

        const INVALID: &str = concat!(
            "const VALUE: i32 = TooWide::Large as i32; ",
            "#[repr(isize)] enum TooWide { Large = 32768 }",
        );
        let module = Parser::new(INVALID).parse_module::<2, 1>().unwrap();
        let error = analyze_constants::<1, 8, 2, 1>(&module, TargetLayout::new(16).unwrap())
            .unwrap_err();
        assert_eq!(error.kind, SemanticErrorKind::EnumDiscriminantTargetWidth);
        assert_eq!(&INVALID[error.span.start..error.span.end], "Large");
    }

    #[test]
    fn signed_constant_casts_validate_the_source_before_truncating() {
        let module = Parser::new(concat!(
            "const POSITIVE: i8 = 300i16 as i8; ",
            "const SOURCE: i16 = -129i16; ",
            "const NEGATIVE: i8 = SOURCE as i8; ",
            "const WRAPPED: i8 = 200i16 as i8; ",
            "const WIDE: i32 = 0x1_0000_002ai128 as i32; ",
            "const WIDENED: i32 = (-2i8) as i32;",
        ))
        .parse_module::<6, 1>()
        .unwrap();
        let values = analyze_constants::<6, 8, 6, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("POSITIVE"), Some(44));
        assert_eq!(values.resolve("NEGATIVE"), Some(127));
        assert_eq!(values.resolve("WRAPPED"), Some(200));
        assert_eq!(values.resolve("WIDE"), Some(42));
        assert_eq!(values.resolve("WIDENED"), Some(u128::from((-2i32) as u32)));

        for source in [
            "const INVALID: i16 = 256u8 as i16;",
            "const INVALID: i8 = 128i8 as i8;",
            "const INVALID: i8 = 300 as i8;",
        ] {
            let module = Parser::new(source).parse_module::<1, 1>().unwrap();
            let error = analyze_constants::<1, 8, 1, 1>(&module, TargetLayout::X86_64)
                .unwrap_err();
            assert_eq!(error.kind, SemanticErrorKind::ConstantOutOfRange, "{source}");
        }
    }

    #[test]
    fn module_declarations_resolve_qualified_core_primitive_types() {
        let module = Parser::new(concat!(
            "type Word = ::core::primitive::u16; const VALUE: Word = 42; ",
            "const READY: core::primitive::bool = true; ",
            "type Float = core::primitive::f64; const SIZE: usize = size_of::<Float>();",
        ))
        .parse_module::<5, 1>()
        .unwrap();
        let values = analyze_constants::<3, 12, 5, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("VALUE"), Some(42));
        assert_eq!(values.resolve("READY"), Some(1));
        assert_eq!(values.resolve("SIZE"), Some(8));

        for source in [
            "struct core; const VALUE: core::primitive::u16 = 42;",
            "const VALUE: core::primitive::Missing = 42;",
            "const VALUE: core::primitive::u16::Missing = 42;",
        ] {
            let module = Parser::new(source).parse_module::<2, 1>().unwrap();
            let error = analyze_constants::<1, 12, 2, 1>(&module, TargetLayout::X86_64).unwrap_err();
            assert_eq!(error.kind, SemanticErrorKind::UnsupportedConstantType);
        }
    }

    #[test]
    fn layout_queries_and_casts_resolve_qualified_primitive_types() {
        let module = Parser::new(concat!(
            "type Words = [core::primitive::u16; 3]; ",
            "const BYTES: usize = size_of::<Words>(); ",
            "const ALIGN: usize = align_of::<::core::primitive::u32>(); ",
            "const INLINE: usize = size_of::<[::core::primitive::u16; 4]>(); ",
            "const VALUE: u8 = 298u16 as ::core::primitive::u8;",
        ))
        .parse_module::<5, 1>()
        .unwrap();
        let values = analyze_constants::<4, 16, 5, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("BYTES"), Some(6));
        assert_eq!(values.resolve("ALIGN"), Some(4));
        assert_eq!(values.resolve("INLINE"), Some(8));
        assert_eq!(values.resolve("VALUE"), Some(42));

        for source in [
            "struct core; const SIZE: usize = size_of::<core::primitive::u16>();",
            "const SIZE: usize = size_of::<::core::primitive::Missing>();",
        ] {
            let module = Parser::new(source).parse_module::<2, 1>().unwrap();
            let error = analyze_constants::<1, 12, 2, 1>(&module, TargetLayout::X86_64).unwrap_err();
            assert_eq!(error.kind, SemanticErrorKind::UnsupportedSizeOfType);
        }
    }

    #[test]
    fn module_constant_cast_targets_resolve_integer_type_aliases() {
        let module = Parser::new(concat!(
            "const WORD: Word = 298u32 as crate::Alias; ",
            "use self::Word as Alias; ",
            "type Word = u16; ",
            "type r#type = i32; ",
            "const SIGNED: i32 = (-1i8) as r#type; ",
            "static NARROW: u8 = 298u16 as self::Byte; ",
            "type Byte = u8;",
        ))
        .parse_module::<7, 1>()
        .unwrap();
        let values = analyze_constants::<3, 12, 7, 1>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("WORD"), Some(298));
        assert_eq!(values.resolve("SIGNED"), Some(u128::from(u32::MAX)));
        assert_eq!(values.resolve("NARROW"), Some(42));

        const INVALID: &str = "const VALUE: u8 = 1 as crate::Missing;";
        let module = Parser::new(INVALID).parse_module::<1, 1>().unwrap();
        let error = analyze_constants::<1, 8, 1, 1>(&module, TargetLayout::X86_64).unwrap_err();
        assert_eq!(
            error.kind,
            SemanticErrorKind::Expression(crate::ExpressionErrorKind::UnsupportedCastType),
        );
        assert_eq!(&INVALID[error.span.start..error.span.end], "crate::Missing");
    }

    #[test]
    fn evaluates_integer_width_cast_constants() {
        let module = Parser::new(
            "const TRUNCATED: u8 = 300u16.truncate::<u8>(); const SATURATED_HIGH: i8 = 300i16.saturating_truncate::<i8>(); const SATURATED_LOW: i8 = (-300i16).saturating_truncate::<i8>(); const WIDENED: i64 = (-42i8).widen::<i64>();",
        )
        .parse_module::<4, 2>()
        .unwrap();
        let values = analyze_constants::<4, 48, 4, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("TRUNCATED"), Some(44));
        assert_eq!(values.resolve("SATURATED_HIGH"), Some(127));
        assert_eq!(values.resolve("SATURATED_LOW"), Some(128));
        assert_eq!(values.resolve("WIDENED"), Some(u128::from(u64::MAX - 41)));
    }

    #[test]
    fn evaluates_generic_integer_cast_constants() {
        let module = Parser::new(
            "const SATURATED_LOW: u8 = (-42i16).saturating_cast::<u8>(); const SATURATED_HIGH: i8 = 300u16.saturating_cast::<i8>(); const WRAPPED_NEGATIVE: u8 = (-42i16).wrapping_cast::<u8>(); const WRAPPED_HIGH: i8 = 300u16.wrapping_cast::<i8>(); const STRICT: i64 = 42u8.strict_cast::<i64>();",
        )
        .parse_module::<5, 2>()
        .unwrap();
        let values = analyze_constants::<5, 64, 5, 2>(&module, TargetLayout::X86_64).unwrap();
        assert_eq!(values.resolve("SATURATED_LOW"), Some(0));
        assert_eq!(values.resolve("SATURATED_HIGH"), Some(127));
        assert_eq!(values.resolve("WRAPPED_NEGATIVE"), Some(214));
        assert_eq!(values.resolve("WRAPPED_HIGH"), Some(44));
        assert_eq!(values.resolve("STRICT"), Some(42));

        let overflow = Parser::new("const VALUE: u8 = (-1i8).strict_cast::<u8>();")
            .parse_module::<1, 2>()
            .unwrap();
        assert!(analyze_constants::<1, 16, 1, 2>(&overflow, TargetLayout::X86_64).is_err());

        let unchecked = Parser::new("const VALUE: u16 = 42u8.unchecked_cast::<u16>();")
            .parse_module::<1, 2>()
            .unwrap();
        assert!(analyze_constants::<1, 16, 1, 2>(&unchecked, TargetLayout::X86_64).is_err());
    }
}
