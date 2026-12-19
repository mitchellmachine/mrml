#[cfg(test)]
mod tests {
    use super::*;

    type TestModule<'source> = Module<'source, 4, 4>;

    #[test]
    fn observes_exact_provider_group_names_with_source_spans() {
        let provider = include_str!("../../../../libraries/package-format/src/system_release.rs");
        let start = provider.find("use crate::{").unwrap();
        let end = start + provider[start..].find("};").unwrap() + 2;
        let source = &provider[start..end];
        let mut module = Module::<1, 0>::empty();
        let imports = Parser::new(source)
            .parse_module_observing_same_crate_imports(&mut module)
            .unwrap().unwrap();
        for (actual, expected) in imports.names.iter().zip([
            "InterfaceCatalogError",
            "InterfaceCatalogView",
            "RuntimeInventoryError",
            "RuntimeInventoryView",
            "SystemGenerationDecodeError",
            "SystemGenerationView",
        ]) {
            let actual = actual.as_ref().unwrap();
            let offset = source.find(expected).unwrap();
            assert_eq!(actual.name, expected);
            assert_eq!(actual.name_span, Span { start: offset, end: offset + expected.len() });
            assert_eq!(&provider[start + actual.name_span.start..start + actual.name_span.end], expected);
        }
        assert_eq!(module.item_count(), 0);
    }

    #[test]
    fn grouped_same_crate_observation_refuses_duplicates_and_unsupported_members() {
        let mut module = Module::<1, 0>::empty();
        let duplicate = "use crate::{Name, r#Name};";
        let error = Parser::new(duplicate)
            .parse_module_observing_same_crate_imports(&mut module)
            .err().unwrap();
        let offset = duplicate.find("r#Name").unwrap();
        assert_eq!(error.kind, ParseErrorKind::UnsupportedUsePath);
        assert_eq!(error.span, Span { start: offset, end: offset + "r#Name".len() });
        let excess = "use crate::{A, B, C, D, E, F, G};";
        let error = Parser::new(excess)
            .parse_module_observing_same_crate_imports(&mut module)
            .err().unwrap();
        assert_eq!(error.kind, ParseErrorKind::TooManyImports);
        assert_eq!(&excess[error.span.start..error.span.end], "G");
        for refused in [
            "use crate::{};",
            "use crate::{*};",
            "use crate::{child::Name};",
            "use crate::{{Name}};",
            "use crate::{Name as Alias};",
            "use crate::{Name",
        ] {
            assert!(Parser::new(refused)
                .parse_module_observing_same_crate_imports(&mut module)
                .is_err());
        }
        assert_eq!(module.item_count(), 0);
    }

    fn observe_public_declaration(
        source: &str,
        name: &str,
        namespace: DeclarationNamespace,
    ) -> Result<Option<PublicDeclarationObservation>, ParseError> {
        let mut module = Module::<3, 0>::empty();
        Parser::new(source).parse_module_observing_public_declaration(&mut module, name, namespace)
    }

    #[test]
    fn public_declaration_proof_keeps_namespace_ordinal_and_byte_span() {
        use DeclarationNamespace::{Type, Value};

        // This stand-in keeps the real enum's items and omits its unsupported derives.
        let source = "// caf\u{e9}\r\npub const LIMIT: usize = 7;\npub enum StatementError { Format, Channel, Release, Validity, Artifacts }";
        for (item, namespace, name) in [(0, Value, "LIMIT"), (1, Type, "StatementError")] {
            let start = source.find(name).unwrap();
            assert_eq!(
                observe_public_declaration(source, name, namespace),
                Ok(Some(PublicDeclarationObservation {
                    item,
                    namespace,
                    name_span: Span { start, end: start + name.len() },
                })),
            );
        }
        assert_eq!(observe_public_declaration(source, "LIMIT", Type), Ok(None));
        assert_eq!(observe_public_declaration(source, "StatementError", Value), Ok(None));
    }

    #[test]
    fn public_declaration_proof_refuses_restricted_missing_and_ambiguous_names() {
        use DeclarationNamespace::{Type, Value};

        for source in [
            "enum StatementError { Format }",
            "pub(crate) enum StatementError { Format }",
            "pub(self) enum StatementError { Format }",
            "pub enum Other { Format }",
            "pub enum StatementError { Format } enum StatementError { Channel }",
            "pub enum StatementError { Format } pub type StatementError = u8;",
        ] {
            assert_eq!(observe_public_declaration(source, "StatementError", Type), Ok(None), "{source}");
        }
        for source in [
            "const LIMIT: usize = 7;",
            "pub(crate) const LIMIT: usize = 7;",
            "pub const LIMIT: usize = 7; fn LIMIT() {}",
        ] {
            assert_eq!(observe_public_declaration(source, "LIMIT", Value), Ok(None), "{source}");
        }
        let imported = "pub enum Original { Format } pub use crate::Original as StatementError;";
        assert_eq!(observe_public_declaration(imported, "StatementError", Type), Ok(None));
    }

    #[test]
    fn public_declaration_proof_waits_for_the_entire_child_parse() {
        use DeclarationNamespace::Type;

        let source = "pub enum StatementError { Format } mod unsupported;";
        let error = observe_public_declaration(source, "StatementError", Type).unwrap_err();
        let start = source.find("mod").unwrap();
        assert_eq!(error.kind, ParseErrorKind::ExpectedItem);
        assert_eq!(error.span, Span { start, end: start + 3 });

        let bad_import = "pub enum StatementError { Format } pub use crate::Missing as Exported;";
        let error = observe_public_declaration(bad_import, "StatementError", Type).unwrap_err();
        assert_eq!(error.kind, ParseErrorKind::UnsupportedPublicUseTarget);
        let start = bad_import.find("Missing").unwrap();
        assert_eq!(error.span, Span { start, end: start + "Missing".len() });
    }

    #[test]
    fn module_declaration_head_captures_out_of_line_names_and_spans() {
        let source = "// caf\u{e9}\r\nmod component_resolution; mod system_generation;";
        let mut parser = Parser::new(source);
        for (name, name_span, declaration_span) in [
            ("component_resolution", (14, 34), (10, 35)),
            ("system_generation", (40, 57), (36, 58)),
        ] {
            let keyword = parser.take_text("mod").unwrap().unwrap();
            let (parsed, declaration) = parser.module_declaration_head(keyword).unwrap();
            let declaration = declaration.expect("out-of-line declaration");
            assert_eq!(parsed.text, name);
            assert_eq!((parsed.span.start, parsed.span.end), name_span);
            assert_eq!((declaration.start, declaration.end), declaration_span);
        }
        assert!(parser.take().unwrap().is_none());
    }

    #[test]
    fn module_declaration_head_preserves_inline_body_and_missing_name() {
        let mut inline = Parser::new("mod nested { fn child() {} }");
        let keyword = inline.take_text("mod").unwrap().unwrap();
        let (name, declaration) = inline.module_declaration_head(keyword).unwrap();
        assert_eq!(name.text, "nested");
        assert_eq!(declaration, None);
        assert_eq!(
            inline.peek().unwrap().map(|token| token.kind),
            Some(TokenKind::OpenBrace),
        );
        assert!(inline.body().is_ok());
        assert!(inline.take().unwrap().is_none());

        let mut missing = Parser::new("mod ;");
        let keyword = missing.take_text("mod").unwrap().unwrap();
        let error = missing.module_declaration_head(keyword).unwrap_err();
        assert_eq!(error.kind, ParseErrorKind::ExpectedIdentifier);
        assert_eq!((error.span.start, error.span.end), (4, 5));
    }

    #[test]
    fn leading_module_observation_stops_at_the_first_unsupported_head() {
        for source in [
            "mod first; pub use root::leaf; mod later;",
            "mod first; pub(crate) mod hidden; mod later;",
            "mod first; #[cfg(false)] mod hidden; mod later;",
            "mod first; mod inline {} mod later;",
            "mod first; mod ; mod later;",
            "mod first; mod missing mod later;",
        ] {
            let [first, second] = Parser::new(source).observe_leading_module_declarations();
            let first = first.unwrap();
            assert_eq!(first.name, "first");
            assert_eq!(first.name_span, Span { start: 4, end: 9 });
            assert_eq!(first.span, Span { start: 0, end: 10 });
            assert_eq!(second, None, "{source}");
        }
        let [first, second] =
            Parser::new("mod first; // café\r\nmod r#type; mod later;")
                .observe_leading_module_declarations();
        assert_eq!(first.unwrap().name, "first");
        let second = second.unwrap();
        assert_eq!(second.name, "type");
        assert_eq!(second.name_span, Span { start: 25, end: 31 });
        assert_eq!(second.span, Span { start: 21, end: 32 });
    }

    #[test]
    fn active_module_declarations_still_refuse_in_the_flat_parser() {
        for (source, start) in [
            ("mod component_resolution; mod system_generation;", 0),
            ("mod child; mod child;", 0),
            ("pub mod child;", 4),
            ("pub(crate) mod child;", 11),
            ("mod child { fn nested() {} }", 0),
        ] {
            let error = Parser::new(source)
                .inspect_module_item_count::<1, 0>(
                    crate::TargetLayout::X86_64,
                    SourceFeatures::new(&[]).unwrap(),
                )
                .unwrap_err();
            assert_eq!(error.kind, ParseErrorKind::ExpectedItem);
            assert_eq!((error.span.start, error.span.end), (start, start + 3));
        }
    }

    #[test]
    fn inspects_feature_attributes_with_caller_names_and_target() {
        let source = concat!(
            "#[cfg(all(feature = \"trace\", target_os = \"linux\"))] fn tracing() {} ",
            "struct Options { #[cfg(feature = r\"trace\")] trace: bool, always: bool } ",
            "impl Options {} ",
            "#[repr(u8)] enum Mode { #[cfg(feature = \"trace\")] Trace, Plain }",
        );
        let enabled = ["trace"];
        for (os, names, item_enabled, feature_enabled) in [
            (crate::HostedTargetOs::Linux, enabled.as_slice(), true, true),
            (crate::HostedTargetOs::Windows, enabled.as_slice(), false, true),
            (crate::HostedTargetOs::Linux, &[][..], false, false),
            (crate::HostedTargetOs::Linux, &["Trace"][..], false, false),
        ] {
            let features = SourceFeatures::new(names).unwrap();
            let module: TestModule<'_> = Parser::new(source)
                .parse_module_with_features(crate::TargetLayout::hosted_x86_64(os), features)
                .unwrap();
            let mut items = module.items().iter().flatten();
            if item_enabled {
                assert!(matches!(items.next(), Some(Item::Function(item)) if item.name == "tracing"));
            }
            let Some(Item::Struct(options)) = items.next() else {
                panic!("expected Options");
            };
            let mut fields = options.fields().iter().flatten();
            if feature_enabled {
                assert_eq!(fields.next().unwrap().name, Some("trace"));
            }
            assert_eq!(fields.next().unwrap().name, Some("always"));
            assert!(fields.next().is_none());
            assert!(matches!(items.next(), Some(Item::InherentRecordImpl(_))));
            let Some(Item::Enum(mode)) = items.next() else {
                panic!("expected Mode");
            };
            assert_eq!(mode.variant_discriminant("Trace").is_some(), feature_enabled);
            assert_eq!(
                mode.variant_discriminant("Plain").unwrap().1,
                u128::from(feature_enabled)
            );
            assert!(items.next().is_none());
        }
    }

    #[test]
    fn source_inspection_reports_nested_cfg_predicate_separators() {
        let inspect = |source: &str| {
            Parser::new(source).inspect_module_item_count::<1, 0>(
                crate::TargetLayout::X86_64,
                SourceFeatures::new(&[]).unwrap(),
            )
        };
        let header = "// caf\u{e9}\r\n/* \u{3bb} */ ";
        for (prefix, tail, token) in [
            (
                "#[cfg(all(any(false, true) ",
                "not(false)))] fn selected() {}",
                "not",
            ),
            (
                "#[cfg_attr(all(), cfg_attr(any(false ",
                "true), cfg(all())))] fn selected() {}",
                "true",
            ),
            ("#[cfg(all(any(false, true) ", "] fn selected() {}", "]"),
            ("#[cfg(any(all(), false", "", ""),
        ] {
            let source = [header, prefix, tail].concat();
            let start = header.len() + prefix.len();
            let error = inspect(&source).unwrap_err();
            assert_eq!(
                error.kind,
                ParseErrorKind::ExpectedConfigurationPredicateSeparator,
            );
            assert_eq!(
                error.span,
                Span {
                    start,
                    end: start + token.len(),
                },
            );
            assert_eq!(&source[error.span.start..error.span.end], token);
            let diagnostic = crate::CompileError {
                kind: crate::CompileErrorKind::Parse(error.kind),
                span: Some(error.span),
            };
            assert_eq!(
                diagnostic.message(),
                "expected a comma or closing parenthesis after the configuration predicate",
            );
        }

        assert_eq!(
            inspect("#[cfg(all(any(false, true,), not(false),))] fn selected() {}").unwrap(),
            1,
        );
    }

    #[test]
    fn feature_inspection_preserves_refusal_and_operand_spans() {
        let absent = "// caf\u{e9}\r\n/* \u{3bb} */ #[cfg(feature = \"trace\")] fn tracing() {}";
        let error = Parser::new(absent)
            .with_target_layout(crate::TargetLayout::X86_64)
            .parse_module::<1, 0>()
            .unwrap_err();
        assert_eq!(error.kind, ParseErrorKind::UnsupportedConfigurationPredicate);
        assert_eq!(error.span, Span { start: 25, end: 32 });

        let malformed = "// caf\u{e9}\r\n/* \u{3bb} */ #[cfg(feature = 7)] fn tracing() {}";
        let features = SourceFeatures::new(&[]).unwrap();
        let error = Parser::new(malformed)
            .parse_module_with_features::<1, 0>(crate::TargetLayout::X86_64, features)
            .unwrap_err();
        assert_eq!(error.kind, ParseErrorKind::ExpectedFeatureString);
        assert_eq!(error.span, Span { start: 35, end: 36 });

        assert!(SourceFeatures::new(&["trace"; SourceFeatures::MAX_NAMES]).is_some());
        assert!(SourceFeatures::new(&["trace"; SourceFeatures::MAX_NAMES + 1]).is_none());
    }

    #[test]
    fn feature_inspection_reports_expected_string_at_the_operand() {
        let prefix = "// caf\u{e9}\r\n/* \u{3bb} */ #[cfg(feature = ";
        let features = SourceFeatures::new(&[]).unwrap();
        for (tail, token) in [
            (")] fn selected() {}", ")"),
            (r#"b"trace")] fn selected() {}"#, r#"b"trace""#),
            (r##"br#"trace"#)] fn selected() {}"##, r##"br#"trace"#"##),
            (r#"c"trace")] fn selected() {}"#, r#"c"trace""#),
            ("", ""),
        ] {
            let source = [prefix, tail].concat();
            let error = Parser::new(&source)
                .inspect_module_item_count::<1, 0>(crate::TargetLayout::X86_64, features)
                .unwrap_err();
            assert_eq!(error.kind, ParseErrorKind::ExpectedFeatureString);
            assert_eq!(
                error.span,
                Span {
                    start: prefix.len(),
                    end: prefix.len() + token.len(),
                },
            );
            assert_eq!(&source[error.span.start..error.span.end], token);
            let diagnostic = crate::CompileError {
                kind: crate::CompileErrorKind::Parse(error.kind),
                span: Some(error.span),
            };
            assert_eq!(
                diagnostic.message(),
                "expected a Rust string literal after feature =",
            );
        }
    }

    #[test]
    fn feature_inspection_matches_decoded_string_operands() {
        let target = crate::TargetLayout::X86_64;
        for (source, enabled, count) in [
            (r#"#[cfg(feature = "\x74rac\u{65}")] fn selected() {}"#, "trace", 1),
            (r#"#[cfg(feature = "\u{03bb}")] fn selected() {}"#, "λ", 1),
            (r#"#[cfg(feature = "trace\"")] fn selected() {}"#, "trace\"", 1),
            (r#"#[cfg(feature = r"\x74race")] fn selected() {}"#, "trace", 0),
            (r#"#[cfg(feature = "\x74race")] fn selected() {}"#, "trace-more", 0),
            ("#[cfg(feature = \"tra\\\r\n \tce\")] fn selected() {}", "trace", 1),
            ("#[cfg(feature = r\"a\r\nb\")] fn selected() {}", "a\nb", 1),
        ] {
            let names = [enabled];
            let features = SourceFeatures::new(&names).unwrap();
            assert_eq!(
                Parser::new(source)
                    .inspect_module_item_count::<1, 0>(target, features)
                    .unwrap(),
                count
            );
        }
    }

    #[test]
    fn feature_inspection_rejects_invalid_escapes_even_for_empty_sets() {
        for (source, literal) in [
            (r#"#[cfg(feature = "tr\q")] fn selected() {}"#, r#""tr\q""#),
            (r#"#[cfg(feature = "\x80")] fn selected() {}"#, r#""\x80""#),
            (r#"#[cfg(feature = "\u{d800}")] fn selected() {}"#, r#""\u{d800}""#),
            (r#"#[cfg(feature = "\x7")] fn selected() {}"#, r#""\x7""#),
        ] {
            let error = Parser::new(source)
                .inspect_module_item_count::<1, 0>(
                    crate::TargetLayout::X86_64,
                    SourceFeatures::new(&[]).unwrap(),
                )
                .unwrap_err();
            assert_eq!(error.kind, ParseErrorKind::InvalidConfigurationPredicate);
            assert_eq!(&source[error.span.start..error.span.end], literal);
        }
    }

    #[test]
    fn parses_function_signatures_without_allocation() {
        let source = "pub fn add(left: u32, right: &u32) -> core::primitive::u32 { left + *right }";
        let module: TestModule<'_> = Parser::new(source).parse_module().unwrap();
        assert_eq!(module.item_count(), 1);
        let Some(Item::Function(function)) = module.items()[0] else {
            panic!("expected function")
        };
        assert!(function.public);
        assert!(!function.constant);
        assert_eq!(function.abi, FunctionAbi::Rust);
        assert!(!function.no_mangle);
        assert_eq!(function.name, "add");
        assert_eq!(function.parameter_count(), 2);
        assert_eq!(function.parameters()[0].unwrap().ty.text, "u32");
        assert_eq!(function.parameters()[1].unwrap().ty.text, "&u32");
        assert_eq!(function.return_type.unwrap().text, "core::primitive::u32");
        assert_eq!(
            &source[function.body.start..function.body.end],
            "{ left + *right }"
        );
        assert_eq!(function.body_expression, "left + *right");
        assert_eq!(
            &source[function.body_expression_span.start..function.body_expression_span.end],
            function.body_expression
        );
    }

    #[test]
    fn trait_object_bound_spelling_preserves_arguments_and_bindings() {
        for source in [
            "dyn 'static + Named<u8, Item = u16>",
            "dyn (Named<u8, Item = u16>) + 'static",
            "dyn Named<u8, Item = u16> + 'static +",
        ] {
            let object = trait_object_type(source).unwrap();
            assert_eq!(object.principal, "Named");
            assert_eq!(object.arguments()[0].unwrap().text, "u8");
            let binding = object.bindings()[0].unwrap();
            assert_eq!(binding.name, "Item");
            assert_eq!(binding.ty.text, "u16");
        }
        assert!(trait_object_type("dyn 'static + Named + 'static").is_none());
        assert!(trait_object_type("dyn 'static").is_none());
        assert!(trait_object_type("dyn Named + Other").is_none());
    }

    #[test]
    fn trait_object_bound_separators_require_grouped_pointer_pointees() {
        for source in ["dyn 'static + Named", "dyn Named + 'static", "dyn Named +"] {
            assert!(trait_object_pointee_has_ambiguous_bounds(source));
        }
        assert!(trait_object_pointer_child("*const (dyn 'static + Named)").is_some());
        assert!(trait_object_pointer_child("*const dyn 'static + Named").is_none());
        assert!(trait_object_pointer_child("*const dyn Named +").is_none());
        assert!(trait_object_pointer_child("*const dyn (Named)").is_some());
    }

    #[test]
    fn method_signature_lifetimes_resolve_named_receivers_and_results() {
        let source = "trait Gauge { fn read<'a>(self: &'a Self) -> &'a u8; }";
        let module = Parser::new(source).parse_module::<1, 1>().unwrap();
        let Some(Item::Trait(declaration)) = module.items()[0] else {
            panic!("expected a trait");
        };
        let method = declaration.methods()[0].unwrap();
        assert!(method.receiver.is_some());
        assert!(method.generic_parameters().is_empty());
        assert!(reference_type("&'a u8").is_none());

        let source = "trait Gauge { fn read<'a>(&'a self) -> &'b u8; }";
        let error = Parser::new(source).parse_module::<1, 1>().unwrap_err();
        assert_eq!(error.kind, ParseErrorKind::UnknownMethodLifetime);
        assert_eq!(&source[error.span.start..error.span.end], "'b");
    }

    #[test]
    fn method_result_lifetime_elision_requires_a_receiver_or_one_input_reference() {
        let source = "trait Gauge { fn read(input: &u8) -> &u8 where Self: Sized; }";
        Parser::new(source).parse_module::<1, 1>().unwrap();
        let source = "trait Gauge { fn read(left: &u8, right: &u8) -> &u8 where Self: Sized; }";
        let error = Parser::new(source).parse_module::<1, 1>().unwrap_err();
        assert_eq!(error.kind, ParseErrorKind::MethodResultLifetimeRequired);
        assert_eq!(&source[error.span.start..error.span.end], "&");
    }

    #[test]
    fn leading_no_std_attributes_do_not_consume_item_capacity() {
        let source = "// crate header\n#![no_std]\n#![no_std]\nfn total() -> i32 { 42 }";
        let module = Parser::new(source).parse_module::<1, 0>().unwrap();
        assert_eq!(module.item_count(), 1);
        let Some(Item::Function(function)) = module.items()[0] else {
            panic!("expected function");
        };
        assert_eq!(function.name, "total");
        assert_eq!(
            &source[function.name_span.start..function.name_span.end],
            "total"
        );
    }

    #[test]
    fn source_header_preserves_inner_attributes_and_original_offsets() {
        for header in [
            "\u{feff}",
            "\u{feff}#!/usr/bin/env rust-script\r\n#![no_std]\n",
            "#! /* ordinary */\n[no_std]\n",
            "#! // ordinary\n[no_std]\n",
            "#! /***/ /**/ \n[no_std]\n",
            "#! /* unfinished text on the shebang\n",
            "#! /** documentation */ [ignored_on_the_shebang]\n",
        ] {
            let function_source = "fn total() -> i32 { 42 }";
            let mut source = [0; 128];
            let length = header.len() + function_source.len();
            source[..header.len()].copy_from_slice(header.as_bytes());
            source[header.len()..length].copy_from_slice(function_source.as_bytes());
            let source = core::str::from_utf8(&source[..length]).unwrap();
            let module = Parser::new(source).parse_module::<1, 0>().unwrap();
            let Some(Item::Function(function)) = module.items()[0] else {
                panic!("expected function")
            };
            assert_eq!(function.name_span.start, header.len() + "fn ".len());
            assert_eq!(
                &source[function.body_expression_span.start..function.body_expression_span.end],
                "42"
            );
        }
    }

    #[test]
    fn source_header_rejects_misplaced_prefixes() {
        for (source, token) in [
            (" \u{feff}fn total() -> i32 { 42 }", "\u{feff}"),
            ("\u{feff}\u{feff}fn total() -> i32 { 42 }", "\u{feff}"),
            (" #!/usr/bin/env rust-script\nfn total() -> i32 { 42 }", "/"),
            ("fn total() -> i32 { \u{feff}42 }", "\u{feff}"),
            (
                "#! /** documentation */\n[no_std]\nfn total() -> i32 { 42 }",
                "[",
            ),
            (
                "#! /// documentation\n[no_std]\nfn total() -> i32 { 42 }",
                "[",
            ),
        ] {
            let error = Parser::new(source).parse_module::<1, 0>().unwrap_err();
            assert_eq!(&source[error.span.start..error.span.end], token);
        }
    }

    #[test]
    fn source_inspection_reports_unexpected_crate_flag_values() {
        let inspect = |source: &str| {
            Parser::new(source).inspect_module_item_count::<1, 0>(
                crate::TargetLayout::X86_64,
                SourceFeatures::new(&[]).unwrap(),
            )
        };
        let header = "// caf\u{e9}\r\n/* \u{3bb} */ ";
        for name in ["no_std", "no_main", "r#no_main"] {
            let prefix = [header, "#![", name, " "].concat();
            let source = [prefix.as_str(), "= \"off\"] fn selected() {}"].concat();
            let error = inspect(&source).unwrap_err();
            assert_eq!(error.kind, ParseErrorKind::UnexpectedCrateFlagValue);
            assert_eq!(
                error.span,
                Span {
                    start: prefix.len(),
                    end: prefix.len() + "=".len(),
                },
            );
            let diagnostic = crate::CompileError {
                kind: crate::CompileErrorKind::Parse(error.kind),
                span: Some(error.span),
            };
            assert_eq!(
                diagnostic.message(),
                "`no_std` and `no_main` do not take a value",
            );
        }
        let incomplete = [header, "#![no_main"].concat();
        let error = inspect(&incomplete).unwrap_err();
        assert_eq!(error.kind, ParseErrorKind::ExpectedAttributeDelimiter);
        assert_eq!(
            error.span,
            Span {
                start: incomplete.len(),
                end: incomplete.len(),
            },
        );
        assert_eq!(inspect("#![no_std]\n#![no_main]\nfn selected() {}").unwrap(), 1);
    }

    #[test]
    fn leading_no_std_preserves_the_remaining_attribute_checks() {
        for (source, kind, token) in [
            (
                "#![no_std(extra)]",
                ParseErrorKind::ExpectedAttributeDelimiter,
                "(",
            ),
            ("#![other]", ParseErrorKind::UnsupportedAttribute, "other"),
            (
                "#[no_std] fn total() {}",
                ParseErrorKind::UnsupportedAttribute,
                "no_std",
            ),
            (
                "fn total() {}\n#![no_std]",
                ParseErrorKind::ExpectedAttributeDelimiter,
                "!",
            ),
        ] {
            let error = Parser::new(source).parse_module::<2, 0>().unwrap_err();
            assert_eq!(error.kind, kind);
            assert_eq!(&source[error.span.start..error.span.end], token);
        }
    }

    #[test]
    fn source_inspection_reports_unclosed_inline_attribute() {
        let inspect = |source: &str| {
            Parser::new(source).inspect_module_item_count::<1, 0>(
                crate::TargetLayout::X86_64,
                SourceFeatures::new(&[]).unwrap(),
            )
        };
        let header = "// caf\u{e9}\r\n/* \u{3bb} */ ";
        for (prefix, tail, token) in [
            ("#[inline ", "fn selected() {}", "fn"),
            ("#[inline(always) ", "fn selected() {}", "fn"),
            ("#[inline(never)", "", ""),
        ] {
            let source = [header, prefix, tail].concat();
            let start = header.len() + prefix.len();
            let error = inspect(&source).unwrap_err();
            assert_eq!(error.kind, ParseErrorKind::ExpectedInlineAttributeClose);
            assert_eq!(
                error.span,
                Span {
                    start,
                    end: start + token.len(),
                },
            );
            let diagnostic = crate::CompileError {
                kind: crate::CompileErrorKind::Parse(error.kind),
                span: Some(error.span),
            };
            assert_eq!(
                diagnostic.message(),
                "expected `]` to close the `inline` attribute",
            );
        }
        assert_eq!(
            inspect("#[inline(always)] fn selected() {}").unwrap(),
            1,
        );
    }

    #[test]
    fn rejects_inline_hints_on_nonfunctions_and_unknown_arguments() {
        for (source, kind, token) in [
            (
                "#[inline] const VALUE: i32 = 42;",
                ParseErrorKind::InlineRequiresFunction,
                "inline",
            ),
            (
                "#[inline] use self::VALUE as ANSWER;",
                ParseErrorKind::InlineRequiresFunction,
                "inline",
            ),
            (
                "#[inline(quick)] fn add_one() {}",
                ParseErrorKind::InvalidInlineMode,
                "quick",
            ),
            (
                "#[inline(always, never)] fn add_one() {}",
                ParseErrorKind::InvalidInlineMode,
                "never",
            ),
            (
                "#[inline()] fn add_one() {}",
                ParseErrorKind::InvalidInlineMode,
                ")",
            ),
            (
                "#[inline(never)] const VALUE: i32 = 42;",
                ParseErrorKind::InlineRequiresFunction,
                "inline",
            ),
            (
                "#[unsafe(naked)] #[inline] pub unsafe extern \"C\" fn marker() {}",
                ParseErrorKind::InlineOnNakedFunction,
                "inline",
            ),
            (
                "#[inline] #[unsafe(naked)] pub unsafe extern \"C\" fn marker() {}",
                ParseErrorKind::InlineOnNakedFunction,
                "inline",
            ),
        ] {
            let error = Parser::new(source).parse_module::<1, 0>().unwrap_err();
            assert_eq!(error.kind, kind);
            assert_eq!(&source[error.span.start..error.span.end], token);
        }
    }

    #[test]
    fn source_inspection_reports_missing_inline_mode_parenthesis() {
        let inspect = |source: &str| {
            Parser::new(source).inspect_module_item_count::<1, 0>(
                crate::TargetLayout::X86_64,
                SourceFeatures::new(&[]).unwrap(),
            )
        };
        let header = "// caf\u{e9}\r\n/* \u{3bb} */ ";
        for (prefix, tail, token) in [
            ("#[inline(always", "] fn selected() {}", "]"),
            ("#[inline(never,", "] fn selected() {}", "]"),
            ("#[inline(never", "", ""),
        ] {
            let source = [header, prefix, tail].concat();
            let start = header.len() + prefix.len();
            let error = inspect(&source).unwrap_err();
            assert_eq!(error.kind, ParseErrorKind::ExpectedInlineModeClose);
            assert_eq!(
                error.span,
                Span {
                    start,
                    end: start + token.len(),
                },
            );
            let diagnostic = crate::CompileError {
                kind: crate::CompileErrorKind::Parse(error.kind),
                span: Some(error.span),
            };
            assert_eq!(
                diagnostic.message(),
                "expected `)` after the `inline` mode",
            );
        }
        assert_eq!(
            inspect("#[inline(always, never)] fn selected() {}").unwrap_err().kind,
            ParseErrorKind::InvalidInlineMode,
        );
        assert_eq!(inspect("#[inline(never,)] fn selected() {}").unwrap(), 1);
    }

    #[test]
    fn observes_provider_scope_on_the_exact_parsed_item() {
        for (source, expected_scope, name_span) in [
            (
                "const LIMIT: usize = 255; pub(crate) fn package_identifier(value: &str) -> bool { true }",
                ParsedVisibility::Crate,
                Span { start: 40, end: 58 },
            ),
            (
                "const LIMIT: usize = 255; pub(self) fn package_identifier(value: &str) -> bool { true }",
                ParsedVisibility::SelfModule,
                Span { start: 39, end: 57 },
            ),
        ] {
            let mut module = Module::<2, 1>::empty();
            let (item, span, visibility) = Parser::new(source)
                .parse_empty_module_with_observations_into(&mut module, None, Some("package_identifier"), None)
                .unwrap()
                .unwrap();
            assert_eq!(item, 1);
            assert_eq!(span, name_span);
            assert_eq!(visibility, expected_scope);
            let Some(Item::Function(function)) = &module.items()[item] else {
                panic!("expected the observed provider function");
            };
            assert_eq!(function.name, "package_identifier");
            assert_eq!(function.name_span, name_span);
            assert!(!function.public);
        }
    }

    #[test]
    fn does_not_return_provider_scope_after_a_module_refusal() {
        let source = "pub(crate) fn step() {} mod child;";
        let mut module = Module::<2, 0>::empty();
        let mut declaration = None;
        let error = Parser::new(source)
            .parse_empty_module_with_observations_into(&mut module, Some(&mut declaration), Some("step"), None)
            .unwrap_err();
        assert_eq!(error.kind, ParseErrorKind::ExpectedItem);
        assert_eq!(error.span, Span { start: 24, end: 27 });
        let head = declaration.unwrap();
        assert_eq!(head.name, "child");
        assert_eq!(head.span, Span { start: 24, end: 34 });
    }

    #[test]
    fn visibility_parser_distinguishes_crate_and_self_scopes() {
        for (source, expected_scope, expected_legacy, item_start) in [
            ("fn step() {}", ParsedVisibility::Inherited, None, 0),
            ("pub fn step() {}", ParsedVisibility::Public, Some(true), 4),
            ("pub(crate) fn step() {}", ParsedVisibility::Crate, Some(false), 11),
            ("pub(self) fn step() {}", ParsedVisibility::SelfModule, Some(false), 10),
        ] {
            let mut parser = Parser::new(source);
            assert_eq!(parser.parse_visibility().unwrap(), expected_scope, "{source}");
            let item = parser.take().unwrap().unwrap();
            assert_eq!(item.text, "fn", "{source}");
            assert_eq!(item.span, Span { start: item_start, end: item_start + 2 });

            assert_eq!(Parser::new(source).visibility().unwrap(), expected_legacy, "{source}");
        }
    }

    #[test]
    fn parses_root_visibility_without_promoting_items_to_public() {
        let source = "pub(crate) fn step() {} pub(self) const SEED: i32 = 42; \
                      pub(in crate) static BASE: i32 = 41; pub(in self) trait Shape {}";
        let module: TestModule<'_> = Parser::new(source).parse_module().unwrap();
        let [
            Some(Item::Function(step)),
            Some(Item::Const(seed)),
            Some(Item::Static(base)),
            Some(Item::Trait(shape)),
        ] = module.items()
        else {
            panic!("expected four restricted items");
        };
        assert!(!step.public);
        assert!(!seed.public);
        assert!(!base.public);
        assert!(!shape.public);
        assert_eq!(
            [step.name, seed.name, base.name, shape.name],
            ["step", "SEED", "BASE", "Shape"]
        );
    }

    #[test]
    fn rejects_invalid_or_unsupported_root_visibility() {
        for (source, kind, token) in [
            (
                "pub(package) fn step() {}",
                ParseErrorKind::UnsupportedVisibilityScope,
                "package",
            ),
            (
                "pub(super) const SEED: i32 = 42;",
                ParseErrorKind::UnsupportedVisibilityScope,
                "super",
            ),
            (
                "pub(crate fn step() {}",
                ParseErrorKind::ExpectedVisibilityDelimiter,
                "fn",
            ),
            (
                "pub(in crate::sub) fn step() {}",
                ParseErrorKind::ExpectedVisibilityDelimiter,
                "::",
            ),
            (
                "pub(self) impl Shape for i32 {}",
                ParseErrorKind::ExpectedItem,
                "impl",
            ),
            (
                "pub use self::step as next;",
                ParseErrorKind::UnsupportedPublicUseTarget,
                "step",
            ),
            (
                "#[mrml_abi::export(version = 1)] pub(crate) fn step() {}",
                ParseErrorKind::UnsupportedAttribute,
                "fn",
            ),
        ] {
            let error = Parser::new(source).parse_module::<1, 0>().unwrap_err();
            assert_eq!(error.kind, kind);
            assert_eq!(&source[error.span.start..error.span.end], token);
        }
    }

    #[test]
    fn value_names_reserve_keywords_and_accept_raw_identifiers() {
        for (source, keyword) in [
            ("fn match() {}", "match"),
            ("const abstract: i32 = 1;", "abstract"),
            ("static async: i32 = 1;", "async"),
            ("fn ignore(await: i32) {}", "await"),
        ] {
            let error = Parser::new(source).parse_module::<1, 1>().unwrap_err();
            assert_eq!(error.kind, ParseErrorKind::ExpectedIdentifier);
            assert_eq!(&source[error.span.start..error.span.end], keyword);
        }

        let source = "fn r#match(_: i32) {} const r#type: i32 = 42; fn union() {}";
        let module = Parser::new(source).parse_module::<3, 1>().unwrap();
        let [
            Some(Item::Function(raw)),
            Some(Item::Const(value)),
            Some(Item::Function(weak)),
        ] = module.items()
        else {
            panic!("expected the two functions and a constant");
        };
        assert_eq!(raw.name, "match");
        assert_eq!(raw.parameters()[0].unwrap().name, "_");
        assert_eq!(value.name, "type");
        assert_eq!(weak.name, "union");
    }

    #[test]
    fn parses_bounded_marker_trait_declarations() {
        let source = "pub trait Sendable {} trait Local { /* marker */ }";
        let module: TestModule<'_> = Parser::new(source).parse_module().unwrap();
        assert_eq!(module.item_count(), 2);
        let Some(Item::Trait(sendable)) = module.items()[0] else {
            panic!("expected public trait")
        };
        let Some(Item::Trait(local)) = module.items()[1] else {
            panic!("expected private trait")
        };
        assert!(sendable.public);
        assert_eq!(sendable.name, "Sendable");
        assert_eq!(&source[sendable.body.start..sendable.body.end], "{}");
        assert!(!local.public);
        assert_eq!(local.name, "Local");
    }

    #[test]
    fn parses_and_bounds_marker_supertraits() {
        let source = "trait Child: Parent + Visible {}";
        let module: TestModule<'_> = Parser::new(source).parse_module().unwrap();
        let Some(Item::Trait(child)) = module.items()[0] else {
            panic!("expected trait")
        };
        assert_eq!(child.supertrait_count(), 2);
        assert_eq!(child.supertraits()[0].unwrap().name, "Parent");
        assert_eq!(child.supertraits()[1].unwrap().name, "Visible");

        let overflow = Parser::new(concat!(
            "trait Child: T0 + T1 + T2 + T3 + T4 + T5 + T6 + T7 + T8 {}"
        ))
        .parse_module::<2, 1>()
        .unwrap_err();
        assert_eq!(overflow.kind, ParseErrorKind::TooManySupertraits);
    }

    #[test]
    fn parses_parameterized_supertrait_paths() {
        let source = "trait Child<T, U>: Parent<T> + Pair<T, U> {}";
        let module: TestModule<'_> = Parser::new(source).parse_module().unwrap();
        let Some(Item::Trait(child)) = module.items()[0] else {
            panic!("expected trait")
        };
        assert_eq!(child.supertraits()[0].unwrap().argument_count(), 1);
        assert_eq!(
            child.supertraits()[0].unwrap().arguments()[0].unwrap().text,
            "T"
        );
        assert_eq!(child.supertraits()[1].unwrap().argument_count(), 2);
        assert_eq!(
            child.supertraits()[1].unwrap().arguments()[1].unwrap().text,
            "U"
        );
    }

    #[test]
    fn desugars_associated_bindings_on_supertrait_paths() {
        let source = "trait Child: Parent<u8, Output = u16> {}";
        let module: TestModule<'_> = Parser::new(source).parse_module().unwrap();
        let Some(Item::Trait(child)) = module.items()[0] else {
            panic!("expected trait")
        };
        assert_eq!(child.supertraits()[0].unwrap().argument_count(), 1);
        assert_eq!(
            child.supertraits()[0].unwrap().arguments()[0].unwrap().text,
            "u8"
        );
        assert_eq!(child.where_predicate_count(), 1);
        assert!(matches!(
            child.where_predicates()[0],
            Some(TraitImplementationWherePredicate::ProjectionEquality {
                self_type: TypeRef { text: "Self", .. },
                associated_type: "Output",
                expected_type: TypeRef { text: "u16", .. },
                ..
            })
        ));
    }

    #[test]
    fn parses_trait_declaration_where_requirements() {
        let source = "trait Child<T> where T: Parent<T>, Self: Visible {}";
        let module: TestModule<'_> = Parser::new(source).parse_module().unwrap();
        let Some(Item::Trait(child)) = module.items()[0] else {
            panic!("expected trait")
        };
        assert_eq!(child.where_predicate_count(), 2);
        let first = child.where_predicates()[0].unwrap();
        assert_eq!(first.self_type().text, "T");
        assert_eq!(first.trait_name(), "Parent");
        assert_eq!(first.trait_arguments()[0].unwrap().text, "T");
        let second = child.where_predicates()[1].unwrap();
        assert_eq!(second.self_type().text, "Self");
        assert_eq!(second.trait_name(), "Visible");
    }

    #[test]
    fn desugars_associated_bindings_in_explicit_trait_where_clauses() {
        let source = "trait Child<T> where T: Parent<u8, Output = T> {}";
        let module: TestModule<'_> = Parser::new(source).parse_module().unwrap();
        let Some(Item::Trait(child)) = module.items()[0] else {
            panic!("expected trait")
        };
        assert_eq!(child.where_predicate_count(), 2);
        assert_eq!(
            child.where_predicates()[0].unwrap().trait_argument_count(),
            1
        );
        assert!(matches!(
            child.where_predicates()[1],
            Some(TraitImplementationWherePredicate::ProjectionEquality {
                associated_type: "Output",
                expected_type: TypeRef { text: "T", .. },
                ..
            })
        ));
    }

    #[test]
    fn desugars_trait_parameter_bounds_into_declaration_requirements() {
        let source = "trait Child<T: Parent<T> + Visible, U: Parent<u8>> {}";
        let module: TestModule<'_> = Parser::new(source).parse_module().unwrap();
        let Some(Item::Trait(child)) = module.items()[0] else {
            panic!("expected trait")
        };
        assert_eq!(child.generic_parameter_count(), 2);
        assert_eq!(child.where_predicate_count(), 3);
        assert_eq!(child.where_predicates()[0].unwrap().self_type().text, "T");
        assert_eq!(child.where_predicates()[0].unwrap().trait_name(), "Parent");
        assert_eq!(child.where_predicates()[1].unwrap().trait_name(), "Visible");
        assert_eq!(child.where_predicates()[2].unwrap().self_type().text, "U");
        assert_eq!(
            child.where_predicates()[2].unwrap().trait_arguments()[0]
                .unwrap()
                .text,
            "u8"
        );
    }

    #[test]
    fn desugars_associated_bindings_on_trait_parameter_bounds() {
        let source = "trait Child<T: Iterator<Item = T>> {}";
        let module: TestModule<'_> = Parser::new(source).parse_module().unwrap();
        let Some(Item::Trait(child)) = module.items()[0] else {
            panic!("expected trait")
        };
        assert_eq!(child.where_predicate_count(), 2);
        assert!(matches!(
            child.where_predicates()[0],
            Some(TraitImplementationWherePredicate::Implemented {
                trait_name: "Iterator",
                trait_argument_count: 0,
                ..
            })
        ));
        assert!(matches!(
            child.where_predicates()[1],
            Some(TraitImplementationWherePredicate::ProjectionEquality {
                trait_name: "Iterator",
                associated_type: "Item",
                expected_type: TypeRef { text: "T", .. },
                ..
            })
        ));

        let mixed: TestModule<'_> = Parser::new("trait Child<T: Parent<u8, Output = T>> {}")
            .parse_module()
            .unwrap();
        let Some(Item::Trait(child)) = mixed.items()[0] else {
            panic!("expected trait")
        };
        assert_eq!(
            child.where_predicates()[0].unwrap().trait_argument_count(),
            1
        );
        assert_eq!(
            child.where_predicates()[1].unwrap().trait_arguments()[0]
                .unwrap()
                .text,
            "u8"
        );
    }

    #[test]
    fn parses_bounded_trait_associated_types_and_exact_values() {
        let source = concat!(
            "trait Iterator { type Item; type Error; } ",
            "impl Iterator for u32 { type Item = u8; type Error = core::result::Result; }"
        );
        let module: TestModule<'_> = Parser::new(source).parse_module().unwrap();
        let Some(Item::Trait(declaration)) = module.items()[0] else {
            panic!("expected trait")
        };
        assert_eq!(declaration.associated_type_count(), 2);
        assert_eq!(declaration.associated_types()[0].unwrap().name, "Item");
        assert_eq!(declaration.associated_types()[0].unwrap().default, None);
        let Some(Item::TraitImplementation(implementation)) = module.items()[1] else {
            panic!("expected implementation")
        };
        assert_eq!(implementation.associated_type_count(), 2);
        assert_eq!(implementation.associated_types()[0].unwrap().name, "Item");
        assert_eq!(
            implementation.associated_types()[0].unwrap().value.text,
            "u8"
        );
    }

    #[test]
    fn parses_trait_associated_type_defaults() {
        let source = "trait Value<T> { type SelfValue = Self; type Input = T; type Byte = u8; }";
        let module: TestModule<'_> = Parser::new(source).parse_module().unwrap();
        let Some(Item::Trait(declaration)) = module.items()[0] else {
            panic!("expected trait")
        };
        assert_eq!(
            declaration.associated_types()[0]
                .unwrap()
                .default
                .unwrap()
                .text,
            "Self"
        );
        assert_eq!(
            declaration.associated_types()[1]
                .unwrap()
                .default
                .unwrap()
                .text,
            "T"
        );
        assert_eq!(
            declaration.associated_types()[2]
                .unwrap()
                .default
                .unwrap()
                .text,
            "u8"
        );
    }

    #[test]
    fn bounds_associated_types_and_rejects_unsupported_bounds() {
        let overflow = Parser::new(concat!(
            "trait Values { type T0; type T1; type T2; type T3; type T4; ",
            "type T5; type T6; type T7; type T8; }"
        ))
        .parse_module::<2, 1>()
        .unwrap_err();
        assert_eq!(overflow.kind, ParseErrorKind::TooManyAssociatedTypes);

        let bound = Parser::new("trait Values { type Item: Copy; }")
            .parse_module::<2, 1>()
            .unwrap_err();
        assert_eq!(bound.kind, ParseErrorKind::UnsupportedAssociatedTypeBound);
    }

    #[test]
    fn rejects_unsupported_trait_contents_and_attributes() {
        let body = Parser::new("trait Value { member_items!(); }")
            .parse_module::<2, 2>()
            .unwrap_err();
        assert_eq!(body.kind, ParseErrorKind::UnsupportedTraitBody);

        let attributed = Parser::new("#[unsafe(no_mangle)] trait Value {}")
            .parse_module::<2, 2>()
            .unwrap_err();
        assert_eq!(attributed.kind, ParseErrorKind::ExpectedItem);
    }

    #[test]
    fn parses_empty_exact_trait_implementations() {
        let source = "trait Visible {} impl Visible for core::primitive::u32 { /* empty */ }";
        let module: TestModule<'_> = Parser::new(source).parse_module().unwrap();
        let Some(Item::TraitImplementation(implementation)) = module.items()[1] else {
            panic!("expected trait implementation")
        };
        assert_eq!(implementation.trait_name, "Visible");
        assert_eq!(implementation.self_type.text, "core::primitive::u32");
        assert_eq!(
            &source[implementation.self_type.span.start..implementation.self_type.span.end],
            implementation.self_type.text
        );
    }

    #[test]
    fn parses_bounded_trait_parameters_and_concrete_arguments() {
        let source = concat!(
            "trait Convert<Input, Output> {} ",
            "impl Convert<u8, core::primitive::u16> for u32 {} ",
            "fn check() where u32: Convert<u8, u16> {}"
        );
        let module: TestModule<'_> = Parser::new(source).parse_module().unwrap();
        let Some(Item::Trait(declaration)) = module.items()[0] else {
            panic!("expected trait")
        };
        assert_eq!(
            declaration.generic_parameters(),
            &[Some("Input"), Some("Output")]
        );
        let Some(Item::TraitImplementation(implementation)) = module.items()[1] else {
            panic!("expected implementation")
        };
        assert_eq!(implementation.trait_argument_count(), 2);
        assert_eq!(
            implementation.trait_arguments()[1].unwrap().text,
            "core::primitive::u16"
        );
    }

    #[test]
    fn parses_trait_parameter_defaults() {
        let source = "trait Convert<Input = u8, Output = core::primitive::u16> {}";
        let module: TestModule<'_> = Parser::new(source).parse_module().unwrap();
        let Some(Item::Trait(declaration)) = module.items()[0] else {
            panic!("expected trait")
        };
        assert_eq!(
            declaration.generic_parameter_defaults()[0].unwrap().text,
            "u8"
        );
        assert_eq!(
            declaration.generic_parameter_defaults()[1].unwrap().text,
            "core::primitive::u16"
        );
    }

    #[test]
    fn parses_bounded_flat_generic_trait_implementations() {
        let source =
            "trait Identity<Input> { type Output; } impl<T> Identity<T> for T { type Output = T; }";
        let module: TestModule<'_> = Parser::new(source).parse_module().unwrap();
        let Some(Item::TraitImplementation(implementation)) = module.items()[1] else {
            panic!("expected implementation")
        };
        assert_eq!(implementation.generic_parameters(), &[Some("T")]);
        assert_eq!(implementation.trait_arguments()[0].unwrap().text, "T");
        assert_eq!(implementation.self_type.text, "T");
        assert_eq!(
            implementation.associated_types()[0].unwrap().value.text,
            "T"
        );
    }

    #[test]
    fn desugars_implementation_parameter_bounds_into_premises() {
        let source = concat!(
            "trait Parent<T> {} trait Visible {} trait Child<T> {} ",
            "impl<T: Parent<T> + Visible> Child<T> for T {}"
        );
        let module: TestModule<'_> = Parser::new(source).parse_module().unwrap();
        let Some(Item::TraitImplementation(implementation)) = module.items()[3] else {
            panic!("expected implementation")
        };
        assert_eq!(implementation.generic_parameters(), &[Some("T")]);
        assert_eq!(implementation.where_predicate_count(), 2);
        assert_eq!(
            implementation.where_predicates()[0].unwrap().trait_name(),
            "Parent"
        );
        assert_eq!(
            implementation.where_predicates()[1].unwrap().trait_name(),
            "Visible"
        );
    }

    #[test]
    fn desugars_associated_bindings_on_implementation_parameter_bounds() {
        let source = concat!(
            "trait Iterator { type Item; } trait Child<T> {} ",
            "impl<T: Iterator<Item = T>> Child<T> for T {}"
        );
        let module: TestModule<'_> = Parser::new(source).parse_module().unwrap();
        let Some(Item::TraitImplementation(implementation)) = module.items()[2] else {
            panic!("expected implementation")
        };
        assert_eq!(implementation.where_predicate_count(), 2);
        assert!(matches!(
            implementation.where_predicates()[1],
            Some(TraitImplementationWherePredicate::ProjectionEquality {
                associated_type: "Item",
                expected_type: TypeRef { text: "T", .. },
                ..
            })
        ));
    }

    #[test]
    fn decomposes_projection_valued_associated_types() {
        let source = concat!(
            "trait Parent<T> { type Output; } trait Child<T> { type Output; } ",
            "impl<T> Child<T> for T { type Output = <T as Parent<T>>::Output; }"
        );
        let module: TestModule<'_> = Parser::new(source).parse_module().unwrap();
        let Some(Item::TraitImplementation(implementation)) = module.items()[2] else {
            panic!("expected implementation")
        };
        let value = implementation.associated_types()[0].unwrap().value;
        let projection = value.parse_trait_projection().unwrap().unwrap();
        assert_eq!(projection.self_type.text, "T");
        assert_eq!(projection.trait_name, "Parent");
        assert_eq!(projection.trait_arguments()[0].unwrap().text, "T");
        assert_eq!(projection.associated_type, "Output");
        assert_eq!(
            &source[projection.self_type.span.start..projection.self_type.span.end],
            "T"
        );
    }

    #[test]
    fn parses_bounded_generic_implementation_premises() {
        let source = concat!(
            "trait Parent<T> {} trait Child<T> {} ",
            "impl<T> Child<T> for T where T: Parent<T>, T: Parent<u8>, ",
            "<T as Parent<T>>::Output = T, {}"
        );
        let module: TestModule<'_> = Parser::new(source).parse_module().unwrap();
        let Some(Item::TraitImplementation(implementation)) = module.items()[2] else {
            panic!("expected implementation")
        };
        assert_eq!(implementation.where_predicate_count(), 3);
        assert_eq!(
            implementation.where_predicates()[0]
                .unwrap()
                .self_type()
                .text,
            "T"
        );
        assert_eq!(
            implementation.where_predicates()[0]
                .unwrap()
                .trait_arguments()[0]
                .unwrap()
                .text,
            "T"
        );
        assert!(matches!(
            implementation.where_predicates()[2].unwrap(),
            TraitImplementationWherePredicate::ProjectionEquality {
                associated_type: "Output",
                expected_type: TypeRef { text: "T", .. },
                ..
            }
        ));
    }

    #[test]
    fn parses_concrete_exact_implementation_premises() {
        let source = concat!(
            "trait Parent<T> {} trait Child<T> {} ",
            "impl Child<u32> for u32 where u32: Parent<u32> {}"
        );
        let module: TestModule<'_> = Parser::new(source).parse_module().unwrap();
        let Some(Item::TraitImplementation(implementation)) = module.items()[2] else {
            panic!("expected implementation")
        };
        assert_eq!(implementation.generic_parameter_count(), 0);
        assert_eq!(implementation.where_predicate_count(), 1);
        assert_eq!(
            implementation.where_predicates()[0]
                .unwrap()
                .self_type()
                .text,
            "u32"
        );
    }

    #[test]
    fn rejects_unsupported_trait_implementation_forms() {
        let missing_for = Parser::new("impl Visible core::primitive::u32 {}")
            .parse_module::<3, 1>()
            .unwrap_err();
        assert_eq!(missing_for.kind, ParseErrorKind::ExpectedFor);

        let body = Parser::new("impl Visible for u32 { member_items!(); }")
            .parse_module::<3, 1>()
            .unwrap_err();
        assert_eq!(
            body.kind,
            ParseErrorKind::UnsupportedTraitImplementationBody
        );

        let public = Parser::new("pub impl Visible for u32 {}")
            .parse_module::<3, 1>()
            .unwrap_err();
        assert_eq!(public.kind, ParseErrorKind::ExpectedItem);
    }

    #[test]
    fn parses_bounded_concrete_function_where_predicates() {
        let source = "fn check() -> u32 where core::primitive::u32: Visible, u8: Small, { 1 }";
        let module: TestModule<'_> = Parser::new(source).parse_module().unwrap();
        let Some(Item::Function(function)) = module.items()[0] else {
            panic!("expected function")
        };
        assert_eq!(function.return_type.unwrap().text, "u32");
        assert_eq!(function.where_predicate_count(), 2);
        let first = function.where_predicates()[0].unwrap();
        assert!(matches!(
            first,
            FunctionWherePredicate::Implemented {
                self_type: TypeRef {
                    text: "core::primitive::u32",
                    ..
                },
                trait_name: "Visible",
                ..
            }
        ));
        assert!(matches!(
            function.where_predicates()[1].unwrap(),
            FunctionWherePredicate::Implemented {
                trait_name: "Small",
                ..
            }
        ));
    }

    #[test]
    fn parses_concrete_projection_equality_where_predicates() {
        let source =
            "fn check() where <core::primitive::u32 as Iterator>::Item = core::primitive::u8, { }";
        let module: TestModule<'_> = Parser::new(source).parse_module().unwrap();
        let Some(Item::Function(function)) = module.items()[0] else {
            panic!("expected function")
        };
        assert!(matches!(
            function.where_predicates()[0].unwrap(),
            FunctionWherePredicate::ProjectionEquality {
                self_type: TypeRef {
                    text: "core::primitive::u32",
                    ..
                },
                trait_name: "Iterator",
                associated_type: "Item",
                expected_type: TypeRef {
                    text: "core::primitive::u8",
                    ..
                },
                ..
            }
        ));
    }

    #[test]
    fn bounds_function_where_predicates_and_rejects_invalid_bound_lists() {
        let overflow = Parser::new(concat!(
            "fn check() where T0: Trait, T1: Trait, T2: Trait, T3: Trait, ",
            "T4: Trait, T5: Trait, T6: Trait, T7: Trait, T8: Trait {}"
        ))
        .parse_module::<2, 1>()
        .unwrap_err();
        assert_eq!(overflow.kind, ParseErrorKind::TooManyWherePredicates);

        let invalid = Parser::new("fn check() where u32: First + + Second {}")
            .parse_module::<2, 1>()
            .unwrap_err();
        assert_eq!(invalid.kind, ParseErrorKind::ExpectedIdentifier);
    }

    #[test]
    fn parses_unsafe_function_qualifiers() {
        let source = "unsafe fn rust(input: *const u8) -> u8 { *input } #[unsafe(no_mangle)] pub unsafe extern \"C\" fn exported(input: *mut u16) { *input = 42; } const unsafe fn constant() -> u8 { 1 }";
        let module: TestModule<'_> = Parser::new(source).parse_module().unwrap();
        let Some(Item::Function(rust)) = module.items()[0] else {
            panic!("expected function")
        };
        let Some(Item::Function(exported)) = module.items()[1] else {
            panic!("expected function")
        };
        let Some(Item::Function(constant)) = module.items()[2] else {
            panic!("expected function")
        };
        assert!(rust.unsafe_function);
        assert_eq!(rust.abi, FunctionAbi::Rust);
        assert!(exported.public);
        assert!(exported.unsafe_function);
        assert_eq!(exported.abi, FunctionAbi::C);
        assert!(exported.no_mangle);
        assert!(constant.constant);
        assert!(constant.unsafe_function);
    }

    #[test]
    fn parses_explicit_unmangled_c_exports() {
        let source = "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> u64 { 42 }";
        let module: TestModule<'_> = Parser::new(source).parse_module().unwrap();
        let Some(Item::Function(function)) = module.items()[0] else {
            panic!("expected function")
        };
        assert!(function.public);
        assert_eq!(function.abi, FunctionAbi::C);
        assert!(function.no_mangle);
        assert_eq!(function.name, "answer");
    }

    #[test]
    fn parses_versioned_mrml_abi_export_facade() {
        let source =
            "#[mrml_abi::export(version = 1)] pub fn answer(input: &[u8]) -> u64 { 42 }";
        let module: TestModule<'_> = Parser::new(source).parse_module().unwrap();
        let Some(Item::Function(function)) = module.items()[0] else {
            panic!("expected function")
        };
        assert!(function.public);
        assert_eq!(function.abi, FunctionAbi::MrmlV1);
        assert!(function.no_mangle);
        assert_eq!(function.name, "answer");
        assert_eq!(function.parameters()[0].unwrap().ty.text, "&[u8]");

        for source in [
            "#[mrml_abi::export(version = 2)] pub fn answer() {}",
            "#[mrml_abi::export(version = 1)] #[mrml_abi::export(version = 1)] pub fn answer() {}",
            "#[mrml_abi::export(version = 1)] fn answer() {}",
            "#[mrml_abi::export(version = 1)] pub const fn answer() {}",
            "#[mrml_abi::export(version = 1)] pub extern \"C\" fn answer() {}",
            "#[mrml_abi::unknown(version = 1)] pub fn answer() {}",
            "#[mrml_abi::export(revision = 1)] pub fn answer() {}",
        ] {
            let error = Parser::new(source).parse_module::<2, 2>().unwrap_err();
            assert!(matches!(
                error.kind,
                ParseErrorKind::UnsupportedAbi | ParseErrorKind::UnsupportedAttribute
            ));
        }
    }

    #[test]
    fn parses_bounded_naked_function_attributes() {
        let source = concat!(
            "#[unsafe(no_mangle)] #[unsafe(naked)] ",
            "pub unsafe extern \"C\" fn entry() { naked_asm!(\"ret\"); }"
        );
        let module: TestModule<'_> = Parser::new(source).parse_module().unwrap();
        let Some(Item::Function(function)) = module.items()[0] else {
            panic!("expected function")
        };
        assert!(function.no_mangle);
        assert!(function.naked);
        assert!(function.unsafe_function);
        assert_eq!(function.abi, FunctionAbi::C);

        let duplicate =
            Parser::new("#[unsafe(naked)] #[unsafe(naked)] unsafe extern \"C\" fn entry() {}")
                .parse_module::<1, 1>()
                .unwrap_err();
        assert_eq!(duplicate.kind, ParseErrorKind::UnsupportedAttribute);
    }

    #[test]
    fn parses_const_rust_and_c_abi_functions() {
        let source = "const fn identity(value: usize) -> usize { return value; } #[unsafe(no_mangle)] pub const extern \"C\" fn exported(value: u8) -> u8 { value + 1 }";
        let module: TestModule<'_> = Parser::new(source).parse_module().unwrap();
        let Some(Item::Function(identity)) = module.items()[0] else {
            panic!("expected function")
        };
        assert!(identity.constant);
        assert_eq!(identity.abi, FunctionAbi::Rust);
        let Some(Item::Function(exported)) = module.items()[1] else {
            panic!("expected function")
        };
        assert!(exported.constant);
        assert_eq!(exported.abi, FunctionAbi::C);
        assert!(exported.no_mangle);
    }

    #[test]
    fn parses_empty_derive_on_structs_and_enums() {
        for source in [
            "#[derive()] struct Marker;",
            "#[derive(/* empty */)] enum Level { Low, High }",
            "#[cfg_attr(all(), derive())] enum Level { Low, High }",
            "#[cfg_attr(any(), derive(Clone))] #[derive()] struct Marker;",
        ] {
            let module = Parser::new(source).parse_module::<1, 0>().unwrap();
            assert_eq!(module.item_count(), 1, "{source}");
        }
    }

    #[test]
    fn disabled_items_do_not_apply_derive_attributes() {
        for source in [
            "#[cfg(any())] #[derive(missing::Unknown)] enum Marker { Value }",
            "#[derive(missing::Unknown)] #[cfg(any())] enum Marker { Value }",
            "#[cfg_attr(all(), derive(missing::Unknown), cfg(any()))] struct Marker;",
            "#[derive(Clone(Debug))] #[cfg(any())] struct Marker;",
            "#[derive = \"Clone\"] #[cfg(any())] struct Marker;",
            "#[cfg(any())] #[derive(Clone)] fn marker() {}",
        ] {
            let module = Parser::new(source).parse_module::<1, 0>().unwrap();
            assert_eq!(module.item_count(), 0, "{source}");
        }
    }

    #[test]
    fn active_derives_diagnose_unsupported_expansion_or_invalid_use() {
        for (source, kind) in [
            (
                "#[derive(Clone, Debug)] enum Level { Low }",
                ParseErrorKind::UnsupportedDeriveExpansion,
            ),
            (
                "#[derive()] #[derive(Clone)] struct Marker;",
                ParseErrorKind::DeriveCloneRequiresFieldlessEnum,
            ),
            (
                "#[cfg_attr(all(), derive(Clone))] struct Marker;",
                ParseErrorKind::DeriveCloneRequiresFieldlessEnum,
            ),
            (
                "#[derive(Clone)] #[repr(u8)] enum Marker { Item(u8) }",
                ParseErrorKind::DeriveCloneRequiresFieldlessEnum,
            ),
            (
                "#[derive()] fn marker() {}",
                ParseErrorKind::DeriveRequiresDataDeclaration,
            ),
            (
                "#[derive] struct Marker;",
                ParseErrorKind::InvalidDeriveAttribute,
            ),
            (
                "#[derive {}] struct Marker;",
                ParseErrorKind::InvalidDeriveAttribute,
            ),
            (
                "#[derive []] struct Marker;",
                ParseErrorKind::InvalidDeriveAttribute,
            ),
        ] {
            let error = Parser::new(source).parse_module::<1, 0>().unwrap_err();
            assert_eq!(error.kind, kind, "{source}");
            assert_eq!(&source[error.span.start..error.span.end], "derive");
        }
    }

    #[test]
    fn builtin_clone_derive_tracks_configuration_and_rejects_duplicates() {
        let source = "#[cfg_attr(all(), derive(Clone,))] #[cfg_attr(any(), derive(Clone))] enum Signal { Up }";
        let module = Parser::new(source).parse_module::<1, 0>().unwrap();
        let Some(Item::Enum(declaration)) = module.items()[0] else {
            panic!("expected enum");
        };
        assert!(declaration.derived_clone);

        for source in [
            "#[derive(Clone, Clone)] enum Signal { Up }",
            "#[derive(Clone)] #[cfg_attr(all(), derive(Clone))] enum Signal { Up }",
            "#[derive(Clone)] enum Signal { Up } impl Clone for Signal { fn clone(&self) -> Self { Self::Up } }",
            "#[derive(Clone)] enum Signal { Up } type Alias = Signal; impl ::core::clone::Clone for Alias { fn clone(&self) -> Self { Self::Up } }",
        ] {
            let error = Parser::new(source).parse_module::<3, 0>().unwrap_err();
            assert_eq!(error.kind, ParseErrorKind::DuplicateCloneImplementation, "{source}");
        }

        let source = "trait Clone {} #[derive(Clone)] enum Signal { Up } impl Clone for Signal {}";
        Parser::new(source).parse_module::<3, 0>().unwrap();
    }

    #[test]
    fn rejects_unknown_attributes_and_abis() {
        let attribute = Parser::new("#[unsafe(unrecognized)] fn answer() {}")
            .parse_module::<2, 2>()
            .unwrap_err();
        assert_eq!(attribute.kind, ParseErrorKind::UnsupportedAttribute);

        const MISSING: &str = "#[unsafe(export_name)] fn answer() {}";
        let missing = Parser::new(MISSING).parse_module::<2, 2>().unwrap_err();
        assert_eq!(missing.kind, ParseErrorKind::InvalidExportName);
        assert_eq!(&MISSING[missing.span.start..missing.span.end], ")");

        const NON_STRING: &str = "#[unsafe(export_name = 17)] fn answer() {}";
        let non_string = Parser::new(NON_STRING).parse_module::<2, 2>().unwrap_err();
        assert_eq!(non_string.kind, ParseErrorKind::InvalidExportName);
        assert_eq!(&NON_STRING[non_string.span.start..non_string.span.end], "17");
        let abi = Parser::new("extern \"system\" fn answer() {}")
            .parse_module::<2, 2>()
            .unwrap_err();
        assert_eq!(abi.kind, ParseErrorKind::UnsupportedAbi);
    }

    #[test]
    fn accepts_trailing_parameter_comma_and_nested_delimiters() {
        let module: TestModule<'_> =
            Parser::new("fn f(value: Option<(u8, u8)>,) { call([value]); }")
                .parse_module()
                .unwrap();
        let Some(Item::Function(function)) = module.items()[0] else {
            panic!("expected function")
        };
        assert_eq!(
            function.parameters()[0].unwrap().ty.text,
            "Option<(u8, u8)>"
        );
    }

    #[test]
    fn parses_and_evaluates_typed_constants() {
        let source = "pub const BUFFER_BYTES: usize = (4 * 1024) + 16; fn ready() {}";
        let module: TestModule<'_> = Parser::new(source).parse_module().unwrap();
        assert_eq!(module.item_count(), 2);
        let Some(Item::Const(constant)) = module.items()[0] else {
            panic!("expected constant")
        };
        assert!(constant.public);
        assert_eq!(constant.name, "BUFFER_BYTES");
        assert_eq!(constant.ty.text, "usize");
        assert_eq!(constant.initializer, "(4 * 1024) + 16");
        assert_eq!(
            &source[constant.initializer_span.start..constant.initializer_span.end],
            constant.initializer
        );
        let expression = constant.parse_initializer::<16>().unwrap();
        assert_eq!(expression.evaluate(&crate::NoConstants), Ok(4112));
    }

    #[test]
    fn parses_immutable_static_initializers() {
        let source = "static SHIFTED: usize = 10_usize << 4_usize;";
        let module: TestModule<'_> = Parser::new(source).parse_module().unwrap();
        let Some(Item::Static(value)) = module.items()[0] else {
            panic!("expected static")
        };
        assert!(!value.public);
        assert_eq!(value.name, "SHIFTED");
        assert_eq!(value.ty.text, "usize");
        assert_eq!(
            value
                .parse_initializer::<8>()
                .unwrap()
                .evaluate(&crate::NoConstants),
            Ok(160)
        );
    }

    #[test]
    fn parses_typed_local_bindings_and_tail_expression() {
        let module: TestModule<'_> =
            Parser::new("fn arithmetic() -> usize { let x: usize = 15; let y: usize = 4; x / y }")
                .parse_module()
                .unwrap();
        let Some(Item::Function(function)) = module.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<2>().unwrap();
        assert_eq!(body.local_count(), 2);
        let locals = body.locals();
        assert_eq!(locals[0].unwrap().name, "x");
        assert_eq!(locals[0].unwrap().ty.unwrap().text, "usize");
        assert_eq!(locals[0].unwrap().initializer, "15");
        assert_eq!(locals[1].unwrap().name, "y");
        assert_eq!(body.tail_expression, "x / y");
    }

    #[derive(Debug)]
    enum BindingPattern<'source, const MAX_FIELDS: usize> {
        Named {
            name: Token<'source>,
            mutable: bool,
        },
        Struct {
            constructor: Token<'source>,
            fields: [Option<Token<'source>>; MAX_FIELDS],
            span: Span,
        },
    }

    // Exercise the proposed syntax representation without adding a consumer to FunctionBody.
    fn binding_pattern_fixture<'source, const MAX_FIELDS: usize>(
        parser: &mut BodyParser<'source>,
    ) -> Result<BindingPattern<'source, MAX_FIELDS>, ParseError> {
        let mut probe = parser.clone();
        if let Some(constructor) = probe
            .take()?
            .and_then(Token::value_identifier)
            .filter(|name| name.text != "_")
            && probe.peek()?.is_some_and(|token| token.kind == TokenKind::OpenBrace)
        {
            *parser = probe;
            parser.take()?;
            let mut fields = [None; MAX_FIELDS];
            let mut count = 0;
            loop {
                if let Some(close) = parser.peek()?.filter(|token| token.kind == TokenKind::CloseBrace) {
                    parser.take()?;
                    return Ok(BindingPattern::Struct {
                        constructor,
                        fields,
                        span: Span { start: constructor.span.start, end: close.span.end },
                    });
                }
                let field = parser.take()?;
                let name = field
                    .and_then(Token::value_identifier)
                    .filter(|name| name.text != "_")
                    .ok_or_else(|| parser.error(ParseErrorKind::ExpectedIdentifier, field))?;
                let slot = fields
                    .get_mut(count)
                    .ok_or_else(|| parser.error(ParseErrorKind::TooManyStructFields, field))?;
                *slot = Some(name);
                count += 1;
                if !parser.peek()?.is_some_and(|token| token.kind == TokenKind::CloseBrace) {
                    let separator = parser.take()?;
                    if !separator.is_some_and(|token| token.kind == TokenKind::Comma) {
                        return Err(parser.error(ParseErrorKind::ExpectedStructFieldSeparator, separator));
                    }
                }
            }
        }
        let (name, mutable) = parser.local_binding_pattern()?;
        Ok(BindingPattern::Named { name, mutable })
    }

    #[test]
    fn binding_pattern_fixture_keeps_names_fields_and_initializer_separate() {
        for (named, record, offset) in [
            (
                "// caf\u{e9} \u{1f980}\nlet mut r#type = (1 + 2);",
                "// caf\u{e9} \u{1f980}\nlet Pair { left, r#type, } = value;",
                0,
            ),
            (
                "// caf\u{e9} \u{1f980}\r\nlet mut r#type = (1 + 2);",
                "// caf\u{e9} \u{1f980}\r\nlet Pair { left, r#type, } = value;",
                1,
            ),
        ] {
            let mut parser = BodyParser::new(named);
            assert_eq!(parser.take().unwrap().unwrap().text, "let");
            let BindingPattern::Named { name, mutable } =
                binding_pattern_fixture::<2>(&mut parser).unwrap()
            else {
                panic!("expected a single named binding");
            };
            assert!(mutable);
            assert_eq!(name.text, "type");
            assert_eq!(name.span, Span { start: 22 + offset, end: 28 + offset });
            assert_eq!(&named[name.span.start..name.span.end], "r#type");
            assert_eq!(parser.take().unwrap().unwrap().text, "=");
            assert_eq!(parser.peek().unwrap().unwrap().kind, TokenKind::OpenParen);

            let mut parser = BodyParser::new(record);
            assert_eq!(parser.take().unwrap().unwrap().text, "let");
            let BindingPattern::Struct { constructor, fields, span } =
                binding_pattern_fixture::<2>(&mut parser).unwrap()
            else {
                panic!("expected a struct binding");
            };
            assert_eq!(constructor.text, "Pair");
            assert_eq!(span, Span { start: 18 + offset, end: 40 + offset });
            assert_eq!(&record[span.start..span.end], "Pair { left, r#type, }");
            let [Some(left), Some(right)] = fields else { panic!("expected two fields") };
            assert_eq!(left.span, Span { start: 25 + offset, end: 29 + offset });
            assert_eq!(&record[left.span.start..left.span.end], "left");
            assert_eq!(right.text, "type");
            assert_eq!(&record[right.span.start..right.span.end], "r#type");
            assert_eq!(parser.take().unwrap().unwrap().text, "=");
            assert_eq!(parser.peek().unwrap().unwrap().text, "value");
        }

        for (source, kind, token) in [
            ("let Pair { left right } = value;", ParseErrorKind::ExpectedStructFieldSeparator, "right"),
            ("let Pair { left, right, extra } = value;", ParseErrorKind::TooManyStructFields, "extra"),
            ("let = value;", ParseErrorKind::ExpectedIdentifier, "="),
        ] {
            let mut parser = BodyParser::new(source);
            parser.take().unwrap();
            let error = binding_pattern_fixture::<2>(&mut parser).unwrap_err();
            assert_eq!(error.kind, kind);
            assert_eq!(&source[error.span.start..error.span.end], token);
        }
    }

    #[test]
    fn in_place_body_parse_preserves_tail_and_span() {
        extern crate std;

        const SOURCE: &str = "value + 1";
        static BODY: std::sync::Mutex<FunctionBody<'static, 2>> =
            std::sync::Mutex::new(FunctionBody::empty());

        let mut body = BODY.lock().unwrap();
        BodyParser::new(SOURCE)
            .parse_into::<2, MAX_BODY_TAIL_EXPRESSION_NODES>(&mut *body)
            .unwrap();

        assert_eq!(body.statement_count(), 0);
        assert_eq!(body.while_loop_count(), 0);
        assert_eq!(body.tail_expression, SOURCE);
        assert_eq!(body.tail_span, Span { start: 0, end: 9 });
    }

    #[test]
    fn local_binding_reports_absent_initializer_at_the_original_span() {
        for (source, start, end) in [
            ("// caf\u{e9} \u{1f980}\nlet value = ;", 26, 27),
            ("// caf\u{e9} \u{1f980}\r\nlet value: u8 = ;", 31, 32),
            ("let value =", 11, 11),
        ] {
            let error = BodyParser::new(source).local_record().unwrap_err();
            assert_eq!(error.kind, ParseErrorKind::ExpectedLocalInitializer);
            assert_eq!(error.span, Span { start, end });
            let diagnostic = crate::CompileError {
                kind: crate::CompileErrorKind::Parse(error.kind),
                span: Some(error.span),
            };
            assert_eq!(diagnostic.message(), "expected an initializer after `=` in the local binding");
        }

        let missing_semicolon = BodyParser::new("let value = 1").local_record().unwrap_err();
        assert_eq!(missing_semicolon.kind, ParseErrorKind::ExpectedSemicolon);
        let uninitialized = BodyParser::new("let value: u8;").local_record().unwrap().unwrap();
        assert!(!uninitialized.initialized);
        let initialized = BodyParser::new("let value = (1 + 2);").local_record().unwrap().unwrap();
        assert_eq!(initialized.initializer, "(1 + 2)");
    }

    #[test]
    fn parses_explicitly_uninitialized_scalar_local() {
        let module: TestModule<'_> = Parser::new("fn probe() -> u64 { let value: u64; value }")
            .parse_module()
            .unwrap();
        let Some(Item::Function(function)) = module.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<1>().unwrap();
        let local = body.locals()[0].unwrap();
        assert_eq!(local.name, "value");
        assert_eq!(local.ty.unwrap().text, "u64");
        assert!(!local.initialized);
        assert!(local.initializer.is_empty());
    }

    #[test]
    fn bounds_and_validates_typed_local_bindings() {
        let module: TestModule<'_> =
            Parser::new("fn bounded() { let x: usize = 1; let y: usize = 2; x }")
                .parse_module()
                .unwrap();
        let Some(Item::Function(function)) = module.items()[0] else {
            panic!("expected function")
        };
        assert_eq!(
            function.parse_body::<1>().unwrap_err().kind,
            ParseErrorKind::TooManyLocals
        );

        let implicit_unit: TestModule<'_> = Parser::new("fn empty() { let x: usize = 1; }")
            .parse_module()
            .unwrap();
        let Some(Item::Function(function)) = implicit_unit.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<1>().unwrap();
        assert!(body.implicit_unit);
        assert_eq!(body.tail_expression, "()");
        assert_eq!(body.tail_span.start, body.tail_span.end);

        let empty: TestModule<'_> = Parser::new("fn empty() {}").parse_module().unwrap();
        let Some(Item::Function(function)) = empty.items()[0] else {
            panic!("expected function")
        };
        assert!(function.parse_body::<1>().unwrap().implicit_unit);
    }

    #[test]
    fn parses_mutable_locals_and_assignment_statements() {
        let module: TestModule<'_> = Parser::new(
            "fn swaps() -> isize { let mut a: isize = 1; let mut b: isize = 2; a ^= b; b ^= a; a = a ^ b; a | b }",
        )
        .parse_module()
        .unwrap();
        let Some(Item::Function(function)) = module.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<4>().unwrap();
        assert!(body.locals()[0].unwrap().mutable);
        assert_eq!(body.assignment_count(), 3);
        assert_eq!(
            body.assignments()[0].unwrap().operator,
            AssignmentOperator::BitXor
        );
        assert_eq!(
            body.assignments()[2].unwrap().operator,
            AssignmentOperator::Assign
        );
        assert_eq!(body.assignments()[2].unwrap().value, "a ^ b");
        assert_eq!(body.tail_expression, "a | b");
    }

    #[test]
    fn parses_bounded_conditional_assignments_in_body_order() {
        let module = Parser::new(
            "fn choose(value: u8, select: bool) -> u8 { let mut result = value; if select { let mut selected: u8 = result; selected += 1; selected + 10; return selected; } else if value == 1 { result -= 1; result + value; result += 2; return result; } else if value == 2 { result = 42; } else { result *= 2; result == value; result += 1; return result; } if result == 0 { result = 42; } result }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = module.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<2>().unwrap();
        assert_eq!(body.conditional_assignment_count(), 2);
        let first = body.conditional_assignments()[0].unwrap();
        assert_eq!(first.branch_count(), 3);
        let first_branch = first.branches()[0].unwrap();
        assert_eq!(first_branch.condition, "select");
        assert_eq!(first_branch.action_count(), 4);
        let Some(ConditionalAssignmentAction::Local(first_local)) = first_branch.actions()[0]
        else {
            panic!("expected local")
        };
        assert_eq!(first_local.name, "selected");
        assert!(first_local.mutable);
        let Some(ConditionalAssignmentAction::Assignment(first_assignment)) =
            first_branch.actions()[1]
        else {
            panic!("expected assignment")
        };
        assert_eq!(first_assignment.operator, AssignmentOperator::Add);
        let Some(ConditionalAssignmentAction::Expression(expression)) = first_branch.actions()[2]
        else {
            panic!("expected expression")
        };
        assert_eq!(expression.expression, "selected + 10");
        let Some(ConditionalAssignmentAction::Return(return_statement)) = first_branch.actions()[3]
        else {
            panic!("expected return")
        };
        assert_eq!(return_statement.value, "selected");
        assert_eq!(first.branches()[1].unwrap().condition, "value == 1");
        let Some(ConditionalAssignmentAction::Assignment(assignment)) =
            first.branches()[1].unwrap().actions()[0]
        else {
            panic!("expected assignment")
        };
        assert_eq!(assignment.operator, AssignmentOperator::Subtract);
        assert_eq!(first.branches()[2].unwrap().condition, "value == 2");
        assert_eq!(first.else_action_count(), 4);
        let Some(ConditionalAssignmentAction::Assignment(assignment)) = first.else_actions()[0]
        else {
            panic!("expected assignment")
        };
        assert_eq!(assignment.operator, AssignmentOperator::Multiply);
        assert_eq!(
            body.conditional_assignments()[1]
                .unwrap()
                .else_action_count(),
            0
        );
        assert_eq!(body.statements()[0], Some(BodyStatement::Local(0)));
        assert_eq!(
            body.statements()[1],
            Some(BodyStatement::ConditionalAssignment(0))
        );

        let crowded = Parser::new(
            "fn crowded(value: u8) -> u8 { let mut result = value; if true { result = 0; } if true { result = 1; } if true { result = 2; } if true { result = 3; } if true { result = 4; } if true { result = 5; } if true { result = 6; } if true { result = 7; } if true { result = 8; } result }",
        )
        .parse_module::<2, 1>()
        .unwrap();
        let Some(Item::Function(function)) = crowded.items()[0] else {
            panic!("expected function")
        };
        assert_eq!(
            function.parse_body::<1>().unwrap_err().kind,
            ParseErrorKind::TooManyConditionalAssignments
        );

        let too_many_branches = Parser::new(
            "fn crowded(value: u8) -> u8 { let mut result = value; if value == 0 { result = 0; } else if value == 1 { result = 1; } else if value == 2 { result = 2; } else if value == 3 { result = 3; } else if value == 4 { result = 4; } else { result = 5; } result }",
        )
        .parse_module::<2, 1>()
        .unwrap();
        let Some(Item::Function(function)) = too_many_branches.items()[0] else {
            panic!("expected function")
        };
        assert_eq!(
            function.parse_body::<1>().unwrap_err().kind,
            ParseErrorKind::TooManyConditionalAssignmentBranches
        );

        let too_many_in_branch = Parser::new(
            "fn crowded(value: u8) -> u8 { let mut result = value; if true { result = 0; result = 1; result = 2; result = 3; result = 4; } result }",
        )
        .parse_module::<2, 1>()
        .unwrap();
        let Some(Item::Function(function)) = too_many_in_branch.items()[0] else {
            panic!("expected function")
        };
        assert_eq!(
            function.parse_body::<1>().unwrap_err().kind,
            ParseErrorKind::TooManyConditionalBranchActions
        );
    }

    #[test]
    fn parses_indexed_assignment_targets() {
        let source = "fn mutate(index: usize) -> usize { let mut values = [1usize, 2]; values[  index + 1  ] += 3; values[0] }";
        let module = Parser::new(source).parse_module::<2, 2>().unwrap();
        let Some(Item::Function(function)) = module.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<2>().unwrap();
        let assignment = body.assignments()[0].unwrap();
        assert_eq!(assignment.binding_name(), "values");
        assert_eq!(assignment.index(), Some("index + 1"));
        let index_start = function.body_expression.find("index + 1  ]").unwrap();
        assert_eq!(
            assignment.index_span(),
            Some(Span {
                start: index_start,
                end: index_start + "index + 1".len(),
            })
        );
        assert_eq!(assignment.name, "values");
        assert_eq!(
            assignment.projection,
            Some(AssignmentProjection::Index {
                expression: "index + 1",
                span: assignment.index_span().unwrap(),
            })
        );
        assert_eq!(assignment.operator, AssignmentOperator::Add);
        assert_eq!(assignment.value, "3");
    }

    #[test]
    fn parses_tuple_field_assignment_targets() {
        let module = Parser::new(
            "fn mutate(value: u16) -> u16 { let mut pair = (value, false); pair.0 += 3; pair.0 }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = module.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<2>().unwrap();
        let assignment = body.assignments()[0].unwrap();
        assert_eq!(assignment.binding_name(), "pair");
        assert_eq!(assignment.tuple_field(), Some(0));
        assert!(matches!(
            assignment.projection,
            Some(AssignmentProjection::TupleField { field: 0, .. })
        ));
        assert_eq!(assignment.operator, AssignmentOperator::Add);
        assert_eq!(assignment.value, "3");
    }

    #[test]
    fn parses_dereference_assignment_targets() {
        let module = Parser::new(
            "fn mutate(value: &mut u64) -> u64 { *value += 2; *value = *value + 1; *value }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = module.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<2>().unwrap();
        let compound = body.assignments()[0].unwrap();
        assert!(compound.dereferences());
        assert_eq!(compound.binding_name(), "value");
        assert_eq!(compound.operator, AssignmentOperator::Add);
        assert_eq!(compound.value, "2");
        let plain = body.assignments()[1].unwrap();
        assert!(plain.dereferences());
        assert_eq!(plain.binding_name(), "value");
        assert_eq!(plain.operator, AssignmentOperator::Assign);
        assert_eq!(plain.value, "*value + 1");
    }

    #[test]
    fn rejects_ambiguous_assignment_projections() {
        for source in [
            "fn bad() { let mut pair = (1u8, 2u8); pair.left = 3; }",
            "fn bad() { let mut pair = (1u8, 2u8); pair.00 = 3; }",
            "fn bad() { let mut pair = (1u8, 2u8); pair.0x0 = 3; }",
            "fn bad() { let mut pair = (1u8, 2u8); pair.0usize = 3; }",
        ] {
            let module = Parser::new(source).parse_module::<2, 1>().unwrap();
            let Some(Item::Function(function)) = module.items()[0] else {
                panic!("expected function")
            };
            assert_eq!(
                function.parse_body::<2>().unwrap_err().kind,
                ParseErrorKind::ExpectedAssignmentTarget
            );
        }
    }

    #[test]
    fn parses_inferred_local_bindings() {
        let module = Parser::new("fn value() -> i32 { let mut x = 0; x += 1; x }")
            .parse_module::<2, 1>()
            .unwrap();
        let Some(Item::Function(function)) = module.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<2>().unwrap();
        let local = body.locals()[0].unwrap();
        assert!(local.ty.is_none());
        assert!(local.mutable);
        assert_eq!(local.initializer, "0");
    }

    #[test]
    fn separates_conditional_returns_from_tail_if_expressions() {
        let module = Parser::new(
            "fn choose(value: u64, guard: bool) -> u64 { if guard { return value; } value + 1 }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = module.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<2>().unwrap();
        assert_eq!(body.conditional_return_count(), 1);
        let conditional = body.conditional_returns()[0].unwrap();
        assert_eq!(conditional.condition, "guard");
        assert_eq!(conditional.value, "value");
        assert_eq!(body.tail_expression, "value + 1");

        let tail_if = Parser::new(
            "fn choose(value: u64, guard: bool) -> u64 { if guard { value } else { value + 1 } }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = tail_if.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<2>().unwrap();
        assert_eq!(body.conditional_return_count(), 0);
        assert!(body.tail_expression.starts_with("if guard"));

        let guarded_local = Parser::new(
            "fn guarded(value: u64, stop: bool) -> u64 { if stop { return 7; } let adjusted: u64 = value + 1; adjusted * 2 }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = guarded_local.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<2>().unwrap();
        assert_eq!(
            body.statements()[0],
            Some(BodyStatement::ConditionalReturn(0))
        );
        assert_eq!(body.statements()[1], Some(BodyStatement::Local(0)));
        assert_eq!(body.locals()[0].unwrap().initializer, "value + 1");
        assert_eq!(body.tail_expression, "adjusted * 2");

        let guarded_assignment = Parser::new(
            "fn guarded(value: u64, stop: bool) -> u64 { let mut adjusted: u64 = value; if stop { return 7; } adjusted += 1; adjusted * 2 }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = guarded_assignment.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<2>().unwrap();
        assert_eq!(body.statements()[0], Some(BodyStatement::Local(0)));
        assert_eq!(
            body.statements()[1],
            Some(BodyStatement::ConditionalReturn(0))
        );
        assert_eq!(body.statements()[2], Some(BodyStatement::Assignment(0)));
        assert_eq!(
            body.assignments()[0].unwrap().operator,
            AssignmentOperator::Add
        );

        let guarded_loop = Parser::new(
            "fn fibonacci(n: u32) -> u32 { if n == 0 { return 0; } let mut previous: u32 = 0; let mut current: u32 = 1; let mut index: u32 = 1; while index < n { current += previous; previous = current - previous; index += 1; } current }",
        )
        .parse_module::<2, 4>()
        .unwrap();
        let Some(Item::Function(function)) = guarded_loop.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<4>().unwrap();
        assert_eq!(
            body.statements()[0],
            Some(BodyStatement::ConditionalReturn(0))
        );
        assert_eq!(body.statements()[1], Some(BodyStatement::Local(0)));
        assert_eq!(body.statements()[2], Some(BodyStatement::Local(1)));
        assert_eq!(body.statements()[3], Some(BodyStatement::Local(2)));
        assert_eq!(body.statements()[4], Some(BodyStatement::Loop(0)));
        assert_eq!(body.while_loops()[0].unwrap().operation_count(), 3);

        let alternating_guards = Parser::new(
            "fn classify(value: u32, first: bool, second: bool) -> u32 { let mut result: u32 = value; if first { return 1; } result += 1; if second { return 2; } result *= 2; result }",
        )
        .parse_module::<2, 4>()
        .unwrap();
        let Some(Item::Function(function)) = alternating_guards.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<4>().unwrap();
        assert_eq!(body.statements()[0], Some(BodyStatement::Local(0)));
        assert_eq!(
            body.statements()[1],
            Some(BodyStatement::ConditionalReturn(0))
        );
        assert_eq!(body.statements()[2], Some(BodyStatement::Assignment(0)));
        assert_eq!(
            body.statements()[3],
            Some(BodyStatement::ConditionalReturn(1))
        );
        assert_eq!(body.statements()[4], Some(BodyStatement::Assignment(1)));
    }

    #[test]
    fn parses_bounded_scalar_while_loops() {
        let module = Parser::new(
            "fn count(limit: u64) -> u64 { let mut i: u64 = 0; let mut total: u64 = 0; while i < limit { let current: u64 = i + 1; current + 10; total += current; i = current; if i == 10 { let marker: u64 = i; marker + 1; total += marker; break; } } total }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = module.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<2>().unwrap();
        assert_eq!(body.statement_count(), 3);
        assert!(core::mem::size_of::<BodyStatement>() <= 2 * core::mem::size_of::<usize>());
        assert_eq!(body.statements()[0], Some(BodyStatement::Local(0)));
        assert_eq!(body.statements()[1], Some(BodyStatement::Local(1)));
        assert_eq!(body.statements()[2], Some(BodyStatement::Loop(0)));
        assert_eq!(body.while_loop_count(), 1);
        let loop_statement = body.while_loops()[0].unwrap();
        assert_eq!(loop_statement.condition, Some("i < limit"));
        assert_eq!(loop_statement.assignment_count(), 3);
        assert_eq!(loop_statement.operation_count(), 5);
        let Some(LoopOperation::Local(current)) = loop_statement.operations()[0] else {
            panic!("expected loop local")
        };
        assert_eq!(current.name, "current");
        assert_eq!(current.initializer, "i + 1");
        let Some(LoopOperation::Expression(expression)) = loop_statement.operations()[1] else {
            panic!("expected loop expression")
        };
        assert_eq!(expression.expression, "current + 10");
        let Some(LoopOperation::Assignment(total)) = loop_statement.operations()[2] else {
            panic!("expected total assignment")
        };
        let Some(LoopOperation::Assignment(increment)) = loop_statement.operations()[3] else {
            panic!("expected increment assignment")
        };
        assert_eq!(total.name, "total");
        assert_eq!(increment.name, "i");
        assert_eq!(increment.operator, AssignmentOperator::Assign);
        assert_eq!(increment.value, "current");
        let Some(LoopOperation::ConditionalBlock(control_index)) = loop_statement.operations()[4]
        else {
            panic!("expected conditional block")
        };
        let control = loop_statement.conditional_blocks()[control_index].unwrap();
        assert_eq!(control.condition, "i == 10");
        assert_eq!(control.action_count(), 3);
        assert!(matches!(
            control.actions()[0],
            Some(ConditionalLoopAction::Local(local)) if local.name == "marker"
        ));
        assert!(matches!(
            control.actions()[1],
            Some(ConditionalLoopAction::Expression(expression))
                if expression.expression == "marker + 1"
        ));
        assert!(matches!(
            control.actions()[2],
            Some(ConditionalLoopAction::Assignment(assignment))
                if assignment.name == "total"
        ));
        assert_eq!(control.terminal, Some(ConditionalLoopTerminal::Break));
        assert_eq!(body.tail_expression, "total");

        let action_only = Parser::new(
            "fn guarded(limit: u64) -> u64 { let mut i: u64 = 0; let mut total: u64 = 0; while i < limit { i += 1; if i % 2 == 0 { let selected: u64 = i; total += selected; } else if i % 3 == 0 { let third: u64 = 3; total += third; } else { let fallback: u64 = 1; total += fallback; } total + 1; } total }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = action_only.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<2>().unwrap();
        let loop_statement = body.while_loops()[0].unwrap();
        let Some(LoopOperation::ConditionalBlock(index)) = loop_statement.operations()[1] else {
            panic!("expected action-only conditional block")
        };
        let block = loop_statement.conditional_blocks()[index].unwrap();
        assert_eq!(block.action_count(), 2);
        assert_eq!(block.terminal, None);
        let else_index = block.else_arm.expect("expected else arm");
        let else_arm = loop_statement.conditional_else_arms()[else_index].unwrap();
        assert_eq!(else_arm.action_count(), 2);
        assert_eq!(else_arm.terminal, None);
        assert_eq!(else_arm.condition, Some("i % 3 == 0"));
        assert_eq!(block.else_arm_count, 2);
        let final_arm = loop_statement.conditional_else_arms()[else_index + 1].unwrap();
        assert_eq!(final_arm.condition, None);

        let nested_unit = Parser::new(
            "fn nested(limit: u64) -> u64 { let mut i: u64 = 0; let mut total: u64 = 0; let mut inner: u64 = 0; while i < limit { loop { let selected: u64 = inner + 1; inner = selected; if selected % 2 == 0 { continue; } total += selected; if selected == 5 { break; } } i += 1; inner = 0; } total }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = nested_unit.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<4>().unwrap();
        let loop_statement = body.while_loops()[0].unwrap();
        let Some(LoopOperation::NestedBlock(index)) = loop_statement.operations()[0] else {
            panic!("expected nested action block")
        };
        let nested = loop_statement.nested_blocks()[index].unwrap();
        assert_eq!(nested.action_count(), 3);
        assert_eq!(
            nested.conditional_breaks()[0]
                .expect("expected conditional break")
                .condition,
            "selected == 5"
        );
        assert_eq!(
            nested.conditional_continues()[0]
                .expect("expected conditional continue")
                .condition,
            "selected % 2 == 0"
        );
        assert_eq!(nested.conditional_continue_action_indices(), &[2]);

        let nested_return = Parser::new(
            "fn nested(limit: u64, stop: u64) { let mut outer: u64 = 0; let mut inner: u64 = 0; while outer < limit { while inner < 3 { inner += 1; if inner == stop { return; } } outer += 1; inner = 0; } }",
        )
        .parse_module::<2, 4>()
        .unwrap();
        let Some(Item::Function(function)) = nested_return.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<4>().unwrap();
        let outer = body.while_loops()[0].unwrap();
        let Some(LoopOperation::NestedBlock(index)) = outer.operations()[0] else {
            panic!("expected nested while block")
        };
        let inner = outer.nested_blocks()[index].unwrap();
        assert_eq!(
            inner.conditional_returns()[0]
                .expect("expected conditional return")
                .value,
            "()"
        );
        assert_eq!(inner.conditional_return_action_indices(), &[1]);

        let nested_branch_actions = Parser::new(
            "fn nested(limit: u64, stop: u64) -> u64 { let mut outer: u64 = 0; let mut inner: u64 = 0; while outer < limit { while inner < 3 { inner += 1; if inner == stop { let result: u64 = outer + inner; result + 1; return result; } } outer += 1; inner = 0; } outer }",
        )
        .parse_module::<2, 4>()
        .unwrap();
        let Some(Item::Function(function)) = nested_branch_actions.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<4>().unwrap();
        let outer = body.while_loops()[0].unwrap();
        let Some(LoopOperation::NestedBlock(index)) = outer.operations()[0] else {
            panic!("expected nested while block")
        };
        let inner = outer.nested_blocks()[index].unwrap();
        let branch = inner.conditional_blocks()[0].unwrap();
        assert_eq!(branch.condition, "inner == stop");
        assert_eq!(branch.action_count(), 2);
        assert!(matches!(
            branch.actions()[0],
            Some(ConditionalLoopAction::Local(local)) if local.name == "result"
        ));
        assert!(matches!(
            branch.actions()[1],
            Some(ConditionalLoopAction::Expression(expression))
                if expression.expression == "result + 1"
        ));
        assert!(matches!(
            branch.terminal,
            NestedLoopUnconditionalControl::Return(LoopReturn {
                value: "result",
                ..
            })
        ));
        assert_eq!(inner.conditional_block_action_indices(), &[1]);
        assert_eq!(inner.conditional_block_control_orders(), &[0]);

        let nested_branch_else = Parser::new(
            "fn nested(limit: u64, stop: u64) -> u64 { let mut outer: u64 = 0; let mut inner: u64 = 0; while outer < limit { loop { if inner == stop { let result: u64 = outer + inner; return result; } else { inner += 1; continue; } } } outer }",
        )
        .parse_module::<2, 4>()
        .unwrap();
        let Some(Item::Function(function)) = nested_branch_else.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<4>().unwrap();
        let outer = body.while_loops()[0].unwrap();
        let Some(LoopOperation::NestedBlock(index)) = outer.operations()[0] else {
            panic!("expected nested loop block")
        };
        let inner = outer.nested_blocks()[index].unwrap();
        let branch = inner.conditional_blocks()[0].unwrap();
        let else_arm = branch.else_arm().expect("expected nested else arm");
        assert_eq!(branch.action_count(), 1);
        assert_eq!(else_arm.action_count(), 1);
        assert!(matches!(
            else_arm.actions()[0],
            Some(ConditionalLoopAction::Assignment(assignment))
                if assignment.binding_name() == "inner"
        ));
        assert_eq!(
            else_arm.terminal,
            NestedLoopUnconditionalControl::Continue(NestedLoopControlTarget::Inner)
        );

        let nested_branch_else_if = Parser::new(
            "fn nested(primary: bool, alternative: bool) -> u8 { loop { loop { if primary { return 40; } else if alternative { let result: u8 = 50; return result; } } } }",
        )
        .parse_module::<1, 2>()
        .unwrap();
        let Some(Item::Function(function)) = nested_branch_else_if.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<2>().unwrap();
        let outer = body.while_loops()[0].unwrap();
        let Some(LoopOperation::NestedBlock(index)) = outer.operations()[0] else {
            panic!("expected nested loop block")
        };
        let branch = outer.nested_blocks()[index].unwrap().conditional_blocks()[0].unwrap();
        let else_if = branch.else_arm().expect("expected nested else-if arm");
        assert_eq!(else_if.condition(), Some("alternative"));
        assert!(else_if.condition_span().end > else_if.condition_span().start);
        assert_eq!(else_if.action_count(), 1);
        assert!(matches!(
            else_if.terminal,
            NestedLoopUnconditionalControl::Return(LoopReturn {
                value: "result",
                ..
            })
        ));

        let nested_branch_chain = Parser::new(
            "fn nested(primary: bool, first: bool, second: bool) -> u8 { loop { loop { if primary { return 40; } else if first { return 50; } else if second { return 60; } else { return 70; } } } }",
        )
        .parse_module::<1, 4>()
        .unwrap();
        let Some(Item::Function(function)) = nested_branch_chain.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<4>().unwrap();
        let outer = body.while_loops()[0].unwrap();
        let Some(LoopOperation::NestedBlock(index)) = outer.operations()[0] else {
            panic!("expected nested loop block")
        };
        let branch = outer.nested_blocks()[index].unwrap().conditional_blocks()[0].unwrap();
        assert_eq!(branch.else_arm_count(), 3);
        let arms = branch.else_arms();
        assert_eq!(arms[0].unwrap().condition(), Some("first"));
        assert_eq!(arms[1].unwrap().condition(), Some("second"));
        assert_eq!(arms[2].unwrap().condition(), None);

        let multiple_returns = Parser::new(
            "fn nested(limit: u64, first: u64, second: u64) -> u64 { let mut outer: u64 = 0; let mut inner: u64 = 0; while outer < limit { while inner < 3 { inner += 1; if inner == first { return 40; } if inner == second { return 50; } } outer += 1; inner = 0; } outer }",
        )
        .parse_module::<2, 4>()
        .unwrap();
        let Some(Item::Function(function)) = multiple_returns.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<4>().unwrap();
        let outer = body.while_loops()[0].unwrap();
        let Some(LoopOperation::NestedBlock(index)) = outer.operations()[0] else {
            panic!("expected nested while block")
        };
        let inner = outer.nested_blocks()[index].unwrap();
        assert_eq!(inner.conditional_returns().len(), 2);
        assert_eq!(inner.conditional_returns()[0].unwrap().value, "40");
        assert_eq!(inner.conditional_returns()[1].unwrap().value, "50");
        assert_eq!(inner.conditional_return_action_indices(), &[1, 1]);
        assert_eq!(inner.conditional_return_control_orders(), &[0, 1]);

        let continue_before_return = Parser::new(
            "fn nested(limit: u64, skip: u64, stop: u64) -> u64 { let mut outer: u64 = 0; let mut inner: u64 = 0; while outer < limit { while inner < 3 { inner += 1; if inner == skip { continue; } if inner == stop { return outer + 40; } } outer += 1; inner = 0; } outer }",
        )
        .parse_module::<2, 4>()
        .unwrap();
        let Some(Item::Function(function)) = continue_before_return.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<4>().unwrap();
        let outer = body.while_loops()[0].unwrap();
        let Some(LoopOperation::NestedBlock(index)) = outer.operations()[0] else {
            panic!("expected nested while block")
        };
        let inner = outer.nested_blocks()[index].unwrap();
        assert_eq!(inner.conditional_continue_action_indices(), &[1]);
        assert_eq!(inner.conditional_continue_control_orders(), &[0]);
        assert_eq!(inner.conditional_return_action_indices(), &[1]);
        assert_eq!(inner.conditional_return_control_orders(), &[1]);

        let multiple_continues = Parser::new(
            "fn nested(limit: u64, first: u64, second: u64) -> u64 { let mut outer: u64 = 0; let mut inner: u64 = 0; while outer < limit { while inner < 4 { inner += 1; if inner == first { continue; } if inner == second { continue; } } outer += 1; inner = 0; } outer }",
        )
        .parse_module::<2, 4>()
        .unwrap();
        let Some(Item::Function(function)) = multiple_continues.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<4>().unwrap();
        let outer = body.while_loops()[0].unwrap();
        let Some(LoopOperation::NestedBlock(index)) = outer.operations()[0] else {
            panic!("expected nested while block")
        };
        let inner = outer.nested_blocks()[index].unwrap();
        assert_eq!(inner.conditional_continues().len(), 2);
        assert_eq!(inner.conditional_continue_action_indices(), &[1, 1]);
        assert_eq!(inner.conditional_continue_control_orders(), &[0, 1]);

        let unconditional_continue = Parser::new(
            "fn nested(limit: u64) -> u64 { let mut outer: u64 = 0; let mut inner: u64 = 0; while outer < limit { while inner < 3 { let selected: u64 = inner + 1; inner = selected; continue; let unreachable: u64 = selected + 10; unreachable; } outer += 1; inner = 0; } outer }",
        )
        .parse_module::<2, 4>()
        .unwrap();
        let Some(Item::Function(function)) = unconditional_continue.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<4>().unwrap();
        let outer = body.while_loops()[0].unwrap();
        let Some(LoopOperation::NestedBlock(index)) = outer.operations()[0] else {
            panic!("expected nested while block")
        };
        let inner = outer.nested_blocks()[index].unwrap();
        assert_eq!(
            inner.unconditional_controls(),
            &[Some(NestedLoopUnconditionalControl::Continue(
                NestedLoopControlTarget::Inner
            ))]
        );
        assert_eq!(inner.unconditional_control_action_indices(), &[2]);
        assert_eq!(inner.action_count(), 4);

        let conditional_only_loop = Parser::new(
            "fn nested(enter: bool, stop: u64) -> u64 { let mut inner: u64 = 0; while enter { loop { inner += 1; if inner < stop { continue; } if inner == stop { return inner; } } } 0 }",
        )
        .parse_module::<2, 4>()
        .unwrap();
        let Some(Item::Function(function)) = conditional_only_loop.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<4>().unwrap();
        let outer = body.while_loops()[0].unwrap();
        let Some(LoopOperation::NestedBlock(index)) = outer.operations()[0] else {
            panic!("expected nested loop block")
        };
        let inner = outer.nested_blocks()[index].unwrap();
        assert!(inner.entry_condition.is_none());
        assert_eq!(inner.conditional_continues().len(), 1);
        assert_eq!(inner.conditional_returns().len(), 1);
        assert!(inner.unconditional_controls().is_empty());

        for (source, expected_actions) in [
            (
                "fn nested(enter: bool) -> u64 { while enter { loop {} } 42 }",
                0,
            ),
            (
                "fn nested(enter: bool) -> u64 { while enter { loop { 1; } } 42 }",
                1,
            ),
        ] {
            let module = Parser::new(source).parse_module::<2, 2>().unwrap();
            let Some(Item::Function(function)) = module.items()[0] else {
                panic!("expected function")
            };
            let body = function.parse_body::<2>().unwrap();
            let outer = body.while_loops()[0].unwrap();
            let Some(LoopOperation::NestedBlock(index)) = outer.operations()[0] else {
                panic!("expected diverging nested block")
            };
            let inner = outer.nested_blocks()[index].unwrap();
            assert_eq!(inner.action_count(), expected_actions);
            assert!(inner.unconditional_controls().is_empty());
            assert!(inner.conditional_breaks().is_empty());
        }

        let crowded_unconditional = Parser::new(
            "fn nested() { loop { loop { break; continue; return; break; continue; } } }",
        )
        .parse_module::<2, 4>()
        .unwrap();
        let Some(Item::Function(function)) = crowded_unconditional.items()[0] else {
            panic!("expected function")
        };
        assert_eq!(
            function.parse_body::<4>().unwrap_err().kind,
            ParseErrorKind::TooManyNestedLoopUnconditionalControls
        );

        let crowded_continues = Parser::new(
            "fn nested(a: bool, b: bool, c: bool, d: bool) { loop { loop { if a { continue; } if b { continue; } if c { continue; } if d { continue; } if true { continue; } } } }",
        )
        .parse_module::<2, 4>()
        .unwrap();
        let Some(Item::Function(function)) = crowded_continues.items()[0] else {
            panic!("expected function")
        };
        assert_eq!(
            function.parse_body::<4>().unwrap_err().kind,
            ParseErrorKind::TooManyNestedLoopConditionalContinues
        );

        let multiple_breaks = Parser::new(
            "fn nested(limit: u64, first: u64, second: u64) -> u64 { let mut outer: u64 = 0; let mut inner: u64 = 0; let mut total: u64 = 0; while outer < limit { while inner < 5 { inner += 1; if inner == first { break; } total += inner; if inner == second { break; } } outer += 1; inner = 0; } total }",
        )
        .parse_module::<2, 4>()
        .unwrap();
        let Some(Item::Function(function)) = multiple_breaks.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<4>().unwrap();
        let outer = body.while_loops()[0].unwrap();
        let Some(LoopOperation::NestedBlock(index)) = outer.operations()[0] else {
            panic!("expected nested while block")
        };
        let inner = outer.nested_blocks()[index].unwrap();
        assert_eq!(inner.conditional_breaks().len(), 2);
        assert_eq!(inner.conditional_break_action_indices(), &[1, 2]);
        assert_eq!(inner.conditional_break_control_orders(), &[0, 1]);

        let crowded_breaks = Parser::new(
            "fn nested(a: bool, b: bool, c: bool, d: bool) { loop { loop { if a { break; } if b { break; } if c { break; } if d { break; } if true { break; } } } }",
        )
        .parse_module::<2, 4>()
        .unwrap();
        let Some(Item::Function(function)) = crowded_breaks.items()[0] else {
            panic!("expected function")
        };
        assert_eq!(
            function.parse_body::<4>().unwrap_err().kind,
            ParseErrorKind::TooManyNestedLoopConditionalBreaks
        );

        let crowded_returns = Parser::new(
            "fn nested(a: bool, b: bool, c: bool, d: bool) -> u64 { loop { loop { if a { return 1; } if b { return 2; } if c { return 3; } if d { return 4; } if true { return 5; } } } }",
        )
        .parse_module::<2, 4>()
        .unwrap();
        let Some(Item::Function(function)) = crowded_returns.items()[0] else {
            panic!("expected function")
        };
        assert_eq!(
            function.parse_body::<4>().unwrap_err().kind,
            ParseErrorKind::TooManyNestedLoopConditionalReturns
        );

        let nested_while = Parser::new(
            "fn nested(limit: u64) -> u64 { let mut outer: u64 = 0; let mut inner: u64 = 0; let mut total: u64 = 0; while outer < limit { while inner < 3 { inner += 1; total += inner; } outer += 1; inner = 0; } total }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = nested_while.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<4>().unwrap();
        let outer = body.while_loops()[0].unwrap();
        let Some(LoopOperation::NestedBlock(index)) = outer.operations()[0] else {
            panic!("expected nested while block")
        };
        let inner = outer.nested_blocks()[index].unwrap();
        assert_eq!(
            inner
                .entry_condition
                .expect("expected while condition")
                .condition,
            "inner < 3"
        );
        assert!(inner.conditional_breaks().is_empty());
        assert!(matches!(
            loop_statement.operations()[1],
            Some(LoopOperation::Assignment(_))
        ));

        for (source, expected) in [
            (
                "fn crowded() { loop { loop { 1; 2; 3; 4; 5; break; } break; } }",
                ParseErrorKind::TooManyNestedLoopActions,
            ),
            (
                "fn crowded() { loop { loop { 1; break; } loop { 2; break; } loop { 3; break; } loop { 4; break; } loop { 5; break; } break; } }",
                ParseErrorKind::TooManyNestedLoopBlocks,
            ),
        ] {
            let module = Parser::new(source).parse_module::<2, 2>().unwrap();
            let Some(Item::Function(function)) = module.items()[0] else {
                panic!("expected function")
            };
            assert_eq!(function.parse_body::<2>().unwrap_err().kind, expected);
        }

        let too_many_conditional_actions = Parser::new(
            "fn crowded(limit: u64) -> u64 { let mut i: u64 = 0; while i < limit { i += 1; if i == limit { i + 1; i + 2; i + 3; i + 4; i + 5; break; } } i }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = too_many_conditional_actions.items()[0] else {
            panic!("expected function")
        };
        assert_eq!(
            function.parse_body::<2>().unwrap_err().kind,
            ParseErrorKind::TooManyConditionalLoopActions
        );

        let too_many_else_arms = Parser::new(
            "fn crowded() -> u64 { loop { if true { 1; } else { 2; } if true { 3; } else { 4; } if true { 5; } else { 6; } if true { 7; } else { 8; } if true { 9; } else { 10; } break; } 0 }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = too_many_else_arms.items()[0] else {
            panic!("expected function")
        };
        assert_eq!(
            function.parse_body::<2>().unwrap_err().kind,
            ParseErrorKind::TooManyConditionalLoopElseArms
        );

        let post_loop = Parser::new(
            "fn staged(limit: u64) -> u64 { let mut value: u64 = 0; while value < limit { value += 1; } value *= 2; value }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = post_loop.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<2>().unwrap();
        assert_eq!(body.statements()[0], Some(BodyStatement::Local(0)));
        assert_eq!(body.statements()[1], Some(BodyStatement::Loop(0)));
        assert_eq!(body.statements()[2], Some(BodyStatement::Assignment(0)));
        assert_eq!(
            body.assignments()[0].unwrap().operator,
            AssignmentOperator::Multiply
        );

        let post_loop_return = Parser::new(
            "fn classify(limit: u64) -> u64 { let mut value: u64 = 0; while value < limit { value += 1; } if value == 42 { return 7; } value += 1; value }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = post_loop_return.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<2>().unwrap();
        assert_eq!(body.statements()[0], Some(BodyStatement::Local(0)));
        assert_eq!(body.statements()[1], Some(BodyStatement::Loop(0)));
        assert_eq!(
            body.statements()[2],
            Some(BodyStatement::ConditionalReturn(0))
        );
        assert_eq!(body.statements()[3], Some(BodyStatement::Assignment(0)));

        let post_loop_guards = Parser::new(
            "fn classify(value: u32, limit: u32, first: bool, second: bool) -> u32 { let mut index: u32 = 0; let mut result: u32 = value; while index < limit { index += 1; } if first && index == limit { return 1; } result += 1; if second && index == limit { return 2; } result *= 2; result }",
        )
        .parse_module::<2, 4>()
        .unwrap();
        let Some(Item::Function(function)) = post_loop_guards.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<4>().unwrap();
        assert_eq!(body.statements()[0], Some(BodyStatement::Local(0)));
        assert_eq!(body.statements()[1], Some(BodyStatement::Local(1)));
        assert_eq!(body.statements()[2], Some(BodyStatement::Loop(0)));
        assert_eq!(
            body.statements()[3],
            Some(BodyStatement::ConditionalReturn(0))
        );
        assert_eq!(body.statements()[4], Some(BodyStatement::Assignment(0)));
        assert_eq!(
            body.statements()[5],
            Some(BodyStatement::ConditionalReturn(1))
        );
        assert_eq!(body.statements()[6], Some(BodyStatement::Assignment(1)));

        let sequential_loops = Parser::new(
            "fn traverse(first: u64, second: u64) -> u64 { let mut value: u64 = 0; while value < first { value += 1; } while value < second { value += 1; } value }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = sequential_loops.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<2>().unwrap();
        assert_eq!(body.while_loop_count(), 2);
        assert_eq!(body.statements()[0], Some(BodyStatement::Local(0)));
        assert_eq!(body.statements()[1], Some(BodyStatement::Loop(0)));
        assert_eq!(body.statements()[2], Some(BodyStatement::Loop(1)));
        assert_eq!(
            body.while_loops()[0].unwrap().condition,
            Some("value < first")
        );
        assert_eq!(
            body.while_loops()[1].unwrap().condition,
            Some("value < second")
        );

        let post_loop_local = Parser::new(
            "fn finish(limit: u64) -> u64 { let mut value: u64 = 0; while value < limit { value += 1; } let offset: u64 = value + 2; offset * 2 }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = post_loop_local.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<2>().unwrap();
        assert_eq!(body.statements()[0], Some(BodyStatement::Local(0)));
        assert_eq!(body.statements()[1], Some(BodyStatement::Loop(0)));
        assert_eq!(body.statements()[2], Some(BodyStatement::Local(1)));
        assert_eq!(body.locals()[1].unwrap().initializer, "value + 2");
        assert_eq!(body.tail_expression, "offset * 2");

        let unconditional = Parser::new(
            "fn once() -> u64 { let mut value: u64 = 0; loop { value += 1; if value == 1 { break; } } value }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = unconditional.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<2>().unwrap();
        let loop_statement = body.while_loops()[0].unwrap();
        assert_eq!(loop_statement.condition, None);
        assert!(matches!(
            loop_statement.operations()[1],
            Some(LoopOperation::ConditionalBreak(control)) if control.condition == "value == 1"
        ));

        let returning = Parser::new(
            "fn classify(value: u64) -> bool { loop { if value == 42 { return true; } if value != 42 { return false; } } false }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = returning.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<2>().unwrap();
        let loop_statement = body.while_loops()[0].unwrap();
        assert!(matches!(
            loop_statement.operations()[0],
            Some(LoopOperation::ConditionalReturn(value))
                if value.condition == "value == 42" && value.value == "true"
        ));

        let immediate_return = Parser::new("fn answer() -> u64 { loop { return 42; } }")
            .parse_module::<2, 1>()
            .unwrap();
        let Some(Item::Function(function)) = immediate_return.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<1>().unwrap();
        assert!(body.tail_diverges);
        assert!(!body.implicit_unit);
        assert_eq!(body.tail_expression, "");
        assert!(matches!(
            body.while_loops()[0].unwrap().operations()[0],
            Some(LoopOperation::Return(value)) if value.value == "42"
        ));

        let controls = Parser::new(
            "fn controls(limit: u64) -> u64 { let mut value: u64 = 0; while value < limit { value += 1; continue; } loop { break; } value }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = controls.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<2>().unwrap();
        assert!(matches!(
            body.while_loops()[0].unwrap().operations()[1],
            Some(LoopOperation::Continue)
        ));
        assert!(matches!(
            body.while_loops()[1].unwrap().operations()[0],
            Some(LoopOperation::Break)
        ));

        let oversized = Parser::new(
            "fn too_many(limit: u64) -> u64 { let mut i: u64 = 0; while i < limit { i += 1; i += 1; i += 1; i += 1; i += 1; } i }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = oversized.items()[0] else {
            panic!("expected function")
        };
        assert_eq!(
            function.parse_body::<2>().unwrap_err().kind,
            ParseErrorKind::TooManyLoopAssignments
        );

        let too_many_operations = Parser::new(
            "fn crowded() -> u64 { loop { if true { continue; } if true { continue; } if true { continue; } if true { continue; } if true { continue; } if true { continue; } if true { continue; } if true { continue; } break; } 0 }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = too_many_operations.items()[0] else {
            panic!("expected function")
        };
        assert_eq!(
            function.parse_body::<2>().unwrap_err().kind,
            ParseErrorKind::TooManyLoopOperations
        );
    }

    #[test]
    fn reports_bounded_function_body_shapes_without_reparsing() {
        fn shape<const MAX_LOCALS: usize>(
            body: &FunctionBody<'_, MAX_LOCALS>,
        ) -> (usize, usize, Span) {
            (
                body.local_count(),
                body.while_loop_count(),
                body.tail_span,
            )
        }

        let literal = Parser::new("fn answer() -> i32 { 42 }")
            .parse_module::<1, 1>()
            .unwrap();
        let Some(Item::Function(function)) = literal.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<1>().unwrap();
        assert_eq!(shape(&body), (0, 0, Span { start: 0, end: 2 }));
        assert_eq!(body.tail_expression, "42");

        let reduced_loop = Parser::new(
            "fn count(limit: u64) -> u64 { let mut i: u64 = 0; while i < limit { i += 1; } i }",
        )
        .parse_module::<1, 1>()
        .unwrap();
        let Some(Item::Function(function)) = reduced_loop.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<1>().unwrap();
        assert_eq!(shape(&body), (1, 1, Span { start: 48, end: 49 }));
        assert_eq!(body.tail_expression, "i");
    }

    #[test]
    fn parses_empty_while_and_diverging_loop_bodies() {
        let empty_while = Parser::new("fn probe(enter: bool) -> u64 { while enter {} 42 }")
            .parse_module::<2, 2>()
            .unwrap();
        let Some(Item::Function(function)) = empty_while.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<2>().unwrap();
        assert_eq!(body.while_loops()[0].unwrap().operation_count(), 0);
        assert_eq!(body.tail_expression, "42");
        assert!(!body.tail_diverges);

        for source in [
            "fn spin() -> u64 { loop {} }",
            "fn spin() -> u64 { loop { 1; } }",
        ] {
            let module = Parser::new(source).parse_module::<2, 2>().unwrap();
            let Some(Item::Function(function)) = module.items()[0] else {
                panic!("expected function")
            };
            let body = function.parse_body::<2>().unwrap();
            assert!(body.tail_diverges);
            assert_eq!(body.tail_expression, "");
            assert_eq!(
                body.while_loops()[0].unwrap().operation_count(),
                usize::from(source.contains("1;"))
            );
        }
    }

    #[test]
    fn parses_matching_labels_on_statement_loop_controls() {
        let module = Parser::new(
            "fn sum(limit: u64, stop: u64) -> u64 { let mut i: u64 = 0; let mut total: u64 = 0; 'count: while i < limit { i += 1; if i % 2 == 0 { continue 'count; } else if i == stop { break 'count; } total += i; } 'once: loop { break 'once; } total }",
        )
        .parse_module::<2, 4>()
        .unwrap();
        let Some(Item::Function(function)) = module.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<4>().unwrap();
        assert_eq!(body.while_loop_count(), 2);
        assert_eq!(body.while_loops()[0].unwrap().label, Some("'count"));
        assert_eq!(body.while_loops()[1].unwrap().label, Some("'once"));

        for source in [
            "fn bad() { 'outer loop { break 'missing; } }",
            "fn bad() { 'outer: loop { continue 'missing; } }",
            "fn bad() { 'outer: loop { if true { break 'missing; } } }",
        ] {
            let module = Parser::new(source).parse_module::<2, 2>().unwrap();
            let Some(Item::Function(function)) = module.items()[0] else {
                panic!("expected function")
            };
            let error = function.parse_body::<2>().unwrap_err();
            assert!(matches!(
                error.kind,
                ParseErrorKind::ExpectedColon | ParseErrorKind::UnknownLoopLabel
            ));
        }
    }

    #[test]
    fn resolves_inner_and_outer_targets_in_labeled_nested_loops() {
        let module = Parser::new(
            "fn sum(limit: u64) -> u64 { let mut outer: u64 = 0; let mut total: u64 = 0; 'outer: while outer < limit { outer += 1; 'inner: loop { let selected: u64 = outer; if selected == 0 { continue 'inner; } if selected % 2 == 0 { continue 'outer; } if selected == 5 { break 'outer; } break 'inner; } total += outer; } total }",
        )
        .parse_module::<2, 4>()
        .unwrap();
        let Some(Item::Function(function)) = module.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<4>().unwrap();
        let outer = body.while_loops()[0].unwrap();
        assert_eq!(outer.label, Some("'outer"));
        let Some(LoopOperation::NestedBlock(index)) = outer.operations()[1] else {
            panic!("expected nested labeled loop")
        };
        let inner = outer.nested_blocks()[index].unwrap();
        assert_eq!(inner.label, Some("'inner"));
        assert_eq!(
            inner.conditional_continue_targets(),
            &[
                NestedLoopControlTarget::Inner,
                NestedLoopControlTarget::Outer
            ]
        );
        assert_eq!(
            inner.conditional_break_targets(),
            &[NestedLoopControlTarget::Outer]
        );
        assert_eq!(
            inner.unconditional_controls(),
            &[Some(NestedLoopUnconditionalControl::Break(
                NestedLoopControlTarget::Inner
            ))]
        );

        let shadowed = Parser::new(
            "fn shadow(enter: bool) -> u64 { 'same: while enter { 'same: loop { break 'same; } break 'same; } 42 }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = shadowed.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<2>().unwrap();
        let outer = body.while_loops()[0].unwrap();
        let Some(LoopOperation::NestedUnitLoop) = outer.operations()[0] else {
            panic!("expected shadowed label to target the inner loop")
        };

        let unknown = Parser::new(
            "fn bad(enter: bool) { 'outer: while enter { 'inner: loop { break 'missing; } } }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = unknown.items()[0] else {
            panic!("expected function")
        };
        assert_eq!(
            function.parse_body::<2>().unwrap_err().kind,
            ParseErrorKind::UnknownLoopLabel
        );
    }

    #[test]
    fn const_types_and_initializers_preserve_nested_delimiters() {
        let module: TestModule<'_> = Parser::new("const VALUE: Option<[u8; 4]> = (1 + (2 * 3));")
            .parse_module()
            .unwrap();
        let Some(Item::Const(constant)) = module.items()[0] else {
            panic!("expected constant")
        };
        assert_eq!(constant.ty.text, "Option<[u8; 4]>");
        assert_eq!(
            constant
                .parse_initializer::<16>()
                .unwrap()
                .evaluate(&crate::NoConstants),
            Ok(7)
        );
    }

    #[test]
    fn rejects_empty_unterminated_and_mismatched_const_initializers() {
        let empty = Parser::new("const VALUE: usize = ;")
            .parse_module::<2, 2>()
            .unwrap_err();
        assert_eq!(empty.kind, ParseErrorKind::ExpectedInitializer);
        let unterminated = Parser::new("const VALUE: usize = 1")
            .parse_module::<2, 2>()
            .unwrap_err();
        assert_eq!(unterminated.kind, ParseErrorKind::ExpectedSemicolon);
        let mismatched = Parser::new("const VALUE: usize = (1];")
            .parse_module::<2, 2>()
            .unwrap_err();
        assert_eq!(mismatched.kind, ParseErrorKind::UnexpectedClosingDelimiter);
    }

    #[test]
    fn rejects_mismatched_and_unterminated_bodies() {
        let mismatch = Parser::new("fn f() { (] }")
            .parse_module::<2, 2>()
            .unwrap_err();
        assert_eq!(mismatch.kind, ParseErrorKind::UnexpectedClosingDelimiter);
        let unterminated = Parser::new("fn f() {").parse_module::<2, 2>().unwrap_err();
        assert_eq!(unterminated.kind, ParseErrorKind::UnterminatedDelimiter);
    }

    #[test]
    fn rejects_body_nesting_beyond_the_fixed_limit() {
        let source = "fn f() {((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((x))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))}";
        let error = Parser::new(source).parse_module::<2, 2>().unwrap_err();
        assert_eq!(error.kind, ParseErrorKind::NestingLimitExceeded);
        assert!(error.span.start < source.len());
    }

    #[test]
    fn preserves_bounded_expression_statements_in_body_order() {
        let module = Parser::new(
            "fn probe(value: u32) -> u32 { ; value + 1; let next = value + 2; next; value + 3 }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = module.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<2>().unwrap();
        assert_eq!(body.statements()[0], Some(BodyStatement::Expression(0)));
        assert_eq!(body.statements()[1], Some(BodyStatement::Expression(1)));
        assert_eq!(body.statements()[2], Some(BodyStatement::Local(0)));
        assert_eq!(body.statements()[3], Some(BodyStatement::Expression(2)));
        assert_eq!(body.expression_statements()[0].unwrap().expression, "");
        assert_eq!(
            body.expression_statements()[1].unwrap().expression,
            "value + 1"
        );
        assert_eq!(body.expression_statements()[2].unwrap().expression, "next");
        assert_eq!(body.tail_expression, "value + 3");

        let crowded = Parser::new("fn crowded() -> u32 { 0; 1; 2; 3; 4; 5; 6; 7; 8; 42 }")
            .parse_module::<2, 1>()
            .unwrap();
        let Some(Item::Function(function)) = crowded.items()[0] else {
            panic!("expected function")
        };
        assert_eq!(
            function.parse_body::<1>().unwrap_err().kind,
            ParseErrorKind::TooManyExpressionStatements
        );
    }

    #[test]
    fn preserves_scoped_unsafe_expression_statements() {
        let module =
            Parser::new("fn probe() -> u32 { unsafe { asm!(\"pause\"); } unsafe { 40 + 2; }; 42 }")
                .parse_module::<2, 2>()
                .unwrap();
        let Some(Item::Function(function)) = module.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<2>().unwrap();
        assert_eq!(body.expression_statement_count(), 2);
        assert_eq!(
            body.expression_statements()[0].unwrap().expression,
            "asm!(\"pause\")"
        );
        assert!(body.expression_statements()[0].unwrap().unsafe_context);
        assert_eq!(
            body.expression_statements()[1].unwrap().expression,
            "40 + 2"
        );
        assert!(body.expression_statements()[1].unwrap().unsafe_context);
        assert_eq!(body.tail_expression, "42");
    }

    #[test]
    fn preserves_bounded_early_returns_in_body_order() {
        let module = Parser::new(
            "fn probe(value: u32) -> u32 { let adjusted = value + 1; return adjusted; let unreachable = value + 2; unreachable }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = module.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<2>().unwrap();
        assert_eq!(body.return_count(), 1);
        assert_eq!(body.returns()[0].unwrap().value, "adjusted");
        assert_eq!(body.statements()[0], Some(BodyStatement::Local(0)));
        assert_eq!(body.statements()[1], Some(BodyStatement::Return(0)));
        assert_eq!(body.statements()[2], Some(BodyStatement::Local(1)));
        assert!(!body.tail_diverges);

        let unit =
            Parser::new("fn stop(flag: bool) { if flag { return; } loop { if flag { return; } } }")
                .parse_module::<2, 2>()
                .unwrap();
        let Some(Item::Function(function)) = unit.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<2>().unwrap();
        assert_eq!(body.conditional_returns()[0].unwrap().value, "()");
        assert!(matches!(
            body.while_loops()[0].unwrap().operations()[0],
            Some(LoopOperation::ConditionalReturn(value)) if value.value == "()"
        ));

        let unit = Parser::new("fn stop() { return; let unreachable = (); unreachable }")
            .parse_module::<2, 1>()
            .unwrap();
        let Some(Item::Function(function)) = unit.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<1>().unwrap();
        assert_eq!(body.returns()[0].unwrap().value, "()");

        let module = Parser::new(
            "fn probe() -> u8 { return 0; return 1; return 2; return 3; return 4; return 5; return 6; return 7; return 8; }",
        )
        .parse_module::<2, 1>()
        .unwrap();
        let Some(Item::Function(function)) = module.items()[0] else {
            panic!("expected function")
        };
        assert_eq!(
            function.parse_body::<1>().unwrap_err().kind,
            ParseErrorKind::TooManyReturns
        );
    }

    #[test]
    fn parses_bounded_exhaustive_conditional_returns() {
        let module = Parser::new(
            "fn choose(value: u32, select: bool) -> u32 { let adjusted = value + 1; if select { return adjusted; } else { return value; } }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = module.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<2>().unwrap();
        assert_eq!(body.conditional_return_else_count(), 1);
        let conditional = body.conditional_return_elses()[0].unwrap();
        assert_eq!(conditional.branch_count(), 1);
        assert_eq!(conditional.branches()[0].unwrap().condition, "select");
        assert_eq!(conditional.branches()[0].unwrap().value, "adjusted");
        assert_eq!(conditional.else_value.unwrap().value, "value");
        assert_eq!(
            body.statements()[1],
            Some(BodyStatement::ConditionalReturnElse(0))
        );
        assert!(body.tail_diverges);

        let chain = Parser::new(
            "fn choose(value: u8) -> u8 { if value == 0 { return 10; } else if value == 1 { return 20; } else if value == 2 { return 30; } else { return 40; } }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = chain.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<2>().unwrap();
        let conditional = body.conditional_return_elses()[0].unwrap();
        assert_eq!(conditional.branch_count(), 3);
        assert_eq!(conditional.branches()[1].unwrap().condition, "value == 1");
        assert_eq!(conditional.branches()[2].unwrap().value, "30");
        assert_eq!(conditional.else_value.unwrap().value, "40");

        let fallthrough = Parser::new(
            "fn choose(value: u8) -> u8 { if value == 0 { return 42; } else if value == 1 { return 42 / value; } 84 / value }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = fallthrough.items()[0] else {
            panic!("expected function")
        };
        let body = function.parse_body::<2>().unwrap();
        let conditional = body.conditional_return_elses()[0].unwrap();
        assert_eq!(conditional.branch_count(), 2);
        assert!(conditional.else_value.is_none());
        assert_eq!(body.tail_expression, "84 / value");
        assert!(!body.tail_diverges);

        let crowded = Parser::new(
            "fn choose(first: bool, second: bool) -> u8 { if first { return 1; } else { return 2; } if second { return 3; } else { return 4; } }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = crowded.items()[0] else {
            panic!("expected function")
        };
        assert_eq!(
            function.parse_body::<1>().unwrap_err().kind,
            ParseErrorKind::TooManyLocals
        );

        let crowded = Parser::new(
            "fn choose(value: u8) -> u8 { if value == 0 { return 0; } else if value == 1 { return 1; } else if value == 2 { return 2; } else if value == 3 { return 3; } else if value == 4 { return 4; } else { return 5; } }",
        )
        .parse_module::<2, 2>()
        .unwrap();
        let Some(Item::Function(function)) = crowded.items()[0] else {
            panic!("expected function")
        };
        assert_eq!(
            function.parse_body::<2>().unwrap_err().kind,
            ParseErrorKind::TooManyConditionalReturnBranches
        );
    }

    #[test]
    fn enforces_item_and_parameter_capacity() {
        let items = Parser::new("fn a() {} fn b() {}")
            .parse_module::<1, 1>()
            .unwrap_err();
        assert_eq!(items.kind, ParseErrorKind::TooManyItems);
        let parameters = Parser::new("fn a(a: u8, b: u8) {}")
            .parse_module::<1, 1>()
            .unwrap_err();
        assert_eq!(parameters.kind, ParseErrorKind::TooManyParameters);
    }

    #[test]
    fn parses_zero_field_struct_declarations() {
        const SOURCE: &str =
            "pub struct Marker; struct Empty {} pub(crate) struct r#type();";
        let module = Parser::new(SOURCE).parse_module::<3, 1>().unwrap();
        assert_eq!(module.item_count(), 3);
        for (item, (name, source_name, public, has_value_constructor)) in
            module.items().iter().zip([
                ("Marker", "Marker", true, true),
                ("Empty", "Empty", false, false),
                ("type", "r#type", false, true),
            ])
        {
            let Some(Item::Struct(declaration)) = item else {
                panic!("expected a struct declaration");
            };
            assert_eq!(declaration.name, name);
            assert_eq!(declaration.public, public);
            assert_eq!(declaration.has_value_constructor, has_value_constructor);
            let span = declaration.name_span;
            assert_eq!(&SOURCE[span.start..span.end], source_name);
        }
        let missing = Parser::new("struct Marker()")
            .parse_module::<1, 1>()
            .unwrap_err();
        assert_eq!(missing.kind, ParseErrorKind::ExpectedSemicolon);
    }

    #[test]
    fn parses_struct_fields_and_locates_field_errors() {
        const SOURCE: &str = concat!(
            "pub struct Named { pub r#type: u16, pub(crate) ready: bool, } ",
            "struct Pair(pub u16, char,);",
        );
        let module = Parser::new(SOURCE).parse_module::<2, 1>().unwrap();
        let [Some(Item::Struct(named)), Some(Item::Struct(tuple))] = module.items() else {
            panic!("expected named and tuple declarations");
        };
        assert_eq!(named.fields().len(), 2);
        let field = named.fields()[0].unwrap();
        assert!(field.public);
        assert_eq!(field.name, Some("type"));
        let span = field.name_span.unwrap();
        assert_eq!(&SOURCE[span.start..span.end], "r#type");
        assert_eq!(field.ty.text, "u16");
        let restricted = named.fields()[1].unwrap();
        assert!(!restricted.public);
        assert_eq!(restricted.ty.text, "bool");
        assert_eq!(tuple.fields().len(), 2);
        let positional = tuple.fields()[1].unwrap();
        assert!(positional.name.is_none());
        assert_eq!(positional.ty.text, "char");

        for (source, kind, token) in [
            (
                "struct Named { value: u8, r#value: u16 }",
                ParseErrorKind::DuplicateStructField,
                "r#value",
            ),
            (
                "struct Named { value u16 }",
                ParseErrorKind::ExpectedStructFieldColon,
                "u16",
            ),
        ] {
            let error = Parser::new(source).parse_module::<1, 1>().unwrap_err();
            assert_eq!(error.kind, kind);
            assert_eq!(&source[error.span.start..error.span.end], token);
        }
        let overflow = Parser::new("struct Many(u8,u8,u8,u8,u8,u8,u8,u8,u16);")
            .parse_module::<1, 1>()
            .unwrap_err();
        assert_eq!(overflow.kind, ParseErrorKind::TooManyStructFields);
    }

    #[test]
    fn locates_unsupported_struct_and_enum_headers() {
        for (source, kind, header) in [
            (
                "struct Point<T>;",
                ParseErrorKind::UnsupportedStructDeclaration,
                "struct Point",
            ),
            (
                "pub struct Pair<T>(T, T);",
                ParseErrorKind::UnsupportedStructDeclaration,
                "struct Pair",
            ),
            (
                "struct Point<T> { x: T }",
                ParseErrorKind::UnsupportedStructDeclaration,
                "struct Point",
            ),
            (
                "fn start() {}\r\npub enum Color { Red(u8), Green }",
                ParseErrorKind::UnsupportedEnumDeclaration,
                "enum Color",
            ),
            (
                "enum Shape<T> where T: Copy { Circle(T) }",
                ParseErrorKind::UnsupportedEnumDeclaration,
                "enum Shape",
            ),
        ] {
            let error = Parser::new(source).parse_module::<2, 2>().unwrap_err();
            assert_eq!(error.kind, kind);
            assert_eq!(&source[error.span.start..error.span.end], header);
        }
    }

    #[test]
    fn external_unit_enum_declaration_checks_visibility_shape_and_derives() {
        for source in [
            "enum Format { Elf, Coff }",
            "pub enum Format { Only }",
            "pub enum Format { Elf = 2, Coff }",
            "pub enum Format { Elf(u8), Coff }",
            "#[derive(Other)] pub enum Format { Elf, Coff }",
            "#[derive(Clone, Clone)] pub enum Format { Elf, Coff }",
            "pub enum Format { Elf, Coff } pub enum Another { One, Two }",
        ] {
            assert!(ExternalUnitEnum::parse("dep", source, crate::TargetLayout::X86_64).is_err());
        }
    }

    #[test]
    fn shadowed_external_enum_root_requires_an_absolute_import() {
        let descriptor = ExternalUnitEnum::parse(
            "dep",
            "pub enum Format { Elf, Coff }",
            crate::TargetLayout::X86_64,
        )
        .unwrap();

        let relative = "type dep = u8; use dep::Format as F;";
        let mut module = Module::<4, 0>::empty();
        module.external_unit_enum = Some(descriptor);
        let error = Parser::new(relative)
            .parse_empty_module_into(&mut module)
            .unwrap_err();
        assert_eq!(error.kind, ParseErrorKind::UnsupportedUsePath);
        assert_eq!((error.span.start, error.span.end), (19, 22));
        assert_eq!(&relative[error.span.start..error.span.end], "dep");

        let mut module = Module::<4, 0>::empty();
        module.external_unit_enum = Some(descriptor);
        Parser::new("type dep = u8; use ::dep::Format as F;")
            .parse_empty_module_into(&mut module)
            .unwrap();
        assert!(module.imported_external_type("F"));
    }

    #[test]
    fn hosted_array_alias_key_uses_exact_root_and_type_namespace() {
        use crate::semantics::{ArrayDescriptor, DescriptorError};

        let target = crate::TargetLayout::hosted_x86_64(crate::HostedTargetOs::Windows);
        let other = ArrayDescriptor {
            crate_name: "other",
            name: "Words",
            element: crate::IntegerType::U16,
            length: 3,
            target,
        };
        let arrays = [other, ArrayDescriptor { crate_name: "dep", ..other }];

        let mut absolute = Module::<4, 0>::empty();
        absolute.install_external_array_aliases_for_test(&arrays, target).unwrap();
        Parser::new("type dep = u8; const F: usize = 7; use ::dep::Words as F;")
            .parse_empty_module_into(&mut absolute)
            .unwrap();
        assert_eq!(
            absolute.imported_target("F", |targets| targets.type_binding),
            Some(TypeBinding::ExternalArrayAlias(1)),
        );
        assert!(absolute.value_item("F").is_some());

        let mut relative = Module::<4, 0>::empty();
        relative.install_external_array_aliases_for_test(&arrays, target).unwrap();
        let error = Parser::new("type dep = u8; use dep::Words as F;")
            .parse_empty_module_into(&mut relative)
            .unwrap_err();
        assert_eq!(error.kind, ParseErrorKind::UnsupportedUsePath);
        assert_eq!((error.span.start, error.span.end), (19, 22));

        let mut wrong_crate = Module::<4, 0>::empty();
        wrong_crate.install_external_array_aliases_for_test(&arrays[..1], target).unwrap();
        let error = Parser::new("use ::dep::Words as F;")
            .parse_empty_module_into(&mut wrong_crate)
            .unwrap_err();
        assert_eq!(error.kind, ParseErrorKind::UnsupportedUsePath);

        let mut duplicate = Module::<4, 0>::empty();
        duplicate.external_unit_enum = Some(
            ExternalUnitEnum::parse(
                "dep", "pub enum Words { First, Second }", crate::TargetLayout::X86_64,
            )
            .unwrap(),
        );
        duplicate.install_external_array_aliases_for_test(&arrays[..1], target).unwrap();
        assert_eq!(
            duplicate.install_external_array_aliases_for_test(&arrays, target),
            Err(DescriptorError::DuplicateTypeKey),
        );
        assert_eq!(duplicate.external_array_aliases, &arrays[..1]);
        let linux = crate::TargetLayout::hosted_x86_64(crate::HostedTargetOs::Linux);
        assert_eq!(
            duplicate.install_external_array_aliases_for_test(&arrays[..1], linux),
            Err(DescriptorError::WrongTarget),
        );
        assert_eq!(duplicate.external_array_aliases, &arrays[..1]);
        assert_eq!(duplicate.item_count(), 0);
    }

    #[test]
    fn native_enum_layout_requires_one_local_niche_payload() {
        let source = concat!(
            "enum EmitKind { Pe, Object(#[cfg(any())] Missing, Output), ElfExecutable } ",
            "type Output = Format; enum Format { Elf, Coff } ",
            "#[cfg(any())] #[derive(Clone)] enum Hidden { Object(Missing), Empty }",
        );
        let module = Parser::new(source).parse_module::<3, 0>().unwrap();
        let Some(Item::Enum(declaration)) = module.items()[0] else {
            panic!("expected enum");
        };
        assert_eq!(
            declaration.hosted_data_layout,
            Some(HostedEnumLayout { size: 1, alignment: 1 }),
        );
        assert!(!declaration.allows_numeric_discriminant_cast());

        for source in [
            "enum Format { Elf, Coff } enum EmitKind { Object(Format), Other(Format), Pe }",
            "enum Format { Elf, Coff } enum EmitKind { Object(Format, Format), Pe }",
            "enum Format { Elf, Coff } enum EmitKind { Object(Format) }",
            "enum Format { Elf, Coff } enum EmitKind { Object(Format), Pe() }",
            "enum Format { Elf = 4, Coff = 9 } enum EmitKind { Object(Format), Pe }",
            "enum Format { Elf } enum EmitKind { Object(Format), Pe }",
            "#[repr(u8)] enum Format { Elf, Coff } enum EmitKind { Object(Format), Pe }",
            "#[repr(align(2))] enum Format { Elf, Coff } enum EmitKind { Object(Format), Pe }",
            "type Format = u8; enum EmitKind { Object(Format), Pe }",
        ] {
            let error = Parser::new(source).parse_module::<2, 0>().unwrap_err();
            assert_eq!(error.kind, ParseErrorKind::UnsupportedNativeEnumPayload, "{source}");
        }
    }

    #[test]
    fn locates_missing_struct_and_enum_names_or_bodies() {
        for (source, kind, offending_token) in [
            ("struct { x: u8 }", ParseErrorKind::ExpectedStructName, "{"),
            ("enum 42 { Red }", ParseErrorKind::ExpectedEnumName, "42"),
            ("struct Point = 1;", ParseErrorKind::ExpectedStructBody, "="),
            ("enum Color;", ParseErrorKind::ExpectedEnumBody, ";"),
        ] {
            let error = Parser::new(source).parse_module::<2, 2>().unwrap_err();
            assert_eq!(error.kind, kind);
            assert_eq!(&source[error.span.start..error.span.end], offending_token);
        }
        let source = "struct Point\n";
        let error = Parser::new(source).parse_module::<2, 2>().unwrap_err();
        assert_eq!(error.kind, ParseErrorKind::ExpectedStructBody);
        assert_eq!(error.span, Span { start: 12, end: 12 });
    }

    #[test]
    fn public_struct_imports_track_constructor_visibility() {
        let template = "ITEM pub use self::Number as Earlier; pub use self::Earlier as Selected;";
        for (declaration, public_constructor) in [
            ("pub struct Number;", true),
            ("pub struct Number(pub u32);", true),
            ("pub struct Number(u32);", false),
            ("pub struct Number(pub(crate) u32);", false),
            ("pub struct Number(pub u32, u8);", false),
        ] {
            let source = template.replace("ITEM", declaration);
            let module = Parser::new(&source).parse_module::<3, 0>().unwrap();
            for index in [1, 2] {
                let targets = module.import_targets(index);
                assert_eq!(targets.type_binding, Some(TypeBinding::Declaration(0)));
                assert_eq!(targets.value, Some("Number"));
                assert!(targets.public_type);
                assert_eq!(targets.public_value, public_constructor);
            }
        }

        let private = template.replace("ITEM", "struct Number(pub u32);");
        let error = Parser::new(&private).parse_module::<3, 0>().unwrap_err();
        assert_eq!(error.kind, ParseErrorKind::UnsupportedPublicUseTarget);
        assert_eq!(&private[error.span.start..error.span.end], "Number");
    }

    #[test]
    fn public_mixed_imports_track_visibility_per_namespace() {
        let source = concat!(
            "pub type Number = i32; fn Number() -> i32 { 42 } ",
            "pub use self::Number as Earlier; pub use self::Earlier as Selected;",
        );
        let reversed = source
            .replace("pub type", "type")
            .replace("fn Number", "pub fn Number");
        let both = source.replace("fn Number", "pub fn Number");
        for (source, public_type, public_value) in [
            (source, true, false),
            (reversed.as_str(), false, true),
            (both.as_str(), true, true),
        ] {
            let module = Parser::new(source).parse_module::<4, 0>().unwrap();
            for index in [2, 3] {
                let targets = module.import_targets(index);
                assert_eq!(targets.type_binding, Some(TypeBinding::Declaration(0)));
                assert_eq!(targets.value, Some("Number"));
                assert_eq!(targets.public_type, public_type);
                assert_eq!(targets.public_value, public_value);
            }
        }

        let private = source.replace("pub type", "type");
        let error = Parser::new(&private).parse_module::<4, 0>().unwrap_err();
        assert_eq!(error.kind, ParseErrorKind::UnsupportedPublicUseTarget);
        assert_eq!(&private[error.span.start..error.span.end], "Number");
    }

    #[test]
    fn grouped_use_aliases_share_the_module_item_bound() {
        let source = "use self::{BASE as first, helper as second,}; use crate::{};";
        let module = Parser::new(source).parse_module::<3, 2>().unwrap();
        assert_eq!(module.item_count(), 2);
        for (item, (target, name)) in module
            .items()
            .iter()
            .zip([("BASE", "first"), ("helper", "second")])
        {
            let Some(Item::UseAlias(alias)) = item else {
                panic!("expected import alias");
            };
            assert_eq!(alias.target, target);
            assert_eq!(alias.name, name);
            assert_eq!(&source[alias.name_span.start..alias.name_span.end], name);
        }
        let error = Parser::new(source).parse_module::<1, 2>().unwrap_err();
        assert_eq!(error.kind, ParseErrorKind::TooManyItems);
        assert_eq!(&source[error.span.start..error.span.end], "helper");

        let missing_comma = "use self::{BASE as first helper as second};";
        let error = Parser::new(missing_comma)
            .parse_module::<2, 2>()
            .unwrap_err();
        assert_eq!(error.kind, ParseErrorKind::ExpectedUseSeparator);
        assert_eq!(&missing_comma[error.span.start..error.span.end], "helper");
    }

    #[test]
    fn root_use_aliases_share_the_same_spans_and_item_bound() {
        let source = "use FIRST as FINAL; use {BASE as FIRST, helper as step,};";
        let module = Parser::new(source).parse_module::<3, 2>().unwrap();
        assert_eq!(module.item_count(), 3);
        for (item, (target, name)) in module
            .items()
            .iter()
            .zip([("FIRST", "FINAL"), ("BASE", "FIRST"), ("helper", "step")])
        {
            let Some(Item::UseAlias(alias)) = item else {
                panic!("expected import alias");
            };
            assert_eq!((alias.target, alias.name), (target, name));
            assert_eq!(&source[alias.target_span.start..alias.target_span.end], target);
        }
        let error = Parser::new(source).parse_module::<2, 2>().unwrap_err();
        assert_eq!(error.kind, ParseErrorKind::TooManyItems);
        assert_eq!(&source[error.span.start..error.span.end], "helper");
    }

    #[test]
    fn nested_use_groups_preserve_scope_order_and_bounds() {
        let source = "use {self::{BASE as value, step as next}, ::core::mem::{size_of as bytes},};";
        let module = Parser::new(source).parse_module::<3, 2>().unwrap();
        assert_eq!(module.item_count(), 3);
        for (item, (target, name)) in module
            .items()
            .iter()
            .zip([("BASE", "value"), ("step", "next"), ("size_of", "bytes")])
        {
            let Some(Item::UseAlias(alias)) = item else {
                panic!("expected import alias");
            };
            assert_eq!((alias.target, alias.name), (target, name));
            assert_eq!(&source[alias.target_span.start..alias.target_span.end], target);
        }
        let error = Parser::new(source).parse_module::<2, 2>().unwrap_err();
        assert_eq!(error.kind, ParseErrorKind::TooManyItems);
        assert_eq!(&source[error.span.start..error.span.end], "size_of");

        let mut deep = [b'{'; 4 + MAX_DELIMITER_DEPTH + 1];
        deep[..4].copy_from_slice(b"use ");
        let source = core::str::from_utf8(&deep).unwrap();
        let error = Parser::new(source).parse_module::<1, 1>().unwrap_err();
        assert_eq!(error.kind, ParseErrorKind::NestingLimitExceeded);
        assert_eq!(error.span.start, 4 + MAX_DELIMITER_DEPTH);
    }

    #[test]
    fn rejects_unsupported_import_paths_and_missing_types() {
        let item = Parser::new("use module::Value;")
            .parse_module::<2, 2>()
            .unwrap_err();
        assert_eq!(item.kind, ParseErrorKind::UnsupportedUsePath);
        assert_eq!(item.span, Span { start: 4, end: 10 });
        let ty = Parser::new("fn f(value:) {}")
            .parse_module::<2, 2>()
            .unwrap_err();
        assert_eq!(ty.kind, ParseErrorKind::ExpectedType);
    }

    const INTERFACE_CATALOG_SOURCE: &str =
        include_str!("../../../../libraries/package-format/src/interface_catalog.rs");
    const COMPONENT_RESOLUTION_SOURCE: &str =
        include_str!("../../../../libraries/package-format/src/component_resolution.rs");

    fn exact_package_format_enum<'source>(source: &'source str, head: &str) -> &'source str {
        let enum_start = source.find(head).unwrap();
        let derive_start = source[..enum_start].rfind("#[derive(").unwrap();
        let end = enum_start + source[enum_start..].find("\n}").unwrap() + 2;
        &source[derive_start..end]
    }

    #[test]
    fn actual_interface_catalog_error_has_an_explicit_nominal_payload_owner() {
        use crate::semantics::{ResolvedSourceType, resolve_module_type_name};

        let interface = exact_package_format_enum(
            INTERFACE_CATALOG_SOURCE, "pub enum InterfaceCatalogError {",
        );
        let component = exact_package_format_enum(
            COMPONENT_RESOLUTION_SOURCE, "pub enum ComponentResolutionError {",
        );
        let target = crate::TargetLayout::hosted_x86_64(crate::HostedTargetOs::Windows);
        let interface = ExternalUnitEnum::parse_hosted("mrml_package_format", interface, target).unwrap();
        let supplied_owner = ExternalUnitEnum::parse_hosted("mrml_package_format", component, target).unwrap();
        assert_eq!(interface.declaration.name, "InterfaceCatalogError");
        assert!(interface.layout_is_unresolved());
        assert!(supplied_owner.layout_is_unresolved());
        let payload = interface.observe_nominal_tuple_payload("Declaration").unwrap().unwrap();
        assert_eq!(payload.text, "ComponentResolutionError");
        assert_eq!(
            &interface.declaration.variants[payload.span.start..payload.span.end],
            payload.text,
        );

        // An explicit descriptor scope proves only the supplied nominal type.
        // It does not resolve the package root's same-crate imports or globs.
        let mut module = Module::<1, 0>::empty();
        module.external_unit_enum = Some(supplied_owner);
        Parser::new("use ::mrml_package_format::ComponentResolutionError;")
            .with_target_layout(target)
            .parse_empty_module_into(&mut module).unwrap();
        let binding = module.import_targets(0);
        assert_eq!(binding.type_binding, Some(TypeBinding::ExternalUnitEnum(0)));
        assert!(binding.value.is_none());
        let Ok(ResolvedSourceType::ExternalNominalEnum(owner)) =
            resolve_module_type_name(&module, payload.text)
        else {
            panic!("the payload did not resolve to the explicitly supplied nominal enum");
        };
        assert!(core::ptr::eq(owner, module.external_unit_enum.as_ref().unwrap()));
        assert_eq!(owner.crate_name, "mrml_package_format");
        assert_eq!(owner.declaration.name, "ComponentResolutionError");
    }

    #[test]
    fn actual_interface_catalog_error_refuses_its_unchanged_derives() {
        let source = exact_package_format_enum(
            INTERFACE_CATALOG_SOURCE, "pub enum InterfaceCatalogError {",
        );
        assert!(source.starts_with("#[derive(Clone, Copy, Debug, Eq, PartialEq)]"));
        let mut module = Module::<1, 0>::empty();
        let error = Parser::new(source).parse_empty_module_into(&mut module).unwrap_err();
        assert_eq!(error.kind, ParseErrorKind::UnsupportedDeriveExpansion);
        assert_eq!(error.span, Span { start: 2, end: 8 });
    }

    const SYSTEM_GENERATION_PAYLOAD_SOURCE: &str =
        include_str!("../../../../libraries/package-format/src/system_generation.rs");
    const COMPONENT_LAUNCH_PAYLOAD_SOURCE: &str =
        include_str!("../../../../libraries/package-format/src/component_launch.rs");

    #[test]
    fn actual_component_resolution_error_has_explicit_transitive_payload_owners() {
        let crate_name = "mrml_package_format";
        let target = crate::TargetLayout::hosted_x86_64(crate::HostedTargetOs::Windows);
        let source = exact_package_format_enum(
            COMPONENT_RESOLUTION_SOURCE, "pub enum ComponentResolutionError {",
        );
        let component = ExternalUnitEnum::parse_hosted(crate_name, source, target).unwrap();
        let declarations = [
            exact_package_format_enum(
                SYSTEM_GENERATION_PAYLOAD_SOURCE, "pub enum SystemGenerationDecodeError {",
            ),
            exact_package_format_enum(
                COMPONENT_LAUNCH_PAYLOAD_SOURCE, "pub enum ComponentServiceLaunchHandoffError {",
            ),
        ];
        let owners = declarations.map(|source| {
            ExternalUnitEnum::parse_hosted(crate_name, source, target).unwrap()
        });

        // This descriptor scope checks nominal type bindings and deliberately
        // does not resolve same-crate imports through the actual package root.
        let bind = |payload: TypeRef<'_>, import: &str, supplied: &[ExternalUnitEnum<'_>]| {
            let mut matching = supplied.iter().enumerate().filter(|(_, owner)| {
                owner.crate_name == crate_name && owner.declaration.name == payload.text
            });
            let matched = matching.next();
            if matching.next().is_some() {
                // Reject the ambiguous key before the parser's first-match lookup.
                return Err(ParseErrorKind::DuplicateExternalTypeInput);
            }
            let mut module = Module::<1, 0>::empty();
            module.additional_external_enums = supplied;
            Parser::new(import).with_target_layout(target)
                .parse_empty_module_into(&mut module).map_err(|error| error.kind)?;

            let (index, expected) = matched.ok_or(ParseErrorKind::UnsupportedUsePath)?;
            let binding = module.import_targets(0);
            assert_eq!(binding.type_binding, Some(TypeBinding::ExternalUnitEnum(index)));
            assert!(binding.value.is_none());
            let resolved = module.external_unit_enum_declaration(payload.text).unwrap();
            assert!(core::ptr::eq(resolved, expected));
            Ok(index)
        };

        for (index, (variant, name, import)) in [
            (
                "Generation",
                "SystemGenerationDecodeError",
                "use ::mrml_package_format::SystemGenerationDecodeError;",
            ),
            (
                "LaunchHandoff",
                "ComponentServiceLaunchHandoffError",
                "use ::mrml_package_format::ComponentServiceLaunchHandoffError;",
            ),
        ].into_iter().enumerate() {
            let payload = component.observe_nominal_tuple_payload(variant).unwrap().unwrap();
            assert_eq!(payload.text, name);
            assert_eq!(&component.declaration.variants[payload.span.start..payload.span.end], name);

            let owner_span = owners[index].declaration.name_span;
            assert_eq!(&declarations[index][owner_span.start..owner_span.end], name);
            assert_eq!(bind(payload, import, &owners), Ok(index));

            let wrong_owner = if index == 0 { &owners[1..] } else { &owners[..1] };
            assert_eq!(bind(payload, import, wrong_owner), Err(ParseErrorKind::UnsupportedUsePath));
            let duplicate = [owners[index], owners[index]];
            assert_eq!(bind(payload, import, &duplicate), Err(ParseErrorKind::DuplicateExternalTypeInput));
        }
    }
}
