#![no_std]

use mrml_rustc::{
    CodegenOptions, CompileErrorKind, ExternalUsizeConstant, HostedTargetOs, HostedTypeImports,
    ObjectFormat, ParseErrorKind, SemanticErrorKind, SourceFeatures, TargetLayout,
    compile_hosted_source_function_with_imports, compile_source_function, inspect_source_module,
};

const INTERFACE_GENERATION: u32 = 3;
const DECOMPRESS_OPERATION: u32 = 1;
const REQUEST_BYTES: u64 = 32;
const RESPONSE_BYTES: u64 = 16;

fn upstream_descriptor_identity(
    generation: u32,
    operation: u32,
    request_bytes: u64,
    response_bytes: u64,
) -> u64 {
    if generation != INTERFACE_GENERATION
        || operation != DECOMPRESS_OPERATION
        || request_bytes != REQUEST_BYTES
        || response_bytes != RESPONSE_BYTES
    {
        return 0;
    }
    (u64::from(generation) << 32) | u64::from(operation)
}

#[test]
fn explicit_component_descriptor_has_upstream_and_mrml_object_evidence() {
    assert_eq!(
        upstream_descriptor_identity(3, 1, 32, 16),
        0x0000_0003_0000_0001
    );
    assert_eq!(upstream_descriptor_identity(4, 1, 32, 16), 0);

    // Independently authored scalar projection of the canonical byte header.
    // It is not a claim that the Rust or C ABI is the MRML component ABI.
    let source = "#[unsafe(no_mangle)] pub extern \"C\" fn probe(generation: u32, operation: u32, request_bytes: u64, response_bytes: u64) -> u64 { if generation != 3 || operation != 1 || request_bytes != 32 || response_bytes != 16 { return 0; } (generation as u64 << 32) | operation as u64 }";
    for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
        let object = compile_source_function::<2048, 512, 2, 4, 4, 32>(
            source,
            "probe",
            format,
            TargetLayout::X86_64,
        )
        .expect("mrml-rustc compiles the explicit descriptor projection");
        assert!(!object.is_empty());
    }
}

#[test]
fn windows_byte_record_return_preserves_named_field_offsets() {
    const DECLARATION_ORDER: &str = concat!(
        "#[repr(C)] pub struct Pair { first: u8, second: u8 } ",
        "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> Pair ",
        "{ Pair { first: 12, second: 29 } }",
    );
    const REVERSE_SOURCE_ORDER: &str = concat!(
        "#[repr(C)] pub struct Pair { first: u8, second: u8 } ",
        "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> Pair ",
        "{ Pair { second: 29, first: 12 } }",
    );
    const SWAPPED_VALUES: &str = concat!(
        "#[repr(C)] pub struct Pair { first: u8, second: u8 } ",
        "#[unsafe(no_mangle)] pub extern \"C\" fn answer() -> Pair ",
        "{ Pair { first: 29, second: 12 } }",
    );
    let compile = |source: &str| {
        compile_source_function::<1024, 256, 4, 4, 4, 32>(
            source, "answer", ObjectFormat::Coff, TargetLayout::hosted_x86_64(HostedTargetOs::Windows),
        ).expect("existing Windows C byte-pair return compiles")
    };
    let expected = compile(DECLARATION_ORDER);
    assert!(expected.bytes().starts_with(&[0x64, 0x86]));
    assert_eq!(expected.bytes(), compile(REVERSE_SOURCE_ORDER).bytes());
    assert_ne!(expected.bytes(), compile(SWAPPED_VALUES).bytes());
}

#[test]
fn compound_boolean_expression_compiles_with_public_frontend_capacities() {
    let source = r#"
        #[unsafe(no_mangle)]
        pub extern "C" fn probe() -> i32 {
            if '\t' == '\x09' && '\n' == '\x0A' && '\r' == '\x0D' && ' ' == '\x20' {
                42
            } else {
                0
            }
        }
    "#;
    for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
        let object = compile_source_function::<4096, 4096, 64, 16, 64, 256>(
            source,
            "probe",
            format,
            TargetLayout::X86_64,
        )
        .expect("public frontend capacities accommodate the compound expression");
        assert!(!object.is_empty());
    }
}

#[test]
fn scalar_let_chains_compile_with_public_frontend_capacities() {
    let source = r#"
        #[unsafe(no_mangle)]
        pub extern "C" fn probe() -> i32 {
            let value: i32 = 7;
            return if value > 0 && let 7 = value && let false = false {
                42
            } else {
                0
            };
        }
    "#;
    for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
        let object = compile_source_function::<4096, 4096, 64, 16, 64, 256>(
            source,
            "probe",
            format,
            TargetLayout::X86_64,
        )
        .expect("public frontend accepts literal scalar conditions in a let chain");
        assert!(!object.is_empty());
    }
}

#[test]
fn scalar_while_let_compiles_with_public_frontend_capacities() {
    let source = r#"
        #[unsafe(no_mangle)]
        pub extern "C" fn probe() -> i32 {
            let mut count: i32 = 0;
            while count < 3 && let false = count == 3 {
                count += 1;
            }
            if count == 3 { 42 } else { 0 }
        }
    "#;
    for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
        let object = compile_source_function::<4096, 4096, 64, 16, 64, 256>(
            source,
            "probe",
            format,
            TargetLayout::X86_64,
        )
        .expect("public frontend accepts a scalar literal pattern in a while condition");
        assert!(!object.is_empty());
    }
}

#[test]
fn let_patterns_in_statement_conditions_reach_the_object_pipeline() {
    for source in [
        r#"
            #[unsafe(no_mangle)]
            pub extern "C" fn probe() -> i32 {
                let state: i32 = 7;
                let mut answer: i32 = 40;
                if let 7 = state { answer += 2; }
                answer
            }
        "#,
        r#"
            #[unsafe(no_mangle)]
            pub extern "C" fn probe() -> i32 {
                let state: i32 = 7;
                if let 8 = state {
                    return 0;
                } else if let 7 = state {
                    return 42;
                } else {
                    return 0;
                }
            }
        "#,
    ] {
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile_source_function::<4096, 4096, 64, 16, 64, 256>(
                source,
                "probe",
                format,
                TargetLayout::X86_64,
            )
            .expect("statement condition accepts a scalar let pattern");
            assert!(!object.is_empty());
        }
    }
}

#[test]
fn scalar_const_helpers_compile_with_public_frontend_capacities() {
    for source in [
        r#"
            const fn base() -> i32 { 40 }
            const fn answer() -> i32 { base() + 2 }
            #[unsafe(no_mangle)] pub extern "C" fn probe() -> i32 { answer() }
        "#,
        r#"
            const fn ready() -> bool { true }
            #[unsafe(no_mangle)] pub extern "C" fn probe() -> i32 {
                if ready() { 42 } else { 0 }
            }
        "#,
        r#"
            const fn answer() -> i32 {
                let value: i32 = 40;
                value + 2
            }
            #[unsafe(no_mangle)] pub extern "C" fn probe() -> i32 { answer() }
        "#,
    ] {
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile_source_function::<4096, 4096, 64, 16, 64, 256>(
                source,
                "probe",
                format,
                TargetLayout::X86_64,
            )
            .expect("a scalar const helper compiles within the normal frontend capacity");
            assert!(!object.is_empty());
        }
    }
}

#[test]
fn closed_byte_const_helper_compiles_after_runtime_ascii_short_circuit() {
    let source = concat!(
        "const fn is_unreserved_ascii(byte: u8) -> bool {\n",
        "    byte.is_ascii_alphanumeric()\n",
        "}\n",
        "\n",
        "#[mrml_abi::export(version = 1)]\n",
        "pub fn constant_byte_short_circuit(byte: u8) -> bool {\n",
        "    byte.is_ascii_alphanumeric() || is_unreserved_ascii(b'A')\n",
        "}\n",
    );
    assert_eq!(source.len(), 237);
    assert_eq!(&source[209..234], "is_unreserved_ascii(b'A')");
    assert_eq!(&source[229..233], "b'A'");

    let target = TargetLayout::hosted_x86_64(HostedTargetOs::Windows);
    let object = compile_source_function::<4096, 4096, 8, 4, 8, 64>(
        source,
        "constant_byte_short_circuit",
        ObjectFormat::Coff,
        target,
    )
    .expect("a closed byte argument reaches the same-module Boolean const helper");
    assert!(!object.is_empty());
}

#[test]
fn internal_usize_percent_encoding_loop_reaches_fixed_width_facade() {
    let source = concat!(
        "fn encoded_len_without_matches(input: &str) -> usize {\n",
        "    let bytes = input.as_bytes();\n",
        "    let mut index = 0usize;\n",
        "    let mut length = 0usize;\n",
        "    while index < bytes.len() {\n",
        "        length += if bytes[index].is_ascii_alphanumeric() { 1usize } else { 3usize };\n",
        "        index += 1usize;\n",
        "    }\n",
        "    length\n",
        "}\n",
        "\n",
        "#[mrml_abi::export(version = 1)]\n",
        "pub fn encoded_len_facade(input: &str) -> u64 {\n",
        "    encoded_len_without_matches(input) as u64\n",
        "}\n",
    );
    assert_eq!(source.len(), 438);
    assert_eq!(&source[186..263], "length += if bytes[index].is_ascii_alphanumeric() { 1usize } else { 3usize };");
    assert_eq!(&source[394..435], "encoded_len_without_matches(input) as u64");
    let target = TargetLayout::hosted_x86_64(HostedTargetOs::Windows);
    let object = compile_source_function::<4096, 4096, 8, 4, 8, 64>(
        source,
        "encoded_len_facade",
        ObjectFormat::Coff,
        target,
    )
    .expect("an internal usize loop reaches a fixed-width facade");
    assert!(!object.is_empty());
}

#[test]
fn explicit_percent_encoding_whitelist_reaches_fixed_width_facade() {
    let source = concat!(
        "fn encoded_len_with_explicit_match(input: &str) -> usize {\n",
        "    let bytes = input.as_bytes();\n",
        "    let mut index = 0usize;\n",
        "    let mut length = 0usize;\n",
        "    while index < bytes.len() {\n",
        "        let byte = bytes[index];\n",
        "        length += if byte.is_ascii_alphanumeric()\n",
        "            || match byte {\n",
        "                b'-' | b'.' | b'_' | b'~' => true,\n",
        "                _ => false,\n",
        "            }\n",
        "        {\n",
        "            1usize\n",
        "        } else {\n",
        "            3usize\n",
        "        };\n",
        "        index += 1usize;\n",
        "    }\n",
        "    length\n",
        "}\n",
        "\n",
        "#[mrml_abi::export(version = 1)]\n",
        "pub fn encoded_len_explicit_match_facade(input: &str) -> u64 {\n",
        "    encoded_len_with_explicit_match(input) as u64\n",
        "}\n",
    );
    assert_eq!(source.len(), 655);
    assert_eq!(&source[190..214], "let byte = bytes[index];");
    assert_eq!(&source[236..264], "byte.is_ascii_alphanumeric()");
    assert_eq!(&source[280..385], "match byte {\n                b'-' | b'.' | b'_' | b'~' => true,\n                _ => false,\n            }");
    assert_eq!(&source[309..334], "b'-' | b'.' | b'_' | b'~'");
    assert_eq!(&source[607..652], "encoded_len_with_explicit_match(input) as u64");
    let target = TargetLayout::hosted_x86_64(HostedTargetOs::Windows);
    let object = compile_source_function::<8192, 4096, 8, 8, 8, 128>(
        source,
        "encoded_len_explicit_match_facade",
        ObjectFormat::Coff,
        target,
    )
    .expect("explicit alternatives in the byte loop reach a fixed-width facade");
    assert!(!object.is_empty());
}

#[test]
fn string_literal_methods_reach_the_object_pipeline() {
    for (source, accepted) in [
        (
            r##"#[unsafe(no_mangle)] pub extern "C" fn probe() -> i32 {
                let raw_len: usize = r#"a\nb"#.len();
                if raw_len == 4
                    && "Γö£ΓîÉ\u{1F642}".as_bytes().len() == 6
                    && b"A\xFF\0".len() == 3
                    && br"".is_empty()
                    && !b"\0".is_empty()
                { 42 } else { 0 }
            }"##,
            true,
        ),
        (
            r#"#[unsafe(no_mangle)] pub extern "C" fn probe() -> i32 {
                if "\xFF".len() == 1 { 42 } else { 0 }
            }"#,
            false,
        ),
        (
            r#"#[unsafe(no_mangle)] pub extern "C" fn probe() -> i32 {
                if b"Γö£ΓîÉ".is_empty() { 42 } else { 0 }
            }"#,
            false,
        ),
    ] {
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile_source_function::<4096, 4096, 64, 16, 64, 256>(
                source,
                "probe",
                format,
                TargetLayout::X86_64,
            );
            assert_eq!(object.is_ok(), accepted, "{source}");
        }
    }
}

#[test]
fn interleaved_statements_preserve_scalar_loops_and_loop_tail_values() {
    for source in [
        r#"
            #[unsafe(no_mangle)] pub extern "C" fn probe() -> i32 {
                let mut value: i32 = 0;
                while value < 1 { value += 1; }
                let limit: i32 = 3;
                while value < limit { value += 1; }
                if value == 3 { 42 } else { 0 }
            }
        "#,
        r#"
            #[unsafe(no_mangle)] pub extern "C" fn probe() -> i32 {
                let mut value: i32 = 0;
                while value < 1 { value += 1; }
                loop { break value + 41; }
            }
        "#,
    ] {
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile_source_function::<4096, 4096, 64, 16, 64, 256>(
                source,
                "probe",
                format,
                TargetLayout::X86_64,
            )
            .expect("interleaved loops and loop values reach the object pipeline");
            assert!(!object.is_empty());
        }
    }
}

#[test]
fn conditional_assignment_before_exhaustive_return_reaches_the_object_pipeline() {
    let source = r#"
        #[unsafe(no_mangle)]
        pub extern "C" fn probe() -> i32 {
            let state: i32 = 7;
            let mut answer: i32 = 40;
            if state == 7 { answer += 2; }
            if state == 8 {
                return 0;
            } else if state == 7 {
                return answer;
            } else {
                return 0;
            }
        }
    "#;
    for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
        let object = compile_source_function::<4096, 4096, 64, 16, 64, 256>(
            source,
            "probe",
            format,
            TargetLayout::X86_64,
        )
        .expect("the exhaustive conditional return follows the assignment");
        assert!(!object.is_empty());
    }
}

#[test]
fn scalar_helper_call_compiles_with_public_frontend_capacities() {
    let source = r#"
        fn add_two(value: i32) -> i32 { value + 2 }

        #[unsafe(no_mangle)]
        pub extern "C" fn probe() -> i32 {
            return add_two(40);
        }
    "#;
    for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
        let object = compile_source_function::<4096, 4096, 64, 16, 64, 256>(
            source,
            "probe",
            format,
            TargetLayout::X86_64,
        )
        .expect("public frontend capacities accommodate the scalar helper call");
        assert!(!object.is_empty());
    }
}

#[test]
fn byte_to_character_casts_preserve_rust_operand_types() {
    for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
        for source in [
            r#"#[unsafe(no_mangle)] pub extern "C" fn probe() -> i32 {
                if (b'*' as char) == '*' { 42 } else { 0 }
            }"#,
            r#"#[unsafe(no_mangle)] pub extern "C" fn probe() -> i32 {
                let byte: u8 = 255;
                let value: char = byte as char;
                if value == '\u{ff}' { 42 } else { 0 }
            }"#,
            r#"#[unsafe(no_mangle)] pub extern "C" fn probe() -> i32 {
                if (65 as char) == 'A' { 42 } else { 0 }
            }"#,
        ] {
            compile_source_function::<4096, 1024, 4, 4, 4, 48>(
                source,
                "probe",
                format,
                TargetLayout::X86_64,
            )
            .expect("Rust byte-to-character cast reaches object generation");
        }

        for source in [
            r#"#[unsafe(no_mangle)] pub extern "C" fn probe() -> i32 {
                if (65u16 as char) == 'A' { 42 } else { 0 }
            }"#,
            r#"#[unsafe(no_mangle)] pub extern "C" fn probe() -> i32 {
                if (256 as char) == 'A' { 42 } else { 0 }
            }"#,
        ] {
            assert!(
                compile_source_function::<4096, 1024, 4, 4, 4, 48>(
                    source,
                    "probe",
                    format,
                    TargetLayout::X86_64,
                )
                .is_err()
            );
        }
    }
}

#[test]
fn char_casts_compile_in_constant_and_runtime_paths() {
    for source in [
        r#"#[unsafe(no_mangle)] pub extern "C" fn probe() -> i32 { '*' as i32 }"#,
        r#"#[unsafe(no_mangle)] pub extern "C" fn probe(value: char) -> i8 { value as i8 }"#,
        r#"#[unsafe(no_mangle)] pub extern "C" fn probe(value: char) -> i32 {
            if value as i128 == 0x1f980i128 { 42 } else { 0 }
        }"#,
        r#"#[unsafe(no_mangle)] pub extern "C" fn probe() -> i32 {
            let value = '\u{ff}';
            if (value as i8) < 0i8 { 42 } else { 0 }
        }"#,
        r#"const VALUE: u128 = '\u{1f980}' as u128;
        #[unsafe(no_mangle)] pub extern "C" fn probe() -> i32 {
            if VALUE as u32 == 0x1f980u32 { 42 } else { 0 }
        }"#,
    ] {
        for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
            let object = compile_source_function::<4096, 1024, 4, 4, 4, 48>(
                source,
                "probe",
                format,
                TargetLayout::X86_64,
            )
            .expect("char-to-integer cast compiles");
            assert!(!object.is_empty());
        }
    }
}

#[test]
fn crate_header_and_unicode_whitespace_reach_public_frontend() {
    let source = concat!(
        "\u{feff}#!/usr/bin/env rust-script\r\n",
        "#! /* ordinary comment */ [no_std]\n",
        "#[unsafe(no_mangle)]\n",
        "pub\u{200e}extern \"C\" fn probe() -> i32 { 40\u{0085}+\u{2028}2 }",
    );
    for format in [ObjectFormat::Coff, ObjectFormat::Elf64] {
        let object = compile_source_function::<4096, 1024, 4, 4, 4, 48>(
            source,
            "probe",
            format,
            TargetLayout::X86_64,
        )
        .expect("Rust source-file trivia preserves the exported function");
        assert!(!object.is_empty());
    }
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

#[test]
fn mrml_v1_scalar_facade_has_independently_parsed_native_object_evidence() {
    let source = "#[mrml_abi::export(version = 1)] pub fn identity(value: u64) -> u64 { value }";

    let coff = compile_source_function::<1024, 128, 2, 2, 2, 16>(
        source,
        "identity",
        ObjectFormat::Coff,
        TargetLayout::X86_64,
    )
    .expect("MRML v1 scalar facade emits COFF");
    let coff = coff.bytes();
    assert_eq!(u32_at(coff, 12), 1, "one COFF symbol");
    let coff_text = u32_at(coff, 40) as usize;
    assert_eq!(coff[coff_text], 0x51, "Windows entry saves rcx");
    let coff_symbols = u32_at(coff, 8) as usize;
    assert_eq!(&coff[coff_symbols..coff_symbols + 8], b"identity");
    assert_eq!(
        i16::from_le_bytes(
            coff[coff_symbols + 12..coff_symbols + 14]
                .try_into()
                .unwrap()
        ),
        1,
        "symbol is defined in .text"
    );

    let elf = compile_source_function::<1024, 128, 2, 2, 2, 16>(
        source,
        "identity",
        ObjectFormat::Elf64,
        TargetLayout::X86_64,
    )
    .expect("MRML v1 scalar facade emits ELF");
    let elf = elf.bytes();
    let sections = u64_at(elf, 40) as usize;
    let text_section = sections + 64;
    let elf_text = u64_at(elf, text_section + 24) as usize;
    assert_eq!(elf[elf_text], 0x57, "System V entry saves rdi");
    let symbol_section = sections + 2 * 64;
    let symbols = u64_at(elf, symbol_section + 24) as usize;
    let string_section = sections + 3 * 64;
    let strings = u64_at(elf, string_section + 24) as usize;
    let function_symbol = symbols + 24;
    let name = u32_at(elf, function_symbol) as usize;
    assert_eq!(&elf[strings + name..strings + name + 8], b"identity");
    assert_eq!(
        u16::from_le_bytes(
            elf[function_symbol + 6..function_symbol + 8]
                .try_into()
                .unwrap()
        ),
        1,
        "symbol is defined in .text"
    );
}

#[test]
fn direct_byte_character_return_uses_u8() {
    let target = TargetLayout::hosted_x86_64(HostedTargetOs::Windows);
    let features = SourceFeatures::new(&[]).unwrap();

    let valid = r"pub fn sample() -> u8 { ((b'\x41')) }";
    assert_eq!(inspect_source_module::<1, 1>(valid, target, features).unwrap(), 1);

    let mismatch = r"pub fn sample() -> u16 { ((b'\x41')) }";
    let error = inspect_source_module::<1, 1>(mismatch, target, features).unwrap_err();
    assert_eq!(
        error.kind,
        CompileErrorKind::Semantic(SemanticErrorKind::IntegerLiteralReturnTypeMismatch)
    );
    let span = error.span.unwrap();
    assert_eq!(&mismatch[span.start..span.end], r"b'\x41'");
}

#[test]
fn direct_byte_character_return_rejects_char_signature() {
    let target = TargetLayout::hosted_x86_64(HostedTargetOs::Windows);
    let features = SourceFeatures::new(&[]).unwrap();

    let valid = r"pub fn sample() -> Glyph { ((b'\x41')) } type Glyph = u8;";
    assert_eq!(inspect_source_module::<2, 1>(valid, target, features).unwrap(), 2);

    let mismatch = r"pub fn sample() -> Glyph { ((b'\x41')) } type Glyph = char;";
    let error = inspect_source_module::<2, 1>(mismatch, target, features).unwrap_err();
    assert_eq!(
        error.kind,
        CompileErrorKind::Semantic(SemanticErrorKind::IntegerLiteralReturnTypeMismatch)
    );
    let span = error.span.unwrap();
    assert_eq!(&mismatch[span.start..span.end], r"b'\x41'");
}

#[test]
fn direct_character_return_uses_char() {
    let target = TargetLayout::hosted_x86_64(HostedTargetOs::Windows);
    let features = SourceFeatures::new(&[]).unwrap();

    let valid = concat!("// caf\u{00e9}\n", r"pub fn character_value() -> char { (('\u{03BB}')) }", "\n");
    assert_eq!(inspect_source_module::<1, 1>(valid, target, features).unwrap(), 1);

    let mismatch = concat!("// caf\u{00e9}\n", r"pub fn character_value() -> u8 { (('\u{03BB}')) }", "\n");
    let error = inspect_source_module::<1, 1>(mismatch, target, features).unwrap_err();
    assert_eq!(
        error.kind,
        CompileErrorKind::Semantic(SemanticErrorKind::CharacterLiteralReturnTypeMismatch)
    );
    assert_eq!(
        error.message(),
        "returned character literal type does not match the declared return type"
    );
    let span = error.span.unwrap();
    assert_eq!((span.start, span.end), (44, 54));
    assert_eq!(&mismatch[span.start..span.end], r"'\u{03BB}'");
}

#[test]
fn object_compilation_checks_direct_returns_in_unselected_functions() {
    let valid = concat!(
        "#[mrml_abi::export(version = 1)] pub fn answer(value: u64) -> u64 { value }\n",
        "pub fn helper(value: bool) -> bool { value }\n",
    );
    let invalid = concat!(
        "#[mrml_abi::export(version = 1)] pub fn answer(value: u64) -> u64 { value }\n",
        "pub fn helper(value: u8) -> bool { value }\n",
    );
    for (format, host) in [
        (ObjectFormat::Coff, HostedTargetOs::Windows),
        (ObjectFormat::Elf64, HostedTargetOs::Linux),
    ] {
        let target = TargetLayout::hosted_x86_64(host);
        let compile = |source| {
            compile_source_function::<4096, 4096, 8, 4, 8, 32>(
                source, "answer", format, target,
            )
        };
        assert!(!compile(valid).unwrap().is_empty());
        let error = compile(invalid).unwrap_err();
        assert_eq!(
            error.kind,
            CompileErrorKind::Semantic(SemanticErrorKind::ScalarParameterReturnTypeMismatch)
        );
        let span = error.span.unwrap();
        let start = invalid.rfind("value").unwrap();
        assert_eq!((span.start, span.end), (start, start + "value".len()));
    }
}

#[test]
fn object_compilation_checks_direct_call_arity_in_unselected_functions() {
    let valid = concat!(
        "#[mrml_abi::export(version = 1)] pub fn answer(value: u64) -> u64 { value }\n",
        "fn step(value: i32) -> i32 { value }\n",
        "pub fn helper() -> i32 { step(1i32) }\n",
    );
    let invalid = concat!(
        "#[mrml_abi::export(version = 1)] pub fn answer(value: u64) -> u64 { value }\n",
        "fn step(value: i32) -> i32 { value }\n",
        "pub fn helper() -> i32 { step() }\n",
    );
    let shadowing = concat!(
        "#[mrml_abi::export(version = 1)] pub fn answer(value: u64) -> u64 { value }\n",
        "fn step(value: i32) -> i32 { value }\n",
        "fn zero() -> i32 { 0 }\n",
        "pub fn helper() -> i32 { let step = zero; step() }\n",
    );
    let target = TargetLayout::hosted_x86_64(HostedTargetOs::Windows);
    let compile = |source| {
        compile_source_function::<4096, 4096, 8, 4, 8, 32>(
            source, "answer", ObjectFormat::Coff, target,
        )
    };
    let object = compile(valid).unwrap();
    assert!(!object.is_empty());
    assert_eq!(object.bytes(), compile(shadowing).unwrap().bytes());

    let error = compile(invalid).unwrap_err();
    assert_eq!(
        error.kind,
        CompileErrorKind::Semantic(SemanticErrorKind::DirectLocalCallArityMismatch {
            expected: 1,
            actual: 0,
        }),
    );
    let span = error.span.unwrap();
    assert_eq!((span.start, span.end), (138, 144));
    assert_eq!(&invalid[span.start..span.end], "step()");
}

#[test]
fn object_compilation_checks_second_named_call_argument_in_unselected_functions() {
    let valid = concat!(
        "#[mrml_abi::export(version = 1)] pub fn answer(value: u64) -> u64 { value }\n",
        "fn step(left: bool, right: u8) -> u8 { right }\n",
        "pub fn helper(first: bool, second: u8) -> u8 { step(first, second) }\n",
    );
    let invalid = valid.replace("second: u8", "second: bool");
    let target = TargetLayout::hosted_x86_64(HostedTargetOs::Windows);
    let compile = |source: &str| {
        compile_source_function::<4096, 4096, 8, 4, 8, 32>(
            source, "answer", ObjectFormat::Coff, target,
        )
    };
    assert!(!compile(valid).unwrap().is_empty());

    let error = compile(&invalid).unwrap_err();
    assert_eq!(
        error.kind,
        CompileErrorKind::Semantic(SemanticErrorKind::DirectLocalCallArgumentTypeMismatch),
    );
    let span = error.span.unwrap();
    assert_eq!((span.start, span.end), (184, 190));
    assert_eq!(&invalid[span.start..span.end], "second");
}

#[test]
fn hosted_usize_aliases_resolve_dependencies_in_their_defining_crates() {
    const SOURCE: &str = r#"use first::VALUE as LEFT;
use second::VALUE as RIGHT;

#[unsafe(no_mangle)]
pub extern "C" fn answer() -> i32 {
    (LEFT + 2usize * RIGHT) as i32
}
"#;
    const CONTROL: &str = r#"#[unsafe(no_mangle)]
pub extern "C" fn answer() -> i32 {
    67
}
"#;
    const REFERENCE: &str = "pub const VALUE: usize = NEXT;\n";

    let target = TargetLayout::hosted_x86_64(HostedTargetOs::Windows);
    let descriptor = |crate_name, source| {
        ExternalUsizeConstant::parse(crate_name, source, target).unwrap()
    };
    let descriptors = [
        descriptor("first", REFERENCE),
        descriptor("second", REFERENCE),
        descriptor("second", "pub const NEXT: usize = 18;\n"),
        descriptor("first", "pub const NEXT: usize = 31;\n"),
    ];
    let compile = |source, constants| {
        compile_hosted_source_function_with_imports::<1024, 256, 12, 4, 8, 32>(
            source,
            "answer",
            ObjectFormat::Coff,
            target,
            CodegenOptions::CHECKED,
            HostedTypeImports::default(),
            constants,
        )
        .map(|(object, _)| object)
    };

    let actual = compile(SOURCE, &descriptors).unwrap();
    let expected = compile(CONTROL, &[]).unwrap();
    assert_eq!(actual.bytes(), expected.bytes());

    // Retain second::NEXT while removing only first::NEXT.
    let error = compile(SOURCE, &descriptors[..3]).unwrap_err();
    assert_eq!(
        error.kind,
        CompileErrorKind::Parse(ParseErrorKind::UnresolvedExternalConstantDependency),
    );
    assert_eq!(error.span, None);
}

#[test]
fn av1_bits_required_compiles_with_runtime_argument() {
    assert_av1_helper_compiles(
        "fn bits_required(value: u32) -> u8 {",
        concat!(
            "\n#[mrml_abi::export(version = 1)]\n",
            "pub fn av1_bits_required_probe(value: u32) -> u8 {\n",
            "    bits_required(value)\n",
            "}\n",
        ),
        "av1_bits_required_probe",
    );
}

#[test]
fn av1_tile_log2_compiles_with_runtime_arguments() {
    assert_av1_helper_compiles(
        "fn tile_log2(block_size: u32, target: u32) -> u32 {",
        concat!(
            "\n#[mrml_abi::export(version = 1)]\n",
            "pub fn av1_tile_log2_probe(block_size: u32, target: u32) -> u32 {\n",
            "    tile_log2(block_size, target)\n",
            "}\n",
        ),
        "av1_tile_log2_probe",
    );
}

fn assert_av1_helper_compiles(signature: &str, export: &str, symbol: &str) {
    let encoder = include_str!("../../../libraries/av1/src/encoder.rs");
    let object = compile_av1_helper(encoder, signature, export, symbol);
    assert_eq!(
        mrml_rustc::x86_64_coff_text_fragment_count(object.bytes()).unwrap(),
        1,
    );
    let inventory = mrml_rustc::inventory_x86_64_coff_symbols(object.bytes()).unwrap();
    let mut symbols = inventory.symbols();
    let definition = symbols.next().expect("COFF export").unwrap();
    assert_eq!(definition.name, symbol);
    assert_eq!(definition.kind, mrml_rustc::CoffObjectSymbolKind::Definition);
    assert!(symbols.next().is_none());
}

#[test]
fn av1_mi_dimension_folds_closed_alignment_inputs() {
    use mrml_rustc::{
        LinkDefinition, LinkDefinitionTarget, LinkRelocation, LinkRelocationTarget,
        MAX_LINK_DEFINITIONS, MAX_LINK_RELOCATIONS, decode_x86_64_coff_with_definitions,
    };

    const SYMBOL: &str = "av1_mi_dimension_probe";
    const EXPORT: &str = concat!(
        "\nconst PACKED_MI_DIMENSIONS: u32 =\n",
        "    mi_dimension(0u32)\n",
        "    | (mi_dimension(7u32) << 8)\n",
        "    | (mi_dimension(8u32) << 16)\n",
        "    | (mi_dimension(9u32) << 24);\n",
        "\n#[unsafe(no_mangle)]\n",
        "pub extern \"C\" fn av1_mi_dimension_probe() -> u32 {\n",
        "    PACKED_MI_DIMENSIONS\n",
        "}\n",
    );
    let av1 = include_str!("../../../libraries/av1/src/lib.rs");
    let object = compile_av1_helper(
        av1,
        "const fn mi_dimension(pixels: u32) -> u32 {",
        EXPORT,
        SYMBOL,
    );
    let mut relocations = [LinkRelocation {
        offset: 0,
        target: LinkRelocationTarget::Symbol("unused"),
        addend: 0,
    }; MAX_LINK_RELOCATIONS];
    let mut definitions = [LinkDefinition {
        symbol: "unused",
        target: LinkDefinitionTarget::Text(0),
    }; MAX_LINK_DEFINITIONS];
    let output =
        decode_x86_64_coff_with_definitions(object.bytes(), &mut relocations, &mut definitions)
            .expect("a Windows x86-64 COFF object with one text fragment");
    assert_eq!(output.symbol, SYMBOL);
    assert!(output.additional_definitions.is_empty());
    assert!(output.relocations.is_empty());
    let LinkDefinitionTarget::Text(entry) = output.symbol_target else {
        panic!("expected a defined text symbol");
    };

    // The x86-64 constant-return path emits MOV RAX, imm64 followed by RET.
    let Some([0x48, 0xb8, immediate @ .., 0xc3]) = output.text.get(entry..) else {
        panic!("expected an x86-64 immediate return at the decoded entry");
    };
    let value = u64::from_le_bytes(immediate.try_into().expect("64-bit return immediate"));
    assert_eq!(value, 0x0402_0200);
}

fn compile_av1_helper(
    module: &str,
    signature: &str,
    export: &str,
    symbol: &str,
) -> mrml_rustc::ObjectFile<4096> {
    let mut lines = module.lines();
    let first_line = lines
        .find(|line| *line == signature)
        .expect("AV1 helper signature");

    let mut source_bytes = [0; 512];
    let mut length = 0;
    let mut append = |part: &str| {
        let end = length + part.len();
        source_bytes
            .get_mut(length..end)
            .expect("AV1 compile probe fits the source buffer")
            .copy_from_slice(part.as_bytes());
        length = end;
    };
    append(first_line);
    append("\n");
    loop {
        let line = lines.next().expect("AV1 helper closing brace");
        append(line);
        append("\n");
        if line == "}" {
            break;
        }
    }
    assert!(!lines.any(|line| line == signature));
    append(export);

    let source = core::str::from_utf8(&source_bytes[..length]).unwrap();
    compile_source_function::<4096, 4096, 8, 4, 8, 64>(
        source,
        symbol,
        ObjectFormat::Coff,
        TargetLayout::hosted_x86_64(HostedTargetOs::Windows),
    )
    .expect("the unchanged AV1 helper compiles")
}

#[test]
fn object_compilation_rejects_mutable_binding_of_a_module_constant() {
    let body = "#[unsafe(no_mangle)] pub extern \"C\" fn answer(input: u8) -> u8 { let mut OFFSET: u8 = input; let copy: u8 = OFFSET; copy }";
    let compile = |source: &str| compile_source_function::<4096, 2048, 8, 8, 8, 32>(
        source, "answer", ObjectFormat::Coff, TargetLayout::X86_64,
    );
    let mut positive = [0; 256];
    let prefix = "const OTHER_: u8 = 1u8; ";
    let source_len = prefix.len() + body.len();
    positive[..prefix.len()].copy_from_slice(prefix.as_bytes());
    positive[prefix.len()..source_len].copy_from_slice(body.as_bytes());
    assert!(compile(core::str::from_utf8(&positive[..source_len]).unwrap()).is_ok());

    positive[6..12].copy_from_slice(b"OFFSET");
    let source = core::str::from_utf8(&positive[..source_len]).unwrap();
    let error = compile(source).unwrap_err();
    assert_eq!(
        error.kind,
        CompileErrorKind::Semantic(SemanticErrorKind::MutableBindingShadowsConstant),
    );
    let span = error.span.unwrap();
    assert_eq!(span.start, source.find("let mut OFFSET").unwrap() + "let mut ".len());
    assert_eq!(&source[span.start..span.end], "OFFSET");
}

#[test]
fn object_compilation_rejects_a_constant_pattern_in_an_exported_parameter() {
    let valid = concat!(
        "const OTHER_: u8 = 1u8;\n\n",
        "#[unsafe(no_mangle)]\n",
        "pub extern \"C\" fn answer(OFFSET: u8) -> u8 {\n",
        "    OFFSET\n",
        "}\n",
    );
    let invalid = concat!(
        "const OFFSET: u8 = 1u8;\n\n",
        "#[unsafe(no_mangle)]\n",
        "pub extern \"C\" fn answer(OFFSET: u8) -> u8 {\n",
        "    OFFSET\n",
        "}\n",
    );
    let compile = |source: &str| {
        compile_source_function::<4096, 2048, 8, 8, 8, 32>(
            source,
            "answer",
            ObjectFormat::Coff,
            TargetLayout::hosted_x86_64(HostedTargetOs::Windows),
        )
    };
    let object = compile(valid).unwrap();
    assert_eq!(object.bytes().len(), 96);
    let error = compile(invalid).unwrap_err();
    assert_eq!(
        error.kind,
        CompileErrorKind::Semantic(SemanticErrorKind::UnsupportedParameterPattern),
    );
    let span = error.span.unwrap();
    assert_eq!((span.start, span.end), (71, 81));
    assert_eq!(&invalid[span.start..span.end], "OFFSET: u8");
}

#[test]
fn object_compilation_checks_aliased_array_argument_length() {
    let valid = concat!(
        "type Words = [u16; 3];\n",
        "fn sum(values: Words) -> u16 {\n",
        "    values[0] + values[1] + values[2]\n",
        "}\n",
        "\n",
        "#[unsafe(no_mangle)]\n",
        "pub extern \"C\" fn answer(first: u16, second: u16, third: u16) -> u16 {\n",
        "    sum([first, second, third])\n",
        "}\n",
    );
    let short = concat!(
        "type Words = [u16; 3];\n",
        "fn sum(values: Words) -> u16 {\n",
        "    values[0] + values[1] + values[2]\n",
        "}\n",
        "\n",
        "#[unsafe(no_mangle)]\n",
        "pub extern \"C\" fn answer(first: u16, second: u16, third: u16) -> u16 {\n",
        "    sum([first, second])\n",
        "}\n",
    );
    let compile = |source: &str| {
        compile_source_function::<4096, 2048, 8, 8, 8, 256>(
            source,
            "answer",
            ObjectFormat::Coff,
            TargetLayout::hosted_x86_64(HostedTargetOs::Windows),
        )
    };

    let object = compile(valid).unwrap();
    assert_eq!(object.bytes().len(), 285);
    let error = compile(short).unwrap_err();
    assert_eq!(
        error.kind,
        CompileErrorKind::Codegen(mrml_rustc::CodegenErrorKind::ArrayArgumentLengthMismatch),
    );
    let span = error.span.unwrap();
    assert_eq!((span.start, span.end), (195, 210));
    assert_eq!(&short[span.start..span.end], "[first, second]");
}

#[test]
fn object_compilation_reports_constant_array_read_bounds() {
    let valid = concat!(
        "#[unsafe(no_mangle)]\n",
        "pub extern \"C\" fn answer(first: u64, second: u64) -> u64 {\n",
        "    let values = [first, second];\n",
        "    values[1usize]\n",
        "}\n",
    );
    let invalid = concat!(
        "#[unsafe(no_mangle)]\n",
        "pub extern \"C\" fn answer(first: u64, second: u64) -> u64 {\n",
        "    let values = [first, second];\n",
        "    values[2usize]\n",
        "}\n",
    );
    let unrelated = concat!(
        "#[unsafe(no_mangle)]\n",
        "pub extern \"C\" fn answer(first: u64, second: u64) -> u64 {\n",
        "    let values = [first, second];\n",
        "    missing(first)\n",
        "}\n",
    );
    let compile = |source: &str| {
        compile_source_function::<4096, 2048, 8, 8, 8, 256>(
            source,
            "answer",
            ObjectFormat::Coff,
            TargetLayout::hosted_x86_64(HostedTargetOs::Windows),
        )
    };

    assert_eq!(compile(valid).unwrap().bytes().len(), 132);
    let error = compile(invalid).unwrap_err();
    assert_eq!(
        error.kind,
        CompileErrorKind::Codegen(mrml_rustc::CodegenErrorKind::ConstantArrayReadIndexOutOfBounds),
    );
    assert_eq!(error.message(), "constant array index is out of bounds");
    let span = error.span.unwrap();
    assert_eq!((span.start, span.end), (125, 131));
    assert_eq!(&invalid[span.start..span.end], "2usize");

    let error = compile(unrelated).unwrap_err();
    assert_eq!(error.message(), "machine-code generation failed");
}

#[test]
fn percent_encoding_nibble_composition_compiles_with_runtime_arguments() {
    const SIGNATURE: &str =
        "pub fn decode_to<'a>(input: &str, output: &'a mut [u8]) -> Result<&'a str, DecodeToError> {";
    const EXPRESSION: &str = "high << 4 | low";
    const SYMBOL: &str = "percent_encoding_combine_nibbles_probe";
    const PREFIX: &str = concat!(
        "#[mrml_abi::export(version = 1)]\n",
        "pub fn percent_encoding_combine_nibbles_probe(high: u8, low: u8) -> u8 {\n",
        "    ",
    );
    const SUFFIX: &str = "\n}\n";

    let module = include_str!("../../../libraries/percent-encoding/src/lib.rs");
    let mut lines = module.lines();
    lines
        .find(|line| *line == SIGNATURE)
        .expect("percent-encoding decode_to signature");
    let expression = lines
        .take_while(|line| *line != "}")
        .find_map(|line| line.trim().strip_prefix("output[written] = "))
        .and_then(|assignment| assignment.strip_suffix(';'))
        .expect("decode_to nibble assignment");
    assert_eq!(expression, EXPRESSION);

    // Compile only the assignment expression with two runtime nibble inputs.
    let mut source_bytes = [0; PREFIX.len() + EXPRESSION.len() + SUFFIX.len()];
    let (prefix, rest) = source_bytes.split_at_mut(PREFIX.len());
    let (body, suffix) = rest.split_at_mut(EXPRESSION.len());
    prefix.copy_from_slice(PREFIX.as_bytes());
    body.copy_from_slice(expression.as_bytes());
    suffix.copy_from_slice(SUFFIX.as_bytes());
    let source = core::str::from_utf8(&source_bytes).unwrap();

    let object = compile_source_function::<4096, 4096, 8, 4, 8, 64>(
        source,
        SYMBOL,
        ObjectFormat::Coff,
        TargetLayout::hosted_x86_64(HostedTargetOs::Windows),
    )
    .expect("the percent-encoding nibble expression compiles");
    assert_eq!(
        mrml_rustc::x86_64_coff_text_fragment_count(object.bytes()).unwrap(),
        1,
    );
    let inventory = mrml_rustc::inventory_x86_64_coff_symbols(object.bytes()).unwrap();
    let mut symbols = inventory.symbols();
    let definition = symbols.next().expect("COFF export").unwrap();
    assert_eq!(definition.name, SYMBOL);
    assert_eq!(definition.kind, mrml_rustc::CoffObjectSymbolKind::Definition);
    assert!(symbols.next().is_none());
}
