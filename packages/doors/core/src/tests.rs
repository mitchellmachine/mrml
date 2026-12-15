use super::*;

#[test]
fn resolves_only_the_three_named_fixture_imports() {
    assert_eq!(
        resolve_named_import(b"KERNEL32.dll", b"GetStdHandle"),
        Some(ConsoleImport::GetStdHandle)
    );
    assert_eq!(
        resolve_named_import(b"kernel32.dll", b"WriteFile"),
        Some(ConsoleImport::WriteFile)
    );
    assert_eq!(
        resolve_named_import(b"kernel32.dll", b"ExitProcess"),
        Some(ConsoleImport::ExitProcess)
    );
    for (module, name) in [
        (&b"kernel32.dll"[..], &b"ReadFile"[..]),
        (b"kernel32.dll", b"writefile"),
        (b"kernelbase.dll", b"WriteFile"),
        (b"kernel32.dll\0", b"WriteFile"),
        (b"kernel32.dll", b"WriteFile\0tail"),
        (b"kernel32.dll", b""),
    ] {
        assert_eq!(resolve_named_import(module, name), None);
    }
}

#[test]
fn reproduces_the_synthetic_console_run() {
    let expected = b"MRML PE console fixture\r\n";
    let text = "console.exe \"sample Ω\" \"\"";
    let mut input = [0; 32];
    for (slot, unit) in input.iter_mut().zip(text.encode_utf16()) {
        *slot = unit;
    }
    let mut buffer = [0; 64];
    let mut fixture = ConsoleFixture::with_command_line(
        Some(&mut buffer),
        &input[..=text.encode_utf16().count()],
    )
    .unwrap();
    input.fill(0);
    {
        let mut args = fixture.command_line().unwrap().args();
        for expected in ["console.exe", "sample Ω", ""] {
            assert!(
                args.next()
                    .unwrap()
                    .iter()
                    .copied()
                    .eq(expected.encode_utf16())
            );
        }
        assert_eq!(args.next(), None);
    }
    let stdout = fixture.get_std_handle(STD_OUTPUT_HANDLE).unwrap();
    assert_eq!(fixture.get_std_handle(STD_OUTPUT_HANDLE), Ok(stdout));
    assert_eq!(fixture.exit_status(), None);
    assert_eq!(fixture.write_file(stdout, expected), Ok(expected.len()));
    assert_eq!(fixture.output(), expected);
    assert_eq!(fixture.exit_process(37), Ok(()));
    assert_eq!(fixture.exit_status(), Some(37));
    assert_eq!(
        fixture.get_std_handle(STD_OUTPUT_HANDLE),
        Err(FixtureError::Exited)
    );
    assert_eq!(fixture.write_file(stdout, b"x"), Err(FixtureError::Exited));
    assert_eq!(fixture.exit_process(0), Err(FixtureError::Exited));
    assert_eq!(fixture.exit_status(), Some(37));
    assert_eq!(fixture.output(), expected);
}

#[test]
fn invalid_startup_input_preserves_output_and_valid_input_grants_no_console() {
    let mut output = [b'!'; 4];
    assert_eq!(
        ConsoleFixture::with_command_line(Some(&mut output), &[0x61, 0, 0x62, 0]).err(),
        Some(FixtureStartError::CommandLine(
            CommandLineError::EmbeddedNul
        ))
    );
    assert_eq!(output, [b'!'; 4]);

    let fixture = ConsoleFixture::with_command_line(None, &[0x61, 0]).unwrap();
    assert_eq!(
        fixture.command_line().unwrap().args().next(),
        Some(&[0x61][..])
    );
    assert_eq!(
        fixture.get_std_handle(STD_OUTPUT_HANDLE),
        Err(FixtureError::ConsoleNotGranted)
    );
}

#[test]
fn refuses_ungranted_console_and_unsupported_selectors() {
    let mut buffer = [0; 1];
    let owner = ConsoleFixture::new(Some(&mut buffer)).unwrap();
    assert!(owner.command_line().is_none());
    for selector in [(-10_i32) as u32, (-12_i32) as u32, 0] {
        assert_eq!(
            owner.get_std_handle(selector),
            Err(FixtureError::UnsupportedSelector)
        );
    }
    let mut denied = ConsoleFixture::new(None).unwrap();
    assert_eq!(
        denied.get_std_handle(STD_OUTPUT_HANDLE),
        Err(FixtureError::ConsoleNotGranted)
    );
    let foreign = owner.get_std_handle(STD_OUTPUT_HANDLE).unwrap();
    assert_eq!(
        denied.write_file(foreign, b"x"),
        Err(FixtureError::InvalidHandle)
    );
    assert_eq!(denied.output(), b"");
    assert_eq!(denied.exit_process(0), Ok(()));
}

#[test]
fn refuses_live_sibling_and_retired_instance_handles() {
    let mut first_buffer = [0; 1];
    let mut second_buffer = [0; 1];
    let first_stdout = {
        let mut first = ConsoleFixture::new(Some(&mut first_buffer)).unwrap();
        let mut second = ConsoleFixture::new(Some(&mut second_buffer)).unwrap();
        let first_stdout = first.get_std_handle(STD_OUTPUT_HANDLE).unwrap();
        let second_stdout = second.get_std_handle(STD_OUTPUT_HANDLE).unwrap();

        assert_eq!(
            first.write_file(second_stdout, b"x"),
            Err(FixtureError::InvalidHandle)
        );
        assert_eq!(
            second.write_file(first_stdout, b"x"),
            Err(FixtureError::InvalidHandle)
        );
        assert_eq!(first.write_file(first_stdout, b"a"), Ok(1));
        assert_eq!(second.write_file(second_stdout, b"b"), Ok(1));
        assert_eq!(first.output(), b"a");
        assert_eq!(second.output(), b"b");
        assert_eq!(first.exit_process(0), Ok(()));
        first_stdout
    };

    let mut replacement = ConsoleFixture::new(Some(&mut first_buffer)).unwrap();
    assert_eq!(
        replacement.write_file(first_stdout, b"x"),
        Err(FixtureError::InvalidHandle)
    );
    assert_eq!(replacement.output(), b"");
}

#[test]
fn bounds_cumulative_output_by_the_grant_and_preserves_it_on_refusal() {
    let mut buffer = [b'!'; 5];
    let mut fixture = ConsoleFixture::new(Some(&mut buffer)).unwrap();
    let stdout = fixture.get_std_handle(STD_OUTPUT_HANDLE).unwrap();

    assert_eq!(fixture.write_file(stdout, b"abc"), Ok(3));
    assert_eq!(
        fixture.write_file(stdout, b"def"),
        Err(FixtureError::OutputLimit)
    );
    assert_eq!(fixture.output(), b"abc");
    assert_eq!(fixture.write_file(stdout, b"de"), Ok(2));
    assert_eq!(fixture.write_file(stdout, b""), Ok(0));
    assert_eq!(
        fixture.write_file(stdout, b"f"),
        Err(FixtureError::OutputLimit)
    );
    assert_eq!(fixture.output(), b"abcde");
}

#[test]
fn bounds_output_even_when_the_grant_is_larger_than_the_fixture_profile() {
    let mut buffer = [b'!'; MAX_CONSOLE_BYTES + 1];
    let mut fixture = ConsoleFixture::new(Some(&mut buffer)).unwrap();
    let stdout = fixture.get_std_handle(STD_OUTPUT_HANDLE).unwrap();
    let full = [b'x'; MAX_CONSOLE_BYTES];

    assert_eq!(fixture.write_file(stdout, &full), Ok(MAX_CONSOLE_BYTES));
    assert_eq!(
        fixture.write_file(stdout, b"x"),
        Err(FixtureError::OutputLimit)
    );
    assert_eq!(fixture.output(), full);
    assert_eq!(buffer[MAX_CONSOLE_BYTES], b'!');
}

#[test]
fn hosted_stdout_prefix_counts_only_accepted_bytes() {
    let mut output = [b'.'; 4];
    let mut fixture = ConsoleFixture::new(Some(&mut output)).unwrap();
    let stdout = fixture.get_std_handle(STD_OUTPUT_HANDLE).unwrap();
    assert_eq!(
        fixture.write_file(stdout, b"hello"),
        Err(FixtureError::OutputLimit)
    );
    assert!(fixture.output().is_empty());

    assert_eq!(fixture.write_stdout_prefix(stdout, b""), Ok(0));
    assert_eq!(fixture.write_stdout_prefix(stdout, b"hello"), Ok(4));
    assert_eq!(fixture.write_stdout_prefix(stdout, b"o"), Ok(0));
    assert_eq!(fixture.write_stdout_prefix(stdout, b""), Ok(0));
    assert_eq!(fixture.output(), b"hell");
}

#[test]
fn hosted_stdout_prefix_respects_the_fixture_ceiling() {
    let mut output = [b'.'; MAX_CONSOLE_BYTES + 1];
    let mut fixture = ConsoleFixture::new(Some(&mut output)).unwrap();
    let stdout = fixture.get_std_handle(STD_OUTPUT_HANDLE).unwrap();
    let prefix = [b'x'; MAX_CONSOLE_BYTES - 1];
    assert_eq!(fixture.write_file(stdout, &prefix), Ok(prefix.len()));

    assert_eq!(fixture.write_stdout_prefix(stdout, b"yz"), Ok(1));
    assert_eq!(fixture.write_stdout_prefix(stdout, b"z"), Ok(0));
    assert_eq!(fixture.output().len(), MAX_CONSOLE_BYTES);
    assert_eq!(fixture.output()[MAX_CONSOLE_BYTES - 1], b'y');
    assert_eq!(output[MAX_CONSOLE_BYTES], b'.');
}

#[test]
fn hosted_stdout_prefix_preserves_stream_and_lifetime_refusals() {
    let mut output = [b'.'; 2];
    let mut fixture = ConsoleFixture::new(Some(&mut output)).unwrap();
    let stdout = fixture.get_std_handle(STD_OUTPUT_HANDLE).unwrap();
    let std_error_handle = (-12_i32) as u32;
    assert_eq!(
        fixture.get_std_handle(std_error_handle),
        Err(FixtureError::UnsupportedSelector)
    );
    assert_eq!(fixture.write_stdout_prefix(stdout, b"ab"), Ok(2));
    assert_eq!(fixture.exit_process(37), Ok(()));
    assert_eq!(
        fixture.write_stdout_prefix(stdout, b""),
        Err(FixtureError::Exited)
    );
    assert_eq!(
        fixture.write_stdout_prefix(stdout, b"c"),
        Err(FixtureError::Exited)
    );
    assert_eq!(fixture.output(), b"ab");
    assert_eq!(fixture.exit_status(), Some(37));
}
