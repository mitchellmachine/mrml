//! Developer demonstration of two interleaved in-memory Windows console sessions.

#![forbid(unsafe_code)]

use std::io::Read;

use mrml_windows_compat::{
    ConsoleFixture, FixtureError, STD_OUTPUT_HANDLE,
    hosted::{HostedConsole, STD_ERROR_HANDLE, StdinRead},
};

const STD_INPUT_SELECTOR: u32 = (-10_i32) as u32;

fn check_closed_stdout_drains_while_stderr_remains_open() -> Result<(), FixtureError> {
    let mut out = [b'.'; 3];
    let mut err = [b'.'; 3];
    let mut console = HostedConsole::with_stdin(b"ab", Some(&mut out), Some(&mut err))?;
    let input = console.stdin_handle()?;
    let output = console.get_std_handle(STD_OUTPUT_HANDLE)?;
    let diagnostic = console.get_std_handle(STD_ERROR_HANDLE)?;

    let mut copied = [0; 2];
    assert_eq!(console.read_stdin(input, &mut copied)?, StdinRead::Bytes(2));
    assert_eq!(console.read_stdin(input, &mut copied)?, StdinRead::Eof);
    assert_eq!(console.write_prefix(output, &copied)?, 2);
    console.close_output(output)?;
    assert_eq!(console.write_prefix(diagnostic, b":")?, 1);

    let mut byte = [0];
    let mut stdout = console.stdout();
    assert_eq!(stdout.read(&mut copied).unwrap(), 2);
    assert_eq!(copied, *b"ab");
    assert_eq!(stdout.read(&mut byte).unwrap(), 0);

    let mut stderr = console.stderr().unwrap();
    assert_eq!(stderr.read(&mut byte).unwrap(), 1);
    assert_eq!(byte, *b":");
    assert_eq!(stderr.read(&mut byte).unwrap(), 0);
    assert_eq!(console.exit_status(), None);

    // Exhausting a borrowed prefix leaves the open stream available to its writer.
    assert_eq!(console.write_prefix(diagnostic, b"!")?, 1);
    assert_eq!(
        console.write_prefix(output, b"x"),
        Err(FixtureError::InvalidHandle)
    );
    console.exit_process(0x8000_0103)?;

    let mut stderr = console.stderr().unwrap();
    assert_eq!(stderr.read(&mut byte).unwrap(), 1);
    assert_eq!(byte, *b":");
    assert_eq!(console.exit_status(), Some(0x8000_0103));
    assert_eq!(stderr.read(&mut byte).unwrap(), 1);
    assert_eq!(byte, *b"!");
    assert_eq!(stderr.read(&mut byte).unwrap(), 0);
    assert_eq!(console.exit_status(), Some(0x8000_0103));
    assert_eq!(console.stdout(), b"ab");
    Ok(())
}

fn main() -> Result<(), FixtureError> {
    check_closed_stdout_drains_while_stderr_remains_open()?;
    let mut first_stdout = [0; 5];
    let mut first_stderr = [0; 2];
    let mut second_stdout = [0; 6];
    let mut second_stderr = [0; 3];
    let mut first =
        HostedConsole::with_stdin(b"alpha\n", Some(&mut first_stdout), Some(&mut first_stderr))?;
    let mut second = HostedConsole::with_stdin(
        b"ready\n",
        Some(&mut second_stdout),
        Some(&mut second_stderr),
    )?;
    let first_input = first.stdin_handle()?;
    let first_output = first.get_std_handle(STD_OUTPUT_HANDLE)?;
    let first_diagnostic = first.get_std_handle(STD_ERROR_HANDLE)?;
    let second_input = second.stdin_handle()?;
    let second_output = second.get_std_handle(STD_OUTPUT_HANDLE)?;
    let second_diagnostic = second.get_std_handle(STD_ERROR_HANDLE)?;

    assert_eq!(
        second.get_std_handle(STD_INPUT_SELECTOR),
        Err(FixtureError::UnsupportedSelector)
    );

    let mut first_chunk = [0; 4];
    let mut second_chunk = [0; 4];
    assert_eq!(
        first.read_stdin(first_input, &mut first_chunk)?,
        StdinRead::Bytes(4)
    );
    assert_eq!(first.write_prefix(first_output, &first_chunk)?, 4);
    assert_eq!(first.write_prefix(first_diagnostic, b"warn")?, 2);
    assert_eq!(first.write_prefix(first_diagnostic, b"rn")?, 0);

    // The other session makes progress while the first diagnostic is full.
    assert_eq!(
        second.read_stdin(second_input, &mut second_chunk[..2])?,
        StdinRead::Bytes(2)
    );
    assert_eq!(second.write_prefix(second_output, &second_chunk[..2])?, 2);
    assert_eq!(second.write_prefix(second_diagnostic, b"ok\n")?, 3);

    assert_eq!(
        first.read_stdin(first_input, &mut first_chunk)?,
        StdinRead::Bytes(2)
    );
    let accepted = first.write_prefix(first_output, &first_chunk[..2])?;
    assert_eq!(accepted, 1);
    assert_eq!(
        first.write_prefix(first_output, &first_chunk[accepted..2])?,
        0
    );
    assert_eq!(
        first.read_stdin(first_input, &mut first_chunk)?,
        StdinRead::Eof
    );
    assert_eq!(
        first.read_stdin(first_input, &mut first_chunk)?,
        StdinRead::Eof
    );
    assert_eq!(first.exit_status(), None);
    first.exit_process(37)?;
    assert_eq!(second.exit_status(), None);

    assert_eq!(
        second.read_stdin(second_input, &mut second_chunk)?,
        StdinRead::Bytes(4)
    );
    assert_eq!(second.write_prefix(second_output, &second_chunk)?, 4);
    assert_eq!(
        second.read_stdin(second_input, &mut second_chunk)?,
        StdinRead::Eof
    );
    assert_eq!(second.exit_status(), None);
    second.exit_process(0x8000_0025)?;

    let mut stdout_only = [0; 1];
    let standard = ConsoleFixture::new(Some(&mut stdout_only))?;
    standard.get_std_handle(STD_OUTPUT_HANDLE)?;
    for selector in [STD_INPUT_SELECTOR, STD_ERROR_HANDLE] {
        assert_eq!(
            standard.get_std_handle(selector),
            Err(FixtureError::UnsupportedSelector)
        );
    }

    let ungranted = HostedConsole::new(None, None)?;
    assert_eq!(
        ungranted.stdin_handle(),
        Err(FixtureError::ConsoleNotGranted)
    );
    assert_eq!(
        ungranted.get_std_handle(STD_ERROR_HANDLE),
        Err(FixtureError::UnsupportedSelector)
    );

    assert_eq!(first.stdout(), b"alpha");
    assert_eq!(first.stderr(), Some(&b"wa"[..]));
    assert_eq!(first.exit_status(), Some(37));
    assert_eq!(second.stdout(), b"ready\n");
    assert_eq!(second.stderr(), Some(&b"ok\n"[..]));
    assert_eq!(second.exit_status(), Some(0x8000_0025));

    println!(
        "session A: read 4+2, stable EOF, stdout {:?}, stderr {:?}, exit {:#010x}",
        String::from_utf8_lossy(first.stdout()),
        first
            .stderr()
            .map(String::from_utf8_lossy)
            .expect("granted stderr"),
        first.exit_status().expect("modeled exit")
    );
    println!(
        "session B: read 2+4, EOF, stdout {:?}, stderr {:?}, exit {:#010x}",
        String::from_utf8_lossy(second.stdout()),
        second
            .stderr()
            .map(String::from_utf8_lossy)
            .expect("granted stderr"),
        second.exit_status().expect("modeled exit")
    );
    println!("no hosted stdin or stderr grant: refused");
    println!("guest numeric stdin and stderr selectors: unsupported");
    Ok(())
}
