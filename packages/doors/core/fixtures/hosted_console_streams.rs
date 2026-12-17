//! Developer demonstration of separately granted hosted Windows stdout and stderr.

#![forbid(unsafe_code)]

use std::io::Read;

use mrml_windows_compat::{
    FixtureError, STD_OUTPUT_HANDLE,
    hosted::{HostedConsole, STD_ERROR_HANDLE, StdinHandle, StdinRead, StdinState},
};

fn write_request(
    console: &mut HostedConsole<'_>,
    selector: u32,
    payload: &[u8],
) -> Result<(usize, usize), FixtureError> {
    let handle = console.get_std_handle(selector)?;
    let written = console.write_prefix(handle, payload)?;
    let retry = console.write_prefix(handle, &payload[written..])?;
    Ok((written, retry))
}

fn report(
    label: &str,
    output: &[u8],
    offered: usize,
    (written, retry): (usize, usize),
) -> Result<(), &'static str> {
    let text = core::str::from_utf8(output).map_err(|_| "console bytes are not UTF-8")?;
    println!("{label}: {text:?}, accepted {written}/{offered}, retry {retry}");
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DrainSummary {
    stdin_at_exit: StdinState,
    stdout_remaining: usize,
    stderr_remaining: Option<usize>,
    exit_status: u32,
}

struct SessionDrain<'a> {
    stdin_at_exit: StdinState,
    stdout: &'a [u8],
    stderr: Option<&'a [u8]>,
    exit_status: u32,
}

impl<'a> SessionDrain<'a> {
    fn finish_at_input_eof(
        session: &'a mut HostedConsole<'_>,
        input: StdinHandle,
        exit_status: u32,
    ) -> Result<Option<Self>, FixtureError> {
        let stdin_at_exit = session.stdin_state(input)?;
        if stdin_at_exit != StdinState::Eof {
            return Ok(None);
        }
        session.exit_process(exit_status)?;
        Ok(Some(Self {
            stdin_at_exit,
            stdout: session.stdout(),
            stderr: session.stderr(),
            exit_status: session.exit_status().expect("accepted modeled exit"),
        }))
    }

    fn summary(&self) -> DrainSummary {
        DrainSummary {
            stdin_at_exit: self.stdin_at_exit,
            stdout_remaining: self.stdout.len(),
            stderr_remaining: self.stderr.map(<[u8]>::len),
            exit_status: self.exit_status,
        }
    }
}

fn check_drain_summary() -> Result<(), FixtureError> {
    let mut stdout = [0; 1];
    let mut stderr = [0; 3];
    let mut session = HostedConsole::with_stdin(b"i", Some(&mut stdout), Some(&mut stderr))?;
    let input = session.stdin_handle()?;
    let output = session.get_std_handle(STD_OUTPUT_HANDLE)?;
    let diagnostic = session.get_std_handle(STD_ERROR_HANDLE)?;
    let status = 0x8000_0103;

    assert!(SessionDrain::finish_at_input_eof(&mut session, input, status)?.is_none());
    assert_eq!(session.exit_status(), None);
    let mut byte = [0];
    assert_eq!(session.read_stdin(input, &mut byte)?, StdinRead::Bytes(1));
    assert_eq!(byte, *b"i");
    assert_eq!(session.read_stdin(input, &mut byte)?, StdinRead::Eof);
    assert_eq!(session.write_prefix(output, b"o")?, 1);
    assert_eq!(session.write_prefix(diagnostic, b"err")?, 3);

    let mut drain = SessionDrain::finish_at_input_eof(&mut session, input, status)?.unwrap();
    let initial = DrainSummary {
        stdin_at_exit: StdinState::Eof,
        stdout_remaining: 1,
        stderr_remaining: Some(3),
        exit_status: status,
    };
    assert_eq!(drain.summary(), initial);
    drain.stdout.read_exact(&mut byte).unwrap();
    assert_eq!(byte, *b"o");
    drain
        .stderr
        .as_mut()
        .unwrap()
        .read_exact(&mut byte)
        .unwrap();
    assert_eq!(byte, *b"e");
    assert_eq!(
        drain.summary(),
        DrainSummary {
            stdout_remaining: 0,
            stderr_remaining: Some(2),
            ..initial
        }
    );

    let mut tail = [0; 2];
    drain
        .stderr
        .as_mut()
        .unwrap()
        .read_exact(&mut tail)
        .unwrap();
    assert_eq!(tail, *b"rr");
    assert_eq!(
        drain.summary(),
        DrainSummary {
            stdout_remaining: 0,
            stderr_remaining: Some(0),
            ..initial
        }
    );
    Ok(())
}

fn main() -> Result<(), &'static str> {
    check_drain_summary().map_err(|_| "hosted drain summary failed")?;
    let mut first_stdout = [0; 3];
    let mut first_stderr = [0; 2];
    let mut second_stdout = [0; 1];
    let mut second_stderr = [0; 4];
    let mut first = HostedConsole::new(Some(&mut first_stdout), Some(&mut first_stderr))
        .map_err(|_| "first hosted console unavailable")?;
    let mut second = HostedConsole::new(Some(&mut second_stdout), Some(&mut second_stderr))
        .map_err(|_| "second hosted console unavailable")?;

    let first_error =
        write_request(&mut first, STD_ERROR_HANDLE, b"warn").map_err(|_| "first stderr failed")?;
    let second_output = write_request(&mut second, STD_OUTPUT_HANDLE, b"note")
        .map_err(|_| "second stdout failed")?;
    let first_output = write_request(&mut first, STD_OUTPUT_HANDLE, b"alpha")
        .map_err(|_| "first stdout failed")?;
    let second_error = write_request(&mut second, STD_ERROR_HANDLE, b"diag!")
        .map_err(|_| "second stderr failed")?;

    first.exit_process(0).map_err(|_| "first exit failed")?;
    second.exit_process(37).map_err(|_| "second exit failed")?;
    report("first stdout", first.stdout(), 5, first_output)?;
    report(
        "first stderr",
        first.stderr().ok_or("first stderr missing")?,
        4,
        first_error,
    )?;
    report("second stdout", second.stdout(), 4, second_output)?;
    report(
        "second stderr",
        second.stderr().ok_or("second stderr missing")?,
        5,
        second_error,
    )?;
    println!(
        "modeled exits: {}, {}",
        first.exit_status().ok_or("first exit missing")?,
        second.exit_status().ok_or("second exit missing")?
    );
    Ok(())
}
