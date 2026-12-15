//! Developer demonstration of separately granted hosted Windows stdout and stderr.

#![forbid(unsafe_code)]

use mrml_windows_compat::{
    FixtureError, STD_OUTPUT_HANDLE,
    hosted::{HostedConsole, STD_ERROR_HANDLE},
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

fn main() -> Result<(), &'static str> {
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
