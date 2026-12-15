//! Hosted demonstration of short and zero writes on granted Windows stdout buffers.

#![forbid(unsafe_code)]

use mrml_windows_compat::{ConsoleFixture, FixtureError, STD_OUTPUT_HANDLE};

const STD_ERROR_HANDLE: u32 = (-12_i32) as u32;

fn main() -> Result<(), &'static str> {
    let mut first_storage = [0; 3];
    let mut second_storage = [0; 6];
    let mut first =
        ConsoleFixture::new(Some(&mut first_storage)).map_err(|_| "first fixture unavailable")?;
    let mut second =
        ConsoleFixture::new(Some(&mut second_storage)).map_err(|_| "second fixture unavailable")?;
    let first_stdout = first
        .get_std_handle(STD_OUTPUT_HANDLE)
        .map_err(|_| "first stdout unavailable")?;
    let second_stdout = second
        .get_std_handle(STD_OUTPUT_HANDLE)
        .map_err(|_| "second stdout unavailable")?;
    if first.get_std_handle(STD_ERROR_HANDLE) != Err(FixtureError::UnsupportedSelector)
        || second.get_std_handle(STD_ERROR_HANDLE) != Err(FixtureError::UnsupportedSelector)
    {
        return Err("stderr selector was expected to be unsupported");
    }

    let first_payload = b"alpha";
    let first_written = first
        .write_stdout_prefix(first_stdout, first_payload)
        .map_err(|_| "first prefix write failed")?;
    let remaining = &first_payload[first_written..];
    let second_written = second
        .write_stdout_prefix(second_stdout, b"note")
        .map_err(|_| "second stdout write failed")?;
    let retry = first
        .write_stdout_prefix(first_stdout, remaining)
        .map_err(|_| "first retry failed")?;
    let empty = first
        .write_stdout_prefix(first_stdout, b"")
        .map_err(|_| "first empty write failed")?;

    first.exit_process(0).map_err(|_| "first exit failed")?;
    second.exit_process(37).map_err(|_| "second exit failed")?;
    let first_text =
        core::str::from_utf8(first.output()).map_err(|_| "first stdout is not UTF-8")?;
    let second_text =
        core::str::from_utf8(second.output()).map_err(|_| "second stdout is not UTF-8")?;
    let first_exit = first.exit_status().ok_or("first exit missing")?;
    let second_exit = second.exit_status().ok_or("second exit missing")?;
    println!(
        "first stdout: {first_text:?}, accepted {first_written}/{}, retry {retry}, empty {empty}",
        first_payload.len()
    );
    println!("second stdout: {second_text:?}, accepted {second_written}/4");
    println!("stderr: unsupported for both sessions");
    println!("modeled exits: {first_exit}, {second_exit}");
    Ok(())
}
