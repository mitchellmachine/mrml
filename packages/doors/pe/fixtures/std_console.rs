//! Build-only sample for the headless console import comparison.

#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut stdout = io::stdout().lock();
    match stdout
        .write_all(b"MRML std console fixture\r\n")
        .and_then(|()| stdout.flush())
    {
        Ok(()) => ExitCode::from(37),
        Err(_) => ExitCode::FAILURE,
    }
}
