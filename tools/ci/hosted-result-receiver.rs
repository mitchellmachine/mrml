//! Host-process-only custody experiment for the opt-in Storage PE result shape.
//! A private pipe and child handle bind a capture to one local execution.
//! Neither the child PID nor this record authenticates a guest or proves teardown.

use std::io::{Read, Write};
use std::process::{self, Command, Stdio};
use std::time::{Duration, Instant};

const RECORD: &[u8; 12] = b"MRMLCOW\0\x01\0\0\0";

#[derive(Debug, Eq, PartialEq)]
enum Observation {
    Complete,
    Missing,
    Incomplete,
    Overlong,
    Invalid,
    NonzeroExit,
    TimedOut,
}

fn capture(mode: &str) -> Result<(u32, Observation), String> {
    let mut child = Command::new(std::env::current_exe().map_err(|e| e.to_string())?)
        .args(["--emit", mode])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    let id = child.id(); // Diagnostic only; the owned handle and pipe establish local custody.
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("missing private stdout pipe".into());
    };
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout.take(13).read_to_end(&mut bytes).map(|_| bytes)
    });
    let deadline = Instant::now() + Duration::from_secs(2);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return Ok((id, Observation::TimedOut));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return Err(error.to_string());
            }
        }
    };
    let bytes = reader.join().map_err(|_| "owned reader panicked")?.map_err(|e| e.to_string())?;
    if bytes.len() > RECORD.len() {
        return Ok((id, Observation::Overlong));
    }
    // With fewer than 13 bytes, the bounded read reached EOF on this pipe.
    let observation = if !status.success() {
        Observation::NonzeroExit
    } else if bytes.is_empty() {
        Observation::Missing
    } else if bytes.len() < RECORD.len() {
        Observation::Incomplete
    } else if bytes.as_slice() != RECORD {
        Observation::Invalid
    } else {
        Observation::Complete
    };
    Ok((id, observation))
}

fn emit(mode: &str) -> Result<i32, String> {
    let mut output = std::io::stdout().lock();
    match mode {
        "complete" | "bad-exit" => output.write_all(RECORD),
        "missing" => Ok(()),
        "partial" => output.write_all(&RECORD[..11]),
        "duplicate" => output.write_all(&[RECORD.as_slice(), RECORD.as_slice()].concat()),
        "invalid" => output.write_all(b"MRMLCOW\0\x02\0\0\0"),
        "wait" => {
            std::thread::sleep(Duration::from_secs(5));
            Ok(())
        }
        _ => return Err("unknown harmless child mode".into()),
    }
    .map_err(|e| e.to_string())?;
    output.flush().map_err(|e| e.to_string())?;
    Ok(if mode == "bad-exit" { 7 } else { 0 })
}

fn main() -> Result<(), String> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if let [flag, mode] = args.as_slice() {
        if flag == "--emit" {
            process::exit(emit(mode)?);
        }
    }
    if !args.is_empty() {
        return Err("unexpected arguments".into());
    }
    let (_first, complete) = capture("complete")?;
    assert_eq!(complete, Observation::Complete);
    let (_second, missing) = capture("missing")?;
    assert_eq!(missing, Observation::Missing);
    assert_eq!(capture("partial")?.1, Observation::Incomplete);
    assert_eq!(capture("duplicate")?.1, Observation::Overlong);
    assert_eq!(capture("invalid")?.1, Observation::Invalid);
    assert_eq!(capture("bad-exit")?.1, Observation::NonzeroExit);
    assert_eq!(capture("wait")?.1, Observation::TimedOut);
    assert_eq!(capture("complete")?.1, Observation::Complete);
    println!("hosted_result=complete later_missing=refused duplicate=refused nonzero_exit=refused wait=timed_out teardown=not_checked guest_identity=unverified");
    Ok(())
}
