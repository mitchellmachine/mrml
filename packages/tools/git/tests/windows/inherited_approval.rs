mod fixture_handles;
use fixture_handles::*;
use std::io::{Read, Write};
use std::os::windows::{ffi::OsStrExt, io::AsRawHandle};
use std::time::{Duration, Instant};

const REQUEST: &[u8] = b"MRML-fixture-v1\0repo=alpha\0ref=refs/heads/test\0identity=pair-A\0op=dual-commit\0max-bytes=128\0uses=1\0";
const REFUSED: u32 = 23;

fn record(pid: u32, challenge: u128) -> Vec<u8> {
    let mut bytes = REQUEST.to_vec();
    bytes.extend(pid.to_le_bytes());
    bytes.extend(challenge.to_le_bytes());
    bytes
}

fn child() -> u32 {
    let fresh = nonce();
    let pid = std::process::id();
    let mut out = std::io::stderr().lock();
    out.write_all(&pid.to_le_bytes()).unwrap();
    out.write_all(&fresh.to_le_bytes()).unwrap();
    out.flush().unwrap();
    let expected = record(pid, fresh);
    let mut received = Vec::new();
    // Require a single complete record and channel close before redemption.
    if std::io::stdin()
        .take(expected.len() as u64 + 1)
        .read_to_end(&mut received)
        .is_ok()
        && received == expected
    {
        0
    } else {
        REFUSED
    }
}

fn exchange(case: &str, previous: Option<u128>) -> u128 {
    let exe = std::env::current_exe().unwrap();
    let (bootstrap, mut issuer) = pipe();
    let (mut reply, output) = pipe();
    let (untrusted, mut ordinary) = pipe();
    let sink = std::fs::OpenOptions::new().write(true).open("NUL").unwrap();
    let slots = [
        inherit(bootstrap.as_raw_handle(), GENERIC_READ),
        inherit(sink.as_raw_handle(), GENERIC_WRITE),
        inherit(output.as_raw_handle(), GENERIC_WRITE),
        inherit(untrusted.as_raw_handle(), GENERIC_READ),
    ];
    let app = exe.as_os_str().encode_wide().chain([0]).collect::<Vec<_>>();
    let cmd = format!(
        "\"{}\" -Z unstable-options --force-run-in-process --exact --ignored inherited_approval::fixture_child",
        exe.display()
    )
    .encode_utf16()
    .chain([0])
    .collect();
    let raw = slots.each_ref().map(AsRawHandle::as_raw_handle);
    let process = launch(&app, cmd, &raw, Some([raw[0], raw[1], raw[2]]));
    drop(slots);
    drop((bootstrap, output, untrusted));
    let result = (|| -> std::io::Result<u128> {
        let deadline = Instant::now() + Duration::from_secs(5);
        while available(reply.as_raw_handle())? < 20 {
            if Instant::now() >= deadline {
                return Err(std::io::Error::other("child challenge timed out"));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut pid = [0; 4];
        let mut token = [0; 16];
        reply.read_exact(&mut pid)?;
        reply.read_exact(&mut token)?;
        if u32::from_le_bytes(pid) != process.pid {
            return Err(std::io::Error::other("wrong child PID"));
        }
        let fresh = u128::from_le_bytes(token);
        if Some(fresh) == previous {
            return Err(std::io::Error::other("repeated challenge"));
        }
        let mut grant = record(process.pid, fresh);
        match case {
            "accepted" => issuer.write_all(&grant)?,
            "wrong-channel" => ordinary.write_all(&grant)?,
            "prior-challenge" => issuer.write_all(&record(
                process.pid,
                previous.ok_or_else(|| std::io::Error::other("missing prior challenge"))?,
            ))?,
            "changed-request" => {
                grant[REQUEST.len() - 2] = b'2';
                issuer.write_all(&grant)?;
            }
            "duplicate" => {
                issuer.write_all(&grant)?;
                issuer.write_all(&grant)?;
            }
            "early-refusal" => return Err(std::io::Error::other("supervisor refused")),
            _ => return Err(std::io::Error::other("invalid fixture case")),
        }
        Ok(fresh)
    })();
    drop((issuer, ordinary, reply));
    let code = process.reap().expect("retire exact fixture child");
    assert_eq!(code, if case == "accepted" { 0 } else { REFUSED });
    if case == "early-refusal" {
        assert_eq!(result.unwrap_err().to_string(), "supervisor refused");
        return 0;
    }
    let fresh = result.unwrap();
    println!("{case}: passed");
    fresh
}

#[test]
#[ignore = "started by inherited_channel with private pipes"]
fn fixture_child() {
    for h in [
        std::io::stdin().as_raw_handle(),
        std::io::stderr().as_raw_handle(),
    ] {
        assert!(mrml_runtime::is_git_owner_pipe(h as usize));
    }
    std::process::exit(child() as i32);
}

#[test]
fn inherited_channel() {
    let mut previous = None;
    for case in [
        "accepted",
        "prior-challenge",
        "wrong-channel",
        "changed-request",
        "duplicate",
    ] {
        previous = Some(exchange(case, previous));
    }
}

#[test]
fn supervisor_refusal_reaps_waiting_child() {
    exchange("early-refusal", None);
}
