use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;
use std::{sync::mpsc, thread};

use super::Scratch;

#[path = "../../../libraries/crypto/src/sha256.rs"]
mod sha256;

const SERIAL_LIMIT: usize = 64 * 1024;
const ROM_SIZE: usize = 8 * 1024 * 1024;
const ROM_SHA256: [u8; 32] = [
    0x87, 0xd7, 0xac, 0x71, 0x78, 0xd9, 0x00, 0x15, 0x56, 0xeb, 0xed, 0x75, 0xe4, 0xcb, 0xd9, 0x43,
    0x95, 0xc3, 0xe3, 0x43, 0x66, 0xae, 0xa0, 0xb9, 0x80, 0x44, 0xb8, 0xcb, 0x9d, 0x1d, 0xe1, 0xcc,
];
const POLICY_REFUSAL: &[u8] = b"MRML: UEFI loader started\r\nMRML: boot services\r\n\
MRML: loaded-image protocol and boot options\r\nMRML: Secure Boot state and policy\r\n\
MRML: FAILED at Secure Boot state and policy (EFI status 0x8000000000000001)\r\n";

pub(super) fn run(image: &Path, rom: &Path, qemu: &str) -> Result<(), String> {
    let image_info = fs::metadata(image).map_err(|e| format!("read MRML image metadata: {e}"))?;
    if !image_info.is_file() || image_info.len() == 0 {
        return Err("Dasharo smoke requires an MRML disk image file".into());
    }
    if !fs::metadata(rom)
        .map_err(|e| format!("read Dasharo ROM metadata: {e}"))?
        .is_file()
    {
        return Err("Dasharo ROM must be a regular file".into());
    }
    let mut bytes = Vec::new();
    File::open(rom)
        .map_err(|e| format!("open Dasharo ROM: {e}"))?
        .take((ROM_SIZE + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read Dasharo ROM: {e}"))?;
    if bytes.len() != ROM_SIZE || sha256::Sha256::digest(&bytes) != ROM_SHA256 {
        return Err("Dasharo ROM must match the pinned Q35 v0.2.1 release SHA-256".into());
    }

    let scratch = Scratch::new().map_err(|e| format!("create Dasharo fixture: {e}"))?;
    let pflash = scratch.path("dasharo.rom");
    fs::write(&pflash, bytes).map_err(|e| format!("write disposable Dasharo pflash: {e}"))?;
    for path in [pflash.as_path(), image] {
        if path.to_string_lossy().contains(',') {
            return Err("Dasharo QEMU drive paths must not contain commas".into());
        }
    }

    let mut child = Command::new(qemu)
        .args([
            "-no-user-config",
            "-machine",
            "q35,accel=tcg,smm=on",
            "-m",
            "512M",
        ])
        .args([
            "-nic",
            "none",
            "-monitor",
            "none",
            "-display",
            "none",
            "-no-reboot",
        ])
        .args(["-serial", "stdio"])
        .args([
            "-drive",
            &format!("if=pflash,format=raw,file={}", pflash.display()),
        ])
        .args([
            "-drive",
            &format!(
                "if=none,id=esp,format=raw,snapshot=on,file={}",
                image.display()
            ),
        ])
        .args(["-device", "ide-hd,bus=ide.0,drive=esp,bootindex=1"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("launch Dasharo Q35 smoke: {e}"))?;
    let serial = child.stdout.take().expect("QEMU stdout is piped");
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let _ = sender.send(observe_serial(serial));
    });
    let result = receiver
        .recv_timeout(Duration::from_secs(90))
        .map_err(|error| match error {
            mpsc::RecvTimeoutError::Timeout => "Dasharo smoke timed out before MRML policy refusal",
            mpsc::RecvTimeoutError::Disconnected => "Dasharo serial reader stopped unexpectedly",
        })
        .and_then(|observation| observation);
    let _ = child.kill();
    child
        .wait()
        .map_err(|e| format!("reap Dasharo smoke: {e}"))?;
    result?;
    println!(
        "dasharo-q35-smoke|status=PASS|evidence=loader-secure-boot-refusal|strict-admission=not-tested"
    );
    Ok(())
}

fn observe_serial(mut serial: impl Read) -> Result<(), &'static str> {
    let mut trace = Vec::with_capacity(SERIAL_LIMIT);
    let mut chunk = [0; 4096];
    while trace.len() < SERIAL_LIMIT {
        let remaining = SERIAL_LIMIT - trace.len();
        let limit = remaining.min(chunk.len());
        let count = match serial.read(&mut chunk[..limit]) {
            Ok(0) => return Err("Dasharo serial closed before MRML policy refusal"),
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("read Dasharo serial failed"),
        };
        let scan_start = trace.len().saturating_sub(POLICY_REFUSAL.len() - 1);
        trace.extend_from_slice(&chunk[..count]);
        if trace[scan_start..]
            .windows(POLICY_REFUSAL.len())
            .any(|part| part == POLICY_REFUSAL)
        {
            return Ok(());
        }
    }
    Err("Dasharo serial exceeded the policy observation budget")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_complete_loader_policy_refusal() {
        assert_eq!(observe_serial(POLICY_REFUSAL), Ok(()));
        assert!(observe_serial(b"MRML: UEFI loader started\r\n".as_slice()).is_err());
        assert!(observe_serial(&POLICY_REFUSAL[..POLICY_REFUSAL.len() - 2]).is_err());
    }

    #[test]
    fn enforces_exact_budget_and_accepts_match_across_chunks() {
        let mut serial = vec![b'x'; SERIAL_LIMIT - POLICY_REFUSAL.len()];
        serial.extend_from_slice(POLICY_REFUSAL);
        assert_eq!(observe_serial(serial.as_slice()), Ok(()));
        serial.insert(0, b'x');
        let mut input = serial.as_slice();
        assert!(observe_serial(&mut input).is_err());
        assert_eq!(input.len(), 1);

        let mut serial = vec![b'x'; 4095];
        serial.extend_from_slice(POLICY_REFUSAL);
        assert_eq!(observe_serial(serial.as_slice()), Ok(()));
    }
}
