//! Hosted replay of the native first-party Windows fixture's result.

#![forbid(unsafe_code)]

use std::env;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::process::{self, Command};

use mrml_crypto::Sha3_512;
use mrml_kernel::{
    AdmittedApplicationGuestFactory, IsolationAdmissionTable, IsolationApplicationSpec,
    IsolationMode, IsolationPlacement, ObjectId, PreparedMicrovmApplicationBackend,
    route_isolation_application,
};
use mrml_windows_compat_result::{ApplicationResultCollector, ConsoleBudget, GuestResultEvent};

const WIDE_EXIT: u32 = 0x0102_0325;
const ORIGINAL_STDOUT: &[u8] = b"MRML PE console fixture\r\n";
const ORIGINAL_PE_SHA3_512: &str = "15740ff6bed8744973b4e1d8004f12a83bbcf3e16dce71ab8f5ba93055e6591827d4cec2d49e610e554c0ee4dde48fa5affd58df3b075110c1c807615992d281";

fn bounded_read(path: &Path, limit: usize) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(limit as u64 + 1).read_to_end(&mut bytes))
        .map_err(|error| error.to_string())?;
    if bytes.len() > limit {
        return Err(format!("input exceeds {limit} bytes: {}", path.display()));
    }
    Ok(bytes)
}

fn replay(digest: [u8; 64], stdout: &[u8], guest_exit_code: u32) -> Result<(), String> {
    let spec = IsolationApplicationSpec::new(
        ObjectId(1),
        ObjectId(2),
        3,
        digest,
        5,
        6,
        IsolationPlacement::Microvm,
    )
    .map_err(|error| format!("synthetic spec: {error:?}"))?;
    let mut backend =
        PreparedMicrovmApplicationBackend::new(AdmittedApplicationGuestFactory::new(spec, ()));
    let mut admission = IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 5, 6)
        .map_err(|error| format!("synthetic admission table: {error:?}"))?;
    let admitted = route_isolation_application(&mut admission, &mut backend, spec)
        .map_err(|error| format!("synthetic admission: {error:?}"))?;
    let budget = ConsoleBudget::new(stdout.len()).ok_or("console grant too large")?;
    let mut collector = ApplicationResultCollector::new(admitted, budget);
    let endpoint = collector.endpoint();

    let mut sequence = 0;
    if !stdout.is_empty() {
        collector
            .record(
                &admission,
                endpoint,
                sequence,
                GuestResultEvent::Stdout(stdout),
            )
            .map_err(|error| format!("console record: {error:?}"))?;
        sequence += 1;
    }
    collector
        .record(
            &admission,
            endpoint,
            sequence,
            GuestResultEvent::Exit(guest_exit_code),
        )
        .map_err(|error| format!("exit record: {error:?}"))?;
    collector
        .close_ingress(&mut admission)
        .map_err(|error| format!("route close: {error:?}"))?;
    let receipt = backend
        .retire_guest(&endpoint)
        .map_err(|error| format!("synthetic retirement: {error:?}"))?;
    let validated = collector
        .validate_after_teardown(&receipt)
        .map_err(|error| format!("result: {error:?}"))?;
    if validated.stdout() != stdout || validated.guest_exit_code() != guest_exit_code {
        return Err("the validated result differs from the source observation".into());
    }
    println!(
        "guest_exit_code={:#010x} stdout_bytes={}",
        validated.guest_exit_code(),
        validated.stdout().len(),
    );
    Ok(())
}

fn main() -> Result<(), String> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == "--wide-exit-control" {
        process::exit(WIDE_EXIT as i32);
    }
    let [pe_path, stdout_path, status] = args.as_slice() else {
        return Err("expected original PE, captured stdout and decimal Windows exit code".into());
    };
    let pe = bounded_read(Path::new(pe_path), 64 * 1024)?;
    let digest = Sha3_512::digest(&pe);
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    if hex != ORIGINAL_PE_SHA3_512 {
        return Err("expected the exact original first-party PE".into());
    }
    let stdout = bounded_read(Path::new(stdout_path), ORIGINAL_STDOUT.len())?;
    let status = status
        .to_str()
        .and_then(|value| value.parse::<u32>().ok())
        .ok_or("invalid native exit code")?;
    if stdout != ORIGINAL_STDOUT || status != 37 {
        return Err("native Windows reference differs from the original fixture receipt".into());
    }
    replay(digest, &stdout, status)?;

    let host_status = Command::new(env::current_exe().map_err(|error| error.to_string())?)
        .arg("--wide-exit-control")
        .status()
        .map_err(|error| error.to_string())?
        .code()
        .ok_or("host control did not exit normally")?;
    let expected_host_status = if cfg!(windows) {
        WIDE_EXIT
    } else {
        WIDE_EXIT & 0xff
    };
    if host_status != expected_host_status as i32 {
        return Err(format!("unexpected host control status {host_status}"));
    }
    println!("native_host_control_status={host_status:#010x}");

    // Supply the full original value to the typed result rather than reading
    // it back from the host's wait status.
    replay(
        Sha3_512::digest(b"MRML first-party wide exit control"),
        &[],
        WIDE_EXIT,
    )
}
