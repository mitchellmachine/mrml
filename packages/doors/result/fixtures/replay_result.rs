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
const HIGH_BIT_EXIT: u32 = 0x8000_0000;
const ORIGINAL_STDOUT: &[u8] = b"MRML PE console fixture\r\n";
const ORIGINAL_PE_SHA3_512: &str = "15740ff6bed8744973b4e1d8004f12a83bbcf3e16dce71ab8f5ba93055e6591827d4cec2d49e610e554c0ee4dde48fa5affd58df3b075110c1c807615992d281";

fn bounded_read(path: &Path, limit: usize) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|error| error.to_string())?;
    // This caller owns the file reader; the helper distinguishes EOF from refusal.
    let capacity_error = || format!("input exceeds {limit} bytes: {}", path.display());
    match read_owned_capture(file, limit) {
        OwnedRead::Complete(bytes) => Ok(bytes),
        OwnedRead::ReadFailed(error) => Err(error),
        OwnedRead::CapacityRefused => Err(capacity_error()),
    }
}

fn replay(digest: [u8; 64], stdout: &[u8], guest_exit_code: u32) -> Result<String, String> {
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
    Ok(format!(
        "guest_exit_code={:#010x} stdout_bytes={}",
        validated.guest_exit_code(),
        validated.stdout().len(),
    ))
}

fn main() -> Result<(), String> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == "--wide-exit-control" {
        process::exit(WIDE_EXIT as i32);
    }
    let guest_control = if args.len() == 1 && args[0] == "--high-bit-result-control" {
        HIGH_BIT_EXIT
    } else {
        let [pe_path, stdout_path, status] = args.as_slice() else {
            return Err(
                "expected original PE, captured stdout and decimal Windows exit code".into(),
            );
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
            return Err(
                "native Windows reference differs from the original fixture receipt".into(),
            );
        }
        println!("{}", replay(digest, &stdout, status)?);
        WIDE_EXIT
    };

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
    println!(
        "{}",
        replay(
            Sha3_512::digest(b"MRML first-party wide exit control"),
            &[],
            guest_control,
        )?
    );
    Ok(())
}

#[derive(Debug, Eq, PartialEq)]
enum OwnedRead {
    /// The bounded reader returned EOF before its limit-plus-one guard.
    Complete(Vec<u8>),
    ReadFailed(String),
    CapacityRefused,
}

fn read_owned_capture(input: impl Read, limit: usize) -> OwnedRead {
    let Some(bound) = u64::try_from(limit)
        .ok()
        .and_then(|value| value.checked_add(1))
    else {
        return OwnedRead::CapacityRefused;
    };
    let mut bytes = Vec::new();
    match input.take(bound).read_to_end(&mut bytes) {
        Err(error) => OwnedRead::ReadFailed(error.to_string()),
        Ok(_) if bytes.len() > limit => OwnedRead::CapacityRefused,
        Ok(_) => OwnedRead::Complete(bytes),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Error};

    #[test]
    fn replay_formats_the_high_bit_as_unsigned_guest_status() {
        let report = replay(
            Sha3_512::digest(b"MRML first-party wide exit control"),
            &[],
            HIGH_BIT_EXIT,
        )
        .unwrap();
        assert_eq!(report, "guest_exit_code=0x80000000 stdout_bytes=0");
    }

    struct HostedCase {
        endpoint: mrml_kernel::ApplicationMicrovmEndpoint,
        accepted: bool,
        backend: PreparedMicrovmApplicationBackend<AdmittedApplicationGuestFactory<()>>,
        collector: ApplicationResultCollector,
    }

    struct StopsAfterPrefix(bool);

    impl Read for StopsAfterPrefix {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            if self.0 {
                return Err(Error::other("capture stopped before EOF"));
            }
            self.0 = true;
            let count = buffer.len().min(3);
            buffer[..count].copy_from_slice(&b"abc"[..count]);
            Ok(count)
        }
    }

    #[test]
    fn owned_bounded_reader_reports_eof_read_failure_and_capacity_separately() {
        let complete = read_owned_capture(Cursor::new(b"abcd".as_slice()), 4);
        assert_eq!(complete, OwnedRead::Complete(b"abcd".to_vec()),);
        println!(
            "owned_hosted_capture|case=eof_at_capacity|completion=complete|installed=unverified"
        );

        let read_error = read_owned_capture(StopsAfterPrefix(false), 4);
        assert_eq!(
            read_error,
            OwnedRead::ReadFailed("capture stopped before EOF".into()),
        );
        println!("owned_hosted_capture|case=read_error|completion=incomplete|installed=unverified");

        let too_large = read_owned_capture(Cursor::new(b"abcde".as_slice()), 4);
        assert_eq!(too_large, OwnedRead::CapacityRefused,);
        println!("owned_hosted_capture|case=over_capacity|completion=refused|installed=unverified");
    }

    fn hosted_report_after_owned_read(
        input: impl Read,
        expected: &[u8],
    ) -> HostedCase {
        let spec = IsolationApplicationSpec::new(
            ObjectId(1),
            ObjectId(2),
            3,
            Sha3_512::digest(b"hosted owned-reader control"),
            5,
            6,
            IsolationPlacement::Microvm,
        )
        .unwrap();
        let mut backend =
            PreparedMicrovmApplicationBackend::new(AdmittedApplicationGuestFactory::new(spec, ()));
        let mut admission =
            IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 5, 6).unwrap();
        let routed = route_isolation_application(&mut admission, &mut backend, spec).unwrap();
        let mut collector =
            ApplicationResultCollector::new(routed, ConsoleBudget::new(expected.len()).unwrap());
        let endpoint = collector.endpoint();

        let accepted = match read_owned_capture(input, expected.len()) {
            OwnedRead::Complete(bytes) if bytes == expected => {
                let terminal_sequence = if bytes.is_empty() { 0 } else { 1 };
                if !bytes.is_empty() {
                    collector
                        .record(&admission, endpoint, 0, GuestResultEvent::Stdout(&bytes))
                        .unwrap();
                }
                collector
                    .record(
                        &admission,
                        endpoint,
                        terminal_sequence,
                        GuestResultEvent::Exit(37),
                    )
                    .unwrap();
                true
            }
            OwnedRead::Complete(_) | OwnedRead::ReadFailed(_) | OwnedRead::CapacityRefused => false,
        };
        // A read or format refusal does not stand in for guest retirement.
        assert!(backend.active_guest(endpoint).is_ok());
        collector.close_ingress(&mut admission).unwrap();
        assert!(backend.active_guest(endpoint).is_ok());
        HostedCase {
            endpoint,
            accepted,
            backend,
            collector,
        }
    }

    #[test]
    fn failed_owned_capture_keeps_cleanup_and_does_not_contaminate_next_report() {
        let mut interrupted = hosted_report_after_owned_read(StopsAfterPrefix(false), b"good");
        assert!(!interrupted.accepted);
        let prior_retired = interrupted.backend.retire_guest(&interrupted.endpoint).unwrap();
        assert_eq!(
            interrupted.collector.validate_after_teardown(&prior_retired),
            Err(mrml_windows_compat_result::ResultRefusal::MissingTermination)
        );

        let mut malformed =
            hosted_report_after_owned_read(Cursor::new(b"nope".as_slice()), b"good");
        assert!(!malformed.accepted);
        let malformed_retired = malformed.backend.retire_guest(&malformed.endpoint).unwrap();
        assert_eq!(
            malformed.collector.validate_after_teardown(&malformed_retired),
            Err(mrml_windows_compat_result::ResultRefusal::MissingTermination)
        );

        let mut current =
            hosted_report_after_owned_read(Cursor::new(b"good".as_slice()), b"good");
        assert!(current.accepted);
        assert_ne!(current.endpoint, interrupted.endpoint);
        assert_ne!(current.endpoint, malformed.endpoint);
        assert!(current.backend.active_guest(current.endpoint).is_ok());
        assert!(matches!(
            interrupted.backend.retire_guest(&interrupted.endpoint),
            Err(mrml_kernel::ApplicationMicrovmError::WrongEndpoint)
        ));
        assert!(matches!(
            current.backend.retire_guest(&interrupted.endpoint),
            Err(mrml_kernel::ApplicationMicrovmError::WrongEndpoint)
        ));
        assert!(current.backend.active_guest(current.endpoint).is_ok());
        let current_retired = current.backend.retire_guest(&current.endpoint).unwrap();
        let result = current.collector.validate_after_teardown(&current_retired).unwrap();
        assert_eq!(result.endpoint(), current.endpoint);
        assert_eq!(result.stdout(), b"good");
        assert_eq!(result.guest_exit_code(), 37);
    }
}
