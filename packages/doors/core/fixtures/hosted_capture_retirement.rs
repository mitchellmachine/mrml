//! Owner-local retirement of two in-memory Windows console captures.

#![forbid(unsafe_code)]

use mrml_windows_compat::{
    FixtureError,
    startup_session::{
        CaptureRetirementError, ExitObservation, ExternalBackingStatus, StartupSession,
    },
};

fn main() {
    let command_line = "example.exe\0".encode_utf16().collect::<Vec<_>>();
    let directory = "Q:\\Fixture\0".encode_utf16().collect::<Vec<_>>();
    let mut first_output = [b'.'; 32];
    let mut second_output = [b'.'; 32];
    let mut first =
        StartupSession::start(&command_line, &[0, 0], &directory, Some(&mut first_output))
            .expect("first hosted startup");
    let mut second =
        StartupSession::start(&command_line, &[0, 0], &directory, Some(&mut second_output))
            .expect("second hosted startup");

    assert_eq!(first.write_stdout(b"left "), Ok(5));
    assert_eq!(second.write_stdout(b"right "), Ok(6));
    assert!(matches!(
        first.retire_capture(),
        Err(CaptureRetirementError::PendingExit)
    ));
    assert_eq!(first.write_stdout(b"complete\n"), Ok(9));
    first.exit_process(0x8000_0103).expect("first modeled exit");
    let first_capture = first.retire_capture().expect("first local capture");
    assert!(first.process().output().is_empty());
    assert_eq!(
        first.observe_exit(),
        ExitObservation::Exited(first_capture.exit_status())
    );

    assert_eq!(second.observe_exit(), ExitObservation::Pending);
    assert!(matches!(
        second.retire_capture(),
        Err(CaptureRetirementError::PendingExit)
    ));
    assert_eq!(second.write_stdout(b"complete\n"), Ok(9));
    second
        .exit_process(0xdead_beef)
        .expect("second modeled exit");
    assert_eq!(second.observe_exit(), ExitObservation::Exited(0xdead_beef));
    let second_capture = second.retire_capture().expect("second local capture");

    assert_eq!(first_capture.stdout(), b"left complete\n");
    assert_eq!(second_capture.stdout(), b"right complete\n");
    assert_eq!(first_capture.exit_status(), 0x8000_0103);
    assert_eq!(second_capture.exit_status(), 0xdead_beef);
    assert_eq!(
        first_capture.external_backing(),
        ExternalBackingStatus::Unverified
    );
    assert_eq!(
        second_capture.external_backing(),
        ExternalBackingStatus::Unverified
    );
    assert_eq!(
        first.process().exit_status(),
        Some(first_capture.exit_status())
    );
    assert_eq!(
        second.process().exit_status(),
        Some(second_capture.exit_status())
    );
    assert!(matches!(
        first.retire_capture(),
        Err(CaptureRetirementError::AlreadyRetired)
    ));
    assert!(matches!(
        second.retire_capture(),
        Err(CaptureRetirementError::AlreadyRetired)
    ));
    assert_eq!(first.write_stdout(b"late"), Err(FixtureError::Exited));
    assert_eq!(second.write_stdout(b"late"), Err(FixtureError::Exited));

    print!(
        "first capture: {}",
        String::from_utf8_lossy(first_capture.stdout())
    );
    print!(
        "second capture: {}",
        String::from_utf8_lossy(second_capture.stdout())
    );
    println!(
        "modeled exits: {:#010x}, {:#010x}",
        first_capture.exit_status(),
        second_capture.exit_status()
    );
    println!("repeat retirement: already retired; external backing: unverified");
}
