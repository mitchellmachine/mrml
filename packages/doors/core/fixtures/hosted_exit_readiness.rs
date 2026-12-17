//! Nonblocking exit observation for two in-memory Windows startup sessions.

#![forbid(unsafe_code)]

use std::io::Read;

use mrml_windows_compat::{
    FixtureError,
    startup_session::{ExitObservation, StartupSession},
};

fn check_exit_observation_leaves_both_readers_in_place() {
    let mut out = [0; 3];
    let mut err = [0; 3];
    let mut session = StartupSession::start_with_stderr(
        &[65, 0],
        &[0, 0],
        &[81, 58, 92, 0],
        Some(&mut out),
        &mut err,
    )
    .unwrap();
    assert_eq!(session.write_stdout_prefix(b"out"), Ok(3));
    assert_eq!(session.write_stderr_prefix(b"err"), Ok(3));

    let status = 0x8000_0103;
    assert_eq!(session.exit_process(status), Ok(()));
    assert_eq!(session.exit_process(0), Err(FixtureError::Exited));
    let capture = session.retire_capture().unwrap();
    let mut stdout = capture.stdout();
    let mut stderr = capture.stderr().unwrap();
    let mut byte = [0];
    stdout.read_exact(&mut byte).unwrap();
    assert_eq!(byte, *b"o");
    stderr.read_exact(&mut byte).unwrap();
    assert_eq!(byte, *b"e");

    assert_eq!(session.observe_exit(), ExitObservation::Exited(status));
    let mut tail = [0; 2];
    stderr.read_exact(&mut tail).unwrap();
    assert_eq!(tail, *b"rr");
    stdout.read_exact(&mut tail).unwrap();
    assert_eq!(tail, *b"ut");
    assert!(stdout.is_empty() && stderr.is_empty());

    assert_eq!(session.observe_exit(), ExitObservation::AlreadyObserved);
    assert_eq!(session.process().exit_status(), Some(status));
    assert_eq!(capture.exit_status(), status);
}

fn main() {
    check_exit_observation_leaves_both_readers_in_place();
    let command_line = "example.exe\0".encode_utf16().collect::<Vec<_>>();
    let directory = "Q:\\Fixture\0".encode_utf16().collect::<Vec<_>>();
    let mut first_output = [0; 32];
    let mut second_output = [0; 32];
    let mut first =
        StartupSession::start(&command_line, &[0, 0], &directory, Some(&mut first_output))
            .expect("first hosted startup");
    let mut second =
        StartupSession::start(&command_line, &[0, 0], &directory, Some(&mut second_output))
            .expect("second hosted startup");

    assert_eq!(first.observe_exit(), ExitObservation::Pending);
    assert_eq!(second.observe_exit(), ExitObservation::Pending);
    println!("before exit: both pending");

    assert_eq!(first.write_stdout(b"first "), Ok(6));
    assert_eq!(second.write_stdout(b"second "), Ok(7));
    assert_eq!(first.write_stdout(b"complete\n"), Ok(9));
    first.exit_process(0x8000_0103).expect("first modeled exit");
    let ExitObservation::Exited(first_status) = first.observe_exit() else {
        panic!("first exit should be ready");
    };
    assert_eq!(first_status, 0x8000_0103);
    assert_eq!(first.observe_exit(), ExitObservation::AlreadyObserved);
    assert_eq!(first.write_stdout(b"late"), Err(FixtureError::Exited));
    assert_eq!(second.observe_exit(), ExitObservation::Pending);
    println!("after first exit: {first_status:#010x}, first observed, second pending");

    assert_eq!(second.write_stdout(b"complete\n"), Ok(9));
    second
        .exit_process(0xdead_beef)
        .expect("second modeled exit");
    let ExitObservation::Exited(second_status) = second.observe_exit() else {
        panic!("second exit should be ready");
    };
    assert_eq!(second_status, 0xdead_beef);
    assert_eq!(second.observe_exit(), ExitObservation::AlreadyObserved);
    println!("after second exit: {second_status:#010x}, second observed");

    assert_eq!(first.process().exit_status(), Some(first_status));
    assert_eq!(second.process().exit_status(), Some(second_status));
    assert_eq!(first.process().output(), b"first complete\n");
    assert_eq!(second.process().output(), b"second complete\n");
    print!(
        "first stdout: {}",
        String::from_utf8_lossy(first.process().output())
    );
    print!(
        "second stdout: {}",
        String::from_utf8_lossy(second.process().output())
    );
}
