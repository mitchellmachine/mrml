//! Hosted startup with separate bounded output grants and one local result.

#![forbid(unsafe_code)]

use mrml_windows_compat::{
    FixtureError,
    hosted::STD_ERROR_HANDLE,
    startup_session::{
        CaptureRetirementError, ExitObservation, ExternalBackingStatus, StartupSession,
    },
};

fn start<'a>(stdout: Option<&'a mut [u8]>, stderr: &'a mut [u8]) -> StartupSession<'a> {
    let command_line: Vec<_> = "example.exe\0".encode_utf16().collect();
    let directory: Vec<_> = "Q:\\Fixture\0".encode_utf16().collect();
    StartupSession::start_with_stderr(&command_line, &[0, 0], &directory, stdout, stderr)
        .expect("caller-owned startup")
}

fn verify_optional_grants() {
    let command_line: Vec<_> = "example.exe\0".encode_utf16().collect();
    let directory: Vec<_> = "Q:\\Fixture\0".encode_utf16().collect();
    let mut stdout = [0; 2];
    let mut legacy = StartupSession::start(&command_line, &[0, 0], &directory, Some(&mut stdout))
        .expect("stdout-only startup");
    assert_eq!(
        legacy.write_stderr_prefix(b""),
        Err(FixtureError::UnsupportedSelector)
    );
    assert_eq!(legacy.write_stdout(b"ok"), Ok(2));
    legacy.exit_process(0).unwrap();
    let capture = legacy.retire_capture().unwrap();
    assert_eq!(capture.stdout(), b"ok");
    assert_eq!(capture.stderr(), None);
    assert_eq!(capture.exit_status(), 0);

    let mut stderr = [];
    let mut empty = start(None, &mut stderr);
    assert_eq!(
        empty.write_stdout_prefix(b"x"),
        Err(FixtureError::ConsoleNotGranted)
    );
    assert_eq!(empty.write_stderr_prefix(b"x"), Ok(0));
    empty.exit_process(37).unwrap();
    let capture = empty.retire_capture().unwrap();
    assert_eq!(capture.stdout(), b"");
    assert_eq!(capture.stderr(), Some(b"".as_slice()));
    assert_eq!(capture.exit_status(), 37);

    let mut stderr = [b'.'; 6];
    {
        let mut stderr_only = start(None, &mut stderr[..5]);
        assert_eq!(stderr_only.write_stderr_prefix(b"w"), Ok(1));
        assert_eq!(
            stderr_only.write_stdout_prefix(b"ignored"),
            Err(FixtureError::ConsoleNotGranted)
        );
        assert_eq!(stderr_only.write_stderr_prefix(b"arn"), Ok(3));
        stderr_only.exit_process(0).unwrap();
        let capture = stderr_only.retire_capture().unwrap();
        assert_eq!(capture.stderr(), Some(b"warn".as_slice()));
        assert_eq!(capture.stdout(), b"");
        assert_eq!(capture.exit_status(), 0);
    }
    assert_eq!(&stderr, b"warn..");
}

fn main() {
    verify_optional_grants();

    let mut first_out = [0xa5; 7];
    let mut first_err = [0xa5; 6];
    let mut peer_out = [0xa5; 5];
    let mut peer_err = [0xa5; 4];
    {
        let mut first = start(Some(&mut first_out[..5]), &mut first_err[..4]);
        let mut peer = start(Some(&mut peer_out[..3]), &mut peer_err[..2]);
        assert_eq!(
            first.process().get_std_handle(STD_ERROR_HANDLE),
            Err(FixtureError::UnsupportedSelector)
        );

        let diagnostic = b"warn!";
        let first_count = first.write_stderr_prefix(&diagnostic[..2]).unwrap();
        assert_eq!(first_count, 2);
        let peer_text = b"ok\n";
        let peer_count = peer.write_stdout_prefix(&peer_text[..1]).unwrap();
        assert_eq!(peer_count, 1);
        let retry_count = first
            .write_stderr_prefix(&diagnostic[first_count..])
            .unwrap();
        assert_eq!(retry_count, 2);
        assert_eq!(
            first.write_stderr_prefix(&diagnostic[first_count + retry_count..]),
            Ok(0)
        );
        assert_eq!(first.write_stdout_prefix(b"left\n"), Ok(5));

        let peer_diagnostic = b"note";
        let peer_error_count = peer.write_stderr_prefix(peer_diagnostic).unwrap();
        assert_eq!(peer_error_count, 2);
        assert_eq!(
            peer.write_stderr_prefix(&peer_diagnostic[peer_error_count..]),
            Ok(0)
        );
        assert_eq!(peer.process().output(), b"o");
        assert!(matches!(
            first.retire_capture(),
            Err(CaptureRetirementError::PendingExit)
        ));
        assert_eq!(first.observe_exit(), ExitObservation::Pending);

        first.exit_process(0x8000_0103).unwrap();
        assert_eq!(first.write_stderr_prefix(b"x"), Err(FixtureError::Exited));
        let first_result = first.retire_capture().unwrap();
        assert_eq!(first_result.stdout(), b"left\n");
        assert_eq!(first_result.stderr(), Some(b"warn".as_slice()));
        assert_eq!(first_result.exit_status(), 0x8000_0103);
        assert_eq!(
            first_result.external_backing(),
            ExternalBackingStatus::Unverified
        );
        assert!(first.process().output().is_empty());
        assert!(matches!(
            first.retire_capture(),
            Err(CaptureRetirementError::AlreadyRetired)
        ));
        assert_eq!(first.observe_exit(), ExitObservation::Exited(0x8000_0103));
        assert_eq!(first.observe_exit(), ExitObservation::AlreadyObserved);

        assert_eq!(peer.observe_exit(), ExitObservation::Pending);
        assert_eq!(peer.write_stdout_prefix(&peer_text[peer_count..]), Ok(2));
        peer.exit_process(0xdead_beef).unwrap();
        assert_eq!(peer.observe_exit(), ExitObservation::Exited(0xdead_beef));
        let peer_result = peer.retire_capture().unwrap();
        assert_eq!(peer_result.stdout(), b"ok\n");
        assert_eq!(peer_result.stderr(), Some(b"no".as_slice()));
        assert_eq!(peer_result.exit_status(), 0xdead_beef);

        println!("first: stdout 5 bytes, stderr 2 + 2 bytes; exit 0x80000103");
        println!("peer: stdout 1 + 2 bytes, stderr 2 bytes; exit 0xdeadbeef");
        println!("stdout-only stderr absent; explicit empty stderr retained");
    }
    assert_eq!(&first_out, b"left\n\xa5\xa5");
    assert_eq!(&first_err, b"warn\xa5\xa5");
    assert_eq!(&peer_out, b"ok\n\xa5\xa5");
    assert_eq!(&peer_err, b"no\xa5\xa5");

    let mut replacement = start(Some(&mut first_out[..5]), &mut first_err[..4]);
    assert_eq!(replacement.observe_exit(), ExitObservation::Pending);
    replacement.exit_process(37).unwrap();
    let capture = replacement.retire_capture().unwrap();
    assert!(capture.stdout().is_empty());
    assert_eq!(capture.stderr(), Some(b"".as_slice()));
    assert_eq!(capture.exit_status(), 37);
    println!("replacement capture: empty; exit 0x00000025");
}
