//! Ordinary hosted startup, bounded stdout progress, and owner-local capture.

#![forbid(unsafe_code)]

use mrml_windows_compat::{
    FixtureError,
    startup_session::{
        CaptureRetirementError, ExitObservation, ExternalBackingStatus, StartupSession,
    },
};

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().collect()
}

fn start<'a>(argument: &str, stdout: Option<&'a mut [u8]>) -> StartupSession<'a> {
    let command_line = wide(&format!("sample.exe {argument}\0"));
    let environment = wide(&format!("MODE={argument}\0\0"));
    let directory = wide(&format!("Q:\\{argument}\0"));
    StartupSession::start(&command_line, &environment, &directory, stdout)
        .expect("caller-owned startup")
}

fn offer(
    session: &mut StartupSession<'_>,
    bytes: &[u8],
    credit: usize,
) -> Result<usize, FixtureError> {
    session.write_stdout_prefix(&bytes[..credit.min(bytes.len())])
}

fn main() {
    let mut first_storage = [0xa5; 8];
    let mut peer_storage = [0xa5; 5];

    {
        let mut first = start("first", Some(&mut first_storage[..6]));
        let mut peer = start("peer", Some(&mut peer_storage[..3]));
        let mut without_stdout = start("quiet", None);
        assert_eq!(
            without_stdout.write_stdout_prefix(b""),
            Err(FixtureError::ConsoleNotGranted)
        );

        let first_bytes = b"alpha\n";
        assert_eq!(
            first.write_stdout(b"too long"),
            Err(FixtureError::OutputLimit)
        );
        assert!(first.process().output().is_empty());
        let first_count = offer(&mut first, first_bytes, 2).expect("first credit");
        assert_eq!(first_count, 2);
        let first_suffix = &first_bytes[first_count..];
        let paused_count = offer(&mut first, first_suffix, 0).expect("paused first");
        assert_eq!(paused_count, 0);
        assert_eq!(first.process().output(), b"al");
        assert_eq!(first.observe_exit(), ExitObservation::Pending);
        assert!(matches!(
            first.retire_capture(),
            Err(CaptureRetirementError::PendingExit)
        ));

        let peer_bytes = b"note";
        let peer_count = offer(&mut peer, peer_bytes, peer_bytes.len()).expect("peer prefix");
        assert_eq!(peer_count, 3);

        let retried_count = offer(&mut first, first_suffix, 4).expect("renewed first credit");
        assert_eq!(retried_count, 4);
        assert_eq!(first.process().output(), first_bytes);
        assert_eq!(peer.process().output(), b"not");
        assert_eq!(first.environment().as_units(), wide("MODE=first\0\0"));
        assert_eq!(peer.environment().as_units(), wide("MODE=peer\0\0"));

        first.exit_process(0x8000_0103).expect("first exit");
        let first_capture = first.retire_capture().expect("first capture");
        assert_eq!(first.observe_exit(), ExitObservation::Exited(0x8000_0103));
        assert_eq!(first.observe_exit(), ExitObservation::AlreadyObserved);
        assert!(matches!(
            first.retire_capture(),
            Err(CaptureRetirementError::AlreadyRetired)
        ));
        assert_eq!(first.write_stdout_prefix(b""), Err(FixtureError::Exited));
        assert_eq!(first_capture.stdout(), first_bytes);
        assert_eq!(first_capture.exit_status(), 0x8000_0103);
        assert_eq!(
            first_capture.external_backing(),
            ExternalBackingStatus::Unverified
        );

        assert_eq!(peer.observe_exit(), ExitObservation::Pending);
        let peer_retry = offer(&mut peer, &peer_bytes[peer_count..], 1).expect("full peer");
        assert_eq!(peer_retry, 0);
        peer.exit_process(0xdead_beef).expect("peer exit");
        assert_eq!(peer.observe_exit(), ExitObservation::Exited(0xdead_beef));
        let peer_capture = peer.retire_capture().expect("peer capture");
        assert_eq!(peer_capture.stdout(), b"not");
        assert_eq!(peer_capture.exit_status(), 0xdead_beef);

        println!(
            "first accepted: {first_count}, {paused_count}, {retried_count}; capture bytes: {}; exit: {:#010x}",
            first_capture.stdout().len(),
            first_capture.exit_status()
        );
        println!(
            "peer accepted: {peer_count}, {peer_retry}; capture bytes: {}; exit: {:#010x}",
            peer_capture.stdout().len(),
            peer_capture.exit_status()
        );
    }

    assert_eq!(&first_storage, b"alpha\n\xa5\xa5");
    assert_eq!(&peer_storage, b"not\xa5\xa5");
}
