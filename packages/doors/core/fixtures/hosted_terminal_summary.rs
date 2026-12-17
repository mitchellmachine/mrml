//! A caller keeps hosted terminal metadata after reclaiming both output buffers.

#![forbid(unsafe_code)]

use std::io::{ErrorKind, Read};

use mrml_windows_compat::{
    hosted_startup::EnvironmentBlockError,
    startup_session::{
        CaptureRetirementError, ExitObservation, ExternalBackingStatus, StartupSession,
        StartupSessionError, TerminalSummary,
    },
};

const COMMAND: &[u16] = &[65, 0];
const DIRECTORY: &[u16] = &[81, 58, 92, 0];
const ENVIRONMENT: &[u16] = &[0, 0];

fn start<'a>(out: &'a mut [u8], err: &'a mut [u8]) -> StartupSession<'a> {
    StartupSession::start_with_stderr(COMMAND, ENVIRONMENT, DIRECTORY, Some(out), err).unwrap()
}

fn verify(summary: TerminalSummary, stdout: usize, stderr: Option<usize>, exit: u32) {
    assert_eq!(summary.stdout_bytes(), stdout);
    assert_eq!(summary.stderr_bytes(), stderr);
    assert_eq!(summary.exit_status(), exit);
    assert_eq!(
        summary.external_backing(),
        ExternalBackingStatus::Unverified
    );
}

fn check_split_bytes_in_retired_streams() {
    let mut out = [0xa5; 6];
    let mut err = [0x7e; 6];
    let mut session = start(&mut out, &mut err);

    assert_eq!(session.write_stdout_prefix(b"x\r"), Ok(2));
    assert_eq!(session.write_stderr_prefix(b"\xe2\x82"), Ok(2));
    assert_eq!(session.write_stdout_prefix(b"\n\xc3"), Ok(2));
    assert_eq!(session.write_stderr_prefix(b"\xac\r\n"), Ok(3));
    assert_eq!(session.write_stdout_prefix(b"\xa9"), Ok(1));
    session.exit_process(0).unwrap();
    let capture = session.retire_capture().unwrap();

    let mut stdout = capture.stdout();
    let mut stderr = capture.stderr().unwrap();
    let mut stdout_bytes = [b'.'; 6];
    let mut stderr_bytes = [b'.'; 6];
    assert_eq!(stdout.read(&mut stdout_bytes[..2]).unwrap(), 2);
    assert_eq!(&stdout_bytes[..2], b"x\r");
    assert_eq!(stderr.read(&mut stderr_bytes[..2]).unwrap(), 2);
    assert_eq!(&stderr_bytes[..2], b"\xe2\x82");
    assert_eq!(stdout.read(&mut stdout_bytes[2..4]).unwrap(), 2);
    assert_eq!(&stdout_bytes[2..4], b"\n\xc3");

    assert_eq!(stderr.read(&mut stderr_bytes[2..]).unwrap(), 3);
    assert_eq!(stderr.read(&mut stderr_bytes[5..]).unwrap(), 0);
    assert_eq!(stderr_bytes, *b"\xe2\x82\xac\r\n.");
    assert_eq!(stdout.read(&mut stdout_bytes[4..]).unwrap(), 1);
    assert_eq!(stdout.read(&mut stdout_bytes[5..]).unwrap(), 0);
    assert_eq!(stdout_bytes, *b"x\r\n\xc3\xa9.");
    verify(capture.into_summary(), 5, Some(5), 0);
}

fn check_early_reader_drop_releases_only_its_capture() {
    let mut out = [b'.'; 5];
    let mut err = [b'.'; 2];
    let mut peer_out = [b'.'; 5];
    let mut peer_err = [b'.'; 2];
    let mut peer = start(&mut peer_out, &mut peer_err);
    assert_eq!(peer.write_stdout_prefix(b"stay"), Ok(4));
    assert_eq!(peer.write_stderr_prefix(b"?"), Ok(1));
    peer.exit_process(259).unwrap();
    let peer_capture = peer.retire_capture().unwrap();
    let mut survivor = peer_capture.stdout();
    let mut byte = [0];
    survivor.read_exact(&mut byte).unwrap();
    assert_eq!(byte, *b"s");

    let summary = {
        let mut session = start(&mut out, &mut err);
        assert_eq!(session.write_stdout_prefix(b"left"), Ok(4));
        assert_eq!(session.write_stderr_prefix(b"!"), Ok(1));
        session.exit_process(0).unwrap();
        let capture = session.retire_capture().unwrap();
        {
            let mut abandoned = capture.stdout();
            abandoned.read_exact(&mut byte).unwrap();
            assert_eq!(byte, *b"l");
            assert_eq!(abandoned, b"eft");
        }
        capture.into_summary()
    };
    assert_eq!(out, *b"left.");
    assert_eq!(err, *b"!.");
    out.fill(b'x');
    err.fill(b'y');
    verify(summary, 4, Some(1), 0);

    // Reopening the same capture starts at its beginning without moving the survivor.
    peer_capture.stdout().read_exact(&mut byte).unwrap();
    assert_eq!(byte, *b"s");
    let mut tail = [0; 3];
    survivor.read_exact(&mut tail).unwrap();
    assert_eq!(tail, *b"tay");
    assert_eq!(survivor.read(&mut byte).unwrap(), 0);
    assert_eq!(peer_capture.stderr(), Some(b"?".as_slice()));
    assert_eq!(peer.observe_exit(), ExitObservation::Exited(259));
    verify(peer_capture.into_summary(), 4, Some(1), 259);
}

fn report_exit(job: &str, exit: u32, stdout_unread: usize, stderr_unread: usize) {
    println!(
        "job={job} event=exit-observed exit={exit:#010x} stdout_unread={stdout_unread} stderr_unread={stderr_unread}"
    );
}

fn report_drained(job: &str, stdout: &[u8], stderr: &[u8], exit: u32) {
    let stdout = std::str::from_utf8(stdout).expect("synthetic stdout is UTF-8");
    let stderr = std::str::from_utf8(stderr).expect("synthetic stderr is UTF-8");
    println!(
        "job={job} event=drained stdout={stdout} stderr={stderr} stdout_eof=true stderr_eof=true exit={exit:#010x}"
    );
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum TwoJobReadout {
    Silent,
    Plain,
    SplitUtf8,
}

fn check_post_exit_drain_while_peer_writes(mode: TwoJobReadout) {
    let readout = mode != TwoJobReadout::Silent;
    let (first_output, first_error, peer_output, peer_error) = if mode == TwoJobReadout::SplitUtf8 {
        (
            b"\xe7\x8c\xab",
            b"\xc3\xa9",
            b"\xe2\x82\xac",
            &b"\xce\xbb"[..],
        )
    } else {
        (b"abc", b"!?", b"xyz", &b"~"[..])
    };
    let mut out = [b'.'; 4];
    let mut err = [b'.'; 3];
    let mut peer_out = [b'.'; 4];
    let mut peer_err = [b'.'; 2];
    let mut first = start(&mut out, &mut err);
    let mut peer = start(&mut peer_out, &mut peer_err);
    assert_eq!(first.write_stdout_prefix(first_output), Ok(3));
    assert_eq!(first.write_stderr_prefix(first_error), Ok(2));
    assert_eq!(peer.write_stdout_prefix(&peer_output[..1]), Ok(1));

    first.exit_process(0x8000_0103).unwrap();
    let ExitObservation::Exited(first_exit) = first.observe_exit() else {
        panic!("first modeled exit should be ready");
    };
    assert_eq!(first_exit, 0x8000_0103);
    let capture = first.retire_capture().unwrap();
    let mut stdout = capture.stdout();
    let mut stderr = capture.stderr().unwrap();
    if readout {
        report_exit("first", first_exit, stdout.len(), stderr.len());
    }
    let mut received_out = [b'.'; 4];
    let mut received_err = [b'.'; 3];
    assert_eq!(stdout.read(&mut received_out[..1]).unwrap(), 1);
    assert_eq!(stderr.read(&mut received_err[..1]).unwrap(), 1);
    assert_eq!(received_out, [first_output[0], b'.', b'.', b'.']);
    assert_eq!(received_err, [first_error[0], b'.', b'.']);
    if readout {
        println!(
            "job=first event=partial-read stdout_unread={} stderr_unread={}",
            stdout.len(),
            stderr.len()
        );
    }

    assert_eq!(peer.observe_exit(), ExitObservation::Pending);
    let stdout_written = peer.write_stdout_prefix(&peer_output[1..2]).unwrap();
    let stderr_written = peer.write_stderr_prefix(peer_error).unwrap();
    assert_eq!((stdout_written, stderr_written), (1, peer_error.len()));
    if readout {
        println!(
            "job=peer event=progress exit=pending stdout_written={stdout_written} stderr_written={stderr_written}"
        );
    }
    assert_eq!(first.observe_exit(), ExitObservation::AlreadyObserved);
    assert!(matches!(
        first.retire_capture(),
        Err(CaptureRetirementError::AlreadyRetired)
    ));

    assert_eq!(stderr.read(&mut received_err[1..]).unwrap(), 1);
    assert_eq!(stderr.read(&mut received_err[2..]).unwrap(), 0);
    assert_eq!(stdout.read(&mut received_out[1..]).unwrap(), 2);
    assert_eq!(stdout.read(&mut received_out[3..]).unwrap(), 0);
    assert_eq!(&received_out[..3], first_output);
    assert_eq!(&received_err[..2], first_error);
    assert_eq!((received_out[3], received_err[2]), (b'.', b'.'));
    let summary = capture.into_summary();
    verify(summary, 3, Some(2), first_exit);
    if readout {
        report_drained(
            "first",
            &received_out[..3],
            &received_err[..2],
            summary.exit_status(),
        );
    }

    assert_eq!(peer.observe_exit(), ExitObservation::Pending);
    assert_eq!(peer.write_stdout_prefix(&peer_output[2..]), Ok(1));
    peer.exit_process(19).unwrap();
    let peer_capture = peer.retire_capture().unwrap();
    let ExitObservation::Exited(peer_exit) = peer.observe_exit() else {
        panic!("peer modeled exit should be ready");
    };
    assert_eq!(peer_exit, 19);
    let mut stdout = peer_capture.stdout();
    let mut stderr = peer_capture.stderr().unwrap();
    if readout {
        report_exit("peer", peer_exit, stdout.len(), stderr.len());
    }
    let mut received_out = [b'.'; 4];
    let mut received_err = [b'.'; 3];
    assert_eq!(stdout.read(&mut received_out[..1]).unwrap(), 1);
    assert_eq!(stderr.read(&mut received_err[..1]).unwrap(), 1);
    assert_eq!(received_out, [peer_output[0], b'.', b'.', b'.']);
    assert_eq!(received_err, [peer_error[0], b'.', b'.']);
    if mode == TwoJobReadout::SplitUtf8 {
        println!(
            "job=peer event=partial-read stdout_unread={} stderr_unread={}",
            stdout.len(),
            stderr.len()
        );
    }
    let stderr_count = peer_error.len();
    assert_eq!(stdout.read(&mut received_out[1..]).unwrap(), 2);
    assert_eq!(stdout.read(&mut received_out[3..]).unwrap(), 0);
    assert_eq!(
        stderr.read(&mut received_err[1..]).unwrap(),
        stderr_count - 1
    );
    assert_eq!(stderr.read(&mut received_err[stderr_count..]).unwrap(), 0);
    assert_eq!(&received_out[..3], peer_output);
    assert_eq!(&received_err[..stderr_count], peer_error);
    assert_eq!((received_out[3], received_err[stderr_count]), (b'.', b'.'));
    let summary = peer_capture.into_summary();
    verify(summary, 3, Some(stderr_count), peer_exit);
    if readout {
        report_drained(
            "peer",
            &received_out[..3],
            &received_err[..stderr_count],
            summary.exit_status(),
        );
    }
}

fn main() -> Result<(), &'static str> {
    let mut args = std::env::args_os().skip(1);
    const USAGE: &str = "usage: hosted_terminal_summary [--follow-two-jobs [--split-utf8]]";
    match args.next() {
        None => check_post_exit_drain_while_peer_writes(TwoJobReadout::Silent),
        Some(mode) if mode == "--follow-two-jobs" => {
            let readout = match args.next() {
                None => TwoJobReadout::Plain,
                Some(option) if option == "--split-utf8" && args.next().is_none() => {
                    TwoJobReadout::SplitUtf8
                }
                _ => return Err(USAGE),
            };
            check_post_exit_drain_while_peer_writes(readout);
            return Ok(());
        }
        Some(_) => return Err(USAGE),
    }
    check_split_bytes_in_retired_streams();
    check_early_reader_drop_releases_only_its_capture();
    let mut out = [0xa5; 6];
    let mut err = [0xa5; 4];
    let mut peer_out = [0x7e; 4];
    let mut peer_err = [0x7e; 3];

    assert!(matches!(
        StartupSession::start_with_stderr(COMMAND, &[0], DIRECTORY, Some(&mut out), &mut err),
        Err(StartupSessionError::Environment(
            EnvironmentBlockError::MissingTerminator
        ))
    ));
    assert_eq!(out, [0xa5; 6]);
    assert_eq!(err, [0xa5; 4]);

    let (summary, peer_summary) = {
        let mut caller = start(&mut out[..5], &mut err[..3]);
        let text = b"hello";
        let prefix = caller.write_stdout_prefix(&text[..2]).unwrap();
        assert_eq!(prefix, 2);
        assert_eq!(caller.observe_exit(), ExitObservation::Pending);
        assert!(matches!(
            caller.retire_capture(),
            Err(CaptureRetirementError::PendingExit)
        ));

        let mut peer = start(&mut peer_out[..3], &mut peer_err[..2]);
        assert_eq!(peer.write_stdout_prefix(b"ok"), Ok(2));
        assert_eq!(peer.write_stderr_prefix(b"."), Ok(1));
        peer.exit_process(259).unwrap();
        let peer_capture = peer.retire_capture().unwrap();
        let mut peer_stdout = peer_capture.stdout();

        assert_eq!(caller.observe_exit(), ExitObservation::Pending);
        assert_eq!(caller.write_stdout_prefix(&text[prefix..]), Ok(3));
        let diagnostic = b"note";
        let diagnostic_count = caller.write_stderr_prefix(diagnostic).unwrap();
        assert_eq!(diagnostic_count, 3);
        assert_eq!(
            caller.write_stderr_prefix(&diagnostic[diagnostic_count..]),
            Ok(0)
        );

        caller.exit_process(u32::MAX).unwrap();
        let capture = caller.retire_capture().unwrap();
        let mut remaining_stdout = capture.stdout();
        let mut destination = [b'.'; 7];
        assert_eq!(remaining_stdout.read(&mut destination[..0]).unwrap(), 0);
        assert_eq!(destination, *b".......");
        let mut peer_byte = [0];
        assert_eq!(peer_stdout.read(&mut peer_byte[..0]).unwrap(), 0);
        assert_eq!(remaining_stdout.read(&mut destination[..2]).unwrap(), 2);
        assert_eq!(destination, *b"he.....");
        assert_eq!(peer_stdout.read(&mut peer_byte).unwrap(), 1);
        assert_eq!(peer_byte, *b"o");
        assert_eq!(remaining_stdout.read(&mut destination[..0]).unwrap(), 0);
        assert_eq!(peer_stdout.read(&mut peer_byte[..0]).unwrap(), 0);

        let mut peer_exact = peer_stdout;
        let mut peer_tail = [b'.'; 2];
        assert_eq!(peer_stdout.read(&mut peer_tail).unwrap(), 1);
        assert_eq!(peer_tail, *b"k.");
        assert_eq!(peer_stdout.read(&mut peer_byte).unwrap(), 0);
        assert_eq!(remaining_stdout.read(&mut destination[2..]).unwrap(), 3);
        assert_eq!(remaining_stdout.read(&mut destination[5..]).unwrap(), 0);
        assert_eq!(destination, *b"hello..");
        assert_eq!(capture.stdout(), text);
        assert_eq!(capture.stderr(), Some(b"not".as_slice()));
        assert_eq!(peer_capture.stderr(), Some(b".".as_slice()));

        let error = peer_exact.read_exact(&mut [0; 2]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
        assert_eq!(peer.process().exit_status(), Some(259));
        // Reading either capture leaves both first exit observations available.
        assert_eq!(caller.observe_exit(), ExitObservation::Exited(u32::MAX));
        assert_eq!(peer.observe_exit(), ExitObservation::Exited(259));
        assert_eq!(caller.observe_exit(), ExitObservation::AlreadyObserved);
        assert_eq!(peer.observe_exit(), ExitObservation::AlreadyObserved);
        assert_eq!(peer_capture.stdout(), b"ok");
        let peer_summary = peer_capture.into_summary();
        assert_eq!(&peer_out, b"ok~~");
        assert_eq!(&peer_err, b".~~");
        peer_out.fill(0x11);
        peer_err.fill(0x22);
        verify(peer_summary, 2, Some(1), 259);
        (capture.into_summary(), peer_summary)
    };
    assert_eq!(&out, b"hello\xa5");
    assert_eq!(&err, b"not\xa5");
    {
        let mut replacement = start(&mut out, &mut err);
        assert_eq!(replacement.write_stdout_prefix(b"reset!"), Ok(6));
        assert_eq!(replacement.write_stderr_prefix(b"new!"), Ok(4));
        replacement.exit_process(0).unwrap();
        let capture = replacement.retire_capture().unwrap();
        assert_eq!(capture.stdout(), b"reset!");
        assert_eq!(capture.stderr(), Some(b"new!".as_slice()));
    }

    {
        let mut empty = start(&mut out, &mut err[..0]);
        empty.exit_process(0).unwrap();
        verify(
            empty.retire_capture().unwrap().into_summary(),
            0,
            Some(0),
            0,
        );
    }
    {
        let mut absent = StartupSession::start(COMMAND, ENVIRONMENT, DIRECTORY, None).unwrap();
        absent.exit_process(0).unwrap();
        verify(absent.retire_capture().unwrap().into_summary(), 0, None, 0);
    }

    verify(summary, 5, Some(3), u32::MAX);
    verify(peer_summary, 2, Some(1), 259);
    println!("invalid environment refused; both buffers reused on retry");
    println!(
        "peer retired first: stdout {}, stderr {}, exit {:#010x}",
        peer_summary.stdout_bytes(),
        peer_summary.stderr_bytes().unwrap(),
        peer_summary.exit_status()
    );
    println!(
        "caller retired: stdout {}, stderr {}, exit {:#010x}",
        summary.stdout_bytes(),
        summary.stderr_bytes().unwrap(),
        summary.exit_status()
    );
    Ok(())
}
