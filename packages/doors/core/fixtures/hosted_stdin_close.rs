//! Deterministic EOF and explicit input closure in two hosted consoles.

#![forbid(unsafe_code)]

use core::num::NonZeroUsize;
use mrml_windows_compat::{
    FixtureError, STD_OUTPUT_HANDLE,
    hosted::{HostedConsole, STD_ERROR_HANDLE, StdinRead, StdinState},
};

fn check_empty_grant() {
    let mut empty = HostedConsole::with_stdin(b"", None, None).expect("empty input grant");
    let ungranted = HostedConsole::new(None, None).expect("no input grant");
    let token = empty.stdin_handle().expect("empty input still has a token");
    let mut destination = [b'.'];

    assert_eq!(
        ungranted.stdin_handle(),
        Err(FixtureError::ConsoleNotGranted)
    );
    assert_eq!(
        ungranted.stdin_state(token),
        Err(FixtureError::InvalidHandle)
    );
    assert_eq!(empty.stdin_state(token), Ok(StdinState::Eof));
    assert_eq!(
        empty.read_stdin(token, &mut []),
        Ok(StdinRead::EmptyRequest)
    );
    assert_eq!(
        empty.read_stdin(token, &mut destination),
        Ok(StdinRead::Eof)
    );
    assert_eq!(empty.stdin_state(token), Ok(StdinState::Eof));
    assert_eq!(destination, [b'.']);
}

fn check_exit_after_eof_preserves_peer_cursor() {
    let mut first = HostedConsole::with_stdin(b"a", None, None).expect("first input grant");
    let mut peer = HostedConsole::with_stdin(b"xy", None, None).expect("peer input grant");
    let first_input = first.stdin_handle().expect("first input token");
    let peer_input = peer.stdin_handle().expect("peer input token");
    let mut first_byte = [b'.'];
    let mut peer_byte = [b'.'];

    assert_eq!(
        peer.read_stdin(peer_input, &mut peer_byte),
        Ok(StdinRead::Bytes(1))
    );
    assert_eq!(peer_byte, *b"x");
    assert_eq!(
        first.read_stdin(first_input, &mut first_byte),
        Ok(StdinRead::Bytes(1))
    );
    assert_eq!(first_byte, *b"a");
    assert_eq!(first.stdin_state(first_input), Ok(StdinState::Eof));
    assert_eq!(
        first.read_stdin(first_input, &mut first_byte),
        Ok(StdinRead::Eof)
    );

    assert_eq!(first.exit_process(0), Ok(()));
    assert_eq!(first.stdin_state(first_input), Err(FixtureError::Exited));
    assert_eq!(
        first.read_stdin(first_input, &mut first_byte),
        Err(FixtureError::Exited)
    );
    assert_eq!(first_byte, *b"a");
    assert_eq!(
        peer.stdin_state(peer_input),
        Ok(StdinState::BytesRemaining(NonZeroUsize::MIN))
    );
    assert_eq!(
        peer.read_stdin(peer_input, &mut peer_byte),
        Ok(StdinRead::Bytes(1))
    );
    assert_eq!(peer_byte, *b"y");
    assert_eq!(
        peer.read_stdin(peer_input, &mut peer_byte),
        Ok(StdinRead::Eof)
    );
    assert_eq!(peer.stdin_state(peer_input), Ok(StdinState::Eof));
    assert_eq!(peer_byte, *b"y");
    assert_eq!(peer.exit_status(), None);
    assert_eq!(first.exit_status(), Some(0));
}

fn check_replacement_after_partial_read() {
    let mut input = *b"ab";
    let mut stdout = [b'.'; 2];
    let mut byte = [b'.'];
    let (old_token, old_stdout, old_exit) = {
        let mut first = HostedConsole::with_stdin(&input, Some(&mut stdout), None).unwrap();
        let token = first.stdin_handle().unwrap();
        let output = first.get_std_handle(STD_OUTPUT_HANDLE).unwrap();
        assert_eq!(first.read_stdin(token, &mut byte), Ok(StdinRead::Bytes(1)));
        assert_eq!(byte, *b"a");
        assert_eq!(
            first.stdin_state(token),
            Ok(StdinState::BytesRemaining(NonZeroUsize::MIN))
        );
        assert_eq!(first.write_prefix(output, &byte), Ok(1));
        assert_eq!(first.exit_process(37), Ok(()));
        assert_eq!(first.stdin_state(token), Err(FixtureError::Exited));
        (token, first.stdout().to_vec(), first.exit_status())
    };

    input.copy_from_slice(b"xy");
    byte = [b'.'];
    let mut replacement = HostedConsole::with_stdin(&input, Some(&mut stdout), None).unwrap();
    let token = replacement.stdin_handle().unwrap();
    assert_eq!(
        replacement.stdin_state(old_token),
        Err(FixtureError::InvalidHandle)
    );
    assert_eq!(
        replacement.read_stdin(old_token, &mut byte),
        Err(FixtureError::InvalidHandle)
    );
    assert_eq!(
        replacement.close_stdin(old_token),
        Err(FixtureError::InvalidHandle)
    );
    assert_eq!(byte, *b".");
    assert_eq!(
        replacement.stdin_state(token),
        Ok(StdinState::BytesRemaining(NonZeroUsize::new(2).unwrap()))
    );
    assert!(replacement.stdout().is_empty());
    assert_eq!(replacement.exit_status(), None);

    let output = replacement.get_std_handle(STD_OUTPUT_HANDLE).unwrap();
    for expected in *b"xy" {
        assert_eq!(
            replacement.read_stdin(token, &mut byte),
            Ok(StdinRead::Bytes(1))
        );
        assert_eq!(byte, [expected]);
        assert_eq!(replacement.write_prefix(output, &byte), Ok(1));
    }
    assert_eq!(replacement.stdin_state(token), Ok(StdinState::Eof));
    assert_eq!(replacement.read_stdin(token, &mut byte), Ok(StdinRead::Eof));
    assert_eq!(byte, *b"y");
    assert_eq!(replacement.exit_process(0), Ok(()));
    assert_eq!(replacement.stdout(), b"xy");
    assert_eq!(replacement.exit_status(), Some(0));
    assert_eq!(old_stdout, b"a");
    assert_eq!(old_exit, Some(37));
}

fn check_empty_text_io_leaves_both_sessions_live() {
    let mut out = [b'.'; 3];
    let mut peer_out = [b'?'; 3];
    let mut first = HostedConsole::with_stdin(b"ab", Some(&mut out), None).unwrap();
    let mut peer = HostedConsole::with_stdin(b"xy", Some(&mut peer_out), None).unwrap();
    let input = first.stdin_handle().unwrap();
    let output = first.get_std_handle(STD_OUTPUT_HANDLE).unwrap();
    let peer_input = peer.stdin_handle().unwrap();
    let peer_output = peer.get_std_handle(STD_OUTPUT_HANDLE).unwrap();

    let mut first_text = [b'.'; 2];
    assert_eq!(
        first.read_stdin(input, &mut first_text[..1]),
        Ok(StdinRead::Bytes(1))
    );
    assert_eq!(first_text, *b"a.");
    assert_eq!(first.write_prefix(output, &first_text[..1]), Ok(1));
    assert_eq!(
        first.read_stdin(input, &mut first_text[..0]),
        Ok(StdinRead::EmptyRequest)
    );
    assert_eq!(first.write_prefix(output, b""), Ok(0));

    let mut peer_text = [0; 2];
    assert_eq!(
        peer.read_stdin(peer_input, &mut peer_text),
        Ok(StdinRead::Bytes(2))
    );
    assert_eq!(peer_text, *b"xy");
    assert_eq!(peer.write_prefix(peer_output, &peer_text), Ok(2));

    assert_eq!(
        first.stdin_state(input),
        Ok(StdinState::BytesRemaining(NonZeroUsize::MIN))
    );
    assert_eq!(first.stdout(), b"a");
    assert_eq!(first_text, *b"a.");
    assert_eq!(
        first.read_stdin(input, &mut first_text),
        Ok(StdinRead::Bytes(1))
    );
    assert_eq!(first_text, *b"b.");
    assert_eq!(first.write_prefix(output, &first_text[..1]), Ok(1));
    assert_eq!(first.stdout(), b"ab");
    assert_eq!(peer.stdout(), b"xy");
}

fn main() {
    check_empty_text_io_leaves_both_sessions_live();
    check_replacement_after_partial_read();
    check_empty_grant();
    check_exit_after_eof_preserves_peer_cursor();
    let mut first_stdout = [0; 8];
    let mut second_stdout = [0; 8];
    let mut first_stderr = [0; 1];
    let mut second_stderr = [0; 1];
    let mut first =
        HostedConsole::with_stdin(b"ab", Some(&mut first_stdout), Some(&mut first_stderr))
            .expect("first hosted streams");
    let mut second =
        HostedConsole::with_stdin(b"xyz", Some(&mut second_stdout), Some(&mut second_stderr))
            .expect("second hosted streams");
    let first_input = first.stdin_handle().expect("first input grant");
    let second_input = second.stdin_handle().expect("second input grant");
    let first_output = first
        .get_std_handle(STD_OUTPUT_HANDLE)
        .expect("first stdout grant");
    let second_output = second
        .get_std_handle(STD_OUTPUT_HANDLE)
        .expect("second stdout grant");
    let first_error = first
        .get_std_handle(STD_ERROR_HANDLE)
        .expect("first stderr grant");
    let second_error = second
        .get_std_handle(STD_ERROR_HANDLE)
        .expect("second stderr grant");

    let mut first_bytes = [b'.'; 2];
    let mut second_bytes = [b'.'; 2];
    assert_eq!(
        first.stdin_state(first_input),
        Ok(StdinState::BytesRemaining(NonZeroUsize::new(2).unwrap()))
    );
    assert_eq!(
        first.stdin_state(second_input),
        Err(FixtureError::InvalidHandle)
    );
    assert_eq!(
        first.read_stdin(first_input, &mut first_bytes),
        Ok(StdinRead::Bytes(2))
    );
    assert_eq!(first.stdin_state(first_input), Ok(StdinState::Eof));
    assert_eq!(
        second.stdin_state(second_input),
        Ok(StdinState::BytesRemaining(NonZeroUsize::new(3).unwrap()))
    );
    assert_eq!(
        first.read_stdin(first_input, &mut first_bytes),
        Ok(StdinRead::Eof)
    );
    assert_eq!(
        first.read_stdin(first_input, &mut first_bytes),
        Ok(StdinRead::Eof)
    );
    assert_eq!(
        first.close_stdin(second_input),
        Err(FixtureError::InvalidHandle)
    );
    assert_eq!(
        second.read_stdin(second_input, &mut second_bytes[..1]),
        Ok(StdinRead::Bytes(1))
    );

    assert_eq!(first.close_stdin(first_input), Ok(()));
    assert_eq!(
        first.stdin_state(first_input),
        Err(FixtureError::InvalidHandle)
    );
    assert_eq!(
        second.stdin_state(second_input),
        Ok(StdinState::BytesRemaining(NonZeroUsize::new(2).unwrap()))
    );
    assert_eq!(
        first.close_stdin(first_input),
        Err(FixtureError::InvalidHandle)
    );
    assert_eq!(
        first.read_stdin(first_input, &mut first_bytes),
        Err(FixtureError::InvalidHandle)
    );
    assert_eq!(first_bytes, *b"ab");
    assert_eq!(first.write_prefix(first_output, &first_bytes), Ok(2));
    assert_eq!(first.write_prefix(first_error, b"L"), Ok(1));
    first.exit_process(0x8000_0103).expect("first modeled exit");
    assert_eq!(first.stdin_state(first_input), Err(FixtureError::Exited));

    assert_eq!(second.exit_status(), None);
    assert_eq!(
        second.read_stdin(second_input, &mut second_bytes[1..]),
        Ok(StdinRead::Bytes(1))
    );
    assert_eq!(second_bytes, *b"xy");
    assert_eq!(
        second.stdin_state(second_input),
        Ok(StdinState::BytesRemaining(NonZeroUsize::MIN))
    );
    assert_eq!(second.close_stdin(second_input), Ok(()));
    assert_eq!(
        second.read_stdin(second_input, &mut second_bytes),
        Err(FixtureError::InvalidHandle)
    );
    assert_eq!(second.stdin_handle(), Err(FixtureError::ConsoleNotGranted));
    assert_eq!(second.write_prefix(second_output, &second_bytes), Ok(2));
    assert_eq!(second.write_prefix(second_error, b"R"), Ok(1));
    second
        .exit_process(0xdead_beef)
        .expect("second modeled exit");

    assert_eq!(first.stdout(), b"ab");
    assert_eq!(first.stderr(), Some(&b"L"[..]));
    assert_eq!(second.stdout(), b"xy");
    assert_eq!(second.stderr(), Some(&b"R"[..]));
    assert_eq!(first.exit_status(), Some(0x8000_0103));
    assert_eq!(second.exit_status(), Some(0xdead_beef));
    println!("first stdin: ab, EOF twice, closed; stdout: ab; stderr: L");
    println!("second stdin: xy, closed before z; stdout: xy; stderr: R");
    println!(
        "modeled exits: {:#010x}, {:#010x}",
        first.exit_status().expect("first exit"),
        second.exit_status().expect("second exit")
    );
}
