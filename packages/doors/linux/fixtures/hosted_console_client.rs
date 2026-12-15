//! A hosted Linux console client over caller-supplied in-memory I/O.

#![forbid(unsafe_code)]

use core::cell::Cell;
use mrml_doors_common::console_bytes::append;
use mrml_doors_linux::{
    LinuxTermination, LinuxWaitStatus,
    console::{ConsoleDrive, ConsoleSession, ConsoleWriteError},
    descriptor::WriteByteCount,
    input::FiniteInput,
};

#[derive(Debug, Eq, PartialEq)]
enum CopyError {
    OutputStalled,
    Write(ConsoleWriteError),
}

fn forward_then_observe(
    session: &mut ConsoleSession<'_, '_>,
    mut write: impl FnMut(&[u8]) -> Option<WriteByteCount>,
    observe_wait: impl FnOnce() -> LinuxWaitStatus,
) -> Result<LinuxWaitStatus, CopyError> {
    loop {
        match session.drive(&mut write).map_err(CopyError::Write)? {
            ConsoleDrive::Progress(_) => {}
            ConsoleDrive::WouldBlock => return Err(CopyError::OutputStalled),
            ConsoleDrive::Eof => return Ok(observe_wait()),
        }
    }
}

#[test]
fn forwards_all_short_writes_before_observing_wait_status() {
    let mut input = FiniteInput::new(b"abcde\n");
    let mut scratch = [0; 4];
    let mut session = ConsoleSession::new(&mut input, &mut scratch).unwrap();
    let mut sink = [b'.'; 8];
    let mut occupied = 0;
    let requests: [&[u8]; 3] = [b"abcd", b"cd", b"e\n"];
    let calls = Cell::new(0);

    let result = forward_then_observe(
        &mut session,
        |pending| {
            let index = calls.get();
            assert_eq!(pending, requests[index]);
            calls.set(index + 1);

            let accepted = pending.len().min(2);
            let end = append(&mut sink, occupied, 6, &pending[..accepted])?;
            let count = WriteByteCount::from_prefix_growth(
                pending.len() as u64,
                occupied as u64,
                end as u64,
            )?;
            occupied = end;
            Some(count)
        },
        || {
            assert_eq!(calls.get(), requests.len());
            LinuxWaitStatus::from_raw(0).unwrap()
        },
    );

    assert_eq!(
        result,
        Ok(LinuxWaitStatus::Terminated(LinuxTermination::Exited(0)))
    );
    assert_eq!(&sink, b"abcde\n..");
}

#[test]
fn stops_on_zero_write_progress_without_reading_more_or_observing_wait() {
    let mut input = FiniteInput::new(b"abcde\n");
    let mut scratch = [0; 4];
    let mut session = ConsoleSession::new(&mut input, &mut scratch).unwrap();
    let mut sink = [b'.'; 8];
    let mut calls = 0;

    let result = forward_then_observe(
        &mut session,
        |pending| {
            let call = calls;
            calls += 1;
            match call {
                0 => {
                    assert_eq!(pending, b"abcd");
                    let end = append(&mut sink, 0, 6, &pending[..2])?;
                    WriteByteCount::from_prefix_growth(pending.len() as u64, 0, end as u64)
                }
                1 => {
                    assert_eq!(pending, b"cd");
                    WriteByteCount::from_prefix_growth(pending.len() as u64, 2, 2)
                }
                _ => panic!("unexpected write after zero progress"),
            }
        },
        || panic!("wait status requested with pending output"),
    );

    assert_eq!(result, Err(CopyError::OutputStalled));
    assert_eq!(&sink, b"ab......");
    let mut unread = [b'.'; 4];
    assert_eq!(input.read_into(&mut unread).get(), 2);
    assert_eq!(&unread, b"e\n..");
}

fn accept_prefix(
    pending: &[u8],
    accepted: usize,
    sink: &mut [u8],
    occupied: &mut usize,
) -> Option<WriteByteCount> {
    let budget = sink.len();
    let end = append(sink, *occupied, budget, pending.get(..accepted)?)?;
    let count =
        WriteByteCount::from_prefix_growth(pending.len() as u64, *occupied as u64, end as u64)?;
    *occupied = end;
    Some(count)
}

fn progress(bytes: i64) -> Result<ConsoleDrive, ConsoleWriteError> {
    Ok(ConsoleDrive::Progress(WriteByteCount::new(bytes).unwrap()))
}

#[test]
fn resumes_the_retained_tail_after_short_and_zero_writes() {
    let mut input = FiniteInput::new(b"abcde");
    let mut scratch = [0; 4];
    let mut session = ConsoleSession::new(&mut input, &mut scratch).unwrap();
    let mut sink = [b'.'; 6];
    let mut occupied = 0;

    assert_eq!(
        session.drive(|pending| {
            assert_eq!(pending, b"abcd");
            accept_prefix(pending, 2, &mut sink, &mut occupied)
        }),
        progress(2)
    );
    assert_eq!(
        session.drive(|pending| {
            assert_eq!(pending, b"cd");
            accept_prefix(pending, 0, &mut sink, &mut occupied)
        }),
        Ok(ConsoleDrive::WouldBlock)
    );
    assert_eq!(&sink, b"ab....");
    assert_eq!(
        session.drive(|pending| {
            assert_eq!(pending, b"cd");
            accept_prefix(pending, 2, &mut sink, &mut occupied)
        }),
        progress(2)
    );
    assert_eq!(
        session.drive(|pending| {
            assert_eq!(pending, b"e");
            accept_prefix(pending, 1, &mut sink, &mut occupied)
        }),
        progress(1)
    );
    assert_eq!(
        session.drive(|_| panic!("write at EOF")),
        Ok(ConsoleDrive::Eof)
    );
    assert_eq!(&sink, b"abcde.");
}

#[test]
fn resumed_client_observes_wait_after_drained_eof() {
    let mut input = FiniteInput::new(b"ok\n");
    let mut scratch = [0; 4];
    let mut session = ConsoleSession::new(&mut input, &mut scratch).unwrap();
    let mut sink = [b'.'; 4];
    let mut occupied = 0;
    let accepted = Cell::new(0);

    assert_eq!(
        session.drive(|pending| {
            assert_eq!(pending, b"ok\n");
            WriteByteCount::new(0)
        }),
        Ok(ConsoleDrive::WouldBlock)
    );
    let result = forward_then_observe(
        &mut session,
        |pending| {
            assert_eq!(pending, b"ok\n");
            let count = accept_prefix(pending, 3, &mut sink, &mut occupied)?;
            accepted.set(count.get());
            Some(count)
        },
        || {
            assert_eq!(accepted.get(), 3);
            LinuxWaitStatus::from_raw(0).unwrap()
        },
    );
    assert_eq!(
        result,
        Ok(LinuxWaitStatus::Terminated(LinuxTermination::Exited(0)))
    );
    assert_eq!(
        session.drive(|_| panic!("write after EOF")),
        Ok(ConsoleDrive::Eof)
    );
    assert_eq!(&sink, b"ok\n.");
}

#[test]
fn independent_console_sessions_keep_distinct_pending_bytes_and_eof() {
    let mut left_input = FiniteInput::new(b"abc");
    let mut right_input = FiniteInput::new(b"XY");
    let mut left_scratch = [0; 4];
    let mut right_scratch = [0; 4];
    let mut left = ConsoleSession::new(&mut left_input, &mut left_scratch).unwrap();
    let mut right = ConsoleSession::new(&mut right_input, &mut right_scratch).unwrap();
    let mut left_sink = [b'.'; 4];
    let mut right_sink = [b'.'; 4];
    let mut left_end = 0;
    let mut right_end = 0;

    assert_eq!(
        left.drive(|pending| {
            assert_eq!(pending, b"abc");
            accept_prefix(pending, 1, &mut left_sink, &mut left_end)
        }),
        progress(1)
    );
    assert_eq!(
        right.drive(|pending| {
            assert_eq!(pending, b"XY");
            accept_prefix(pending, 2, &mut right_sink, &mut right_end)
        }),
        progress(2)
    );
    assert_eq!(
        right.drive(|_| panic!("right write at EOF")),
        Ok(ConsoleDrive::Eof)
    );
    assert_eq!(
        left.drive(|pending| {
            assert_eq!(pending, b"bc");
            accept_prefix(pending, 2, &mut left_sink, &mut left_end)
        }),
        progress(2)
    );
    assert_eq!(
        left.drive(|_| panic!("left write at EOF")),
        Ok(ConsoleDrive::Eof)
    );
    assert_eq!(&left_sink, b"abc.");
    assert_eq!(&right_sink, b"XY..");
}
