//! A hosted Linux console client over caller-supplied in-memory I/O.

#![forbid(unsafe_code)]

use core::cell::Cell;
use mrml_doors_common::console_bytes::append;
use mrml_doors_linux::{
    LinuxTermination, LinuxWaitStatus,
    console::{
        ConsoleCancellation, ConsoleDrive, ConsoleSession, ConsoleTerminalError,
        ConsoleTerminalState, ConsoleWriteError, ConsoleWriteFinish, ConsoleWriteSnapshot,
        ConsoleWriteState, ConsoleWriteStatusError, HostedConsoleLifecycle,
    },
    descriptor::WriteByteCount,
    input::{
        ConsoleRead, ConsoleReadAvailability, ConsoleReadClose, ConsoleReadSession,
        ConsoleReadState, FiniteInput,
    },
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

#[test]
fn cancels_only_the_unwritten_tail_and_leaves_the_peer_usable() {
    let mut input = FiniteInput::new(b"abcde");
    let mut peer_input = FiniteInput::new(b"XY");
    let mut scratch = [0; 3];
    let mut peer_scratch = [0; 2];
    let mut session = ConsoleSession::new(&mut input, &mut scratch).unwrap();
    let mut peer = ConsoleSession::new(&mut peer_input, &mut peer_scratch).unwrap();
    let mut sink = [b'.'; 5];
    let mut peer_sink = [b'.'; 3];
    let mut end = 0;
    let mut peer_end = 0;

    assert_eq!(
        session.drive(|pending| {
            assert_eq!(pending, b"abc");
            accept_prefix(pending, 1, &mut sink, &mut end)
        }),
        progress(1)
    );
    assert_eq!(
        peer.drive(|pending| accept_prefix(pending, 1, &mut peer_sink, &mut peer_end)),
        progress(1)
    );

    assert_eq!(session.cancel_pending_write(), Some(&b"bc"[..]));
    assert_eq!(session.cancel_pending_write(), None);
    assert_eq!(&sink, b"a....");
    assert_eq!(&peer_sink, b"X..");
    assert_eq!(
        peer.drive(|pending| {
            assert_eq!(pending, b"Y");
            accept_prefix(pending, 1, &mut peer_sink, &mut peer_end)
        }),
        progress(1)
    );
    assert_eq!(
        peer.drive(|_| panic!("peer write at EOF")),
        Ok(ConsoleDrive::Eof)
    );

    let wrote_remaining = Cell::new(false);
    let observed = forward_then_observe(
        &mut session,
        |pending| {
            assert_eq!(pending, b"de");
            assert!(!wrote_remaining.replace(true));
            accept_prefix(pending, 2, &mut sink, &mut end)
        },
        || {
            assert!(wrote_remaining.get());
            LinuxWaitStatus::from_raw(7 << 8).unwrap()
        },
    );
    assert_eq!(
        observed,
        Ok(LinuxWaitStatus::Terminated(LinuxTermination::Exited(7)))
    );
    assert_eq!(&sink, b"ade..");
    assert_eq!(&peer_sink, b"XY.");
}

#[test]
fn cancellation_after_zero_progress_keeps_eof_a_separate_drive_result() {
    let mut input = FiniteInput::new(b"abc");
    let mut scratch = [0; 4];
    let mut session = ConsoleSession::new(&mut input, &mut scratch).unwrap();
    assert_eq!(session.cancel_pending_write(), None);
    assert_eq!(
        session.drive_with_status(|pending| {
            assert_eq!(pending, b"abc");
            Ok(WriteByteCount::new(0).unwrap())
        }),
        Ok(ConsoleDrive::WouldBlock)
    );
    assert_eq!(session.cancel_pending_write(), Some(&b"abc"[..]));
    assert_eq!(session.cancel_pending_write(), None);
    assert_eq!(
        session.drive_with_status(|_| panic!("cancelled bytes were offered again")),
        Ok(ConsoleDrive::Eof)
    );
    assert_eq!(session.cancel_pending_write(), None);
    assert_eq!(
        session.drive(|_| panic!("write after EOF")),
        Ok(ConsoleDrive::Eof)
    );
}

#[test]
fn retries_cancelled_tail_once_before_draining_unread_input_and_observing_wait() {
    let mut input = FiniteInput::new(b"abcde");
    let mut scratch = [0; 3];
    let mut sink = [b'.'; 5];
    let mut end = 0;
    let mut retry = [0; 2];

    {
        let mut session = ConsoleSession::new(&mut input, &mut scratch).unwrap();
        assert_eq!(
            session.drive(|pending| {
                assert_eq!(pending, b"abc");
                accept_prefix(pending, 1, &mut sink, &mut end)
            }),
            progress(1)
        );
        assert_eq!(session.pending_write_len(), 2);
        retry.copy_from_slice(session.cancel_pending_write().unwrap());
        assert_eq!(session.pending_write_len(), 0);
        assert_eq!(session.cancel_pending_write(), None);
        // End the borrow with unread input still available to the caller.
    }
    assert_eq!(&sink, b"a....");
    assert_eq!(&retry, b"bc");

    {
        let mut retry_input = FiniteInput::new(&retry);
        let mut retry_session = ConsoleSession::new(&mut retry_input, &mut scratch).unwrap();
        assert_eq!(
            retry_session.drive(|pending| {
                assert_eq!(pending, b"bc");
                accept_prefix(pending, 1, &mut sink, &mut end)
            }),
            progress(1)
        );
        assert_eq!(retry_session.pending_write_len(), 1);
        assert_eq!(
            retry_session.drive(|pending| {
                assert_eq!(pending, b"c");
                accept_prefix(pending, 1, &mut sink, &mut end)
            }),
            progress(1)
        );
        assert_eq!(retry_session.pending_write_len(), 0);
    }
    assert_eq!(&sink, b"abc..");

    let observed = {
        let mut session = ConsoleSession::new(&mut input, &mut scratch).unwrap();
        let accepted = Cell::new(false);
        let result = forward_then_observe(
            &mut session,
            |pending| {
                assert_eq!(pending, b"de");
                assert!(!accepted.replace(true));
                accept_prefix(pending, 2, &mut sink, &mut end)
            },
            || {
                assert!(accepted.get());
                LinuxWaitStatus::from_raw(7 << 8).unwrap()
            },
        );
        assert_eq!(
            session.drive(|_| panic!("write after observed EOF")),
            Ok(ConsoleDrive::Eof)
        );
        result
    };
    assert_eq!(
        observed,
        Ok(LinuxWaitStatus::Terminated(LinuxTermination::Exited(7)))
    );
    assert_eq!(&sink, b"abcde");
}

#[test]
fn finish_preserves_backpressured_bytes_and_keeps_peer_writable() {
    let mut input = FiniteInput::new(b"abc");
    let mut peer_input = FiniteInput::new(b"XY");
    let mut scratch = [0; 3];
    let mut peer_scratch = [0; 2];
    let mut session = ConsoleSession::new(&mut input, &mut scratch).unwrap();
    let mut peer = ConsoleSession::new(&mut peer_input, &mut peer_scratch).unwrap();
    let mut sink = [b'.'; 4];
    let mut peer_sink = [b'.'; 3];
    let mut end = 0;
    let mut peer_end = 0;

    assert_eq!(session.finish_write(), ConsoleWriteFinish::AwaitingEof);
    assert_eq!(
        session.drive(|pending| accept_prefix(pending, 1, &mut sink, &mut end)),
        progress(1)
    );
    assert_eq!(
        session.drive(|pending| {
            assert_eq!(pending, b"bc");
            WriteByteCount::new(0)
        }),
        Ok(ConsoleDrive::WouldBlock)
    );
    for _ in 0..2 {
        assert_eq!(session.finish_write(), ConsoleWriteFinish::PendingBytes(2));
    }
    assert_eq!(&sink, b"a...");
    assert_eq!(session.pending_write_len(), 2);
    assert_eq!(
        peer.drive(|pending| accept_prefix(pending, 1, &mut peer_sink, &mut peer_end)),
        progress(1)
    );
    assert_eq!(
        session.drive(|pending| {
            assert_eq!(pending, b"bc");
            accept_prefix(pending, 2, &mut sink, &mut end)
        }),
        progress(2)
    );
    assert_eq!(session.finish_write(), ConsoleWriteFinish::AwaitingEof);
    assert_eq!(
        session.drive(|_| panic!("unexpected write at EOF")),
        Ok(ConsoleDrive::Eof)
    );
    assert_eq!(session.finish_write(), ConsoleWriteFinish::Finished);
    assert_eq!(
        peer.drive(|pending| {
            assert_eq!(pending, b"Y");
            accept_prefix(pending, 1, &mut peer_sink, &mut peer_end)
        }),
        progress(1)
    );
    assert_eq!(&sink, b"abc.");
    assert_eq!(&peer_sink, b"XY.");
}

#[test]
fn repeated_finish_preserves_accepted_bytes_and_separate_wait_observation() {
    let mut input = FiniteInput::new(b"ok");
    let mut scratch = [0; 2];
    let mut sink = [b'.'; 3];
    let mut end = 0;
    let mut session = ConsoleSession::new(&mut input, &mut scratch).unwrap();

    let accepted = session.drive(|pending| accept_prefix(pending, 2, &mut sink, &mut end));
    assert_eq!(accepted, progress(2));
    assert_eq!(
        session.drive(|_| panic!("unexpected write at EOF")),
        Ok(ConsoleDrive::Eof)
    );
    assert_eq!(session.finish_write(), ConsoleWriteFinish::Finished);

    let observe_wait = || LinuxWaitStatus::from_raw(7 << 8).unwrap();
    let wait = observe_wait();
    assert_eq!(session.finish_write(), ConsoleWriteFinish::AlreadyFinished);
    assert_eq!(
        session.drive(|_| panic!("legacy writer called after finish")),
        Err(ConsoleWriteError::WriteFinished)
    );
    assert_eq!(
        session.drive_with_status(|_| panic!("status writer called after finish")),
        Err(ConsoleWriteStatusError::WriteFinished)
    );
    assert_eq!(session.cancel_pending_write(), None);
    assert_eq!(session.finish_write(), ConsoleWriteFinish::AlreadyFinished);
    assert_eq!(accepted, progress(2));
    assert_eq!(&sink, b"ok.");
    assert_eq!(
        wait,
        LinuxWaitStatus::Terminated(LinuxTermination::Exited(7))
    );
}

#[test]
fn read_snapshot_retains_only_observed_no_progress_and_eof() {
    let mut input = FiniteInput::new(b"ab");
    let mut session = ConsoleReadSession::new(&mut input);
    let ready = ConsoleReadAvailability::Ready(core::num::NonZeroUsize::MIN);
    let blocked = ConsoleReadAvailability::WouldBlock;
    let mut bytes = *b"...";

    assert_eq!(session.status(), ConsoleReadState::Open);
    assert_eq!(
        session.read_into(&mut bytes, blocked),
        ConsoleRead::WouldBlock
    );
    assert_eq!(session.status(), ConsoleReadState::LastReadWouldBlock);
    assert_eq!(session.read_into(&mut [], ready), ConsoleRead::NoRequest);
    assert_eq!(session.status(), ConsoleReadState::LastReadWouldBlock);
    assert_eq!(&bytes, b"...");
    assert!(matches!(
        session.read_into(&mut bytes, ready),
        ConsoleRead::Progress(count) if count.get() == 1
    ));
    assert_eq!(session.status(), ConsoleReadState::Open);
    assert_eq!(&bytes, b"a..");
    assert!(matches!(
        session.read_into(&mut bytes[1..], ready),
        ConsoleRead::Progress(count) if count.get() == 1
    ));
    assert_eq!(session.status(), ConsoleReadState::Open);
    assert_eq!(session.read_into(&mut bytes[2..], ready), ConsoleRead::Eof);
    assert_eq!(session.status(), ConsoleReadState::EofObserved);
    assert_eq!(session.status(), ConsoleReadState::EofObserved);
    assert_eq!(session.close(), ConsoleReadClose::Closed);
    assert_eq!(session.status(), ConsoleReadState::Closed);
    assert_eq!(&bytes, b"ab.");
}

#[test]
fn write_snapshot_separates_pending_bytes_from_past_backpressure() {
    use mrml_doors_linux::console::LinuxWriteErrno;

    let mut input = FiniteInput::new(b"abcde");
    let mut scratch = [0; 3];
    let mut session = ConsoleSession::new(&mut input, &mut scratch).unwrap();
    let mut sink = *b".....";
    let mut end = 0;

    assert_eq!(
        session.status(),
        ConsoleWriteSnapshot {
            state: ConsoleWriteState::Open,
            pending_bytes: 0
        }
    );
    assert_eq!(
        session.drive(|pending| accept_prefix(pending, 1, &mut sink, &mut end)),
        progress(1)
    );
    assert_eq!(session.status().pending_bytes, 2);
    assert_eq!(
        session.drive(|_| WriteByteCount::new(0)),
        Ok(ConsoleDrive::WouldBlock)
    );
    let blocked = ConsoleWriteSnapshot {
        state: ConsoleWriteState::LastDriveWouldBlock,
        pending_bytes: 2,
    };
    assert_eq!(session.status(), blocked);
    assert_eq!(session.status(), blocked);
    assert_eq!(
        session.drive_with_status(|_| Err(LinuxWriteErrno::TryAgain)),
        Err(ConsoleWriteStatusError::Refused(LinuxWriteErrno::TryAgain))
    );
    assert_eq!(
        session.status(),
        ConsoleWriteSnapshot {
            state: ConsoleWriteState::Open,
            pending_bytes: 2
        }
    );
    assert_eq!(
        session.drive(|_| WriteByteCount::new(0)),
        Ok(ConsoleDrive::WouldBlock)
    );
    assert_eq!(session.cancel_pending_write(), Some(&b"bc"[..]));
    assert_eq!(
        session.status(),
        ConsoleWriteSnapshot {
            state: ConsoleWriteState::LastDriveWouldBlock,
            pending_bytes: 0
        }
    );
    assert_eq!(&sink, b"a....");
    assert_eq!(
        session.drive(|pending| {
            assert_eq!(pending, b"de");
            accept_prefix(pending, 2, &mut sink, &mut end)
        }),
        progress(2)
    );
    assert_eq!(session.status().state, ConsoleWriteState::Open);
    assert_eq!(
        session.drive(|_| panic!("writer called at EOF")),
        Ok(ConsoleDrive::Eof)
    );
    assert_eq!(session.status().state, ConsoleWriteState::EofObserved);
    assert_eq!(session.finish_write(), ConsoleWriteFinish::Finished);
    assert_eq!(
        session.status(),
        ConsoleWriteSnapshot {
            state: ConsoleWriteState::Finished,
            pending_bytes: 0
        }
    );
    assert_eq!(&sink, b"ade..");
}

#[test]
fn closed_duplex_direction_refuses_requests_while_its_peer_stays_open() {
    for write_first in [false, true] {
        let mut read_input = FiniteInput::new(b"ab");
        let mut write_input = FiniteInput::new(b"xy");
        let mut scratch = [0; 2];
        let mut reader = ConsoleReadSession::new(&mut read_input);
        let mut writer = ConsoleSession::new(&mut write_input, &mut scratch).unwrap();
        let ready = ConsoleReadAvailability::Ready(core::num::NonZeroUsize::MIN);
        let mut read_bytes = *b"...";
        let mut sink = *b"...";
        let mut end = 0;

        if write_first {
            assert_eq!(
                writer.drive(|pending| accept_prefix(pending, 2, &mut sink, &mut end)),
                progress(2)
            );
            assert_eq!(
                writer.drive(|_| panic!("writer invoked at EOF")),
                Ok(ConsoleDrive::Eof)
            );
            assert_eq!(writer.finish_write(), ConsoleWriteFinish::Finished);
            assert_eq!(
                writer.drive_with_status(|_| panic!("closed output invoked its writer")),
                Err(ConsoleWriteStatusError::WriteFinished)
            );
            assert!(matches!(
                reader.read_into(&mut read_bytes, ready),
                ConsoleRead::Progress(count) if count.get() == 1
            ));
            assert_eq!(&read_bytes, b"a..");
            assert_eq!(&sink, b"xy.");
        } else {
            assert_eq!(reader.close(), ConsoleReadClose::Closed);
            assert_eq!(
                reader.read_into(&mut read_bytes, ready),
                ConsoleRead::Closed
            );
            assert_eq!(
                writer.drive(|pending| accept_prefix(pending, 1, &mut sink, &mut end)),
                progress(1)
            );
            assert_eq!(&read_bytes, b"...");
            assert_eq!(&sink, b"x..");
            assert_eq!(writer.pending_write_len(), 1);
        }
    }
}

#[test]
fn external_terminal_caller_takes_completion_and_reclaims_both_sides() {
    let mut input = FiniteInput::new(b"q");
    let mut output = FiniteInput::new(b"z");
    let mut scratch = [0; 1];
    let mut lifecycle = HostedConsoleLifecycle::new(
        ConsoleReadSession::new(&mut input),
        ConsoleSession::new(&mut output, &mut scratch).unwrap(),
    );

    lifecycle = match lifecycle.into_completion() {
        Err(lifecycle) => lifecycle,
        Ok(_) => panic!("pending drain returned a completion"),
    };
    assert_eq!(
        lifecycle.terminal_status(),
        ConsoleTerminalState::PendingDrain
    );
    assert_eq!(lifecycle.close_read(), ConsoleReadClose::Closed);
    assert_eq!(
        lifecycle.drive_write(|bytes| {
            assert!(bytes == b"z");
            WriteByteCount::new(1)
        }),
        progress(1)
    );
    assert_eq!(
        lifecycle.drive_write(|_| unreachable!()),
        Ok(ConsoleDrive::Eof)
    );
    assert_eq!(lifecycle.finish_write(), ConsoleWriteFinish::Finished);

    lifecycle = match lifecycle.into_completion() {
        Err(lifecycle) => lifecycle,
        Ok(_) => panic!("no wait observation was recorded"),
    };
    assert_eq!(
        lifecycle.terminal_status(),
        ConsoleTerminalState::AwaitingObservation
    );
    let expected = LinuxWaitStatus::from_raw(15).unwrap();
    lifecycle.observe_terminal(|| Some(expected)).unwrap();
    assert_eq!(
        lifecycle.observe_terminal(|| panic!("completed lifecycle invoked the observer")),
        Err(ConsoleTerminalError::AlreadyRecorded)
    );
    let recorded = lifecycle.terminal_status();
    let receipt = match lifecycle.into_completion() {
        Ok(receipt) => receipt,
        Err(_) => panic!("recorded completion was not returned"),
    };
    assert!(matches!(receipt, LinuxTermination::Signaled(signal) if signal.get() == 15));
    assert_eq!(recorded, ConsoleTerminalState::Completed(receipt));

    let mut unread = [0; 1];
    assert_eq!(input.read_into(&mut unread).get(), 1);
    assert!(unread == *b"q");
    assert_eq!(output.read_into(&mut unread).get(), 0);
    scratch.fill(0);
    assert_eq!(scratch, [0]);
}

#[test]
fn external_terminal_caller_reuses_cancelled_backing_in_a_fresh_lifecycle() {
    let mut input = FiniteInput::new(b"");
    let mut output = FiniteInput::new(b"abcd");
    let mut scratch = [0; 2];
    let mut lifecycle = HostedConsoleLifecycle::new(
        ConsoleReadSession::new(&mut input),
        ConsoleSession::new(&mut output, &mut scratch).unwrap(),
    );
    let mut sink = [0; 3];
    let mut end = 0;
    assert_eq!(
        lifecycle.drive_write(|bytes| accept_prefix(bytes, 1, &mut sink, &mut end)),
        progress(1)
    );
    let cancellation = match lifecycle.cancel() {
        Ok(receipt) => receipt,
        Err(_) => panic!("unfinished lifecycle was not cancelled"),
    };
    assert_eq!(
        cancellation,
        ConsoleCancellation {
            discarded_pending_bytes: 1
        }
    );

    let mut fresh = HostedConsoleLifecycle::new(
        ConsoleReadSession::new(&mut input),
        ConsoleSession::new(&mut output, &mut scratch).unwrap(),
    );
    assert_eq!(fresh.terminal_status(), ConsoleTerminalState::PendingDrain);
    assert_eq!(
        fresh.drive_write(|bytes| accept_prefix(bytes, bytes.len(), &mut sink, &mut end)),
        progress(2)
    );
    assert!(sink == *b"acd");
    assert_eq!(fresh.close_read(), ConsoleReadClose::Closed);
    assert_eq!(fresh.drive_write(|_| unreachable!()), Ok(ConsoleDrive::Eof));
    assert_eq!(fresh.finish_write(), ConsoleWriteFinish::Finished);
    let expected = LinuxTermination::Exited(7);
    fresh
        .observe_terminal(|| Some(LinuxWaitStatus::Terminated(expected)))
        .unwrap();
    let receipt = match fresh.into_completion() {
        Ok(receipt) => receipt,
        Err(_) => panic!("fresh lifecycle did not return its own completion"),
    };
    assert_eq!(receipt, expected);
    assert_eq!(cancellation.discarded_pending_bytes, 1);
}
