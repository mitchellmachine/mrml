use super::super::{ConsoleOutputCodePage, STD_OUTPUT_HANDLE};
use super::*;

const STACK_BASE: u64 = 0x7000;
const ENTRY_RSP: u64 = STACK_BASE + 8;
const FIFTH_SLOT: usize = 48;
const COUNT_SLOT: usize = 69;
const DATA_BASE: u64 = 0x1_4000_2000;
const DATA: &[u8] = b"abcde";

fn call<'a>(
    console: &'a mut ConsoleX64<'_>,
    operation: ConsoleImport,
    frame: CallFrame,
    stack: &mut [u8],
) -> Result<CallOutcome<'a>, CallRefusal> {
    let mut memory = ConsoleGuestBytes::new(STACK_BASE, stack, Some((DATA_BASE, DATA))).unwrap();
    console.dispatch(operation, frame, &mut memory)
}

fn frame() -> CallFrame {
    CallFrame {
        rcx: 0,
        rdx: 0,
        r8: 0,
        r9: 0,
        rsp: ENTRY_RSP,
    }
}

fn stdout(abi: &mut ConsoleX64<'_>, stack: &mut [u8]) -> u64 {
    let outcome = call(
        abi,
        ConsoleImport::GetStdHandle,
        CallFrame {
            rcx: 0xabcd_9876_0000_0000 | u64::from(STD_OUTPUT_HANDLE),
            ..frame()
        },
        stack,
    )
    .unwrap();
    let CallOutcome::Returned { rax, stdout: None } = outcome else {
        panic!("expected handle")
    };
    assert_ne!(rax, 0);
    assert_ne!(rax, u64::MAX);
    rax
}

fn write_frame(handle: u64) -> CallFrame {
    CallFrame {
        rcx: handle,
        rdx: DATA_BASE,
        r8: DATA.len() as u64,
        r9: STACK_BASE + COUNT_SLOT as u64,
        ..frame()
    }
}

#[test]
fn synchronous_write_zero_extends_bool_and_writes_the_little_endian_count() {
    let mut console = [0; 8];
    let mut abi = ConsoleX64::new(ConsoleFixture::new(Some(&mut console)).unwrap());
    let mut stack = [0xa5; 128];
    stack[FIFTH_SLOT..FIFTH_SLOT + 8].fill(0);
    let issued = stdout(&mut abi, &mut stack);
    assert_eq!(stdout(&mut abi, &mut stack), issued);
    let mut write = write_frame(issued);
    write.r8 |= 0x8877_6655_0000_0000;
    let original = stack;
    let outcome = call(&mut abi, ConsoleImport::WriteFile, write, &mut stack).unwrap();
    assert_eq!(
        outcome,
        CallOutcome::Returned {
            rax: 1,
            stdout: Some(DATA)
        }
    );
    assert_eq!(outcome.event(), Some(GuestResultEvent::Stdout(DATA)));
    assert_eq!(&stack[COUNT_SLOT..COUNT_SLOT + 4], &5u32.to_le_bytes());
    assert_eq!(&stack[..COUNT_SLOT], &original[..COUNT_SLOT]);
    assert_eq!(&stack[COUNT_SLOT + 4..], &original[COUNT_SLOT + 4..]);
    assert_eq!(abi.console.output(), DATA);
}

#[test]
fn synchronous_stdout_write_preserves_counted_binary_bytes() {
    const INPUT: &[u8] = b"<A\0\xe9\n>";
    const PAYLOAD: &[u8] = b"A\0\xe9\n";

    let mut console = [0xa5; 8];
    let mut abi = ConsoleX64::new(ConsoleFixture::new(Some(&mut console)).unwrap());
    let mut stack = [0xa5; 128];
    stack[FIFTH_SLOT..FIFTH_SLOT + 8].fill(0);
    let handle = stdout(&mut abi, &mut stack);
    let mut expected_stack = stack;
    expected_stack[COUNT_SLOT..COUNT_SLOT + 4]
        .copy_from_slice(&(PAYLOAD.len() as u32).to_le_bytes());

    let write = CallFrame {
        rdx: DATA_BASE + 1,
        r8: PAYLOAD.len() as u64,
        ..write_frame(handle)
    };
    let mut memory = ConsoleGuestBytes::new(STACK_BASE, &mut stack, Some((DATA_BASE, INPUT))).unwrap();
    let outcome = abi
        .dispatch(ConsoleImport::WriteFile, write, &mut memory)
        .unwrap();
    assert_eq!(outcome, CallOutcome::Returned { rax: 1, stdout: Some(PAYLOAD) });
    assert_eq!(outcome.event(), Some(GuestResultEvent::Stdout(PAYLOAD)));
    assert_eq!(stack, expected_stack);
    assert_eq!(abi.console.output(), PAYLOAD);
    assert_eq!(console, [b'A', 0, 0xe9, b'\n', 0xa5, 0xa5, 0xa5, 0xa5]);
}

#[test]
fn zero_byte_write_commits_the_count_without_publishing_an_empty_event() {
    let mut console = [0; 1];
    let mut abi = ConsoleX64::new(ConsoleFixture::new(Some(&mut console)).unwrap());
    let mut stack = [0xa5; 128];
    stack[FIFTH_SLOT..FIFTH_SLOT + 8].fill(0);
    let token = stdout(&mut abi, &mut stack);
    let write = CallFrame {
        rdx: 0,
        r8: 0,
        ..write_frame(token)
    };
    let result = call(&mut abi, ConsoleImport::WriteFile, write, &mut stack).unwrap();
    assert_eq!(
        result,
        CallOutcome::Returned {
            rax: 1,
            stdout: None
        }
    );
    assert_eq!(result.event(), None);
    assert_eq!(&stack[COUNT_SLOT..COUNT_SLOT + 4], &[0; 4]);
    assert!(abi.console.output().is_empty());
}

#[test]
fn output_handle_return_distinguishes_unsupported_selector_and_absent_grant() {
    let mut stack = [0; 128];
    let mut absent = ConsoleX64::new(ConsoleFixture::new(None).unwrap());
    assert_eq!(
        call(
            &mut absent,
            ConsoleImport::GetStdHandle,
            CallFrame { rcx: 0, ..frame() },
            &mut stack
        ),
        Err(CallRefusal {
            reason: RefusalReason::Fixture(FixtureError::UnsupportedSelector),
            rax: Some(u64::MAX)
        }),
    );
    assert_eq!(
        call(
            &mut absent,
            ConsoleImport::GetStdHandle,
            CallFrame {
                rcx: u64::from(STD_OUTPUT_HANDLE),
                ..frame()
            },
            &mut stack
        ),
        Err(CallRefusal {
            reason: RefusalReason::Fixture(FixtureError::ConsoleNotGranted),
            rax: Some(0)
        }),
    );
}

#[test]
fn a_foreign_handle_without_local_issuance_cannot_write() {
    let mut a_bytes = [0; 8];
    let mut b_bytes = [0; 8];
    let mut a = ConsoleX64::new(ConsoleFixture::new(Some(&mut a_bytes)).unwrap());
    let mut b = ConsoleX64::new(ConsoleFixture::new(Some(&mut b_bytes)).unwrap());
    let mut stack = [0; 128];
    let foreign = stdout(&mut b, &mut stack);
    for local_issued in [false, true] {
        if local_issued {
            assert_ne!(stdout(&mut a, &mut stack), foreign);
        }
        let before = stack;
        assert_eq!(
            call(
                &mut a,
                ConsoleImport::WriteFile,
                write_frame(foreign),
                &mut stack
            ),
            Err(CallRefusal::write_failed(RefusalReason::Fixture(
                FixtureError::InvalidHandle
            ))),
        );
        assert_eq!(stack, before);
        assert!(a.console.output().is_empty());
    }
}

#[test]
fn rejected_writes_leave_the_count_and_existing_console_prefix_untouched() {
    let mut console = [0; 5];
    let mut abi = ConsoleX64::new(ConsoleFixture::new(Some(&mut console)).unwrap());
    let mut stack = [0xa5; 128];
    stack[FIFTH_SLOT..FIFTH_SLOT + 8].fill(0);
    let handle = stdout(&mut abi, &mut stack);
    let base = write_frame(handle);
    let prefix = CallFrame { r8: 2, ..base };
    let event = call(&mut abi, ConsoleImport::WriteFile, prefix, &mut stack)
        .unwrap()
        .event();
    assert_eq!(event, Some(GuestResultEvent::Stdout(b"ab")));
    for (write, reason) in [
        (
            CallFrame {
                rdx: DATA_BASE + 4,
                ..base
            },
            RefusalReason::InvalidInput,
        ),
        (
            CallFrame {
                rdx: u64::MAX - 1,
                ..base
            },
            RefusalReason::InvalidInput,
        ),
        (
            CallFrame { r9: 0, ..base },
            RefusalReason::InvalidBytesWritten,
        ),
        (
            CallFrame {
                r9: STACK_BASE + 126,
                ..base
            },
            RefusalReason::InvalidBytesWritten,
        ),
        (
            CallFrame {
                r9: DATA_BASE,
                ..base
            },
            RefusalReason::InvalidBytesWritten,
        ),
        (
            CallFrame {
                rdx: base.r9 - 1,
                ..base
            },
            RefusalReason::OverlappingOutput,
        ),
        (
            CallFrame {
                r9: ENTRY_RSP,
                ..base
            },
            RefusalReason::OverlappingOutput,
        ),
        (
            CallFrame {
                r9: ENTRY_RSP + 42,
                ..base
            },
            RefusalReason::OverlappingOutput,
        ),
        (base, RefusalReason::Fixture(FixtureError::OutputLimit)),
        (
            CallFrame {
                r8: (MAX_CONSOLE_BYTES + 1) as u64,
                ..base
            },
            RefusalReason::Fixture(FixtureError::OutputLimit),
        ),
    ] {
        let before = stack;
        assert_eq!(
            call(&mut abi, ConsoleImport::WriteFile, write, &mut stack),
            Err(CallRefusal::write_failed(reason)),
        );
        assert_eq!(stack, before);
        assert_eq!(abi.console.output(), b"ab");
    }

    stack[FIFTH_SLOT..FIFTH_SLOT + 8].copy_from_slice(&0x100u64.to_le_bytes());
    let before = stack;
    assert_eq!(
        call(&mut abi, ConsoleImport::WriteFile, base, &mut stack),
        Err(CallRefusal::write_failed(RefusalReason::OverlappedIo)),
    );
    assert_eq!(stack, before);
    assert_eq!(abi.console.output(), b"ab");
}

#[test]
fn memory_view_and_callee_stack_bounds_fail_closed() {
    let mut stack = [0; 128];
    assert!(ConsoleGuestBytes::new(0, &mut stack, None).is_none());
    assert!(ConsoleGuestBytes::new(u64::MAX - 110, &mut stack, None).is_none());
    assert!(
        ConsoleGuestBytes::new(STACK_BASE, &mut stack, Some((STACK_BASE + 127, DATA))).is_none()
    );

    let mut out = [0; 8];
    let mut abi = ConsoleX64::new(ConsoleFixture::new(Some(&mut out)).unwrap());
    let token = stdout(&mut abi, &mut stack);
    for rsp in [ENTRY_RSP + 1, STACK_BASE + 88, u64::MAX - 7] {
        let bad = CallFrame {
            rsp,
            ..write_frame(token)
        };
        let before = stack;
        assert_eq!(
            call(&mut abi, ConsoleImport::WriteFile, bad, &mut stack),
            Err(CallRefusal::invalid_stack())
        );
        assert_eq!(stack, before);
        assert!(abi.console.output().is_empty());
    }
}

#[test]
fn exit_is_terminal_and_uses_all_bits_of_ecx_without_a_return_value() {
    for code in [0x0102_0325, u32::MAX] {
        let mut abi = ConsoleX64::new(ConsoleFixture::new(None).unwrap());
        let mut stack = [0xa5; 128];
        let before = stack;
        let exit = CallFrame {
            rcx: 0x5a5a_aaaa_0000_0000 | u64::from(code),
            ..frame()
        };
        let outcome = call(&mut abi, ConsoleImport::ExitProcess, exit, &mut stack).unwrap();
        assert_eq!(outcome, CallOutcome::Terminated(code));
        assert_eq!(outcome.event(), Some(GuestResultEvent::Exit(code)));
        assert_eq!(abi.console.exit_status(), Some(code));
        assert_eq!(
            call(&mut abi, ConsoleImport::ExitProcess, exit, &mut stack),
            Err(CallRefusal {
                reason: RefusalReason::Fixture(FixtureError::Exited),
                rax: None
            }),
        );
        assert_eq!(stack, before);
    }
}


#[test]
fn describes_an_aligned_entry_prefix_without_writing_to_the_stack() {
    let mut stack = [0xa5; 127];
    let original = stack;
    let mut memory = ConsoleGuestBytes::new(STACK_BASE, &mut stack, None).unwrap();
    let prefix = memory.entry_stack_prefix().unwrap();
    assert_eq!(prefix, 0x7048..0x7070);

    let mut abi = ConsoleX64::new(ConsoleFixture::new(None).unwrap());
    let result = abi.dispatch(
        ConsoleImport::GetStdHandle,
        CallFrame {
            rcx: u64::from(STD_OUTPUT_HANDLE),
            rsp: prefix.start,
            ..frame()
        },
        &mut memory,
    );
    assert_eq!(
        result,
        Err(CallRefusal {
            reason: RefusalReason::Fixture(FixtureError::ConsoleNotGranted),
            rax: Some(0),
        })
    );
    assert_eq!(stack, original);
}

#[test]
fn checks_entry_prefix_against_the_writable_window_after_alignment() {
    let mut exact = [0; STACK_PREFIX];
    let mut short = [0; STACK_PREFIX - 1];
    let base = STACK_BASE + 8;
    let memory = ConsoleGuestBytes::new(base, &mut exact, None).unwrap();
    assert_eq!(memory.entry_stack_prefix(), Some(base..0x7030));

    let memory = ConsoleGuestBytes::new(base, &mut short, Some((DATA_BASE, DATA))).unwrap();
    assert_eq!(memory.entry_stack_prefix(), None);
}


#[test]
fn validates_only_the_initial_return_and_home_slots() {
    let mut stack = [0xa5; 128];
    stack[88..].fill(0);
    let view = ConsoleGuestBytes::new(STACK_BASE, &mut stack, None).unwrap();
    let initial = view.initial_entry_stack().unwrap();
    assert_eq!(initial.window(), STACK_BASE..STACK_BASE + 128);
    assert_eq!(initial.prefix(), STACK_BASE + 88..STACK_BASE + 128);
    assert_eq!(initial.bytes(), &[0; STACK_PREFIX]);

    for offset in [88, 96] {
        stack[offset] = 1;
        let view = ConsoleGuestBytes::new(STACK_BASE, &mut stack, None).unwrap();
        assert_eq!(view.initial_entry_stack(), None);
        stack[offset] = 0;
    }
}


const UTF16_TEXT: &[u8] = &[0x41, 0, 0xe9, 0, 0x3d, 0xd8, 0x03, 0xde];

#[test]
fn write_console_w_stages_utf8_and_reports_utf16_units() {
    let mut output = [0; 7];
    let mut abi = ConsoleX64::with_screen_buffer(ConsoleFixture::new(Some(&mut output)).unwrap());
    let mut stack = [0xa5; 128];
    stack[FIFTH_SLOT..FIFTH_SLOT + 8].fill(0);
    let handle = stdout(&mut abi, &mut stack);
    let mut memory = ConsoleGuestBytes::new(STACK_BASE, &mut stack, Some((DATA_BASE, UTF16_TEXT)))
        .unwrap();
    let call = CallFrame {
        r8: 0xf000_0000_0000_0004,
        ..write_frame(handle)
    };
    let result = abi.write_console_w(call, &mut memory).unwrap();
    assert_eq!(
        result,
        CallOutcome::Returned {
            rax: 1,
            stdout: Some("Aé😃".as_bytes()),
        }
    );
    assert_eq!(memory.writable[COUNT_SLOT..COUNT_SLOT + 4], 4_u32.to_le_bytes());

    let empty = CallFrame {
        rdx: 0,
        r8: 0,
        ..call
    };
    assert_eq!(
        abi.write_console_w(empty, &mut memory).unwrap(),
        CallOutcome::Returned { rax: 1, stdout: None },
    );
    assert_eq!(memory.writable[COUNT_SLOT..COUNT_SLOT + 4], [0; 4]);
}

#[test]
fn write_console_w_refusals_preserve_the_count_and_stdout() {
    let mut output = [0; 6];
    let mut abi = ConsoleX64::with_screen_buffer(ConsoleFixture::new(Some(&mut output)).unwrap());
    let mut stack = [0xa5; 128];
    stack[FIFTH_SLOT..FIFTH_SLOT + 8].fill(0);
    let handle = stdout(&mut abi, &mut stack);
    let call = CallFrame {
        r8: 4,
        ..write_frame(handle)
    };
    for (frame, reserved, expected) in [
        (call, 0, RefusalReason::Fixture(FixtureError::OutputLimit)),
        (call, 1, RefusalReason::ReservedConsoleParameter),
        (
            CallFrame { rdx: DATA_BASE + 4, r8: 1, ..call },
            0,
            RefusalReason::InvalidUtf16,
        ),
        (
            CallFrame { r9: call.rsp, ..call },
            0,
            RefusalReason::OverlappingOutput,
        ),
        (
            CallFrame { rdx: DATA_BASE + 6, ..call },
            0,
            RefusalReason::InvalidInput,
        ),
    ] {
        stack[FIFTH_SLOT] = reserved;
        let before = stack;
        let mut memory =
            ConsoleGuestBytes::new(STACK_BASE, &mut stack, Some((DATA_BASE, UTF16_TEXT))).unwrap();
        assert_eq!(
            abi.write_console_w(frame, &mut memory),
            Err(CallRefusal::write_failed(expected)),
        );
        assert_eq!(stack, before);
        assert!(abi.console.output().is_empty());
    }

    let mut redirected = ConsoleX64::new(ConsoleFixture::new(Some(&mut output)).unwrap());
    stack[FIFTH_SLOT] = 0;
    let handle = stdout(&mut redirected, &mut stack);
    let before = stack;
    let mut memory = ConsoleGuestBytes::new(STACK_BASE, &mut stack, Some((DATA_BASE, UTF16_TEXT)))
        .unwrap();
    assert_eq!(
        redirected.write_console_w(CallFrame { rcx: handle, ..call }, &mut memory),
        Err(CallRefusal::write_failed(RefusalReason::NotConsoleScreenBuffer)),
    );
    assert_eq!(stack, before);
}


#[test]
fn get_console_mode_writes_only_the_granted_screen_modes() {
    let mut console = [0; 8];
    let mut abi =
        ConsoleX64::with_readable_screen_buffer(ConsoleFixture::new(Some(&mut console)).unwrap());
    let mut stack = [0xa5; 128];
    let token = stdout(&mut abi, &mut stack);
    let mut expected = stack;
    expected[COUNT_SLOT..COUNT_SLOT + 4].copy_from_slice(&[3, 0, 0, 0]);
    let query = CallFrame {
        rcx: token,
        rdx: STACK_BASE + COUNT_SLOT as u64,
        r8: u64::MAX,
        r9: u64::MAX,
        ..frame()
    };
    let mut view = ConsoleGuestBytes::new(STACK_BASE, &mut stack, None).unwrap();
    let answer = abi.get_console_mode(query, &mut view).unwrap();
    assert_eq!(answer, CallOutcome::Returned { rax: 1, stdout: None });
    assert_eq!(answer.event(), None);
    assert_eq!(stack, expected);
    assert!(abi.console.output().is_empty());
}

#[test]
fn get_console_mode_refuses_missing_rights_and_invalid_destinations_atomically() {
    let mut stack = [0xa5; 128];
    let query = CallFrame {
        rdx: STACK_BASE + COUNT_SLOT as u64,
        ..frame()
    };
    let ungranted = ConsoleX64::with_readable_screen_buffer(ConsoleFixture::new(None).unwrap());
    let before = stack;
    let mut view = ConsoleGuestBytes::new(STACK_BASE, &mut stack, None).unwrap();
    assert_eq!(
        ungranted.get_console_mode(query, &mut view),
        Err(CallRefusal::fixture_write_failed(FixtureError::InvalidHandle)),
    );
    assert_eq!(stack, before);

    let mut write_output = [0; 8];
    let mut write_only =
        ConsoleX64::with_screen_buffer(ConsoleFixture::new(Some(&mut write_output)).unwrap());
    let write_token = stdout(&mut write_only, &mut stack);
    let mut view = ConsoleGuestBytes::new(STACK_BASE, &mut stack, None).unwrap();
    assert_eq!(
        write_only.get_console_mode(CallFrame { rcx: write_token, ..query }, &mut view),
        Err(CallRefusal::write_failed(RefusalReason::ConsoleModeNotGranted)),
    );
    assert_eq!(stack, before);

    let mut read_output = [0; 8];
    let mut readable =
        ConsoleX64::with_readable_screen_buffer(ConsoleFixture::new(Some(&mut read_output)).unwrap());
    let read_token = stdout(&mut readable, &mut stack);
    for (token, address, reason) in [
        (write_token, query.rdx, RefusalReason::Fixture(FixtureError::InvalidHandle)),
        (read_token, 0, RefusalReason::InvalidModeOutput),
        (read_token, DATA_BASE, RefusalReason::InvalidModeOutput),
        (read_token, STACK_BASE + 125, RefusalReason::InvalidModeOutput),
        (read_token, ENTRY_RSP, RefusalReason::OverlappingOutput),
    ] {
        let mut view = ConsoleGuestBytes::new(STACK_BASE, &mut stack, Some((DATA_BASE, DATA))).unwrap();
        let frame = CallFrame { rcx: token, rdx: address, ..query };
        assert_eq!(
            readable.get_console_mode(frame, &mut view),
            Err(CallRefusal::write_failed(reason)),
        );
        assert_eq!(stack, before);
        assert!(readable.console.output().is_empty());
    }
}

#[test]
fn output_code_page_is_session_metadata_without_a_stdout_handle() {
    let mut abi = ConsoleX64::new(
        ConsoleFixture::new(None)
            .unwrap()
            .with_output_code_page(ConsoleOutputCodePage::Utf8),
    );
    let mut stack = [0xa5; 128];
    let before = stack;
    let query = CallFrame {
        rcx: u64::MAX,
        rdx: u64::MAX,
        r8: u64::MAX,
        r9: u64::MAX,
        ..frame()
    };
    let mut view = ConsoleGuestBytes::new(STACK_BASE, &mut stack, None).unwrap();
    let result = abi.get_console_output_cp(query, &view).unwrap();
    assert_eq!(result, CallOutcome::Returned { rax: 65001, stdout: None });
    assert_eq!(result.event(), None);
    assert_eq!(
        abi.dispatch(
            ConsoleImport::GetStdHandle,
            CallFrame { rcx: u64::from(STD_OUTPUT_HANDLE), ..frame() },
            &mut view,
        ),
        Err(CallRefusal::fixture_write_failed(FixtureError::ConsoleNotGranted)),
    );
    assert_eq!(
        abi.get_console_output_cp(CallFrame { rsp: ENTRY_RSP + 1, ..query }, &view),
        Err(CallRefusal::invalid_stack()),
    );
    assert_eq!(stack, before);
    assert!(abi.console.output().is_empty());
}

#[test]
fn output_code_page_requires_its_own_grant_and_a_running_session() {
    let missing = Err(CallRefusal {
        reason: RefusalReason::ConsoleOutputCodePageNotGranted,
        rax: Some(0),
    });
    let mut stack = [0xa5; 128];
    let before = stack;
    let detached = ConsoleX64::new(ConsoleFixture::new(None).unwrap());
    let view = ConsoleGuestBytes::new(STACK_BASE, &mut stack, None).unwrap();
    assert_eq!(detached.get_console_output_cp(frame(), &view), missing);

    let mut output = [0; 8];
    let mut mode_only =
        ConsoleX64::with_readable_screen_buffer(ConsoleFixture::new(Some(&mut output)).unwrap());
    let token = stdout(&mut mode_only, &mut stack);
    let view = ConsoleGuestBytes::new(STACK_BASE, &mut stack, None).unwrap();
    assert_eq!(
        mode_only.get_console_output_cp(CallFrame { rcx: token, ..frame() }, &view),
        missing,
    );

    let mut attached = ConsoleX64::new(
        ConsoleFixture::new(None)
            .unwrap()
            .with_output_code_page(ConsoleOutputCodePage::Utf8),
    );
    call(&mut attached, ConsoleImport::ExitProcess, frame(), &mut stack).unwrap();
    let view = ConsoleGuestBytes::new(STACK_BASE, &mut stack, None).unwrap();
    assert_eq!(
        attached.get_console_output_cp(frame(), &view),
        Err(CallRefusal {
            reason: RefusalReason::Fixture(FixtureError::Exited),
            rax: None,
        }),
    );
    assert_eq!(stack, before);
    assert_eq!(output, [0; 8]);
}

#[test]
fn command_line_returns_one_stable_address_for_the_exact_raw_utf16() {
    use crate::command_line::MAX_COMMAND_LINE_UNITS;

    let text = "\"C:\\fixture folder\\console.exe\"\t\"two words\" \"\" \"\u{1f642}\" ";
    let mut units = [0; MAX_COMMAND_LINE_UNITS];
    let len = text.encode_utf16().count() + 1;
    for (unit, encoded) in units.iter_mut().zip(text.encode_utf16()) {
        *unit = encoded;
    }
    let mut bytes = [0; MAX_COMMAND_LINE_UNITS * 2];
    for (slot, unit) in bytes.as_chunks_mut::<2>().0.iter_mut().zip(units) {
        *slot = unit.to_le_bytes();
    }
    let raw = &bytes[..len * 2];
    let console = ConsoleFixture::with_command_line(None, &units[..len]).unwrap();
    let command_line = console.command_line().unwrap();
    assert_eq!(command_line.raw_units(), &units[..len]);
    assert_eq!(command_line.args().nth(2), Some([].as_slice()));
    let mut abi = ConsoleX64::new(console);
    let mut stack = [0xa5; 128];
    let before = stack;
    let mut view = ConsoleGuestBytes::new(STACK_BASE, &mut stack, Some((DATA_BASE, raw))).unwrap();
    abi.bind_process_command_line(&view, DATA_BASE).unwrap();
    let query = CallFrame {
        rcx: u64::MAX,
        rdx: u64::MAX,
        r8: u64::MAX,
        r9: u64::MAX,
        ..frame()
    };
    for _ in 0..2 {
        let result = abi.get_command_line_w(query, &view).unwrap();
        assert_eq!(result, CallOutcome::Returned { rax: DATA_BASE, stdout: None });
        assert_eq!(result.event(), None);
    }
    assert_eq!(view.read(GuestSpan::new(DATA_BASE, raw.len()).unwrap()), Some(raw));
    let callee = view.call_stack(ENTRY_RSP, STACK_PREFIX).unwrap();
    assert!(view
        .output_dword(DATA_BASE, callee, RefusalReason::InvalidBytesWritten)
        .is_err());
    abi.dispatch(ConsoleImport::ExitProcess, frame(), &mut view).unwrap();
    assert_eq!(
        abi.get_command_line_w(query, &view),
        Err(CallRefusal { reason: RefusalReason::Fixture(FixtureError::Exited), rax: None }),
    );
    assert_eq!(stack, before);
}

#[test]
fn command_line_keeps_two_fixtures_distinct_at_the_same_guest_address() {
    let first_raw = [b'p', 0, b' ', 0, 0xa9, 0x03, 0, 0];
    let second_raw = [b'p', 0, b' ', 0, 0xbb, 0x03, 0, 0];
    let mut first_stack = [0xa5; 128];
    let mut second_stack = [0x5a; 128];
    let first_memory =
        ConsoleGuestBytes::new(STACK_BASE, &mut first_stack, Some((DATA_BASE, &first_raw))).unwrap();
    let second_memory =
        ConsoleGuestBytes::new(STACK_BASE, &mut second_stack, Some((DATA_BASE, &second_raw)))
            .unwrap();
    let mut first =
        ConsoleX64::new(ConsoleFixture::with_command_line(None, &[0x70, 0x20, 0x03a9, 0]).unwrap());
    let mut second =
        ConsoleX64::new(ConsoleFixture::with_command_line(None, &[0x70, 0x20, 0x03bb, 0]).unwrap());
    first.bind_process_command_line(&first_memory, DATA_BASE).unwrap();
    second.bind_process_command_line(&second_memory, DATA_BASE).unwrap();

    for _ in 0..2 {
        for (abi, memory, expected) in [
            (&first, &first_memory, first_raw.as_slice()),
            (&second, &second_memory, second_raw.as_slice()),
        ] {
            let outcome = abi.get_command_line_w(frame(), memory).unwrap();
            let CallOutcome::Returned { rax, stdout: None } = outcome else {
                panic!("expected a command-line address");
            };
            assert_eq!(rax, DATA_BASE);
            assert_eq!(memory.read(GuestSpan::new(rax, expected.len()).unwrap()), Some(expected));
        }
    }

    assert_eq!(first_stack, [0xa5; 128]);
    assert_eq!(second_stack, [0x5a; 128]);
}

#[test]
fn command_line_refuses_missing_and_mismatched_memory_without_rebinding() {
    let raw = [b'p', 0, 0, 0];
    let copied = raw;
    let mut stack = [0xa5; 128];
    let before = stack;
    let mut other_stack = before;
    let mut abi = ConsoleX64::new(ConsoleFixture::with_command_line(None, &[0x70, 0]).unwrap());
    let original =
        ConsoleGuestBytes::new(STACK_BASE, &mut stack, Some((DATA_BASE, &raw))).unwrap();
    let missing = Err(CallRefusal {
        reason: RefusalReason::CommandLineUnavailable,
        rax: None,
    });
    assert_eq!(abi.get_command_line_w(frame(), &original), missing);
    let mut no_startup = ConsoleX64::new(ConsoleFixture::new(None).unwrap());
    assert_eq!(
        no_startup.bind_process_command_line(&original, DATA_BASE),
        Err(RefusalReason::CommandLineUnavailable),
    );
    for address in [0, ENTRY_RSP, DATA_BASE + 1, DATA_BASE + 2, u64::MAX - 1] {
        assert_eq!(
            abi.bind_process_command_line(&original, address),
            Err(RefusalReason::InvalidCommandLineWindow),
        );
    }

    let wrong = [b'q', 0, 0, 0];
    let mut mismatch_stack = before;
    let mismatch =
        ConsoleGuestBytes::new(STACK_BASE, &mut mismatch_stack, Some((DATA_BASE, &wrong))).unwrap();
    assert_eq!(
        abi.bind_process_command_line(&mismatch, DATA_BASE),
        Err(RefusalReason::InvalidCommandLineWindow),
    );

    abi.bind_process_command_line(&original, DATA_BASE).unwrap();
    assert_eq!(
        abi.bind_process_command_line(&original, DATA_BASE),
        Err(RefusalReason::CommandLineAlreadyBound),
    );
    for region in [
        None,
        Some((DATA_BASE + 2, raw.as_slice())),
        Some((DATA_BASE, copied.as_slice())),
    ] {
        let other = ConsoleGuestBytes::new(STACK_BASE, &mut other_stack, region).unwrap();
        assert_eq!(
            abi.get_command_line_w(frame(), &other),
            Err(CallRefusal { reason: RefusalReason::InvalidCommandLineWindow, rax: None }),
        );
    }
    assert_eq!(
        abi.get_command_line_w(frame(), &original),
        Ok(CallOutcome::Returned { rax: DATA_BASE, stdout: None }),
    );
    assert_eq!(stack, before);
    assert_eq!(other_stack, before);
    assert_eq!(mismatch_stack, before);
}

#[test]
fn ansi_command_line_binds_separately_from_the_wide_and_console_views() {
    let units: [u16; 8] = [0x70, 0x20, 0x22, 0xe9, 0xd83d, 0xde42, 0x22, 0];
    let ansi = b"p \"\xc3\xa9\xf0\x9f\x99\x82\"\0";
    let mut backing = [0; 32];
    let wide_len = size_of_val(&units);
    for (slot, unit) in backing[..wide_len].as_chunks_mut::<2>().0.iter_mut().zip(units) {
        *slot = unit.to_le_bytes();
    }
    let ansi_offset = wide_len + 1;
    backing[ansi_offset..ansi_offset + ansi.len()].copy_from_slice(ansi);
    let original = backing;
    let mut stack = [0xa5; 128];
    let before = stack;
    let view = ConsoleGuestBytes::new(STACK_BASE, &mut stack, Some((DATA_BASE, &backing))).unwrap();
    let fixture = ConsoleFixture::with_command_line(None, &units)
        .unwrap()
        .with_output_code_page(ConsoleOutputCodePage::Utf8);
    let mut abi = ConsoleX64::new(fixture);
    assert_eq!(
        abi.get_console_output_cp(frame(), &view),
        Ok(CallOutcome::Returned { rax: 65001, stdout: None }),
    );
    assert_eq!(
        abi.get_command_line_a(frame(), &view),
        Err(CallRefusal { reason: RefusalReason::CommandLineUnavailable, rax: None }),
    );

    abi.bind_process_command_line(&view, DATA_BASE).unwrap();
    let page = ProcessAnsiCodePage::from_id(65001).unwrap();
    assert_eq!(
        abi.bind_process_ansi_command_line(&view, DATA_BASE, page),
        Err(RefusalReason::InvalidCommandLineWindow),
    );
    let address = DATA_BASE + ansi_offset as u64;
    abi.bind_process_ansi_command_line(&view, address, page).unwrap();
    for _ in 0..2 {
        let answer = abi.get_command_line_a(frame(), &view).unwrap();
        assert_eq!(answer, CallOutcome::Returned { rax: address, stdout: None });
        assert_eq!(answer.event(), None);
    }
    assert_eq!(
        abi.get_command_line_w(frame(), &view),
        Ok(CallOutcome::Returned { rax: DATA_BASE, stdout: None }),
    );
    assert_eq!(view.read(GuestSpan::new(address, ansi.len()).unwrap()), Some(ansi.as_slice()));
    assert_eq!(
        abi.bind_process_ansi_command_line(&view, address, page),
        Err(RefusalReason::CommandLineAlreadyBound),
    );
    assert_eq!(stack, before);
    assert_eq!(backing, original);
}

#[test]
fn ansi_command_line_refuses_wrong_byte_ranges_and_substituted_backing() {
    let page = ProcessAnsiCodePage::Utf8;
    let bytes = b"p\0";
    let copied = *bytes;
    let truncated = b"p";
    let wrong = b"q\0";
    let mut stack = [0xa5; 128];
    let before = stack;
    let mut short_stack = before;
    let mut wrong_stack = before;
    let mut copied_stack = before;
    let mut view =
        ConsoleGuestBytes::new(STACK_BASE, &mut stack, Some((DATA_BASE, bytes))).unwrap();
    let short =
        ConsoleGuestBytes::new(STACK_BASE, &mut short_stack, Some((DATA_BASE, truncated))).unwrap();
    let mismatch =
        ConsoleGuestBytes::new(STACK_BASE, &mut wrong_stack, Some((DATA_BASE, wrong))).unwrap();
    let replacement =
        ConsoleGuestBytes::new(STACK_BASE, &mut copied_stack, Some((DATA_BASE, &copied))).unwrap();
    let mut abi = ConsoleX64::new(ConsoleFixture::with_command_line(None, &[0x70, 0]).unwrap());
    for (memory, address) in [(&short, DATA_BASE), (&mismatch, DATA_BASE), (&view, ENTRY_RSP)] {
        assert_eq!(
            abi.bind_process_ansi_command_line(memory, address, page),
            Err(RefusalReason::InvalidCommandLineWindow),
        );
    }
    abi.bind_process_ansi_command_line(&view, DATA_BASE, page).unwrap();
    assert_eq!(
        abi.get_command_line_a(frame(), &replacement),
        Err(CallRefusal { reason: RefusalReason::InvalidCommandLineWindow, rax: None }),
    );
    abi.dispatch(ConsoleImport::ExitProcess, frame(), &mut view).unwrap();
    assert_eq!(
        abi.get_command_line_a(frame(), &view),
        Err(CallRefusal { reason: RefusalReason::Fixture(FixtureError::Exited), rax: None }),
    );
    assert_eq!(stack, before);
    assert_eq!(short_stack, before);
    assert_eq!(wrong_stack, before);
    assert_eq!(copied_stack, before);
}

#[test]
fn process_query_distinguishes_running_from_exit_259_and_writes_one_dword() {
    for code in [STILL_ACTIVE, 0x0102_0325] {
        let mut abi = ConsoleX64::new(ConsoleFixture::new(None).unwrap());
        let token = abi.grant_current_process_query().unwrap();
        assert_eq!(abi.grant_current_process_query(), Ok(token));
        assert_eq!(abi.process_exit_status(token), Ok(None));

        let mut stack = [0xa5; 128];
        let mut expected = stack;
        let query = CallFrame {
            rcx: token,
            rdx: STACK_BASE + COUNT_SLOT as u64,
            r8: u64::MAX,
            r9: u64::MAX,
            ..frame()
        };
        let mut view = ConsoleGuestBytes::new(STACK_BASE, &mut stack, None).unwrap();
        let result = abi.get_exit_code_process(query, &mut view).unwrap();
        assert_eq!(result, CallOutcome::Returned { rax: 1, stdout: None });
        assert_eq!(result.event(), None);
        expected[COUNT_SLOT..COUNT_SLOT + 4].copy_from_slice(&STILL_ACTIVE.to_le_bytes());
        assert_eq!(view.writable, &expected);

        let exit = CallFrame { rcx: u64::from(code), ..frame() };
        let terminal = abi.dispatch(ConsoleImport::ExitProcess, exit, &mut view).unwrap();
        assert_eq!(terminal.event(), Some(GuestResultEvent::Exit(code)));
        assert_eq!(abi.process_exit_status(token), Ok(Some(code)));
        assert_eq!(abi.grant_current_process_query(), Err(FixtureError::Exited));
        let result = abi.get_exit_code_process(query, &mut view).unwrap();
        assert_eq!(result, CallOutcome::Returned { rax: 1, stdout: None });
        assert_eq!(result.event(), None);
        expected[COUNT_SLOT..COUNT_SLOT + 4].copy_from_slice(&code.to_le_bytes());
        assert_eq!(stack, expected);
    }
}

#[test]
fn process_query_refuses_unauthorized_tokens_and_invalid_dword_destinations_atomically() {
    let mut stack = [0xa5; 128];
    let before = stack;
    let mut out = [0; 8];
    let mut abi = ConsoleX64::new(ConsoleFixture::new(Some(&mut out)).unwrap());
    let stdout_token = stdout(&mut abi, &mut stack);
    let mut view = ConsoleGuestBytes::new(STACK_BASE, &mut stack, Some((DATA_BASE, DATA))).unwrap();
    let query = CallFrame {
        rcx: stdout_token,
        rdx: STACK_BASE + COUNT_SLOT as u64,
        ..frame()
    };
    let invalid = CallRefusal::fixture_write_failed(FixtureError::InvalidHandle);
    assert_eq!(abi.get_exit_code_process(query, &mut view), Err(invalid));
    assert_eq!(view.writable, &before);

    let token = abi.grant_current_process_query().unwrap();
    let mut sibling = ConsoleX64::new(ConsoleFixture::new(None).unwrap());
    let sibling_token = sibling.grant_current_process_query().unwrap();
    assert_ne!(token, stdout_token);
    assert_ne!(token, sibling_token);
    for foreign in [stdout_token, sibling_token, 0, INVALID_HANDLE_VALUE] {
        assert_eq!(
            abi.get_exit_code_process(CallFrame { rcx: foreign, ..query }, &mut view),
            Err(invalid),
        );
        assert_eq!(view.writable, &before);
    }
    for (address, reason) in [
        (0, RefusalReason::InvalidExitCodeOutput),
        (STACK_BASE + 125, RefusalReason::InvalidExitCodeOutput),
        (DATA_BASE, RefusalReason::InvalidExitCodeOutput),
        (ENTRY_RSP, RefusalReason::OverlappingOutput),
    ] {
        let frame = CallFrame { rcx: token, rdx: address, ..query };
        assert_eq!(abi.get_exit_code_process(frame, &mut view), Err(CallRefusal::write_failed(reason)));
        assert_eq!(view.writable, &before);
    }
    let invalid_stack = CallFrame { rcx: token, rsp: ENTRY_RSP + 1, ..query };
    assert_eq!(abi.get_exit_code_process(invalid_stack, &mut view), Err(CallRefusal::invalid_stack()));
    assert_eq!(
        abi.dispatch(ConsoleImport::WriteFile, write_frame(token), &mut view),
        Err(invalid),
    );
    assert_eq!(stack, before);
    assert_eq!(out, [0; 8]);
}

#[test]
fn current_process_id_reads_only_the_configured_fixture_identity() {
    let pid = NonZeroU32::new(0xf123_4567).unwrap();
    let mut abi = ConsoleX64::with_process_id(ConsoleFixture::new(None).unwrap(), pid);
    let unconfigured = ConsoleX64::new(ConsoleFixture::new(None).unwrap());
    let mut stack = [0xa5; 128];
    let before = stack;
    let mut view = ConsoleGuestBytes::new(STACK_BASE, &mut stack, None).unwrap();
    let call = CallFrame {
        rcx: u64::MAX,
        rdx: u64::MAX,
        r8: u64::MAX,
        r9: u64::MAX,
        ..frame()
    };
    let observed = abi.get_current_process_id(call, &view).unwrap();
    assert_eq!(
        observed,
        CallOutcome::Returned {
            rax: u64::from(pid.get()),
            stdout: None
        }
    );
    assert_eq!(observed.event(), None);
    assert_eq!(
        unconfigured.get_current_process_id(call, &view),
        Err(CallRefusal {
            reason: RefusalReason::ProcessIdUnavailable,
            rax: None
        }),
    );
    assert_eq!(
        abi.get_current_process_id(CallFrame { rsp: 0, ..call }, &view),
        Err(CallRefusal::invalid_stack()),
    );
    let exit = abi
        .dispatch(ConsoleImport::ExitProcess, frame(), &mut view)
        .unwrap();
    assert_eq!(exit.event(), Some(GuestResultEvent::Exit(0)));
    assert_eq!(
        abi.get_current_process_id(call, &view),
        Err(CallRefusal {
            reason: RefusalReason::Fixture(FixtureError::Exited),
            rax: None
        }),
    );
    assert_eq!(view.writable, &before);
}

#[test]
fn process_id_query_requires_its_own_token_even_when_fixture_ids_match() {
    let pid = NonZeroU32::new(1).unwrap();
    let mut out = [0; 8];
    let mut abi = ConsoleX64::with_process_id(ConsoleFixture::new(Some(&mut out)).unwrap(), pid);
    let mut sibling = ConsoleX64::with_process_id(ConsoleFixture::new(None).unwrap(), pid);
    let mut unconfigured = ConsoleX64::new(ConsoleFixture::new(None).unwrap());
    let mut stack = [0xa5; 128];
    let before = stack;
    let stdout_token = stdout(&mut abi, &mut stack);
    let mut view = ConsoleGuestBytes::new(STACK_BASE, &mut stack, None).unwrap();
    let invalid = CallRefusal::fixture_write_failed(FixtureError::InvalidHandle);
    assert_eq!(abi.get_process_id(frame(), &view), Err(invalid));
    let token = abi.grant_current_process_query().unwrap();
    let sibling_token = sibling.grant_current_process_query().unwrap();
    assert!(token > u64::from(u32::MAX));
    for foreign in [
        u64::from(pid.get()),
        stdout_token,
        sibling_token,
        0,
        INVALID_HANDLE_VALUE,
    ] {
        assert_eq!(
            abi.get_process_id(
                CallFrame {
                    rcx: foreign,
                    ..frame()
                },
                &view
            ),
            Err(invalid),
        );
    }
    let unconfigured_token = unconfigured.grant_current_process_query().unwrap();
    assert_eq!(
        unconfigured.get_process_id(
            CallFrame {
                rcx: unconfigured_token,
                ..frame()
            },
            &view
        ),
        Err(CallRefusal::write_failed(
            RefusalReason::ProcessIdUnavailable
        )),
    );
    let query = CallFrame {
        rcx: token,
        rdx: u64::MAX,
        ..frame()
    };
    let expected = Ok(CallOutcome::Returned {
        rax: u64::from(pid.get()),
        stdout: None,
    });
    assert_eq!(abi.get_process_id(query, &view), expected);
    assert_eq!(
        abi.get_process_id(CallFrame { rsp: 0, ..query }, &view),
        Err(CallRefusal::invalid_stack()),
    );
    let exit = abi
        .dispatch(ConsoleImport::ExitProcess, frame(), &mut view)
        .unwrap();
    assert_eq!(exit.event(), Some(GuestResultEvent::Exit(0)));
    assert_eq!(abi.get_process_id(query, &view), expected);
    assert_eq!(view.writable, &before);
}

#[test]
fn current_thread_id_is_value_only_and_scoped_to_each_running_fixture() {
    let pid = NonZeroU32::new(7).unwrap();
    let tid = NonZeroU32::new(u32::MAX).unwrap();
    let sibling_tid = NonZeroU32::new(11).unwrap();
    assert!(NonZeroU32::new(0).is_none());

    let mut abi =
        ConsoleX64::with_process_and_thread_ids(ConsoleFixture::new(None).unwrap(), pid, tid);
    let sibling = ConsoleX64::with_process_and_thread_ids(
        ConsoleFixture::new(None).unwrap(),
        pid,
        sibling_tid,
    );
    let missing = ConsoleX64::with_process_id(ConsoleFixture::new(None).unwrap(), pid);
    let mut stack = [0xa5; 128];
    let before = stack;
    let mut view = ConsoleGuestBytes::new(STACK_BASE, &mut stack, None).unwrap();
    let query = CallFrame {
        rcx: u64::from(sibling_tid.get()),
        rdx: u64::MAX,
        r8: u64::MAX,
        r9: u64::MAX,
        ..frame()
    };

    for (fixture, expected) in [(&abi, tid), (&sibling, sibling_tid)] {
        let outcome = fixture.get_current_thread_id(query, &view).unwrap();
        assert_eq!(
            outcome,
            CallOutcome::Returned {
                rax: u64::from(expected.get()),
                stdout: None,
            }
        );
        assert_eq!(outcome.event(), None);
        assert!(fixture.stdout.is_none());
        assert!(fixture.process_query.is_none());
    }
    assert_eq!(
        missing.get_current_thread_id(query, &view),
        Err(CallRefusal {
            reason: RefusalReason::ThreadIdUnavailable,
            rax: None,
        }),
    );
    assert_eq!(
        abi.get_current_thread_id(CallFrame { rsp: 0, ..query }, &view),
        Err(CallRefusal::invalid_stack()),
    );
    let exit = abi
        .dispatch(ConsoleImport::ExitProcess, frame(), &mut view)
        .unwrap();
    assert_eq!(exit.event(), Some(GuestResultEvent::Exit(0)));
    assert_eq!(
        abi.get_current_thread_id(query, &view),
        Err(CallRefusal {
            reason: RefusalReason::Fixture(FixtureError::Exited),
            rax: None,
        }),
    );
    assert_eq!(view.writable, &before);
}

#[test]
fn last_error_round_trips_dwords_in_independent_fixture_instances() {
    let id = NonZeroU32::new(7).unwrap();
    let make_fixture =
        || ConsoleX64::with_process_and_thread_ids(ConsoleFixture::new(None).unwrap(), id, id);
    let mut fixture = make_fixture();
    let mut sibling = make_fixture();
    let mut stack = [0xa5; 128];
    let before = stack;
    let view = ConsoleGuestBytes::new(STACK_BASE, &mut stack, None).unwrap();
    let query = CallFrame {
        rcx: u64::MAX,
        rdx: u64::MAX,
        r8: u64::MAX,
        r9: u64::MAX,
        ..frame()
    };
    let returned = |value| {
        Ok(CallOutcome::Returned {
            rax: value,
            stdout: None,
        })
    };
    assert_eq!(fixture.get_last_error(query, &view), returned(0));
    assert_eq!(sibling.get_last_error(query, &view), returned(0));

    let set = fixture.set_last_error(query, &view).unwrap();
    assert_eq!(set, CallOutcome::ReturnedVoid);
    assert_eq!(set.event(), None);
    assert_eq!(
        fixture.get_last_error(query, &view),
        returned(u64::from(u32::MAX))
    );
    assert_eq!(sibling.get_last_error(query, &view), returned(0));

    let code = 0x2000_1234;
    let set_sibling = CallFrame { rcx: code, ..query };
    assert_eq!(
        sibling.set_last_error(set_sibling, &view),
        Ok(CallOutcome::ReturnedVoid)
    );
    assert_eq!(
        fixture.get_last_error(query, &view),
        returned(u64::from(u32::MAX))
    );
    assert_eq!(sibling.get_last_error(query, &view), returned(code));

    assert_eq!(
        fixture.set_last_error(frame(), &view),
        Ok(CallOutcome::ReturnedVoid)
    );
    assert_eq!(fixture.get_last_error(query, &view), returned(0));
    assert_eq!(sibling.get_last_error(query, &view), returned(code));
    assert_eq!(view.writable, &before);
}

#[test]
fn startup_info_writes_exact_x64_record_and_preserves_last_error() {
    let mut console = [0; 8];
    let mut abi =
        ConsoleX64::new(ConsoleFixture::new(Some(&mut console)).unwrap()).with_unset_startup_info();
    let mut bytes = [0xa5; 168];
    stdout(&mut abi, &mut bytes);
    let mut memory =
        ConsoleGuestBytes::new(STACK_BASE, &mut bytes, Some((DATA_BASE, DATA))).unwrap();
    let frame = CallFrame {
        rcx: STACK_BASE + 56,
        rdx: u64::MAX,
        r8: u64::MAX,
        r9: u64::MAX,
        ..frame()
    };
    let sentinel = 0x2000_1234;
    abi.set_last_error(
        CallFrame {
            rcx: sentinel,
            ..frame
        },
        &memory,
    )
    .unwrap();

    let outcome = abi.get_startup_info_w(frame, &mut memory).unwrap();
    assert_eq!(outcome, CallOutcome::ReturnedVoid);
    assert_eq!(outcome.event(), None);
    let mut expected = [0xa5; 168];
    expected[56..160].fill(0);
    expected[56..60].copy_from_slice(&[0x68, 0, 0, 0]);
    assert_eq!(memory.writable, &expected);
    assert_eq!(
        abi.get_last_error(frame, &memory),
        Ok(CallOutcome::Returned {
            rax: sentinel,
            stdout: None
        }),
    );
}

#[test]
fn startup_info_refuses_absent_profile_bad_destinations_and_exit_without_writes() {
    let bare = ConsoleX64::new(ConsoleFixture::new(None).unwrap());
    let mut abi = ConsoleX64::new(ConsoleFixture::new(None).unwrap()).with_unset_startup_info();
    let mut bytes = [0xa5; 160];
    let before = bytes;
    let mut memory =
        ConsoleGuestBytes::new(STACK_BASE, &mut bytes, Some((DATA_BASE, DATA))).unwrap();
    let frame = CallFrame {
        rcx: STACK_BASE + 56,
        ..frame()
    };
    let refused = |reason| Err(CallRefusal { reason, rax: None });
    assert_eq!(
        bare.get_startup_info_w(frame, &mut memory),
        refused(RefusalReason::StartupInfoUnavailable),
    );
    assert_eq!(memory.writable, &before);
    let sentinel = 0x2000_4321;
    abi.set_last_error(
        CallFrame {
            rcx: sentinel,
            ..frame
        },
        &memory,
    )
    .unwrap();
    for (rcx, reason) in [
        (0, RefusalReason::InvalidStartupInfoOutput),
        (DATA_BASE, RefusalReason::InvalidStartupInfoOutput),
        (STACK_BASE + 57, RefusalReason::InvalidStartupInfoOutput),
        (STACK_BASE + 64, RefusalReason::InvalidStartupInfoOutput),
        (u64::MAX - 7, RefusalReason::InvalidStartupInfoOutput),
        (STACK_BASE, RefusalReason::OverlappingOutput),
        (frame.rsp, RefusalReason::OverlappingOutput),
    ] {
        assert_eq!(
            abi.get_startup_info_w(CallFrame { rcx, ..frame }, &mut memory),
            refused(reason),
        );
        assert_eq!(memory.writable, &before);
    }
    assert_eq!(
        abi.get_startup_info_w(CallFrame { rsp: 0, ..frame }, &mut memory),
        refused(RefusalReason::InvalidStack),
    );
    assert_eq!(memory.writable, &before);
    let exit = abi
        .dispatch(
            ConsoleImport::ExitProcess,
            CallFrame { rcx: 37, ..frame },
            &mut memory,
        )
        .unwrap();
    assert_eq!(exit.event(), Some(GuestResultEvent::Exit(37)));
    assert_eq!(
        abi.get_startup_info_w(frame, &mut memory),
        refused(RefusalReason::Fixture(FixtureError::Exited)),
    );
    assert_eq!(abi.last_error, sentinel as u32);
    assert_eq!(memory.writable, &before);
}

#[test]
fn last_error_survives_unrelated_calls_invalid_frames_and_exit() {
    let id = NonZeroU32::new(7).unwrap();
    let mut abi =
        ConsoleX64::with_process_and_thread_ids(ConsoleFixture::new(None).unwrap(), id, id);
    let mut stack = [0xa5; 128];
    let before = stack;
    let mut view = ConsoleGuestBytes::new(STACK_BASE, &mut stack, None).unwrap();
    let code = 0x2000_4321_u32;
    let call = CallFrame {
        rcx: u64::from(code),
        ..frame()
    };
    abi.set_last_error(call, &view).unwrap();

    let invalid = CallFrame {
        rcx: 0,
        rsp: 0,
        ..frame()
    };
    assert_eq!(
        abi.set_last_error(invalid, &view),
        Err(CallRefusal::invalid_stack())
    );
    assert_eq!(
        abi.get_last_error(invalid, &view),
        Err(CallRefusal::invalid_stack())
    );
    let tid = abi.get_current_thread_id(frame(), &view).unwrap();
    assert_eq!(
        tid,
        CallOutcome::Returned {
            rax: u64::from(id.get()),
            stdout: None
        }
    );
    assert_eq!(
        abi.dispatch(ConsoleImport::GetStdHandle, frame(), &mut view),
        Err(CallRefusal {
            reason: RefusalReason::Fixture(FixtureError::UnsupportedSelector),
            rax: Some(INVALID_HANDLE_VALUE),
        }),
    );
    assert_eq!(
        abi.get_last_error(frame(), &view),
        Ok(CallOutcome::Returned {
            rax: u64::from(code),
            stdout: None
        }),
    );

    let exit = abi
        .dispatch(ConsoleImport::ExitProcess, frame(), &mut view)
        .unwrap();
    assert_eq!(exit.event(), Some(GuestResultEvent::Exit(0)));
    let exited = CallRefusal {
        reason: RefusalReason::Fixture(FixtureError::Exited),
        rax: None,
    };
    assert_eq!(abi.set_last_error(frame(), &view), Err(exited));
    assert_eq!(abi.get_last_error(frame(), &view), Err(exited));
    assert_eq!(abi.last_error, code);
    assert_eq!(view.writable, &before);
}
