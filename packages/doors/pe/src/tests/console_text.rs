//! Test-only import selection for the synthetic console screen buffer.

use super::*;
use core::num::NonZeroU32;
use mrml_windows_compat::command_line::ProcessAnsiCodePage;
use mrml_windows_compat::x64::{
    CallFrame, CallOutcome, CallRefusal, ConsoleGuestBytes, ConsoleX64, RefusalReason,
};
use mrml_windows_compat::{ConsoleFixture, ConsoleOutputCodePage, GuestResultEvent, STD_OUTPUT_HANDLE};

const MODULE: &[u8] = b"kernel32.dll";
const CONSOLE_TEXT: &[u8] = b"WriteConsoleW";
const CONSOLE_MODE: &[u8] = b"GetConsoleMode";
const CONSOLE_OUTPUT_CP: &[u8] = b"GetConsoleOutputCP";
const COMMAND_LINE: &[u8] = b"GetCommandLineW";
const ANSI_COMMAND_LINE: &[u8] = b"GetCommandLineA";
const PROCESS_EXIT_CODE: &[u8] = b"GetExitCodeProcess";
const CURRENT_PROCESS_ID: &[u8] = b"GetCurrentProcessId";
const CURRENT_THREAD_ID: &[u8] = b"GetCurrentThreadId";
const PROCESS_ID: &[u8] = b"GetProcessId";
const GET_LAST_ERROR: &[u8] = b"GetLastError";
const SET_LAST_ERROR: &[u8] = b"SetLastError";
const IAT: u32 = DATA_RVA + 0x60;
const TEXT_RVA: u32 = DATA_RVA + 0x140;
const UTF16_TEXT: &[u8] = &[0x41, 0, 0xe9, 0, 0x3d, 0xd8, 0x03, 0xde];
const UTF8_TEXT: &[u8] = "Aé😃".as_bytes();
const STACK_BASE: u64 = 0x7000_0000;
const INPUT_ADDRESS: u64 = 0x7100_0000;
const COUNT_OFFSET: usize = 64;

#[derive(Clone, Copy)]
enum SyntheticConsoleCall {
    Text,
    Mode,
    OutputCodePage,
    CommandLine,
    AnsiCommandLine,
    ProcessExitCode,
    CurrentProcessId,
    CurrentThreadId,
    ProcessId,
    GetLastError,
    SetLastError,
}

impl SyntheticConsoleCall {
    const fn name(self) -> &'static [u8] {
        match self {
            Self::Text => CONSOLE_TEXT,
            Self::Mode => CONSOLE_MODE,
            Self::OutputCodePage => CONSOLE_OUTPUT_CP,
            Self::CommandLine => COMMAND_LINE,
            Self::AnsiCommandLine => ANSI_COMMAND_LINE,
            Self::ProcessExitCode => PROCESS_EXIT_CODE,
            Self::CurrentProcessId => CURRENT_PROCESS_ID,
            Self::CurrentThreadId => CURRENT_THREAD_ID,
            Self::ProcessId => PROCESS_ID,
            Self::GetLastError => GET_LAST_ERROR,
            Self::SetLastError => SET_LAST_ERROR,
        }
    }
}

#[derive(Clone, Copy)]
enum FixtureImport {
    Standard(ConsoleImport),
    Synthetic(SyntheticConsoleCall),
}

fn bind_console_fixture(
    image: &PeFileInspection<'_>,
    operation: SyntheticConsoleCall,
) -> Result<[(u32, FixtureImport); IMPORT_COUNT], ConsolePeError> {
    let mut bindings = [None; IMPORT_COUNT];
    inspect_named_imports::<{ CURRENT_PROCESS_ID.len() }>(image, |module, name, slot| {
        let (index, import) = match resolve_named_import(module, name) {
            Some(import @ ConsoleImport::GetStdHandle) => (0, FixtureImport::Standard(import)),
            Some(import @ ConsoleImport::ExitProcess) => (2, FixtureImport::Standard(import)),
            None if module.eq_ignore_ascii_case(MODULE) && name == operation.name() => {
                (1, FixtureImport::Synthetic(operation))
            }
            _ => return Err(ConsolePeError::UnsupportedImport),
        };
        if bindings[index].replace((slot, import)).is_some() {
            return Err(ConsolePeError::UnsupportedImport);
        }
        Ok(())
    })?;
    let [Some(get), Some(write), Some(exit)] = bindings else {
        return Err(ConsolePeError::UnsupportedImport);
    };
    Ok([get, write, exit])
}

fn dispatch_slot<'a>(
    bindings: &[(u32, FixtureImport); IMPORT_COUNT],
    slot: u32,
    abi: &'a mut ConsoleX64<'_>,
    frame: CallFrame,
    memory: &mut ConsoleGuestBytes<'_>,
) -> CallOutcome<'a> {
    let (_, call) = bindings.iter().find(|(rva, _)| *rva == slot).unwrap();
    match call {
        FixtureImport::Standard(import) => abi.dispatch(*import, frame, memory),
        FixtureImport::Synthetic(SyntheticConsoleCall::Text) => abi.write_console_w(frame, memory),
        FixtureImport::Synthetic(SyntheticConsoleCall::Mode) => abi.get_console_mode(frame, memory),
        FixtureImport::Synthetic(SyntheticConsoleCall::OutputCodePage) => {
            abi.get_console_output_cp(frame, memory)
        }
        FixtureImport::Synthetic(SyntheticConsoleCall::CommandLine) => {
            abi.get_command_line_w(frame, memory)
        }
        FixtureImport::Synthetic(SyntheticConsoleCall::AnsiCommandLine) => {
            abi.get_command_line_a(frame, memory)
        }
        FixtureImport::Synthetic(SyntheticConsoleCall::ProcessExitCode) => {
            abi.get_exit_code_process(frame, memory)
        }
        FixtureImport::Synthetic(SyntheticConsoleCall::CurrentProcessId) => {
            abi.get_current_process_id(frame, memory)
        }
        FixtureImport::Synthetic(SyntheticConsoleCall::CurrentThreadId) => {
            abi.get_current_thread_id(frame, memory)
        }
        FixtureImport::Synthetic(SyntheticConsoleCall::ProcessId) => {
            abi.get_process_id(frame, memory)
        }
        FixtureImport::Synthetic(SyntheticConsoleCall::GetLastError) => {
            abi.get_last_error(frame, memory)
        }
        FixtureImport::Synthetic(SyntheticConsoleCall::SetLastError) => {
            abi.set_last_error(frame, memory)
        }
    }
    .unwrap()
}

#[test]
fn fixture_selects_write_console_w_from_the_checked_iat_slot() {
    let cases: [([&[u8]; IMPORT_COUNT], [u32; IMPORT_COUNT]); 2] = [
        (
            [b"ExitProcess", b"GetStdHandle", CONSOLE_TEXT],
            [IAT + 8, IAT + 16, IAT],
        ),
        (
            [CONSOLE_TEXT, b"ExitProcess", b"GetStdHandle"],
            [IAT + 16, IAT, IAT + 8],
        ),
    ];
    for (names, slots) in cases {
        let mut encoded = console_image(MODULE, names);
        encoded[TEXT_RAW..TEXT_RAW + 0x200].fill(0);
        encoded[DATA_RAW + 0x140..DATA_RAW + 0x140 + UTF16_TEXT.len()]
            .copy_from_slice(UTF16_TEXT);
        assert_eq!(
            ConsolePePlan::from_bytes(&encoded).err(),
            Some(ConsolePeError::UnsupportedImport),
        );

        let image = PeFileInspection::parse(&encoded, MAX_CONSOLE_PE_BYTES).unwrap();
        let bindings = bind_console_fixture(&image, SyntheticConsoleCall::Text).unwrap();
        assert_eq!(bindings.map(|(rva, _)| rva), slots);
        let [get, write, exit] = slots;
        let input = image.read_only_data(TEXT_RVA, UTF16_TEXT.len() as u32).unwrap();

        let mut stack = [0; 128];
        let mut output = [0; UTF8_TEXT.len()];
        let mut memory =
            ConsoleGuestBytes::new(STACK_BASE, &mut stack, Some((INPUT_ADDRESS, input))).unwrap();
        let mut abi = ConsoleX64::with_screen_buffer(ConsoleFixture::new(Some(&mut output)).unwrap());
        let frame = CallFrame {
            rcx: u64::from(STD_OUTPUT_HANDLE),
            rdx: 0,
            r8: 0,
            r9: 0,
            rsp: STACK_BASE + 8,
        };
        let CallOutcome::Returned {
            rax: token,
            stdout: None,
        } = dispatch_slot(&bindings, get, &mut abi, frame, &mut memory)
        else {
            panic!("expected the synthetic stdout token");
        };
        let write_frame = CallFrame {
            rcx: token,
            rdx: INPUT_ADDRESS,
            r8: 4,
            r9: STACK_BASE + COUNT_OFFSET as u64,
            ..frame
        };
        assert_eq!(
            dispatch_slot(&bindings, write, &mut abi, write_frame, &mut memory),
            CallOutcome::Returned {
                rax: 1,
                stdout: Some(UTF8_TEXT),
            },
        );
        let exit_frame = CallFrame {
            rcx: 0x0102_0325,
            ..frame
        };
        assert_eq!(
            dispatch_slot(&bindings, exit, &mut abi, exit_frame, &mut memory).event(),
            Some(GuestResultEvent::Exit(0x0102_0325)),
        );
        assert_eq!(stack[COUNT_OFFSET..COUNT_OFFSET + 4], 4_u32.to_le_bytes());
        assert_eq!(output.as_slice(), UTF8_TEXT);
    }
}

#[test]
fn fixture_import_policy_refuses_other_console_names() {
    for (module, name) in [
        (MODULE, b"WriteConsoleA".as_slice()),
        (b"kernel33.dll".as_slice(), CONSOLE_TEXT),
        (MODULE, b"WriteFile".as_slice()),
    ] {
        let encoded = console_image(module, [b"ExitProcess", b"GetStdHandle", name]);
        let image = PeFileInspection::parse(&encoded, MAX_CONSOLE_PE_BYTES).unwrap();
        assert!(matches!(
            bind_console_fixture(&image, SyntheticConsoleCall::Text),
            Err(ConsolePeError::UnsupportedImport)
        ));
    }
}

#[test]
fn fixture_queries_output_mode_only_through_its_explicit_import() {
    let mut bytes = console_image(MODULE, [b"ExitProcess", CONSOLE_MODE, b"GetStdHandle"]);
    bytes[TEXT_RAW..TEXT_RAW + 0x200].fill(0);
    assert_eq!(
        ConsolePePlan::from_bytes(&bytes).err(),
        Some(ConsolePeError::UnsupportedImport),
    );
    let image = PeFileInspection::parse(&bytes, MAX_CONSOLE_PE_BYTES).unwrap();
    let bindings = bind_console_fixture(&image, SyntheticConsoleCall::Mode).unwrap();
    assert_eq!(bindings.map(|(rva, _)| rva), [IAT + 16, IAT + 8, IAT]);

    const MODE_OFFSET: usize = 64;
    let mut stack = [0xa5; 128];
    let mut output = [0; 8];
    let mut view = ConsoleGuestBytes::new(STACK_BASE, &mut stack, None).unwrap();
    let mut abi =
        ConsoleX64::with_readable_screen_buffer(ConsoleFixture::new(Some(&mut output)).unwrap());
    let frame = CallFrame {
        rcx: u64::from(STD_OUTPUT_HANDLE),
        rdx: STACK_BASE + MODE_OFFSET as u64,
        r8: 0,
        r9: 0,
        rsp: STACK_BASE + 8,
    };
    let CallOutcome::Returned { rax: token, stdout: None } =
        dispatch_slot(&bindings, IAT + 16, &mut abi, frame, &mut view)
    else {
        panic!("expected the synthetic stdout token");
    };
    let mode_frame = CallFrame { rcx: token, ..frame };
    let mode = dispatch_slot(&bindings, IAT + 8, &mut abi, mode_frame, &mut view);
    assert_eq!(mode, CallOutcome::Returned { rax: 1, stdout: None });
    assert_eq!(mode.event(), None);
    assert_eq!(stack[MODE_OFFSET..MODE_OFFSET + 4], [3, 0, 0, 0]);
    assert_eq!(output, [0; 8]);

    let setter = console_image(MODULE, [b"ExitProcess", b"SetConsoleMode", b"GetStdHandle"]);
    let image = PeFileInspection::parse(&setter, MAX_CONSOLE_PE_BYTES).unwrap();
    assert!(matches!(
        bind_console_fixture(&image, SyntheticConsoleCall::Mode),
        Err(ConsolePeError::UnsupportedImport)
    ));
}

#[test]
fn fixture_selects_the_session_output_code_page_from_its_checked_slot() {
    let mut bytes = console_image(MODULE, [CONSOLE_OUTPUT_CP, b"ExitProcess", b"GetStdHandle"]);
    bytes[TEXT_RAW..TEXT_RAW + 0x200].fill(0);
    assert_eq!(
        ConsolePePlan::from_bytes(&bytes).err(),
        Some(ConsolePeError::UnsupportedImport),
    );
    let image = PeFileInspection::parse(&bytes, MAX_CONSOLE_PE_BYTES).unwrap();
    let bindings = bind_console_fixture(&image, SyntheticConsoleCall::OutputCodePage).unwrap();
    assert_eq!(bindings.map(|(rva, _)| rva), [IAT + 16, IAT, IAT + 8]);

    let mut stack = [0xa5; 128];
    let before = stack;
    let mut view = ConsoleGuestBytes::new(STACK_BASE, &mut stack, None).unwrap();
    let mut abi = ConsoleX64::new(
        ConsoleFixture::new(None)
            .unwrap()
            .with_output_code_page(ConsoleOutputCodePage::Utf8),
    );
    let frame = CallFrame {
        rcx: 0,
        rdx: 0,
        r8: 0,
        r9: 0,
        rsp: STACK_BASE + 8,
    };
    let page = dispatch_slot(&bindings, IAT, &mut abi, frame, &mut view);
    assert_eq!(page, CallOutcome::Returned { rax: 65001, stdout: None });
    assert_eq!(page.event(), None);
    assert_eq!(stack, before);

    let setter = console_image(MODULE, [b"SetConsoleOutputCP", b"ExitProcess", b"GetStdHandle"]);
    let image = PeFileInspection::parse(&setter, MAX_CONSOLE_PE_BYTES).unwrap();
    assert!(matches!(
        bind_console_fixture(&image, SyntheticConsoleCall::OutputCodePage),
        Err(ConsolePeError::UnsupportedImport)
    ));
}

#[test]
fn fixture_selects_raw_command_line_from_its_checked_import_slot() {
    let mut bytes = console_image(MODULE, [b"ExitProcess", COMMAND_LINE, b"GetStdHandle"]);
    bytes[TEXT_RAW..TEXT_RAW + 0x200].fill(0);
    let raw = [b'p', 0, b' ', 0, b'"', 0, b'"', 0, 0, 0];
    bytes[DATA_RAW + 0x140..DATA_RAW + 0x140 + raw.len()].copy_from_slice(&raw);
    assert_eq!(
        ConsolePePlan::from_bytes(&bytes).err(),
        Some(ConsolePeError::UnsupportedImport),
    );
    let image = PeFileInspection::parse(&bytes, MAX_CONSOLE_PE_BYTES).unwrap();
    let bindings = bind_console_fixture(&image, SyntheticConsoleCall::CommandLine).unwrap();
    assert_eq!(bindings.map(|(rva, _)| rva), [IAT + 16, IAT + 8, IAT]);
    let input = image.read_only_data(TEXT_RVA, raw.len() as u32).unwrap();
    let mut stack = [0xa5; 128];
    let before = stack;
    let mut view =
        ConsoleGuestBytes::new(STACK_BASE, &mut stack, Some((INPUT_ADDRESS, input))).unwrap();
    let console = ConsoleFixture::with_command_line(None, &[0x70, 0x20, 0x22, 0x22, 0]).unwrap();
    let mut abi = ConsoleX64::new(console);
    abi.bind_process_command_line(&view, INPUT_ADDRESS).unwrap();
    let frame = CallFrame {
        rcx: 0,
        rdx: 0,
        r8: 0,
        r9: 0,
        rsp: STACK_BASE + 8,
    };
    let outcome = dispatch_slot(&bindings, IAT + 8, &mut abi, frame, &mut view);
    assert_eq!(outcome, CallOutcome::Returned { rax: INPUT_ADDRESS, stdout: None });
    assert_eq!(outcome.event(), None);
    assert_eq!(stack, before);
}

#[test]
fn fixture_selects_process_ansi_command_line_from_its_checked_import_slot() {
    let mut bytes = console_image(MODULE, [b"ExitProcess", ANSI_COMMAND_LINE, b"GetStdHandle"]);
    bytes[TEXT_RAW..TEXT_RAW + 0x200].fill(0);
    let raw = b"p \"\xc3\xa9\xf0\x9f\x99\x82\"\0";
    bytes[DATA_RAW + 0x140..DATA_RAW + 0x140 + raw.len()].copy_from_slice(raw);
    assert_eq!(
        ConsolePePlan::from_bytes(&bytes).err(),
        Some(ConsolePeError::UnsupportedImport),
    );
    let image = PeFileInspection::parse(&bytes, MAX_CONSOLE_PE_BYTES).unwrap();
    let bindings = bind_console_fixture(&image, SyntheticConsoleCall::AnsiCommandLine).unwrap();
    assert_eq!(bindings.map(|(rva, _)| rva), [IAT + 16, IAT + 8, IAT]);
    let input = image.read_only_data(TEXT_RVA, raw.len() as u32).unwrap();

    let mut stack = [0xa5; 128];
    let before = stack;
    let mut view =
        ConsoleGuestBytes::new(STACK_BASE, &mut stack, Some((INPUT_ADDRESS, input))).unwrap();
    let units = [0x70, 0x20, 0x22, 0xe9, 0xd83d, 0xde42, 0x22, 0];
    let console = ConsoleFixture::with_command_line(None, &units).unwrap();
    let mut abi = ConsoleX64::new(console);
    abi.bind_process_ansi_command_line(&view, INPUT_ADDRESS, ProcessAnsiCodePage::Utf8)
        .unwrap();
    let frame = CallFrame {
        rcx: 0,
        rdx: 0,
        r8: 0,
        r9: 0,
        rsp: STACK_BASE + 8,
    };
    let outcome = dispatch_slot(&bindings, IAT + 8, &mut abi, frame, &mut view);
    assert_eq!(outcome, CallOutcome::Returned { rax: INPUT_ADDRESS, stdout: None });
    assert_eq!(outcome.event(), None);
    assert_eq!(stack, before);
}

#[test]
fn fixture_selects_process_exit_query_from_its_checked_import_slot() {
    let mut bytes = console_image(MODULE, [b"ExitProcess", PROCESS_EXIT_CODE, b"GetStdHandle"]);
    bytes[TEXT_RAW..TEXT_RAW + 0x200].fill(0);
    assert_eq!(
        ConsolePePlan::from_bytes(&bytes).err(),
        Some(ConsolePeError::UnsupportedImport),
    );
    let image = PeFileInspection::parse(&bytes, MAX_CONSOLE_PE_BYTES).unwrap();
    let bindings = bind_console_fixture(&image, SyntheticConsoleCall::ProcessExitCode).unwrap();
    assert_eq!(bindings.map(|(rva, _)| rva), [IAT + 16, IAT + 8, IAT]);

    let mut stack = [0xa5; 128];
    let mut expected = stack;
    let mut view = ConsoleGuestBytes::new(STACK_BASE, &mut stack, None).unwrap();
    let mut abi = ConsoleX64::new(ConsoleFixture::new(None).unwrap());
    let handle = abi.grant_current_process_query().unwrap();
    let code = 0x0102_0325_u32;
    let exit = CallFrame {
        rcx: u64::from(code),
        rdx: 0,
        r8: 0,
        r9: 0,
        rsp: STACK_BASE + 8,
    };
    let terminal = dispatch_slot(&bindings, IAT, &mut abi, exit, &mut view);
    assert_eq!(terminal.event(), Some(GuestResultEvent::Exit(code)));

    let query = CallFrame { rcx: handle, rdx: STACK_BASE + COUNT_OFFSET as u64, ..exit };
    let outcome = dispatch_slot(&bindings, IAT + 8, &mut abi, query, &mut view);
    assert_eq!(outcome, CallOutcome::Returned { rax: 1, stdout: None });
    assert_eq!(outcome.event(), None);
    expected[COUNT_OFFSET..COUNT_OFFSET + 4].copy_from_slice(&code.to_le_bytes());
    assert_eq!(stack, expected);
}

#[test]
fn fixture_selects_identity_queries_only_through_test_imports() {
    let pid = NonZeroU32::new(0xf123_4567).unwrap();
    let tid = NonZeroU32::new(0xfedc_ba98).unwrap();
    for (operation, needs_token, expected) in [
        (SyntheticConsoleCall::CurrentProcessId, false, pid),
        (SyntheticConsoleCall::CurrentThreadId, false, tid),
        (SyntheticConsoleCall::ProcessId, true, pid),
    ] {
        let mut bytes = console_image(MODULE, [b"ExitProcess", operation.name(), b"GetStdHandle"]);
        bytes[TEXT_RAW..TEXT_RAW + 0x200].fill(0);
        assert_eq!(
            ConsolePePlan::from_bytes(&bytes).err(),
            Some(ConsolePeError::UnsupportedImport),
        );
        let image = PeFileInspection::parse(&bytes, MAX_CONSOLE_PE_BYTES).unwrap();
        let bindings = bind_console_fixture(&image, operation).unwrap();
        assert_eq!(bindings.map(|(rva, _)| rva), [IAT + 16, IAT + 8, IAT]);
        let mut stack = [0xa5; 128];
        let before = stack;
        let mut view = ConsoleGuestBytes::new(STACK_BASE, &mut stack, None).unwrap();
        let mut abi =
            ConsoleX64::with_process_and_thread_ids(ConsoleFixture::new(None).unwrap(), pid, tid);
        let token = if needs_token {
            abi.grant_current_process_query().unwrap()
        } else {
            u64::MAX
        };
        let frame = CallFrame {
            rcx: token,
            rdx: u64::MAX,
            r8: u64::MAX,
            r9: u64::MAX,
            rsp: STACK_BASE + 8,
        };
        let outcome = dispatch_slot(&bindings, IAT + 8, &mut abi, frame, &mut view);
        assert_eq!(
            outcome,
            CallOutcome::Returned {
                rax: u64::from(expected.get()),
                stdout: None
            }
        );
        assert_eq!(outcome.event(), None);
        assert_eq!(stack, before);
    }
}

#[test]
fn fixture_selects_last_error_calls_only_through_test_imports() {
    let [get, set] = [
        SyntheticConsoleCall::GetLastError,
        SyntheticConsoleCall::SetLastError,
    ]
    .map(|operation| {
        let mut bytes = console_image(MODULE, [b"ExitProcess", operation.name(), b"GetStdHandle"]);
        bytes[TEXT_RAW..TEXT_RAW + 0x200].fill(0);
        assert_eq!(
            ConsolePePlan::from_bytes(&bytes).err(),
            Some(ConsolePeError::UnsupportedImport),
        );
        let image = PeFileInspection::parse(&bytes, MAX_CONSOLE_PE_BYTES).unwrap();
        let bindings = bind_console_fixture(&image, operation).unwrap();
        assert_eq!(bindings.map(|(rva, _)| rva), [IAT + 16, IAT + 8, IAT]);
        bindings
    });

    let mut stack = [0xa5; 128];
    let before = stack;
    let mut view = ConsoleGuestBytes::new(STACK_BASE, &mut stack, None).unwrap();
    let mut abi = ConsoleX64::new(ConsoleFixture::new(None).unwrap());
    let code = 0xf123_4567;
    let frame = CallFrame {
        rcx: code,
        rdx: u64::MAX,
        r8: u64::MAX,
        r9: u64::MAX,
        rsp: STACK_BASE + 8,
    };
    let initial = dispatch_slot(&get, IAT + 8, &mut abi, frame, &mut view);
    assert_eq!(
        initial,
        CallOutcome::Returned {
            rax: 0,
            stdout: None
        }
    );
    let write = dispatch_slot(&set, IAT + 8, &mut abi, frame, &mut view);
    assert_eq!(write, CallOutcome::ReturnedVoid);
    assert_eq!(write.event(), None);
    let read = dispatch_slot(&get, IAT + 8, &mut abi, frame, &mut view);
    assert_eq!(
        read,
        CallOutcome::Returned {
            rax: code,
            stdout: None
        }
    );
    assert_eq!(read.event(), None);
    assert_eq!(stack, before);
}

const MAIN_IMAGE_BASE: u64 = 0x0001_4000_0000;
const MAIN_IMAGE_ENTRY: u64 = MAIN_IMAGE_BASE + 0x1000;
const MAIN_IMAGE_RSP: u64 = STACK_BASE + 88;

#[test]
fn main_image_query_returns_the_full_base_only_for_an_admitted_null_name() {
    let imports = [b"GetStdHandle".as_slice(), b"WriteFile", b"ExitProcess"];
    let bytes = console_image(MODULE, imports);
    let plan = ConsolePePlan::from_bytes(&bytes).unwrap();
    let named = console_image(
        MODULE,
        [b"GetStdHandle", b"GetModuleHandleW", b"ExitProcess"],
    );
    PeFileInspection::parse(&named, MAX_CONSOLE_PE_BYTES).unwrap();
    assert_eq!(
        ConsolePePlan::from_bytes(&named).err(),
        Some(ConsolePeError::UnsupportedImport),
    );

    let mut stack = [0; 128];
    let before = stack;
    let mut abi = ConsoleX64::new(ConsoleFixture::new(None).unwrap());
    let frame = CallFrame {
        rcx: 0,
        rdx: u64::MAX,
        r8: u64::MAX,
        r9: u64::MAX,
        rsp: MAIN_IMAGE_RSP,
    };
    let absent = ConsoleGuestBytes::new(STACK_BASE, &mut stack, None).unwrap();
    assert_eq!(
        plan.bind_main_image_query(
            &abi,
            &absent,
            MAIN_IMAGE_BASE,
            MAIN_IMAGE_ENTRY,
            MAIN_IMAGE_RSP
        )
        .err(),
        Some(ConsoleLaunchError::MainImageView),
    );
    let view = ConsoleGuestBytes::new(
        STACK_BASE,
        &mut stack,
        Some((MAIN_IMAGE_BASE, plan.main_image_headers())),
    )
    .unwrap();
    let seeded = CallFrame {
        rcx: 0x2000_0067,
        ..frame
    };
    assert_eq!(
        abi.set_last_error(seeded, &view),
        Ok(CallOutcome::ReturnedVoid)
    );
    assert_eq!(
        plan.bind_main_image_query(
            &abi,
            &view,
            MAIN_IMAGE_BASE,
            MAIN_IMAGE_ENTRY + 1,
            MAIN_IMAGE_RSP
        )
        .err(),
        Some(ConsoleLaunchError::EntryAddress),
    );
    let query = plan
        .bind_main_image_query(
            &abi,
            &view,
            MAIN_IMAGE_BASE,
            MAIN_IMAGE_ENTRY,
            MAIN_IMAGE_RSP,
        )
        .unwrap();

    for _ in 0..2 {
        let result = query.get_module_handle_w(frame, &view).unwrap();
        assert_eq!(
            result,
            CallOutcome::Returned {
                rax: MAIN_IMAGE_BASE,
                stdout: None
            }
        );
        assert_eq!(result.event(), None);
    }
    // Nonzero RCX with all low 32 bits clear must still be treated as a name.
    assert_eq!(
        query.get_module_handle_w(
            CallFrame {
                rcx: 1 << 32,
                ..frame
            },
            &view
        ),
        Err(CallRefusal {
            reason: RefusalReason::ModuleNameUnsupported,
            rax: Some(0)
        }),
    );
    assert_eq!(
        query.get_module_handle_w(CallFrame { rsp: 0, ..frame }, &view),
        Err(CallRefusal {
            reason: RefusalReason::InvalidStack,
            rax: None
        }),
    );
    assert_eq!(
        abi.get_last_error(frame, &view),
        Ok(CallOutcome::Returned {
            rax: seeded.rcx,
            stdout: None
        }),
    );
    assert_eq!(stack, before);
}

#[test]
fn main_image_query_rejects_absent_and_former_views_at_the_same_base() {
    let imports = [b"GetStdHandle".as_slice(), b"WriteFile", b"ExitProcess"];
    let former = console_image(MODULE, imports);
    let current = console_image(MODULE, imports);
    let former_plan = ConsolePePlan::from_bytes(&former).unwrap();
    let plan = ConsolePePlan::from_bytes(&current).unwrap();
    let headers = plan.main_image_headers();
    assert_eq!(headers, former_plan.main_image_headers());
    let mut launch_stack = [0; 128];
    let view = ConsoleGuestBytes::new(
        STACK_BASE,
        &mut launch_stack,
        Some((MAIN_IMAGE_BASE, headers)),
    )
    .unwrap();
    let mut abi = ConsoleX64::new(ConsoleFixture::new(None).unwrap());
    let frame = CallFrame {
        rcx: 0,
        rdx: 0,
        r8: 0,
        r9: 0,
        rsp: MAIN_IMAGE_RSP,
    };
    let seeded = CallFrame {
        rcx: 0x2000_4321,
        ..frame
    };
    abi.set_last_error(seeded, &view).unwrap();
    let query = plan
        .bind_main_image_query(
            &abi,
            &view,
            MAIN_IMAGE_BASE,
            MAIN_IMAGE_ENTRY,
            MAIN_IMAGE_RSP,
        )
        .unwrap();

    let mut other_stack = [0xa5; 128];
    let before = other_stack;
    for readonly in [
        None,
        Some((MAIN_IMAGE_BASE, former_plan.main_image_headers())),
        Some((MAIN_IMAGE_BASE + 0x1_0000, headers)),
        Some((MAIN_IMAGE_BASE, &headers[..headers.len() - 1])),
    ] {
        let other = ConsoleGuestBytes::new(STACK_BASE, &mut other_stack, readonly).unwrap();
        assert_eq!(
            query.get_module_handle_w(frame, &other),
            Err(CallRefusal {
                reason: RefusalReason::InvalidMainImageView,
                rax: Some(0)
            }),
        );
    }
    assert_eq!(
        query.get_module_handle_w(frame, &view),
        Ok(CallOutcome::Returned {
            rax: MAIN_IMAGE_BASE,
            stdout: None
        }),
    );
    assert_eq!(
        abi.get_last_error(frame, &view),
        Ok(CallOutcome::Returned {
            rax: seeded.rcx,
            stdout: None
        }),
    );
    assert_eq!(other_stack, before);
    assert_eq!(launch_stack, [0; 128]);
}
