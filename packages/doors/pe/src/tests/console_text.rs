//! Test-only import selection for the synthetic console screen buffer.

use super::*;
use mrml_windows_compat::x64::{CallFrame, CallOutcome, ConsoleGuestBytes, ConsoleX64};
use mrml_windows_compat::{ConsoleFixture, GuestResultEvent, STD_OUTPUT_HANDLE};

const MODULE: &[u8] = b"kernel32.dll";
const CONSOLE_TEXT: &[u8] = b"WriteConsoleW";
const CONSOLE_MODE: &[u8] = b"GetConsoleMode";
const IAT: u32 = DATA_RVA + 0x60;
const TEXT_RVA: u32 = DATA_RVA + 0x140;
const UTF16_TEXT: &[u8] = &[0x41, 0, 0xe9, 0, 0x3d, 0xd8, 0x03, 0xde];
const UTF8_TEXT: &[u8] = "Aé😃".as_bytes();
const STACK_BASE: u64 = 0x7000_0000;
const INPUT_ADDRESS: u64 = 0x7100_0000;
const COUNT_OFFSET: usize = 64;

#[derive(Clone, Copy)]
enum ScreenOperation {
    Text,
    Mode,
}

impl ScreenOperation {
    const fn name(self) -> &'static [u8] {
        match self {
            Self::Text => CONSOLE_TEXT,
            Self::Mode => CONSOLE_MODE,
        }
    }
}

#[derive(Clone, Copy)]
enum FixtureImport {
    Standard(ConsoleImport),
    Screen(ScreenOperation),
}

fn bind_screen_fixture(
    image: &PeFileInspection<'_>,
    operation: ScreenOperation,
) -> Result<[(u32, FixtureImport); IMPORT_COUNT], ConsolePeError> {
    let mut bindings = [None; IMPORT_COUNT];
    inspect_named_imports::<{ CONSOLE_MODE.len() }>(image, |module, name, slot| {
        let (index, import) = match resolve_named_import(module, name) {
            Some(import @ ConsoleImport::GetStdHandle) => (0, FixtureImport::Standard(import)),
            Some(import @ ConsoleImport::ExitProcess) => (2, FixtureImport::Standard(import)),
            None if module.eq_ignore_ascii_case(MODULE) && name == operation.name() => {
                (1, FixtureImport::Screen(operation))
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
        FixtureImport::Screen(ScreenOperation::Text) => abi.write_console_w(frame, memory),
        FixtureImport::Screen(ScreenOperation::Mode) => abi.get_console_mode(frame, memory),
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
        let bindings = bind_screen_fixture(&image, ScreenOperation::Text).unwrap();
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
            bind_screen_fixture(&image, ScreenOperation::Text),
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
    let bindings = bind_screen_fixture(&image, ScreenOperation::Mode).unwrap();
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
        bind_screen_fixture(&image, ScreenOperation::Mode),
        Err(ConsolePeError::UnsupportedImport)
    ));
}
