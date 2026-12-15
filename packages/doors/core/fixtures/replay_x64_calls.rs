//! Hosted call-frame replay for the exact first-party Windows PE.

#![forbid(unsafe_code)]

use std::env;
use std::fs::File;
use std::io::Read;

use mrml_crypto::Sha3_512;
use mrml_kernel::{
    AdmittedApplicationGuestFactory, IsolationAdmissionTable, IsolationApplicationSpec,
    IsolationMode, IsolationPlacement, ObjectId, PeFileInspection,
    PreparedMicrovmApplicationBackend, route_isolation_application,
};
use mrml_windows_compat::command_line::MAX_COMMAND_LINE_UNITS;
use mrml_windows_compat::x64::{
    CallFrame, CallOutcome, CallRefusal, ConsoleGuestBytes, ConsoleX64, RefusalReason,
};
use mrml_windows_compat::{
    ConsoleFixture, ConsoleImport, ConsoleOutputCodePage, FixtureError, GuestResultEvent,
    STD_OUTPUT_HANDLE,
};
use mrml_windows_compat_pe::{ConsolePePlan, MAX_CONSOLE_PE_BYTES};
use mrml_windows_compat_result::launch_plan::ApplicationLaunchPlan;
use mrml_windows_compat_result::{ApplicationResultCollector, ConsoleBudget, ResultRefusal};

const ORIGINAL_DIGEST: &str = "15740ff6bed8744973b4e1d8004f12a83bbcf3e16dce71ab8f5ba93055e6591827d4cec2d49e610e554c0ee4dde48fa5affd58df3b075110c1c807615992d281";
const FIXTURE_STDOUT: &[u8] = b"MRML PE console fixture\r\n";
const IMAGE_DATA_RVA: u32 = 0x2000;
const IMAGE_BASE: u64 = 0x0001_4000_0000;
const IMAGE_ENTRY: u64 = IMAGE_BASE + 0x1000;
const IMAGE_DATA_ADDRESS: u64 = IMAGE_BASE + IMAGE_DATA_RVA as u64;
const STACK_BASE: u64 = 0x7000_0000;
const INITIAL_RSP: u64 = STACK_BASE + 88;
const CALLEE_OFFSET: usize = 8;
const COUNT_OFFSET: usize = CALLEE_OFFSET + 0x3c;
const STD_ERROR_SELECTOR: u32 = (-12_i32) as u32;
const MODE_OFFSET: usize = COUNT_OFFSET + 4;
const FIRST_WRITE_COUNT_OFFSET: usize = MODE_OFFSET + 4;
const FIRST_WRITE_LEN: usize = b"MRML PE ".len();
const TEXT_DATA_ADDRESS: u64 = 0x7100_0000;
const CONSOLE_TEXT_UTF16: &[u8] = &[0x41, 0, 0xe9, 0, 0x3d, 0xd8, 0x03, 0xde];
const CONSOLE_TEXT_UTF8: &[u8] = "Aé😃".as_bytes();

const READOUT_PROGRAM: &str = "C:\\fixture \u{e9}\u{1f642}\\console.exe";
const READOUT_COMMAND_LINE: &str =
    "\"C:\\fixture \u{e9}\u{1f642}\\console.exe\"\t\"wide exit\" \"--stdout\"  ";

const ORIGINAL_IAT_SLOTS: [u32; 3] = [0x21d8, 0x21e0, 0x21d0];
const CONSOLE_CAPTURE_CAPACITY: usize = FIXTURE_STDOUT.len() + READOUT_COMMAND_LINE.len();

#[derive(Clone, Copy)]
enum IatReplay {
    Original,
    RefusalControls,
    MissingTermination,
}

#[derive(Clone, Copy)]
enum ExpectedResult {
    Complete(u32),
    OutputLimit,
    MissingTermination,
}

#[derive(Clone, Copy)]
enum WriteSample<'a> {
    FixtureBytes(&'a [u8]),
    FixtureBytesWithMode(&'a [u8]),
    FixtureBytesSplit(&'a [u8]),
    FixtureBytesWithStderrRefusal(&'a [u8]),
    ConsoleText { command_line_readout: bool },
}

fn synthetic_exit_code(console: &ConsoleFixture<'_>, expected_program: &str) -> Result<u32, String> {
    let mut args = console
        .command_line()
        .ok_or("missing synthetic startup arguments")?
        .args();
    let (Some(program), Some(selection), Some(request), None) =
        (args.next(), args.next(), args.next(), args.next())
    else {
        return Err("expected a program name, exit selection and stdout request".into());
    };
    if !program.iter().copied().eq(expected_program.encode_utf16())
        || !request.iter().copied().eq("--stdout".encode_utf16())
    {
        return Err("unexpected synthetic program name or stdout request".into());
    }
    if selection.iter().copied().eq("ordinary exit".encode_utf16()) {
        Ok(37)
    } else if selection.iter().copied().eq("wide exit".encode_utf16()) {
        Ok(0x0102_0325)
    } else {
        Err("unexpected synthetic exit selection".into())
    }
}

fn replay(
    plan: &ConsolePePlan<'_>,
    digest: [u8; 64],
    sample: WriteSample<'_>,
    command_line: &[u16],
    console_limit: usize,
    expected_result: ExpectedResult,
    iat_slots: Option<[u32; 3]>,
    console_bytes: &mut [u8],
) -> Result<(), String> {
    let bindings = plan.bindings();
    let [get, write, exit] = if let Some([get_rva, write_rva, exit_rva]) = iat_slots {
        // The digest-pinned PE declares ExitProcess, GetStdHandle, and WriteFile
        // in successive slots starting at 0x21d0.
        let at_slot = |rva| {
            bindings
                .iter()
                .find(|binding| binding.iat_rva == rva)
                .copied()
                .ok_or_else(|| format!("missing original IAT slot {rva:#x}"))
        };
        [at_slot(get_rva)?, at_slot(write_rva)?, at_slot(exit_rva)?]
    } else {
        *bindings
    };
    if [get.operation, write.operation, exit.operation]
        != [
            ConsoleImport::GetStdHandle,
            ConsoleImport::WriteFile,
            ConsoleImport::ExitProcess,
        ]
    {
        return Err("unexpected fixture imports".into());
    }

    let spec = IsolationApplicationSpec::new(
        ObjectId(1),
        ObjectId(2),
        3,
        digest,
        5,
        6,
        IsolationPlacement::Microvm,
    )
    .map_err(|error| format!("fixture spec: {error:?}"))?;

    let console_text = matches!(sample, WriteSample::ConsoleText { .. });
    let byte_mode = matches!(sample, WriteSample::FixtureBytesWithMode(_));
    let split_bytes = matches!(sample, WriteSample::FixtureBytesSplit(_));
    let stderr_refusal = matches!(sample, WriteSample::FixtureBytesWithStderrRefusal(_));
    let mut readonly = [0; CONSOLE_TEXT_UTF16.len() + MAX_COMMAND_LINE_UNITS * 2];
    let (data_address, input, payload, count) = match sample {
        WriteSample::FixtureBytes(bytes)
        | WriteSample::FixtureBytesWithMode(bytes)
        | WriteSample::FixtureBytesSplit(bytes)
        | WriteSample::FixtureBytesWithStderrRefusal(bytes) => {
            (IMAGE_DATA_ADDRESS, bytes, bytes, bytes.len())
        }
        WriteSample::ConsoleText { command_line_readout } => {
            let end = CONSOLE_TEXT_UTF16.len() + size_of_val(command_line);
            let input = readonly.get_mut(..end).ok_or("command line exceeds fixture backing")?;
            let (text, command) = input.split_at_mut(CONSOLE_TEXT_UTF16.len());
            text.copy_from_slice(CONSOLE_TEXT_UTF16);
            for (slot, &unit) in command.as_chunks_mut::<2>().0.iter_mut().zip(command_line) {
                *slot = unit.to_le_bytes();
            }
            let (payload, count) = if command_line_readout {
                let count = command_line.len().checked_sub(1).ok_or("missing command-line NUL")?;
                (READOUT_COMMAND_LINE.as_bytes(), count)
            } else {
                (CONSOLE_TEXT_UTF8, CONSOLE_TEXT_UTF16.len() / size_of::<u16>())
            };
            (TEXT_DATA_ADDRESS, &readonly[..end], payload, count)
        }
    };
    let mut stack = [0; 128];
    if byte_mode || stderr_refusal {
        stack[COUNT_OFFSET - 1..MODE_OFFSET + 5].fill(0xa5);
    }
    if split_bytes {
        stack[COUNT_OFFSET - 1..FIRST_WRITE_COUNT_OFFSET + 5].fill(0xa5);
    }
    let initial_stack = stack;
    let mut memory =
        ConsoleGuestBytes::new(STACK_BASE, &mut stack, Some((data_address, input)))
            .ok_or("invalid fixture windows")?;
    let initial = memory
        .initial_entry_stack()
        .ok_or("invalid initial stack bytes")?;
    let launch = plan
        .describe_launch(IMAGE_BASE, IMAGE_ENTRY, INITIAL_RSP, &initial)
        .map_err(|error| format!("fixture launch description: {error:?}"))?;
    if launch.image != (IMAGE_BASE..IMAGE_BASE + 0xb000)
        || launch.stack != (STACK_BASE..STACK_BASE + 128)
        || launch.entry_stack != (INITIAL_RSP..STACK_BASE + 128)
        || initial.bytes() != [0; 40]
    {
        return Err("unexpected initial layout for the original fixture".into());
    }
    println!(
        "entry={:#x} initial_rsp={:#x} initial_prefix_bytes={}",
        launch.entry,
        launch.entry_stack.start,
        initial.bytes().len(),
    );

    let budget = ConsoleBudget::new(console_limit).ok_or("fixture budget exceeds the limit")?;
    let prepared = ApplicationLaunchPlan::new(
        spec,
        launch,
        ApplicationLaunchPlan::ENTRY_PERMISSIONS,
        ApplicationLaunchPlan::STACK_PERMISSIONS,
        Some(budget),
    )
    .map_err(|error| format!("fixture planning inputs: {error:?}"))?;
    let mut admission = IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 5, 6)
        .map_err(|error| format!("fixture admission table: {error:?}"))?;
    let mut backend = PreparedMicrovmApplicationBackend::new(AdmittedApplicationGuestFactory::new(
        prepared.spec(),
        (),
    ));
    let route = route_isolation_application(&mut admission, &mut backend, prepared.spec())
        .map_err(|error| format!("synthetic route: {error:?}"))?;
    let endpoint = *route.endpoint();
    prepared
        .check_route(&admission, &route, endpoint)
        .map_err(|error| format!("fixture route validation: {error:?}"))?;
    let budget = prepared.stdout_budget().ok_or("missing planned stdout budget")?;
    let mut collector = ApplicationResultCollector::new(route, budget);

    let capacity = payload.len().max(FIXTURE_STDOUT.len());
    let console_output = console_bytes
        .get_mut(..capacity)
        .ok_or("short fixture output buffer")?;
    let console = ConsoleFixture::with_command_line(Some(console_output), command_line)
        .map_err(|error| format!("fixture startup: {error:?}"))?;
    let expected_program = match sample {
        WriteSample::ConsoleText { command_line_readout: true } => READOUT_PROGRAM,
        _ => "console.exe",
    };
    let code = synthetic_exit_code(&console, expected_program)?;
    let mut abi = match sample {
        WriteSample::FixtureBytes(_)
        | WriteSample::FixtureBytesSplit(_)
        | WriteSample::FixtureBytesWithStderrRefusal(_) => ConsoleX64::new(console),
        WriteSample::FixtureBytesWithMode(_) => ConsoleX64::with_readable_screen_buffer(console),
        WriteSample::ConsoleText { .. } => ConsoleX64::with_readable_screen_buffer(
            console.with_output_code_page(ConsoleOutputCodePage::Utf8),
        ),
    };

    let base = CallFrame {
        rcx: 0,
        rdx: 0,
        r8: 0,
        r9: 0,
        rsp: STACK_BASE + CALLEE_OFFSET as u64,
    };
    let guest_command_line = if console_text {
        let address = TEXT_DATA_ADDRESS + CONSOLE_TEXT_UTF16.len() as u64;
        abi.bind_process_command_line(&memory, address)
            .map_err(|error| format!("command-line layout: {error:?}"))?;
        let query = || {
            abi.get_command_line_w(base, &memory)
                .map_err(|error| format!("GetCommandLineW: {error:?}"))
        };
        let result = query()?;
        let CallOutcome::Returned { rax, stdout: None } = result else {
            return Err("fixture command-line query did not return an address".into());
        };
        if rax != address || query()? != result {
            return Err("fixture command-line address differs".into());
        }
        Some(rax)
    } else {
        None
    };
    let get_stdout = CallFrame {
        rcx: u64::from(STD_OUTPUT_HANDLE),
        ..base
    };
    let denied = ConsoleFixture::with_command_line(None, command_line)
        .map_err(|error| format!("ungranted fixture startup: {error:?}"))?;
    let mut detached = ConsoleX64::new(denied);
    if detached.get_console_output_cp(base, &memory)
        != Err(CallRefusal {
            reason: RefusalReason::ConsoleOutputCodePageNotGranted,
            rax: Some(0),
        })
    {
        return Err("detached fixture returned a console output code page".into());
    }
    if console_text
        && abi
            .get_console_output_cp(base, &memory)
            .map_err(|error| format!("GetConsoleOutputCP: {error:?}"))?
            != (CallOutcome::Returned { rax: 65001, stdout: None })
    {
        return Err("fixture output code page differs".into());
    }
    if detached
        .dispatch(get.operation, get_stdout, &mut memory)
        .err()
        != Some(CallRefusal {
            reason: RefusalReason::Fixture(FixtureError::ConsoleNotGranted),
            rax: Some(0),
        })
    {
        return Err("synthetic stdout request bypassed the separate grant".into());
    }
    let handle = abi
        .dispatch(get.operation, get_stdout, &mut memory)
        .map_err(|error| format!("GetStdHandle: {error:?}"))?;
    let CallOutcome::Returned {
        rax: token,
        stdout: None,
    } = handle
    else {
        return Err("GetStdHandle did not produce only the fixture token".into());
    };
    if console_text || byte_mode {
        let query = CallFrame {
            rcx: token,
            rdx: STACK_BASE + MODE_OFFSET as u64,
            ..base
        };
        let mode = abi
            .get_console_mode(query, &mut memory)
            .map_err(|error| format!("GetConsoleMode: {error:?}"))?;
        if mode != (CallOutcome::Returned { rax: 1, stdout: None }) {
            return Err("fixture mode query returned unexpected output".into());
        }
    }
    let source = match sample {
        WriteSample::ConsoleText { command_line_readout: true } => {
            guest_command_line.ok_or("missing fixture command-line address")?
        }
        _ => data_address,
    };
    let write_frame = CallFrame {
        rcx: token,
        rdx: source,
        r8: count as u64,
        r9: STACK_BASE + COUNT_OFFSET as u64,
        ..base
    };
    let (sequence, write_frame) = if split_bytes {
        let first = abi
            .dispatch(
                write.operation,
                CallFrame {
                    r8: FIRST_WRITE_LEN as u64,
                    r9: STACK_BASE + FIRST_WRITE_COUNT_OFFSET as u64,
                    ..write_frame
                },
                &mut memory,
            )
            .map_err(|error| format!("first WriteFile: {error:?}"))?;
        if first
            != (CallOutcome::Returned {
                rax: 1,
                stdout: Some(&payload[..FIRST_WRITE_LEN]),
            })
        {
            return Err("first WriteFile did not return the expected stdout fragment".into());
        }
        collector
            .record(
                &admission,
                endpoint,
                0,
                first.event().ok_or("missing first stdout event")?,
            )
            .map_err(|error| format!("first console result: {error:?}"))?;

        let second = CallFrame {
            rdx: source + FIRST_WRITE_LEN as u64,
            r8: (count - FIRST_WRITE_LEN) as u64,
            ..write_frame
        };
        (1, second)
    } else {
        (0, write_frame)
    };
    let result = match sample {
        WriteSample::FixtureBytes(_)
        | WriteSample::FixtureBytesWithMode(_)
        | WriteSample::FixtureBytesSplit(_)
        | WriteSample::FixtureBytesWithStderrRefusal(_) => {
            abi.dispatch(write.operation, write_frame, &mut memory)
        }
        WriteSample::ConsoleText { .. } => abi.write_console_w(write_frame, &mut memory),
    }
    .map_err(|error| format!("fixture write call: {error:?}"))?;
    if !matches!(result, CallOutcome::Returned { rax: 1, .. }) {
        return Err("fixture write did not return TRUE".into());
    }
    if split_bytes
        && result
            != (CallOutcome::Returned {
                rax: 1,
                stdout: Some(&payload[FIRST_WRITE_LEN..]),
            })
    {
        return Err("second WriteFile did not return the expected stdout fragment".into());
    }
    let event = result.event().ok_or("missing console event")?;
    if matches!(expected_result, ExpectedResult::MissingTermination)
        && event != GuestResultEvent::Stdout(payload)
    {
        return Err("the original slot write produced unexpected staged output".into());
    }
    let staged = collector.record(&admission, endpoint, sequence, event);
    if matches!(expected_result, ExpectedResult::OutputLimit) {
        if staged != Err(ResultRefusal::OutputLimit) {
            return Err(format!(
                "expected the planned console limit to refuse the write: {staged:?}"
            ));
        }
    } else {
        staged.map_err(|error| format!("console result: {error:?}"))?;
    }
    if matches!(expected_result, ExpectedResult::Complete(_)) {
        if stderr_refusal {
            let outcome = abi.dispatch(
                get.operation,
                CallFrame {
                    rcx: u64::from(STD_ERROR_SELECTOR),
                    ..base
                },
                &mut memory,
            );
            let Err(CallRefusal {
                reason: RefusalReason::Fixture(FixtureError::UnsupportedSelector),
                rax: Some(u64::MAX),
            }) = outcome
            else {
                return Err("the stdout grant did not refuse the stderr selector".into());
            };
            let outcome = abi.dispatch(
                write.operation,
                CallFrame {
                    rcx: u64::MAX,
                    r8: 4,
                    r9: STACK_BASE + MODE_OFFSET as u64,
                    ..write_frame
                },
                &mut memory,
            );
            if outcome
                != Err(CallRefusal {
                    reason: RefusalReason::Fixture(FixtureError::InvalidHandle),
                    rax: Some(0),
                })
            {
                return Err("the refused stderr selector became a usable write handle".into());
            }
        }
        let terminal = abi
            .dispatch(
                exit.operation,
                CallFrame {
                    rcx: u64::from(code),
                    ..base
                },
                &mut memory,
            )
            .map_err(|error| format!("ExitProcess: {error:?}"))?;
        collector
            .record(
                &admission,
                endpoint,
                sequence + 1,
                terminal.event().ok_or("missing terminal event")?,
            )
            .map_err(|error| format!("terminal result: {error:?}"))?;
    }
    let last_written = u32::from_le_bytes(
        stack[COUNT_OFFSET..COUNT_OFFSET + 4]
            .try_into()
            .map_err(|_| "invalid fixture count slot")?,
    );
    let written = if split_bytes {
        let mut expected_stack = initial_stack;
        expected_stack[FIRST_WRITE_COUNT_OFFSET..FIRST_WRITE_COUNT_OFFSET + 4]
            .copy_from_slice(&(FIRST_WRITE_LEN as u32).to_le_bytes());
        expected_stack[COUNT_OFFSET..COUNT_OFFSET + 4]
            .copy_from_slice(&((count - FIRST_WRITE_LEN) as u32).to_le_bytes());
        if stack != expected_stack {
            return Err("split WriteFile counts or preserved stack bytes differ".into());
        }
        FIRST_WRITE_LEN as u32 + last_written
    } else {
        last_written
    };
    if (console_text || byte_mode) && stack[MODE_OFFSET..MODE_OFFSET + 4] != [3, 0, 0, 0] {
        return Err("fixture screen buffer mode differs".into());
    }
    if byte_mode || stderr_refusal {
        let mut expected_stack = initial_stack;
        expected_stack[COUNT_OFFSET..COUNT_OFFSET + 4]
            .copy_from_slice(&(count as u32).to_le_bytes());
        if byte_mode {
            expected_stack[MODE_OFFSET..MODE_OFFSET + 4].copy_from_slice(&3_u32.to_le_bytes());
        }
        if stack != expected_stack {
            return Err("console replay changed bytes outside the expected DWORD slots".into());
        }
    }
    if written as usize != count || backend.active() != Some(endpoint) {
        return Err("fixture write count or retained guest differs".into());
    }
    collector
        .close_ingress(&mut admission)
        .map_err(|error| format!("fixture close: {error:?}"))?;
    let retired = backend
        .retire_guest(&endpoint)
        .map_err(|error| format!("synthetic fixture teardown: {error:?}"))?;
    let validated = collector.validate_after_teardown(&retired);
    let expected_exit = match expected_result {
        ExpectedResult::Complete(code) => code,
        ExpectedResult::OutputLimit => {
            if validated != Err(ResultRefusal::Rejected) {
                return Err("over-limit replay produced a usable result".into());
            }
            println!(
                "console_limit={console_limit} attempted_stdout_bytes={written} result=output_limit"
            );
            return Ok(());
        }
        ExpectedResult::MissingTermination => {
            if validated != Err(ResultRefusal::MissingTermination)
                || collector.validate_after_teardown(&retired) != Err(ResultRefusal::Finished)
            {
                return Err(
                    "a replay without a terminal event did not finish without a result".into(),
                );
            }
            println!("iat_stdout_bytes={written} result=missing_termination repeat=finished");
            return Ok(());
        }
    };
    let validated = validated.map_err(|error| format!("fixture result: {error:?}"))?;
    if validated.endpoint() != endpoint
        || validated.stdout() != payload
        || validated.guest_exit_code() != expected_exit
    {
        return Err("validated fixture output or exit differs".into());
    }
    let stdout_hex: String = validated
        .stdout()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let count_label = match sample {
        WriteSample::FixtureBytes(_)
        | WriteSample::FixtureBytesWithMode(_)
        | WriteSample::FixtureBytesSplit(_)
        | WriteSample::FixtureBytesWithStderrRefusal(_) => "bytes_written",
        WriteSample::ConsoleText { .. } => "utf16_units_written",
    };
    println!(
        "guest_exit_code={:#010x} stdout_bytes={} {count_label}={written} stdout_hex={stdout_hex} ungranted_stdout=refused",
        validated.guest_exit_code(),
        validated.stdout().len(),
    );
    if iat_slots.is_some() {
        println!(
            "iat_get_std_handle={:#x} iat_write_file={:#x} iat_exit_process={:#x} result_order=stdout@{sequence},exit@{}",
            get.iat_rva,
            write.iat_rva,
            exit.iat_rva,
            sequence + 1,
        );
    }
    if byte_mode {
        println!("console_mode=0x00000003 mode_and_count_slots=exact");
    }
    if split_bytes {
        println!(
            "write_file_counts={FIRST_WRITE_LEN},{last_written} result_order=stdout@0,stdout@1,exit@2"
        );
    }
    if stderr_refusal {
        println!(
            "stderr_handle=refused stderr_write=refused count_slot=unchanged result_order=stdout@0,exit@1"
        );
    }
    Ok(())
}

fn check_iat_refusals(
    plan: &ConsolePePlan<'_>,
    digest: [u8; 64],
    payload: &[u8],
    command_line: &[u16],
) -> Result<(), String> {
    let [get, write, exit] = ORIGINAL_IAT_SLOTS;
    let untouched = [0xa5; CONSOLE_CAPTURE_CAPACITY];
    let mut output = untouched;
    for (slots, expected) in [
        ([0x21e8, write, exit], "missing original IAT slot 0x21e8"),
        ([get, exit, write], "unexpected fixture imports"),
    ] {
        let result = replay(
            plan,
            digest,
            WriteSample::FixtureBytes(payload),
            command_line,
            payload.len(),
            ExpectedResult::Complete(37),
            Some(slots),
            &mut output,
        );
        if result.err().as_deref() != Some(expected) || output != untouched {
            return Err(format!("expected {expected} with unchanged caller output"));
        }
    }
    println!("iat_unknown_slot=refused iat_mismatched_slot=refused caller_output=unchanged");
    Ok(())
}

fn check_startup_queries(plan: &ConsolePePlan<'_>) -> Result<(), String> {
    let mut stack = [0; 128];
    let mut memory = ConsoleGuestBytes::new(
        STACK_BASE,
        &mut stack,
        Some((IMAGE_BASE, plan.main_image_headers())),
    )
    .ok_or("invalid main-image fixture windows")?;
    let fixture = ConsoleX64::new(ConsoleFixture::new(None).map_err(|error| format!("{error:?}"))?)
        .with_unset_startup_info();
    let name: Vec<_> = "C:\\fixture\\caf├⌐≡ƒÿâ.exe"
        .encode_utf16()
        .chain([0])
        .collect();
    let query = plan
        .bind_main_image_query(&fixture, &memory, IMAGE_BASE, IMAGE_ENTRY, INITIAL_RSP)
        .and_then(|query| query.with_module_file_name(&name))
        .map_err(|error| format!("main-image query binding: {error:?}"))?;
    let frame = CallFrame {
        rcx: 0,
        rdx: STACK_BASE,
        r8: name.len() as u64,
        r9: 0,
        rsp: INITIAL_RSP,
    };
    let outcome = query.get_module_handle_w(frame, &memory);
    if outcome
        != Ok(CallOutcome::Returned {
            rax: IMAGE_BASE,
            stdout: None,
        })
    {
        return Err(format!("main-image query: {outcome:?}"));
    }

    let name_frame = CallFrame {
        rcx: IMAGE_BASE,
        ..frame
    };
    let outcome = query.get_module_file_name_w(name_frame, &mut memory);
    if outcome
        != Ok(CallOutcome::Returned {
            rax: (name.len() - 1) as u64,
            stdout: None,
        })
    {
        return Err(format!("main-image file name query: {outcome:?}"));
    }
    let expected: Vec<_> = name.iter().flat_map(|unit| unit.to_le_bytes()).collect();
    if stack[..expected.len()] != expected || stack[expected.len()..].iter().any(|&byte| byte != 0)
    {
        return Err("main-image query wrote unexpected name bytes".into());
    }

    let mut info = [0xa5; 152];
    let mut view = ConsoleGuestBytes::new(
        STACK_BASE,
        &mut info,
        Some((IMAGE_BASE, plan.main_image_headers())),
    )
    .ok_or("invalid startup-info fixture windows")?;
    let startup = CallFrame {
        rcx: STACK_BASE + 48,
        rsp: STACK_BASE + 8,
        ..frame
    };
    let outcome = fixture
        .get_startup_info_w(startup, &mut view)
        .map_err(|refusal| format!("startup-info query: {refusal:?}"))?;
    let mut expected = [0; 152];
    expected[..48].fill(0xa5);
    expected[48] = 0x68;
    if outcome != CallOutcome::ReturnedVoid || outcome.event().is_some() || info != expected {
        return Err("startup-info query wrote unexpected bytes or produced a result event".into());
    }
    println!(
        "startup_info_w_bytes={} optional_fields=unset",
        info.len() - 48
    );
    Ok(())
}

fn main() -> Result<(), String> {
    let mut args = env::args_os().skip(1);
    let path = args.next().ok_or("expected the original first-party PE path")?;
    let (sample, byte_mode, iat_mode) = match args.next() {
        None => (None, false, None),
        Some(flag) if flag == "--iat-slots" && args.next().is_none() => {
            (None, false, Some(IatReplay::Original))
        }
        Some(flag) if flag == "--iat-slot-refusal" && args.next().is_none() => {
            (None, false, Some(IatReplay::RefusalControls))
        }
        Some(flag) if flag == "--iat-missing-terminal" && args.next().is_none() => {
            (None, false, Some(IatReplay::MissingTermination))
        }
        Some(flag) if flag == "--console-mode" && args.next().is_none() => (None, true, None),
        Some(flag) if flag == "--console-text" && args.next().is_none() => (
            Some(WriteSample::ConsoleText { command_line_readout: false }),
            false,
            None,
        ),
        Some(flag) if flag == "--command-line-readout" && args.next().is_none() => (
            Some(WriteSample::ConsoleText { command_line_readout: true }),
            false,
            None,
        ),
        _ => return Err("expected the original PE path with optional --iat-slots, --iat-slot-refusal, --iat-missing-terminal, --console-mode, --console-text or --command-line-readout".into()),
    };
    let mut encoded = Vec::new();
    File::open(path)
        .and_then(|file| {
            file.take(u64::from(MAX_CONSOLE_PE_BYTES) + 1)
                .read_to_end(&mut encoded)
        })
        .map_err(|error| error.to_string())?;
    let digest = Sha3_512::digest(&encoded);
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    if hex != ORIGINAL_DIGEST {
        return Err("expected the exact first-party fixture".into());
    }
    let plan = ConsolePePlan::from_bytes(&encoded)
        .map_err(|error| format!("fixture admission plan: {error:?}"))?;
    if iat_mode.is_none() {
        check_startup_queries(&plan)?;
    }
    let image = PeFileInspection::parse(&encoded, MAX_CONSOLE_PE_BYTES)
        .map_err(|error| format!("fixture layout: {error:?}"))?;
    let payload = image
        .read_only_data(IMAGE_DATA_RVA, FIXTURE_STDOUT.len() as u32)
        .map_err(|error| format!("fixture stdout bytes: {error:?}"))?;
    if payload != FIXTURE_STDOUT {
        return Err("fixture payload differs from the Windows reference".into());
    }
    let ordinary = r#"console.exe "ordinary exit" --stdout"#;
    let wide = r#"console.exe "wide exit" --stdout"#;
    let original = WriteSample::FixtureBytes(payload);
    let ordinary_sample = (
        ordinary,
        original,
        payload.len(),
        ExpectedResult::Complete(37),
    );
    let byte_samples = [
        ordinary_sample,
        (
            wide,
            original,
            payload.len(),
            ExpectedResult::Complete(0x0102_0325),
        ),
        (
            wide,
            WriteSample::FixtureBytesSplit(payload),
            payload.len(),
            ExpectedResult::Complete(0x0102_0325),
        ),
        (
            wide,
            WriteSample::FixtureBytesWithStderrRefusal(payload),
            payload.len(),
            ExpectedResult::Complete(0x0102_0325),
        ),
        (
            ordinary,
            original,
            payload.len() - 1,
            ExpectedResult::OutputLimit,
        ),
    ];
    let optional_sample;
    let samples = if byte_mode {
        optional_sample = (
            ordinary,
            WriteSample::FixtureBytesWithMode(payload),
            payload.len(),
            ExpectedResult::Complete(37),
        );
        std::slice::from_ref(&optional_sample)
    } else if let Some(sample) = sample {
        let (command, limit) = match sample {
            WriteSample::ConsoleText { command_line_readout: true } => {
                (READOUT_COMMAND_LINE, READOUT_COMMAND_LINE.len())
            }
            _ => (wide, CONSOLE_TEXT_UTF8.len()),
        };
        optional_sample = (command, sample, limit, ExpectedResult::Complete(0x0102_0325));
        std::slice::from_ref(&optional_sample)
    } else if matches!(iat_mode, Some(IatReplay::MissingTermination)) {
        optional_sample = (
            ordinary,
            original,
            payload.len(),
            ExpectedResult::MissingTermination,
        );
        std::slice::from_ref(&optional_sample)
    } else if iat_mode.is_some() {
        std::slice::from_ref(&ordinary_sample)
    } else {
        &byte_samples
    };
    for &(line, sample, console_limit, expected_result) in samples {
        let mut command_line = [0; MAX_COMMAND_LINE_UNITS];
        let length = line.encode_utf16().count();
        if length >= command_line.len() {
            return Err("synthetic command line exceeds the fixture limit".into());
        }
        for (unit, value) in command_line[..length].iter_mut().zip(line.encode_utf16()) {
            *unit = value;
        }
        let command_line = &command_line[..=length];
        if matches!(iat_mode, Some(IatReplay::RefusalControls)) {
            return check_iat_refusals(&plan, digest, payload, command_line);
        }
        let mut output = [0; CONSOLE_CAPTURE_CAPACITY];
        replay(
            &plan,
            digest,
            sample,
            command_line,
            console_limit,
            expected_result,
            iat_mode.map(|_| ORIGINAL_IAT_SLOTS),
            &mut output,
        )?;
    }
    Ok(())
}
