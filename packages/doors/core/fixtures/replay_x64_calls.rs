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
use mrml_windows_compat::{ConsoleFixture, ConsoleImport, FixtureError, STD_OUTPUT_HANDLE};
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

fn synthetic_exit_code(console: &ConsoleFixture<'_>) -> Result<u32, String> {
    let mut args = console
        .command_line()
        .ok_or("missing synthetic startup arguments")?
        .args();
    let (Some(program), Some(selection), Some(request), None) =
        (args.next(), args.next(), args.next(), args.next())
    else {
        return Err("expected a program name, exit selection and stdout request".into());
    };
    if !program.iter().copied().eq("console.exe".encode_utf16())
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
    payload: &[u8],
    command_line: &[u16],
    console_limit: usize,
    expected_exit: Option<u32>,
) -> Result<(), String> {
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

    let [get, write, exit] = plan.bindings();
    if [get.operation, write.operation, exit.operation]
        != [
            ConsoleImport::GetStdHandle,
            ConsoleImport::WriteFile,
            ConsoleImport::ExitProcess,
        ]
    {
        return Err("unexpected fixture imports".into());
    }

    let mut stack = [0; 128];
    let mut memory =
        ConsoleGuestBytes::new(STACK_BASE, &mut stack, Some((IMAGE_DATA_ADDRESS, payload)))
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

    let mut console_bytes = [0; FIXTURE_STDOUT.len()];
    let console = ConsoleFixture::with_command_line(Some(&mut console_bytes), command_line)
        .map_err(|error| format!("fixture startup: {error:?}"))?;
    let code = synthetic_exit_code(&console)?;
    let mut abi = ConsoleX64::new(console);

    let base = CallFrame {
        rcx: 0,
        rdx: 0,
        r8: 0,
        r9: 0,
        rsp: STACK_BASE + CALLEE_OFFSET as u64,
    };
    let get_stdout = CallFrame {
        rcx: u64::from(STD_OUTPUT_HANDLE),
        ..base
    };
    let denied = ConsoleFixture::with_command_line(None, command_line)
        .map_err(|error| format!("ungranted fixture startup: {error:?}"))?;
    if ConsoleX64::new(denied)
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
    let result = abi
        .dispatch(
            write.operation,
            CallFrame {
                rcx: token,
                rdx: IMAGE_DATA_ADDRESS,
                r8: payload.len() as u64,
                r9: STACK_BASE + COUNT_OFFSET as u64,
                ..base
            },
            &mut memory,
        )
        .map_err(|error| format!("WriteFile: {error:?}"))?;
    if !matches!(result, CallOutcome::Returned { rax: 1, .. }) {
        return Err("WriteFile did not return TRUE".into());
    }
    let event = result.event().ok_or("missing console event")?;
    let staged = collector.record(&admission, endpoint, 0, event);
    if expected_exit.is_some() {
        staged.map_err(|error| format!("console result: {error:?}"))?;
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
                1,
                terminal.event().ok_or("missing terminal event")?,
            )
            .map_err(|error| format!("terminal result: {error:?}"))?;
    } else if staged != Err(ResultRefusal::OutputLimit) {
        return Err(format!("expected the planned console limit to refuse the write: {staged:?}"));
    }
    let written = u32::from_le_bytes(
        stack[COUNT_OFFSET..COUNT_OFFSET + 4]
            .try_into()
            .map_err(|_| "invalid fixture count slot")?,
    );
    if written as usize != payload.len() || backend.active() != Some(endpoint) {
        return Err("fixture write count or retained guest differs".into());
    }
    collector
        .close_ingress(&mut admission)
        .map_err(|error| format!("fixture close: {error:?}"))?;
    let retired = backend
        .retire_guest(&endpoint)
        .map_err(|error| format!("synthetic fixture teardown: {error:?}"))?;
    let validated = collector.validate_after_teardown(&retired);
    let Some(expected_exit) = expected_exit else {
        if validated != Err(ResultRefusal::Rejected) {
            return Err("over-limit replay produced a usable result".into());
        }
        println!(
            "console_limit={console_limit} attempted_stdout_bytes={written} result=output_limit"
        );
        return Ok(());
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
    println!(
        "guest_exit_code={:#010x} stdout_bytes={} bytes_written={written} stdout_hex={stdout_hex} ungranted_stdout=refused",
        validated.guest_exit_code(),
        validated.stdout().len(),
    );
    Ok(())
}

fn main() -> Result<(), String> {
    let mut args = env::args_os().skip(1);
    let path = args
        .next()
        .filter(|_| args.next().is_none())
        .ok_or("expected the original first-party PE path")?;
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
    for (line, console_limit, expected_exit) in [
        (ordinary, payload.len(), Some(37)),
        (wide, payload.len(), Some(0x0102_0325)),
        (ordinary, payload.len() - 1, None),
    ] {
        let mut command_line = [0; MAX_COMMAND_LINE_UNITS];
        let length = line.encode_utf16().count();
        if length >= command_line.len() {
            return Err("synthetic command line exceeds the fixture limit".into());
        }
        for (unit, value) in command_line[..length].iter_mut().zip(line.encode_utf16()) {
            *unit = value;
        }
        replay(
            &plan,
            digest,
            payload,
            &command_line[..=length],
            console_limit,
            expected_exit,
        )?;
    }
    Ok(())
}
