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
use mrml_windows_compat::x64::{CallFrame, CallOutcome, ConsoleGuestBytes, ConsoleX64};
use mrml_windows_compat::{ConsoleFixture, ConsoleImport, STD_OUTPUT_HANDLE};
use mrml_windows_compat_pe::{ConsolePePlan, MAX_CONSOLE_PE_BYTES};
use mrml_windows_compat_result::{ApplicationResultCollector, ConsoleBudget};

const ORIGINAL_DIGEST: &str = "15740ff6bed8744973b4e1d8004f12a83bbcf3e16dce71ab8f5ba93055e6591827d4cec2d49e610e554c0ee4dde48fa5affd58df3b075110c1c807615992d281";
const FIXTURE_STDOUT: &[u8] = b"MRML PE console fixture\r\n";
const IMAGE_DATA_RVA: u32 = 0x2000;
const IMAGE_DATA_ADDRESS: u64 = 0x0001_4000_2000;
const STACK_BASE: u64 = 0x7000_0000;
const CALLEE_OFFSET: usize = 8;
const FIFTH_OFFSET: usize = CALLEE_OFFSET + 0x28;
const COUNT_OFFSET: usize = CALLEE_OFFSET + 0x3c;

fn replay(
    plan: &ConsolePePlan<'_>,
    digest: [u8; 64],
    payload: &[u8],
    code: u32,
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
    let mut admission = IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 5, 6)
        .map_err(|error| format!("fixture admission table: {error:?}"))?;
    let mut backend =
        PreparedMicrovmApplicationBackend::new(AdmittedApplicationGuestFactory::new(spec, ()));
    let route = route_isolation_application(&mut admission, &mut backend, spec)
        .map_err(|error| format!("synthetic route: {error:?}"))?;
    let budget = ConsoleBudget::new(payload.len()).ok_or("fixture budget exceeds the limit")?;
    let mut collector = ApplicationResultCollector::new(route, budget);
    let endpoint = collector.endpoint();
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

    let mut console_bytes = [0; FIXTURE_STDOUT.len()];
    let console = ConsoleFixture::new(Some(&mut console_bytes))
        .map_err(|error| format!("fixture console allocation: {error:?}"))?;
    let mut abi = ConsoleX64::new(console);
    let mut stack = [0xa5; 128];
    stack[FIFTH_OFFSET..FIFTH_OFFSET + 8].fill(0);
    let mut memory =
        ConsoleGuestBytes::new(STACK_BASE, &mut stack, Some((IMAGE_DATA_ADDRESS, payload)))
            .ok_or("invalid fixture windows")?;
    let base = CallFrame {
        rcx: 0,
        rdx: 0,
        r8: 0,
        r9: 0,
        rsp: STACK_BASE + CALLEE_OFFSET as u64,
    };
    let handle = abi
        .dispatch(
            get.operation,
            CallFrame {
                rcx: u64::from(STD_OUTPUT_HANDLE),
                ..base
            },
            &mut memory,
        )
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
    collector
        .record(
            &admission,
            endpoint,
            0,
            result.event().ok_or("missing console event")?,
        )
        .map_err(|error| format!("console result: {error:?}"))?;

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
    let written = u32::from_le_bytes(
        stack[COUNT_OFFSET..COUNT_OFFSET + 4]
            .try_into()
            .map_err(|_| "invalid fixture count slot")?,
    );
    collector
        .close_ingress(&mut admission)
        .map_err(|error| format!("fixture close: {error:?}"))?;
    let retired = backend
        .retire_guest(&endpoint)
        .map_err(|error| format!("synthetic fixture teardown: {error:?}"))?;
    let validated = collector
        .validate_after_teardown(&retired)
        .map_err(|error| format!("fixture result: {error:?}"))?;
    if validated.stdout() != payload
        || validated.guest_exit_code() != code
        || written as usize != payload.len()
    {
        return Err("validated fixture output or exit differs".into());
    }
    println!(
        "guest_exit_code={code:#010x} stdout_bytes={} bytes_written={written}",
        validated.stdout().len()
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
    replay(&plan, digest, payload, 37)?;
    replay(&plan, digest, payload, 0x0102_0325)
}
