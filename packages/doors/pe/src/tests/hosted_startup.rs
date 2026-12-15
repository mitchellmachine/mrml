//! Composition tests using the existing in-memory first-party console image.

use super::*;
use mrml_windows_compat::startup_session::StartupSession;

const DIRECTORY: &[u16] = &[81, 58, 92, 0];

#[test]
fn hosted_image_plan_checks_exact_input_before_pairing() {
    let bytes = console_image(b"kernel32.dll", SUPPORTED);
    let image = ConsolePePlan::from_bytes(&bytes).unwrap();
    let mut unselected = bytes;
    unselected[DATA_RAW + 0x1ff] = 0x5a;
    let before = unselected;
    let mut output = [0xa5; 4];
    let first = StartupSession::start(&[65, 0], &[0, 0], DIRECTORY, Some(&mut output)).unwrap();

    assert_eq!(
        image.bind_hosted_startup(&unselected, &first).err(),
        Some(HostedConsolePlanError::ImageBytesMismatch)
    );
    assert_eq!(unselected, before);
    assert_eq!(image.encoded(), &bytes);

    let paired = image.bind_hosted_startup(&bytes, &first).unwrap();
    assert_eq!(paired.entry_rva(), 0x1000);
    assert_eq!(paired.image_size(), 0x3000);
    assert_eq!(
        *paired.bindings(),
        [
            ConsoleImportBinding {
                iat_rva: DATA_RVA + 0x68,
                operation: ConsoleImport::GetStdHandle
            },
            ConsoleImportBinding {
                iat_rva: DATA_RVA + 0x70,
                operation: ConsoleImport::WriteFile
            },
            ConsoleImportBinding {
                iat_rva: DATA_RVA + 0x60,
                operation: ConsoleImport::ExitProcess
            },
        ]
    );
    let process = paired.startup().process();
    assert_eq!(process.command_line().unwrap().raw_units(), &[65, 0]);
    assert_eq!(process.exit_status(), None);
    assert!(process.output().is_empty());
    assert_eq!(output, [0xa5; 4]);
}

#[test]
fn hosted_image_plan_shows_only_the_selected_session_and_its_terminal_state() {
    let bytes = console_image(b"kernel32.dll", SUPPORTED);
    let image = ConsolePePlan::from_bytes(&bytes).unwrap();
    let mut selected_output = [0xa5; 8];
    let mut unrelated_output = [0x7e; 8];
    let mut selected = StartupSession::start(
        &[65, 0],
        &[88, 61, 49, 0, 0],
        DIRECTORY,
        Some(&mut selected_output),
    )
    .unwrap();
    let unrelated = StartupSession::start(
        &[66, 0],
        &[88, 61, 50, 0, 0],
        &[82, 58, 92, 0],
        Some(&mut unrelated_output),
    )
    .unwrap();

    {
        let before = image.bind_hosted_startup(&bytes, &selected).unwrap();
        assert_eq!(before.startup().environment().value("x"), Some(&[49][..]));
        assert_eq!(before.startup().process().exit_status(), None);
    }
    assert_eq!(selected.write_stdout(b"ready\n"), Ok(6));
    selected.exit_process(0x8102_0325).unwrap();

    let selected_view = image.bind_hosted_startup(&bytes, &selected).unwrap();
    let peer_view = image.bind_hosted_startup(&bytes, &unrelated).unwrap();
    let selected_process = selected_view.startup().process();
    let peer_process = peer_view.startup().process();
    assert_eq!(
        selected_process.command_line().unwrap().raw_units(),
        &[65, 0]
    );
    assert_eq!(peer_process.command_line().unwrap().raw_units(), &[66, 0]);
    assert_eq!(
        peer_view.startup().environment().value("x"),
        Some(&[50][..])
    );
    assert_eq!(selected_process.output(), b"ready\n");
    assert_eq!(selected_process.exit_status(), Some(0x8102_0325));
    assert!(peer_process.output().is_empty());
    assert_eq!(peer_process.exit_status(), None);

    let capture = selected.retire_capture().unwrap();
    assert_eq!(capture.stdout(), b"ready\n");
    assert_eq!(capture.exit_status(), 0x8102_0325);
    assert!(peer_view.startup().process().output().is_empty());
    assert_eq!(peer_view.startup().process().exit_status(), None);
    assert_eq!(&selected_output, b"ready\n\xa5\xa5");
    assert_eq!(unrelated_output, [0x7e; 8]);
}
