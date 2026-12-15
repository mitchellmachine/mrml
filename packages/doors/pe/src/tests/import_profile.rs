//! Public import-summary controls for the ordinary console metadata fixture.

use super::*;
use mrml_windows_compat::startup_session::StartupSession;

#[test]
fn console_import_summary_reports_profile_and_checks_local_requirements() {
    let bytes = console_image(b"kernel32.dll", SUPPORTED);
    let plan = ConsolePePlan::from_bytes(&bytes).unwrap();
    let summary = plan.import_summary();
    assert_eq!(summary.profile, ConsoleImportProfile::Kernel32NamedConsole);
    assert_eq!(summary.import_count, 3);

    assert_eq!(plan.check_named_imports(&[]), Ok(()));
    assert_eq!(
        plan.check_named_imports(&[
            (b"Kernel32.DLL", b"GetStdHandle"),
            (b"kernel32.dll", b"WriteFile"),
            (b"KERNEL32.dll", b"ExitProcess"),
        ]),
        Ok(())
    );
    assert_eq!(
        plan.check_named_imports(&[
            (b"kernel32.dll", b"GetStdHandle"),
            (b"kernel32.dll", b"ReadFile"),
            (b"kernel32.dll", b"ExitProcess"),
        ]),
        Err(ConsoleImportRefusal { index: 1 })
    );
    assert_eq!(
        plan.check_named_imports(&[(b"kernelbase.dll", b"WriteFile")]),
        Err(ConsoleImportRefusal { index: 0 })
    );
    assert_eq!(
        plan.check_named_imports(&[(b"kernel32.dll", b"writefile")]),
        Err(ConsoleImportRefusal { index: 0 })
    );
    assert_eq!(plan.import_summary(), summary);
}

#[test]
fn import_free_fixture_has_no_console_import_summary() {
    let mut bytes = console_image(b"kernel32.dll", SUPPORTED);
    // This ordinary import-free control declares neither lookup nor IAT directories.
    for directory in [OPTIONAL + 120, OPTIONAL + 208] {
        write_u32(&mut bytes, directory, 0);
        write_u32(&mut bytes, directory + 4, 0);
    }
    assert_eq!(
        ConsolePePlan::from_bytes(&bytes).err(),
        Some(ConsolePeError::ImportShape)
    );
}

#[test]
fn console_import_summary_is_independent_of_replacing_local_startup() {
    let bytes = console_image(b"kernel32.dll", SUPPORTED);
    let plan = ConsolePePlan::from_bytes(&bytes).unwrap();
    let summary = plan.import_summary();
    let mut startup =
        StartupSession::start(&[65, 0], &[88, 61, 49, 0, 0], &[81, 58, 92, 0], None).unwrap();
    assert_eq!(startup.environment().value("X"), Some(&[49][..]));
    assert_eq!(plan.import_summary(), summary);

    startup = StartupSession::start(&[66, 0], &[88, 61, 50, 0, 0], &[82, 58, 92, 0], None).unwrap();
    assert_eq!(startup.environment().value("X"), Some(&[50][..]));
    assert_eq!(
        startup.process().command_line().unwrap().raw_units(),
        &[66, 0]
    );
    assert_eq!(plan.import_summary(), summary);
    assert_eq!(
        plan.check_named_imports(&[(b"kernel32.dll", b"WriteFile")]),
        Ok(())
    );
}
