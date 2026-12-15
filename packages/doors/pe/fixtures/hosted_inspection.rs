//! External hosted caller for the exact first-party console image as inert data.

#![forbid(unsafe_code)]

use std::{fs::File, io::Read};

use mrml_crypto::Sha256;
use mrml_windows_compat::startup_session::{ExitObservation, StartupSession};
use mrml_windows_compat_pe::{ConsoleImportProfile, ConsolePePlan, HostedConsolePlanError};

const IMAGE_PATH: &str = "target/doors/reference/console.exe";
const IMAGE_BYTES: usize = 7_680;
const IMAGE_SHA256: [u8; 32] = [
    0xae, 0x0d, 0x30, 0xda, 0x4f, 0xbc, 0xae, 0xa9, 0x43, 0xbf, 0x4e, 0x10, 0xe0, 0xe5, 0x2f, 0xf2,
    0xa4, 0x4b, 0xa9, 0x72, 0x28, 0xf5, 0x5f, 0xfe, 0x44, 0x58, 0x85, 0x7f, 0x1b, 0x0a, 0x18, 0x56,
];

fn main() -> Result<(), String> {
    let mut encoded = Vec::new();
    File::open(IMAGE_PATH)
        .and_then(|file| file.take(IMAGE_BYTES as u64 + 1).read_to_end(&mut encoded))
        .map_err(|error| format!("read the documented no-CRT image as data: {error}"))?;
    if encoded.len() != IMAGE_BYTES || Sha256::digest(&encoded) != IMAGE_SHA256 {
        return Err("file differs from the digest-pinned Doors no-CRT image".into());
    }
    let image = ConsolePePlan::from_bytes(&encoded)
        .map_err(|error| format!("inspect the digest-pinned Doors no-CRT image: {error:?}"))?;
    let mut selected_output = [0xa5; 8];
    let mut peer_output = [0x7e; 8];
    let mut selected = StartupSession::start(
        &[65, 0],
        &[88, 61, 49, 0, 0],
        &[81, 58, 92, 0],
        Some(&mut selected_output),
    )
    .unwrap();
    let mut peer = StartupSession::start(
        &[66, 0],
        &[88, 61, 50, 0, 0],
        &[82, 58, 92, 0],
        Some(&mut peer_output),
    )
    .unwrap();

    assert_eq!(
        image
            .bind_hosted_startup(&encoded[..encoded.len() - 1], &selected)
            .err(),
        Some(HostedConsolePlanError::ImageBytesMismatch)
    );
    let chosen = image.bind_hosted_startup(&encoded, &selected).unwrap();
    let summary = chosen.import_summary();
    assert_eq!(summary.profile, ConsoleImportProfile::Kernel32NamedConsole);
    assert_eq!(summary.import_count, 3);
    assert_eq!(chosen.startup().environment().value("x"), Some(&[49][..]));

    assert_eq!(selected.write_stdout(b"primary"), Ok(7));
    selected.exit_process(0x8102_0325).unwrap();
    assert_eq!(peer.observe_exit(), ExitObservation::Pending);
    let peer_view = image.bind_hosted_startup(&encoded, &peer).unwrap();
    assert_eq!(peer_view.import_summary(), summary);
    assert_eq!(
        peer_view.startup().environment().value("x"),
        Some(&[50][..])
    );
    assert!(peer_view.startup().process().output().is_empty());

    assert_eq!(peer.write_stdout(b"peer"), Ok(4));
    peer.exit_process(0xffff_ffff).unwrap();
    let selected_view = image.bind_hosted_startup(&encoded, &selected).unwrap();
    assert_eq!(selected_view.import_summary(), summary);
    assert_eq!(selected_view.startup().process().output(), b"primary");
    assert_eq!(
        selected_view.startup().process().exit_status(),
        Some(0x8102_0325)
    );

    let selected_capture = selected.retire_capture().unwrap();
    let peer_capture = peer.retire_capture().unwrap();
    assert_eq!(selected_capture.stdout(), b"primary");
    assert_eq!(selected_capture.exit_status(), 0x8102_0325);
    assert_eq!(peer_capture.stdout(), b"peer");
    assert_eq!(peer_capture.exit_status(), 0xffff_ffff);
    assert_eq!(&selected_output, b"primary\xa5");
    assert_eq!(&peer_output, b"peer~~~~");
    println!("{:?}: {} imports", summary.profile, summary.import_count);
    Ok(())
}
