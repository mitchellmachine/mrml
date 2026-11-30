//! Test-only launch and intercepted I/O for explicitly selected signed guest fixtures.
use super::*;
use mrml_kernel::{IoReadCompleter, VmDeadlineOutcome};

pub(super) const IMAGE_PHYSICAL: u64 = 0x20_0000;
pub(super) const IMAGE_VIRTUAL: u64 = 0xffff_8001_4000_0000;

pub(super) fn prepare(
    system: &KvmSystem,
    variable: &str,
    profile_variable: &str,
    bundle_name: &str,
    root_name: &str,
) -> (PreparedKvmGuest<8>, [u8; 64]) {
    let path = mrml_runtime::environment_variable(variable).expect("set the diagnostic image path");
    let image = mrml_runtime::read_file_bounded(path.as_str(), 1024 * 1024).unwrap();
    let profile = mrml_runtime::environment_variable(profile_variable)
        .expect("set the signed test profile directory");
    let bundle_path = mrml_runtime::join_path(&profile, bundle_name);
    let root_path = mrml_runtime::join_path(&profile, root_name);
    let signed =
        mrml_runtime::read_file_bounded(&bundle_path, SIGNED_ARTIFACT_OVERHEAD_BYTES + 1024 * 1024)
            .unwrap();
    let public = mrml_runtime::read_file_bounded(&root_path, LAMPORT_PUBLIC_KEY_BYTES).unwrap();
    assert_eq!(public.len(), LAMPORT_PUBLIC_KEY_BYTES);
    let root = TrustRoot::new(ArtifactKind::VmImage, Sha3_512::digest(&public), 1);
    let artifact = SignedArtifact::decode(&signed).unwrap();
    let executable = artifact
        .verify_executable(&root, ArtifactKind::VmImage)
        .unwrap();
    let expected = Sha3_512::digest(&image);
    assert_eq!(
        executable.artifact().digest(),
        &expected,
        "signed fixture does not match the selected role image"
    );
    let layout = KvmLaunchLayout::new(
        0x10_0000,
        16,
        IMAGE_PHYSICAL,
        IMAGE_VIRTUAL,
        0x30_0000,
        0xffff_8001_5000_0000,
        0x40_0000,
        0xffff_8001_6000_0000,
        PRIVILEGE_STACK_ARENA_PAGES,
        false,
    )
    .unwrap();
    (
        system
            .prepare_guest(0, &executable, &valid_handoff(), layout)
            .unwrap(),
        expected,
    )
}

pub(super) fn halt(guest: &mut PreparedKvmGuest<8>) {
    assert_eq!(
        guest.run_with_deadline(0, 1_000_000).unwrap(),
        VmDeadlineOutcome::Exit(VmExit::Halted)
    );
}

pub(super) fn complete_read(guest: &mut PreparedKvmGuest<8>, port: u16, value: u32) {
    let outcome = guest.run_with_deadline(0, 1_000_000).unwrap();
    assert!(
        matches!(outcome, VmDeadlineOutcome::Exit(VmExit::Io {port: actual,size:4,write:false,..}) if actual == port),
        "unexpected exit {outcome:?}"
    );
    guest.complete_io_read(0, port, 4, value).unwrap();
}
