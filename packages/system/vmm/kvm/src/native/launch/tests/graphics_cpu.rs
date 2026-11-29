//! Device-free signed VM diagnostic for the CPU graphics executor.
use super::*;
use mrml_kernel::{
    IsolationAdmissionTable, IsolationMode, IsolationPlacement, IsolationServiceSpec,
    TotalMicrovmClass, VmDeadlineOutcome, prepare_isolation_service_route,
};

#[test]
#[ignore = "requires KVM and the release MRML graphics CPU probe"]
fn live_signed_graphics_cpu_transfer_render_compute() {
    let path = mrml_runtime::environment_variable("MRML_GRAPHICS_CPU_PROBE")
        .expect("set MRML_GRAPHICS_CPU_PROBE to the release guest image");
    let image = mrml_runtime::read_file_bounded(path.as_str(), 1024 * 1024).unwrap();
    let mut signed =
        mrml_runtime::Vector::with_capacity(SIGNED_ARTIFACT_OVERHEAD_BYTES + image.len()).unwrap();
    signed.resize(SIGNED_ARTIFACT_OVERHEAD_BYTES + image.len(), 0);
    // Disposable test signer. The fixture supplies this root to the verifier.
    write_signed_fixture_bytes(&image, ArtifactKind::VmImage, &mut signed, 57);
    let public = &signed[SIGNED_ARTIFACT_HEADER_BYTES..][..LAMPORT_PUBLIC_KEY_BYTES];
    let root = TrustRoot::new(ArtifactKind::VmImage, Sha3_512::digest(public), 1);
    check_reference(&image, &signed, root);
}

#[test]
#[ignore = "requires live KVM and the separately signed CPU reference used for WHP parity"]
fn live_packaged_cpu_reference() {
    let read = |name, limit| {
        let path =
            mrml_runtime::environment_variable(name).expect("set the reference fixture paths");
        mrml_runtime::read_file_bounded(path.as_str(), limit).unwrap()
    };
    let image = read("MRML_GRAPHICS_CPU_PROBE", 1024 * 1024);
    let signed = read(
        "MRML_GRAPHICS_CPU_SIGNED",
        SIGNED_ARTIFACT_OVERHEAD_BYTES + 1024 * 1024,
    );
    let public = read("MRML_GRAPHICS_CPU_PUBLIC", LAMPORT_PUBLIC_KEY_BYTES);
    assert_eq!(public.len(), LAMPORT_PUBLIC_KEY_BYTES);
    check_reference(
        &image,
        &signed,
        TrustRoot::new(ArtifactKind::VmImage, Sha3_512::digest(&public), 1),
    );
}

fn check_reference(image: &[u8], signed: &[u8], root: TrustRoot) {
    let artifact = SignedArtifact::decode(signed).unwrap();
    let executable = artifact
        .verify_executable(&root, ArtifactKind::VmImage)
        .unwrap();
    assert_eq!(executable.artifact().digest(), &Sha3_512::digest(image));
    let layout = KvmLaunchLayout::new(
        0x10_0000,
        16,
        0x20_0000,
        0xffff_8001_4000_0000,
        0x30_0000,
        0xffff_8001_5000_0000,
        0x40_0000,
        0xffff_8001_6000_0000,
        PRIVILEGE_STACK_ARENA_PAGES,
        false,
    )
    .unwrap();
    let mut admission =
        IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
    let spec = IsolationServiceSpec::new(
        ObjectId(0xd31),
        ObjectId(0xd32),
        1,
        1,
        1,
        1,
        TotalMicrovmClass::MicrovmEligible,
        IsolationPlacement::Microvm,
    )
    .unwrap();
    let pending = prepare_isolation_service_route(&mut admission, spec).unwrap();
    let system = KvmSystem::open().expect("live KVM required by this opt-in test");
    let mut guest = system
        .prepare_guest::<8>(0, &executable, &valid_handoff(), layout)
        .unwrap();
    let route = pending.commit(&mut admission, ()).unwrap();

    let black = u32::from_le_bytes([0, 0, 0, 255]);
    let red = u32::from_le_bytes([255, 0, 0, 255]);
    let expected = [
        u32::from_le_bytes([238, 12, 13, 14]),
        u32::from_le_bytes([15, 238, 238, 238]),
        black,
        red,
        red,
        black,
        black,
        red,
        red,
        black,
        0x5e5e_5e5e,
        0xff12_3456,
        0x5e5e_5e5e,
        0x5e5e_5e5e,
        0xff12_3456,
        0x5e5e_5e5e,
        1,
        2,
        42,
        0,
        14,
        1,
        0xffff_fffc,
        49,
        u32::from_le_bytes(*b"DONE"),
    ];
    for value in expected {
        assert!(route.is_live_in(&admission));
        assert_eq!(
            guest.run_with_deadline(0, 1_000_000).unwrap(),
            VmDeadlineOutcome::Exit(VmExit::Io {
                port: 0x505,
                size: 4,
                write: true,
                value
            })
        );
    }
    assert_eq!(
        guest.run_with_deadline(0, 1_000_000).unwrap(),
        VmDeadlineOutcome::Exit(VmExit::Halted)
    );
    drop(guest);
    admission.retire(route.domain()).unwrap();
    assert!(!route.is_live_in(&admission));
}
