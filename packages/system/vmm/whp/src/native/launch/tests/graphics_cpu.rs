//! Run the same device-free CPU reference image used on nested KVM. The
//! package selection and public signing root are separate from the bundle.
use super::*;
use mrml_kernel::{
    DeadlineVmBackend, IsolationAdmissionTable, IsolationMode, IsolationPlacement,
    IsolationServiceSpec, TotalMicrovmClass, VmDeadlineOutcome, VmExit,
    prepare_isolation_service_route,
};

fn read(variable: &str, limit: usize) -> mrml_runtime::Vector<u8> {
    let path =
        mrml_runtime::environment_variable(variable).expect("set the reference fixture path");
    mrml_runtime::read_file_bounded(path.as_str(), limit).unwrap()
}

#[test]
#[ignore = "requires a live WHP hypervisor and the separately signed CPU reference VM"]
fn live_signed_cpu_reference() {
    let system = WhpSystem::open().unwrap();
    assert!(system.hypervisor_present().unwrap(), "live WHP is required");
    let image = read("MRML_GRAPHICS_CPU_PROBE", 1024 * 1024);
    let signed = read(
        "MRML_GRAPHICS_CPU_SIGNED",
        SIGNED_ARTIFACT_OVERHEAD_BYTES + 1024 * 1024,
    );
    let public = read("MRML_GRAPHICS_CPU_PUBLIC", LAMPORT_PUBLIC_KEY_BYTES);
    assert_eq!(public.len(), LAMPORT_PUBLIC_KEY_BYTES);
    let root = TrustRoot::new(ArtifactKind::VmImage, Sha3_512::digest(&public), 1);
    let artifact = SignedArtifact::decode(&signed).unwrap();
    let executable = artifact
        .verify_executable(&root, ArtifactKind::VmImage)
        .unwrap();
    assert_eq!(executable.artifact().digest(), &Sha3_512::digest(&image));
    let layout = WhpLaunchLayout::new(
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
    let mut guest = system
        .prepare_guest(&executable, &valid_handoff(), layout)
        .unwrap();
    let route = pending.commit(&mut admission, ()).unwrap();
    let black = u32::from_le_bytes([0, 0, 0, 255]);
    let red = u32::from_le_bytes([255, 0, 0, 255]);
    for value in [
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
    ] {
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
    // WHP can keep a halted partition asleep until the host deadline. The
    // final explicit port exit above establishes completion before teardown.
    drop(guest);
    admission.retire(route.domain()).unwrap();
    assert!(!route.is_live_in(&admission));
}
