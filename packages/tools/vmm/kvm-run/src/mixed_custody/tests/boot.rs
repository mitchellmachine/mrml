use super::*;
use crate::mixed_custody::boot::{PairBootBudget, RoleBoot, with_stopped_boot_pair};
use mrml_kernel::{
    ApplicationLaunch, CpuBudgetSpec, CpuBudgetTable, FramebufferInfo, MemoryKind, MemoryRegion,
    PhysAddr, PixelFormat, ServiceLaunch, encode_handoff_with_application,
    encode_handoff_with_service,
};
use std::io::Read;

fn fixture(dir: &std::path::Path, name: &str, limit: usize) -> std::vec::Vec<u8> {
    let mut buf = vec![];
    std::fs::File::open(dir.join(name))
        .unwrap()
        .take(limit as u64 + 1)
        .read_to_end(&mut buf)
        .unwrap();
    assert!(buf.len() <= limit);
    buf
}

fn record(
    kernel: &VerifiedExecutable<'_>,
    task: &VerifiedExecutable<'_>,
    envelope: &[u8],
) -> std::vec::Vec<u8> {
    let phys = |v| PhysAddr::new(v).unwrap();
    let regions = [
        MemoryRegion::new(phys(0x1000), 2, MemoryKind::Free).unwrap(),
        MemoryRegion::new(phys(0x3000), 1, MemoryKind::Kernel).unwrap(),
        // Required by the handoff format. The device-free KVM constructor
        // leaves this descriptor without a mapping.
        MemoryRegion::new(phys(crate::FRAMEBUFFER), 1, MemoryKind::Mmio).unwrap(),
        MemoryRegion::new(phys(0x100_0000), 0x800, MemoryKind::Reserved).unwrap(),
    ];
    let framebuffer = FramebufferInfo::new(
        crate::FRAMEBUFFER,
        PAGE_SIZE,
        16,
        16,
        16,
        PixelFormat::BlueGreenRedReserved,
    )
    .unwrap();
    let mut bytes = vec![0u8; 512];
    macro_rules! encode {
        ($kind:ty, $encoder:ident) => {{
            let role = <$kind>::new(
                phys(0x100_0000),
                envelope.len() as u64,
                phys(0x120_0000),
                u64::from(task.image().image_size()).div_ceil(PAGE_SIZE),
                task.image().image_base(),
                task.image().image_base() + u64::from(task.image().entry_rva()),
                phys(0x140_0000),
                8,
                crate::APPLICATION_STACK_TOP,
                phys(0x160_0000),
                32,
                task.artifact().version(),
                *task.artifact().digest(),
            )
            .unwrap();
            $encoder(
                kernel.artifact().version(),
                [0x63; 32],
                *kernel.artifact().digest(),
                false,
                false,
                false,
                0x9000,
                framebuffer,
                &regions,
                role,
                &mut bytes,
            )
            .unwrap()
        }};
    }
    let length = match task.artifact().kind() {
        ArtifactKind::ApplicationImage => {
            encode!(ApplicationLaunch, encode_handoff_with_application)
        }
        ArtifactKind::ServiceImage => encode!(ServiceLaunch, encode_handoff_with_service),
        _ => unreachable!(),
    };
    bytes.truncate(length);
    bytes
}

#[test]
#[ignore = "requires KVM and the two public signed development fixture directories"]
fn recovered_pair_owns_two_stopped_supervisor_vcpus() {
    let roles =
        std::path::PathBuf::from(std::env::var_os("MRML_GRAPHICS_SIGNED_PACKAGES").unwrap());
    let kernels =
        std::path::PathBuf::from(std::env::var_os("MRML_GRAPHICS_SIGNED_SUPERVISOR").unwrap());
    let client = fixture(&roles, "app.signed", 1 << 20);
    let provider = fixture(&roles, "service.signed", 1 << 20);
    let key = fixture(&kernels, "launch-kernel.public", LAMPORT_PUBLIC_KEY_BYTES);
    assert_eq!(key.len(), LAMPORT_PUBLIC_KEY_BYTES);
    let envelope = fixture(&kernels, "launch-kernel.signed", 16 << 20);
    let root = TrustRoot::new(ArtifactKind::Kernel, Sha3_512::digest(&key), 1);
    let kernel = SignedArtifact::decode(&envelope)
        .unwrap()
        .verify_executable(&root, ArtifactKind::Kernel)
        .unwrap();
    let system = KvmSystem::open().unwrap();
    exercise_signed_pair(|pair| {
        let a = record(&kernel, pair.application().1, &client);
        let s = record(&kernel, pair.service().1, &provider);
        let mut caps = CapabilitySpace::<8>::new();
        let mut memory = MemoryPoolTable::<1, 4>::new(0x4d58).unwrap();
        let (pool, grant) = memory
            .create_root(
                16384,
                4,
                0,
                Rights::ALLOCATE
                    .union(Rights::CONTROL)
                    .union(Rights::INSPECT),
                &mut caps,
            )
            .unwrap();
        let mut cpu = CpuBudgetTable::<1, 2>::new(0x3d59).unwrap();
        let (budget, cpu_cap) = cpu
            .create_root(CpuBudgetSpec::new(2, 1000, 1000, 0, 1).unwrap(), &mut caps)
            .unwrap();
        let first = cpu
            .reserve_vcpus(budget, cpu_cap, pair.application().0.domain(), 1, &caps)
            .unwrap();
        let second = cpu
            .reserve_vcpus(budget, cpu_cap, pair.service().0.domain(), 1, &caps)
            .unwrap();
        let base = kvm_handles();
        for (provider_slot, role_bytes, ok) in [
            (first, provider.as_slice(), false),
            (second, client.as_slice(), false),
            (second, provider.as_slice(), true),
        ] {
            let boot = [
                RoleBoot {
                    kernel: &kernel,
                    handoff: &a,
                    task_envelope: &client,
                    cpu_slot: first,
                },
                RoleBoot {
                    kernel: &kernel,
                    handoff: &s,
                    task_envelope: role_bytes,
                    cpu_slot: provider_slot,
                },
            ];
            let result = with_stopped_boot_pair(
                &system,
                pair,
                boot,
                PairBootBudget {
                    memory: &mut memory,
                    pool,
                    pool_capability: grant,
                    cpu: &mut cpu,
                    cpu_capability: cpu_cap,
                    capabilities: &mut caps,
                },
                kvm_handles,
            );
            if ok {
                assert_eq!(result, Ok((base.0 + 2, base.1 + 2)));
            } else {
                assert_eq!(result, Err(CustodyError::Backend(KvmError::InvalidMapping)));
            }
            assert_eq!(kvm_handles(), base);
            assert_eq!(memory.usage(pool, grant, &caps).unwrap().object_pages(), 0);
        }
        assert_eq!(cpu.release_vcpus(second, cpu_cap, &caps), Ok(1));
        assert_eq!(cpu.release_vcpus(first, cpu_cap, &caps), Ok(1));
        assert_eq!(
            cpu.usage(budget, cpu_cap, &caps)
                .unwrap()
                .reserved_parallelism(),
            0
        );
    });
}
