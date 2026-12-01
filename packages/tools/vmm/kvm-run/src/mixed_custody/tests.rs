extern crate std;
use super::*;
use mrml_config::{
    IsolationServiceBounds, IsolationServiceIdentity, MixedPairError, MixedPairSelection,
    PrivateImageStage, RecoveredDeploymentTotalControlPlane, TotalServicePreparationBinding,
    hosted_recovery_probe,
};
use mrml_crypto::{LAMPORT_PRIVATE_KEY_BYTES, LAMPORT_PUBLIC_KEY_BYTES, Sha3_512};
use mrml_kernel::{
    ArtifactKind, BootHandoff, BootIsolationOverride, CapabilitySpace, IsolationApplicationSpec,
    IsolationPlacement, MemoryPoolTable, ObjectId, PAGE_SIZE, RecoveryStateMetadata, Rights,
    SignedArtifact, TotalMicrovmClass, TrustRoot, VerifiedExecutable,
};
use mrml_package_format::{
    ComponentInterfaceProvider, ComponentInterfaceRequirement, ComponentProviderForms,
    MAX_SYSTEM_RELEASE_BYTES, RuntimeInventoryRecord, RuntimeIsolationClass,
    RuntimeIsolationPlacement, SystemGenerationDigestRecord, encode_interface_catalog,
    encode_runtime_inventory, encode_system_generation,
    encode_system_release_with_runtime_inventory, parse_system_release,
};
use std::vec;

include!("../../../../../services/config/src/config/mixed_pair_fixture.rs");

mod boot;

fn recover_two_role_fixture(
    release: &[u8],
    key_id: &[u8; 64],
) -> RecoveredDeploymentTotalControlPlane<1, 4, 2, 1, 2> {
    let recovery = RecoveryStateMetadata::new(8, 1, Some([0x51; 16]), 14).unwrap();
    let encoded = crate::boot_handoff(
        21,
        [0x38; 32],
        [0xaa; 64],
        1,
        Some(recovery),
        Some(BootIsolationOverride::TotalMicrovmOnce),
        true,
    )
    .unwrap();
    let handoff = BootHandoff::decode(encoded.as_slice(), |_| {}).unwrap();
    let mut output = vec![0; MAX_SYSTEM_RELEASE_BYTES];
    crate::recover_hosted_component_owner(
        &handoff,
        release,
        key_id,
        &mut output,
        crate::HostedComponentImages::MixedPreparation,
    )
    .unwrap()
    .0
}

fn kvm_handles() -> (usize, usize) {
    let mut counts = (0, 0);
    for entry in std::fs::read_dir("/proc/self/fd").unwrap().flatten() {
        if let Ok(path) = entry.path().read_link() {
            let name = path.to_string_lossy();
            counts.0 += usize::from(name.contains("kvm-vm"));
            counts.1 += usize::from(name.contains("kvm-vcpu"));
        }
    }
    counts
}

#[test]
#[ignore = "disposable KVM, exact signed development Graphics images and public keys"]
fn signed_pair_holds_then_retires_two_private_vms() {
    let system = KvmSystem::open().unwrap();
    exercise_signed_pair(|pair| {
        let client = (pair.application_image().0.len() as u64).div_ceil(PAGE_SIZE);
        let provider = (pair.service_image().0.len() as u64).div_ceil(PAGE_SIZE);
        for grant_pages in [client + provider - 1, client + provider] {
            let mut caps = CapabilitySpace::<4>::new();
            let mut memory = MemoryPoolTable::<1, 2>::new(0x4d58).unwrap();
            let (pool, grant) = memory
                .create_root(
                    grant_pages,
                    2,
                    0,
                    Rights::ALLOCATE
                        .union(Rights::CONTROL)
                        .union(Rights::INSPECT),
                    &mut caps,
                )
                .unwrap();
            let before = kvm_handles();
            let result = with_private_pair(
                &system,
                pair,
                &mut memory,
                pool,
                grant,
                &mut caps,
                kvm_handles,
            );
            if grant_pages == client + provider {
                assert_eq!(result, Ok((before.0 + 2, before.1)));
            } else {
                assert_eq!(
                    result,
                    Err(CustodyError::Budget(MemoryResourceError::PoolExhausted))
                );
            }
            assert_eq!(kvm_handles(), before);
            assert_eq!(memory.usage(pool, grant, &caps).unwrap().object_pages(), 0);
        }
    });
}
