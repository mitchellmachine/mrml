//! Release-policy entry. This path must never dispatch a bring-up fixture.

use mrml_kernel::{
    BootHandoff, BootPolicy, MemoryMap, PhysAddr, RetainedBootEnvelope,
    arch::x86_64::{
        ActivePageTables, DmarTopology, McfgTopology, PlatformMmioManifest,
        check_boot_ram_write_back,
    },
};

pub(super) fn enter(
    handoff: &BootHandoff,
    encoded: &[u8],
    memory: &MemoryMap<'_>,
    active: &ActivePageTables,
    expected_root: PhysAddr,
) -> ! {
    // The decoder already checks the evidence, ACPI pointer and memory map.
    // Preserve the early recovery precondition without building the probe
    // context or copying memory regions this entry never uses.
    if handoff.missing_installed_recovery_route() {
        super::halt();
    }
    observe(b"MRML:BOOT:HANDOFF:ENVELOPE\n");
    let idt = mrml_kernel::arch::x86_64::VirtAddr::new(
        core::ptr::addr_of!(super::CPU0_DESCRIPTORS) as u64,
    ).unwrap_or_else(|_| super::halt());
    let Some(frame) = handoff.kernel_placement().and_then(|image| image.image_frame(idt.get())) else {
        observe(b"MRML:BOOT:IDT:REJECTED\n");
        super::halt();
    };
    // SAFETY: normal entry is the sole BSP at CPL0 after installing the
    // dedicated IDT and checking the loader root, with interrupts disabled.
    if unsafe { active.verify_boot_idt(expected_root, idt, frame) }.is_err() {
        observe(b"MRML:BOOT:IDT:REJECTED\n");
        super::halt();
    }
    observe(b"MRML:BOOT:IDT:CHECKED\n");
    let Some(minimum_version) = embedded_minimum_version() else {
        observe(b"MRML:BOOT:FLOOR:INVALID\n");
        super::halt();
    };
    if let Err(error) = BootPolicy::production(minimum_version).validate(handoff.evidence()) {
        use mrml_kernel::BootValidationError;
        observe(match error {
            BootValidationError::SecureBootRequired => b"MRML:BOOT:POLICY:SECURE-BOOT\n",
            BootValidationError::MeasuredBootRequired => b"MRML:BOOT:POLICY:MEASUREMENT\n",
            BootValidationError::RollbackDetected => b"MRML:BOOT:POLICY:ROLLBACK\n",
            BootValidationError::CoherentReleaseRequired => b"MRML:BOOT:POLICY:RELEASE\n",
            _ => b"MRML:BOOT:POLICY:REJECTED\n",
        });
        super::halt();
    }
    observe(b"MRML:BOOT:POLICY:ACCEPTED\n");

    // No selection means no eligible supervisor. The observation profile can
    // still check the retained generic service as a separate diagnostic.
    if handoff.supervisor_selection().is_none() {
        observe(b"MRML:BOOT:SUPERVISOR:MISSING\n");
        #[cfg(feature = "normal-boot-observation")]
        if let Some(envelope) = check_retained_source_mapping(handoff, active, expected_root) {
            check_retained_service(handoff, envelope);
        }
        super::halt();
    }
    let Some(arena) = handoff.boot_host_tables() else {
        observe(b"MRML:BOOT:HOST-TABLES:REJECTED\n");
        super::halt();
    };
    if active.verify_boot_host_table_arena(expected_root, arena).is_err() {
        observe(b"MRML:BOOT:HOST-TABLES:REJECTED\n");
        super::halt();
    }
    observe(b"MRML:BOOT:HOST-TABLES:CHECKED\n");
    // SAFETY: entry holds the BSP at CPL0 with interrupts disabled and no
    // APs or guests started. The exact stable mappings use PAT index zero.
    if !unsafe { check_boot_ram_write_back(arena.start().get()..arena.end()) } {
        observe(b"MRML:BOOT:HOST-CACHE:REJECTED\n");
        super::halt();
    }
    observe(b"MRML:BOOT:HOST-CACHE:CHECKED\n");
    let Some(envelope) = check_retained_source_mapping(handoff, active, expected_root) else {
        super::halt();
    };
    let Some((dmar, mcfg)) = handoff.dma_acpi(encoded) else {
        observe(b"MRML:BOOT:HOST-DMA:INVENTORY-MISSING\n");
        super::halt();
    };
    let (Ok(dmar), Ok(mcfg)) = (DmarTopology::<8, 32>::parse(dmar), McfgTopology::<16>::parse(mcfg))
    else {
        observe(b"MRML:BOOT:HOST-DMA:INVENTORY-REJECTED\n");
        super::halt();
    };
    #[cfg(feature = "owner-pci-policy")]
    {
        if !check_embedded_pci_policy(&mcfg) {
            observe(b"MRML:BOOT:HOST-DMA:OWNER-POLICY-REJECTED\n");
            super::halt();
        }
        observe(b"MRML:BOOT:HOST-DMA:OWNER-POLICY-CHECKED\n");
    }
    if dmar.boot_vtd_inventory(&mcfg, arena).is_err() {
        observe(b"MRML:BOOT:HOST-DMA:INVENTORY-REJECTED\n");
        super::halt();
    }
    observe(b"MRML:BOOT:HOST-DMA:INVENTORY-CHECKED\n");
    // Retain the decoded map from this exact boot and require it to classify
    // every remapper and ECAM aperture as MMIO. Classification alone does not
    // map registers, prove quiescence, or authorize DMA protection.
    if PlatformMmioManifest::<24>::from_topology(&dmar, &mcfg, memory.regions()).is_err() {
        observe(b"MRML:BOOT:HOST-DMA:MMIO-MAP-REJECTED\n");
        super::halt();
    }
    observe(b"MRML:BOOT:HOST-DMA:MMIO-MAP-CHECKED\n");
    if check_retained_service(handoff, envelope) {
        observe(b"MRML:BOOT:SUPERVISOR:CHECKED\n");
    } else {
        observe(b"MRML:BOOT:SUPERVISOR:REJECTED\n");
    }

    // Inventory is not proof of live DMA exclusion. Do not write the arena,
    // install guest mappings, or start a VM.
    super::halt()
}

#[cfg(feature = "owner-pci-policy")]
fn check_embedded_pci_policy<const ALLOCATIONS: usize>(mcfg: &McfgTopology<ALLOCATIONS>) -> bool {
    use mrml_kernel::{
        DeviceAddress,
        arch::x86_64::{
            BootPciRequester, MAX_BOOT_PCI_POLICY_BYTES, MAX_BOOT_PCI_POLICY_REQUESTERS,
            PinnedBootPciPolicy,
        },
    };
    const POLICY: &[u8] = include_bytes!(env!("MRML_OWNER_PCI_POLICY_FILE"));
    const _: () = assert!(!POLICY.is_empty() && POLICY.len() <= MAX_BOOT_PCI_POLICY_BYTES);
    const PIN: &[u8] = env!("MRML_OWNER_PCI_POLICY_PIN_HEX").as_bytes();
    const _: () = assert!(PIN.len() == 128);

    let nibble = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    };
    let mut owner_pin = [0; 64];
    for (slot, pair) in owner_pin.iter_mut().zip(PIN.as_chunks::<2>().0) {
        let (Some(high), Some(low)) = (nibble(pair[0]), nibble(pair[1])) else {
            return false;
        };
        *slot = (high << 4) | low;
    }
    let empty = BootPciRequester {
        address: DeviceAddress::new(0, 0, 0, 0).unwrap(),
        vendor_device: 0,
        remapper: PhysAddr::new(0).unwrap(),
    };
    let mut scratch = [empty; MAX_BOOT_PCI_POLICY_REQUESTERS];
    // The trusted owner supplies the file and pin independently before the
    // exact kernel PE is authenticated as part of the coherent release.
    // A match only checks policy and firmware window geometry; no PCI reads.
    PinnedBootPciPolicy::decode_pinned(owner_pin, mcfg, POLICY, &mut scratch).is_ok()
}

fn check_retained_source_mapping(
    handoff: &BootHandoff,
    active: &ActivePageTables,
    expected_root: PhysAddr,
) -> Option<RetainedBootEnvelope> {
    let Some(envelope) = handoff.retained_envelope() else {
        observe(b"MRML:BOOT:SERVICE:MISSING\n");
        return None;
    };
    if active.verify_boot_retained_envelope(expected_root, envelope).is_err() {
        observe(b"MRML:BOOT:SERVICE:SOURCE-MAP-REJECTED\n");
        return None;
    }
    observe(b"MRML:BOOT:SERVICE:SOURCE-MAP-CHECKED\n");
    Some(envelope)
}

fn check_retained_service(handoff: &BootHandoff, envelope: RetainedBootEnvelope) -> bool {
    let Ok(length) = usize::try_from(envelope.artifact_length()) else {
        observe(b"MRML:BOOT:SERVICE:REJECTED\n");
        return false;
    };
    // SAFETY: normal entry follows complete handoff decoding and the boot
    // policy and exclusive source mapping checks. The loader retains this
    // bounded allocation for this boot and the BSP keeps the root stable.
    let bytes = unsafe {
        core::slice::from_raw_parts(envelope.artifact_physical().get() as *const u8, length)
    };
    let release = handoff.evidence().image_version();
    if mrml_kernel::BootServiceImage::check_envelope(envelope, release, bytes).is_ok() {
        observe(b"MRML:BOOT:SERVICE:CHECKED\n");
        true
    } else {
        observe(b"MRML:BOOT:SERVICE:REJECTED\n");
        false
    }
}

fn embedded_minimum_version() -> Option<u64> {
    let bytes = option_env!("MRML_KERNEL_MIN_VERSION")?.as_bytes();
    if bytes.is_empty() || bytes.len() > 20 {
        return None;
    }
    let mut value = 0u64;
    for byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add((byte - b'0') as u64)?;
    }
    (value != 0).then_some(value)
}

// Only the QEMU observation build contains debug-port writes. Neither the
// output nor the observer grants authority or changes the admission policy.
#[cfg(feature = "normal-boot-observation")]
fn observe(record: &[u8]) {
    for &byte in record {
        super::smp_trace(byte);
    }
}

#[cfg(not(feature = "normal-boot-observation"))]
const fn observe(_: &[u8]) {}
