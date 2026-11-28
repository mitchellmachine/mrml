//! Release-policy entry. This path must never dispatch a bring-up fixture.

use mrml_kernel::{
    BootHandoff, BootPolicy, PhysAddr,
    arch::x86_64::{ActivePageTables, DmarTopology, McfgTopology, check_boot_ram_write_back},
};

pub(super) fn enter(
    handoff: &BootHandoff,
    encoded: &[u8],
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
        check_retained_service(handoff);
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
    let Some((dmar, mcfg)) = handoff.dma_acpi(encoded) else {
        observe(b"MRML:BOOT:HOST-DMA:INVENTORY-MISSING\n");
        super::halt();
    };
    let (Ok(dmar), Ok(mcfg)) = (DmarTopology::<8, 32>::parse(dmar), McfgTopology::<16>::parse(mcfg))
    else {
        observe(b"MRML:BOOT:HOST-DMA:INVENTORY-REJECTED\n");
        super::halt();
    };
    if dmar.boot_vtd_inventory(&mcfg, arena).is_err() {
        observe(b"MRML:BOOT:HOST-DMA:INVENTORY-REJECTED\n");
        super::halt();
    }
    observe(b"MRML:BOOT:HOST-DMA:INVENTORY-CHECKED\n");
    if check_retained_service(handoff) {
        observe(b"MRML:BOOT:SUPERVISOR:CHECKED\n");
    } else {
        observe(b"MRML:BOOT:SUPERVISOR:REJECTED\n");
    }

    // Inventory is not proof of live DMA exclusion. Do not write the arena,
    // install guest mappings, or start a VM.
    super::halt()
}

fn check_retained_service(handoff: &BootHandoff) -> bool {
    let Some(envelope) = handoff.retained_envelope() else {
        observe(b"MRML:BOOT:SERVICE:MISSING\n");
        return false;
    };
    let Ok(length) = usize::try_from(envelope.artifact_length()) else {
        observe(b"MRML:BOOT:SERVICE:REJECTED\n");
        return false;
    };
    // SAFETY: normal entry follows complete handoff decoding and the boot
    // policy check. The loader retained the exact bounded service allocation
    // in a supervisor-only, read-only identity mapping. No guest has run.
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
