//! Private, stopped kernel and task construction for the disposable two-role profile.
use super::*;
use mrml_kernel::arch::x86_64::PRIVILEGE_STACK_ARENA_PAGES;
use mrml_kernel::{
    ArtifactKind, BootHandoff, CpuBudgetTable, Rights, VcpuReservationId, VerifiedExecutable,
    VmBackend, reserve_microvm_control_memory,
};
use mrml_kvm::{KvmLaunchLayout, PreparedKvmGuest};

const KERNEL_TABLE_PAGES: u64 = 40;
const KERNEL_BASE: u64 = 0xffff_8001_4000_0000;
type Guest = PreparedKvmGuest<16>;

pub struct RoleBoot<'a> {
    /// Authenticated boot kernel. This does not select a runtime supervisor.
    pub kernel: &'a VerifiedExecutable<'a>,
    pub handoff: &'a [u8],
    pub task_envelope: &'a [u8],
    pub cpu_slot: VcpuReservationId,
}

/// Both budget tables stay borrowed while the stopped vCPUs exist. The CPU
/// owner retains its reservations for retirement or retry after return.
pub struct PairBootBudget<'a, const C: usize> {
    pub memory: &'a mut MemoryPoolTable<1, 4>,
    pub pool: MemoryPoolId,
    pub pool_capability: Capability,
    pub cpu: &'a mut CpuBudgetTable<1, 2>,
    pub cpu_capability: Capability,
    pub capabilities: &'a mut CapabilitySpace<C>,
}

/// Bind the actual boot record, independently verified task envelope and saved
/// supervisor register state. The visitor can observe completion only. Running
/// either guest requires supervisor admission and a separate CPU runtime slice.
pub fn with_stopped_boot_pair<const C: usize, R>(
    system: &KvmSystem,
    pair: &PreparedMixedPair<'_, '_>,
    boots: [RoleBoot<'_>; 2],
    budget: PairBootBudget<'_, C>,
    visit: impl FnOnce() -> R,
) -> Result<R, CustodyError> {
    let mut charges = ImageCharges {
        table: budget.memory,
        caps: budget.capabilities,
        pool: budget.pool,
        grant: budget.pool_capability,
        objects: [None; 4],
    };
    let result = (|| {
        // INSPECT alone cannot construct a vCPU. Both reservations must already
        // exist on this ledger under the domain selected by the recovered pair.
        charges
            .caps
            .authorize(budget.cpu_capability, Rights::ALLOCATE)
            .map_err(|_| CustodyError::Backend(KvmError::InvalidMapping))?;
        let mut guests = [None, None];
        for (i, boot) in boots.iter().enumerate() {
            let (domain, task, staged, entry) = if i == 0 {
                let (spec, image) = pair.application();
                let (staged, entry) = pair.application_image();
                (spec.domain(), image, staged, entry)
            } else {
                let (spec, image) = pair.service();
                let (staged, entry) = pair.service_image();
                (spec.domain(), image, staged, entry)
            };
            let invalid = CustodyError::Backend(KvmError::InvalidMapping);
            let cpu = budget
                .cpu
                .inspect_vcpu_reservation(boot.cpu_slot, budget.cpu_capability, charges.caps)
                .map_err(|_| CustodyError::Backend(KvmError::InvalidMapping))?;
            let decoded = BootHandoff::decode_normal(boot.handoff)
                .map_err(|e| CustodyError::Backend(KvmError::Handoff(e)))?;
            if cpu.domain != domain
                || cpu.parallelism != 1
                || boot.kernel.artifact().kind() != ArtifactKind::Kernel
                || decoded.evidence().image_version() != boot.kernel.artifact().version()
                || decoded.evidence().image_measurement() != boot.kernel.artifact().digest()
                || decoded.evidence().secure_boot()
                || decoded.evidence().measured_boot()
                || decoded.evidence().rollback_protected()
                || decoded.evidence().coherent_release()
                || decoded.isolation_override().is_some()
                || decoded.installed_recovery().is_some()
                || decoded.ap_trampoline().is_some()
                || decoded.supervisor_selection().is_some()
            {
                return Err(invalid);
            }
            let (image, image_pages, stack, tables, selected_entry, artifact_len) =
                match (i, decoded.application(), decoded.service()) {
                    (0, Some(a), None) => (
                        a.image_physical(),
                        a.image_pages(),
                        a.stack_pages(),
                        a.table_pages(),
                        a.entry(),
                        a.artifact_length(),
                    ),
                    (1, None, Some(s)) => (
                        s.image_physical(),
                        s.image_pages(),
                        s.stack_pages(),
                        s.table_pages(),
                        s.entry(),
                        s.artifact_length(),
                    ),
                    _ => return Err(invalid),
                };
            if selected_entry != entry || artifact_len != boot.task_envelope.len() as u64 {
                return Err(invalid);
            }
            let pages = [
                KERNEL_TABLE_PAGES,
                PRIVILEGE_STACK_ARENA_PAGES,
                u64::from(boot.kernel.image().image_size()).div_ceil(PAGE_SIZE),
                (boot.handoff.len() as u64).div_ceil(PAGE_SIZE),
                artifact_len.div_ceil(PAGE_SIZE),
                image_pages,
                stack,
                tables,
            ]
            .into_iter()
            .try_fold(0u64, u64::checked_add)
            .ok_or(CustodyError::Backend(KvmError::MemoryOverflow))?;
            let bytes = pages
                .checked_mul(PAGE_SIZE)
                .and_then(|b| usize::try_from(b).ok())
                .ok_or(CustodyError::Backend(KvmError::MemoryOverflow))?;
            let mut ram = charges.reserve(i, bytes)?;
            let control_pages = (core::mem::size_of::<Guest>() as u64).div_ceil(PAGE_SIZE);
            let (control, handle) = reserve_microvm_control_memory(
                charges.table,
                charges.pool,
                charges.grant,
                control_pages,
                charges.caps,
            )
            .map_err(CustodyError::Budget)?;
            charges.objects[2 + i] = Some((control.object(), handle));
            ram.consume_phase(pages).map_err(CustodyError::Prepare)?;
            let layout = KvmLaunchLayout::new(
                0x10_0000,
                KERNEL_TABLE_PAGES,
                0x200_0000,
                KERNEL_BASE,
                0x800_0000,
                0xffff_8001_5000_0000,
                0x1000_0000,
                0xffff_8001_6000_0000,
                PRIVILEGE_STACK_ARENA_PAGES,
                false,
            )
            .map_err(CustodyError::Backend)?;
            let guest = system
                .prepare_task_guest::<16>(
                    boot.kernel,
                    boot.handoff,
                    layout,
                    task,
                    boot.task_envelope,
                )
                .map_err(CustodyError::Backend)?;
            let registers = guest.snapshot().map_err(CustodyError::Backend)?;
            if registers.page_table_root() != guest.page_table_root().get()
                || registers.code_selector() & 3 != 0
                || guest.staged_application().copied() != decoded.application()
                || guest.staged_service().copied() != decoded.service()
                || registers.instruction_pointer()
                    != KERNEL_BASE + u64::from(boot.kernel.image().entry_rva())
            {
                return Err(invalid);
            }
            let mut page = [0; PAGE_SIZE as usize];
            for (n, expected) in staged.chunks(page.len()).enumerate() {
                let buf = &mut page[..expected.len()];
                guest
                    .read_guest(image.get() + n as u64 * PAGE_SIZE, buf)
                    .map_err(CustodyError::Backend)?;
                if buf != expected {
                    return Err(invalid);
                }
            }
            guests[i] = Some(guest);
        }
        Ok(visit())
    })();
    charges.retire()?;
    result
}
