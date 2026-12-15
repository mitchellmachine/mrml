use core::arch::asm;

use super::{
    ADDRESS_MASK, BootEcamReadPlan, BootVtdReadPlan, Mapping, PageError, PagePermissions, PageTableEntry, PassivePciPage, UserBufferAccess,
    UserBufferError, VirtAddr,
};
use crate::{
    BootDmaReservation, Capability, CapabilitySpace, GuestMappingRevoker, MemoryBackingKind,
    MemoryMappingBackend, MemoryMappingBackendRequest, MemoryMappingRevocationBackend,
    MemoryKind, MemoryObjectId, MemoryPoolId, MemoryPoolTable, MemoryRegion, MemoryResourceError, ObjectId,
    PAGE_SIZE, PhysAddr, RetainedBootEnvelope, Rights,
};

const LEAF_ACCESSED_DIRTY: u64 = (1 << 5) | (1 << 6);
const LEAF_DEVICE_PAT_INDEX_THREE: u64 = (1 << 3) | (1 << 4);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PageTableBuildError {
    Storage,
    InterruptsEnabled,
    InvalidIntermediate,
    AlreadyMapped,
    NotMapped,
    MappingMismatch,
    PhysicalAlias,
    AliasWalkLimit,
    AddressOverflow,
    Page(PageError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccountedPageTableStoreError {
    PageTable(PageTableBuildError),
    Memory(MemoryResourceError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InactivePageTableMappingError {
    WrongTarget,
    MissingPhysicalBacking,
    UnsupportedAccess,
    InvalidMapping,
    PageTable(PageTableBuildError),
    Poisoned,
}

impl From<PageTableBuildError> for AccountedPageTableStoreError {
    fn from(value: PageTableBuildError) -> Self {
        Self::PageTable(value)
    }
}

impl From<MemoryResourceError> for AccountedPageTableStoreError {
    fn from(value: MemoryResourceError) -> Self {
        Self::Memory(value)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ActiveLeaf {
    physical: PhysAddr,
    writable: bool,
    executable: bool,
    user: bool,
    device_pat_index_three: bool,
}

impl ActiveLeaf {
    pub const fn physical(self) -> PhysAddr {
        self.physical
    }
    pub const fn writable(self) -> bool {
        self.writable
    }
    pub const fn executable(self) -> bool {
        self.executable
    }
    pub const fn user(self) -> bool {
        self.user
    }
    /// Whether this 4 KiB leaf selects PAT index 3 through PWT=PCD=1.
    /// This is an encoding fact, not proof that the active PAT maps index 3
    /// to UC or that no cacheable aliases exist.
    pub const fn device_pat_index_three(self) -> bool {
        self.device_pat_index_three
    }
}

fn decode_leaf_entry(bits: u64) -> Result<Option<ActiveLeaf>, PageTableBuildError> {
    if bits & 1 == 0 {
        return Ok(None);
    }
    let allowed =
        ADDRESS_MASK | (1 << 63) | LEAF_ACCESSED_DIRTY | 0b111 | LEAF_DEVICE_PAT_INDEX_THREE;
    if bits & !allowed != 0 {
        return Err(PageTableBuildError::MappingMismatch);
    }
    let device_pat_bits = bits & LEAF_DEVICE_PAT_INDEX_THREE;
    if device_pat_bits != 0 && device_pat_bits != LEAF_DEVICE_PAT_INDEX_THREE {
        return Err(PageTableBuildError::MappingMismatch);
    }
    let physical =
        PhysAddr::new(bits & ADDRESS_MASK).map_err(|_| PageTableBuildError::MappingMismatch)?;
    Ok(Some(ActiveLeaf {
        physical,
        writable: bits & (1 << 1) != 0,
        executable: bits & (1 << 63) == 0,
        user: bits & (1 << 2) != 0,
        device_pat_index_three: device_pat_bits == LEAF_DEVICE_PAT_INDEX_THREE,
    }))
}

fn active_leaf_from_store<S: PageTableStore>(
    store: &S,
    root: PhysAddr,
    address: VirtAddr,
) -> Result<Option<ActiveLeaf>, PageTableBuildError> {
    let mut table = root;
    let mut effective_writable = true;
    let mut effective_executable = true;
    let mut effective_user = true;
    for index in [
        address.pml4_index(),
        address.pdpt_index(),
        address.directory_index(),
    ] {
        let entry = store.read(table, index)?;
        if entry & 1 == 0 {
            return Ok(None);
        }
        if entry & (1 << 7) != 0 || entry & !((1 << 63) | 0xfff | ADDRESS_MASK) != 0 {
            return Err(PageTableBuildError::InvalidIntermediate);
        }
        effective_writable &= entry & (1 << 1) != 0;
        effective_user &= entry & (1 << 2) != 0;
        effective_executable &= entry & (1 << 63) == 0;
        table = PhysAddr::new(entry & ADDRESS_MASK)
            .map_err(|_| PageTableBuildError::InvalidIntermediate)?;
    }
    let bits = store.read(table, address.table_index())?;
    let Some(mut leaf) = decode_leaf_entry(bits)? else {
        return Ok(None);
    };
    leaf.writable &= effective_writable;
    leaf.user &= effective_user;
    leaf.executable &= effective_executable;
    Ok(Some(leaf))
}

fn validate_user_buffer_leaf(
    leaf: ActiveLeaf,
    access: UserBufferAccess,
) -> Result<(), UserBufferError> {
    if !leaf.user()
        || leaf.device_pat_index_three()
        || (access == UserBufferAccess::Write && !leaf.writable())
    {
        return Err(UserBufferError::AccessDenied);
    }
    Ok(())
}

/// Minimal storage contract for physical 4 KiB page-table frames. A platform
/// implementation must return a new zeroed frame on every allocation and make
/// reads/writes address the direct physical table contents.
pub trait PageTableStore {
    fn allocate_zeroed(&mut self) -> Result<PhysAddr, PageTableBuildError>;
    fn read(&self, table: PhysAddr, index: usize) -> Result<u64, PageTableBuildError>;
    fn write(
        &mut self,
        table: PhysAddr,
        index: usize,
        value: u64,
    ) -> Result<(), PageTableBuildError>;
}

/// Monotonic page-table storage backed by a caller-owned, identity-mapped
/// physical arena. This is used after firmware allocation is unavailable.
pub struct PreallocatedPageTableStore {
    base: PhysAddr,
    capacity: usize,
    allocated: usize,
}

impl PreallocatedPageTableStore {
    /// Opens a zeroable arena for exclusive page-table construction.
    ///
    /// # Safety
    ///
    /// Every page in `[base, base + pages * PAGE_SIZE)` must be identity
    /// mapped, supervisor-writable, exclusively owned by the caller, and not
    /// observable by another CPU for the lifetime of this store.
    pub unsafe fn new(base: PhysAddr, pages: u64) -> Result<Self, PageTableBuildError> {
        let capacity = usize::try_from(pages).map_err(|_| PageTableBuildError::Storage)?;
        if capacity == 0
            || capacity > 256
            || !base.get().is_multiple_of(PAGE_SIZE)
            || pages
                .checked_mul(PAGE_SIZE)
                .and_then(|bytes| base.get().checked_add(bytes))
                .is_none_or(|end| end >> 52 != 0)
        {
            return Err(PageTableBuildError::Storage);
        }
        Ok(Self {
            base,
            capacity,
            allocated: 0,
        })
    }

    pub const fn allocated_pages(&self) -> usize {
        self.allocated
    }

    fn issued_table(&self, table: PhysAddr) -> Result<usize, PageTableBuildError> {
        let offset = table
            .get()
            .checked_sub(self.base.get())
            .ok_or(PageTableBuildError::Storage)?;
        if !offset.is_multiple_of(PAGE_SIZE) {
            return Err(PageTableBuildError::Storage);
        }
        let page = usize::try_from(offset / PAGE_SIZE).map_err(|_| PageTableBuildError::Storage)?;
        if page >= self.allocated {
            return Err(PageTableBuildError::Storage);
        }
        Ok(page)
    }
}

impl PageTableStore for PreallocatedPageTableStore {
    fn allocate_zeroed(&mut self) -> Result<PhysAddr, PageTableBuildError> {
        if self.allocated == self.capacity {
            return Err(PageTableBuildError::Storage);
        }
        let address = self
            .base
            .get()
            .checked_add((self.allocated as u64) * PAGE_SIZE)
            .ok_or(PageTableBuildError::Storage)?;
        let frame = PhysAddr::new(address).map_err(|_| PageTableBuildError::Storage)?;
        for index in 0..512 {
            unsafe { (address as *mut u64).add(index).write_volatile(0) };
        }
        self.allocated += 1;
        Ok(frame)
    }

    fn read(&self, table: PhysAddr, index: usize) -> Result<u64, PageTableBuildError> {
        if index >= 512 {
            return Err(PageTableBuildError::Storage);
        }
        self.issued_table(table)?;
        Ok(unsafe { (table.get() as *const u64).add(index).read_volatile() })
    }

    fn write(
        &mut self,
        table: PhysAddr,
        index: usize,
        value: u64,
    ) -> Result<(), PageTableBuildError> {
        if index >= 512 {
            return Err(PageTableBuildError::Storage);
        }
        self.issued_table(table)?;
        unsafe { (table.get() as *mut u64).add(index).write_volatile(value) };
        Ok(())
    }
}

/// A preallocated page-table arena whose complete physical capacity is charged
/// to one exact memory pool before the store becomes available.
///
/// The commitment accounts capacity, not content authority or physical-frame
/// identity. The caller retains the unsafe ownership obligations of
/// `PreallocatedPageTableStore`.
pub struct AccountedPreallocatedPageTableStore {
    store: PreallocatedPageTableStore,
    charge: MemoryObjectId,
    charge_capability: Capability,
    committed_pages: u64,
}

impl AccountedPreallocatedPageTableStore {
    /// Validates the complete physical arena, then commits its exact page count
    /// before publishing a usable store.
    ///
    /// # Safety
    ///
    /// The physical arena must satisfy `PreallocatedPageTableStore::new` for
    /// the complete lifetime of this wrapper. The selected pool must be the
    /// policy-designated owner of that arena commitment.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn new<const POOLS: usize, const OBJECTS: usize, const AUTHORITIES: usize>(
        base: PhysAddr,
        pages: u64,
        pool: MemoryPoolId,
        pool_capability: Capability,
        memory: &mut MemoryPoolTable<POOLS, OBJECTS>,
        authorities: &mut CapabilitySpace<AUTHORITIES>,
    ) -> Result<Self, AccountedPageTableStoreError> {
        let store = unsafe { PreallocatedPageTableStore::new(base, pages) }?;
        let (charge, charge_capability) = memory.allocate_object(
            pool,
            pool_capability,
            pages,
            MemoryBackingKind::Anonymous,
            Rights::CONTROL,
            authorities,
        )?;
        Ok(Self {
            store,
            charge,
            charge_capability,
            committed_pages: pages,
        })
    }

    pub const fn charge(&self) -> MemoryObjectId {
        self.charge
    }

    pub const fn committed_pages(&self) -> u64 {
        self.committed_pages
    }

    pub const fn allocated_pages(&self) -> usize {
        self.store.allocated_pages()
    }

    /// Returns the quantitative commitment after the physical arena is no
    /// longer reachable from any active or resumable address space.
    ///
    /// On failure the complete store and charge are returned unchanged.
    /// Releasing accounting is not evidence that page-table contents were
    /// erased.
    ///
    /// # Safety
    ///
    /// No CPU, task, VM, recovery image, or cached root may reference a table
    /// in this arena, and required TLB invalidation must already be complete.
    #[allow(clippy::result_large_err)]
    pub unsafe fn release<const POOLS: usize, const OBJECTS: usize, const AUTHORITIES: usize>(
        self,
        memory: &mut MemoryPoolTable<POOLS, OBJECTS>,
        authorities: &mut CapabilitySpace<AUTHORITIES>,
    ) -> Result<u64, (Self, MemoryResourceError)> {
        match memory.release_object(self.charge, self.charge_capability, authorities) {
            Ok(pages) => Ok(pages),
            Err(error) => Err((self, error)),
        }
    }
}

impl PageTableStore for AccountedPreallocatedPageTableStore {
    fn allocate_zeroed(&mut self) -> Result<PhysAddr, PageTableBuildError> {
        self.store.allocate_zeroed()
    }

    fn read(&self, table: PhysAddr, index: usize) -> Result<u64, PageTableBuildError> {
        self.store.read(table, index)
    }

    fn write(
        &mut self,
        table: PhysAddr,
        index: usize,
        value: u64,
    ) -> Result<(), PageTableBuildError> {
        self.store.write(table, index, value)
    }
}

pub struct PageTableBuilder<S> {
    store: S,
    root: PhysAddr,
}

/// Refusal to start a fresh hierarchy returns its original store. This does
/// not validate physical ownership; the store's issuer remains responsible
/// for that prerequisite.
pub struct RetainedFreshTableStore<S> {
    store: S,
    error: PageTableBuildError,
}

impl<S> RetainedFreshTableStore<S> {
    pub const fn error(&self) -> PageTableBuildError {
        self.error
    }

    pub fn into_store(self) -> S {
        self.store
    }
}

/// A fully built, still inactive mapping set. A partially built store is
/// returned on refusal instead of exposing this candidate's root.
pub struct CompleteInactiveTableSet<S> {
    builder: PageTableBuilder<S>,
}

impl<S: PageTableStore> CompleteInactiveTableSet<S> {
    /// This numeric root is only a completed inactive candidate.
    pub const fn root(&self) -> PhysAddr {
        self.builder.root()
    }

    pub fn into_store(self) -> S {
        self.builder.into_store()
    }
}

impl<S: PageTableStore> PageTableBuilder<S> {
    /// Build an entire bounded inactive set before exposing its candidate
    /// root. Refusal returns the owned store, including partial writes.
    pub fn prepare_inactive_set(
        store: S,
        mappings: &[Mapping],
    ) -> Result<CompleteInactiveTableSet<S>, RetainedFreshTableStore<S>> {
        if mappings.is_empty() || mappings.len() > 8 {
            return Err(RetainedFreshTableStore {
                store,
                error: PageTableBuildError::Storage,
            });
        }
        let mut builder = PageTableBuilder::new_retaining(store)?;
        for &mapping in mappings {
            if let Err(error) = builder.map(mapping) {
                return Err(RetainedFreshTableStore {
                    store: builder.into_store(),
                    error,
                });
            }
        }
        Ok(CompleteInactiveTableSet { builder })
    }
}

/// An unlinked boot MMIO subtree built in the caller's page-table store. This
/// descriptor neither publishes the branch nor confers register authority.
#[derive(Debug, Eq, PartialEq)]
pub struct DetachedBootMmioBranch {
    parent: PhysAddr,
    slot: usize,
    pdpt: PhysAddr,
}

pub type DetachedBootEcamBranch = DetachedBootMmioBranch;

impl DetachedBootMmioBranch {
    pub const fn parent(&self) -> PhysAddr {
        self.parent
    }

    pub const fn slot(&self) -> usize {
        self.slot
    }

    pub const fn pdpt(&self) -> PhysAddr {
        self.pdpt
    }
}

impl<S: PageTableStore> PageTableBuilder<S> {
    pub fn new(mut store: S) -> Result<Self, PageTableBuildError> {
        let root = store.allocate_zeroed()?;
        Ok(Self { store, root })
    }

    /// Start a fresh root using the supplied store. Actual disjoint backing
    /// is the issuer's responsibility. On failure, return the supplied store
    /// in the state left by its allocator; this does not open an active root.
    pub fn new_retaining(mut store: S) -> Result<Self, RetainedFreshTableStore<S>> {
        match store.allocate_zeroed() {
            Ok(root) => Ok(Self { store, root }),
            Err(error) => Err(RetainedFreshTableStore { store, error }),
        }
    }

    /// Creates a fresh lower half while sharing only the current kernel's
    /// supervisor upper-half hierarchy.
    ///
    /// # Safety
    ///
    /// The current CR3 and every referenced upper-half table must remain live
    /// and immutable while the returned address space can run. The caller must
    /// exclude concurrent mutation during this snapshot.
    pub unsafe fn new_with_current_supervisor_half(store: S) -> Result<Self, PageTableBuildError> {
        let source: u64;
        unsafe { asm!("mov {}, cr3", out(reg) source, options(nomem, nostack, preserves_flags)) };
        let source = PhysAddr::new(source & ADDRESS_MASK)
            .map_err(|_| PageTableBuildError::InvalidIntermediate)?;
        Self::new_with_supervisor_half_from(store, &IdentityMappedPageTables, source)
    }

    /// Creates a private copy of every live supervisor mapping, including
    /// lower-half identity mappings used during early boot.
    ///
    /// # Safety
    ///
    /// Every table reachable from the current CR3 must be identity mapped and
    /// stable for the bounded clone. Current mappings must not be user-visible
    /// or use huge-page entries.
    pub unsafe fn clone_current_supervisor_mappings(
        mut store: S,
    ) -> Result<Self, PageTableBuildError> {
        let source: u64;
        unsafe { asm!("mov {}, cr3", out(reg) source, options(nomem, nostack, preserves_flags)) };
        let source = PhysAddr::new(source & ADDRESS_MASK)
            .map_err(|_| PageTableBuildError::InvalidIntermediate)?;
        let root = clone_supervisor_table(&mut store, &IdentityMappedPageTables, source, 4)?;
        Ok(Self { store, root })
    }

    fn new_with_supervisor_half_from<R: PageTableStore>(
        mut store: S,
        source_store: &R,
        source: PhysAddr,
    ) -> Result<Self, PageTableBuildError> {
        let root = store.allocate_zeroed()?;
        for index in 256..512 {
            let entry = source_store.read(source, index)?;
            if entry & 1 == 0 {
                if entry != 0 {
                    return Err(PageTableBuildError::InvalidIntermediate);
                }
                continue;
            }
            if entry & (1 << 2) != 0
                || entry & (1 << 7) != 0
                || entry & !((1 << 63) | 0xfff | ADDRESS_MASK) != 0
                || entry & ADDRESS_MASK == 0
            {
                return Err(PageTableBuildError::InvalidIntermediate);
            }
            store.write(root, index, entry)?;
        }
        Ok(Self { store, root })
    }
    pub const fn root(&self) -> PhysAddr {
        self.root
    }
    pub const fn store(&self) -> &S {
        &self.store
    }
    pub const fn from_existing_root(store: S, root: PhysAddr) -> Self {
        Self { store, root }
    }
    pub fn into_store(self) -> S {
        self.store
    }

    pub fn map(&mut self, mapping: Mapping) -> Result<(), PageTableBuildError> {
        for page in 0..mapping.pages() {
            let offset = page
                .checked_mul(PAGE_SIZE)
                .ok_or(PageTableBuildError::AddressOverflow)?;
            let virtual_address = mapping
                .virtual_start()
                .get()
                .checked_add(offset)
                .ok_or(PageTableBuildError::AddressOverflow)?;
            let physical_address = mapping
                .physical_start()
                .get()
                .checked_add(offset)
                .ok_or(PageTableBuildError::AddressOverflow)?;
            self.map_page(
                VirtAddr::new(virtual_address).map_err(PageTableBuildError::Page)?,
                PhysAddr::new(physical_address)
                    .map_err(|_| PageTableBuildError::AddressOverflow)?,
                mapping.permissions(),
            )?;
        }
        Ok(())
    }

    /// Build one unlinked branch in an exclusively owned inactive hierarchy.
    /// Allocation must supply fresh, independently approved RAM outside
    /// all device windows. On failure the root is unchanged; the caller
    /// discards the unlinked allocations. This never touches ECAM itself.
    pub fn prepare_boot_ecam_branch<const WINDOWS: usize>(
        &mut self,
        plan: &BootEcamReadPlan<WINDOWS>,
    ) -> Result<DetachedBootEcamBranch, PageTableBuildError> {
        let branch = self.prepare_detached_mmio_mappings(plan.slot(), || plan.mappings())?;
        self.check_boot_ecam_branch(plan, &branch)?;
        Ok(branch)
    }

    /// Verify the complete unlinked subtree in this store against the exact
    /// plan, including empty entries outside the requested virtual range.
    /// This does not publish the branch or establish lifetime, ownership, or
    /// live CPU/DMA isolation.
    pub fn check_boot_ecam_branch<const WINDOWS: usize>(
        &self,
        plan: &BootEcamReadPlan<WINDOWS>,
        branch: &DetachedBootEcamBranch,
    ) -> Result<(), PageTableBuildError> {
        self.check_detached_mmio_mappings(plan.slot(), plan.mappings(), branch)
    }

    /// Build and verify an unlinked VT-d fixed-register subtree for the
    /// expected inactive root. Uses the same exact RO/NX leaf verifier as
    /// ECAM. The caller supplies fresh approved page-table RAM; this does
    /// not publish a mapping, read a register, or prove DMA isolation.
    pub fn prepare_boot_vtd_branch<const UNITS: usize>(
        &mut self,
        plan: &BootVtdReadPlan<UNITS>,
        expected_root: PhysAddr,
    ) -> Result<DetachedBootMmioBranch, PageTableBuildError> {
        if self.root != expected_root {
            return Err(PageTableBuildError::MappingMismatch);
        }
        let mappings = || plan.mappings().map(|(_, mapping)| mapping);
        let slot = mappings()
            .next()
            .ok_or(PageTableBuildError::MappingMismatch)?
            .virtual_start()
            .pml4_index();
        let branch = self.prepare_detached_mmio_mappings(slot, mappings)?;
        self.check_detached_mmio_mappings(slot, mappings(), &branch)?;
        Ok(branch)
    }

    /// Install only an exact passive Q35 diagnostic window in an exclusively
    /// owned, inactive loader hierarchy. The signed fixture caller still
    /// checks the model, final memory map and external release. This is not a
    /// publication API for normal boot or for an active root.
    pub fn install_q35_passive_fixture(
        &mut self,
        mappings: [Option<Mapping>; 4],
    ) -> Result<(), PageTableBuildError> {
        let slot = q35_passive_fixture_slot(mappings)?;
        let iter = || mappings.into_iter().flatten();
        let branch = self.prepare_detached_mmio_mappings(slot, iter)?;
        self.check_detached_mmio_mappings(slot, iter(), &branch)?;
        let entry = PageTableEntry::table(branch.pdpt, false).map_err(PageTableBuildError::Page)?;
        // Publish once, after checking every entry and the still-vacant root
        // slot. A store error requires discarding the entire inactive root.
        self.store.write(branch.parent, slot, entry.bits())
    }

    fn check_detached_mmio_mappings(
        &self,
        slot: usize,
        mappings: impl Iterator<Item = Mapping> + Clone,
        branch: &DetachedBootEcamBranch,
    ) -> Result<(), PageTableBuildError> {
        verify_vacant_boot_window_from_store(
            &self.store, self.root, self.root, slot, mappings.clone(),
        )?;
        self.check_boot_mmio_subtree(slot, mappings, branch, 0)
    }

    fn check_boot_mmio_subtree(
        &self,
        slot: usize,
        mappings: impl Iterator<Item = Mapping> + Clone,
        branch: &DetachedBootMmioBranch,
        accessed: u64,
    ) -> Result<(), PageTableBuildError> {
        use PageTableBuildError::MappingMismatch;
        if branch.parent != self.root || branch.slot != slot {
            return Err(MappingMismatch);
        }
        const SLOT_BYTES: u64 = 1 << 39;
        let relative = |mapping: Mapping| mapping.virtual_start().get() & (SLOT_BYTES - 1);
        let start = relative(mappings.clone().next().ok_or(MappingMismatch)?);
        let mut end = start;
        for mapping in mappings.clone() {
            if mapping.virtual_start().pml4_index() != slot
                || mapping.permissions() != PagePermissions::KERNEL_MMIO_READ
                || relative(mapping) != end
            {
                return Err(MappingMismatch);
            }
            end = end.checked_add(mapping.pages() * PAGE_SIZE)
                .filter(|&end| end <= SLOT_BYTES && end - start <= (256 << 20))
                .ok_or(MappingMismatch)?;
        }
        let expected_leaf = |offset| {
            let physical = mappings.clone().find_map(|mapping| {
                let delta = u64::checked_sub(offset, relative(mapping))?;
                (delta < mapping.pages() * PAGE_SIZE)
                    .then(|| mapping.physical_start().get() + delta)
            }).ok_or(MappingMismatch)?;
            let frame = PhysAddr::new(physical).map_err(|_| MappingMismatch)?;
            PageTableEntry::leaf(frame, PagePermissions::KERNEL_MMIO_READ)
                .map(|entry| entry.bits())
                .map_err(PageTableBuildError::Page)
        };
        let table_outside_mmio = |frame: PhysAddr| {
            frame != self.root && !mappings.clone().any(|mapping| {
                frame.get().checked_sub(mapping.physical_start().get())
                    .is_some_and(|offset| offset < mapping.pages() * PAGE_SIZE)
            })
        };
        check_detached_mmio_table(
            &self.store, branch.pdpt, 3, 0, &(start..end), &expected_leaf, &table_outside_mmio,
            accessed,
        )
    }

    fn retire_q35_passive(
        &mut self,
        mappings: [Option<Mapping>; 4],
        mut invalidate: impl FnMut(Mapping) -> Result<(), PageTableBuildError>,
    ) -> Result<(), PageTableBuildError> {
        use PageTableBuildError::MappingMismatch;
        const ACCESSED: u64 = 1 << 5;
        let slot = q35_passive_fixture_slot(mappings)?;
        let iter = || mappings.into_iter().flatten();
        let entry = self.store.read(self.root, slot)?;
        let pdpt = PhysAddr::new(entry & ADDRESS_MASK).map_err(|_| MappingMismatch)?;
        if pdpt.get() == 0 || entry & !ACCESSED != PageTableEntry::table(pdpt, false)
            .map_err(PageTableBuildError::Page)?.bits()
        {
            return Err(MappingMismatch);
        }
        let branch = DetachedBootMmioBranch { parent: self.root, slot, pdpt };
        self.check_boot_mmio_subtree(slot, iter(), &branch, ACCESSED)?;
        for mapping in iter() {
            verify_read_only_mmio_from_store(&self.store, self.root, mapping)?;
        }
        self.store.write(self.root, slot, 0)?;
        for mapping in iter() {
            invalidate(mapping)?;
        }
        verify_vacant_boot_window_from_store(&self.store, self.root, self.root, slot, iter())
    }

    fn prepare_detached_mmio_mappings<I: Iterator<Item = Mapping>>(
        &mut self,
        slot: usize,
        mappings: impl Fn() -> I,
    ) -> Result<DetachedBootEcamBranch, PageTableBuildError> {
        verify_vacant_boot_window_from_store(
            &self.store, self.root, self.root, slot, mappings(),
        )?;
        let pdpt = self.store.allocate_zeroed()?;
        for mapping in mappings() {
            for page in 0..mapping.pages() {
                let (address, physical) = mapping_page(mapping, page)?;
                let directory = self.descend(pdpt, address.pdpt_index(), false)?;
                let table = self.descend(directory, address.directory_index(), false)?;
                let index = address.table_index();
                if self.store.read(table, index)? != 0 {
                    return Err(PageTableBuildError::AlreadyMapped);
                }
                let leaf = PageTableEntry::leaf(physical, PagePermissions::KERNEL_MMIO_READ)
                    .map_err(PageTableBuildError::Page)?;
                self.store.write(table, index, leaf.bits())?;
            }
        }
        Ok(DetachedBootMmioBranch { parent: self.root, slot, pdpt })
    }

    /// Installs the boot DMA reservation into an exclusively owned inactive
    /// hierarchy. No alias scan, activation or device authorization occurs.
    /// On a recoverable failure, newly installed leaves are removed; empty
    /// intermediate tables can remain allocated. A rollback failure requires
    /// discarding the hierarchy without activating it.
    pub fn install_boot_dma(
        &mut self,
        reservation: BootDmaReservation,
        virtual_start: VirtAddr,
    ) -> Result<InstalledBootDma, BootDmaInstallError> {
        let mapping = Mapping::new(
            virtual_start,
            reservation.physical_base(),
            u64::from(reservation.pages()),
            PagePermissions::KERNEL_READ_WRITE,
        )
        .map_err(|_| BootDmaInstallError::PageTable(PageTableBuildError::MappingMismatch))?;
        self.verify_available(mapping)
            .map_err(BootDmaInstallError::PageTable)?;
        let mut attempted = 0;
        let install = (|| {
            for page in 0..mapping.pages() {
                let (virt, phys) = mapping_page(mapping, page)?;
                attempted = page + 1;
                self.map_page(virt, phys, mapping.permissions())?;
            }
            verify_active_mapping_from_store(&self.store, self.root, self.root, mapping)
        })();
        if let Err(error) = install {
            return match self.rollback_new_mapping(mapping, attempted) {
                Ok(()) => Err(BootDmaInstallError::PageTable(error)),
                Err(_) => Err(BootDmaInstallError::RollbackUncertain),
            };
        }
        Ok(InstalledBootDma {
            reservation,
            root: self.root,
            mapping,
        })
    }

    pub fn map_page(
        &mut self,
        virtual_address: VirtAddr,
        physical_address: PhysAddr,
        permissions: PagePermissions,
    ) -> Result<(), PageTableBuildError> {
        let user = permissions.user();
        let pdpt = self.descend(self.root, virtual_address.pml4_index(), user)?;
        let directory = self.descend(pdpt, virtual_address.pdpt_index(), user)?;
        let table = self.descend(directory, virtual_address.directory_index(), user)?;
        let index = virtual_address.table_index();
        if self.store.read(table, index)? & 1 != 0 {
            return Err(PageTableBuildError::AlreadyMapped);
        }
        let leaf = PageTableEntry::leaf(physical_address, permissions)
            .map_err(PageTableBuildError::Page)?;
        self.store.write(table, index, leaf.bits())
    }

    /// Install a private window with existing page-table paths. The caller
    /// owns this inactive root and discards it on any error; this routine
    /// never allocates a page-table frame or touches a backing frame.
    pub(crate) fn install_boot_private_mappings(
        &mut self,
        mappings: [Mapping; 4],
    ) -> Result<(), PageTableBuildError> {
        for mapping in mappings {
            if mapping.permissions() != PagePermissions::KERNEL_READ_WRITE {
                return Err(PageTableBuildError::MappingMismatch);
            }
            verify_physical_coverage_from_store(
                &self.store,
                self.root,
                mapping.physical_start(),
                mapping.pages(),
                None,
            )?;
            for page in 0..mapping.pages() {
                let (address, _) = mapping_page(mapping, page)?;
                let (table, index) = self.leaf_location(address)?;
                if self.store.read(table, index)? != 0 {
                    return Err(PageTableBuildError::AlreadyMapped);
                }
            }
        }
        for mapping in mappings {
            for page in 0..mapping.pages() {
                let (address, physical) = mapping_page(mapping, page)?;
                let (table, index) = self.leaf_location(address)?;
                if self.store.read(table, index)? != 0 {
                    return Err(PageTableBuildError::AlreadyMapped);
                }
                let entry = PageTableEntry::leaf(physical, mapping.permissions())
                    .map_err(PageTableBuildError::Page)?;
                self.store.write(table, index, entry.bits())?;
            }
        }
        verify_boot_private_mappings_from_store(&self.store, self.root, self.root, mappings)
    }

    /// Create only the empty leaf-table paths for a boot window inside one
    /// unused high-half PML4 slot. The store must be separate from all guest
    /// backing and exclusively owned by this inactive builder. An allocation
    /// failure leaves the slot untouched; the caller discards the builder.
    pub(crate) fn prepare_fresh_boot_private_paths(
        &mut self,
        mappings: [Mapping; 4],
    ) -> Result<(), PageTableBuildError> {
        let slot = mappings[0].virtual_start().pml4_index();
        if slot < 256 {
            return Err(PageTableBuildError::MappingMismatch);
        }
        for mapping in mappings {
            let (last, _) = mapping_page(mapping, mapping.pages() - 1)?;
            if mapping.permissions() != PagePermissions::KERNEL_READ_WRITE
                || mapping.virtual_start().pml4_index() != slot
                || last.pml4_index() != slot
            {
                return Err(PageTableBuildError::MappingMismatch);
            }
        }
        if self.store.read(self.root, slot)? != 0 {
            return Err(PageTableBuildError::AlreadyMapped);
        }
        let pdpt = self.store.allocate_zeroed()?;
        let root_entry = PageTableEntry::table(pdpt, false).map_err(PageTableBuildError::Page)?;
        // One path per 2 MiB of virtual space, not one walk per backing page.
        const LEAF_SPAN: u64 = PAGE_SIZE * 512;
        for mapping in mappings {
            let mut address = mapping.virtual_start();
            let (last, _) = mapping_page(mapping, mapping.pages() - 1)?;
            loop {
                let directory = self.descend(pdpt, address.pdpt_index(), false)?;
                self.descend(directory, address.directory_index(), false)?;
                let block = address.get() / LEAF_SPAN;
                if block == last.get() / LEAF_SPAN {
                    break;
                }
                address = VirtAddr::new((block + 1) * LEAF_SPAN)
                    .map_err(PageTableBuildError::Page)?;
            }
        }
        self.store.write(self.root, slot, root_entry.bits())
    }

    /// Replaces leaf permissions only when every page still matches the exact
    /// expected physical frame and old permissions. Logical validation is
    /// completed for the full range before the first write.
    pub fn protect(
        &mut self,
        expected: Mapping,
        final_permissions: PagePermissions,
    ) -> Result<(), PageTableBuildError> {
        if expected.permissions().user() != final_permissions.user()
            || expected.permissions().device_memory() != final_permissions.device_memory()
        {
            return Err(PageTableBuildError::MappingMismatch);
        }
        for page in 0..expected.pages() {
            let (virtual_address, physical_address) = mapping_page(expected, page)?;
            let (table, index) = self.leaf_location(virtual_address)?;
            let current = self.store.read(table, index)?;
            if current & 1 == 0 {
                return Err(PageTableBuildError::NotMapped);
            }
            let wanted = PageTableEntry::leaf(physical_address, expected.permissions())
                .map_err(PageTableBuildError::Page)?
                .bits();
            if current & !LEAF_ACCESSED_DIRTY != wanted {
                return Err(PageTableBuildError::MappingMismatch);
            }
            PageTableEntry::leaf(physical_address, final_permissions)
                .map_err(PageTableBuildError::Page)?;
        }
        for page in 0..expected.pages() {
            let (virtual_address, physical_address) = mapping_page(expected, page)?;
            let (table, index) = self.leaf_location(virtual_address)?;
            let final_entry = PageTableEntry::leaf(physical_address, final_permissions)
                .map_err(PageTableBuildError::Page)?;
            let accessed_dirty = self.store.read(table, index)? & LEAF_ACCESSED_DIRTY;
            self.store
                .write(table, index, final_entry.bits() | accessed_dirty)?;
        }
        Ok(())
    }

    pub fn unmap_exact(&mut self, expected: Mapping) -> Result<(), PageTableBuildError> {
        for page in 0..expected.pages() {
            let (virtual_address, physical_address) = mapping_page(expected, page)?;
            let (table, index) = self.leaf_location(virtual_address)?;
            let current = self.store.read(table, index)?;
            if current & 1 == 0 {
                return Err(PageTableBuildError::NotMapped);
            }
            let wanted = PageTableEntry::leaf(physical_address, expected.permissions())
                .map_err(PageTableBuildError::Page)?
                .bits();
            if current & !LEAF_ACCESSED_DIRTY != wanted {
                return Err(PageTableBuildError::MappingMismatch);
            }
        }
        for page in 0..expected.pages() {
            let (virtual_address, _) = mapping_page(expected, page)?;
            let (table, index) = self.leaf_location(virtual_address)?;
            self.store.write(table, index, 0)?;
        }
        Ok(())
    }

    /// Verifies that every leaf in an exact expected range is absent without
    /// changing page-table state.
    pub fn verify_unmapped(&self, expected: Mapping) -> Result<(), PageTableBuildError> {
        for page in 0..expected.pages() {
            let (virtual_address, _) = mapping_page(expected, page)?;
            let (table, index) = self.leaf_location(virtual_address)?;
            if self.store.read(table, index)? & 1 != 0 {
                return Err(PageTableBuildError::AlreadyMapped);
            }
        }
        Ok(())
    }

    fn verify_available(&self, expected: Mapping) -> Result<(), PageTableBuildError> {
        for page in 0..expected.pages() {
            let (virtual_address, _) = mapping_page(expected, page)?;
            match self.leaf_location(virtual_address) {
                Ok((table, index)) => {
                    if self.store.read(table, index)? & 1 != 0 {
                        return Err(PageTableBuildError::AlreadyMapped);
                    }
                }
                Err(PageTableBuildError::NotMapped) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn rollback_new_mapping(
        &mut self,
        expected: Mapping,
        attempted_pages: u64,
    ) -> Result<(), PageTableBuildError> {
        let mut page = 0;
        while page < attempted_pages {
            let (virtual_address, physical_address) = mapping_page(expected, page)?;
            match self.leaf_location(virtual_address) {
                Ok((table, index)) => {
                    let current = self.store.read(table, index)?;
                    if current & 1 != 0 {
                        let wanted = PageTableEntry::leaf(physical_address, expected.permissions())
                            .map_err(PageTableBuildError::Page)?
                            .bits();
                        if current & !LEAF_ACCESSED_DIRTY != wanted {
                            return Err(PageTableBuildError::MappingMismatch);
                        }
                        self.store.write(table, index, 0)?;
                    }
                }
                Err(PageTableBuildError::NotMapped) => {}
                Err(error) => return Err(error),
            }
            page += 1;
        }
        Ok(())
    }

    fn restore_removed_mapping(
        &mut self,
        expected: Mapping,
        attempted_pages: u64,
    ) -> Result<(), PageTableBuildError> {
        let mut page = 0;
        while page < attempted_pages {
            let (virtual_address, physical_address) = mapping_page(expected, page)?;
            let (table, index) = self.leaf_location(virtual_address)?;
            let current = self.store.read(table, index)?;
            let wanted = PageTableEntry::leaf(physical_address, expected.permissions())
                .map_err(PageTableBuildError::Page)?
                .bits();
            if current & 1 == 0 {
                self.store.write(table, index, wanted)?;
            } else if current & !LEAF_ACCESSED_DIRTY != wanted {
                return Err(PageTableBuildError::MappingMismatch);
            }
            page += 1;
        }
        Ok(())
    }

    /// Verifies every leaf still matches the exact expected frame and
    /// permissions without changing page-table state.
    pub fn verify_mapped(&self, expected: Mapping) -> Result<(), PageTableBuildError> {
        for page in 0..expected.pages() {
            let (virtual_address, physical_address) = mapping_page(expected, page)?;
            let (table, index) = self.leaf_location(virtual_address)?;
            let current = self.store.read(table, index)?;
            if current & 1 == 0 {
                return Err(PageTableBuildError::NotMapped);
            }
            let wanted = PageTableEntry::leaf(physical_address, expected.permissions())
                .map_err(PageTableBuildError::Page)?
                .bits();
            if current & !LEAF_ACCESSED_DIRTY != wanted {
                return Err(PageTableBuildError::MappingMismatch);
            }
        }
        Ok(())
    }

    fn leaf_location(
        &self,
        virtual_address: VirtAddr,
    ) -> Result<(PhysAddr, usize), PageTableBuildError> {
        let mut table = self.root;
        for index in [
            virtual_address.pml4_index(),
            virtual_address.pdpt_index(),
            virtual_address.directory_index(),
        ] {
            let entry = self.store.read(table, index)?;
            if entry & 1 == 0 {
                return Err(PageTableBuildError::NotMapped);
            }
            if entry & (1 << 7) != 0 || entry & !((1 << 63) | 0xfff | ADDRESS_MASK) != 0 {
                return Err(PageTableBuildError::InvalidIntermediate);
            }
            table = PhysAddr::new(entry & ADDRESS_MASK)
                .map_err(|_| PageTableBuildError::InvalidIntermediate)?;
        }
        Ok((table, virtual_address.table_index()))
    }

    fn descend(
        &mut self,
        parent: PhysAddr,
        index: usize,
        user: bool,
    ) -> Result<PhysAddr, PageTableBuildError> {
        let current = self.store.read(parent, index)?;
        if current & 1 == 0 {
            let child = self.store.allocate_zeroed()?;
            let entry = PageTableEntry::table(child, user).map_err(PageTableBuildError::Page)?;
            self.store.write(parent, index, entry.bits())?;
            return Ok(child);
        }
        if current & (1 << 7) != 0 || current & !((1 << 63) | 0xfff | ADDRESS_MASK) != 0 {
            return Err(PageTableBuildError::InvalidIntermediate);
        }
        if user && current & (1 << 2) == 0 {
            self.store.write(parent, index, current | (1 << 2))?;
        }
        PhysAddr::new(current & ADDRESS_MASK).map_err(|_| PageTableBuildError::InvalidIntermediate)
    }
}

/// Backend for constructing or editing one exclusively owned, inactive x86-64
/// page-table hierarchy.
///
/// This adapter deliberately performs no TLB invalidation: its hierarchy must
/// remain unreachable by every CPU while any adapter operation can occur. A
/// higher-level activation owner may retain the adapter only after exact final
/// verification and must make every inactive mutation entry unreachable.
/// Active/SMP retirement requires a separate lifecycle boundary.
pub struct InactivePageTableMappingBackend<S> {
    builder: PageTableBuilder<S>,
    target: ObjectId,
    poisoned: bool,
}

impl<S: PageTableStore> InactivePageTableMappingBackend<S> {
    /// Binds an inactive hierarchy to one exact target address-space object.
    ///
    /// # Safety
    ///
    /// The caller must exclusively own the complete hierarchy and keep its
    /// root unreachable from every CPU, VM, and resumable context while any
    /// method on this adapter can be called. A consuming higher-level owner may
    /// activate the root only after final exact verification if it retains this
    /// adapter privately and exposes none of its inactive mutation operations.
    /// `target` must be the exact address-space object represented by that root;
    /// it identifies the bound target but does not itself grant mapping
    /// authority. No concurrent page-table access or mutation is permitted. If
    /// the adapter reports `Poisoned`, the hierarchy must never become
    /// reachable.
    pub unsafe fn new(builder: PageTableBuilder<S>, target: ObjectId) -> Self {
        Self {
            builder,
            target,
            poisoned: false,
        }
    }

    pub const fn root(&self) -> PhysAddr {
        self.builder.root()
    }

    pub const fn target(&self) -> ObjectId {
        self.target
    }

    pub const fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Installs one exact task-local user RW/NX device range in the bound,
    /// inactive address space. PWT=PCD=1 selects PAT index 3.
    ///
    /// # Safety
    ///
    /// The bound target/root must belong to one exact construction-pending
    /// native device task, not an ordinary application. The caller must also
    /// establish that index 3 is UC for every CPU that could execute this
    /// hierarchy and exclude every cacheable physical alias for the complete
    /// installed lifetime. After this backend is consumed, the caller must keep
    /// the exact root and device leaves unreachable and unchanged until a later
    /// activation owner consumes and revalidates them.
    pub unsafe fn install_user_device_rw_nx(
        &mut self,
        target: ObjectId,
        virtual_start: VirtAddr,
        physical_start: PhysAddr,
        pages: u64,
    ) -> Result<(), InactivePageTableMappingError> {
        if self.poisoned {
            return Err(InactivePageTableMappingError::Poisoned);
        }
        if target != self.target {
            return Err(InactivePageTableMappingError::WrongTarget);
        }
        let mapping = Mapping::new(
            virtual_start,
            physical_start,
            pages,
            PagePermissions::USER_MMIO_READ_WRITE,
        )
        .map_err(|_| InactivePageTableMappingError::InvalidMapping)?;
        self.install_exact(mapping)
    }

    /// Removes the exact task-local user device range while the hierarchy is
    /// still unreachable, so no translation-cache invalidation is required.
    pub fn remove_user_device_rw_nx(
        &mut self,
        target: ObjectId,
        virtual_start: VirtAddr,
        physical_start: PhysAddr,
        pages: u64,
    ) -> Result<(), InactivePageTableMappingError> {
        if self.poisoned {
            return Err(InactivePageTableMappingError::Poisoned);
        }
        if target != self.target {
            return Err(InactivePageTableMappingError::WrongTarget);
        }
        let mapping = Mapping::new(
            virtual_start,
            physical_start,
            pages,
            PagePermissions::USER_MMIO_READ_WRITE,
        )
        .map_err(|_| InactivePageTableMappingError::InvalidMapping)?;
        self.remove_exact(mapping)
    }

    /// Verifies one exact task-local user device range without changing the
    /// inactive hierarchy or creating an activation proof.
    pub fn verify_user_device_rw_nx(
        &self,
        target: ObjectId,
        virtual_start: VirtAddr,
        physical_start: PhysAddr,
        pages: u64,
    ) -> Result<(), InactivePageTableMappingError> {
        if self.poisoned {
            return Err(InactivePageTableMappingError::Poisoned);
        }
        if target != self.target {
            return Err(InactivePageTableMappingError::WrongTarget);
        }
        let mapping = Mapping::new(
            virtual_start,
            physical_start,
            pages,
            PagePermissions::USER_MMIO_READ_WRITE,
        )
        .map_err(|_| InactivePageTableMappingError::InvalidMapping)?;
        self.builder
            .verify_mapped(mapping)
            .map_err(InactivePageTableMappingError::PageTable)
    }

    /// Verifies one exact task-local ordinary user RW/NX range without the
    /// device-memory PAT selector. This is used for launch-owned CPU/DMA
    /// buffers that share the same inactive hierarchy as a device mapping.
    pub fn verify_user_rw_nx(
        &self,
        target: ObjectId,
        virtual_start: VirtAddr,
        physical_start: PhysAddr,
        pages: u64,
    ) -> Result<(), InactivePageTableMappingError> {
        if self.poisoned {
            return Err(InactivePageTableMappingError::Poisoned);
        }
        if target != self.target {
            return Err(InactivePageTableMappingError::WrongTarget);
        }
        let mapping = Mapping::new(
            virtual_start,
            physical_start,
            pages,
            PagePermissions::USER_READ_WRITE,
        )
        .map_err(|_| InactivePageTableMappingError::InvalidMapping)?;
        self.builder
            .verify_mapped(mapping)
            .map_err(InactivePageTableMappingError::PageTable)
    }

    /// Returns the hierarchy only when every adapter operation remained exact.
    pub fn into_builder(self) -> Result<PageTableBuilder<S>, InactivePageTableMappingError> {
        if self.poisoned {
            Err(InactivePageTableMappingError::Poisoned)
        } else {
            Ok(self.builder)
        }
    }

    fn native_mapping(
        &self,
        request: MemoryMappingBackendRequest,
    ) -> Result<Mapping, InactivePageTableMappingError> {
        if request.target() != self.target {
            return Err(InactivePageTableMappingError::WrongTarget);
        }
        native_user_mapping(request)
    }

    fn install_exact(&mut self, mapping: Mapping) -> Result<(), InactivePageTableMappingError> {
        if self.poisoned {
            return Err(InactivePageTableMappingError::Poisoned);
        }
        self.builder
            .verify_available(mapping)
            .map_err(InactivePageTableMappingError::PageTable)?;
        for page in 0..mapping.pages() {
            let (virtual_address, physical_address) =
                mapping_page(mapping, page).map_err(InactivePageTableMappingError::PageTable)?;
            if let Err(error) =
                self.builder
                    .map_page(virtual_address, physical_address, mapping.permissions())
            {
                if self
                    .builder
                    .rollback_new_mapping(mapping, page + 1)
                    .is_err()
                {
                    self.poisoned = true;
                    return Err(InactivePageTableMappingError::Poisoned);
                }
                return Err(InactivePageTableMappingError::PageTable(error));
            }
        }
        Ok(())
    }

    fn remove_exact(&mut self, mapping: Mapping) -> Result<(), InactivePageTableMappingError> {
        if self.poisoned {
            return Err(InactivePageTableMappingError::Poisoned);
        }
        self.builder
            .verify_mapped(mapping)
            .map_err(InactivePageTableMappingError::PageTable)?;
        for page in 0..mapping.pages() {
            let (virtual_address, _) =
                mapping_page(mapping, page).map_err(InactivePageTableMappingError::PageTable)?;
            let (table, index) = self
                .builder
                .leaf_location(virtual_address)
                .map_err(InactivePageTableMappingError::PageTable)?;
            if let Err(error) = self.builder.store.write(table, index, 0) {
                if self
                    .builder
                    .restore_removed_mapping(mapping, page + 1)
                    .is_err()
                {
                    self.poisoned = true;
                    return Err(InactivePageTableMappingError::Poisoned);
                }
                return Err(InactivePageTableMappingError::PageTable(error));
            }
        }
        Ok(())
    }
}

fn native_user_mapping(
    request: MemoryMappingBackendRequest,
) -> Result<Mapping, InactivePageTableMappingError> {
    let physical = request
        .physical()
        .ok_or(InactivePageTableMappingError::MissingPhysicalBacking)?;
    let mapping = request.mapping();
    let access = mapping.access();
    let permissions = if access == Rights::READ {
        PagePermissions::USER_READ
    } else if access == Rights::READ.union(Rights::WRITE) {
        PagePermissions::USER_READ_WRITE
    } else if access == Rights::READ.union(Rights::EXECUTE) {
        PagePermissions::USER_READ_EXECUTE
    } else {
        return Err(InactivePageTableMappingError::UnsupportedAccess);
    };
    let virtual_address = mapping
        .virtual_page()
        .checked_mul(PAGE_SIZE)
        .ok_or(InactivePageTableMappingError::InvalidMapping)?;
    let virtual_start = VirtAddr::new(virtual_address)
        .map_err(|_| InactivePageTableMappingError::InvalidMapping)?;
    Mapping::new(
        virtual_start,
        physical.start(),
        mapping.pages(),
        permissions,
    )
    .map_err(|_| InactivePageTableMappingError::InvalidMapping)
}

// SAFETY: construction requires an inactive, exclusively owned hierarchy.
// Install preflights the complete virtual range, and a late failure removes
// every leaf that this attempt could have published. Cleanup uncertainty
// permanently poisons the hierarchy. Removal exact-matches every leaf before
// mutation; inactivity makes translation-cache invalidation unnecessary.
unsafe impl<S: PageTableStore> MemoryMappingBackend for InactivePageTableMappingBackend<S> {
    type Error = InactivePageTableMappingError;

    fn install(&mut self, request: MemoryMappingBackendRequest) -> Result<(), Self::Error> {
        if self.poisoned {
            return Err(InactivePageTableMappingError::Poisoned);
        }
        let mapping = self.native_mapping(request)?;
        self.install_exact(mapping)
    }

    fn remove(&mut self, request: MemoryMappingBackendRequest) -> Result<(), Self::Error> {
        if self.poisoned {
            return Err(InactivePageTableMappingError::Poisoned);
        }
        let mapping = self.native_mapping(request)?;
        self.remove_exact(mapping)
    }
}

fn clone_supervisor_table<S: PageTableStore, R: PageTableStore>(
    destination: &mut S,
    source_store: &R,
    source: PhysAddr,
    level: u8,
) -> Result<PhysAddr, PageTableBuildError> {
    if !(1..=4).contains(&level) {
        return Err(PageTableBuildError::InvalidIntermediate);
    }
    let clone = destination.allocate_zeroed()?;
    for index in 0..512 {
        let entry = source_store.read(source, index)?;
        if entry & 1 == 0 {
            if entry != 0 {
                return Err(PageTableBuildError::InvalidIntermediate);
            }
            continue;
        }
        if entry & (1 << 2) != 0
            || entry & !((1 << 63) | 0xfff | ADDRESS_MASK) != 0
            || entry & ADDRESS_MASK == 0
        {
            return Err(PageTableBuildError::InvalidIntermediate);
        }
        if level == 1 {
            destination.write(clone, index, entry)?;
            continue;
        }
        if entry & (1 << 7) != 0 {
            return Err(PageTableBuildError::InvalidIntermediate);
        }
        let child = PhysAddr::new(entry & ADDRESS_MASK)
            .map_err(|_| PageTableBuildError::InvalidIntermediate)?;
        let child_clone = clone_supervisor_table(destination, source_store, child, level - 1)?;
        destination.write(clone, index, (entry & !ADDRESS_MASK) | child_clone.get())?;
    }
    Ok(clone)
}

struct IdentityMappedPageTables;

impl PageTableStore for IdentityMappedPageTables {
    fn allocate_zeroed(&mut self) -> Result<PhysAddr, PageTableBuildError> {
        Err(PageTableBuildError::Storage)
    }

    fn read(&self, table: PhysAddr, index: usize) -> Result<u64, PageTableBuildError> {
        if index >= 512 {
            return Err(PageTableBuildError::Storage);
        }
        Ok(unsafe { (table.get() as *const u64).add(index).read_volatile() })
    }

    fn write(
        &mut self,
        table: PhysAddr,
        index: usize,
        value: u64,
    ) -> Result<(), PageTableBuildError> {
        if index >= 512 {
            return Err(PageTableBuildError::Storage);
        }
        unsafe { (table.get() as *mut u64).add(index).write_volatile(value) };
        Ok(())
    }
}

pub struct ActivePageTables {
    root: PhysAddr,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootDmaInstallError {
    PageTable(PageTableBuildError),
    RollbackUncertain,
}

/// Owns a reservation and the identity of the inactive root and mapping
/// built for it. Consumed by active initialization; not proof of activation.
#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct InstalledBootDma {
    reservation: BootDmaReservation,
    root: PhysAddr,
    mapping: Mapping,
}

/// Boot-lifetime RAM after a complete CPU mapping check and initial zeroing.
/// This is not a runtime pin, a live mapping guard or permission for device DMA.
#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct InitializedBootDma {
    reservation: BootDmaReservation,
    root: PhysAddr,
    mapping: Mapping,
}

impl InitializedBootDma {
    pub const fn reservation(&self) -> &BootDmaReservation {
        &self.reservation
    }

    pub const fn root(&self) -> PhysAddr {
        self.root
    }

    pub const fn mapping(&self) -> Mapping {
        self.mapping
    }
}

const fn interrupts_disabled(flags: u64) -> bool {
    flags & (1 << 9) == 0
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActiveMappingRevocationError {
    WrongRoot,
    WrongMapping,
    AlreadyRevoked,
    PageTable(PageTableBuildError),
}

/// One exact active service mapping authorized for native retirement.
pub struct ActiveServiceMappingRevoker<'a> {
    tables: &'a mut ActivePageTables,
    expected_root: PhysAddr,
    expected: Mapping,
    retired: bool,
}

impl<'a> ActiveServiceMappingRevoker<'a> {
    /// Creates a one-use exact active-mapping retirement adapter.
    ///
    /// # Safety
    ///
    /// The caller must exclusively own the expected leaf entries, keep the
    /// active hierarchy identity-mapped, and exclude interrupts and concurrent
    /// page-table mutation until this adapter is dropped.
    pub unsafe fn new(
        tables: &'a mut ActivePageTables,
        expected_root: PhysAddr,
        expected: Mapping,
    ) -> Result<Self, ActiveMappingRevocationError> {
        if tables.root() != expected_root {
            return Err(ActiveMappingRevocationError::WrongRoot);
        }
        Ok(Self {
            tables,
            expected_root,
            expected,
            retired: false,
        })
    }

    /// Creates a one-use active revoker from the complete descriptor returned
    /// by the memory-resource table's capability-authorized revocation
    /// preflight.
    ///
    /// # Safety
    ///
    /// The safety contract of [`Self::new`] applies. `request` must be the
    /// unmodified result of the policy table's exact mapping preflight.
    pub unsafe fn from_request(
        tables: &'a mut ActivePageTables,
        expected_root: PhysAddr,
        request: MemoryMappingBackendRequest,
    ) -> Result<Self, ActiveMappingRevocationError> {
        let expected =
            native_user_mapping(request).map_err(|_| ActiveMappingRevocationError::WrongMapping)?;
        unsafe { Self::new(tables, expected_root, expected) }
    }
}

impl GuestMappingRevoker for ActiveServiceMappingRevoker<'_> {
    type Error = ActiveMappingRevocationError;

    fn revoke_guest_mapping(&mut self, guest_address: u64, bytes: u64) -> Result<(), Self::Error> {
        if self.retired {
            return Err(ActiveMappingRevocationError::AlreadyRevoked);
        }
        let expected_bytes = self
            .expected
            .pages()
            .checked_mul(PAGE_SIZE)
            .ok_or(ActiveMappingRevocationError::WrongMapping)?;
        if self.tables.root() != self.expected_root {
            return Err(ActiveMappingRevocationError::WrongRoot);
        }
        if guest_address != self.expected.virtual_start().get() || bytes != expected_bytes {
            return Err(ActiveMappingRevocationError::WrongMapping);
        }
        // SAFETY: established by the constructor contract; unmap_exact
        // preflights the complete physical/permission identity before writes.
        unsafe { self.tables.unmap_exact(self.expected) }
            .map_err(ActiveMappingRevocationError::PageTable)?;
        self.retired = true;
        Ok(())
    }
}

// SAFETY: construction binds this one-use adapter to one exact active mapping
// and root. The request is converted back into its complete native mapping and
// exact-matched before unmap_exact clears any leaf and invalidates every page.
unsafe impl MemoryMappingRevocationBackend for ActiveServiceMappingRevoker<'_> {
    type Error = ActiveMappingRevocationError;

    fn revoke(&mut self, request: MemoryMappingBackendRequest) -> Result<(), Self::Error> {
        let mapping =
            native_user_mapping(request).map_err(|_| ActiveMappingRevocationError::WrongMapping)?;
        if mapping != self.expected {
            return Err(ActiveMappingRevocationError::WrongMapping);
        }
        let bytes = mapping
            .pages()
            .checked_mul(PAGE_SIZE)
            .ok_or(ActiveMappingRevocationError::WrongMapping)?;
        self.revoke_guest_mapping(mapping.virtual_start().get(), bytes)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ActiveUserBuffer {
    virtual_address: u64,
    length: usize,
}

impl ActiveUserBuffer {
    pub const fn virtual_address(self) -> u64 {
        self.virtual_address
    }

    pub const fn length(self) -> usize {
        self.length
    }
}

impl ActivePageTables {
    /// Opens the current CR3 for exact-match leaf protection without allocating
    /// new page-table frames.
    ///
    /// # Safety
    ///
    /// Every page-table frame reachable from the current CR3 must be mapped at
    /// its identical supervisor-writable virtual address and owned exclusively
    /// by this CPU for the duration of each mutation. Interrupts and concurrent
    /// address-space mutation must be excluded by the caller. This constructor
    /// rejects a snapshot with IF set but does not disable or later restore
    /// interrupts for the caller.
    pub unsafe fn current() -> Result<Self, PageTableBuildError> {
        let flags: u64;
        unsafe {
            asm!(
                "pushfq",
                "pop {}",
                out(reg) flags,
                options(nomem, preserves_flags)
            )
        };
        if !interrupts_disabled(flags) {
            return Err(PageTableBuildError::InterruptsEnabled);
        }
        let root: u64;
        unsafe { asm!("mov {}, cr3", out(reg) root, options(nomem, nostack, preserves_flags)) };
        let root = PhysAddr::new(root & ADDRESS_MASK)
            .map_err(|_| PageTableBuildError::InvalidIntermediate)?;
        Ok(Self { root })
    }

    pub const fn root(&self) -> PhysAddr {
        self.root
    }

    pub fn leaf(&self, address: VirtAddr) -> Result<Option<ActiveLeaf>, PageTableBuildError> {
        active_leaf_from_store(&IdentityMappedPageTables, self.root, address)
    }

    /// Verifies one complete 4 KiB mapping against the current effective leaf
    /// state without changing the hierarchy.
    pub fn verify_mapped(
        &self,
        expected_root: PhysAddr,
        mapping: Mapping,
    ) -> Result<(), PageTableBuildError> {
        verify_active_mapping_from_store(
            &IdentityMappedPageTables,
            self.root,
            expected_root,
            mapping,
        )
    }

    /// Verify supervisor write protection and the installed BSP IDT mapping.
    ///
    /// # Safety
    /// The BSP must hold this root and IDTR current at CPL0, with interrupts
    /// disabled and with no concurrent descriptor or page-table changes.
    pub unsafe fn verify_boot_idt(
        &self,
        expected_root: PhysAddr,
        expected_idt: VirtAddr,
        expected_frame: PhysAddr,
    ) -> Result<(), PageTableBuildError> {
        let mut idtr = [0u8; 10];
        let cr0: u64;
        // SAFETY: CPL0 permits reading CR0. SIDT writes the ten-byte
        // long-mode descriptor into this buffer. Neither changes CPU policy.
        unsafe {
            asm!(
                "sidt [{idtr}]",
                "mov {cr0}, cr0",
                idtr = in(reg) idtr.as_mut_ptr(),
                cr0 = lateout(reg) cr0,
                options(nostack, preserves_flags)
            );
        }
        verify_boot_idt_from_store(
            &IdentityMappedPageTables, self.root, expected_root, expected_idt, expected_frame, idtr, cr0,
        )
    }

    /// Check the exact loader-reserved table arena in the trusted current root.
    /// Reads page tables only. This does not acquire writable references,
    /// establish the RAM cache type, exclude DMA, or allow a root switch.
    pub fn verify_boot_host_table_arena(
        &self,
        expected_root: PhysAddr,
        arena: MemoryRegion,
    ) -> Result<(), PageTableBuildError> {
        verify_boot_host_table_arena_from_store(
            &IdentityMappedPageTables, self.root, expected_root, arena,
        )
    }

    /// Check the complete CPU mapping of the measured source before any
    /// bytes are borrowed. This does not prove DMA exclusion or grant
    /// permission to execute the retained source.
    pub fn verify_boot_retained_envelope(
        &self,
        expected_root: PhysAddr,
        envelope: RetainedBootEnvelope,
    ) -> Result<(), PageTableBuildError> {
        verify_boot_retained_envelope_from_store(
            &IdentityMappedPageTables, self.root, expected_root, envelope,
        )
    }

    pub(super) fn verify_ecam_table_backing(
        &self,
        expected_root: PhysAddr,
        ecam: MemoryRegion,
        supervisor: MemoryRegion,
    ) -> Result<(), PageTableBuildError> {
        verify_ecam_table_backing_from_store(
            &IdentityMappedPageTables, self.root, expected_root, ecam, supervisor,
        )
    }

    /// Verify the exact boot-private CPU mappings as one preflight. This
    /// reads page-table entries only. It does not prove cache type, stale
    /// translation retirement, exclusive Rust references, or DMA exclusion.
    pub(crate) fn verify_boot_private_mappings(
        &self,
        expected_root: PhysAddr,
        mappings: [Mapping; 4],
    ) -> Result<(), PageTableBuildError> {
        verify_boot_private_mappings_from_store(
            &IdentityMappedPageTables,
            self.root,
            expected_root,
            mappings,
        )
    }

    /// Verifies a supervisor RO/NX device mapping has no second physical
    /// mapping in this four-level hierarchy. Does not inspect CPU PAT, old
    /// translations in the TLB, or any other root. It does not access MMIO.
    pub fn verify_read_only_mmio_leaves(
        &self,
        mapping: Mapping,
    ) -> Result<(), PageTableBuildError> {
        verify_read_only_mmio_from_store(&IdentityMappedPageTables, self.root, mapping)
    }

    /// Retire the exact passive Q35 mapping after its last read. Invalidate
    /// each mapped page on this BSP. This does not reclaim table pages or
    /// change any device state.
    ///
    /// # Safety
    /// The signed fixture exclusively owns the loader's identity-mapped
    /// hierarchy. No AP, guest, interrupt handler or later code may use the
    /// window. The caller must halt on any error.
    pub unsafe fn retire_q35_passive_fixture(
        &self,
        expected_root: PhysAddr,
        mappings: [Option<Mapping>; 4],
    ) -> Result<(), PageTableBuildError> {
        if self.root != expected_root {
            return Err(PageTableBuildError::MappingMismatch);
        }
        // SAFETY: the caller holds exclusive ownership of the loader root
        // and its supervisor-writable identity mappings on this BSP.
        let current = unsafe { Self::current()? };
        if current.root != expected_root {
            return Err(PageTableBuildError::MappingMismatch);
        }
        // SAFETY: current() checked IF; the caller also excludes CPU policy
        // reconfiguration and any other users of the fixture hierarchy.
        let cpu_policy = unsafe { super::check_boot_mmio_cpu_policy() };
        if cpu_policy.is_err() {
            return Err(PageTableBuildError::MappingMismatch);
        }
        PageTableBuilder::from_existing_root(IdentityMappedPageTables, expected_root)
            .retire_q35_passive(mappings, invalidate_mapping)
    }

    /// Scan the trusted boot root for any leaf or page-table frame in this
    /// physical range. This only checks current CPU page-table structure.
    pub fn verify_no_physical_mapping(
        &self,
        expected_root: PhysAddr,
        start: PhysAddr,
        pages: u64,
    ) -> Result<(), PageTableBuildError> {
        if self.root != expected_root {
            return Err(PageTableBuildError::MappingMismatch);
        }
        verify_physical_coverage_from_store(&IdentityMappedPageTables, self.root, start, pages, None)
    }

    pub(super) fn verify_vacant_boot_window(
        &self,
        expected_root: PhysAddr,
        slot: usize,
        mappings: impl Iterator<Item = Mapping>,
    ) -> Result<(), PageTableBuildError> {
        verify_vacant_boot_window_from_store(
            &IdentityMappedPageTables, self.root, expected_root, slot, mappings,
        )
    }

    /// Check the exact single-page mapping proposed for passive PCI sampling.
    /// The expected root must come from the diagnostic's own page-table build,
    /// not from this snapshot. No register reads or mapping changes occur.
    ///
    /// This is only a structural check. A caller must independently establish
    /// firmware exit, exclusive BSP/root lifetime, CPU cache policy and
    /// retirement of stale translations before it may read configuration.
    pub fn verify_passive_pci_mapping(
        &self,
        expected_root: PhysAddr,
        plan: PassivePciPage,
        mapping: Mapping,
    ) -> Result<(), PageTableBuildError> {
        verify_passive_pci_mapping_from_store(
            &IdentityMappedPageTables,
            self.root,
            expected_root,
            plan.physical(),
            mapping,
        )
    }

    /// Exercise the passive mapping verifier on the sealed Q35 endpoint page.
    /// This uses the emulator's fixed fixture address rather than admitting
    /// an address from an incomplete firmware map on physical machines.
    pub fn verify_q35_passive_pci_leaf(
        &self,
        expected_root: PhysAddr,
        topology: super::Q35FixtureTopology,
    ) -> Result<(), PageTableBuildError> {
        let proposal = super::q35_fixture_probe_mappings(topology)
            .map_err(|_| PageTableBuildError::MappingMismatch)?[1]
            .ok_or(PageTableBuildError::MappingMismatch)?;
        verify_passive_pci_mapping_from_store(
            &IdentityMappedPageTables,
            self.root,
            expected_root,
            proposal.physical_start(),
            proposal,
        )
    }

    /// Verify the exact signed QEMU shutdown fixture, not arbitrary PCI
    /// memory. No MMIO access, permission changes, or TLB changes occur.
    pub fn verify_q35_shutdown_leaves(&self) -> Result<(), PageTableBuildError> {
        for mapping in super::q35_fixture_shutdown_mappings()
            .map_err(|_| PageTableBuildError::MappingMismatch)?
            .into_iter()
            .flatten()
        {
            verify_exclusive_mapping_from_store(&IdentityMappedPageTables, self.root, mapping)?;
        }
        Ok(())
    }

    /// Rechecks every leaf of the distinct, exact cold-activation model.
    pub fn verify_q35_activation_leaves(&self) -> Result<(), PageTableBuildError> {
        for mapping in super::q35_fixture_activation_mappings()
            .map_err(|_| PageTableBuildError::MappingMismatch)?
            .into_iter()
            .flatten()
        {
            verify_exclusive_mapping_from_store(&IdentityMappedPageTables, self.root, mapping)?;
        }
        Ok(())
    }

    /// Verify the entire initialized DMA range is uniquely mapped and WB
    /// on the current BSP. This check neither pins frames nor grants DMA.
    ///
    /// # Safety
    /// The caller must hold this root current at CPL0, with interrupts and
    /// APs off, and exclude CPU cache policy and page-table changes. The
    /// loader must have retired stale firmware translations before entry.
    pub unsafe fn verify_boot_dma_write_back(
        &self,
        dma: &InitializedBootDma,
    ) -> Result<(), super::PlatformMmioError> {
        use super::PlatformMmioError;

        let mapping = dma.mapping();
        if dma.root() != self.root || mapping.permissions() != PagePermissions::KERNEL_READ_WRITE {
            return Err(PlatformMmioError::MappingMismatch);
        }
        verify_exclusive_mapping_from_store(&IdentityMappedPageTables, self.root, mapping)
            .map_err(|_| PlatformMmioError::PageTable)?;
        let start = mapping.physical_start().get();
        let end = start
            .checked_add(dma.reservation().bytes())
            .ok_or(PlatformMmioError::InvalidRange)?;
        if end > 1 << 32 || end - start > 16 * PAGE_SIZE {
            return Err(PlatformMmioError::CpuProtection);
        }
        // SAFETY: caller holds the current BSP root and excludes cache
        // policy changes. The cache check reads registers, not DMA memory.
        if !unsafe { super::platform_mmio::check_boot_ram_write_back(start..end) } {
            return Err(PlatformMmioError::CpuProtection);
        }
        Ok(())
    }

    /// Checks the exact preinstalled supervisor RW/NX mapping and clears all
    /// of the reserved RAM before returning it as initialized.
    ///
    /// # Safety
    ///
    /// The caller must keep this root current and its table access valid as
    /// required by `current`. The checked translations must be live (no stale
    /// TLB entries) and stable, and the entire range must be exclusively
    /// writable, naturally aligned normal RAM with no conflicting CPU
    /// aliases, Rust references or DMA accesses throughout the clear. The
    /// platform must establish the RAM cache type independently of the PTE
    /// check. Later device publication has its own coherency and ordering rules.
    pub unsafe fn initialize_boot_dma(
        &mut self,
        installed: InstalledBootDma,
    ) -> Result<InitializedBootDma, PageTableBuildError> {
        initialize_boot_dma_from_store(&IdentityMappedPageTables, self.root, installed, |mapping| {
            // SAFETY: all leaves have been checked; their current,
            // exclusive normal-RAM translations are the caller's contract.
            unsafe {
                let start = mapping.virtual_start().get() as *mut u64;
                let words = (mapping.pages() * (PAGE_SIZE / 8)) as usize;
                zero_boot_dma_words(start, words);
                if !(0..words).all(|word| start.wrapping_add(word).read_volatile() == 0) {
                    return Err(PageTableBuildError::Storage);
                }
            }
            Ok(())
        })
    }

    /// Adopts and initializes the dedicated mapping from the UEFI handoff.
    ///
    /// # Safety
    ///
    /// The allocation must come from the trusted loader and the contract of
    /// `initialize_boot_dma` applies. The tag is not itself authority to write
    /// RAM or use DMA. Invoke only once before the range is shared.
    pub unsafe fn initialize_uefi_boot_dma(
        &mut self,
        region: MemoryRegion,
    ) -> Result<InitializedBootDma, PageTableBuildError> {
        let reservation = BootDmaReservation::from_handoff_region(region)
            .map_err(|_| PageTableBuildError::MappingMismatch)?;
        let mapping = Mapping::new(
            VirtAddr::new(super::BOOT_DMA_VIRTUAL_START).map_err(PageTableBuildError::Page)?,
            reservation.physical_base(),
            u64::from(reservation.pages()),
            PagePermissions::KERNEL_READ_WRITE,
        )
        .map_err(|_| PageTableBuildError::MappingMismatch)?;
        // SAFETY: the caller owns the loader allocation, and initialization
        // independently checks every active translation before touching RAM.
        unsafe {
            self.initialize_boot_dma(InstalledBootDma {
                reservation,
                root: self.root,
                mapping,
            })
        }
    }

    /// Validates every active leaf touched by a bounded user copy. The caller
    /// must keep page-table mutation excluded through the subsequent copy.
    pub fn resolve_user_buffer(
        &self,
        expected_root: PhysAddr,
        virtual_address: u64,
        length: usize,
        maximum_length: usize,
        access: UserBufferAccess,
    ) -> Result<ActiveUserBuffer, UserBufferError> {
        if self.root != expected_root {
            return Err(UserBufferError::AccessDenied);
        }
        if length == 0 {
            return Err(UserBufferError::Empty);
        }
        if length > maximum_length {
            return Err(UserBufferError::TooLarge);
        }
        let length_u64 = u64::try_from(length).map_err(|_| UserBufferError::Overflow)?;
        let end = virtual_address
            .checked_add(length_u64)
            .ok_or(UserBufferError::Overflow)?;
        if virtual_address == 0 || virtual_address >= 1 << 47 || end > 1 << 47 {
            return Err(UserBufferError::Overflow);
        }
        let first_page = virtual_address & !(PAGE_SIZE - 1);
        let last_page = (end - 1) & !(PAGE_SIZE - 1);
        let mut page = first_page;
        loop {
            let leaf = self
                .leaf(VirtAddr::new(page).map_err(|_| UserBufferError::Overflow)?)
                .map_err(|_| UserBufferError::Unmapped)?
                .ok_or(UserBufferError::Unmapped)?;
            validate_user_buffer_leaf(leaf, access)?;
            if page == last_page {
                break;
            }
            page = page
                .checked_add(PAGE_SIZE)
                .ok_or(UserBufferError::Overflow)?;
        }
        Ok(ActiveUserBuffer {
            virtual_address,
            length,
        })
    }

    /// Applies an exact-match permission transition and invalidates every
    /// affected local translation before returning.
    ///
    /// # Safety
    ///
    /// The mapping and identity-map ownership requirements from
    /// [`Self::current`] must still hold.
    pub unsafe fn protect(
        &mut self,
        expected: Mapping,
        final_permissions: PagePermissions,
    ) -> Result<(), PageTableBuildError> {
        let mut tables = PageTableBuilder::from_existing_root(IdentityMappedPageTables, self.root);
        tables.protect(expected, final_permissions)?;
        for page in 0..expected.pages() {
            let address = expected
                .virtual_start()
                .get()
                .checked_add(
                    page.checked_mul(PAGE_SIZE)
                        .ok_or(PageTableBuildError::AddressOverflow)?,
                )
                .ok_or(PageTableBuildError::AddressOverflow)?;
            unsafe { asm!("invlpg [{}]", in(reg) address, options(nostack, preserves_flags)) };
        }
        Ok(())
    }

    /// Removes only the exact expected mapping and invalidates its local TLB
    /// entries. The safety requirements from [`Self::current`] apply.
    ///
    /// # Safety
    ///
    /// The caller must exclusively own all affected leaf entries, ensure the
    /// complete active hierarchy is identity mapped, and prevent concurrent
    /// page-table mutation for the duration of this operation.
    pub unsafe fn unmap_exact(&mut self, expected: Mapping) -> Result<(), PageTableBuildError> {
        let mut tables = PageTableBuilder::from_existing_root(IdentityMappedPageTables, self.root);
        tables.unmap_exact(expected)?;
        invalidate_mapping(expected)
    }
}

fn initialize_boot_dma_from_store<S: PageTableStore>(
    store: &S,
    root: PhysAddr,
    installed: InstalledBootDma,
    zero: impl FnOnce(Mapping) -> Result<(), PageTableBuildError>,
) -> Result<InitializedBootDma, PageTableBuildError> {
    verify_active_mapping_from_store(store, root, installed.root, installed.mapping)?;
    zero(installed.mapping)?;
    Ok(InitializedBootDma {
        reservation: installed.reservation,
        root,
        mapping: installed.mapping,
    })
}

/// # Safety
///
/// The aligned pointer must cover `words` exclusively writable normal RAM
/// words for the duration of the clear.
unsafe fn zero_boot_dma_words(start: *mut u64, words: usize) {
    for word in 0..words {
        // SAFETY: the caller guarantees the whole extent; one aligned word
        // is written per iteration and the initialization cannot be elided.
        unsafe { start.wrapping_add(word).write_volatile(0) };
    }
}

fn verify_active_mapping_from_store<S: PageTableStore>(
    store: &S,
    root: PhysAddr,
    expected_root: PhysAddr,
    mapping: Mapping,
) -> Result<(), PageTableBuildError> {
    if root != expected_root {
        return Err(PageTableBuildError::MappingMismatch);
    }
    for page in 0..mapping.pages() {
        let offset = page
            .checked_mul(PAGE_SIZE)
            .ok_or(PageTableBuildError::MappingMismatch)?;
        let virtual_address = mapping
            .virtual_start()
            .get()
            .checked_add(offset)
            .and_then(|address| VirtAddr::new(address).ok())
            .ok_or(PageTableBuildError::MappingMismatch)?;
        let expected_physical = mapping
            .physical_start()
            .get()
            .checked_add(offset)
            .and_then(|address| PhysAddr::new(address).ok())
            .ok_or(PageTableBuildError::MappingMismatch)?;
        let leaf = active_leaf_from_store(store, root, virtual_address)?
            .ok_or(PageTableBuildError::MappingMismatch)?;
        let permissions = mapping.permissions();
        if leaf.physical() != expected_physical
            || leaf.writable() != permissions.writable()
            || leaf.executable() != permissions.executable()
            || leaf.user() != permissions.user()
            || leaf.device_pat_index_three() != permissions.device_memory()
        {
            return Err(PageTableBuildError::MappingMismatch);
        }
    }
    Ok(())
}

const BOOT_ALIAS_MAX_TABLES: usize = 1024;

fn verify_ecam_table_backing_from_store(
    store: &impl PageTableStore,
    root: PhysAddr,
    expected_root: PhysAddr,
    ecam: MemoryRegion,
    supervisor: MemoryRegion,
) -> Result<(), PageTableBuildError> {
    if ecam.start().get() < supervisor.end() && supervisor.start().get() < ecam.end() {
        return Err(PageTableBuildError::PhysicalAlias);
    }
    for region in [ecam, supervisor] {
        verify_boot_host_table_arena_from_store(store, root, expected_root, region)?;
    }
    Ok(())
}

fn q35_passive_fixture_slot(mappings: [Option<Mapping>; 4]) -> Result<usize, PageTableBuildError> {
    use super::Q35FixtureTopology::{Control, Isolated};
    use PageTableBuildError::MappingMismatch;
    if ![
        super::q35_fixture_probe_mappings(Control),
        super::q35_fixture_probe_mappings(Isolated),
        super::q35_fixture_bar_preflight_mappings(),
    ].into_iter().any(|expected| expected.is_ok_and(|expected| expected == mappings)) {
        return Err(MappingMismatch);
    }
    Ok(mappings[0].ok_or(MappingMismatch)?.virtual_start().pml4_index())
}

fn check_detached_mmio_table(
    store: &impl PageTableStore,
    table: PhysAddr,
    level: u32,
    prefix: u64,
    range: &core::ops::Range<u64>,
    expected_leaf: &impl Fn(u64) -> Result<u64, PageTableBuildError>,
    table_outside_mmio: &impl Fn(PhysAddr) -> bool,
    accessed: u64,
) -> Result<(), PageTableBuildError> {
    use PageTableBuildError::{MappingMismatch, PhysicalAlias};
    if !table_outside_mmio(table) {
        return Err(PhysicalAlias);
    }
    let span = 1 << (12 + (level - 1) * 9);
    for index in 0..512 {
        let start = prefix + index as u64 * span;
        let entry = store.read(table, index)?;
        if start >= range.end || start + span <= range.start {
            if entry != 0 {
                return Err(MappingMismatch);
            }
        } else if level == 1 {
            if entry & !accessed != expected_leaf(start)? {
                return Err(MappingMismatch);
            }
        } else {
            let child = PhysAddr::new(entry & ADDRESS_MASK).map_err(|_| MappingMismatch)?;
            if child.get() == 0 || entry & !accessed != PageTableEntry::table(child, false)
                .map_err(PageTableBuildError::Page)?.bits()
            {
                return Err(MappingMismatch);
            }
            check_detached_mmio_table(
                store, child, level - 1, start, range, expected_leaf, table_outside_mmio, accessed,
            )?;
        }
    }
    Ok(())
}

fn verify_vacant_boot_window_from_store<S: PageTableStore>(
    store: &S,
    root: PhysAddr,
    expected_root: PhysAddr,
    slot: usize,
    mappings: impl Iterator<Item = Mapping>,
) -> Result<(), PageTableBuildError> {
    if root != expected_root || !(256..512).contains(&slot) {
        return Err(PageTableBuildError::MappingMismatch);
    }
    if store.read(root, slot)? != 0 {
        return Err(PageTableBuildError::AlreadyMapped);
    }
    for mapping in mappings {
        verify_physical_coverage_from_store(
            store, root, mapping.physical_start(), mapping.pages(), None,
        )?;
    }
    Ok(())
}

fn verify_passive_pci_mapping_from_store<S: PageTableStore>(
    store: &S,
    root: PhysAddr,
    expected_root: PhysAddr,
    expected_page: PhysAddr,
    mapping: Mapping,
) -> Result<(), PageTableBuildError> {
    if root != expected_root
        || mapping.pages() != 1
        || mapping.physical_start() != expected_page
        || mapping.permissions() != PagePermissions::KERNEL_MMIO_READ
    {
        return Err(PageTableBuildError::MappingMismatch);
    }
    verify_read_only_mmio_from_store(store, root, mapping)
}

fn verify_read_only_mmio_from_store<S: PageTableStore>(
    store: &S,
    root: PhysAddr,
    mapping: Mapping,
) -> Result<(), PageTableBuildError> {
    if mapping.permissions() != PagePermissions::KERNEL_MMIO_READ {
        return Err(PageTableBuildError::MappingMismatch);
    }
    verify_exclusive_mapping_from_store(store, root, mapping)
}

fn verify_exclusive_mapping_from_store<S: PageTableStore>(
    store: &S,
    root: PhysAddr,
    mapping: Mapping,
) -> Result<(), PageTableBuildError> {
    verify_physical_coverage_from_store(store, root, mapping.physical_start(), mapping.pages(), Some(mapping))?;
    verify_active_mapping_from_store(store, root, root, mapping)
}

fn verify_boot_idt_from_store(
    store: &impl PageTableStore,
    root: PhysAddr,
    expected_root: PhysAddr,
    expected_idt: VirtAddr,
    expected_frame: PhysAddr,
    idtr: [u8; 10],
    cr0: u64,
) -> Result<(), PageTableBuildError> {
    let limit = u16::from_le_bytes([idtr[0], idtr[1]]);
    let base = u64::from_le_bytes(idtr[2..].try_into().unwrap());
    const CR0_WRITE_PROTECT: u64 = 1 << 16;
    if cr0 & CR0_WRITE_PROTECT == 0
        || root != expected_root
        || base != expected_idt.get()
        || !base.is_multiple_of(PAGE_SIZE)
        || u64::from(limit) + 1 != PAGE_SIZE
        || base < 0xffff_8000_0000_0000
    {
        return Err(PageTableBuildError::MappingMismatch);
    }
    let mapping = Mapping::new(expected_idt, expected_frame, 1, PagePermissions::KERNEL_READ_WRITE)
        .map_err(|_| PageTableBuildError::MappingMismatch)?;
    verify_exclusive_mapping_from_store(store, root, mapping)
}

fn verify_boot_host_table_arena_from_store<S: PageTableStore>(
    store: &S,
    root: PhysAddr,
    expected_root: PhysAddr,
    arena: MemoryRegion,
) -> Result<(), PageTableBuildError> {
    if root != expected_root
        || arena.kind() != MemoryKind::BootHostTables
        || arena.start().get() < 0x10000
        || arena.pages() > 256
        || arena.end() > (1 << 47)
    {
        return Err(PageTableBuildError::MappingMismatch);
    }
    let mapping = Mapping::new(
        VirtAddr::new(arena.start().get()).map_err(PageTableBuildError::Page)?,
        arena.start(),
        arena.pages(),
        PagePermissions::KERNEL_LOW_READ_WRITE,
    )
    .map_err(|_| PageTableBuildError::MappingMismatch)?;
    verify_exclusive_mapping_from_store(store, root, mapping)
}

fn verify_boot_retained_envelope_from_store(
    store: &impl PageTableStore,
    root: PhysAddr,
    expected_root: PhysAddr,
    envelope: RetainedBootEnvelope,
) -> Result<(), PageTableBuildError> {
    let physical = envelope.artifact_physical();
    if root != expected_root || physical.get() >= (1 << 47) {
        return Err(PageTableBuildError::MappingMismatch);
    }
    let mapping = Mapping::new(
        VirtAddr::new(physical.get()).map_err(PageTableBuildError::Page)?,
        physical,
        envelope.artifact_length().div_ceil(PAGE_SIZE),
        PagePermissions::KERNEL_LOW_READ,
    ).map_err(|_| PageTableBuildError::MappingMismatch)?;
    verify_exclusive_mapping_from_store(store, root, mapping)
}

fn verify_boot_private_mappings_from_store<S: PageTableStore>(
    store: &S,
    root: PhysAddr,
    expected_root: PhysAddr,
    mappings: [Mapping; 4],
) -> Result<(), PageTableBuildError> {
    if root != expected_root {
        return Err(PageTableBuildError::MappingMismatch);
    }
    for mapping in mappings {
        if mapping.permissions() != PagePermissions::KERNEL_READ_WRITE {
            return Err(PageTableBuildError::MappingMismatch);
        }
        verify_exclusive_mapping_from_store(store, root, mapping)?;
    }
    Ok(())
}

fn verify_physical_coverage_from_store<S: PageTableStore>(
    store: &S,
    root: PhysAddr,
    start: PhysAddr,
    pages: u64,
    mapping: Option<Mapping>,
) -> Result<(), PageTableBuildError> {
    let physical_start = start.get();
    let physical_end = pages.checked_mul(PAGE_SIZE)
        .filter(|&bytes| bytes != 0)
        .and_then(|bytes| physical_start.checked_add(bytes))
        .filter(|&end| end <= (1u64 << 52))
        .ok_or(PageTableBuildError::AddressOverflow)?;
    let mut budget = BOOT_ALIAS_MAX_TABLES;
    fn scan(
        store: &impl PageTableStore,
        table: PhysAddr,
        level: u32,
        virtual_prefix: u64,
        mapping: Option<Mapping>,
        physical: core::ops::Range<u64>,
        budget: &mut usize,
    ) -> Result<(), PageTableBuildError> {
        if physical.contains(&table.get()) {
            return Err(PageTableBuildError::PhysicalAlias);
        }
        *budget = budget
            .checked_sub(1)
            .ok_or(PageTableBuildError::AliasWalkLimit)?;
        let shift = 12 + (level - 1) * 9;
        for index in 0..512 {
            let entry = store.read(table, index)?;
            if entry & 1 == 0 {
                continue;
            }
            let va = virtual_prefix | ((index as u64) << shift);
            let frame = entry & ADDRESS_MASK;
            if level > 1 {
                // Boot hierarchies contain only 4 KiB leaves. Fail closed
                // instead of accidentally skipping a large-page alias.
                if entry & (1 << 7) != 0 || entry & !((1 << 63) | 0xfff | ADDRESS_MASK) != 0 {
                    return Err(PageTableBuildError::InvalidIntermediate);
                }
                let child =
                    PhysAddr::new(frame).map_err(|_| PageTableBuildError::InvalidIntermediate)?;
                scan(
                    store,
                    child,
                    level - 1,
                    va,
                    mapping,
                    physical.clone(),
                    budget,
                )?;
            } else if physical.contains(&frame) {
                let canonical = (((va << 16) as i64) >> 16) as u64;
                let mapping = mapping.ok_or(PageTableBuildError::PhysicalAlias)?;
                let expected = mapping.virtual_start()
                    .get()
                    .checked_add(frame - physical.start)
                    .ok_or(PageTableBuildError::AddressOverflow)?;
                if canonical != expected {
                    return Err(PageTableBuildError::PhysicalAlias);
                }
                // The leaf must retain its declared protection even if a
                // parent permission is subsequently relaxed.
                let frame = PhysAddr::new(frame).map_err(|_| PageTableBuildError::MappingMismatch)?;
                let expected = PageTableEntry::leaf(frame, mapping.permissions())
                    .map_err(PageTableBuildError::Page)?
                    .bits();
                if entry & !LEAF_ACCESSED_DIRTY != expected {
                    return Err(PageTableBuildError::MappingMismatch);
                }
            }
        }
        Ok(())
    }
    scan(
        store,
        root,
        4,
        0,
        mapping,
        physical_start..physical_end,
        &mut budget,
    )
}

fn invalidate_mapping(mapping: Mapping) -> Result<(), PageTableBuildError> {
    for page in 0..mapping.pages() {
        let address = mapping
            .virtual_start()
            .get()
            .checked_add(
                page.checked_mul(PAGE_SIZE)
                    .ok_or(PageTableBuildError::AddressOverflow)?,
            )
            .ok_or(PageTableBuildError::AddressOverflow)?;
        unsafe { asm!("invlpg [{}]", in(reg) address, options(nostack, preserves_flags)) };
    }
    Ok(())
}

fn mapping_page(mapping: Mapping, page: u64) -> Result<(VirtAddr, PhysAddr), PageTableBuildError> {
    let offset = page
        .checked_mul(PAGE_SIZE)
        .ok_or(PageTableBuildError::AddressOverflow)?;
    let virtual_address = mapping
        .virtual_start()
        .get()
        .checked_add(offset)
        .ok_or(PageTableBuildError::AddressOverflow)?;
    let physical_address = mapping
        .physical_start()
        .get()
        .checked_add(offset)
        .ok_or(PageTableBuildError::AddressOverflow)?;
    Ok((
        VirtAddr::new(virtual_address).map_err(PageTableBuildError::Page)?,
        PhysAddr::new(physical_address).map_err(|_| PageTableBuildError::AddressOverflow)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FrameAllocator, MemoryKind, MemoryMap, MemoryRegion, OwnedInactiveTableReservation};

    #[repr(C, align(4096))]
    struct IdentityArena([[u64; 512]; 5]);

    struct Tables {
        pages: [[u64; 512]; 8],
        used: usize,
    }
    impl Tables {
        fn slot(frame: PhysAddr) -> Result<usize, PageTableBuildError> {
            let page = frame.get() / PAGE_SIZE;
            usize::try_from(page.checked_sub(1).ok_or(PageTableBuildError::Storage)?)
                .map_err(|_| PageTableBuildError::Storage)
        }
    }
    impl PageTableStore for Tables {
        fn allocate_zeroed(&mut self) -> Result<PhysAddr, PageTableBuildError> {
            if self.used == self.pages.len() {
                return Err(PageTableBuildError::Storage);
            }
            self.pages[self.used].fill(0);
            self.used += 1;
            PhysAddr::new(self.used as u64 * PAGE_SIZE).map_err(|_| PageTableBuildError::Storage)
        }
        fn read(&self, table: PhysAddr, index: usize) -> Result<u64, PageTableBuildError> {
            self.pages
                .get(Self::slot(table)?)
                .and_then(|page| page.get(index))
                .copied()
                .ok_or(PageTableBuildError::Storage)
        }
        fn write(
            &mut self,
            table: PhysAddr,
            index: usize,
            value: u64,
        ) -> Result<(), PageTableBuildError> {
            *self
                .pages
                .get_mut(Self::slot(table)?)
                .and_then(|page| page.get_mut(index))
                .ok_or(PageTableBuildError::Storage)? = value;
            Ok(())
        }
    }

    // These are owned host bytes indexed by the original allocator's numeric
    // reservation. They are not a native mapping of those physical frames.
    struct ReservedHostTables<'a> {
        owner: OwnedInactiveTableReservation<'a>,
        pages: [[u64; 512]; 8],
        used: usize,
    }

    impl ReservedHostTables<'_> {
        fn slot(&self, table: PhysAddr) -> Result<usize, PageTableBuildError> {
            let offset = table.get().checked_sub(self.owner.physical_base().get())
                .ok_or(PageTableBuildError::Storage)?;
            if !offset.is_multiple_of(PAGE_SIZE) {
                return Err(PageTableBuildError::Storage);
            }
            let slot = usize::try_from(offset / PAGE_SIZE).map_err(|_| PageTableBuildError::Storage)?;
            if slot >= self.used {
                return Err(PageTableBuildError::Storage);
            }
            Ok(slot)
        }
    }

    impl PageTableStore for ReservedHostTables<'_> {
        fn allocate_zeroed(&mut self) -> Result<PhysAddr, PageTableBuildError> {
            if self.used >= usize::from(self.owner.pages()) || self.used >= self.pages.len() {
                return Err(PageTableBuildError::Storage);
            }
            let address = self.owner.physical_base().get() + self.used as u64 * PAGE_SIZE;
            self.pages[self.used].fill(0);
            self.used += 1;
            PhysAddr::new(address).map_err(|_| PageTableBuildError::Storage)
        }

        fn read(&self, table: PhysAddr, index: usize) -> Result<u64, PageTableBuildError> {
            self.pages.get(self.slot(table)?).and_then(|page| page.get(index))
                .copied().ok_or(PageTableBuildError::Storage)
        }

        fn write(&mut self, table: PhysAddr, index: usize, value: u64) -> Result<(), PageTableBuildError> {
            let slot = self.slot(table)?;
            *self.pages.get_mut(slot).and_then(|page| page.get_mut(index))
                .ok_or(PageTableBuildError::Storage)? = value;
            Ok(())
        }
    }

    #[test]
    fn fresh_owned_host_arena_retains_capacity_refusal_and_leaves_loader_bytes_untouched() {
        // These two arrays own distinct hosted memory. Their numeric frames
        // model page-table indices, not native physical authority.
        let mut loader_bytes = [[0u64; 512]; 8];
        loader_bytes[0][0] = 0xabc;
        let fresh_store = Tables {
            pages: [[0; 512]; 8],
            used: 0,
        };
        let mut fresh = match PageTableBuilder::new_retaining(fresh_store) {
            Ok(builder) => builder,
            Err(_) => panic!("owned fresh arena has root capacity"),
        };
        assert_eq!(fresh.root(), PhysAddr::new(PAGE_SIZE).unwrap());
        fresh
            .map_page(
                VirtAddr::new(0x4000).unwrap(),
                PhysAddr::new(0x9000).unwrap(),
                PagePermissions::USER_READ,
            )
            .unwrap();
        let owned_store = fresh.into_store();
        assert_eq!(owned_store.used, 4);
        assert_eq!(loader_bytes[0][0], 0xabc);

        let mut full = Tables {
            pages: [[0; 512]; 8],
            used: 8,
        };
        full.pages[0][0] = 0xdef;
        let refused = match PageTableBuilder::new_retaining(full) {
            Ok(_) => panic!("full arena cannot issue a new root"),
            Err(refused) => refused,
        };
        assert_eq!(refused.error(), PageTableBuildError::Storage);
        let original = refused.into_store();
        assert_eq!(original.used, 8);
        assert_eq!(original.pages[0][0], 0xdef);
        assert_eq!(loader_bytes[0][0], 0xabc);
    }

    #[test]
    fn inactive_fresh_set_exposes_only_complete_root_and_retains_partial_store() {
        let mut loader_bytes = [[0u64; 512]; 8];
        loader_bytes[0][0] = 0xabc;
        let mapping = |virtual_address, physical_address| {
            Mapping::new(
                VirtAddr::new(virtual_address).unwrap(),
                PhysAddr::new(physical_address).unwrap(),
                1,
                PagePermissions::USER_READ,
            )
            .unwrap()
        };
        let first = mapping(0x4000, 0x90_000);
        let second = mapping(0x80_0000_0000, 0x91_000);
        let exact_last = mapping(0x20_0000, 0x92_000);
        let exhausted_last = mapping(0x100_0000_0000, 0x93_000);
        let fresh_store = || Tables {
            pages: [[0; 512]; 8],
            used: 0,
        };

        let complete = match PageTableBuilder::prepare_inactive_set(
            fresh_store(),
            &[first, second, exact_last],
        ) {
            Ok(complete) => complete,
            Err(_) => panic!("exactly eight owned tables must fit"),
        };
        assert_eq!(complete.root(), PhysAddr::new(PAGE_SIZE).unwrap());
        let complete_store = complete.into_store();
        assert_eq!(complete_store.used, 8);
        assert_eq!(loader_bytes[0][0], 0xabc);

        let refused = match PageTableBuilder::prepare_inactive_set(
            fresh_store(),
            &[first, second, exhausted_last],
        ) {
            Ok(_) => panic!("partial third mapping must not publish a root"),
            Err(refused) => refused,
        };
        assert_eq!(refused.error(), PageTableBuildError::Storage);
        let partial_store = refused.into_store();
        assert_eq!(partial_store.used, 8);
        assert_ne!(partial_store.pages[0][0], 0);
        assert_ne!(partial_store.pages[0][1], 0);
        assert_ne!(partial_store.pages[0][2], 0);
        assert_eq!(loader_bytes[0][0], 0xabc);

        let over_bound = [first; 9];
        let refused = match PageTableBuilder::prepare_inactive_set(fresh_store(), &over_bound) {
            Ok(_) => panic!("mapping count must stay bounded"),
            Err(refused) => refused,
        };
        assert_eq!(refused.error(), PageTableBuildError::Storage);
        assert_eq!(refused.into_store().used, 0);
    }

    #[test]
    fn issuing_allocator_stays_with_inactive_build_through_success_and_late_refusal() {
        let region = |start, pages, kind| {
            MemoryRegion::new(PhysAddr::new(start).unwrap(), pages, kind).unwrap()
        };
        let regions = [
            region(0x1000, 2, MemoryKind::BootHostTables),
            region(0x3000, 17, MemoryKind::Free),
            region(0x14000, 1, MemoryKind::Reserved),
        ];
        let allocator = FrameAllocator::new(MemoryMap::new(&regions).unwrap());
        let allocator = match allocator.reserve_inactive_tables_owned(18) {
            Ok(_) => panic!("oversized reservation must refuse"),
            Err((allocator, crate::MemoryError::OutOfMemory)) => allocator,
            Err(_) => panic!("unexpected reservation error"),
        };
        let mapping = |virtual_address, physical_address| {
            Mapping::new(
                VirtAddr::new(virtual_address).unwrap(),
                PhysAddr::new(physical_address).unwrap(),
                1,
                PagePermissions::USER_READ,
            ).unwrap()
        };
        let first = mapping(0x4000, 0x90_000);
        let second = mapping(0x80_0000_0000, 0x91_000);
        let exact_last = mapping(0x20_0000, 0x92_000);
        let exhausted_last = mapping(0x100_0000_0000, 0x93_000);
        let mut loader_bytes = [[0u64; 512]; 8];
        loader_bytes[0][0] = 0xabc;

        let original = match allocator.reserve_inactive_tables_owned(8) {
            Ok(owner) => owner,
            Err(_) => panic!("the original exact-fit reservation must succeed"),
        };
        assert_eq!(original.physical_base().get(), 0x3000);
        let store = ReservedHostTables { owner: original, pages: [[0; 512]; 8], used: 0 };
        let complete = match PageTableBuilder::prepare_inactive_set(store, &[first, second, exact_last]) {
            Ok(complete) => complete,
            Err(_) => panic!("the complete inactive set must fit"),
        };
        assert_eq!(complete.root().get(), 0x3000);
        let completed_store = complete.into_store();
        assert_eq!(completed_store.used, 8);
        assert_eq!(loader_bytes[0][0], 0xabc);

        let allocator = completed_store.owner.into_allocator();
        let next = match allocator.reserve_inactive_tables_owned(8) {
            Ok(owner) => owner,
            Err(_) => panic!("the second reservation must use the original allocator"),
        };
        assert_eq!(next.physical_base().get(), 0xb000);
        let store = ReservedHostTables { owner: next, pages: [[0; 512]; 8], used: 0 };
        let refused = match PageTableBuilder::prepare_inactive_set(store, &[first, second, exhausted_last]) {
            Ok(_) => panic!("late exhaustion must not expose a root"),
            Err(refused) => refused,
        };
        assert_eq!(refused.error(), PageTableBuildError::Storage);
        let partial_store = refused.into_store();
        assert_eq!(partial_store.used, 8);
        assert_ne!(partial_store.pages[0][2], 0);
        assert_eq!(loader_bytes[0][0], 0xabc);
        let mut allocator = partial_store.owner.into_allocator();
        assert_eq!(allocator.allocate().unwrap().get(), 0x13000);
        assert_eq!(allocator.allocate(), Err(crate::MemoryError::OutOfMemory));
    }

    #[test]
    fn builds_hardware_tables_and_rejects_duplicate_leaves() {
        let store = Tables {
            pages: [[0; 512]; 8],
            used: 0,
        };
        let mut builder = PageTableBuilder::new(store).unwrap();
        let address = VirtAddr::new(0x4000).unwrap();
        builder
            .map_page(
                address,
                PhysAddr::new(0x9000).unwrap(),
                PagePermissions::USER_READ_EXECUTE,
            )
            .unwrap();
        assert_eq!(
            builder.map_page(
                address,
                PhysAddr::new(0xa000).unwrap(),
                PagePermissions::USER_READ
            ),
            Err(PageTableBuildError::AlreadyMapped)
        );
        let store = builder.store();
        let pml4 = store.read(builder.root(), address.pml4_index()).unwrap();
        assert_ne!(pml4 & (1 << 2), 0);
        let pdpt = store
            .read(
                PhysAddr::new(pml4 & ADDRESS_MASK).unwrap(),
                address.pdpt_index(),
            )
            .unwrap();
        let directory = store
            .read(
                PhysAddr::new(pdpt & ADDRESS_MASK).unwrap(),
                address.directory_index(),
            )
            .unwrap();
        let leaf = store
            .read(
                PhysAddr::new(directory & ADDRESS_MASK).unwrap(),
                address.table_index(),
            )
            .unwrap();
        assert_eq!(leaf & ADDRESS_MASK, 0x9000);
        assert_eq!(leaf & (1 << 63), 0);
        assert_eq!(leaf & (1 << 1), 0);
    }

    #[test]
    fn preallocated_store_zeros_and_confines_issued_tables() {
        let mut arena = IdentityArena([[u64::MAX; 512]; 5]);
        let base = PhysAddr::new(arena.0.as_mut_ptr() as u64).unwrap();
        let store = unsafe { PreallocatedPageTableStore::new(base, 4) }.unwrap();
        let mut builder = PageTableBuilder::new(store).unwrap();
        builder
            .map_page(
                VirtAddr::new(0x4000).unwrap(),
                PhysAddr::new(0x20_0000).unwrap(),
                PagePermissions::USER_READ_EXECUTE,
            )
            .unwrap();
        assert_eq!(builder.store().allocated_pages(), 4);
        assert_eq!(arena.0[0][511], 0);
        assert_eq!(arena.0[4][0], u64::MAX);
        let mut store = builder.into_store();
        assert_eq!(store.allocate_zeroed(), Err(PageTableBuildError::Storage));
        assert_eq!(
            store.read(PhysAddr::new(base.get() + 4 * PAGE_SIZE).unwrap(), 0),
            Err(PageTableBuildError::Storage)
        );
        assert_eq!(
            store.write(PhysAddr::new(base.get() + 4 * PAGE_SIZE).unwrap(), 0, 0),
            Err(PageTableBuildError::Storage)
        );
    }

    #[test]
    fn accounted_page_table_arena_charges_full_capacity_until_safe_release() {
        let mut arena = IdentityArena([[u64::MAX; 512]; 5]);
        let base = PhysAddr::new(arena.0.as_mut_ptr() as u64).unwrap();
        let mut memory = MemoryPoolTable::<1, 1>::new(24).unwrap();
        let mut authorities = CapabilitySpace::<3>::new();
        let pool_rights = Rights::ALLOCATE.union(Rights::INSPECT);
        let (pool, pool_capability) = memory
            .create_root(4, 1, 0, pool_rights, &mut authorities)
            .unwrap();
        let store = unsafe {
            AccountedPreallocatedPageTableStore::new(
                base,
                4,
                pool,
                pool_capability,
                &mut memory,
                &mut authorities,
            )
        }
        .unwrap();
        assert_eq!(store.committed_pages(), 4);
        assert_eq!(memory.object_pool(store.charge()), Ok(pool));
        let mut builder = PageTableBuilder::new(store).unwrap();
        builder
            .map_page(
                VirtAddr::new(0x4000).unwrap(),
                PhysAddr::new(0x20_0000).unwrap(),
                PagePermissions::USER_READ_EXECUTE,
            )
            .unwrap();
        assert_eq!(builder.store().allocated_pages(), 4);
        assert_eq!(
            memory
                .usage(pool, pool_capability, &authorities)
                .unwrap()
                .committed_pages(),
            4
        );
        let store = builder.into_store();
        assert!(matches!(
            unsafe { store.release(&mut memory, &mut authorities) },
            Ok(4)
        ));
        assert_eq!(
            memory
                .usage(pool, pool_capability, &authorities)
                .unwrap()
                .committed_pages(),
            0
        );
    }

    #[test]
    fn page_table_arena_exhaustion_never_publishes_an_uncharged_store() {
        let mut arena = IdentityArena([[u64::MAX; 512]; 5]);
        let base = PhysAddr::new(arena.0.as_mut_ptr() as u64).unwrap();
        let mut memory = MemoryPoolTable::<1, 1>::new(25).unwrap();
        let mut authorities = CapabilitySpace::<3>::new();
        let pool_rights = Rights::ALLOCATE.union(Rights::INSPECT);
        let (pool, pool_capability) = memory
            .create_root(3, 1, 0, pool_rights, &mut authorities)
            .unwrap();
        assert!(matches!(
            unsafe {
                AccountedPreallocatedPageTableStore::new(
                    base,
                    4,
                    pool,
                    pool_capability,
                    &mut memory,
                    &mut authorities,
                )
            },
            Err(AccountedPageTableStoreError::Memory(
                MemoryResourceError::PoolExhausted
            ))
        ));
        assert_eq!(
            memory
                .usage(pool, pool_capability, &authorities)
                .unwrap()
                .committed_pages(),
            0
        );
        assert!(arena.0.iter().flatten().all(|entry| *entry == u64::MAX));
    }

    #[test]
    fn fresh_root_copies_only_valid_supervisor_upper_half() {
        let mut source = Tables {
            pages: [[0; 512]; 8],
            used: 0,
        };
        let source_root = source.allocate_zeroed().unwrap();
        let kernel_entry = PageTableEntry::table(PhysAddr::new(0x20_0000).unwrap(), false)
            .unwrap()
            .bits();
        source.write(source_root, 300, kernel_entry).unwrap();
        let destination = Tables {
            pages: [[u64::MAX; 512]; 8],
            used: 0,
        };
        let builder =
            PageTableBuilder::new_with_supervisor_half_from(destination, &source, source_root)
                .unwrap();
        assert_eq!(builder.store().read(builder.root(), 255), Ok(0));
        assert_eq!(builder.store().read(builder.root(), 300), Ok(kernel_entry));

        source
            .write(source_root, 300, kernel_entry | (1 << 2))
            .unwrap();
        let destination = Tables {
            pages: [[0; 512]; 8],
            used: 0,
        };
        assert!(matches!(
            PageTableBuilder::new_with_supervisor_half_from(destination, &source, source_root),
            Err(PageTableBuildError::InvalidIntermediate)
        ));
    }

    #[test]
    fn supervisor_clone_is_private_and_retains_low_identity_mapping() {
        let source_store = Tables {
            pages: [[0; 512]; 8],
            used: 0,
        };
        let address = VirtAddr::new(0x20_0000).unwrap();
        let mapping = Mapping::new(
            address,
            PhysAddr::new(0x20_0000).unwrap(),
            1,
            PagePermissions::KERNEL_LOW_READ_EXECUTE,
        )
        .unwrap();
        let mut source = PageTableBuilder::new(source_store).unwrap();
        source.map(mapping).unwrap();
        let source_root = source.root();
        let source_store = source.into_store();
        let mut destination = Tables {
            pages: [[0; 512]; 8],
            used: 0,
        };
        let cloned_root =
            clone_supervisor_table(&mut destination, &source_store, source_root, 4).unwrap();
        let cloned = PageTableBuilder::from_existing_root(destination, cloned_root);
        let (table, index) = cloned.leaf_location(address).unwrap();
        assert_eq!(
            cloned.store().read(table, index).unwrap() & ADDRESS_MASK,
            0x20_0000
        );
    }

    #[test]
    fn protection_requires_exact_old_mapping_before_any_write() {
        let store = Tables {
            pages: [[0; 512]; 8],
            used: 0,
        };
        let mut builder = PageTableBuilder::new(store).unwrap();
        let mapping = Mapping::new(
            VirtAddr::new(0x8000).unwrap(),
            PhysAddr::new(0x8000).unwrap(),
            1,
            PagePermissions::KERNEL_LOW_READ_WRITE,
        )
        .unwrap();
        builder.map(mapping).unwrap();
        let root = builder.root();
        let mut store = builder.into_store();
        let address = mapping.virtual_start();
        let pml4 =
            PhysAddr::new(store.read(root, address.pml4_index()).unwrap() & ADDRESS_MASK).unwrap();
        let pdpt =
            PhysAddr::new(store.read(pml4, address.pdpt_index()).unwrap() & ADDRESS_MASK).unwrap();
        let directory =
            PhysAddr::new(store.read(pdpt, address.directory_index()).unwrap() & ADDRESS_MASK)
                .unwrap();
        let leaf = store.read(directory, address.table_index()).unwrap();
        store
            .write(directory, address.table_index(), leaf | LEAF_ACCESSED_DIRTY)
            .unwrap();
        let mut builder = PageTableBuilder::from_existing_root(store, root);
        builder
            .protect(mapping, PagePermissions::KERNEL_LOW_READ_EXECUTE)
            .unwrap();
        assert_eq!(
            builder.protect(mapping, PagePermissions::KERNEL_LOW_READ_EXECUTE),
            Err(PageTableBuildError::MappingMismatch)
        );
        let executable = Mapping::new(
            VirtAddr::new(0x8000).unwrap(),
            PhysAddr::new(0x8000).unwrap(),
            1,
            PagePermissions::KERNEL_LOW_READ_EXECUTE,
        )
        .unwrap();
        assert_eq!(
            builder.protect(executable, PagePermissions::KERNEL_LOW_READ_WRITE),
            Ok(())
        );
        assert_eq!(builder.unmap_exact(mapping), Ok(()));
        assert_eq!(builder.verify_unmapped(mapping), Ok(()));
        assert_eq!(
            builder.unmap_exact(mapping),
            Err(PageTableBuildError::NotMapped)
        );

        let user = Mapping::new(
            VirtAddr::new(0xa000).unwrap(),
            PhysAddr::new(0xa000).unwrap(),
            1,
            PagePermissions::USER_READ_WRITE,
        )
        .unwrap();
        builder.map(user).unwrap();
        assert_eq!(
            builder.protect(user, PagePermissions::USER_MMIO_READ_WRITE),
            Err(PageTableBuildError::MappingMismatch)
        );
        assert_eq!(
            builder.protect(user, PagePermissions::KERNEL_LOW_READ_WRITE),
            Err(PageTableBuildError::MappingMismatch)
        );
        assert_eq!(builder.verify_mapped(user), Ok(()));
    }

    #[test]
    fn exact_mapping_rejects_device_cache_selector_substitution() {
        let store = Tables {
            pages: [[0; 512]; 8],
            used: 0,
        };
        let mut builder = PageTableBuilder::new(store).unwrap();
        let device = Mapping::new(
            VirtAddr::new(0x9000).unwrap(),
            PhysAddr::new(0x40_0000).unwrap(),
            1,
            PagePermissions::USER_MMIO_READ_WRITE,
        )
        .unwrap();
        builder.map(device).unwrap();
        let (table, index) = builder.leaf_location(device.virtual_start()).unwrap();
        let substituted =
            builder.store().read(table, index).unwrap() & !LEAF_DEVICE_PAT_INDEX_THREE;
        builder.store.write(table, index, substituted).unwrap();

        assert_eq!(
            builder.verify_mapped(device),
            Err(PageTableBuildError::MappingMismatch)
        );
        let ordinary = Mapping::new(
            device.virtual_start(),
            device.physical_start(),
            device.pages(),
            PagePermissions::USER_READ_WRITE,
        )
        .unwrap();
        assert_eq!(builder.verify_mapped(ordinary), Ok(()));
    }

    #[test]
    fn inactive_backend_installs_only_exact_task_local_device_pages() {
        let store = Tables {
            pages: [[0; 512]; 8],
            used: 0,
        };
        let builder = PageTableBuilder::new(store).unwrap();
        let target = ObjectId(0x7100);
        // SAFETY: the mock hierarchy is exclusively owned and unreachable,
        // and `target` is its exact test address-space identity.
        let mut backend = unsafe { InactivePageTableMappingBackend::new(builder, target) };
        let virtual_start = VirtAddr::new(0x20_0000).unwrap();
        let physical_start = PhysAddr::new(0x40_0000).unwrap();
        assert_eq!(backend.target(), target);
        assert_eq!(
            // SAFETY: this is an unreachable modeled root with the test's
            // assumed UC PAT3 layout and no other physical mappings.
            unsafe {
                backend.install_user_device_rw_nx(
                    ObjectId(0x7101),
                    virtual_start,
                    physical_start,
                    2,
                )
            },
            Err(InactivePageTableMappingError::WrongTarget)
        );
        // SAFETY: this is an unreachable modeled root with the test's assumed
        // UC PAT3 layout and no other physical mappings.
        unsafe {
            backend
                .install_user_device_rw_nx(target, virtual_start, physical_start, 2)
                .unwrap()
        };
        let expected = Mapping::new(
            virtual_start,
            physical_start,
            2,
            PagePermissions::USER_MMIO_READ_WRITE,
        )
        .unwrap();
        assert_eq!(backend.builder.verify_mapped(expected), Ok(()));
        assert_eq!(
            // SAFETY: the same modeled PAT and alias assumptions remain live.
            unsafe { backend.install_user_device_rw_nx(target, virtual_start, physical_start, 2) },
            Err(InactivePageTableMappingError::PageTable(
                PageTableBuildError::AlreadyMapped
            ))
        );
        backend
            .remove_user_device_rw_nx(target, virtual_start, physical_start, 2)
            .unwrap();
        assert_eq!(backend.builder.verify_unmapped(expected), Ok(()));
    }

    #[test]
    fn active_leaf_decode_rejects_partial_device_selector() {
        let frame = PhysAddr::new(0x40_0000).unwrap();
        let device = PageTableEntry::leaf(frame, PagePermissions::USER_MMIO_READ_WRITE)
            .unwrap()
            .bits();
        let decoded = decode_leaf_entry(device).unwrap().unwrap();
        assert_eq!(decoded.physical(), frame);
        assert!(decoded.writable());
        assert!(decoded.user());
        assert!(!decoded.executable());
        assert!(decoded.device_pat_index_three());
        assert_eq!(
            validate_user_buffer_leaf(decoded, UserBufferAccess::Read),
            Err(UserBufferError::AccessDenied)
        );

        for partial in [device & !(1 << 3), device & !(1 << 4)] {
            assert_eq!(
                decode_leaf_entry(partial),
                Err(PageTableBuildError::MappingMismatch)
            );
        }
        let normal = PageTableEntry::leaf(frame, PagePermissions::USER_READ_WRITE)
            .unwrap()
            .bits();
        let normal = decode_leaf_entry(normal).unwrap().unwrap();
        assert!(!normal.device_pat_index_three());
        assert_eq!(
            validate_user_buffer_leaf(normal, UserBufferAccess::Write),
            Ok(())
        );

        let store = Tables {
            pages: [[0; 512]; 8],
            used: 0,
        };
        let mapping = Mapping::new(
            VirtAddr::new(0x20_0000).unwrap(),
            frame,
            1,
            PagePermissions::USER_MMIO_READ_WRITE,
        )
        .unwrap();
        let mut builder = PageTableBuilder::new(store).unwrap();
        builder.map(mapping).unwrap();
        let root = builder.root();
        let root_index = mapping.virtual_start().pml4_index();
        let parent = builder.store.read(root, root_index).unwrap();
        builder
            .store
            .write(root, root_index, parent & !((1 << 1) | (1 << 2)))
            .unwrap();
        let effective =
            active_leaf_from_store(builder.store(), builder.root(), mapping.virtual_start())
                .unwrap()
                .unwrap();
        assert!(!effective.writable());
        assert!(!effective.user());
        assert!(effective.device_pat_index_three());
    }

    #[test]
    fn absent_range_verification_rejects_any_live_leaf() {
        let store = Tables {
            pages: [[0; 512]; 8],
            used: 0,
        };
        let mut builder = PageTableBuilder::new(store).unwrap();
        let mapping = Mapping::new(
            VirtAddr::new(0x10_0000).unwrap(),
            PhysAddr::new(0x20_0000).unwrap(),
            2,
            PagePermissions::USER_READ_WRITE,
        )
        .unwrap();
        builder.map(mapping).unwrap();
        assert_eq!(builder.verify_mapped(mapping), Ok(()));
        let substituted = Mapping::new(
            mapping.virtual_start(),
            PhysAddr::new(0x30_0000).unwrap(),
            mapping.pages(),
            mapping.permissions(),
        )
        .unwrap();
        assert_eq!(
            builder.verify_mapped(substituted),
            Err(PageTableBuildError::MappingMismatch)
        );
        assert_eq!(
            builder.verify_unmapped(mapping),
            Err(PageTableBuildError::AlreadyMapped)
        );
        builder.unmap_exact(mapping).unwrap();
        assert_eq!(builder.verify_unmapped(mapping), Ok(()));
    }

    #[test]
    fn active_service_revoker_rejects_wrong_root_before_mutation() {
        assert!(interrupts_disabled(2));
        assert!(!interrupts_disabled(2 | (1 << 9)));
        let mut active = ActivePageTables {
            root: PhysAddr::new(0x1000).unwrap(),
        };
        let mapping = Mapping::new(
            VirtAddr::new(0x4000).unwrap(),
            PhysAddr::new(0x8000).unwrap(),
            1,
            PagePermissions::USER_READ_WRITE,
        )
        .unwrap();
        assert!(matches!(
            unsafe {
                ActiveServiceMappingRevoker::new(
                    &mut active,
                    PhysAddr::new(0x2000).unwrap(),
                    mapping,
                )
            },
            Err(ActiveMappingRevocationError::WrongRoot)
        ));
    }

    #[test]
    fn boot_dma_zeroes_the_complete_verified_extent_only() {
        let reservation = boot_dma_test_reservation();
        let virtual_start = VirtAddr::new(0xffff_9000_0000_0000).unwrap();
        let mapping = Mapping::new(
            virtual_start,
            reservation.physical_base(),
            2,
            PagePermissions::KERNEL_READ_WRITE,
        )
        .unwrap();
        let mut builder = PageTableBuilder::new(Tables {
            pages: [[0; 512]; 8],
            used: 0,
        })
        .unwrap();
        let installed = builder
            .install_boot_dma(reservation, virtual_start)
            .unwrap();
        let root = builder.root();
        let mut memory = [u64::MAX; 1026];
        let initialized =
            initialize_boot_dma_from_store(builder.store(), root, installed, |checked| {
                assert_eq!(checked, mapping);
                let backing = &mut memory[1..1025];
                // SAFETY: the test owns the writable aligned slice for its
                // full length, and the guard words lie outside the slice.
                unsafe { zero_boot_dma_words(backing.as_mut_ptr(), backing.len()) };
                Ok(())
            })
            .unwrap();
        assert_eq!(initialized.reservation().bytes(), 2 * PAGE_SIZE);
        assert_eq!(initialized.root(), root);
        assert_eq!(initialized.mapping(), mapping);
        assert!(memory[1..1025].iter().all(|&word| word == 0));
        assert_eq!(memory[0], u64::MAX);
        assert_eq!(memory[1025], u64::MAX);
    }

    #[test]
    fn boot_read_only_mmio_rejects_aliases_and_permission_mismatch() {
        let mut builder = PageTableBuilder::new(Tables {
            pages: [[0; 512]; 8],
            used: 0,
        })
        .unwrap();
        let virt = VirtAddr::new(0xffff_d900_0000_0000).unwrap();
        let phys = PhysAddr::new(0xfed9_0000).unwrap();
        let mapping = Mapping::new(virt, phys, 1, PagePermissions::KERNEL_MMIO_READ).unwrap();
        let verify = |builder: &PageTableBuilder<Tables>| {
            verify_read_only_mmio_from_store(builder.store(), builder.root(), mapping)
        };
        assert_eq!(verify(&builder), Err(PageTableBuildError::MappingMismatch));
        builder.map(mapping).unwrap();
        assert_eq!(verify(&builder), Ok(()));
        let root = builder.root();
        let (table, index) = builder.leaf_location(virt).unwrap();
        let mut store = builder.into_store();
        let bits = store.read(table, index).unwrap();
        store.write(table, index, bits | (1 << 1)).unwrap();
        assert_eq!(
            verify_read_only_mmio_from_store(&store, root, mapping),
            Err(PageTableBuildError::MappingMismatch)
        );
        store.write(table, index, bits).unwrap();
        let mut builder = PageTableBuilder::from_existing_root(store, root);
        builder
            .map_page(
                VirtAddr::new(virt.get() + PAGE_SIZE).unwrap(),
                phys,
                PagePermissions::KERNEL_READ_WRITE,
            )
            .unwrap();
        assert_eq!(verify(&builder), Err(PageTableBuildError::PhysicalAlias));
    }

    #[test]
    fn passive_pci_mapping_requires_the_prepared_root_and_exact_exclusive_read_only_leaf() {
        let mut builder = PageTableBuilder::new(Tables {
            pages: [[0; 512]; 8],
            used: 0,
        })
        .unwrap();
        let root = builder.root();
        let virt = VirtAddr::new(0xffff_d900_0000_0000).unwrap();
        let phys = PhysAddr::new(0xe00a_0000).unwrap();
        let other = PhysAddr::new(phys.get() + PAGE_SIZE).unwrap();
        let ro = PagePermissions::KERNEL_MMIO_READ;
        let exact = Mapping::new(virt, phys, 1, ro).unwrap();
        let verify = |store: &Tables, expected_root, proposal| {
            verify_passive_pci_mapping_from_store(store, root, expected_root, phys, proposal)
        };
        assert_eq!(verify(builder.store(), root, exact), Err(PageTableBuildError::MappingMismatch));
        builder.map(exact).unwrap();
        assert_eq!(verify(builder.store(), root, exact), Ok(()));
        for (expected_root, proposal) in [
            (other, exact),
            (root, Mapping::new(virt, phys, 2, ro).unwrap()),
            (root, Mapping::new(virt, other, 1, ro).unwrap()),
            (
                root,
                Mapping::new(virt, phys, 1, PagePermissions::KERNEL_HIGH_MMIO_READ_WRITE).unwrap(),
            ),
            (root, Mapping::new(virt, phys, 1, PagePermissions::KERNEL_READ).unwrap()),
        ] {
            assert_eq!(verify(builder.store(), expected_root, proposal), Err(PageTableBuildError::MappingMismatch));
        }
        let (table, index) = builder.leaf_location(virt).unwrap();
        let mut store = builder.into_store();
        let bits = store.read(table, index).unwrap();
        for changed in [bits | (1 << 1), bits & !(1 << 63), bits & !(1 << 4)] {
            store.write(table, index, changed).unwrap();
            assert_eq!(verify(&store, root, exact), Err(PageTableBuildError::MappingMismatch));
        }
        store.write(table, index, bits).unwrap();
        let mut builder = PageTableBuilder::from_existing_root(store, root);
        builder
            .map_page(VirtAddr::new(virt.get() + PAGE_SIZE).unwrap(), phys, ro)
            .unwrap();
        assert_eq!(verify(builder.store(), root, exact), Err(PageTableBuildError::PhysicalAlias));
    }

    #[test]
    fn boot_read_only_mmio_rejects_table_frames_and_unknown_large_leaves() {
        let mut store = Tables {
            pages: [[0; 512]; 8],
            used: 0,
        };
        let root = store.allocate_zeroed().unwrap();
        let pdpt = store.allocate_zeroed().unwrap();
        let virt = VirtAddr::new(0xffff_d900_0000_0000).unwrap();
        let aliased = Mapping::new(virt, pdpt, 1, PagePermissions::KERNEL_MMIO_READ).unwrap();
        store.write(root, 0, pdpt.get() | 0b11).unwrap();
        assert_eq!(
            verify_read_only_mmio_from_store(&store, root, aliased),
            Err(PageTableBuildError::PhysicalAlias)
        );
        store.write(pdpt, 0, 0x4000_0000 | 0x83).unwrap();
        let mapping = Mapping::new(
            virt,
            PhysAddr::new(0xfed9_0000).unwrap(),
            1,
            PagePermissions::KERNEL_MMIO_READ,
        )
        .unwrap();
        assert_eq!(
            verify_read_only_mmio_from_store(&store, root, mapping),
            Err(PageTableBuildError::InvalidIntermediate)
        );
    }

    #[test]
    fn unmapped_boot_range_rejects_alternate_leaves_and_table_frames() {
        let mut builder = PageTableBuilder::new(Tables {
            pages: [[0; 512]; 8],
            used: 0,
        }).unwrap();
        let start = PhysAddr::new(0x8120_0000).unwrap();
        let root = builder.root();
        let check = |store: &Tables, address, pages| {
            verify_physical_coverage_from_store(store, root, address, pages, None)
        };
        assert_eq!(check(builder.store(), start, 4), Ok(()));
        assert_eq!(check(builder.store(), start, 0), Err(PageTableBuildError::AddressOverflow));
        assert_eq!(check(builder.store(), root, 1), Err(PageTableBuildError::PhysicalAlias));
        let last = PhysAddr::new(start.get() + 3 * PAGE_SIZE).unwrap();
        let next = PhysAddr::new(start.get() + 4 * PAGE_SIZE).unwrap();
        let arbitrary = VirtAddr::new(0xffff_da00_0000_0000).unwrap();
        builder.map_page(arbitrary, last, PagePermissions::KERNEL_READ).unwrap();
        assert_eq!(check(builder.store(), start, 4), Err(PageTableBuildError::PhysicalAlias));
        assert_eq!(check(builder.store(), start, 3), Ok(()));
        assert_eq!(check(builder.store(), next, 1), Ok(()));
        let (table, _) = builder.leaf_location(arbitrary).unwrap();
        assert_eq!(check(builder.store(), table, 1), Err(PageTableBuildError::PhysicalAlias));
        let mut store = builder.into_store();
        let pdpt = PhysAddr::new(store.read(root, ((arbitrary.get() >> 39) & 511) as usize).unwrap() & ADDRESS_MASK).unwrap();
        store.write(pdpt, 0, 0x8000_0000 | 0x83).unwrap();
        assert_eq!(check(&store, start, 4), Err(PageTableBuildError::InvalidIntermediate));
    }

    fn boot_dma_test_reservation() -> BootDmaReservation {
        use crate::{FrameAllocator, MemoryKind, MemoryMap, MemoryRegion};

        let memory =
            [MemoryRegion::new(PhysAddr::new(0x40_0000).unwrap(), 2, MemoryKind::Free).unwrap()];
        FrameAllocator::new(MemoryMap::new(&memory).unwrap())
            .reserve_boot_dma(2, 32)
            .unwrap()
    }

    #[test]
    fn boot_dma_rejects_bad_root_or_later_leaf_before_any_clear() {
        let virtual_start = VirtAddr::new(0xffff_9000_0000_0000).unwrap();
        for case in 0..5 {
            let reservation = boot_dma_test_reservation();
            let physical_start = reservation.physical_base();
            let mut builder = PageTableBuilder::new(Tables {
                pages: [[0; 512]; 8],
                used: 0,
            })
            .unwrap();
            builder
                .map(
                    Mapping::new(
                        virtual_start,
                        physical_start,
                        1,
                        PagePermissions::KERNEL_READ_WRITE,
                    )
                    .unwrap(),
                )
                .unwrap();
            if case != 0 {
                let second_physical =
                    PhysAddr::new(physical_start.get() + if case == 1 { 3 } else { 1 } * PAGE_SIZE)
                        .unwrap();
                let second_permissions = match case {
                    2 => PagePermissions::KERNEL_READ,
                    3 => PagePermissions::KERNEL_READ_EXECUTE,
                    _ => PagePermissions::KERNEL_READ_WRITE,
                };
                builder
                    .map(
                        Mapping::new(
                            VirtAddr::new(virtual_start.get() + PAGE_SIZE).unwrap(),
                            second_physical,
                            1,
                            second_permissions,
                        )
                        .unwrap(),
                    )
                    .unwrap();
            }
            let root = builder.root();
            let expected_root = if case == 4 {
                PhysAddr::new(root.get() + PAGE_SIZE).unwrap()
            } else {
                root
            };
            assert_eq!(
                initialize_boot_dma_from_store(
                    builder.store(),
                    root,
                    InstalledBootDma {
                        reservation,
                        root: expected_root,
                        mapping: Mapping::new(
                            virtual_start,
                            physical_start,
                            2,
                            PagePermissions::KERNEL_READ_WRITE,
                        )
                        .unwrap(),
                    },
                    |_| panic!("must preflight the complete mapping before clearing"),
                ),
                Err(PageTableBuildError::MappingMismatch),
            );
        }
    }

    #[test]
    fn boot_dma_install_preserves_occupied_slots_and_rolls_back_late_failure() {
        // The reservation spans the last leaf of one table and the first
        // leaf of the next table. Keep a neighboring mapping in the first.
        let start = VirtAddr::new(0xffff_9000_001f_f000).unwrap();
        let guard = VirtAddr::new(start.get() - PAGE_SIZE).unwrap();
        let guard_frame = PhysAddr::new(0x60_0000).unwrap();
        let second = VirtAddr::new(start.get() + PAGE_SIZE).unwrap();
        for collide in [true, false] {
            let mut builder = PageTableBuilder::new(Tables {
                pages: [[0; 512]; 8],
                used: 0,
            })
            .unwrap();
            builder
                .map_page(guard, guard_frame, PagePermissions::KERNEL_READ)
                .unwrap();
            let root = builder.root();
            let existing = if collide {
                builder
                    .map_page(second, guard_frame, PagePermissions::KERNEL_READ)
                    .unwrap();
                PageTableBuildError::AlreadyMapped
            } else {
                builder.store.used = builder.store.pages.len();
                PageTableBuildError::Storage
            };
            assert_eq!(
                builder.install_boot_dma(boot_dma_test_reservation(), start),
                Err(BootDmaInstallError::PageTable(existing))
            );
            let leaf = |addr| active_leaf_from_store(builder.store(), root, addr).unwrap();
            assert_eq!(leaf(start), None);
            assert_eq!(
                leaf(second).map(ActiveLeaf::physical),
                collide.then_some(guard_frame)
            );
            assert_eq!(leaf(guard).unwrap().physical(), guard_frame);
        }
    }

    #[test]
    fn active_mapping_verification_exact_matches_root_extent_and_permissions() {
        let store = Tables {
            pages: [[0; 512]; 8],
            used: 0,
        };
        let mapping = Mapping::new(
            VirtAddr::new(0x20_0000).unwrap(),
            PhysAddr::new(0x40_0000).unwrap(),
            2,
            PagePermissions::USER_MMIO_READ_WRITE,
        )
        .unwrap();
        let mut builder = PageTableBuilder::new(store).unwrap();
        builder.map(mapping).unwrap();
        let root = builder.root();
        assert_eq!(
            verify_active_mapping_from_store(builder.store(), root, root, mapping),
            Ok(())
        );
        assert_eq!(
            verify_active_mapping_from_store(
                builder.store(),
                root,
                PhysAddr::new(root.get() + PAGE_SIZE).unwrap(),
                mapping,
            ),
            Err(PageTableBuildError::MappingMismatch)
        );
        let normal = Mapping::new(
            mapping.virtual_start(),
            mapping.physical_start(),
            mapping.pages(),
            PagePermissions::USER_READ_WRITE,
        )
        .unwrap();
        assert_eq!(
            verify_active_mapping_from_store(builder.store(), root, root, normal),
            Err(PageTableBuildError::MappingMismatch)
        );
        let substituted = Mapping::new(
            mapping.virtual_start(),
            PhysAddr::new(mapping.physical_start().get() + PAGE_SIZE).unwrap(),
            mapping.pages(),
            mapping.permissions(),
        )
        .unwrap();
        assert_eq!(
            verify_active_mapping_from_store(builder.store(), root, root, substituted),
            Err(PageTableBuildError::MappingMismatch)
        );
    }

    #[test]
    fn supervisor_host_preflight_rejects_missing_writable_nx_or_unique_backing() {
        let mut builder = PageTableBuilder::new(Tables {
            pages: [[0; 512]; 8],
            used: 0,
        })
        .unwrap();
        let base = 0xffff_9000_0000_0000;
        let make = |slot, pages, permissions| {
            Mapping::new(
                VirtAddr::new(base + slot * 2 * PAGE_SIZE).unwrap(),
                PhysAddr::new(0x400000 + slot * 2 * PAGE_SIZE).unwrap(),
                pages,
                permissions,
            )
            .unwrap()
        };
        let rw = PagePermissions::KERNEL_READ_WRITE;
        let plan = core::array::from_fn(|slot| make(slot as u64, 2, rw));
        let root = builder.root();
        for mapping in &plan[..3] {
            builder.map(*mapping).unwrap();
        }
        builder.map(make(3, 1, rw)).unwrap();
        assert_eq!(
            verify_boot_private_mappings_from_store(builder.store(), root, root, plan),
            Err(PageTableBuildError::MappingMismatch),
        );
        builder.map_page(
            VirtAddr::new(base + 7 * PAGE_SIZE).unwrap(),
            PhysAddr::new(0x400000 + 7 * PAGE_SIZE).unwrap(),
            rw,
        ).unwrap();
        assert_eq!(
            verify_boot_private_mappings_from_store(builder.store(), root, root, plan),
            Ok(()),
        );
        let wrong_root = PhysAddr::new(root.get() + PAGE_SIZE).unwrap();
        assert_eq!(
            verify_boot_private_mappings_from_store(builder.store(), root, wrong_root, plan),
            Err(PageTableBuildError::MappingMismatch),
        );
        builder.protect(plan[3], PagePermissions::KERNEL_READ_EXECUTE).unwrap();
        assert_eq!(
            verify_boot_private_mappings_from_store(builder.store(), root, root, plan),
            Err(PageTableBuildError::MappingMismatch),
        );
        let rx = make(3, 2, PagePermissions::KERNEL_READ_EXECUTE);
        builder.protect(rx, rw).unwrap();
        builder.map_page(
            VirtAddr::new(base + 8 * PAGE_SIZE).unwrap(),
            plan[3].physical_start(),
            PagePermissions::KERNEL_READ,
        ).unwrap();
        assert_eq!(
            verify_boot_private_mappings_from_store(builder.store(), root, root, plan),
            Err(PageTableBuildError::PhysicalAlias),
        );
    }

    #[test]
    fn supervisor_host_install_preflights_all_ranges_before_writing() {
        let base = 0xffff_9000_0000_0000;
        let address = |page| VirtAddr::new(base + page * PAGE_SIZE).unwrap();
        let frame = |page| PhysAddr::new(0x400000 + page * PAGE_SIZE).unwrap();
        let rw = PagePermissions::KERNEL_READ_WRITE;
        let plan = core::array::from_fn(|slot| {
            let page = (slot as u64) * 2;
            Mapping::new(address(page), frame(page), 2, rw).unwrap()
        });
        for case in 0..4 {
            let mut builder = PageTableBuilder::new(Tables {
                pages: [[0; 512]; 8],
                used: 0,
            }).unwrap();
            let sentinel = PhysAddr::new(0x500000).unwrap();
            if case != 0 {
                builder.map_page(address(9), sentinel, rw).unwrap();
            }
            if case == 1 {
                builder.map_page(address(7), sentinel, rw).unwrap();
            }
            if case == 2 {
                builder.map_page(address(8), frame(7), PagePermissions::KERNEL_READ).unwrap();
            }
            let expected = match case {
                0 => Err(PageTableBuildError::NotMapped),
                1 => Err(PageTableBuildError::AlreadyMapped),
                2 => Err(PageTableBuildError::PhysicalAlias),
                _ => Ok(()),
            };
            let before = builder.store().pages;
            let used = builder.store().used;
            assert_eq!(builder.install_boot_private_mappings(plan), expected);
            assert_eq!(builder.store().used, used);
            if expected.is_err() {
                assert_eq!(builder.store().pages, before);
                continue;
            }
            let root = builder.root();
            assert_eq!(
                verify_boot_private_mappings_from_store(builder.store(), root, root, plan),
                Ok(()),
            );
            assert!(active_leaf_from_store(builder.store(), root, address(8)).unwrap().is_none());
            assert_eq!(
                active_leaf_from_store(builder.store(), root, address(9)).unwrap().unwrap().physical(),
                sentinel,
            );
        }
    }

    #[test]
    fn ecam_table_backing_checks_both_separate_identity_ranges_without_writes() {
        let mut builder = PageTableBuilder::new(Tables {
            pages: [[0; 512]; 8],
            used: 0,
        }).unwrap();
        let root = builder.root();
        let region = |start| {
            MemoryRegion::new(PhysAddr::new(start).unwrap(), 2, MemoryKind::BootHostTables).unwrap()
        };
        let ecam = region(0x40_0000);
        let supervisor = region(ecam.end());
        let verify = |builder: &PageTableBuilder<Tables>, expected, peer| {
            verify_ecam_table_backing_from_store(builder.store(), root, expected, ecam, peer)
        };
        let identity = |region: MemoryRegion| {
            Mapping::new(
                VirtAddr::new(region.start().get()).unwrap(), region.start(), region.pages(),
                PagePermissions::KERNEL_LOW_READ_WRITE,
            ).unwrap()
        };
        builder.map(identity(ecam)).unwrap();
        assert_eq!(verify(&builder, root, supervisor), Err(PageTableBuildError::MappingMismatch));
        assert_eq!(verify(&builder, root, ecam), Err(PageTableBuildError::PhysicalAlias));
        builder.map(identity(supervisor)).unwrap();
        let before = builder.store().pages;
        assert_eq!(verify(&builder, root, supervisor), Ok(()));
        assert_eq!(verify(&builder, ecam.start(), supervisor), Err(PageTableBuildError::MappingMismatch));
        assert_eq!(builder.store().pages, before);
        builder.map_page(
            VirtAddr::new(0xffff_d900_0000_0000).unwrap(),
            PhysAddr::new(supervisor.end() - PAGE_SIZE).unwrap(),
            PagePermissions::KERNEL_READ,
        ).unwrap();
        let before = builder.store().pages;
        assert_eq!(verify(&builder, root, supervisor), Err(PageTableBuildError::PhysicalAlias));
        assert_eq!(builder.store().pages, before);
    }

    #[test]
    fn host_table_arena_checks_the_trusted_root_exact_extent_and_aliases() {
        let mut builder = PageTableBuilder::new(Tables {
            pages: [[0; 512]; 8],
            used: 0,
        }).unwrap();
        let root = builder.root();
        let phys = PhysAddr::new(0x400000).unwrap();
        let va = VirtAddr::new(phys.get()).unwrap();
        let rw = PagePermissions::KERNEL_LOW_READ_WRITE;
        let exact = Mapping::new(va, phys, 2, rw).unwrap();
        let arena = MemoryRegion::new(phys, 2, MemoryKind::BootHostTables).unwrap();
        let check = |builder: &PageTableBuilder<Tables>, expected, region| {
            verify_boot_host_table_arena_from_store(builder.store(), root, expected, region)
        };
        builder.map(Mapping::new(va, phys, 1, rw).unwrap()).unwrap();
        assert_eq!(check(&builder, root, arena), Err(PageTableBuildError::MappingMismatch));
        builder.map_page(
            VirtAddr::new(va.get() + PAGE_SIZE).unwrap(),
            PhysAddr::new(phys.get() + PAGE_SIZE).unwrap(),
            rw,
        ).unwrap();
        assert_eq!(check(&builder, root, arena), Ok(()));
        assert_eq!(check(&builder, phys, arena), Err(PageTableBuildError::MappingMismatch));
        let free = MemoryRegion::new(phys, 2, MemoryKind::Free).unwrap();
        assert_eq!(check(&builder, root, free), Err(PageTableBuildError::MappingMismatch));

        let rx = PagePermissions::KERNEL_LOW_READ_EXECUTE;
        builder.protect(exact, rx).unwrap();
        assert_eq!(check(&builder, root, arena), Err(PageTableBuildError::MappingMismatch));
        builder.protect(Mapping::new(va, phys, 2, rx).unwrap(), rw).unwrap();
        builder.map_page(
            VirtAddr::new(0xffff_9000_0000_0000).unwrap(),
            phys,
            PagePermissions::KERNEL_READ,
        ).unwrap();
        let before = builder.store().pages;
        assert_eq!(check(&builder, root, arena), Err(PageTableBuildError::PhysicalAlias));
        assert_eq!(builder.store().pages, before);
    }

    #[test]
    fn retained_boot_source_requires_every_page_read_only_and_unaliased() {
        let mut builder =
            PageTableBuilder::new(Tables { pages: [[0; 512]; 8], used: 0 }).unwrap();
        let root = builder.root();
        let base = PhysAddr::new(0x40_0000).unwrap();
        let length = crate::SIGNED_ARTIFACT_OVERHEAD_BYTES as u64 + 1;
        let pages = length.div_ceil(PAGE_SIZE);
        let last = PhysAddr::new(base.get() + (pages - 1) * PAGE_SIZE).unwrap();
        let envelope = RetainedBootEnvelope::new(base, length, 1, [1; 64]).unwrap();
        let check = |builder: &PageTableBuilder<Tables>, expected| {
            verify_boot_retained_envelope_from_store(builder.store(), root, expected, envelope)
        };
        let ro = PagePermissions::KERNEL_LOW_READ;
        let rw = PagePermissions::KERNEL_LOW_READ_WRITE;
        builder.map(Mapping::new(VirtAddr::new(base.get()).unwrap(), base, pages - 1, ro).unwrap())
            .unwrap();
        assert_eq!(check(&builder, root), Err(PageTableBuildError::MappingMismatch));
        let last_va = VirtAddr::new(last.get()).unwrap();
        builder.map_page(last_va, last, rw).unwrap();
        assert_eq!(check(&builder, root), Err(PageTableBuildError::MappingMismatch));
        builder.protect(Mapping::new(last_va, last, 1, rw).unwrap(), ro).unwrap();
        assert_eq!(check(&builder, root), Ok(()));
        assert_eq!(check(&builder, base), Err(PageTableBuildError::MappingMismatch));
        builder.map_page(
            VirtAddr::new(0xffff_d900_0000_0000).unwrap(), last, PagePermissions::KERNEL_READ_WRITE,
        ).unwrap();
        assert_eq!(check(&builder, root), Err(PageTableBuildError::PhysicalAlias));
    }

    #[test]
    fn boot_idt_requires_exact_register_and_exclusive_supervisor_mapping() {
        let mut builder =
            PageTableBuilder::new(Tables { pages: [[0; 512]; 8], used: 0 }).unwrap();
        let root = builder.root();
        let idt = VirtAddr::new(0xffff_e000_0000_0000).unwrap();
        let frame = PhysAddr::new(0x40_0000).unwrap();
        let mut idtr = [0; 10];
        idtr[..2].copy_from_slice(&4095u16.to_le_bytes());
        idtr[2..].copy_from_slice(&idt.get().to_le_bytes());
        let check = |builder: &PageTableBuilder<Tables>, expected_root, idtr| {
            verify_boot_idt_from_store(builder.store(), root, expected_root, idt, frame, idtr, 1 << 16)
        };
        let mismatch = Err(PageTableBuildError::MappingMismatch);
        assert_eq!(check(&builder, root, idtr), mismatch);
        let initial = Mapping::new(idt, frame, 1, PagePermissions::KERNEL_READ).unwrap();
        builder.map(initial).unwrap();
        assert_eq!(check(&builder, root, idtr), mismatch);
        builder.protect(initial, PagePermissions::KERNEL_READ_WRITE).unwrap();
        assert_eq!(check(&builder, root, idtr), Ok(()));
        assert_eq!(
            verify_boot_idt_from_store(builder.store(), root, root, idt, frame, idtr, 0),
            mismatch
        );
        assert_eq!(check(&builder, frame, idtr), mismatch);
        let wrong_frame = PhysAddr::new(frame.get() + PAGE_SIZE).unwrap();
        assert_eq!(verify_boot_idt_from_store(builder.store(), root, root, idt, wrong_frame, idtr, 1 << 16), mismatch);
        for index in [0, 2] {
            let mut changed = idtr;
            changed[index] ^= 1;
            assert_eq!(check(&builder, root, changed), mismatch);
        }
        builder.map_page(VirtAddr::new(frame.get()).unwrap(), frame, PagePermissions::KERNEL_LOW_READ)
            .unwrap();
        assert_eq!(check(&builder, root, idtr), Err(PageTableBuildError::PhysicalAlias));
    }

    #[test]
    fn boot_idt_rejects_image_frame_used_as_hierarchy_storage() {
        let mut builder =
            PageTableBuilder::new(Tables { pages: [[0; 512]; 8], used: 0 }).unwrap();
        let root = builder.root();
        let idt = VirtAddr::new(0xffff_e000_0000_0000).unwrap();
        builder.map_page(idt, root, PagePermissions::KERNEL_READ_WRITE).unwrap();

        let mut idtr = [0; 10];
        idtr[..2].copy_from_slice(&4095u16.to_le_bytes());
        idtr[2..].copy_from_slice(&idt.get().to_le_bytes());
        let mapping = Mapping::new(idt, root, 1, PagePermissions::KERNEL_READ_WRITE).unwrap();
        assert_eq!(verify_active_mapping_from_store(builder.store(), root, root, mapping), Ok(()));
        assert_eq!(
            verify_boot_idt_from_store(builder.store(), root, root, idt, root, idtr, 1 << 16),
            Err(PageTableBuildError::PhysicalAlias)
        );
    }

    #[test]
    fn exclusive_boot_mapping_requires_leaf_protection_with_restrictive_parent() {
        let mut builder =
            PageTableBuilder::new(Tables { pages: [[0; 512]; 8], used: 0 }).unwrap();
        let root = builder.root();
        let address = VirtAddr::new(0x40_0000).unwrap();
        let frame = PhysAddr::new(address.get()).unwrap();
        let mapping = Mapping::new(address, frame, 1, PagePermissions::KERNEL_LOW_READ).unwrap();
        builder.map(mapping).unwrap();
        let (leaf_table, leaf_index) = builder.leaf_location(address).unwrap();
        let parent_index = address.pml4_index();
        let parent = builder.store.read(root, parent_index).unwrap();
        builder.store.write(root, parent_index, (parent & !(1 << 1)) | (1 << 63)).unwrap();
        let leaf = builder.store.read(leaf_table, leaf_index).unwrap() | LEAF_ACCESSED_DIRTY;
        builder.store.write(leaf_table, leaf_index, leaf).unwrap();
        assert_eq!(verify_exclusive_mapping_from_store(builder.store(), root, mapping), Ok(()));

        for broader_leaf in [leaf | (1 << 1), leaf & !(1 << 63), leaf | (1 << 2)] {
            builder.store.write(leaf_table, leaf_index, broader_leaf).unwrap();
            assert_eq!(verify_active_mapping_from_store(builder.store(), root, root, mapping), Ok(()));
            assert_eq!(
                verify_exclusive_mapping_from_store(builder.store(), root, mapping),
                Err(PageTableBuildError::MappingMismatch)
            );
        }
    }

    #[test]
    fn vacant_boot_window_rejects_existing_entries_and_aliases_without_writes() {
        let mut builder = PageTableBuilder::new(Tables {
            pages: [[0; 512]; 8],
            used: 0,
        }).unwrap();
        let root = builder.root();
        let va = VirtAddr::new(0xffff_d900_0000_0000).unwrap();
        let slot = va.pml4_index();
        let phys = |address| PhysAddr::new(address).unwrap();
        let candidate = |at| {
            Mapping::new(va, at, 2, PagePermissions::KERNEL_MMIO_READ).unwrap()
        };
        let check = |builder: &PageTableBuilder<Tables>, expected, second| {
            verify_vacant_boot_window_from_store(
                builder.store(), root, expected, slot,
                [candidate(phys(0xe000_0000)), candidate(second)].into_iter(),
            )
        };
        let other = phys(0xe001_0000);
        assert_eq!(check(&builder, root, other), Ok(()));
        assert_eq!(check(&builder, other, other), Err(PageTableBuildError::MappingMismatch));
        assert_eq!(check(&builder, root, root), Err(PageTableBuildError::PhysicalAlias));
        builder.store.write(root, slot, 1 << 9).unwrap();
        let before = builder.store().pages;
        assert_eq!(check(&builder, root, other), Err(PageTableBuildError::AlreadyMapped));
        assert_eq!(builder.store().pages, before);
        builder.store.write(root, slot, 0).unwrap();
        builder.map_page(
            VirtAddr::new(0xffff_a000_0000_0000).unwrap(),
            phys(other.get() + PAGE_SIZE),
            PagePermissions::KERNEL_READ,
        ).unwrap();
        let before = builder.store().pages;
        assert_eq!(check(&builder, root, other), Err(PageTableBuildError::PhysicalAlias));
        assert_eq!(builder.store().pages, before);
    }

    #[test]
    fn q35_passive_fixture_publishes_only_complete_exact_read_only_windows() {
        use super::super::Q35FixtureTopology::{Control, Isolated};

        let new = || PageTableBuilder::new(Tables { pages: [[0; 512]; 8], used: 0 }).unwrap();
        for mappings in [
            super::super::q35_fixture_probe_mappings(Control).unwrap(),
            super::super::q35_fixture_probe_mappings(Isolated).unwrap(),
            super::super::q35_fixture_bar_preflight_mappings().unwrap(),
        ] {
            let mut builder = new();
            let root = builder.root();
            let scratch = VirtAddr::new(super::super::BOOT_DMA_VIRTUAL_START).unwrap();
            let scratch_frame = PhysAddr::new(0x20_0000).unwrap();
            builder.map_page(scratch, scratch_frame, PagePermissions::KERNEL_READ_WRITE).unwrap();
            let scratch_before = active_leaf_from_store(builder.store(), root, scratch).unwrap();
            builder.install_q35_passive_fixture(mappings).unwrap();
            assert_eq!(builder.store().used, 7);
            assert_eq!(active_leaf_from_store(builder.store(), root, scratch).unwrap(), scratch_before);
            for mapping in mappings.into_iter().flatten() {
                verify_read_only_mmio_from_store(builder.store(), root, mapping).unwrap();
            }
            let mut duplicate = new();
            let physical = mappings[0].unwrap().physical_start();
            duplicate.map_page(
                VirtAddr::new(0xffff_a000_0000_0000).unwrap(),
                physical,
                PagePermissions::KERNEL_READ,
            ).unwrap();
            let before = duplicate.store().pages;
            assert_eq!(
                duplicate.install_q35_passive_fixture(mappings),
                Err(PageTableBuildError::PhysicalAlias)
            );
            assert_eq!(duplicate.store().pages, before);
        }
        let mut builder = new();
        let before = builder.store().pages[0];
        let writable = super::super::q35_fixture_activation_mappings().unwrap();
        assert_eq!(builder.install_q35_passive_fixture(writable), Err(PageTableBuildError::MappingMismatch));
        assert_eq!(builder.store().used, 1);
        let passive = super::super::q35_fixture_probe_mappings(Control).unwrap();
        for _ in 0..5 {
            builder.store.allocate_zeroed().unwrap();
        }
        assert_eq!(builder.install_q35_passive_fixture(passive), Err(PageTableBuildError::Storage));
        assert_eq!(builder.store().pages[0], before);
    }

    #[test]
    fn q35_passive_retirement_preserves_scratch_and_rejects_unexpected_entries() {
        let mappings = super::super::q35_fixture_bar_preflight_mappings().unwrap();
        let first = mappings[0].unwrap().virtual_start();
        let slot = first.pml4_index();
        let scratch = VirtAddr::new(super::super::BOOT_DMA_VIRTUAL_START).unwrap();
        let mut builder =
            PageTableBuilder::new(Tables { pages: [[0; 512]; 8], used: 0 }).unwrap();
        let root = builder.root();
        builder.map_page(
            scratch, PhysAddr::new(0x20_0000).unwrap(), PagePermissions::KERNEL_READ_WRITE,
        ).unwrap();
        let scratch_before = active_leaf_from_store(builder.store(), root, scratch).unwrap();
        builder.install_q35_passive_fixture(mappings).unwrap();
        let parent = builder.store.read(root, slot).unwrap();
        let parent = parent | (1 << 5);
        builder.store.write(root, slot, parent).unwrap();
        let pdpt = PhysAddr::new(parent & ADDRESS_MASK).unwrap();
        let address = first.pdpt_index();
        let link = builder.store.read(pdpt, address).unwrap();
        builder.store.write(pdpt, address, link | (1 << 5)).unwrap();
        let directory = PhysAddr::new(link & ADDRESS_MASK).unwrap();
        let link = builder.store.read(directory, first.directory_index()).unwrap();
        let table = PhysAddr::new(link & ADDRESS_MASK).unwrap();
        let index = first.table_index();
        let leaf = builder.store.read(table, index).unwrap() | (1 << 5);
        builder.store.write(table, index, leaf | (1 << 6)).unwrap();
        assert_eq!(
            builder.retire_q35_passive(mappings, |_| panic!("invalidated before validation")),
            Err(PageTableBuildError::MappingMismatch)
        );
        assert_eq!(builder.store.read(root, slot), Ok(parent));
        builder.store.write(table, index, leaf).unwrap();
        let mut remaining = mappings.into_iter().flatten();
        builder.retire_q35_passive(mappings, |mapping| {
            assert_eq!(remaining.next(), Some(mapping));
            Ok(())
        }).unwrap();
        assert_eq!(remaining.next(), None);
        assert_eq!(builder.store.read(root, slot), Ok(0));
        assert_eq!(active_leaf_from_store(builder.store(), root, first).unwrap(), None);
        assert_eq!(active_leaf_from_store(builder.store(), root, scratch).unwrap(), scratch_before);
        assert_eq!(builder.store.read(table, index), Ok(leaf));
        assert_eq!(
            builder.retire_q35_passive(mappings, |_| panic!("already retired")),
            Err(PageTableBuildError::MappingMismatch)
        );
    }

    #[test]
    fn detached_vtd_branch_preserves_parent_and_maps_only_checked_register_pages() {
        use crate::{MemoryMap, arch::x86_64::{DmarTopology, McfgTopology}};

        let checksum = |bytes: &mut [u8]| {
            bytes[9] = 0u8.wrapping_sub(bytes.iter().fold(0u8, |sum, &byte| sum.wrapping_add(byte)));
        };
        let base = PhysAddr::new(0xfed9_0000).unwrap();
        let mut dmar = [0u8; 64];
        dmar[..4].copy_from_slice(b"DMAR");
        dmar[4..8].copy_from_slice(&64u32.to_le_bytes());
        dmar[36] = 47;
        dmar[50] = 16;
        dmar[52] = 1;
        dmar[56..64].copy_from_slice(&base.get().to_le_bytes());
        checksum(&mut dmar);
        let mut mcfg = [0u8; 60];
        mcfg[..4].copy_from_slice(b"MCFG");
        mcfg[4..8].copy_from_slice(&60u32.to_le_bytes());
        mcfg[44..52].copy_from_slice(&0xe000_0000u64.to_le_bytes());
        checksum(&mut mcfg);
        let dmar = DmarTopology::<1, 0>::parse(&dmar).unwrap();
        let mcfg = McfgTopology::<1>::parse(&mcfg).unwrap();
        let arena = MemoryRegion::new(PhysAddr::new(0x20_0000).unwrap(), 1, MemoryKind::BootHostTables).unwrap();
        let inventory = dmar.boot_vtd_inventory(&mcfg, arena).unwrap();
        let regions = [arena, MemoryRegion::new(base, 1, MemoryKind::Mmio).unwrap()];
        let memory = MemoryMap::new(&regions).unwrap();
        let start = VirtAddr::new(0xffff_d900_001f_f000).unwrap();
        let plan = BootVtdReadPlan::<1>::new(&inventory, &memory, start).unwrap();

        let new_builder = || PageTableBuilder::new(Tables { pages: [[0; 512]; 8], used: 0 }).unwrap();
        let mut builder = new_builder();
        let root = builder.root();
        let unchanged = builder.store().pages[0];
        assert_eq!(builder.prepare_boot_vtd_branch(&plan, base), Err(PageTableBuildError::MappingMismatch));
        assert_eq!(builder.store().used, 1);
        let branch = builder.prepare_boot_vtd_branch(&plan, root).unwrap();
        assert_eq!(builder.store().pages[0], unchanged);
        assert_eq!(active_leaf_from_store(builder.store(), root, start).unwrap(), None);
        // Only the disposable model links the verified test subtree.
        let entry = PageTableEntry::table(branch.pdpt(), false).unwrap();
        builder.store.write(root, branch.slot(), entry.bits()).unwrap();
        let (_, mapping) = plan.mappings().next().unwrap();
        assert_eq!(verify_read_only_mmio_from_store(builder.store(), root, mapping), Ok(()));
        let adjacent = VirtAddr::new(start.get() + PAGE_SIZE).unwrap();
        assert_eq!(active_leaf_from_store(builder.store(), root, adjacent).unwrap(), None);

        let mut builder = new_builder();
        for _ in 0..5 {
            builder.store.allocate_zeroed().unwrap();
        }
        let unchanged = builder.store().pages[0];
        assert_eq!(builder.prepare_boot_vtd_branch(&plan, builder.root()), Err(PageTableBuildError::Storage));
        assert_eq!(builder.store().pages[0], unchanged);
    }

    #[test]
    fn boot_ecam_build_leaves_root_unlinked_on_success_and_storage_failure() {
        let create = || {
            PageTableBuilder::new(Tables {
                pages: [[0; 512]; 8],
                used: 0,
            }).unwrap()
        };
        let start = VirtAddr::new(0xffff_d900_001f_f000).unwrap();
        let slot = start.pml4_index();
        let mapping = Mapping::new(
            start,
            PhysAddr::new(0xe000_0000).unwrap(),
            2,
            PagePermissions::KERNEL_MMIO_READ,
        ).unwrap();
        let mut builder = create();
        let root = builder.root();
        let unchanged = builder.store().pages[0];
        let branch = builder.prepare_detached_mmio_mappings(slot, || [mapping].into_iter()).unwrap();
        assert_eq!(branch.parent(), root);
        assert_eq!(branch.slot(), slot);
        assert_eq!(builder.store().pages[0], unchanged);
        assert_eq!(active_leaf_from_store(builder.store(), root, start).unwrap(), None);
        // Link only in this synthetic model to verify the exact built leaves.
        let entry = PageTableEntry::table(branch.pdpt(), false).unwrap();
        builder.store.write(root, slot, entry.bits()).unwrap();
        assert_eq!(verify_read_only_mmio_from_store(builder.store(), root, mapping), Ok(()));
        assert_eq!(
            active_leaf_from_store(
                builder.store(), root, VirtAddr::new(start.get() - PAGE_SIZE).unwrap(),
            ).unwrap(),
            None,
        );

        let mut builder = create();
        for _ in 0..5 {
            builder.store.allocate_zeroed().unwrap();
        }
        let unchanged = builder.store().pages[0];
        assert_eq!(
            builder.prepare_detached_mmio_mappings(slot, || [mapping].into_iter()),
            Err(PageTableBuildError::Storage),
        );
        assert_eq!(builder.store().pages[0], unchanged);
        assert_eq!(builder.store().used, 8);
    }

    #[test]
    fn detached_ecam_verifier_rejects_extra_missing_and_changed_entries() {
        let mut builder = PageTableBuilder::new(Tables {
            pages: [[0; 512]; 8],
            used: 0,
        }).unwrap();
        let va = VirtAddr::new(0xffff_d900_0000_1000).unwrap();
        let slot = va.pml4_index();
        let mapping = Mapping::new(
            va, PhysAddr::new(0xe000_0000).unwrap(), 2, PagePermissions::KERNEL_MMIO_READ,
        ).unwrap();
        let branch = builder.prepare_detached_mmio_mappings(slot, || [mapping].into_iter()).unwrap();
        let verify = |builder: &PageTableBuilder<Tables>| {
            builder.check_detached_mmio_mappings(slot, [mapping].into_iter(), &branch)
        };
        let child = |store: &Tables, parent, index| {
            PhysAddr::new(store.read(parent, index).unwrap() & ADDRESS_MASK).unwrap()
        };
        let directory = child(builder.store(), branch.pdpt(), va.pdpt_index());
        let table = child(builder.store(), directory, va.directory_index());
        let index = va.table_index();
        let exact = builder.store().read(table, index).unwrap();
        let second = builder.store().read(table, index + 1).unwrap();
        let root_page = builder.store().pages[0];
        assert_eq!(verify(&builder), Ok(()));
        for (frame, key, incorrect) in [
            (table, index, 0),
            (table, index, exact | 2),
            (table, index, exact ^ (1 << 63)),
            (table, index, exact ^ (1 << 4)),
            (table, index, second),
            (table, index - 1, exact),
            (table, index - 1, 1 << 9),
            (directory, va.directory_index() + 1, PageTableEntry::table(table, false).unwrap().bits()),
        ] {
            let prior = builder.store().read(frame, key).unwrap();
            builder.store.write(frame, key, incorrect).unwrap();
            assert_eq!(verify(&builder), Err(PageTableBuildError::MappingMismatch));
            assert_eq!(builder.store().pages[0], root_page);
            builder.store.write(frame, key, prior).unwrap();
        }
        assert_eq!(verify(&builder), Ok(()));
    }

    #[test]
    fn supervisor_fresh_window_prepares_only_a_detached_empty_branch() {
        let rw = PagePermissions::KERNEL_READ_WRITE;
        let base = 0xffff_9000_001f_f000;
        let va = |at| VirtAddr::new(at).unwrap();
        let plan = |start| {
            core::array::from_fn(|index| {
                let offset = index as u64 * 2 * PAGE_SIZE;
                Mapping::new(
                    va(start + offset),
                    PhysAddr::new(0x400000 + offset).unwrap(),
                    2,
                    rw,
                ).unwrap()
            })
        };
        let new_builder = || PageTableBuilder::new(Tables { pages: [[0; 512]; 8], used: 0 }).unwrap();
        let mut builder = new_builder();
        let slot = va(base).pml4_index();
        let root = builder.root();
        let mappings = plan(base);
        let sentinel = PhysAddr::new(0x700000).unwrap();
        let neighbor = va(base + (1 << 39));
        builder.map_page(neighbor, sentinel, PagePermissions::KERNEL_READ).unwrap();
        let neighbor_entry = builder.store().read(root, neighbor.pml4_index()).unwrap();
        let before = builder.store().used;
        builder.prepare_fresh_boot_private_paths(mappings).unwrap();
        assert_eq!(builder.store().used - before, 4); // PDPT, PD and two leaf tables.
        for mapping in mappings {
            for page in 0..mapping.pages() {
                let (address, _) = mapping_page(mapping, page).unwrap();
                let (table, entry) = builder.leaf_location(address).unwrap();
                assert_eq!(builder.store().read(table, entry).unwrap(), 0);
            }
        }
        builder.install_boot_private_mappings(mappings).unwrap();
        assert_eq!(builder.store().read(root, neighbor.pml4_index()).unwrap(), neighbor_entry);
        assert_eq!(
            builder.prepare_fresh_boot_private_paths(mappings),
            Err(PageTableBuildError::AlreadyMapped)
        );

        let mut short = new_builder();
        short.store.used = 7; // Only one arena page remains: no complete branch can be built.
        assert_eq!(short.prepare_fresh_boot_private_paths(mappings), Err(PageTableBuildError::Storage));
        assert_eq!(short.store().read(short.root(), slot).unwrap(), 0);

        let mut crossed = new_builder();
        let next_slot = base & !((1u64 << 39) - 1);
        let start = next_slot + (1 << 39) - PAGE_SIZE;
        assert_eq!(crossed.prepare_fresh_boot_private_paths(plan(start)), Err(PageTableBuildError::MappingMismatch));
        assert_eq!(crossed.store().used, 1);
    }

    #[test]
    fn active_service_revoker_requires_the_exact_virtual_extent() {
        let root = PhysAddr::new(0x1000).unwrap();
        let mut active = ActivePageTables { root };
        let mapping = Mapping::new(
            VirtAddr::new(0x4000).unwrap(),
            PhysAddr::new(0x8000).unwrap(),
            2,
            PagePermissions::USER_READ_WRITE,
        )
        .unwrap();
        let mut revoker =
            unsafe { ActiveServiceMappingRevoker::new(&mut active, root, mapping) }.unwrap();
        assert_eq!(
            revoker.revoke_guest_mapping(0x5000, 2 * PAGE_SIZE),
            Err(ActiveMappingRevocationError::WrongMapping)
        );
        assert_eq!(
            revoker.revoke_guest_mapping(0x4000, PAGE_SIZE),
            Err(ActiveMappingRevocationError::WrongMapping)
        );
    }
}
