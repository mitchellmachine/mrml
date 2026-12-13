//! Two isolated, never-entered VMs bound to one installed Config reservation.
use super::{
    KVM_CAP_READONLY_MEM, KvmBackend, KvmError, KvmGuestMemory, KvmMemoryRegion, KvmSystem, KvmVm,
    OwnedFd, PAGE_SIZE,
};
use mrml_config::{
    InstalledPairBudgetSetting, InstalledServiceImages, RecoveredDeploymentTotalControlPlane,
    ReservedServiceGuest, ServiceGuestCpuBudget, ServiceGuestPair, ServiceGuestPairError,
    ServicePairCapacity, ServicePairMember, ServicePairPool, TotalServicePreparationBinding,
};
use mrml_kernel::{
    Capability, CapabilitySpace, IsolationServiceSpec, MemoryObjectId, VcpuReservationId,
};
use mrml_runtime::Vector;

#[repr(C, align(4096))]
#[derive(Clone)]
struct PrivatePage([u8; PAGE_SIZE as usize]);

const _: () = assert!(core::mem::size_of::<PrivatePage>() == PAGE_SIZE as usize);

impl PrivatePage {
    fn erase(&mut self) {
        // Infallible stores over the entire exclusively owned page, including
        // unused tail bytes, before the allocator can reuse its storage.
        mrml_crypto::erase_secret_bytes(&mut self.0);
    }
}

impl Drop for PrivatePage {
    fn drop(&mut self) {
        self.erase();
    }
}

/// Diagnostic identities borrowed only while the complete pair is held.
/// Each VM contains its own vCPU 0; the ledger reservations distinguish them.
pub struct StoppedServiceBinding {
    service: IsolationServiceSpec,
    digest: [u8; 64],
    staging_object: MemoryObjectId,
    guest_ram: MemoryObjectId,
    vcpu: VcpuReservationId,
}

impl StoppedServiceBinding {
    pub const fn service(&self) -> IsolationServiceSpec {
        self.service
    }
    pub const fn staging_object(&self) -> MemoryObjectId {
        self.staging_object
    }
    pub const fn guest_ram(&self) -> MemoryObjectId {
        self.guest_ram
    }
    pub const fn vcpu(&self) -> VcpuReservationId {
        self.vcpu
    }
}

/// The allocation stays at its registered address until the VM closes.
pub(super) struct RegisteredImage {
    region: KvmMemoryRegion,
    _pages: Vector<PrivatePage>,
}

impl RegisteredImage {
    fn copy_workload(bytes: &[u8], page_count: usize) -> Result<Self, KvmError> {
        Self::copy_workload_with(bytes, page_count, Self::allocate_pages)
    }

    fn allocate_pages(page_count: usize) -> Result<Vector<PrivatePage>, KvmError> {
        Vector::with_capacity(page_count).map_err(|_| KvmError::MemoryOverflow)
    }

    fn copy_workload_with(
        bytes: &[u8],
        page_count: usize,
        allocate: impl FnOnce(usize) -> Result<Vector<PrivatePage>, KvmError>,
    ) -> Result<Self, KvmError> {
        if bytes.is_empty() || bytes.len().div_ceil(PAGE_SIZE as usize) != page_count {
            return Err(KvmError::InvalidMapping);
        }
        let mut pages = allocate(page_count)?;
        pages.try_resize(page_count, PrivatePage([0; PAGE_SIZE as usize]))
            .map_err(|_| KvmError::MemoryOverflow)?;
        for (page, source) in pages.iter_mut().zip(bytes.chunks(PAGE_SIZE as usize)) {
            page.0[..source.len()].copy_from_slice(source);
        }
        Self::from_pages(pages)
    }

    fn from_pages(pages: Vector<PrivatePage>) -> Result<Self, KvmError> {
        let bytes = (pages.len() as u64)
            .checked_mul(PAGE_SIZE)
            .ok_or(KvmError::MemoryOverflow)?;
        let region = KvmMemoryRegion::new(0, PAGE_SIZE, bytes, pages.as_ptr() as u64, true)?;
        Ok(Self { region, _pages: pages })
    }

    fn erase(&mut self) {
        for page in self._pages.iter_mut() {
            page.erase();
        }
    }

    pub(super) fn conflicts(&self, candidate: KvmMemoryRegion) -> bool {
        candidate.conflicts_with_reservation(self.region)
    }
}

/// Validated host input for one slot-zero image. The enclosing Config loan
/// supplies custody. Checking the extent needs no VM or device handle.
struct SlotZeroWorkload<'a> {
    bytes: &'a [u8],
    pages: u64,
}

impl<'a> SlotZeroWorkload<'a> {
    fn validate(
        bytes: &'a [u8],
        pages: u64,
        slot: &core::ops::Range<u64>,
    ) -> Result<Self, KvmError> {
        let extent = pages.checked_mul(PAGE_SIZE).ok_or(KvmError::MemoryOverflow)?;
        if slot.start != PAGE_SIZE
            || slot.start.checked_add(extent) != Some(slot.end)
            || u64::try_from(bytes.len()) != Ok(extent)
        {
            return Err(KvmError::InvalidMapping);
        }
        Ok(Self { bytes, pages })
    }

    fn copy(self) -> Result<RegisteredImage, KvmError> {
        self.copy_with(RegisteredImage::allocate_pages)
    }

    fn copy_with(
        self,
        allocate: impl FnOnce(usize) -> Result<Vector<PrivatePage>, KvmError>,
    ) -> Result<RegisteredImage, KvmError> {
        let pages = usize::try_from(self.pages).map_err(|_| KvmError::MemoryOverflow)?;
        RegisteredImage::copy_workload_with(self.bytes, pages, allocate)
    }
}

fn copy_slot_zero_pair<'a>(
    [first, second]: [Result<SlotZeroWorkload<'a>, KvmError>; 2],
    mut copy: impl FnMut(SlotZeroWorkload<'a>) -> Result<RegisteredImage, KvmError>,
    #[cfg(feature = "hosted-network-refusal-fixture")] inspect_scrub: impl FnOnce(&RegisteredImage),
) -> Result<[RegisteredImage; 2], KvmError> {
    // Reject either invalid extent before allocating either private copy.
    let [first, second] = [first?, second?];
    let mut first = copy(first)?;
    match copy(second) {
        Ok(second) => Ok([first, second]),
        Err(error) => {
            // The first copy is still private. Erase it before unwinding
            // preparation and returning to the Config owner.
            first.erase();
            #[cfg(feature = "hosted-network-refusal-fixture")]
            inspect_scrub(&first);
            drop(first);
            Err(error)
        }
    }
}

/// Host-private slot-zero backing for two stopped VMs. The input is consumed
/// exactly once. Its borrow prevents this owner from escaping Config withdrawal.
pub struct PreparedStoppedWorkloads<'a> {
    images: [RegisteredImage; 2],
    custody: mrml_config::CompletedStoppedWorkloads<'a>,
}

impl<'a> PreparedStoppedWorkloads<'a> {
    /// Prepare only the two workload slots. No device or runtime handle is required.
    pub fn with_completed<T>(
        custody: mrml_config::CompletedStoppedWorkloads<'a>, inspect: impl FnOnce(&Self) -> T,
    ) -> Result<T, KvmError> {
        Ok(inspect(&Self::prepare(custody)?))
    }

    fn prepare(custody: mrml_config::CompletedStoppedWorkloads<'a>) -> Result<Self, KvmError> {
        let [first, second] = custody.members();
        let [first_slot, second_slot] = custody.slot_zero();
        let images = copy_slot_zero_pair(
            [
                SlotZeroWorkload::validate(first.image().image(), first.pages(), first_slot),
                SlotZeroWorkload::validate(second.image().image(), second.pages(), second_slot),
            ],
            SlotZeroWorkload::copy,
            #[cfg(feature = "hosted-network-refusal-fixture")]
            |_| {},
        )?;
        Ok(Self { images, custody })
    }

    /// Report the original workload RAM generation and materialized page count.
    pub fn workload_pages(&self) -> [(MemoryObjectId, usize); 2] {
        core::array::from_fn(|i| (self.custody.members()[i].ram(), self.images[i]._pages.len()))
    }
}

/// Only bind constructs this value, after registering the image and obtaining
/// vCPU zero from the same VM. Adoption consumes the complete registration.
struct RegisteredStoppedVm {
    vcpu: OwnedFd,
    vm: KvmVm,
    image: RegisteredImage,
    binding: StoppedServiceBinding,
}

impl RegisteredStoppedVm {
    fn adopt(mut self) -> Result<StoppedKvmService, KvmError> {
        if self.vm.stopped_image.is_some() || self.vm.reserved_tseg.is_some() {
            return Err(KvmError::InvalidMapping);
        }
        self.vm.stopped_image = Some(self.image);
        let backend = KvmBackend {
            vcpu: self.vcpu,
            secondary: None,
            vm: self.vm,
            memory: KvmGuestMemory::new(),
            vcpu_id: 0,
            mapping_poisoned: false,
        };
        Ok(StoppedKvmService {
            _backend: backend,
            binding: self.binding,
        })
    }
}

/// Owned stopped registration. Its handles and private pages stay in the backend.
pub struct StoppedKvmService {
    // Zero generic slots. The stopped descriptor has no run methods. The VM
    // retains the protected slot until its fd closes, before the pages erase.
    _backend: KvmBackend<0, OwnedFd>,
    binding: StoppedServiceBinding,
}

impl StoppedKvmService {
    pub fn binding(&self) -> &StoppedServiceBinding {
        &self.binding
    }
}

impl RegisteredStoppedVm {
    fn bind(system: &KvmSystem, mut member: ReservedServiceGuest<'_>) -> Result<Self, KvmError> {
        let page_count = member
            .claim_image_pages()
            .map_err(|_| KvmError::InvalidMapping)?;
        let image = member.image();
        let registered_image = RegisteredImage::copy_workload(image.image(), page_count)?;
        let vm = system.create_vm()?;
        vm.register_memory(registered_image.region)?;
        // The vCPU fd belongs to precisely the VM above. Local failure here
        // closes the registered VM before dropping any copied image pages.
        let vcpu = vm.stopped_vcpu_fd(0)?;
        Ok(Self {
            vcpu,
            vm,
            image: registered_image,
            binding: StoppedServiceBinding {
                service: image.spec(),
                digest: *image.digest(),
                staging_object: image.object(),
                guest_ram: member.ram(),
                vcpu: member.vcpu(),
            },
        })
    }
}

#[cfg(test)]
mod stopped_owner_tests {
    use super::*;

    #[test]
    fn moving_the_stopped_image_preserves_its_exact_protected_slot() {
        let mut pages = Vector::with_capacity(2).unwrap();
        pages.try_resize(2, PrivatePage([0; PAGE_SIZE as usize])).unwrap();
        let host = pages.as_ptr() as u64;
        let original = KvmMemoryRegion::new(0, PAGE_SIZE, 2 * PAGE_SIZE, host, true).unwrap();
        let owner = RegisteredImage::from_pages(pages).unwrap();
        let held = Some(owner);
        let image = held.as_ref().unwrap();
        assert_eq!(image.region, original);
        assert!(image.conflicts(KvmMemoryRegion::removal(0).unwrap()));
        let next = |gpa, backing| KvmMemoryRegion::new(1, gpa, PAGE_SIZE, backing, false).unwrap();
        let end = host + 2 * PAGE_SIZE;
        assert!(image.conflicts(next(2 * PAGE_SIZE, end)));
        assert!(image.conflicts(next(3 * PAGE_SIZE, end - PAGE_SIZE)));
        assert!(!image.conflicts(next(3 * PAGE_SIZE, end)));
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum StoppedServicePairError {
    Reservation(ServiceGuestPairError),
    Backend(KvmError),
}

mod completed_binding;
#[cfg(feature = "hosted-network-refusal-fixture")]
pub use completed_binding::{check_registered_image_refusal, check_slot_zero_pair_refusal};
pub use completed_binding::{PreparedWorkloadSlots, RetainedWorkloadSlots, StoppedWorkloadTransferError};

impl KvmSystem {
    /// Bind both stopped guests using the budgets committed in the recovered
    /// configuration and capacity lent by the original resource owners.
    pub fn with_stopped_installed_services<
        R,
        const G: usize,
        const S: usize,
        const A: usize,
        const K: usize,
        const P: usize,
        const O: usize,
        const M: usize,
        const C: usize,
        const B: usize,
        const V: usize,
        const READ: usize,
        const CPU: usize,
    >(
        &self,
        owner: &mut RecoveredDeploymentTotalControlPlane<G, S, A, K, 2>,
        installed: &InstalledServiceImages<'_>,
        roles: [(TotalServicePreparationBinding, &str); 2],
        setting: InstalledPairBudgetSetting,
        policy_space: &CapabilitySpace<READ>,
        read: Capability,
        capacity: &mut ServicePairCapacity<'_, P, O, M, C, B, V, CPU>,
        staging: &mut [u8],
        inspect: impl FnOnce([&StoppedServiceBinding; 2]) -> R,
    ) -> Result<R, StoppedServicePairError> {
        owner
            .with_configured_service_pair(
                setting,
                policy_space,
                read,
                capacity,
                installed,
                roles,
                staging,
                |pair| self.with_stopped_service_pair(pair, inspect),
            )
            .map_err(StoppedServicePairError::Reservation)?
            .map_err(StoppedServicePairError::Backend)
    }

    /// Enter the installed owner's reservation scope. Both VM handles and
    /// both sets of private pages are destroyed before ledger withdrawal.
    pub fn with_installed_stopped_service_pair<
        R,
        const G: usize,
        const S: usize,
        const A: usize,
        const K: usize,
        const P: usize,
        const O: usize,
        const M: usize,
        const C: usize,
        const B: usize,
        const V: usize,
    >(
        &self,
        owner: &mut RecoveredDeploymentTotalControlPlane<G, S, A, K, 2>,
        members: [ServicePairMember<'_, '_>; 2],
        memory: &mut ServicePairPool<'_, P, O, M, C>,
        cpu: &mut ServiceGuestCpuBudget<'_, B, V>,
        staging: &mut [u8],
        inspect: impl FnOnce([&StoppedServiceBinding; 2]) -> R,
    ) -> Result<R, StoppedServicePairError> {
        let activation = owner.installed_admission().release().active_release();
        let images = members.map(|m| (m.binding.domain(), *m.image.artifact().digest()));
        owner
            .with_reserved_service_guests(members, memory, cpu, staging, |pair| {
                let reservations = pair.reservation_ids();
                if !pair.matches_selection(&activation, &images) {
                    return Err(KvmError::InvalidMapping);
                }
                self.with_registered_service_pair(pair, |held| {
                    let registered = held
                        .members_for(&activation, &images)
                        .ok_or(KvmError::InvalidMapping)?;
                    let bindings = registered.each_ref().map(StoppedKvmService::binding);
                    if bindings.map(|b| (b.service.domain(), b.digest)) != images
                        || bindings.map(|b| (b.staging_object, b.guest_ram, b.vcpu)) != reservations
                    {
                        return Err(KvmError::InvalidMapping);
                    }
                    Ok(inspect(bindings))
                })?
            })
            .map_err(StoppedServicePairError::Reservation)?
            .map_err(StoppedServicePairError::Backend)
    }

    /// Consume the installed owner's one-use pair. The visitor receives no
    /// handles, guest memory, CPU runtime slice, or authority to start.
    pub fn with_stopped_service_pair<R>(
        &self,
        pair: ServiceGuestPair<'_>,
        inspect: impl FnOnce([&StoppedServiceBinding; 2]) -> R,
    ) -> Result<R, KvmError> {
        self.with_registered_service_pair(pair, |held| {
            let [first, second] = held.members().ok_or(KvmError::InvalidMapping)?;
            Ok(inspect([first.binding(), second.binding()]))
        })?
    }

    /// Operate on both installed registrations under the same Config loan.
    /// No runnable entry state or service endpoint is issued by registration.
    pub fn with_registered_service_pair<R>(
        &self,
        pair: ServiceGuestPair<'_>,
        operate: impl FnOnce(mrml_config::StoppedServiceRegistrations<'_, StoppedKvmService>) -> R,
    ) -> Result<R, KvmError> {
        if Self::extension(&self.file, KVM_CAP_READONLY_MEM) < 1 {
            return Err(KvmError::UnsupportedCapability(KVM_CAP_READONLY_MEM));
        }
        pair.with_adopted_stopped_registrations(
            |member| RegisteredStoppedVm::bind(self, member),
            |registered| {
                let binding = &registered.binding;
                (binding.staging_object, binding.guest_ram, binding.vcpu)
            },
            RegisteredStoppedVm::adopt,
            || KvmError::InvalidMapping,
            operate,
        )
    }
}
