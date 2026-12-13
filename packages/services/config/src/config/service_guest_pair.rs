//! The installed owner lends one complete pair to a stopped backend. Each
//! image has a separate guest RAM charge in addition to its staging charge.
use super::*;
use mrml_kernel::{
    CpuBudgetId, CpuBudgetTable, CpuResourceError, MicrovmGuestRamError, VcpuReservationId,
    prepare_microvm_guest_ram, reserve_microvm_guest_ram,
};

pub struct ServiceGuestCpuBudget<'a, const B: usize, const V: usize> {
    pub table: &'a mut CpuBudgetTable<B, V>,
    pub budget: CpuBudgetId,
    pub capability: Capability,
}

/// Requested capacity for one stopped service. Total pages cover both its
/// materialized staging image and its separate guest RAM, rounded individually.
#[derive(Clone, Copy)]
pub struct ServiceDomainResources {
    pub domain: ObjectId,
    pub vcpus: u16,
    pub total_pages: u64,
}

/// Owner input for one provisioning call. The request names an activation;
/// spending capacity also requires the original CPU and RAM ledger authorities.
pub struct ServicePairProvisionRequest {
    pub activation: mrml_package_format::ActivatedSystemRelease,
    pub policy: RecoveredBootIsolationPolicy,
    pub domains: [ServiceDomainResources; 2],
}

impl ServicePairProvisionRequest {
    /// Compare both requested image charges with the signed images selected by
    /// the recovered owner. This read-only check neither reserves capacity nor
    /// checks the caller's CPU or RAM grants. Provisioning repeats it in scope.
    pub fn check_images<'a, 'image, const G: usize, const S: usize, const A: usize, const K: usize>(
        &self,
        owner: &RecoveredDeploymentTotalControlPlane<G, S, A, K, 2>,
        installed: &'a InstalledServiceImages<'image>,
        roles: [(TotalServicePreparationBinding, &'a str); 2],
    ) -> Result<[ServicePairMember<'a, 'image>; 2], ServiceGuestPairError> {
        let admission = owner.installed_admission();
        if self.activation != admission.release().active_release()
            || self.policy != admission.policy()
        {
            return Err(ServiceGuestPairError::RequestMismatch);
        }
        let members = installed
            .select_members(owner, roles)
            .map_err(ServiceGuestPairError::Admission)?;
        for (requested, member) in self.domains.iter().zip(&members) {
            let pages = member.stopped_image_pages_per_copy();
            if requested.domain != member.binding.domain()
                || requested.vcpus != 1
                || pages == 0
                || pages.checked_mul(2) != Some(requested.total_pages)
            {
                return Err(ServiceGuestPairError::RequestMismatch);
            }
        }
        Ok(members)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ServiceGuestPairError {
    BudgetPolicy(ConfigError),
    RequestMismatch,
    Admission(ServicePairError),
    Cpu(CpuResourceError),
    Memory(MemoryResourceError),
    Ram(MicrovmGuestRamError),
}

pub struct ReservedServiceGuest<'a> {
    image: ReservedServiceImage<'a>,
    ram: MemoryObjectId,
    vcpu: VcpuReservationId,
    prepared: mrml_kernel::PreparedMicrovmGuestRam,
}

impl<'a> ReservedServiceGuest<'a> {
    pub const fn image(&self) -> &ReservedServiceImage<'_> {
        &self.image
    }
    pub const fn ram(&self) -> MemoryObjectId {
        self.ram
    }
    pub const fn vcpu(&self) -> VcpuReservationId {
        self.vcpu
    }

    /// Consume the exact native allocation phase once, before allocating.
    pub fn claim_image_pages(&mut self) -> Result<usize, MicrovmGuestRamError> {
        let pages = (self.image.image().len() as u64).div_ceil(PAGE_SIZE);
        self.prepared.consume_phase(pages)?;
        Ok(pages as usize)
    }

    /// Close the entire native workload charge before registering its image.
    /// The staged image keeps the result inside the installed owner's loan.
    #[cfg(test)]
    pub fn into_stopped_image(mut self) -> Result<StoppedServiceImage<'a>, MicrovmGuestRamError> {
        self.claim_image_pages()?;
        Ok(StoppedServiceImage {
            ram: self.prepared.complete()?,
            image: self.image,
            vcpu: self.vcpu,
        })
    }
}

/// A fully spent native image reservation. It exposes no further allocation phase.
pub struct StoppedServiceImage<'a> {
    ram: mrml_kernel::ActiveMicrovmGuestRam,
    image: ReservedServiceImage<'a>,
    vcpu: VcpuReservationId,
}

impl StoppedServiceImage<'_> {
    pub const fn ram(&self) -> MemoryObjectId {
        self.ram.object()
    }
    pub const fn pages(&self) -> u64 {
        self.ram.pages()
    }
    pub const fn image(&self) -> &ReservedServiceImage<'_> {
        &self.image
    }
    pub const fn vcpu(&self) -> VcpuReservationId {
        self.vcpu
    }
}

/// One constructor input borrowed from the checked, still-live pair. Only the
/// fixture owner can issue it. Supervisor slots and their RAM stay with that owner.
pub struct CompletedStoppedWorkloads<'a> {
    members: &'a [StoppedServiceImage<'a>; 2],
    slot_zero: [core::ops::Range<u64>; 2],
}

impl<'a> CompletedStoppedWorkloads<'a> {
    #[cfg(all(test, feature = "stopped-replacement-fixture"))]
    pub(crate) fn new(members: &'a [StoppedServiceImage<'a>; 2], slot_zero: [core::ops::Range<u64>; 2]) -> Self {
        Self { members, slot_zero }
    }

    pub fn members(&self) -> &[StoppedServiceImage<'_>; 2] { self.members }
    pub fn slot_zero(&self) -> &[core::ops::Range<u64>; 2] { &self.slot_zero }
}

/// Issued only by the stopped fixture's authenticated post-retirement owner.
pub struct RecoveredStoppedWorkloads<C> {
    owner: C,
    lend: for<'a> fn(&'a C) -> CompletedStoppedWorkloads<'a>,
}

impl<C> RecoveredStoppedWorkloads<C> {
    #[cfg(all(test, target_os = "linux", feature = "stopped-replacement-fixture"))]
    pub(crate) fn new(owner: C, lend: for<'a> fn(&'a C) -> CompletedStoppedWorkloads<'a>) -> Self {
        Self { owner, lend }
    }

    /// Lend the completed workloads for fallible, private preparation before
    /// registration. A clean refusal returns this same unopened handoff.
    /// Success moves its owner, including the supervisor leases, to the backend.
    pub fn try_prepare<T, E>(
        self,
        build: impl FnOnce(CompletedStoppedWorkloads<'_>) -> Result<T, E>,
    ) -> Result<(T, C), (E, Self)> {
        let (result, recovered) = prepare_with_owner(self, |held| build((held.lend)(&held.owner)))?;
        Ok((result, recovered.owner))
    }
}

fn prepare_with_owner<O, T, E>(
    owner: O,
    build: impl FnOnce(&O) -> Result<T, E>,
) -> Result<(T, O), (E, O)> {
    match build(&owner) {
        Ok(result) => Ok((result, owner)),
        Err(error) => Err((error, owner)),
    }
}

#[cfg(test)]
#[test]
fn recovered_preparation_preserves_the_original_owner() {
    use core::cell::Cell;

    struct Owner<'a> {
        marker: &'a u32,
        drops: &'a Cell<usize>,
    }

    impl Drop for Owner<'_> {
        fn drop(&mut self) {
            self.drops.set(self.drops.get() + 1);
        }
    }

    for accept in [true, false] {
        let marker = 17;
        let drops = Cell::new(0);
        let owner = Owner { marker: &marker, drops: &drops };
        let result = prepare_with_owner(owner, |held| {
            assert!(core::ptr::eq(held.marker, &marker));
            assert_eq!(held.drops.get(), 0);
            if accept { Ok(*held.marker) } else { Err("preparation refused") }
        });
        let held = match result {
            Ok((value, held)) => {
                assert!(accept);
                assert_eq!(value, marker);
                held
            }
            Err((error, held)) => {
                assert!(!accept);
                assert_eq!(error, "preparation refused");
                held
            }
        };
        assert!(core::ptr::eq(held.marker, &marker));
        assert_eq!(drops.get(), 0);
        drop(held);
        assert_eq!(drops.get(), 1);
    }
}

/// A complete one-use budget for native construction. Its private constructor
/// prevents mixing images or reservations from separate activations. Borrowed
/// staging prevents retaining this value after the original owner withdraws.
pub struct ServiceGuestPair<'a> {
    guests: [ReservedServiceGuest<'a>; 2],
    selection: InstalledPairSelection,
    #[cfg(test)]
    fixture_charges: FixtureGuestChargeOwner<'a>,
    #[cfg(test)]
    fixture_network_member: Option<usize>,
}

/// A borrow of this transaction's original withdrawal records. Equal object
/// numbers from another RAM ledger or invocation do not identify this owner.
#[cfg(test)]
pub(crate) struct FixtureGuestChargeOwner<'a> {
    records: &'a [Option<(MemoryObjectId, Capability)>; 2],
    is_live: &'a dyn Fn(MemoryObjectId) -> bool,
}

#[cfg(test)]
impl FixtureGuestChargeOwner<'_> {
    pub(crate) fn retains(&self, object: MemoryObjectId) -> bool {
        self.records.iter().flatten().any(|(id, _)| *id == object)
            && (self.is_live)(object)
    }
}

#[cfg(test)]
impl ServiceGuestPair<'_> {
    pub(crate) fn fixture_charge_owner(&self) -> &FixtureGuestChargeOwner<'_> {
        &self.fixture_charges
    }

    /// Lend the original reservation in place. Refusal and return leave its
    /// withdrawal with Config. The reference cannot escape this transaction.
    pub(crate) fn retain_fixture_network_charge(
        &self,
        expected_owner: &FixtureGuestChargeOwner<'_>,
        activation: &mrml_package_format::ActivatedSystemRelease,
        domain: ObjectId,
        image: &[u8; 64],
        charge: MemoryObjectId,
    ) -> Option<&ReservedServiceGuest<'_>> {
        if !core::ptr::eq(self.fixture_charges.records, expected_owner.records)
            || activation != &self.selection.activation
        {
            return None;
        }
        let index = self.fixture_network_member?;
        let guest = &self.guests[index];
        (self.selection.images[index] == (domain, *image)
            && guest.ram() == charge
            && self.fixture_charges.retains(charge))
        .then_some(guest)
    }
}

// Captured from the activation owner and the two verified images. Identities
// describe the loan; they do not identify running tasks or grant IPC rights.
struct InstalledPairSelection {
    activation: mrml_package_format::ActivatedSystemRelease,
    images: [(ObjectId, [u8; 64]); 2],
}

impl<'a> ServiceGuestPair<'a> {
    /// Ordered staging, guest RAM and vCPU identities from the live Config
    /// ledgers. They can be compared without lending any of the capabilities.
    pub fn reservation_ids(&self) -> [(MemoryObjectId, MemoryObjectId, VcpuReservationId); 2] {
        self.guests
            .each_ref()
            .map(|guest| (guest.image().object(), guest.ram(), guest.vcpu()))
    }

    /// Refuse a different installed selection before native registration begins.
    pub fn matches_selection(
        &self,
        activation: &mrml_package_format::ActivatedSystemRelease,
        images: &[(ObjectId, [u8; 64]); 2],
    ) -> bool {
        self.selection.matches(activation, images)
    }

    /// Match both ordered registrations to the issued generations before either
    /// is adopted. The Config loan covers both phases and their cleanup.
    pub fn with_adopted_stopped_registrations<R, E, T, Error>(
        self,
        mut register: impl FnMut(ReservedServiceGuest<'a>) -> Result<R, Error>,
        identify: impl Fn(&R) -> (MemoryObjectId, MemoryObjectId, VcpuReservationId),
        adopt: impl FnMut(R) -> Result<E, Error>,
        mismatch: impl Fn() -> Error,
        operate: impl FnOnce(StoppedServiceRegistrations<'_, E>) -> T,
    ) -> Result<T, Error> {
        let [first_ids, second_ids] = self.reservation_ids();
        let [first, second] = self.guests;
        let mut register_checked = |member, expected| {
            let registration = register(member)?;
            if identify(&registration) != expected {
                return Err(mismatch());
            }
            Ok(registration)
        };
        let first = register_checked(first, first_ids)?;
        let second = register_checked(second, second_ids)?;
        self.selection.register([first, second], adopt, operate)
    }

    pub fn into_members(self) -> [ReservedServiceGuest<'a>; 2] {
        self.guests
    }

    /// Bind both stopped resources before lending a view. Each successful
    /// registration must own its teardown. The first drops on second-bind
    /// failure, and both drop before the enclosing Config reservation returns.
    pub fn with_stopped_registrations<E, T, Error>(
        self,
        register: impl FnMut(ReservedServiceGuest<'a>) -> Result<E, Error>,
        operate: impl FnOnce(StoppedServiceRegistrations<'_, E>) -> T,
    ) -> Result<T, Error> {
        self.selection.register(self.guests, register, operate)
    }
}

impl InstalledPairSelection {
    fn matches(
        &self,
        activation: &mrml_package_format::ActivatedSystemRelease,
        images: &[(ObjectId, [u8; 64]); 2],
    ) -> bool {
        activation == &self.activation && images == &self.images
    }

    fn register<M, E, T, Error>(
        self,
        [first, second]: [M; 2],
        mut register: impl FnMut(M) -> Result<E, Error>,
        operate: impl FnOnce(StoppedServiceRegistrations<'_, E>) -> T,
    ) -> Result<T, Error> {
        let first = register(first)?;
        let second = register(second)?;
        let mut members = Some([first, second]);
        Ok(operate(StoppedServiceRegistrations {
            members: &mut members,
            selection: &self,
        }))
    }
}

/// The Config scope owns the registrations even if its visitor returns early
/// or discards this borrow. Only the whole pair can be withdrawn.
pub struct StoppedServiceRegistrations<'owner, E> {
    members: &'owner mut Option<[E; 2]>,
    selection: &'owner InstalledPairSelection,
}

impl<E> StoppedServiceRegistrations<'_, E> {
    pub fn members(&self) -> Option<&[E; 2]> {
        self.members.as_ref()
    }

    /// Look up both held registrations by an independently selected activation
    /// and ordered domain/image digests. No view survives withdrawal.
    pub fn members_for(
        &self,
        activation: &mrml_package_format::ActivatedSystemRelease,
        images: &[(ObjectId, [u8; 64]); 2],
    ) -> Option<&[E; 2]> {
        if !self.selection.matches(activation, images) {
            return None;
        }
        self.members()
    }

    /// Release both registrations now, while Config still holds all charges.
    /// Returns true only for the first withdrawal.
    pub fn withdraw(&mut self) -> bool {
        self.members.take().is_some()
    }
}

/// Scoped custody of the existing capacity ledgers for an explicit pair request.
/// Constructed by the holder of both grants. Each ledger keeps its own issuer.
pub struct ServicePairCapacity<
    'a,
    const P: usize,
    const O: usize,
    const M: usize,
    const C: usize,
    const B: usize,
    const V: usize,
    const CPU: usize,
> {
    pub memory: ServicePairPool<'a, P, O, M, C>,
    pub cpu: ServiceGuestCpuBudget<'a, B, V>,
    pub cpu_issuer: &'a CapabilitySpace<CPU>,
}

impl<
    const P: usize,
    const O: usize,
    const M: usize,
    const C: usize,
    const B: usize,
    const V: usize,
    const CPU: usize,
> ServicePairCapacity<'_, P, O, M, C, B, V, CPU>
{
    /// Opt-in transaction entered by the resource owner with both live ledgers.
    /// CPU and memory grants remain in their issuing spaces throughout unwind.
    pub fn with_provisioned_installed_pair<
        T,
        const G: usize,
        const S: usize,
        const A: usize,
        const K: usize,
    >(
        &mut self,
        owner: &mut RecoveredDeploymentTotalControlPlane<G, S, A, K, 2>,
        request: ServicePairProvisionRequest,
        installed: &InstalledServiceImages<'_>,
        roles: [(TotalServicePreparationBinding, &str); 2],
        scratch: &mut [u8],
        bind: impl FnOnce(ServiceGuestPair<'_>) -> T,
    ) -> Result<T, ServiceGuestPairError> {
        let members = request.check_images(owner, installed, roles)?;
        owner.with_guest_charges(
            members,
            &mut self.memory,
            &mut self.cpu,
            self.cpu_issuer,
            scratch,
            bind,
        )
    }
}

// Legacy callers hold both grants in the pool space. An independent CPU
// owner's handle must always be checked and retired in its own issuing space.
trait CpuIssuer<const C: usize, const CPU: usize> {
    fn space<'a>(&'a self, memory: &'a CapabilitySpace<C>) -> &'a CapabilitySpace<CPU>;
}

struct SharedIssuer;
impl<const C: usize> CpuIssuer<C, C> for SharedIssuer {
    fn space<'a>(&'a self, memory: &'a CapabilitySpace<C>) -> &'a CapabilitySpace<C> {
        memory
    }
}

impl<const C: usize, const CPU: usize> CpuIssuer<C, CPU> for &CapabilitySpace<CPU> {
    fn space<'a>(&'a self, _: &'a CapabilitySpace<C>) -> &'a CapabilitySpace<CPU> {
        self
    }
}

struct GuestCharges<
    'a,
    'p,
    'c,
    const P: usize,
    const O: usize,
    const M: usize,
    const C: usize,
    const B: usize,
    const V: usize,
    const CPU: usize,
    I: CpuIssuer<C, CPU>,
> {
    issuer: I,
    pool: &'a mut ServicePairPool<'p, P, O, M, C>,
    cpu: &'a mut ServiceGuestCpuBudget<'c, B, V>,
    objects: [Option<(MemoryObjectId, Capability)>; 2],
    slots: [Option<VcpuReservationId>; 2],
}

impl<
    const P: usize,
    const O: usize,
    const M: usize,
    const C: usize,
    const B: usize,
    const V: usize,
    const CPU: usize,
    I: CpuIssuer<C, CPU>,
> GuestCharges<'_, '_, '_, P, O, M, C, B, V, CPU, I>
{
    fn reserve<'i>(
        &mut self,
        index: usize,
        image: ReservedServiceImage<'i>,
    ) -> Result<ReservedServiceGuest<'i>, ServiceGuestPairError> {
        let pages = (image.image().len() as u64).div_ceil(PAGE_SIZE);
        let (ram, cap) = reserve_microvm_guest_ram(
            self.pool.ledger,
            self.pool.pool,
            self.pool.allocate,
            pages,
            self.pool.capabilities,
        )
        .map_err(ServiceGuestPairError::Memory)?;
        let object = ram.object();
        self.objects[index] = Some((object, cap));
        let prepared =
            prepare_microvm_guest_ram(self.pool.ledger, ram, cap, self.pool.capabilities)
                .map_err(ServiceGuestPairError::Ram)?;
        let vcpu = self
            .cpu
            .table
            .reserve_vcpus(
                self.cpu.budget,
                self.cpu.capability,
                image.spec().domain(),
                1,
                self.issuer.space(self.pool.capabilities),
            )
            .map_err(ServiceGuestPairError::Cpu)?;
        self.slots[index] = Some(vcpu);
        Ok(ReservedServiceGuest {
            image,
            ram: object,
            vcpu,
            prepared,
        })
    }
}

impl<
    const P: usize,
    const O: usize,
    const M: usize,
    const C: usize,
    const B: usize,
    const V: usize,
    const CPU: usize,
    I: CpuIssuer<C, CPU>,
> Drop for GuestCharges<'_, '_, '_, P, O, M, C, B, V, CPU, I>
{
    fn drop(&mut self) {
        for i in (0..2).rev() {
            if let Some(slot) = self.slots[i].take() {
                self.cpu
                    .table
                    .release_vcpus(
                        slot,
                        self.cpu.capability,
                        self.issuer.space(self.pool.capabilities),
                    )
                    .expect("exclusive stopped CPU reservation with retained control");
            }
            if let Some((object, cap)) = self.objects[i].take() {
                self.pool
                    .ledger
                    .release_object(object, cap, self.pool.capabilities)
                    .expect("unmapped ledger object with retained control");
            }
        }
    }
}

// Transfer the same cleanup records used by GuestCharges, only after both
// image, RAM and CPU identities have been obtained from the issuing ledgers.
#[cfg(test)]
pub(super) type WorkloadRegistrationId = (MemoryObjectId, MemoryObjectId, VcpuReservationId);

#[cfg(test)]
pub(super) struct WorkloadWithdrawal {
    objects: [Option<(MemoryObjectId, Capability)>; 2],
    slots: [Option<VcpuReservationId>; 2],
}

#[cfg(test)]
impl WorkloadWithdrawal {
    pub(super) fn reserve<'image, const P: usize, const O: usize, const M: usize, const C: usize,
        const B: usize, const V: usize, const CPU: usize>(
        images: [ReservedServiceImage<'image>; 2], pool: &mut ServicePairPool<'_, P, O, M, C>,
        cpu: &mut ServiceGuestCpuBudget<'_, B, V>, issuer: &CapabilitySpace<CPU>,
    ) -> Result<(Self, [StoppedServiceImage<'image>; 2]), ServiceGuestPairError> {
        let mut charges = GuestCharges { issuer, pool, cpu, objects: [None; 2], slots: [None; 2] };
        let [ping, pong] = images;
        let first = charges.reserve(0, ping)?.into_stopped_image().map_err(ServiceGuestPairError::Ram)?;
        let second = charges.reserve(1, pong)?.into_stopped_image().map_err(ServiceGuestPairError::Ram)?;
        Ok((Self {
            objects: core::mem::take(&mut charges.objects),
            slots: core::mem::take(&mut charges.slots),
        }, [first, second]))
    }

    /// Identities from the issuer's retained withdrawal handles, in the same
    /// order as the staging allocations made before guest RAM was reserved.
    pub(super) fn registrations(&self, staging: [MemoryObjectId; 2])
        -> [WorkloadRegistrationId; 2]
    {
        [0, 1].map(|i| (
            staging[i],
            self.objects[i].as_ref().expect("both RAM charges held").0,
            self.slots[i].expect("both stopped vCPU slots held"),
        ))
    }

    pub(super) fn withdraw<const P: usize, const O: usize, const M: usize, const C: usize,
        const B: usize, const V: usize, const CPU: usize>(
        self, pool: &mut ServicePairPool<'_, P, O, M, C>,
        cpu: &mut ServiceGuestCpuBudget<'_, B, V>, issuer: &CapabilitySpace<CPU>,
    ) {
        drop(GuestCharges { issuer, pool, cpu, objects: self.objects, slots: self.slots });
    }
}

impl<const G: usize, const S: usize, const A: usize, const K: usize>
    RecoveredDeploymentTotalControlPlane<G, S, A, K, 2>
{
    /// The sole native consumer must destroy the VM and erase its own buffers
    /// before returning. No runtime period, device grant or start right is issued.
    pub fn with_reserved_service_guests<
        T,
        const P: usize,
        const O: usize,
        const M: usize,
        const C: usize,
        const B: usize,
        const V: usize,
    >(
        &mut self,
        members: [ServicePairMember<'_, '_>; 2],
        pool: &mut ServicePairPool<'_, P, O, M, C>,
        cpu: &mut ServiceGuestCpuBudget<'_, B, V>,
        scratch: &mut [u8],
        bind: impl FnOnce(ServiceGuestPair<'_>) -> T,
    ) -> Result<T, ServiceGuestPairError> {
        self.with_guest_charges(members, pool, cpu, SharedIssuer, scratch, bind)
    }

    fn with_guest_charges<
        T,
        const P: usize,
        const O: usize,
        const M: usize,
        const C: usize,
        const B: usize,
        const V: usize,
        const CPU: usize,
        I: CpuIssuer<C, CPU>,
    >(
        &mut self,
        members: [ServicePairMember<'_, '_>; 2],
        pool: &mut ServicePairPool<'_, P, O, M, C>,
        cpu: &mut ServiceGuestCpuBudget<'_, B, V>,
        issuer: I,
        scratch: &mut [u8],
        bind: impl FnOnce(ServiceGuestPair<'_>) -> T,
    ) -> Result<T, ServiceGuestPairError> {
        // reserve_vcpus checks the exact budget object; also require the right
        // to retire those fresh reservations before mutating either ledger.
        issuer
            .space(pool.capabilities)
            .authorize(cpu.capability, Rights::ALLOCATE.union(Rights::CONTROL))
            .map_err(|e| ServiceGuestPairError::Cpu(CpuResourceError::Capability(e)))?;
        let selection = InstalledPairSelection {
            activation: self.installed_admission().release().active_release(),
            images: members.map(|m| (m.binding.domain(), *m.image.artifact().digest())),
        };
        self.with_reserved_pair_pool(members, pool, scratch, |[a, b], pool| {
            let mut charges = GuestCharges {
                issuer,
                pool,
                cpu,
                objects: [None; 2],
                slots: [None; 2],
            };
            let a = charges.reserve(0, a)?;
            let b = charges.reserve(1, b)?;
            #[cfg(test)]
            let is_live = |object| charges.pool.ledger.object_pool(object) == Ok(charges.pool.pool);
            Ok(bind(ServiceGuestPair {
                guests: [a, b],
                selection,
                #[cfg(test)]
                fixture_charges: FixtureGuestChargeOwner {
                    records: &charges.objects,
                    is_live: &is_live,
                },
                #[cfg(test)]
                fixture_network_member: members
                    .iter()
                    .position(|member| member.package == "org.mrml.fixture.network"),
            }))
        })
        .map_err(ServiceGuestPairError::Admission)?
    }
}

#[cfg(test)]
mod registration_tests {
    use super::*;
    use core::cell::Cell;
    use mrml_package_format::{
        ActivatedSystemGeneration, ActivatedSystemRelease, SystemReleaseIdentity,
    };

    fn activation(sequence: u64) -> ActivatedSystemRelease {
        let generation =
            ActivatedSystemGeneration::new(1, [1; 64], [2; 64], sequence, 3, 1).unwrap();
        let release = SystemReleaseIdentity::from_digests([3; 64], [4; 64], None).unwrap();
        ActivatedSystemRelease::new(generation, release)
    }

    #[test]
    fn stopped_pair_lookup_requires_ordered_images_and_current_activation() {
        let images = [(ObjectId(1), [1; 64]), (ObjectId(2), [2; 64])];
        let selection = InstalledPairSelection {
            activation: activation(1),
            images,
        };
        assert!(selection.matches(&activation(1), &images));
        assert!(!selection.matches(&activation(2), &images));
        selection
            .register([1u8, 2], Ok::<_, ()>, |mut held| {
                assert_eq!(held.members_for(&activation(1), &images), Some(&[1, 2]));
                assert!(held.members_for(&activation(2), &images).is_none());
                assert!(
                    held.members_for(&activation(1), &[images[1], images[0]])
                        .is_none()
                );
                let swapped_payloads = [(images[0].0, images[1].1), (images[1].0, images[0].1)];
                assert!(
                    held.members_for(&activation(1), &swapped_payloads)
                        .is_none()
                );
                assert!(held.withdraw());
                assert!(held.members_for(&activation(1), &images).is_none());
            })
            .unwrap();
    }

    #[test]
    fn second_registration_refusal_retires_first_without_lending_pair() {
        struct Registration<'a>(&'a Cell<bool>);
        impl Drop for Registration<'_> {
            fn drop(&mut self) {
                self.0.set(true);
            }
        }

        let retired = Cell::new(false);
        let selection = InstalledPairSelection {
            activation: activation(1),
            images: [(ObjectId(1), [1; 64]), (ObjectId(2), [2; 64])],
        };
        let result = selection.register(
            [true, false],
            |accept| {
                if accept {
                    Ok(Registration(&retired))
                } else {
                    Err(())
                }
            },
            |_| panic!("partial registration escaped"),
        );
        assert_eq!(result, Err::<(), _>(()));
        assert!(retired.get());
    }
}
