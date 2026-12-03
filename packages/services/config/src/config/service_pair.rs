//! Scoped, pre-entry custody of two images from one installed activation.
use super::*;
use mrml_kernel::PeError;

#[derive(Clone, Copy)]
pub struct ServicePairMember<'a, 'image> {
    pub binding: TotalServicePreparationBinding,
    pub package: &'a str,
    pub image: &'a VerifiedExecutable<'image>,
}

/// An existing allocation authority. This path cannot create a pool or grant
/// either service access to it.
pub struct ServicePairPool<'a, const P: usize, const O: usize, const M: usize, const C: usize> {
    pub ledger: &'a mut MemoryPoolTable<P, O, M>,
    pub pool: MemoryPoolId,
    pub allocate: Capability,
    pub capabilities: &'a mut CapabilitySpace<C>,
}

/// Borrow of a materialized image in host-owned staging and its exact charge.
/// The object identity carries no capability and supplies no guest mapping.
pub struct ReservedServiceImage<'a> {
    spec: IsolationServiceSpec,
    digest: [u8; 64],
    object: MemoryObjectId,
    image: &'a [u8],
    entry: u64,
}

impl ReservedServiceImage<'_> {
    pub const fn spec(&self) -> IsolationServiceSpec {
        self.spec
    }
    pub const fn digest(&self) -> &[u8; 64] {
        &self.digest
    }
    pub const fn object(&self) -> MemoryObjectId {
        self.object
    }
    pub const fn image(&self) -> &[u8] {
        self.image
    }
    pub const fn entry(&self) -> u64 {
        self.entry
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum ServicePairError {
    Preparation(CompleteTotalServicePreparationError),
    ReleaseMismatch,
    BackingSize,
    Memory(MemoryResourceError),
    Image(PeError),
}

// Never returned or passed to the callback. All slots and object capabilities
// remain private; a caller cannot forget the guard or mutate its ledgers.
struct Reservation<'a, 'pool, const P: usize, const O: usize, const M: usize, const C: usize> {
    routes: Option<PreparedTotalServiceSet<2>>,
    table: &'a mut IsolationAdmissionTable<2>,
    pool: &'a mut ServicePairPool<'pool, P, O, M, C>,
    objects: [Option<(MemoryObjectId, Capability)>; 2],
    backing: &'a mut [u8],
    materializing: bool,
}

impl<const P: usize, const O: usize, const M: usize, const C: usize> Drop
    for Reservation<'_, '_, P, O, M, C>
{
    fn drop(&mut self) {
        if self.materializing {
            self.backing.fill(0);
        }
        for (id, control) in self.objects.iter_mut().rev().filter_map(Option::take) {
            // No mappings or physical registration can exist. CONTROL is held
            // exclusively and was issued with the original object.
            self.pool
                .ledger
                .release_object(id, control, self.pool.capabilities)
                .expect("exclusively held unpublished service image");
        }
        self.routes
            .take()
            .expect("held service set")
            .cancel_all(self.table)
            .expect("exclusively held service routes");
    }
}

impl<const G: usize, const S: usize, const A: usize, const K: usize>
    RecoveredDeploymentTotalControlPlane<G, S, A, K, 2>
{
    /// Reserve the complete two-domain activation and two disjoint image
    /// buffers for a bounded operation while both services are stopped.
    /// The caller lends previously allocated ordinary scratch and a pool
    /// capability. No guest addresses, device rights or execution are issued.
    pub fn with_reserved_service_pair<
        T,
        const P: usize,
        const O: usize,
        const M: usize,
        const C: usize,
    >(
        &mut self,
        members: [ServicePairMember<'_, '_>; 2],
        pool: &mut ServicePairPool<'_, P, O, M, C>,
        scratch: &mut [u8],
        use_images: impl FnOnce([ReservedServiceImage<'_>; 2]) -> T,
    ) -> Result<T, ServicePairError> {
        self.with_reserved_pair_pool(members, pool, scratch, |images, _| use_images(images))
    }

    pub(super) fn with_reserved_pair_pool<
        T,
        const P: usize,
        const O: usize,
        const M: usize,
        const C: usize,
    >(
        &mut self,
        members: [ServicePairMember<'_, '_>; 2],
        pool: &mut ServicePairPool<'_, P, O, M, C>,
        scratch: &mut [u8],
        use_images: impl FnOnce(
            [ReservedServiceImage<'_>; 2],
            &mut ServicePairPool<'_, P, O, M, C>,
        ) -> T,
    ) -> Result<T, ServicePairError> {
        let lengths = members
            .each_ref()
            .map(|m| m.image.image().image_size() as usize);
        let total = lengths[0]
            .checked_add(lengths[1])
            .ok_or(ServicePairError::BackingSize)?;
        let backing = scratch
            .get_mut(..total)
            .ok_or(ServicePairError::BackingSize)?;
        let bindings = members.each_ref().map(|m| m.binding);
        let routes = self
            .prepare_complete_service_set(&bindings)
            .map_err(ServicePairError::Preparation)?;
        let specs = bindings.map(|b| {
            routes
                .spec(b.domain())
                .expect("complete prepared service set")
        });
        let release = self.installed_admission().release();
        if !members
            .iter()
            .zip(specs)
            .all(|(m, spec)| release.matches_microvm_service(spec, m.package, m.image))
        {
            routes
                .cancel_all(self.admission_mut())
                .expect("unpublished complete service set");
            return Err(ServicePairError::ReleaseMismatch);
        }
        let mut reservation = Reservation {
            routes: Some(routes),
            table: self.admission_mut(),
            pool,
            backing,
            objects: [None; 2],
            materializing: false,
        };
        let mut charge = |index: usize| {
            let pages = (lengths[index] as u64).div_ceil(PAGE_SIZE);
            let pool = &mut reservation.pool;
            let (id, control) = pool
                .ledger
                .allocate_object(
                    pool.pool,
                    pool.allocate,
                    pages,
                    MemoryBackingKind::Anonymous,
                    Rights::CONTROL,
                    pool.capabilities,
                )
                .map_err(ServicePairError::Memory)?;
            reservation.objects[index] = Some((id, control));
            Ok(id)
        };
        let first = charge(0)?;
        let second = charge(1)?;
        reservation.materializing = true;
        let (a, b) = reservation.backing.split_at_mut(lengths[0]);
        let a_entry = members[0]
            .image
            .image()
            .materialize(a)
            .map_err(ServicePairError::Image)?;
        let b_entry = members[1]
            .image
            .image()
            .materialize(b)
            .map_err(ServicePairError::Image)?;
        Ok(use_images(
            [
                ReservedServiceImage {
                    spec: specs[0],
                    digest: *members[0].image.artifact().digest(),
                    object: first,
                    image: a,
                    entry: a_entry,
                },
                ReservedServiceImage {
                    spec: specs[1],
                    digest: *members[1].image.artifact().digest(),
                    object: second,
                    image: b,
                    entry: b_entry,
                },
            ],
            reservation.pool,
        ))
    }
}
