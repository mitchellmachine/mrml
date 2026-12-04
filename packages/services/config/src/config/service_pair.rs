//! Scoped, pre-entry custody of two images from one installed activation.
use super::*;
use mrml_kernel::PeError;

#[derive(Clone, Copy)]
pub struct ServicePairMember<'a, 'image> {
    pub binding: TotalServicePreparationBinding,
    pub package: &'a str,
    pub image: &'a VerifiedExecutable<'image>,
}

impl ServicePairMember<'_, '_> {
    /// The staged PE image and the separate stopped guest image each occupy this many pages.
    pub fn stopped_image_pages_per_copy(&self) -> u64 {
        u64::from(self.image.image().image_size()).div_ceil(PAGE_SIZE)
    }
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
    image: StagedBytes<'a>,
    entry: u64,
}

enum StagedBytes<'a> {
    Borrowed(&'a [u8]),
    #[cfg(all(test, feature = "stopped-replacement-fixture"))]
    Retained(EraseOnWithdrawal<'a>),
}

#[cfg(all(test, feature = "stopped-replacement-fixture"))]
struct EraseOnWithdrawal<'a>(&'a mut [u8]);

#[cfg(all(test, feature = "stopped-replacement-fixture"))]
impl Drop for EraseOnWithdrawal<'_> {
    fn drop(&mut self) { self.0.fill(0); }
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
        match &self.image {
            StagedBytes::Borrowed(bytes) => bytes,
            #[cfg(all(test, feature = "stopped-replacement-fixture"))]
            StagedBytes::Retained(bytes) => bytes.0,
        }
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

pub(super) struct PreparedImages<'a, 'p, const P: usize, const O: usize, const M: usize, const C: usize> {
    reservation: Reservation<'a, 'p, P, O, M, C>,
    specs: [IsolationServiceSpec; 2],
    digests: [[u8; 64]; 2],
    objects: [MemoryObjectId; 2],
    entries: [u64; 2],
    split: usize,
}

#[cfg(all(test, feature = "stopped-replacement-fixture"))]
impl<'a, const P: usize, const O: usize, const M: usize, const C: usize>
    PreparedImages<'a, '_, P, O, M, C>
{
    /// Move the two original staging slices and their erase duty together.
    /// The remaining guard still owns both ledger charges and admission routes.
    pub(super) fn into_retained(mut self) -> (Self, [ReservedServiceImage<'a>; 2]) {
        let backing = core::mem::take(&mut self.reservation.backing);
        let (first, second) = backing.split_at_mut(self.split);
        let members = [(0, first), (1, second)].map(|(i, bytes)| ReservedServiceImage {
            spec: self.specs[i],
            digest: self.digests[i],
            object: self.objects[i],
            image: StagedBytes::Retained(EraseOnWithdrawal(bytes)),
            entry: self.entries[i],
        });
        (self, members)
    }
}

impl<'p, const P: usize, const O: usize, const M: usize, const C: usize> PreparedImages<'_, 'p, P, O, M, C> {
    pub(super) fn with_images<T>(&mut self, visit: impl FnOnce(
        [ReservedServiceImage<'_>; 2], &mut ServicePairPool<'p, P, O, M, C>,
    ) -> T) -> T {
        let (a, b) = self.reservation.backing.split_at(self.split);
        let images = [a, b];
        visit([0, 1].map(|i| ReservedServiceImage {
            spec: self.specs[i], digest: self.digests[i], object: self.objects[i],
            image: StagedBytes::Borrowed(images[i]), entry: self.entries[i],
        }), self.reservation.pool)
    }

    #[cfg(all(test, feature = "stopped-replacement-fixture"))]
    pub(super) fn pool(&mut self) -> &mut ServicePairPool<'p, P, O, M, C> {
        self.reservation.pool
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
        let mut prepared = self.prepare_pair_images(members, pool, scratch)?;
        Ok(prepared.with_images(use_images))
    }

    pub(super) fn prepare_pair_images<'a, 'p, const P: usize, const O: usize, const M: usize, const C: usize>(
        &'a mut self, members: [ServicePairMember<'_, '_>; 2],
        pool: &'a mut ServicePairPool<'p, P, O, M, C>, scratch: &'a mut [u8],
    ) -> Result<PreparedImages<'a, 'p, P, O, M, C>, ServicePairError> {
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
        Ok(PreparedImages {
            reservation, specs, digests: members.map(|m| *m.image.artifact().digest()),
            objects: [first, second], entries: [a_entry, b_entry], split: lengths[0],
        })
    }
}
