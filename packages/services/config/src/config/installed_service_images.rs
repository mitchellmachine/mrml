//! Select two signed file generations from one installed recovery session.
use super::*;

/// The storage handle authorizes a read. The pinned root authenticates the image.
pub struct InstalledServiceRead<'a, 'out> {
    pub file: (StorageObjectId, u64),
    pub handle: StorageHandle,
    pub root: &'a TrustRoot,
    pub output: &'out mut [u8],
}

/// One owner-selected checkpoint record and its expected installed file generation.
pub struct CheckpointServiceRead<'a, 'out> {
    pub grant_index: usize,
    pub file: (StorageObjectId, u64),
    pub root: &'a TrustRoot,
    pub output: &'out mut [u8],
}

// Own the two exclusive scratch borrows for one verification visit. Verified
// executables borrow these buffers, so they cannot escape the visitor.
struct ReadScratch<'a>(&'a mut [u8]);

impl Drop for ReadScratch<'_> {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

pub struct InstalledServiceImages<'out> {
    installed: InstalledRecoveryDeviceSelection,
    volume: VolumeId,
    root_generation: u64,
    images: [VerifiedExecutable<'out>; 2],
}

impl<'a, B: BlockServiceBackend, const D: usize, const S: usize, const E: usize, const O: usize>
    RecoveredInstalledStableTotalSystemSelection<'a, B, D, S, E, O>
{
    /// Read both files through this session and lend their evidence alongside
    /// the four control files selected by the same recovered graph. The caller
    /// retains the session and existing file rights. Both scratch slices are
    /// cleared on return, including a read or visitor refusal.
    pub fn with_verified_service_pair<const A: usize, R>(
        &mut self,
        boot: &BootHandoff,
        reads: [InstalledServiceRead<'_, '_>; 2],
        authorities: &StorageAuthorityTable<A>,
        principal: StoragePrincipal,
        visit: impl FnOnce(SelectedStableTotalSystemRecovery<'_, E>, &InstalledServiceImages<'_>) -> R,
    ) -> Result<R, InstalledServiceExecutableError<B::Error>> {
        let [first, second] = reads;
        let mut buffers = [ReadScratch(first.output), ReadScratch(second.output)];
        self.check_pair_handoff(boot)?;
        let [a, b] = &mut buffers;
        let files = self.read_verified_service_pair([
            InstalledServiceRead { file: first.file, handle: first.handle, root: first.root, output: a.0 },
            InstalledServiceRead { file: second.file, handle: second.handle, root: second.root, output: b.0 },
        ], authorities, principal)?;
        Ok(visit(self.selected(), &files))
    }

    fn check_pair_handoff(&self, boot: &BootHandoff) -> Result<(), InstalledServiceExecutableError<B::Error>> {
        let (volume, generation) = validate_installed_selection_for_handoff(self.installed(), boot)
            .map_err(|_| InstalledServiceExecutableError::RecoveryRootMismatch)?;
        let selected = self.selected();
        let root_block = self.recovered.selected.reachable().selected().block();
        if selected.volume() != volume
            || selected.root_generation() != generation
            || root_block != self.installed().active_superblock()
        {
            return Err(InstalledServiceExecutableError::RecoveryRootMismatch);
        }
        Ok(())
    }

    pub fn read_verified_service_pair<'out, const A: usize>(
        &mut self,
        reads: [InstalledServiceRead<'_, 'out>; 2],
        authorities: &StorageAuthorityTable<A>,
        principal: StoragePrincipal,
    ) -> Result<InstalledServiceImages<'out>, InstalledServiceExecutableError<B::Error>> {
        self.select_service_files(reads.each_ref().map(|r| r.file))
            .map_err(|e| {
                InstalledServiceExecutableError::File(InstalledServiceFileReadError::Selection(e))
            })?;
        let mut read = |r: InstalledServiceRead<'_, 'out>| {
            self.read_verified_service_executable(
                r.file,
                authorities,
                r.handle,
                principal,
                r.root,
                r.output,
            )
        };
        let [a, b] = reads;
        let images = [read(a)?, read(b)?];
        Ok(InstalledServiceImages {
            installed: self.installed(),
            volume: self.selected().volume(),
            root_generation: self.selected().root_generation(),
            images,
        })
    }
}

/// Refusal from the installed session or from the release-selected pair check.
#[derive(Debug)]
pub enum RecoveredServicePairError<E> {
    OwnerMismatch,
    FileAuthority,
    Read(InstalledServiceExecutableError<E>),
    Pair(ServiceGuestPairError),
}

impl<const G: usize, const S: usize, const A: usize, const K: usize>
    RecoveredDeploymentTotalControlPlane<G, S, A, K, 2>
{
    /// Select existing read-only handles after durable recovery. The provider
    /// must lend the same committed table held by Config. The indices locate
    /// records inside that borrow and no handle leaves this operation.
    #[allow(clippy::too_many_arguments)]
    pub fn with_checkpoint_service_pair<B: BlockServiceBackend, const D: usize,
        const N: usize, const E: usize, const O: usize, R>(
        &self,
        committed: &CommittedRecoveredStorageAuthorities<G>,
        session: &mut RecoveredInstalledStableTotalSystemSelection<'_, B, D, N, E, O>,
        handoff: &BootHandoff,
        request: &ServicePairProvisionRequest,
        roles: [(TotalServicePreparationBinding, &str); 2],
        reads: [CheckpointServiceRead<'_, '_>; 2],
        visit: impl FnOnce([ServicePairMember<'_, '_>; 2]) -> R,
    ) -> Result<R, RecoveredServicePairError<B::Error>> {
        let handles = if core::ptr::eq(committed, self.configuration().recovered().authorities()) {
            committed.select_file_read_pair(
                session.installed().principal,
                reads.each_ref().map(|read| (read.grant_index, read.file.0)),
            )
        } else {
            None
        };
        let Some([first, second]) = handles else {
            for read in reads { read.output.fill(0); }
            return Err(RecoveredServicePairError::FileAuthority);
        };
        let [a, b] = reads;
        self.with_recovered_service_pair(session, handoff, request, roles, [
            InstalledServiceRead { file: a.file, handle: first, root: a.root, output: a.output },
            InstalledServiceRead { file: b.file, handle: second, root: b.root, output: b.output },
        ], visit)
    }

    /// Lend the real stopped supervisor constructor only inside the verified file
    /// borrow. The resource owner must separately supply both policy READs and
    /// its ledgers before this entry can stage or reserve anything.
    #[cfg(all(test, feature = "stopped-replacement-fixture"))]
    pub(crate) fn with_checkpoint_stopped_entry<B: BlockServiceBackend, const D: usize,
        const N: usize, const E: usize, const O: usize, R>(
        &mut self,
        session: &mut RecoveredInstalledStableTotalSystemSelection<'_, B, D, N, E, O>,
        handoff: &BootHandoff,
        request: &ServicePairProvisionRequest,
        roles: [(TotalServicePreparationBinding, &str); 2],
        reads: [CheckpointServiceRead<'_, '_>; 2],
        supervisor: &crate::stopped_fixture::StoppedFixtureSupervisor<'_>,
        visit: impl FnOnce(crate::stopped_fixture::StoppedFixtureRecovery<'_, G, S, A, K>) -> R,
    ) -> Result<R, RecoveredServicePairError<B::Error>> {
        let [first, second] = reads;
        let mut buffers = [ReadScratch(first.output), ReadScratch(second.output)];
        self.check_pair_owner(session, handoff, request)?;
        let principal = session.installed().principal;
        let grants = self.configuration().recovered().authorities();
        let [ping, pong] = grants.select_file_read_pair(principal, [
            (first.grant_index, first.file.0), (second.grant_index, second.file.0),
        ]).ok_or(RecoveredServicePairError::FileAuthority)?;
        let [a, b] = &mut buffers;
        let files = session.read_verified_service_pair([
            InstalledServiceRead { file: first.file, handle: ping, root: first.root, output: a.0 },
            InstalledServiceRead { file: second.file, handle: pong, root: second.root, output: b.0 },
        ], grants.authority_table(), principal).map_err(RecoveredServicePairError::Read)?;
        request.check_images(self, &files, roles).map_err(RecoveredServicePairError::Pair)?;
        self.stopped_fixture_recovery(&files, supervisor).map(visit).map_err(RecoveredServicePairError::Pair)
    }

    fn check_pair_owner<B: BlockServiceBackend, const D: usize, const N: usize, const E: usize, const O: usize>(
        &self, session: &RecoveredInstalledStableTotalSystemSelection<'_, B, D, N, E, O>,
        handoff: &BootHandoff,
        request: &ServicePairProvisionRequest,
    ) -> Result<(), RecoveredServicePairError<B::Error>> {
        let admission = self.installed_admission();
        let grants = self.configuration().recovered().authorities();
        if session.installed() != admission.installed()
            || request.activation != admission.release().active_release()
            || request.policy != admission.policy()
            || grants.epoch() != request.policy.authority_epoch()
            || grants.volume() != session.selected().volume()
            || grants.root_generation() != session.selected().root_generation()
        {
            return Err(RecoveredServicePairError::OwnerMismatch);
        }
        let recovery = handoff.recovery_state().ok_or(RecoveredServicePairError::OwnerMismatch)?;
        self.configuration().recovered().validate_delivered_recovery(recovery)
            .map_err(|_| RecoveredServicePairError::OwnerMismatch)?;
        session.check_pair_handoff(handoff).map_err(RecoveredServicePairError::Read)?;
        Ok(())
    }

    // Both handles must already be valid in this owner's committed table.
    // No table, grant index or alternate principal is accepted from the caller.
    fn check_pair_file_reads(
        &self,
        installed: InstalledRecoveryDeviceSelection,
        files: [(StorageObjectId, StorageHandle); 2],
    ) -> bool {
        use mrml_storage::{StorageObjectKind, StorageRights};
        let grants = self.configuration().recovered().authorities();
        files[0].0 != files[1].0 && files.iter().all(|&(object, handle)| {
            grants.authority_table()
                .authorize(handle, installed.principal, StorageObjectKind::File, StorageRights::READ)
                == Ok(object)
        })
    }

    /// Lend both checked members for one visit. The installed provider retains
    /// its session and the recovered Config owner retains its file grants.
    #[allow(clippy::too_many_arguments)]
    pub fn with_recovered_service_pair<B: BlockServiceBackend, const D: usize,
        const N: usize, const E: usize, const O: usize, R>(
        &self,
        session: &mut RecoveredInstalledStableTotalSystemSelection<'_, B, D, N, E, O>,
        handoff: &BootHandoff,
        request: &ServicePairProvisionRequest,
        roles: [(TotalServicePreparationBinding, &str); 2],
        reads: [InstalledServiceRead<'_, '_>; 2],
        visit: impl FnOnce([ServicePairMember<'_, '_>; 2]) -> R,
    ) -> Result<R, RecoveredServicePairError<B::Error>> {
        let installed = session.installed();
        let grants = self.configuration().recovered().authorities();
        let checked = self.check_pair_owner(session, handoff, request).and_then(|()| {
            self.check_pair_file_reads(installed, reads.each_ref().map(|r| (r.file.0, r.handle)))
                .then_some(()).ok_or(RecoveredServicePairError::FileAuthority)
        });
        if let Err(error) = checked {
            for read in reads { read.output.fill(0); }
            return Err(error);
        }
        session.with_verified_service_pair(
            handoff, reads, grants.authority_table(), installed.principal,
            |_, files| request.check_images(self, files, roles).map(visit)
                .map_err(RecoveredServicePairError::Pair),
        ).map_err(RecoveredServicePairError::Read)?
    }
}

impl<'out> InstalledServiceImages<'out> {
    fn order<const N: usize>(
        &self,
        installed: &RecoveredInstalledTotalAdmission<N>,
        roles: [(ObjectId, &str); 2],
    ) -> Result<[usize; 2], ServicePairError> {
        if N != 2
            || self.installed != installed.installed()
            || self.volume != installed.recovery_volume()
            || self.root_generation != installed.recovery_root_generation()
            || roles[0].0 == roles[1].0
            || roles[0].1 == roles[1].1
        {
            return Err(ServicePairError::ReleaseMismatch);
        }
        let find = |(domain, package): (ObjectId, &str)| {
            let matches = self.images.each_ref().map(|image| {
                installed
                    .release()
                    .matches_installed_service_image(domain, package, image)
            });
            match matches {
                [true, false] => Ok(0),
                [false, true] => Ok(1),
                _ => Err(ServicePairError::ReleaseMismatch),
            }
        };
        let [a, b] = roles;
        let result = [find(a)?, find(b)?];
        if result[0] == result[1] {
            return Err(ServicePairError::ReleaseMismatch);
        }
        Ok(result)
    }

    #[cfg(all(test, feature = "stopped-replacement-fixture"))]
    pub(super) fn selected_digests<const N: usize>(
        &self,
        installed: &RecoveredInstalledTotalAdmission<N>,
        roles: [(ObjectId, &str); 2],
    ) -> Result<[[u8; 64]; 2], ServicePairError> {
        Ok(self.order(installed, roles)?.map(|i| *self.images[i].artifact().digest()))
    }

    #[cfg(any(test, target_os = "windows", target_os = "linux"))]
    pub(crate) fn in_release_order<const N: usize>(
        mut self,
        installed: &RecoveredInstalledTotalAdmission<N>,
        roles: [(ObjectId, &str); 2],
    ) -> Result<Self, ServicePairError> {
        let [first, _] = self.order(installed, roles)?;
        self.images.swap(0, first);
        Ok(self)
    }

    #[cfg(any(test, target_os = "windows", target_os = "linux"))]
    pub(crate) fn into_executables(self) -> [VerifiedExecutable<'out>; 2] {
        self.images
    }

    /// Bind each role to one exact installed file. Final admission and
    /// resource checks remain with the reservation owner.
    pub fn select_members<'a, const G: usize, const S: usize, const A: usize, const K: usize>(
        &'a self,
        owner: &RecoveredDeploymentTotalControlPlane<G, S, A, K, 2>,
        roles: [(TotalServicePreparationBinding, &'a str); 2],
    ) -> Result<[ServicePairMember<'a, 'out>; 2], ServicePairError> {
        let order = self.order(
            owner.installed_admission(),
            roles.map(|(b, p)| (b.domain(), p)),
        )?;
        Ok([0, 1].map(|i| ServicePairMember {
            binding: roles[i].0,
            package: roles[i].1,
            image: &self.images[order[i]],
        }))
    }
}
