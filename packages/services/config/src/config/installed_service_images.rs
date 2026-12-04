//! Select two signed file generations from one installed recovery session.
use super::*;

/// The storage handle authorizes a read. The pinned root authenticates the image.
pub struct InstalledServiceRead<'a, 'out> {
    pub file: (StorageObjectId, u64),
    pub handle: StorageHandle,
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
        let [a, b] = &mut buffers;
        let files = self.read_verified_service_pair([
            InstalledServiceRead { file: first.file, handle: first.handle, root: first.root, output: a.0 },
            InstalledServiceRead { file: second.file, handle: second.handle, root: second.root, output: b.0 },
        ], authorities, principal)?;
        Ok(visit(self.selected(), &files))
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
