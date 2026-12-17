//! Owner-side preparation for an exact file and application incarnation.
//! The owner supplies the original supervisor tables and private destination.
//! No projection, IPC endpoint or guest mapping is installed here.
use super::{FilesystemOpenBroker, FilesystemOpenState};
use crate::{
    ExtentRecord, FileReadBackend, FileReadError, FileState, OwnedCowCheckedExtent,
    OwnedCowExtentError, StorageAuthorityTable, StorageHandle, StorageObjectId, StorageObjectKind,
    StoragePrincipal, StorageRights,
};
use core::cell::RefCell;
use mrml_kernel::{
    ApplicationMicrovmEndpoint, ApplicationMicrovmFactory, IsolationAdmissionTable,
    PreparedMicrovmApplicationBackend, RoutedIsolationApplication,
};

mod checked_application_backend {
    pub trait Sealed {}
    impl<B: super::FileReadBackend> Sealed for B {}
    impl Sealed for crate::OwnedCowCheckedExtent<'_> {}
}

/// The only supported checked-application readers are the reviewed normal
/// FileReadBackend and the Storage-owned, exact-pin offline extent reader.
/// Downstream consumers cannot provide a substitute implementation.
pub trait CheckedApplicationReadBackend: checked_application_backend::Sealed {
    type Error;

    #[doc(hidden)]
    fn read_bound_extent(
        &mut self,
        record: ExtentRecord,
        offset: u64,
        output: &mut [u8],
    ) -> Result<(), Self::Error>;
}

impl<B: FileReadBackend> CheckedApplicationReadBackend for B {
    type Error = B::Error;

    fn read_bound_extent(
        &mut self,
        record: ExtentRecord,
        offset: u64,
        output: &mut [u8],
    ) -> Result<(), Self::Error> {
        self.read_verified_extent(record, offset, output)
    }
}

impl CheckedApplicationReadBackend for OwnedCowCheckedExtent<'_> {
    type Error = OwnedCowExtentError;

    fn read_bound_extent(
        &mut self,
        record: ExtentRecord,
        offset: u64,
        output: &mut [u8],
    ) -> Result<(), Self::Error> {
        self.read_scoped_extent(record, offset, output)
    }
}
pub const MAX_APPLICATION_FILE_READ: usize = 65536;

#[derive(Debug, Eq, PartialEq)]
pub enum ApplicationFileReadError<E> {
    Denied,
    Busy,
    TooLarge,
    File(FileReadError<E>),
}

/// Identity observed from the retained Storage snapshot, not a READ grant or
/// an authenticated Deployment member-to-file association.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetainedFileVersion {
    object: StorageObjectId,
    generation: u64,
    length: u64,
}

/// A bounded, owned copy made through the original checked open. The bytes
/// remain immutable after collection, but this value is not a live READ grant,
/// a provider snapshot, or proof that the supplied FileState came from a mount.
pub struct OwnedApplicationFile<const CAP: usize> {
    version: RetainedFileVersion,
    owner: StoragePrincipal,
    opened: StorageHandle,
    bytes: [u8; CAP],
    length: usize,
}

impl<const CAP: usize> OwnedApplicationFile<CAP> {
    pub const fn version(&self) -> RetainedFileVersion {
        self.version
    }

    pub const fn owner(&self) -> StoragePrincipal {
        self.owner
    }

    pub const fn opened(&self) -> StorageHandle {
        self.opened
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}

impl RetainedFileVersion {
    pub const fn object(self) -> StorageObjectId {
        self.object
    }

    pub const fn generation(self) -> u64 {
        self.generation
    }

    pub const fn length(self) -> u64 {
        self.length
    }
}

/// Borrows the original opened handle, retained snapshot and backing before
/// a guest exists. This does not select a signed application member or grant
/// access to a child. The owner must retain all inputs for this borrow's life.
pub struct CheckedOpenedFileSnapshot<'a, B, const N: usize, const A: usize, const E: usize> {
    broker: &'a FilesystemOpenBroker<N>,
    authorities: &'a RefCell<StorageAuthorityTable<A>>,
    opened: StorageHandle,
    owner: StoragePrincipal,
    snapshot: &'a FileState<E>,
    backing: &'a mut B,
    scoped_liveness: Option<&'a dyn Fn() -> bool>,
}

impl<const N: usize> FilesystemOpenBroker<N> {
    /// Checks the original active open and READ authority without constructing
    /// a recipient or an application byte loan.
    pub fn checked_opened_file<'a, B: FileReadBackend, const A: usize, const E: usize>(
        &'a self,
        authorities: &'a RefCell<StorageAuthorityTable<A>>,
        opened: StorageHandle,
        owner: StoragePrincipal,
        snapshot: &'a FileState<E>,
        backing: &'a mut B,
    ) -> Result<CheckedOpenedFileSnapshot<'a, B, N, A, E>, ApplicationFileReadError<B::Error>> {
        self.checked_owned_snapshot(authorities, opened, owner, snapshot, backing)
    }

    pub(crate) fn checked_owned_snapshot<
        'a,
        B: CheckedApplicationReadBackend,
        const A: usize,
        const E: usize,
    >(
        &'a self,
        authorities: &'a RefCell<StorageAuthorityTable<A>>,
        opened: StorageHandle,
        owner: StoragePrincipal,
        snapshot: &'a FileState<E>,
        backing: &'a mut B,
    ) -> Result<CheckedOpenedFileSnapshot<'a, B, N, A, E>, ApplicationFileReadError<B::Error>> {
        let checked = CheckedOpenedFileSnapshot {
            broker: self,
            authorities,
            opened,
            owner,
            snapshot,
            backing,
            scoped_liveness: None,
        };
        checked.version()?;
        Ok(checked)
    }
}

impl<B: CheckedApplicationReadBackend, const N: usize, const A: usize, const E: usize>
    CheckedOpenedFileSnapshot<'_, B, N, A, E>
{
    /// Collects one complete file through the checked original open into
    /// private owned memory. Failure retains this checked owner and exposes
    /// no partial copy. The backend must already meet FileReadBackend's
    /// immutable-generation contract for the duration of the read.
    pub fn collect_owned<const CAP: usize>(
        &mut self,
    ) -> Result<OwnedApplicationFile<CAP>, ApplicationFileReadError<B::Error>> {
        let before = self.version()?;
        let length =
            usize::try_from(before.length()).map_err(|_| ApplicationFileReadError::TooLarge)?;
        if CAP > MAX_APPLICATION_FILE_READ || length > CAP {
            return Err(ApplicationFileReadError::TooLarge);
        }
        let mut bytes = [0; CAP];
        self.read_at(0, &mut bytes[..length])?;
        if self.version()? != before {
            return Err(ApplicationFileReadError::Denied);
        }
        Ok(OwnedApplicationFile {
            version: before,
            owner: self.owner,
            opened: self.opened,
            bytes,
            length,
        })
    }

    /// Rechecks the same open and principal. A returned value is descriptive;
    /// it cannot by itself authorize a read or prove catalog provenance.
    pub fn version(&self) -> Result<RetainedFileVersion, ApplicationFileReadError<B::Error>> {
        if self.scoped_liveness.is_some_and(|live| !live()) {
            return Err(ApplicationFileReadError::Denied);
        }
        if !self.broker.opened.iter().flatten().any(|record| {
            record.owner == self.owner
                && record.state == FilesystemOpenState::Active(self.opened)
                && record.volume == self.snapshot.object().volume()
                && record
                    .child_generation
                    .is_none_or(|generation| generation == self.snapshot.generation())
        }) {
            return Err(ApplicationFileReadError::Denied);
        }
        let authorities = self
            .authorities
            .try_borrow()
            .map_err(|_| ApplicationFileReadError::Busy)?;
        if authorities.authorize(
            self.opened,
            self.owner,
            StorageObjectKind::File,
            StorageRights::READ,
        ) != Ok(self.snapshot.object())
        {
            return Err(ApplicationFileReadError::Denied);
        }
        Ok(RetainedFileVersion {
            object: self.snapshot.object(),
            generation: self.snapshot.generation(),
            length: self.snapshot.length(),
        })
    }

    /// Reads only through the original READ grant and the retained version's
    /// verified extents. Refusal clears the destination and retains the owner.
    pub fn read_at(
        &mut self,
        offset: u64,
        output: &mut [u8],
    ) -> Result<(), ApplicationFileReadError<B::Error>> {
        let result = (|| {
            if output.len() > MAX_APPLICATION_FILE_READ {
                return Err(ApplicationFileReadError::TooLarge);
            }
            self.version()?;
            let authorities = self
                .authorities
                .try_borrow()
                .map_err(|_| ApplicationFileReadError::Busy)?;
            // Hold and revalidate the independent file capability throughout
            // the transfer, for either of the sealed exact readers.
            let object = authorities
                .authorize(
                    self.opened,
                    self.owner,
                    StorageObjectKind::File,
                    StorageRights::READ,
                )
                .map_err(|error| ApplicationFileReadError::File(FileReadError::Authority(error)))?;
            if object != self.snapshot.object() {
                return Err(ApplicationFileReadError::File(FileReadError::WrongFile));
            }
            self.snapshot
                .read_verified_ranges(offset, output, |record, start, destination| {
                    self.backing.read_bound_extent(record, start, destination)
                })
                .map_err(ApplicationFileReadError::File)?;
            Ok(())
        })();
        if result.is_err() {
            output.fill(0);
        }
        result
    }
}

impl<'a, B: CheckedApplicationReadBackend, const N: usize, const A: usize, const E: usize>
    CheckedOpenedFileSnapshot<'a, B, N, A, E>
{
    /// The provider may add a second required liveness check to its original
    /// file open. It cannot use this to create or widen a file admission.
    pub(crate) fn require_scoped_liveness(
        mut self,
        live: &'a dyn Fn() -> bool,
    ) -> Result<Self, ApplicationFileReadError<B::Error>> {
        self.scoped_liveness = Some(live);
        self.version()?;
        Ok(self)
    }
}
/// The exact route and its authoritative, live supervisor state. These inputs
/// come from the owner at installation, never from a guest request.
pub struct ApplicationFileRecipient<'a, F: ApplicationMicrovmFactory, const D: usize> {
    pub route: &'a RoutedIsolationApplication<ApplicationMicrovmEndpoint>,
    pub admission: &'a RefCell<IsolationAdmissionTable<D>>,
    pub backend: &'a RefCell<PreparedMicrovmApplicationBackend<F>>,
}

/// A read-only owner operation, pinned to one opened handle, COW snapshot,
/// verified extent backend and recipient. Dropping it ends the operation.
pub struct ApplicationFileRead<
    'a,
    F: ApplicationMicrovmFactory,
    B,
    const D: usize,
    const A: usize,
    const E: usize,
> {
    recipient: ApplicationFileRecipient<'a, F, D>,
    pub(super) mount_generation: u64,
    authorities: &'a RefCell<StorageAuthorityTable<A>>,
    opened: StorageHandle,
    owner: StoragePrincipal,
    snapshot: &'a FileState<E>,
    backing: &'a mut B,
}

impl<const N: usize> FilesystemOpenBroker<N> {
    /// The owner designates an existing READ + DELEGATE open for this exact
    /// recipient. The returned facet exposes only bounded private staging.
    pub fn prepare_application_read<
        'a,
        F: ApplicationMicrovmFactory,
        B: FileReadBackend,
        const D: usize,
        const A: usize,
        const E: usize,
    >(
        &self,
        recipient: ApplicationFileRecipient<'a, F, D>,
        authorities: &'a RefCell<StorageAuthorityTable<A>>,
        opened: StorageHandle,
        owner: StoragePrincipal,
        snapshot: &'a FileState<E>,
        backing: &'a mut B,
    ) -> Result<ApplicationFileRead<'a, F, B, D, A, E>, ApplicationFileReadError<B::Error>> {
        let record = self
            .opened
            .iter()
            .flatten()
            .find(|r| {
                r.owner == owner
                    && r.state == FilesystemOpenState::Active(opened)
                    && r.volume == snapshot.object().volume()
                    && r.child_generation
                        .is_none_or(|generation| generation == snapshot.generation())
            })
            .ok_or(ApplicationFileReadError::Denied)?;
        let source = *recipient.route.endpoint();
        let read = ApplicationFileRead {
            mount_generation: record.mount_generation,
            recipient,
            authorities,
            opened,
            owner,
            snapshot,
            backing,
        };
        read.checked_len(source)?;
        Ok(read)
    }
}

impl<F: ApplicationMicrovmFactory, const D: usize> ApplicationFileRecipient<'_, F, D> {
    fn while_live<T, E>(
        &self,
        source: ApplicationMicrovmEndpoint,
        f: impl FnOnce() -> Result<T, ApplicationFileReadError<E>>,
    ) -> Result<T, ApplicationFileReadError<E>> {
        let admission = self
            .admission
            .try_borrow()
            .map_err(|_| ApplicationFileReadError::Busy)?;
        let backend = self
            .backend
            .try_borrow()
            .map_err(|_| ApplicationFileReadError::Busy)?;
        if source != *self.route.endpoint()
            || source.spec() != self.route.spec()
            || !self.route.is_live_in(&admission)
            || backend.active_guest(source).is_err()
        {
            return Err(ApplicationFileReadError::Denied);
        }
        f()
    }
}

impl<
    F: ApplicationMicrovmFactory,
    B: FileReadBackend,
    const D: usize,
    const A: usize,
    const E: usize,
> ApplicationFileRead<'_, F, B, D, A, E>
{
    /// Revalidate both the running recipient and open object even if the
    /// consumer has a resident page and needs no new backing bytes.
    pub fn checked_len(
        &self,
        source: ApplicationMicrovmEndpoint,
    ) -> Result<u64, ApplicationFileReadError<B::Error>> {
        self.recipient.while_live(source, || {
            let access = self
                .authorities
                .try_borrow()
                .map_err(|_| ApplicationFileReadError::Busy)?;
            if access.authorize(
                self.opened,
                self.owner,
                StorageObjectKind::File,
                StorageRights::READ.union(StorageRights::DELEGATE),
            ) != Ok(self.snapshot.object())
            {
                return Err(ApplicationFileReadError::Denied);
            }
            Ok(self.snapshot.length())
        })
    }

    /// The supervisor supplies the authenticated source independently of
    /// offset and length. The caller retains the buffer on the owner side.
    pub fn stage_extent(
        &mut self,
        source: ApplicationMicrovmEndpoint,
        offset: u64,
        private: &mut [u8],
    ) -> Result<(), ApplicationFileReadError<B::Error>> {
        self.with_staged_extent(source, offset, private, |_| ())
    }

    /// Keep admission, backend and storage authority borrowed through delivery.
    pub(super) fn with_staged_extent<R>(
        &mut self,
        source: ApplicationMicrovmEndpoint,
        offset: u64,
        private: &mut [u8],
        consume: impl FnOnce(&[u8]) -> R,
    ) -> Result<R, ApplicationFileReadError<B::Error>> {
        if private.len() > MAX_APPLICATION_FILE_READ {
            return Err(ApplicationFileReadError::TooLarge);
        }
        let result = self.recipient.while_live(source, || {
            let access = self
                .authorities
                .try_borrow()
                .map_err(|_| ApplicationFileReadError::Busy)?;
            self.snapshot
                .read(
                    &access,
                    self.opened,
                    self.owner,
                    offset,
                    private,
                    self.backing,
                )
                .map_err(ApplicationFileReadError::File)?;
            Ok(consume(private))
        });
        if result.is_err() {
            private.fill(0);
        }
        result
    }
}
