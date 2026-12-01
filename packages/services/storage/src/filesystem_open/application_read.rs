//! Owner-side preparation for an exact file and application incarnation.
//! The owner supplies the original supervisor tables and private destination.
//! No projection, IPC endpoint or guest mapping is installed here.
use super::{FilesystemOpenBroker, FilesystemOpenState};
use crate::{
    FileReadBackend, FileReadError, FileState, StorageAuthorityTable, StorageHandle,
    StorageObjectKind, StoragePrincipal, StorageRights,
};
use core::cell::RefCell;
use mrml_kernel::{
    ApplicationMicrovmEndpoint, ApplicationMicrovmFactory, IsolationAdmissionTable,
    PreparedMicrovmApplicationBackend, RoutedIsolationApplication,
};

pub const MAX_APPLICATION_FILE_READ: usize = 65536;

#[derive(Debug, Eq, PartialEq)]
pub enum ApplicationFileReadError<E> {
    Denied,
    Busy,
    TooLarge,
    File(FileReadError<E>),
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
