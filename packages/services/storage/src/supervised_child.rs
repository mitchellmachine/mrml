//! Correlate one canonical root file while its original Storage grant is live.
use super::*;
use crate::{DirectoryEntry, StorageName};
use fs::supervised_lookup;

#[derive(Clone, Copy)]
pub(super) struct SelectedChild {
    grant: StorageHandle,
    entry: DirectoryEntry,
}

#[derive(Clone, Copy)]
pub(super) enum ChildPhase {
    Lookup(u64),
    Open { sequence: u64, object: u64 },
    Bound { object: u64, file: fs::OpaqueHandle },
}

impl<const A: usize, const D: usize> FilesystemMountParent<'_, A, D> {
    pub(super) fn select_file(
        &self,
        name: StorageName,
        grant: StorageHandle,
    ) -> Result<SelectedChild, MountRegistrationError> {
        let (table, directory) = self.pin()?;
        let entry = directory
            .lookup(&table, self.handle, self.owner, name)
            .map_err(|_| MountRegistrationError::StaleDirectory)?;
        if entry.kind() != StorageObjectKind::File
            || table.authorize_file_child(self.handle, grant, self.owner) != Ok(entry.object())
        {
            return Err(MountRegistrationError::Authority);
        }
        Ok(SelectedChild { grant, entry })
    }

    fn check_file(&self, selected: SelectedChild) -> Result<(), MountRegistrationError> {
        if self
            .select_file(selected.entry.name(), selected.grant)?
            .entry
            != selected.entry
        {
            return Err(MountRegistrationError::StaleDirectory);
        }
        Ok(())
    }
}

impl<const N: usize, const C: usize> MountIpc<'_, N, C> {
    fn child_payload<const B: usize>(
        &self,
        state: &Cell<MountState>,
        endpoint: ObjectId,
        sequence: u64,
        reply: &FilesystemInboxMessage<'_, N, C>,
    ) -> Result<[u8; B], MountRegistrationError> {
        reply
            .payload(self, endpoint, sequence)
            .copied()
            .inspect_err(|error| {
                if !matches!(error, MountRegistrationError::WrongReply) {
                    state.set(MountState::Uncertain);
                }
            })
    }

    pub(super) fn begin_lookup(
        &self,
        state: &Cell<MountState>,
        volume: fs::OpaqueHandle,
        selected: SelectedChild,
    ) -> Result<(), MountRegistrationError> {
        let MountState::Mounted(root) = state.get() else {
            return Err(MountRegistrationError::Busy);
        };
        let wire = supervised_lookup::encode_request(
            volume,
            root.generation,
            root.root,
            selected.entry.name().as_str().as_bytes(),
        )
        .map_err(MountRegistrationError::Protocol)?;
        let sequence = self.send(state, &wire)?;
        state.set(MountState::Child {
            root,
            selected,
            phase: ChildPhase::Lookup(sequence),
        });
        Ok(())
    }

    pub(super) fn advance_child<const A: usize, const D: usize>(
        &self,
        state: &Cell<MountState>,
        parent: &FilesystemMountParent<'_, A, D>,
        volume: fs::OpaqueHandle,
        endpoint: ObjectId,
        reply: &FilesystemInboxMessage<'_, N, C>,
    ) -> Result<(), MountRegistrationError> {
        // Withdrawal can drain the outstanding response even after the file or parent grant
        // was revoked. Never interpret this response as an opening or unmount completion.
        if let MountState::Draining {
            generation,
            sequence,
            lookup,
        } = state.get()
        {
            if lookup {
                self.child_payload::<{ supervised_lookup::RESPONSE_BYTES }>(
                    state, endpoint, sequence, reply,
                )?;
            } else {
                self.child_payload::<{ fs::OPEN_RESPONSE_BYTES }>(
                    state, endpoint, sequence, reply,
                )?;
            }
            state.set(MountState::Withdrawn(generation));
            return Ok(());
        }
        let MountState::Child {
            root,
            selected,
            phase,
        } = state.get()
        else {
            return Err(MountRegistrationError::ProviderUnavailable);
        };
        parent.check_file(selected)?;
        let next = match phase {
            ChildPhase::Lookup(sequence) => {
                let wire = self.child_payload(state, endpoint, sequence, reply)?;
                let object = match supervised_lookup::decode_response(&wire) {
                    Ok(Ok(object)) => object,
                    Ok(Err(error)) => {
                        state.set(MountState::Mounted(root));
                        return Err(MountRegistrationError::Lookup(error));
                    }
                    Err(error) => {
                        state.set(MountState::Uncertain);
                        return Err(MountRegistrationError::Protocol(error));
                    }
                };
                let open = fs::encode_open_request(volume, root.generation, root.root, object)
                    .map_err(MountRegistrationError::Protocol)?;
                ChildPhase::Open {
                    sequence: self.send(state, &open)?,
                    object,
                }
            }
            ChildPhase::Open { sequence, object } => {
                let wire = self.child_payload(state, endpoint, sequence, reply)?;
                let file = match fs::decode_open_response(&wire) {
                    Ok(Ok(file)) => file,
                    Ok(Err(error)) => {
                        state.set(MountState::Mounted(root));
                        return Err(MountRegistrationError::Open(error));
                    }
                    Err(error) => {
                        state.set(MountState::Uncertain);
                        return Err(MountRegistrationError::Protocol(error));
                    }
                };
                ChildPhase::Bound { object, file }
            }
            ChildPhase::Bound { .. } => return Err(MountRegistrationError::WrongReply),
        };
        state.set(MountState::Child {
            root,
            selected,
            phase: next,
        });
        Ok(())
    }
}

/// Read-side identities from a single supervised association. These values grant no access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SupervisedFileOpen {
    child: StorageObjectId,
    child_generation: u64,
    mount_generation: u64,
    provider_object: u64,
    provider_file: fs::OpaqueHandle,
}

/// A lookup observation is useful only while the same mounted provider and
/// original child grant still answer. The callback is synchronous and creates
/// neither a Storage READ grant nor a retained-file snapshot.
pub(super) fn with_current_open<R>(
    prepare: impl Fn() -> Result<(SupervisedFileOpen, StorageHandle), MountRegistrationError>,
    operation: impl FnOnce(SupervisedFileOpen, StorageHandle, &dyn Fn() -> bool) -> R,
) -> Result<R, MountRegistrationError> {
    let (open, grant) = prepare()?;
    let live = || prepare().is_ok_and(|current| current == (open, grant));
    Ok(operation(open, grant, &live))
}

impl SupervisedFileOpen {
    pub fn child(&self) -> StorageObjectId {
        self.child
    }
    pub fn child_generation(&self) -> u64 {
        self.child_generation
    }
    pub fn mount_generation(&self) -> u64 {
        self.mount_generation
    }
    pub fn provider_object(&self) -> u64 {
        self.provider_object
    }
    pub fn provider_file(&self) -> fs::OpaqueHandle {
        self.provider_file
    }
}

/// Synchronously lend one request and a continuing authorization check. Only the
/// originating Storage coordinator can select the source of the recheck.
pub(super) fn with_current_write<R>(
    prepare: impl Fn() -> Result<[u8; fs::WRITE_REQUEST_BYTES], MountRegistrationError>,
    operation: impl FnOnce(&[u8; fs::WRITE_REQUEST_BYTES], &dyn Fn() -> bool) -> R,
) -> Result<R, MountRegistrationError> {
    let request = prepare()?;
    let live = || prepare().is_ok_and(|current| current == request);
    Ok(operation(&request, &live))
}

impl MountState {
    pub(super) fn write_request<const A: usize, const D: usize>(
        self,
        parent: &FilesystemMountParent<'_, A, D>,
        volume: fs::OpaqueHandle,
        owner: StoragePrincipal,
        grant: StorageHandle,
        offset: u64,
        input: fs::BorrowedReadView,
    ) -> Result<[u8; fs::WRITE_REQUEST_BYTES], MountRegistrationError> {
        let open = self.checked_open(parent)?;
        let Self::Child { selected, .. } = self else {
            return Err(MountRegistrationError::ProviderUnavailable);
        };
        let (table, _directory) = parent.pin()?;
        if owner != parent.owner
            || selected.grant != grant
            || table.authorize(grant, owner, StorageObjectKind::File, StorageRights::WRITE)
                != Ok(open.child)
        {
            return Err(MountRegistrationError::Authority);
        }
        fs::encode_write_request(
            volume,
            open.mount_generation,
            open.provider_file,
            offset,
            input,
        )
        .map_err(MountRegistrationError::Protocol)
    }

    pub(super) fn checked_open<const A: usize, const D: usize>(
        self,
        parent: &FilesystemMountParent<'_, A, D>,
    ) -> Result<SupervisedFileOpen, MountRegistrationError> {
        let Self::Child {
            root,
            selected,
            phase: ChildPhase::Bound { object, file },
        } = self
        else {
            return Err(MountRegistrationError::ProviderUnavailable);
        };
        parent.check_file(selected)?;
        Ok(SupervisedFileOpen {
            child: selected.entry.object(),
            child_generation: selected.entry.metadata_generation(),
            mount_generation: root.generation,
            provider_object: object,
            provider_file: file,
        })
    }
}

impl<
    'a,
    const N: usize,
    const C: usize,
    const M: usize,
    const L: usize,
    const A: usize,
    const D: usize,
> FilesystemProviderLaunchReceipt<SupervisedMountEndpoint<'a, N, C, M, L, A, D>>
{
    pub fn begin_child_lookup(
        &mut self,
        name: StorageName,
        read_grant: StorageHandle,
    ) -> Result<(), MountRegistrationError> {
        let route = self.instance();
        route.check_route(self.association())?;
        let selected = route.parent.select_file(name, read_grant)?;
        route
            .ipc
            .begin_lookup(&route.state, self.association().volume(), selected)
    }

    /// A successful Lookup sends Open for the returned object; the next reply binds its handle.
    /// During withdrawal this only drains the outstanding reply before unmount is retried.
    pub fn accept_child_reply(
        &mut self,
        reply: &FilesystemInboxMessage<'_, N, C>,
    ) -> Result<(), MountRegistrationError> {
        let route = self.instance();
        let association = self.association();
        route.check_route(association)?;
        route.ipc.advance_child(
            &route.state,
            &route.parent,
            association.volume(),
            association.filesystem_binding().endpoint_object,
            reply,
        )
    }

    /// Prepare ordinary filesystem request bytes for the retained, writable child.
    /// These selectors carry no authority across endpoints. The eventual sender
    /// must recheck the live grant and route at delivery under exclusive custody.
    pub fn prepare_child_write(
        &self,
        owner: StoragePrincipal,
        grant: StorageHandle,
        offset: u64,
        input: fs::BorrowedReadView,
    ) -> Result<[u8; fs::WRITE_REQUEST_BYTES], MountRegistrationError> {
        let route = self.instance();
        let association = self.association();
        route.check_route(association)?;
        route.state.get().write_request(
            &route.parent,
            association.volume(),
            owner,
            grant,
            offset,
            input,
        )
    }

    /// Lend the ordinary request together with its original owner's liveness
    /// check for a synchronous controller reservation. Delivery to an isolated
    /// peer still needs a supervised endpoint and revocable partition custody.
    pub fn with_child_write<R>(
        &self,
        owner: StoragePrincipal,
        grant: StorageHandle,
        offset: u64,
        input: fs::BorrowedReadView,
        operation: impl FnOnce(&[u8; fs::WRITE_REQUEST_BYTES], &dyn Fn() -> bool) -> R,
    ) -> Result<R, MountRegistrationError> {
        with_current_write(
            || self.prepare_child_write(owner, grant, offset, input),
            operation,
        )
    }

    pub fn child_open(&self) -> Result<SupervisedFileOpen, MountRegistrationError> {
        let route = self.instance();
        route.check_route(self.association())?;
        route.state.get().checked_open(&route.parent)
    }

    /// Borrows the authenticated provider result with the original child
    /// grant. The liveness check must be used at the future Storage owner
    /// operation; copying these identities cannot authorize a file read.
    /// The provider's opaque volume handle is not a `VolumeId`, so this does
    /// not yet bind a retained Storage snapshot to that mounted volume.
    pub fn with_child_open<R>(
        &self,
        operation: impl FnOnce(SupervisedFileOpen, StorageHandle, &dyn Fn() -> bool) -> R,
    ) -> Result<R, MountRegistrationError> {
        with_current_open(
            || {
                let open = self.child_open()?;
                let route = self.instance();
                let MountState::Child { selected, .. } = route.state.get() else {
                    return Err(MountRegistrationError::ProviderUnavailable);
                };
                Ok((open, selected.grant))
            },
            operation,
        )
    }
}
