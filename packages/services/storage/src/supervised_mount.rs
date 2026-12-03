//! Storage's receiver for a single supervised filesystem mount.
#[path = "supervised_child.rs"]
mod child;
pub use child::SupervisedFileOpen;
use child::{ChildPhase, SelectedChild};
#[cfg(test)]
#[path = "supervised_mount_tests.rs"]
mod tests;
use crate::{
    DirectoryState, FilesystemBlockAssociation, FilesystemProviderLaunchReceipt,
    StorageAuthorityTable, StorageHandle, StorageModuleRegistry, StorageObjectId,
    StorageObjectKind, StoragePrincipal, StorageRights,
};
use core::cell::{Cell, Ref, RefCell};
use mrml_interface_storage_filesystem_v3 as fs;
use mrml_kernel::{
    Capability, Endpoint, IsolationAdmissionTable, IsolationPlacement, ObjectId, ReceivedMessage,
    Rights, RoutedIsolationService, TaskId, TaskRuntime, TaskRuntimeError, TotalMicrovmClass,
};

#[derive(Debug, PartialEq, Eq)]
pub enum MountRegistrationError {
    Authority,
    StaleDirectory,
    ProviderUnavailable,
    Busy,
    WrongReply,
    Runtime(TaskRuntimeError),
    Protocol(fs::ProtocolError),
    Mount(fs::MountError),
    Unmount(fs::UnmountError),
    Lookup(fs::LookupError),
    Open(fs::OpenError),
}

/// The dispatcher retains the original runtime and recipient alongside its message.
/// A nonmatching message remains available to the dispatcher via `into_message`.
pub struct FilesystemInboxMessage<'a, const N: usize, const C: usize> {
    runtime: &'a RefCell<TaskRuntime<N, C>>,
    recipient: TaskId,
    message: ReceivedMessage,
}

impl<'a, const N: usize, const C: usize> FilesystemInboxMessage<'a, N, C> {
    pub fn receive(
        runtime: &'a RefCell<TaskRuntime<N, C>>,
        recipient: TaskId,
        bytes: usize,
        caps: usize,
    ) -> Result<Self, MountRegistrationError> {
        let message = runtime
            .try_borrow_mut()
            .map_err(|_| MountRegistrationError::Busy)?
            .receive_ipc_envelope_bounded(recipient, bytes, caps)
            .map_err(MountRegistrationError::Runtime)?;
        Ok(Self {
            runtime,
            recipient,
            message,
        })
    }

    pub fn into_message(self) -> ReceivedMessage {
        self.message
    }

    fn from_peer(&self, peers: &MountIpc<'a, N, C>, endpoint: ObjectId) -> bool {
        core::ptr::eq(self.runtime, peers.runtime)
            && self.recipient == peers.storage
            && self.message.sender() == peers.provider
            && self.message.endpoint() == endpoint
    }

    fn payload<const B: usize>(
        &self,
        peers: &MountIpc<'a, N, C>,
        endpoint: ObjectId,
        sequence: u64,
    ) -> Result<&[u8; B], MountRegistrationError> {
        if !self.from_peer(peers, endpoint) || self.message.sequence() != sequence {
            return Err(MountRegistrationError::WrongReply);
        }
        self.message
            .message()
            .authorize_no_capabilities()
            .map_err(|_| MountRegistrationError::Protocol(fs::ProtocolError::InvalidResponse))?;
        self.message
            .message()
            .payload()
            .try_into()
            .map_err(|_| MountRegistrationError::Protocol(fs::ProtocolError::InvalidResponse))
    }
}

struct MountIpc<'a, const N: usize, const C: usize> {
    runtime: &'a RefCell<TaskRuntime<N, C>>,
    endpoint: &'a RefCell<Endpoint>,
    storage: TaskId,
    provider: TaskId,
    storage_signal: Capability,
    provider_signal: Capability,
}

impl<const N: usize, const C: usize> MountIpc<'_, N, C> {
    fn check_signals(&self, endpoint: ObjectId) -> Result<(), MountRegistrationError> {
        let runtime = self
            .runtime
            .try_borrow()
            .map_err(|_| MountRegistrationError::Busy)?;
        for (task, handle) in [
            (self.storage, self.storage_signal),
            (self.provider, self.provider_signal),
        ] {
            runtime
                .authorize_capability_exact(task, handle, Rights::SIGNAL, endpoint)
                .map_err(|_| MountRegistrationError::Authority)?;
        }
        Ok(())
    }

    fn send(&self, state: &Cell<MountState>, wire: &[u8]) -> Result<u64, MountRegistrationError> {
        let mut runtime = self
            .runtime
            .try_borrow_mut()
            .map_err(|_| MountRegistrationError::Busy)?;
        let mut port = self
            .endpoint
            .try_borrow_mut()
            .map_err(|_| MountRegistrationError::Busy)?;
        let previous = state.replace(MountState::Uncertain);
        let sent = runtime
            .deliver_ipc(
                self.storage,
                self.provider,
                &mut port,
                self.storage_signal,
                wire,
                &[],
            )
            .map_err(|error| {
                if error.is_precommit_send_denial() {
                    state.set(previous);
                }
                MountRegistrationError::Runtime(error)
            })?;
        sent.checked_add(1)
            .ok_or(MountRegistrationError::ProviderUnavailable)
    }

    fn begin_mount(
        &self,
        state: &Cell<MountState>,
        volume: fs::OpaqueHandle,
    ) -> Result<(), MountRegistrationError> {
        let MountState::Idle(previous) = state.get() else {
            return Err(MountRegistrationError::Busy);
        };
        let options = fs::BorrowedReadView::within(0, 0, 0).ok_or(
            MountRegistrationError::Protocol(fs::ProtocolError::InvalidRequest),
        )?;
        let wire =
            fs::encode_mount_request(volume, options).map_err(MountRegistrationError::Protocol)?;
        // A delivery error can follow the commit point. Retire the slot until teardown.
        let sequence = self.send(state, &wire)?;
        state.set(MountState::Pending { sequence, previous });
        Ok(())
    }

    fn begin_unmount(
        &self,
        state: &Cell<MountState>,
        volume: fs::OpaqueHandle,
        generation: u64,
    ) -> Result<(), MountRegistrationError> {
        let wire = fs::encode_unmount_request(volume, generation)
            .map_err(MountRegistrationError::Protocol)?;
        let sequence = self.send(state, &wire)?;
        state.set(MountState::Withdrawing {
            sequence,
            generation,
        });
        Ok(())
    }

    fn accept_mount(
        &self,
        state: &Cell<MountState>,
        endpoint: ObjectId,
        reply: &FilesystemInboxMessage<'_, N, C>,
    ) -> Result<(), MountRegistrationError> {
        let MountState::Pending { sequence, previous } = state.get() else {
            return Err(MountRegistrationError::ProviderUnavailable);
        };
        let wire = reply.payload(self, endpoint, sequence);
        if matches!(wire, Err(MountRegistrationError::WrongReply)) {
            return Err(MountRegistrationError::WrongReply);
        }
        state.set(MountState::Uncertain);
        match fs::decode_mount_response(wire?).map_err(MountRegistrationError::Protocol)? {
            Ok(mounted) if mounted.generation > previous => {
                state.set(MountState::Mounted(mounted));
                Ok(())
            }
            Ok(_) => Err(MountRegistrationError::Protocol(
                fs::ProtocolError::InvalidResponse,
            )),
            Err(error) => {
                state.set(MountState::Idle(previous));
                Err(MountRegistrationError::Mount(error))
            }
        }
    }

    fn accept_unmount(
        &self,
        state: &Cell<MountState>,
        endpoint: ObjectId,
        reply: &FilesystemInboxMessage<'_, N, C>,
    ) -> Result<u64, MountRegistrationError> {
        let MountState::Withdrawing {
            sequence,
            generation,
        } = state.get()
        else {
            return Err(MountRegistrationError::ProviderUnavailable);
        };
        let wire = reply.payload(self, endpoint, sequence);
        if matches!(wire, Err(MountRegistrationError::WrongReply)) {
            return Err(MountRegistrationError::WrongReply);
        }
        state.set(MountState::Uncertain);
        let serial = fs::decode_unmount_response(wire?)
            .map_err(MountRegistrationError::Protocol)?
            .map_err(MountRegistrationError::Unmount)?;
        state.set(MountState::Idle(generation));
        Ok(serial)
    }
}

#[derive(Clone, Copy)]
enum MountState {
    AwaitingReady,
    Idle(u64),
    Pending {
        sequence: u64,
        previous: u64,
    },
    Mounted(fs::MountResponse),
    Child {
        root: fs::MountResponse,
        selected: SelectedChild,
        phase: ChildPhase,
    },
    Draining {
        generation: u64,
        sequence: u64,
        lookup: bool,
    },
    Withdrawn(u64),
    Withdrawing {
        sequence: u64,
        generation: u64,
    },
    Uncertain,
}

impl MountState {
    fn withdraw(state: &Cell<Self>) -> Result<u64, MountRegistrationError> {
        let generation = match state.get() {
            Self::Mounted(root) => root.generation,
            Self::Child { root, phase, .. } => match phase {
                ChildPhase::Bound { .. } => root.generation,
                ChildPhase::Lookup(sequence) | ChildPhase::Open { sequence, .. } => {
                    state.set(Self::Draining {
                        generation: root.generation,
                        sequence,
                        lookup: matches!(phase, ChildPhase::Lookup(_)),
                    });
                    return Err(MountRegistrationError::Busy);
                }
            },
            Self::Draining { .. } => return Err(MountRegistrationError::Busy),
            Self::Withdrawn(generation) => generation,
            _ => return Err(MountRegistrationError::ProviderUnavailable),
        };
        state.set(Self::Withdrawn(generation));
        Ok(generation)
    }
}

/// Installed by the placement backend as the instance in the filesystem launch receipt.
/// Both directions must use the original dedicated endpoint sequencer. Only the receipt
/// exposes the operation; endpoint numbers or a routed task alone cannot register a mount.
pub struct SupervisedMountEndpoint<
    'a,
    const N: usize,
    const C: usize,
    const M: usize,
    const L: usize,
    const A: usize,
    const D: usize,
> {
    parent: FilesystemMountParent<'a, A, D>,
    ipc: MountIpc<'a, N, C>,
    storage: &'a RoutedIsolationService<TaskId>,
    provider: RoutedIsolationService<TaskId>,
    modules: &'a RefCell<StorageModuleRegistry<M>>,
    admission: &'a RefCell<IsolationAdmissionTable<L>>,
    state: Cell<MountState>,
}

impl<
    'a,
    const N: usize,
    const C: usize,
    const M: usize,
    const L: usize,
    const A: usize,
    const D: usize,
> SupervisedMountEndpoint<'a, N, C, M, L, A, D>
{
    pub fn new(
        parent: FilesystemMountParent<'a, A, D>,
        storage: &'a RoutedIsolationService<TaskId>,
        provider: RoutedIsolationService<TaskId>,
        modules: &'a RefCell<StorageModuleRegistry<M>>,
        admission: &'a RefCell<IsolationAdmissionTable<L>>,
        runtime: &'a RefCell<TaskRuntime<N, C>>,
        endpoint: &'a RefCell<Endpoint>,
        storage_signal: Capability,
        provider_signal: Capability,
    ) -> Self {
        let ipc = MountIpc {
            runtime,
            endpoint,
            storage: *storage.endpoint(),
            provider: *provider.endpoint(),
            storage_signal,
            provider_signal,
        };
        Self {
            parent,
            ipc,
            storage,
            provider,
            modules,
            admission,
            state: Cell::new(MountState::AwaitingReady),
        }
    }

    pub fn into_provider_route(self) -> RoutedIsolationService<TaskId> {
        self.provider
    }

    fn check_route(
        &self,
        association: FilesystemBlockAssociation,
    ) -> Result<(), MountRegistrationError> {
        let admission = self
            .admission
            .try_borrow()
            .map_err(|_| MountRegistrationError::Busy)?;
        let modules = self
            .modules
            .try_borrow()
            .map_err(|_| MountRegistrationError::Busy)?;
        let filesystem = association.filesystem_binding();
        if self.ipc.storage == self.ipc.provider
            || self.storage.domain() == self.provider.domain()
            || ![self.storage, &self.provider].iter().all(|route| {
                route.placement() == IsolationPlacement::Microvm
                    && route.class() == TotalMicrovmClass::MicrovmEligible
                    && route.is_live_in(&admission)
                    && route.system_generation() == filesystem.system_generation
            })
            || self.provider.interface() != filesystem.interface_object
            || self.provider.interface_generation() != filesystem.interface_generation
            || self.provider.provider_generation() != filesystem.provider_generation
            || !modules.association_is_active(association)
        {
            return Err(MountRegistrationError::ProviderUnavailable);
        }
        self.ipc.check_signals(filesystem.endpoint_object)
    }
}

/// The coordinator selects the parent before the supervisor installs the mount channel.
pub struct FilesystemMountParent<'a, const A: usize, const D: usize> {
    authorities: &'a RefCell<StorageAuthorityTable<A>>,
    directory: &'a RefCell<DirectoryState<D>>,
    handle: StorageHandle,
    owner: StoragePrincipal,
    object: StorageObjectId,
    generation: u64,
}
impl<'a, const A: usize, const D: usize> FilesystemMountParent<'a, A, D> {
    pub fn select(
        authorities: &'a RefCell<StorageAuthorityTable<A>>,
        directory: &'a RefCell<DirectoryState<D>>,
        handle: StorageHandle,
        owner: StoragePrincipal,
    ) -> Result<Self, MountRegistrationError> {
        let dir = directory
            .try_borrow()
            .map_err(|_| MountRegistrationError::Busy)?;
        let parent = Self {
            authorities,
            directory,
            handle,
            owner,
            object: dir.object(),
            generation: dir.generation(),
        };
        drop(dir);
        let _pinned = parent.pin()?;
        Ok(parent)
    }

    fn pin(
        &self,
    ) -> Result<
        (
            Ref<'a, StorageAuthorityTable<A>>,
            Ref<'a, DirectoryState<D>>,
        ),
        MountRegistrationError,
    > {
        let table = self
            .authorities
            .try_borrow()
            .map_err(|_| MountRegistrationError::Busy)?;
        let dir = self
            .directory
            .try_borrow()
            .map_err(|_| MountRegistrationError::Busy)?;
        let rights = StorageRights::WRITE_METADATA.union(StorageRights::OPEN_CHILD);
        if table.authorize(
            self.handle,
            self.owner,
            StorageObjectKind::Directory,
            rights,
        ) != Ok(self.object)
        {
            return Err(MountRegistrationError::Authority);
        }
        if dir.object() != self.object || dir.generation() != self.generation {
            return Err(MountRegistrationError::StaleDirectory);
        }
        Ok((table, dir))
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
    /// The first control message must be READY from the task and endpoint installed for
    /// this exact launch. Readiness authorizes no directory or medium access.
    pub fn accept_provider_ready(
        &mut self,
        reply: &FilesystemInboxMessage<'_, N, C>,
    ) -> Result<(), MountRegistrationError> {
        let route = self.instance();
        let association = self.association();
        route.check_route(association)?;
        if !matches!(route.state.get(), MountState::AwaitingReady) {
            return Err(MountRegistrationError::Busy);
        }
        if !reply.from_peer(&route.ipc, association.filesystem_binding().endpoint_object) {
            return Err(MountRegistrationError::WrongReply);
        }
        crate::filesystem_provider_launch::validate_filesystem_provider_ready(
            self,
            route.ipc.provider,
            reply.message.sender(),
            reply.message.message(),
        )
        .map_err(|_| MountRegistrationError::ProviderUnavailable)?;
        route.state.set(MountState::Idle(0));
        Ok(())
    }

    pub fn begin_directory_mount(&mut self) -> Result<(), MountRegistrationError> {
        let _pinned = self.instance().parent.pin()?;
        let association = self.association();
        let route = self.instance();
        route.check_route(association)?;
        route.ipc.begin_mount(&route.state, association.volume())
    }

    /// The supervisor can still withdraw after revocation of the parent directory handle.
    pub fn begin_directory_unmount(&mut self) -> Result<(), MountRegistrationError> {
        let route = self.instance();
        let association = self.association();
        let generation = MountState::withdraw(&route.state)?;
        route.check_route(association)?;
        route
            .ipc
            .begin_unmount(&route.state, association.volume(), generation)
    }

    pub fn finish_directory_unmount(
        &mut self,
        reply: &FilesystemInboxMessage<'_, N, C>,
    ) -> Result<u64, MountRegistrationError> {
        let route = self.instance();
        let association = self.association();
        route.check_route(association)?;
        route.ipc.accept_unmount(
            &route.state,
            association.filesystem_binding().endpoint_object,
            reply,
        )
    }

    pub fn accept_mount_reply(
        &mut self,
        reply: &FilesystemInboxMessage<'_, N, C>,
    ) -> Result<(), MountRegistrationError> {
        let _pinned = self.instance().parent.pin()?;
        let association = self.association();
        let route = self.instance();
        route.check_route(association)?;
        route.ipc.accept_mount(
            &route.state,
            association.filesystem_binding().endpoint_object,
            reply,
        )
    }

    /// Returns protocol identities only after rechecking original owners.
    pub fn root(&self) -> Result<(StorageObjectId, fs::MountResponse), MountRegistrationError> {
        let _pinned = self.instance().parent.pin()?;
        let route = self.instance();
        route.check_route(self.association())?;
        match route.state.get() {
            MountState::Mounted(root) | MountState::Child { root, .. } => {
                Ok((route.parent.object, root))
            }
            _ => Err(MountRegistrationError::ProviderUnavailable),
        }
    }
}
