use super::*;

#[path = "supervised_partition_tests.rs"]
mod partition;
use crate::VolumeId;
use mrml_kernel::{PhysAddr, Priority, arch::x86_64::UserContext};

const PORT: ObjectId = ObjectId(44);
type Runtime = TaskRuntime<3, 4>;

fn tasks() -> (RefCell<Runtime>, [TaskId; 3], [Capability; 3]) {
    let mut runtime = Runtime::new(100, 1).unwrap();
    let tasks = core::array::from_fn(|i| {
        let root = PhysAddr::new(0x20_0000 + (i as u64) * 4096).unwrap();
        runtime
            .create(
                Priority::NORMAL,
                UserContext::new(root, 0x40_0000, 0x7000_0000).unwrap(),
            )
            .unwrap()
    });
    let signals = tasks.map(|task| {
        runtime
            .capabilities_mut(task)
            .unwrap()
            .insert(PORT, Rights::SIGNAL)
            .unwrap()
    });
    (RefCell::new(runtime), tasks, signals)
}

#[test]
fn kernel_inbox_matches_exact_mount_delivery_and_retires_on_unmount() {
    let (runtime, [storage, provider, other], [caller_signal, provider_signal, _other_signal]) =
        tasks();
    let port = RefCell::new(Endpoint::new(PORT));
    let peers = MountIpc {
        runtime: &runtime,
        endpoint: &port,
        storage,
        provider,
        storage_signal: caller_signal,
        provider_signal,
    };
    let volume = fs::OpaqueHandle::new(1, 2).unwrap();
    let mounted = fs::MountResponse {
        root: fs::OpaqueHandle::new(4, 6).unwrap(),
        generation: 7,
    };
    let reply = fs::encode_mount_response(Ok(mounted));
    let state = Cell::new(MountState::AwaitingReady);
    assert_eq!(
        peers.begin_mount(&state, volume),
        Err(MountRegistrationError::Busy)
    );
    // This transport test starts at the post-READY state without constructing a launch receipt.
    state.set(MountState::Idle(0));
    peers.begin_mount(&state, volume).unwrap();
    let actual = FilesystemInboxMessage::receive(&runtime, provider, fs::MOUNT_REQUEST_BYTES, 0)
        .unwrap()
        .into_message();
    assert_eq!(actual.sender(), storage);
    assert_eq!(
        fs::decode_mount_request(actual.message().payload().try_into().unwrap(), 0)
            .unwrap()
            .volume,
        volume
    );

    // Use another endpoint so unrelated traffic cannot advance the dedicated sequencer.
    let wrong = runtime
        .borrow_mut()
        .capabilities_mut(other)
        .unwrap()
        .insert(ObjectId(45), Rights::SIGNAL)
        .unwrap();
    runtime
        .borrow_mut()
        .deliver_ipc(
            other,
            storage,
            &mut Endpoint::new(ObjectId(45)),
            wrong,
            &reply,
            &[],
        )
        .unwrap();
    let unrelated = FilesystemInboxMessage::receive(&runtime, storage, reply.len(), 0).unwrap();
    assert_eq!(
        peers.accept_mount(&state, PORT, &unrelated),
        Err(MountRegistrationError::WrongReply)
    );
    assert_eq!(unrelated.into_message().sender(), other);

    let (foreign, [foreign_storage, foreign_provider, _], [_, foreign_signal, _]) = tasks();
    let mut foreign_port = Endpoint::new(PORT);
    foreign
        .borrow_mut()
        .deliver_ipc(
            foreign_provider,
            foreign_storage,
            &mut foreign_port,
            foreign_signal,
            &reply,
            &[],
        )
        .unwrap();
    foreign.borrow_mut().receive_ipc(foreign_storage).unwrap();
    foreign
        .borrow_mut()
        .deliver_ipc(
            foreign_provider,
            foreign_storage,
            &mut foreign_port,
            foreign_signal,
            &reply,
            &[],
        )
        .unwrap();
    let foreign_reply =
        FilesystemInboxMessage::receive(&foreign, foreign_storage, reply.len(), 0).unwrap();
    assert_eq!(foreign_reply.message.sequence(), actual.sequence() + 1);
    assert_eq!(
        peers.accept_mount(&state, PORT, &foreign_reply),
        Err(MountRegistrationError::WrongReply)
    );

    runtime
        .borrow_mut()
        .deliver_ipc(
            provider,
            storage,
            &mut port.borrow_mut(),
            provider_signal,
            &reply,
            &[],
        )
        .unwrap();
    let exact = FilesystemInboxMessage::receive(&runtime, storage, reply.len(), 0).unwrap();
    peers.accept_mount(&state, PORT, &exact).unwrap();
    assert!(matches!(state.get(),MountState::Mounted(root) if root==mounted));
    assert_eq!(
        peers.accept_mount(&state, PORT, &exact),
        Err(MountRegistrationError::ProviderUnavailable)
    );

    let generation = MountState::withdraw(&state).unwrap();
    assert!(matches!(state.get(), MountState::Withdrawn(7)));
    let held = port.borrow_mut();
    assert_eq!(
        peers.begin_unmount(&state, volume, generation),
        Err(MountRegistrationError::Busy)
    );
    assert!(matches!(state.get(), MountState::Withdrawn(7)));
    drop(held);
    peers.begin_unmount(&state, volume, generation).unwrap();
    let unmount_request = runtime.borrow_mut().receive_ipc(provider).unwrap();
    assert_eq!(
        fs::decode_unmount_request(unmount_request.payload().try_into().unwrap())
            .unwrap()
            .generation,
        mounted.generation
    );
    assert_eq!(
        peers.accept_unmount(&state, PORT, &exact),
        Err(MountRegistrationError::WrongReply)
    );
    runtime
        .borrow_mut()
        .deliver_ipc(
            provider,
            storage,
            &mut port.borrow_mut(),
            provider_signal,
            &fs::encode_unmount_response(Ok(17)),
            &[],
        )
        .unwrap();
    let done =
        FilesystemInboxMessage::receive(&runtime, storage, fs::UNMOUNT_RESPONSE_BYTES, 0).unwrap();
    assert_eq!(peers.accept_unmount(&state, PORT, &done), Ok(17));
    assert!(matches!(state.get(), MountState::Idle(7)));

    peers.begin_mount(&state, volume).unwrap();
    runtime
        .borrow_mut()
        .deliver_ipc(
            provider,
            storage,
            &mut port.borrow_mut(),
            provider_signal,
            &reply,
            &[],
        )
        .unwrap();
    let reused = FilesystemInboxMessage::receive(&runtime, storage, reply.len(), 0).unwrap();
    assert!(peers.accept_mount(&state, PORT, &reused).is_err());
    assert!(matches!(state.get(), MountState::Uncertain));
}

#[test]
fn supervised_child_lookup_open_and_withdrawal_use_the_dedicated_inbox() {
    use crate::{DirectoryEntry, StorageName};
    use fs::supervised_lookup as copied;
    let (runtime, [storage, provider, other], [storage_signal, provider_signal, other_signal]) =
        tasks();
    let port = RefCell::new(Endpoint::new(PORT));
    let ipc = MountIpc {
        runtime: &runtime,
        endpoint: &port,
        storage,
        provider,
        storage_signal,
        provider_signal,
    };
    let volume = fs::OpaqueHandle::new(1, 2).unwrap();
    let root = fs::MountResponse {
        root: fs::OpaqueHandle::new(2, 4).unwrap(),
        generation: 12,
    };
    let owner = StoragePrincipal::new(1).unwrap();
    let storage_volume = VolumeId::new([1; 16]).unwrap();
    let parent_object = StorageObjectId::new(storage_volume, 1).unwrap();
    let child = StorageObjectId::new(storage_volume, 2).unwrap();
    let name = StorageName::new("KERNEL.MRP").unwrap();
    let entry = DirectoryEntry::new(name, child, StorageObjectKind::File, 4).unwrap();
    let dir = RefCell::new(DirectoryState::<1>::new(parent_object, 3, &[entry]).unwrap());
    let table = RefCell::new(StorageAuthorityTable::<5>::new());
    let rights = StorageRights::LOOKUP
        .union(StorageRights::OPEN_CHILD)
        .union(StorageRights::WRITE_METADATA);
    let parent_handle = table
        .borrow_mut()
        .insert(parent_object, StorageObjectKind::Directory, rights, owner)
        .unwrap();
    let (_, grant) = dir
        .borrow()
        .open_child(
            &mut table.borrow_mut(),
            parent_handle,
            owner,
            name,
            StorageRights::READ,
        )
        .unwrap();
    let parent = FilesystemMountParent::select(&table, &dir, parent_handle, owner).unwrap();
    let detached = table
        .borrow_mut()
        .insert(child, StorageObjectKind::File, StorageRights::READ, owner)
        .unwrap();
    assert!(matches!(
        parent.select_file(name, detached),
        Err(MountRegistrationError::Authority)
    ));
    let selected = parent.select_file(name, grant).unwrap();

    let deliver = |sender, cap, wire: &[u8]| {
        runtime
            .borrow_mut()
            .deliver_ipc(sender, storage, &mut port.borrow_mut(), cap, wire, &[])
            .unwrap();
        FilesystemInboxMessage::receive(&runtime, storage, wire.len(), 0).unwrap()
    };
    let state = Cell::new(MountState::Mounted(root));
    let lookup_reply = copied::encode_response(Ok(81));
    let open = fs::OpaqueHandle::new(3, 9).unwrap();
    let open_reply = fs::encode_open_response(Ok(open));
    let begin = |selected| {
        ipc.begin_lookup(&state, volume, selected).unwrap();
        let message = runtime.borrow_mut().receive_ipc(provider).unwrap();
        let mut wire: [u8; copied::REQUEST_BYTES] = message.payload().try_into().unwrap();
        let lookup = copied::decode_request(&mut wire).unwrap();
        assert_eq!(lookup.name, b"KERNEL.MRP");
        assert_eq!(
            (
                lookup.selector.volume,
                lookup.selector.directory,
                lookup.selector.generation
            ),
            (volume, root.root, root.generation)
        );
        message.authorize_no_capabilities().unwrap();
    };
    let receive_open = || {
        let message = runtime.borrow_mut().receive_ipc(provider).unwrap();
        let request = fs::decode_open_request(message.payload().try_into().unwrap()).unwrap();
        assert_eq!(
            (
                request.volume,
                request.generation,
                request.directory,
                request.object
            ),
            (volume, root.generation, root.root, 81)
        );
    };
    let accept = |reply: &FilesystemInboxMessage<'_, 3, 4>| {
        ipc.advance_child(&state, &parent, volume, PORT, reply)
    };

    begin(selected);
    // An old peer's untagged success can never become an association.
    assert!(
        accept(&deliver(
            provider,
            provider_signal,
            &fs::encode_lookup_response(Ok(81))
        ))
        .is_err()
    );
    assert!(matches!(state.get(), MountState::Uncertain));

    // Each fresh post-mount channel below has no outstanding reply.
    state.set(MountState::Mounted(root));
    begin(selected);
    let reply = deliver(provider, provider_signal, &lookup_reply);
    accept(&reply).unwrap();
    assert_eq!(accept(&reply), Err(MountRegistrationError::WrongReply));
    receive_open();
    let reply = deliver(provider, provider_signal, &open_reply);
    accept(&reply).unwrap();
    let bound = state.get().checked_open(&parent).unwrap();
    assert_eq!(
        (
            bound.child(),
            bound.child_generation(),
            bound.mount_generation()
        ),
        (child, 4, 12)
    );
    assert_eq!((bound.provider_object(), bound.provider_file()), (81, open));
    let input = fs::BorrowedReadView::within(3, 2, 5).unwrap();
    let prepare = |who, handle, offset| {
        state
            .get()
            .write_request(&parent, volume, who, handle, offset, input)
    };
    assert_eq!(
        prepare(owner, grant, 1),
        Err(MountRegistrationError::Authority)
    );
    let (_, writable) = dir
        .borrow()
        .open_child(
            &mut table.borrow_mut(),
            parent_handle,
            owner,
            name,
            StorageRights::READ.union(StorageRights::WRITE),
        )
        .unwrap();
    assert_eq!(
        prepare(owner, writable, 1),
        Err(MountRegistrationError::Authority)
    );
    state.set(MountState::Mounted(root));
    begin(parent.select_file(name, writable).unwrap());
    accept(&deliver(provider, provider_signal, &lookup_reply)).unwrap();
    receive_open();
    accept(&deliver(provider, provider_signal, &open_reply)).unwrap();
    assert_eq!(
        prepare(owner, grant, 1),
        Err(MountRegistrationError::Authority)
    );
    assert_eq!(
        prepare(StoragePrincipal::new(2).unwrap(), writable, 1),
        Err(MountRegistrationError::Authority)
    );
    assert!(prepare(owner, writable, u64::MAX).is_err());
    let request = fs::decode_write_request(&prepare(owner, writable, 1).unwrap(), 5).unwrap();
    assert_eq!(
        (
            request.volume,
            request.generation,
            request.file,
            request.offset,
            request.input
        ),
        (volume, root.generation, open, 1, input)
    );
    assert_eq!(accept(&reply), Err(MountRegistrationError::WrongReply));
    child::with_current_open(
        || Ok((state.get().checked_open(&parent)?, writable)),
        |opened, original, live| {
            assert_eq!((opened.child(), original), (child, writable));
            assert!(live());
            *dir.borrow_mut() = DirectoryState::new(parent_object, 4, &[entry]).unwrap();
            assert!(!live());
        },
    )
    .unwrap();
    assert_eq!(
        state.get().checked_open(&parent),
        Err(MountRegistrationError::StaleDirectory)
    );
    assert_eq!(
        prepare(owner, writable, 1),
        Err(MountRegistrationError::StaleDirectory)
    );
    assert_eq!(MountState::withdraw(&state), Ok(12));
    assert_eq!(
        prepare(owner, writable, 1),
        Err(MountRegistrationError::ProviderUnavailable)
    );
    assert_eq!(
        state.get().checked_open(&parent),
        Err(MountRegistrationError::ProviderUnavailable)
    );

    *dir.borrow_mut() = DirectoryState::new(parent_object, 3, &[entry]).unwrap();
    state.set(MountState::Mounted(root));
    begin(selected);
    accept(&deliver(provider, provider_signal, &lookup_reply)).unwrap();
    receive_open();
    table.borrow_mut().revoke(grant, owner).unwrap();
    let pending = deliver(provider, provider_signal, &open_reply);
    assert_eq!(accept(&pending), Err(MountRegistrationError::Authority));
    assert_eq!(
        MountState::withdraw(&state),
        Err(MountRegistrationError::Busy)
    );
    accept(&pending).unwrap();
    assert!(matches!(state.get(), MountState::Withdrawn(12)));
    assert!(state.get().checked_open(&parent).is_err());

    state.set(MountState::Mounted(root));
    // Exercise transport authentication independently of the withdrawn child grant.
    begin(parent.select_file(name, writable).unwrap());
    accept(&deliver(provider, provider_signal, &lookup_reply)).unwrap();
    receive_open();
    accept(&deliver(provider, provider_signal, &open_reply)).unwrap();
    child::with_current_write(
        || prepare(owner, writable, 1),
        |request, live| {
            let decoded = fs::decode_write_request(request, 5).unwrap();
            assert_eq!((decoded.file, decoded.generation), (open, root.generation));
            assert!(live());
            table.borrow_mut().revoke(writable, owner).unwrap();
            assert!(!live());
        },
    )
    .unwrap();
    assert_eq!(
        child::with_current_write(
            || prepare(owner, writable, 1),
            |_, _| panic!("revoked write dispatched")
        ),
        Err::<(), _>(MountRegistrationError::Authority)
    );
    assert_eq!(
        prepare(owner, writable, 1),
        Err(MountRegistrationError::Authority)
    );
    state.set(MountState::Mounted(root));
    let (_, next) = dir
        .borrow()
        .open_child(
            &mut table.borrow_mut(),
            parent_handle,
            owner,
            name,
            StorageRights::READ,
        )
        .unwrap();
    ipc.begin_lookup(&state, volume, parent.select_file(name, next).unwrap())
        .unwrap();
    runtime.borrow_mut().receive_ipc(provider).unwrap();
    assert_eq!(
        accept(&deliver(other, other_signal, &lookup_reply)),
        Err(MountRegistrationError::WrongReply)
    );
    assert!(state.get().checked_open(&parent).is_err());
}

#[test]
fn parent_selection_rechecks_directory_and_original_authority_on_use() {
    let owner = StoragePrincipal::new(1).unwrap();
    let object = StorageObjectId::new(VolumeId::new([1; 16]).unwrap(), 1).unwrap();
    let directory = RefCell::new(DirectoryState::<1>::new(object, 1, &[]).unwrap());
    let table = RefCell::new(StorageAuthorityTable::<3>::new());
    let open = StorageRights::OPEN_CHILD;
    let weak = table
        .borrow_mut()
        .insert(object, StorageObjectKind::Directory, open, owner)
        .unwrap();
    assert!(matches!(
        FilesystemMountParent::select(&table, &directory, weak, owner),
        Err(MountRegistrationError::Authority)
    ));
    let handle = table
        .borrow_mut()
        .insert(
            object,
            StorageObjectKind::Directory,
            open.union(StorageRights::WRITE_METADATA),
            owner,
        )
        .unwrap();
    let parent = FilesystemMountParent::select(&table, &directory, handle, owner).unwrap();
    assert!(parent.pin().is_ok());
    *directory.borrow_mut() = DirectoryState::new(object, 2, &[]).unwrap();
    assert!(matches!(
        parent.pin(),
        Err(MountRegistrationError::StaleDirectory)
    ));
    let current = FilesystemMountParent::select(&table, &directory, handle, owner).unwrap();
    table.borrow_mut().revoke(handle, owner).unwrap();
    assert!(matches!(
        current.pin(),
        Err(MountRegistrationError::Authority)
    ));
}
