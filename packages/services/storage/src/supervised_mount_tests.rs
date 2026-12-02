use super::*;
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
