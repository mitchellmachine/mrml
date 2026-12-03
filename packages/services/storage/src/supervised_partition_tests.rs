//! One supervised Storage child and a controller-owned RAM partition.
use super::*;
use crate::{DirectoryEntry, StorageName};
use core::num::NonZeroU64;
use mrml_interface_storage_block_provider_v1 as block;
use mrml_kernel::CapabilitySpace;
use mrml_storage_fat32::hosted_volume_fixture::{self as ram, Image, MemoryBulk};
use mrml_storage_usb::{BulkTransport, UsbDisk, block_provider::*};

struct Bulk<'a>(MemoryBulk<'a>);
impl BulkTransport for Bulk<'_> {
    type Error = ();
    fn bulk_out(&mut self, bytes: &[u8]) -> Result<usize, ()> {
        self.0.bulk_out(bytes)
    }
    fn bulk_in(&mut self, bytes: &mut [u8]) -> Result<usize, ()> {
        self.0.bulk_in(bytes)
    }
}

#[test]
fn supervised_writable_child_holds_its_usb_partition_until_verified_or_revoked() {
    for revoke_at_write in [false, true] {
        let (runtime, [storage, task, _], [storage_signal, provider_signal, _]) = tasks();
        let port = RefCell::new(Endpoint::new(PORT));
        let ipc = MountIpc {
            runtime: &runtime,
            endpoint: &port,
            storage,
            provider: task,
            storage_signal,
            provider_signal,
        };
        let owner = StoragePrincipal::new(4).unwrap();
        let id = VolumeId::new([4; 16]).unwrap();
        let parent_id = StorageObjectId::new(id, 1).unwrap();
        let child_id = StorageObjectId::new(id, 2).unwrap();
        let name = StorageName::new("LOGBOOK.BIN").unwrap();
        let entry = DirectoryEntry::new(name, child_id, StorageObjectKind::File, 1).unwrap();
        let directory = RefCell::new(DirectoryState::<1>::new(parent_id, 1, &[entry]).unwrap());
        let table = RefCell::new(StorageAuthorityTable::<3>::new());
        let rights = StorageRights::LOOKUP
            .union(StorageRights::OPEN_CHILD)
            .union(StorageRights::WRITE_METADATA);
        let root = table
            .borrow_mut()
            .insert(parent_id, StorageObjectKind::Directory, rights, owner)
            .unwrap();
        let (_, grant) = directory
            .borrow()
            .open_child(
                &mut table.borrow_mut(),
                root,
                owner,
                name,
                StorageRights::READ.union(StorageRights::WRITE),
            )
            .unwrap();
        let parent = FilesystemMountParent::select(&table, &directory, root, owner).unwrap();
        let state = Cell::new(MountState::Idle(0)); // Existing post-READY receiver state.
        let input = fs::BorrowedReadView::within(2, 6, 10).unwrap();
        let submitting = Cell::new(None);
        let file_live = || match submitting.get() {
            Some((volume, wire)) => {
                state
                    .get()
                    .write_request(&parent, volume, owner, grant, 31, input)
                    == Ok(wire)
            }
            None => {
                parent.select_file(name, grant).is_ok()
                    && table.borrow().authorize(
                        grant,
                        owner,
                        StorageObjectKind::File,
                        StorageRights::WRITE,
                    ) == Ok(child_id)
            }
        };

        let session = block::OpaqueHandle::new(5, 2).unwrap();
        let generation = NonZeroU64::new(29).unwrap();
        let partition_id = ObjectId(77);
        let space = RefCell::new(CapabilitySpace::<2>::new());
        let partition_rights = Rights::READ.union(Rights::WRITE);
        let cap = space
            .borrow_mut()
            .insert(partition_id, partition_rights)
            .unwrap();
        let revoke_file = || {
            table.borrow_mut().revoke(grant, owner).unwrap();
        };
        let mut initial = [0xb6; 512];
        initial[31..37].copy_from_slice(b"before");
        let image = Image {
            space: &space,
            grant: cap,
            withdraw_at: None,
            on_write_status: revoke_at_write.then_some(&revoke_file),
            transfers: Cell::new(0),
            revoked_after: Cell::new(None),
            recent: Cell::new([0; 4]),
            staged: Cell::new(initial),
            durable: Cell::new(initial),
        };
        let disk = UsbDisk::probe(Bulk(MemoryBulk {
            image: &image,
            tag: [0; 4],
            opcode: 0,
            lba: 0,
            status: false,
        }))
        .unwrap();
        let medium =
            ControllerWriteMedium::new(disk, block::OpaqueHandle::new(3, 8).unwrap(), generation);
        let partition = RegisteredPartition::new(
            medium,
            PartitionRegistration {
                object: partition_id,
                session,
                first_lba: ram::FIRST,
                sectors: ram::VOLUME_SECTORS,
            },
            &space,
            cap,
        );
        let tx = partition
            .begin_while(session, generation, &file_live)
            .unwrap();
        let reply = |bytes: &[u8]| {
            runtime
                .borrow_mut()
                .deliver_ipc(
                    task,
                    storage,
                    &mut port.borrow_mut(),
                    provider_signal,
                    bytes,
                    &[],
                )
                .unwrap();
            FilesystemInboxMessage::receive(&runtime, storage, bytes.len(), 0).unwrap()
        };
        ram::with_hosted_test_volume(tx, |volume, provider| {
            ipc.begin_mount(&state, volume).unwrap();
            let message = runtime.borrow_mut().receive_ipc(task).unwrap();
            let mount = fs::decode_mount_request(message.payload().try_into().unwrap(), 0).unwrap();
            let mounted = provider
                .mount_for_extent_inspection(mount.volume, generation)
                .unwrap();
            ipc.accept_mount(
                &state,
                PORT,
                &reply(&fs::encode_mount_response(Ok(mounted))),
            )
            .unwrap();
            ipc.begin_lookup(&state, volume, parent.select_file(name, grant).unwrap())
                .unwrap();
            let lookup = runtime.borrow_mut().receive_ipc(task).unwrap();
            let mut wire: [u8; fs::supervised_lookup::REQUEST_BYTES] =
                lookup.payload().try_into().unwrap();
            let response = provider
                .lookup_supervised_file(&mut wire, &mut [0; 512])
                .unwrap();
            ipc.advance_child(&state, &parent, volume, PORT, &reply(&response))
                .unwrap();
            let open = runtime.borrow_mut().receive_ipc(task).unwrap();
            let response =
                fs::FilesystemOpenTransport::open(provider, open.payload().try_into().unwrap())
                    .unwrap();
            ipc.advance_child(&state, &parent, volume, PORT, &reply(&response))
                .unwrap();
            assert_eq!(state.get().checked_open(&parent).unwrap().child(), child_id);

            child::with_current_write(
                || {
                    state
                        .get()
                        .write_request(&parent, volume, owner, grant, 31, input)
                },
                |wire, live| {
                    submitting.set(Some((volume, *wire)));
                    assert!(live());
                    let request = fs::decode_write_request(wire, 10).unwrap();
                    assert!(matches!(
                        partition.begin(session, generation),
                        Err(PartitionTransactionError::Busy)
                    ));
                    let result = provider.replace_inspected_open(
                        &request,
                        generation,
                        b"before",
                        b"XXafter!YY",
                    );
                    if revoke_at_write {
                        assert!(matches!(
                            result,
                            Err(mrml_storage_fat32::OpenUpdateError::Update(_))
                        ));
                        assert!(!live());
                        assert_eq!(image.recent.get()[3], 0x2a);
                        assert_eq!(image.revoked_after.get(), Some(image.transfers.get()));
                    } else {
                        let done = result.unwrap();
                        assert_eq!(
                            (done.sector(), done.bytes()),
                            (u64::from(ram::DATA), 31..37)
                        );
                        assert_eq!(image.recent.get(), [0x28, 0x2a, 0x35, 0x28]);
                    }
                    let stopped = image.transfers.get();
                    assert!(
                        provider
                            .replace_inspected_open(&request, generation, b"after!", b"XXagain!YY")
                            .is_err()
                    );
                    assert!(matches!(
                        partition.cleanup(),
                        Err(PartitionTransactionError::Busy)
                    ));
                    assert_eq!(stopped, image.transfers.get());
                },
            )
            .unwrap();
        });
        let mut expected = initial;
        if !revoke_at_write {
            expected[31..37].copy_from_slice(b"after!");
        }
        assert_eq!(
            space.borrow().authorize(cap, partition_rights),
            Ok(partition_id)
        );
        assert_eq!(image.durable.get(), expected);
        partition.cleanup().unwrap();
    }
}
