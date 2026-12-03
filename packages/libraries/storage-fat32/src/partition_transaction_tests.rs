//! Hosted controller transaction on one bounded, owner-provisioned USB image.
use super::{VOLUME_SECTORS, open_logbook};
use crate::{Fat32BlockBinding, Fat32BlockMountBackend, Fat32MountedProvider};
use core::cell::{Cell, RefCell};
use core::num::NonZeroU64;
use mrml_interface_storage_block_provider_v1 as block;
use mrml_interface_storage_filesystem_v3 as fs;
use mrml_kernel::{CapabilitySpace, ObjectId, Rights};
use mrml_storage_usb::{BulkTransport, UsbDisk, block_provider::*};

use crate::hosted_volume_fixture::{DATA, FIRST, Image, MemoryBulk};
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
fn read_only_or_foreign_partition_grant_never_reads_the_mbr() {
    let session = block::OpaqueHandle::new(5, 2).unwrap();
    let generation = NonZeroU64::new(29).unwrap();
    let object = ObjectId(77);
    for (granted_object, rights) in [
        (object, Rights::READ),
        (ObjectId(78), Rights::READ.union(Rights::WRITE)),
    ] {
        let space = RefCell::new(CapabilitySpace::<2>::new());
        let grant = space.borrow_mut().insert(granted_object, rights).unwrap();
        let image = Image {
            space: &space,
            grant,
            withdraw_at: None,
            transfers: Cell::new(0),
            revoked_after: Cell::new(None),
            on_write_status: None,
            recent: Cell::new([0; 4]),
            staged: Cell::new([0; 512]),
            durable: Cell::new([0; 512]),
        };
        let bulk = Bulk(MemoryBulk {
            image: &image,
            tag: [0; 4],
            opcode: 0,
            lba: 0,
            status: false,
        });
        let medium = ControllerWriteMedium::new(
            UsbDisk::probe(bulk).unwrap(),
            block::OpaqueHandle::new(3, 8).unwrap(),
            generation,
        );
        let owner = RegisteredPartition::new(
            medium,
            PartitionRegistration {
                object,
                session,
                first_lba: FIRST,
                sectors: VOLUME_SECTORS,
            },
            &space,
            grant,
        );
        let after_probe = image.transfers.get();
        assert!(matches!(
            owner.begin(session, generation),
            Err(PartitionTransactionError::Unavailable)
        ));
        assert!(owner.cleanup().is_ok());
        assert_eq!(image.transfers.get(), after_probe);
    }
}

#[test]
fn partition_custody_covers_fat_inspection_commit_withdrawal_and_cleanup() {
    use PartitionTransactionError::*;
    let disk_session = block::OpaqueHandle::new(3, 8).unwrap();
    let session = block::OpaqueHandle::new(5, 2).unwrap();
    let generation = NonZeroU64::new(29).unwrap();
    for withdraw_at in [None, Some(0x2a), Some(0x35), Some(0x28)] {
        let space = RefCell::new(CapabilitySpace::<2>::new());
        let object = ObjectId(77);
        let grant = space
            .borrow_mut()
            .insert(object, Rights::READ.union(Rights::WRITE))
            .unwrap();
        let mut initial = [0xb6; 512];
        initial[31..37].copy_from_slice(b"before");
        let image = Image {
            space: &space,
            grant,
            withdraw_at,
            transfers: Cell::new(0),
            revoked_after: Cell::new(None),
            on_write_status: None,
            recent: Cell::new([0; 4]),
            staged: Cell::new(initial),
            durable: Cell::new(initial),
        };
        let bulk = Bulk(MemoryBulk {
            image: &image,
            tag: [0; 4],
            opcode: 0,
            lba: 0,
            status: false,
        });
        let controller =
            ControllerWriteMedium::new(UsbDisk::probe(bulk).unwrap(), disk_session, generation);
        let owner = RegisteredPartition::new(
            controller,
            PartitionRegistration {
                object,
                session,
                first_lba: FIRST,
                sectors: VOLUME_SECTORS,
            },
            &space,
            grant,
        );
        let before_mbr = image.transfers.get();
        assert!(matches!(
            owner.begin(disk_session, generation),
            Err(Unavailable)
        ));
        assert!(matches!(
            owner.begin(session, generation.checked_add(1).unwrap()),
            Err(Unavailable)
        ));
        assert_eq!(before_mbr, image.transfers.get());
        let transaction = owner.begin(session, generation).unwrap();
        assert!(matches!(owner.begin(session, generation), Err(Busy)));
        let volume = fs::OpaqueHandle::new(2, 1).unwrap();
        let binding = Fat32BlockBinding {
            volume,
            session,
            logical_block_bytes: 512,
        };
        let mut scratch = [0; 512];
        let backend = Fat32BlockMountBackend::new(binding, transaction, &mut scratch).unwrap();
        let mut provider =
            Fat32MountedProvider::<_, 1, 2>::for_provider_generation(backend, 7).unwrap();
        let mounted = provider
            .mount_for_extent_inspection(volume, generation)
            .unwrap();
        let (_, request) = open_logbook(&mut provider, volume, mounted);
        assert!(matches!(owner.begin(session, generation), Err(Busy)));
        let before_inspection = image.transfers.get();
        assert!(matches!(
            provider.replace_inspected_open(&request, generation, b"before", b"short"),
            Err(crate::OpenUpdateError::Input)
        ));
        assert_eq!(image.transfers.get(), before_inspection);
        // Borrowed input starts at byte two. Both sentinel ends are excluded.
        let result =
            provider.replace_inspected_open(&request, generation, b"before", b"XXafter!YY");
        match withdraw_at {
            None => {
                let completion = result.unwrap();
                assert_eq!(completion.sector(), u64::from(DATA));
                assert_eq!(completion.bytes(), 31..37);
                assert_eq!(
                    (completion.session(), completion.media_generation()),
                    (disk_session, generation.get())
                );
                let [write, flush, read] = completion.command_tags();
                assert_eq!((flush, read), (write + 1, write + 2));
                assert_eq!(image.recent.get(), [0x28, 0x2a, 0x35, 0x28]);
            }
            Some(_) => {
                assert!(matches!(result, Err(crate::OpenUpdateError::Update(_))));
                assert_eq!(image.revoked_after.get(), Some(image.transfers.get()));
            }
        }
        let stopped = image.transfers.get();
        assert!(
            provider
                .replace_inspected_open(&request, generation, b"after!", b"XXagain!YY")
                .is_err()
        );
        assert!(matches!(owner.cleanup(), Err(Busy)));
        assert!(matches!(owner.begin(session, generation), Err(Busy)));
        assert_eq!(image.transfers.get(), stopped);
        drop(provider);

        let mut expected = initial;
        if withdraw_at != Some(0x2a) {
            expected[31..37].copy_from_slice(b"after!");
        }
        assert_eq!(image.durable.get(), expected);
        let stopped = image.transfers.get();
        assert!(matches!(owner.begin(session, generation), Err(Unavailable)));
        let mut retired_disk = owner.cleanup().unwrap().into_disk();
        assert!(retired_disk.read_sector(0, &mut [0; 512]).is_err());
        assert!(matches!(owner.cleanup(), Err(Unavailable)));
        assert_eq!(image.transfers.get(), stopped);
    }
}
