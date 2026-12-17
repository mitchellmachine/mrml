//! Opt-in Linux guest fixture for the in-memory Storage COW owner.
fn main() { exercise_guest_local_cow(); println!("MRML_STORAGE_COW original=stable successor=verified retirement=verified"); }
use mrml_storage::{AllocationImage, AllocationKind, AllocationRecord, DIRECTORY_METADATA_BYTES,
    DirectoryEntry, DirectoryImage, DirectoryMetadata, ExtentImage, ExtentRecord,
    FILE_METADATA_BYTES, FileMetadata, ObjectIdAllocatorImage, OwnedMemoryCowBlocks,
    SUPERBLOCK_BYTES, StorageName, StorageObjectId, StorageObjectKind,
    StoragePrincipal, Superblock, VOLUME_HEADER_BYTES, VolumeHeader, VolumeId,
    OwnedMemoryCowError, BlockServiceError, BlockService, BlockDeviceDescriptor, BlockDeviceId, BlockRights, MetadataPointer};
use mrml_crypto::Sha3_256;
const BLOCK_BYTES: usize = 4096;

pub fn exercise_guest_local_cow() {
    block_overlay_pin_keeps_recovered_extents_stable_across_successor_range();
}
    fn owner(value: u64) -> StoragePrincipal {
        StoragePrincipal::new(value).unwrap()
    }
    fn recovered_file_image() -> [u8; 11 * BLOCK_BYTES] {
        let volume = VolumeId::new([7; 16]).unwrap();
        let header = VolumeHeader::new(volume, BLOCK_BYTES as u32, 11, 1, 2).unwrap();
        let root = StorageObjectId::new(volume, 1).unwrap();
        let file = StorageObjectId::new(volume, 7).unwrap();
        let pointer = |block| MetadataPointer::new(block, 1).unwrap();
        let mut image = [0; 11 * BLOCK_BYTES];
        let mut blocks = image.chunks_exact_mut(BLOCK_BYTES);
        header.encode(
            blocks.next().unwrap()[..VOLUME_HEADER_BYTES]
                .as_mut()
                .try_into()
                .unwrap(),
        );
        let superblock = Superblock::new(header, 5, 4, root, pointer(3), pointer(7)).unwrap();
        for slot in blocks.by_ref().take(2) {
            superblock.encode(slot[..SUPERBLOCK_BYTES].as_mut().try_into().unwrap());
        }
        DirectoryMetadata::new(header, root, 2, None, 1, pointer(4))
            .unwrap()
            .encode(
                blocks.next().unwrap()[..DIRECTORY_METADATA_BYTES]
                    .as_mut()
                    .try_into()
                    .unwrap(),
            );
        let entry = DirectoryEntry::new(
            StorageName::new("sparse").unwrap(),
            file,
            StorageObjectKind::File,
            3,
        )
        .unwrap();
        DirectoryImage::<1>::build(header, root, 2, pointer(4), &[entry])
            .unwrap()
            .encode(blocks.next().unwrap())
            .unwrap();
        let mut logical = Sha3_256::new();
        logical.update(&[b'A'; BLOCK_BYTES]);
        logical.update(&[0; BLOCK_BYTES]);
        logical.update(&[b'B'; 5]);
        let extents = [
            ExtentRecord::data(file, 3, 0, 1, 9, Sha3_256::digest(&[b'A'; BLOCK_BYTES])).unwrap(),
            ExtentRecord::hole(file, 3, 1, 1).unwrap(),
            ExtentRecord::data(file, 3, 2, 1, 10, Sha3_256::digest(&[b'B'; BLOCK_BYTES])).unwrap(),
        ];
        FileMetadata::new(
            header,
            file,
            3,
            2 * BLOCK_BYTES as u64 + 5,
            3,
            pointer(6),
            logical.finalize(),
        )
        .unwrap()
        .encode(
            blocks.next().unwrap()[..FILE_METADATA_BYTES]
                .as_mut()
                .try_into()
                .unwrap(),
        );
        ExtentImage::<3>::build(
            header,
            file,
            3,
            2 * BLOCK_BYTES as u64 + 5,
            pointer(6),
            &extents,
        )
        .unwrap()
        .encode(blocks.next().unwrap())
        .unwrap();
        let records = [
            (root, 2, 3, AllocationKind::ObjectMetadata),
            (root, 2, 4, AllocationKind::DirectoryEntries),
            (file, 3, 5, AllocationKind::ObjectMetadata),
            (file, 3, 6, AllocationKind::FileExtents),
            (root, 5, 7, AllocationKind::AllocationMetadata),
            (root, 5, 8, AllocationKind::ObjectIdAllocatorMetadata),
            (file, 3, 9, AllocationKind::FileData),
            (file, 3, 10, AllocationKind::FileData),
        ]
        .map(|(id, generation, block, kind)| {
            AllocationRecord::new(id, generation, block, 1, kind).unwrap()
        });
        AllocationImage::<8>::build(header, 5, pointer(7), &records)
            .unwrap()
            .encode(blocks.next().unwrap())
            .unwrap();
        ObjectIdAllocatorImage::build(header, 5, Some(8), pointer(8))
            .unwrap()
            .encode(blocks.next().unwrap())
            .unwrap();
        blocks.next().unwrap().fill(b'A');
        blocks.next().unwrap().fill(b'B');
        image
    }
    fn block_overlay_pin_keeps_recovered_extents_stable_across_successor_range() {
        const N: usize = 11 * BLOCK_BYTES;
        let descriptor =
            BlockDeviceDescriptor::new(BlockDeviceId::new(31).unwrap(), BLOCK_BYTES as u32, 11)
                .unwrap();
        let mut service = BlockService::<1, 2>::new();
        service.register_device(descriptor).unwrap();
        let reader = service.grant(descriptor.id(), owner(7), BlockRights::READ).unwrap();
        let writer = service.grant(descriptor.id(), owner(8), BlockRights::WRITE).unwrap();
        let backing = OwnedMemoryCowBlocks::<N, BLOCK_BYTES, 2, 2>::from_admitted(
            service,
            reader,
            owner(7),
            recovered_file_image(),
        )
        .ok()
        .unwrap();
        let original = backing.pin().unwrap();
        assert_eq!(original.generation(), 1);

        let recovered = original.recover_image::<32, 16, 16, 16>().unwrap();
        let file = StorageObjectId::new(VolumeId::new([7; 16]).unwrap(), 7).unwrap();
        let absent = StorageObjectId::new(VolumeId::new([7; 16]).unwrap(), 8).unwrap();
        let mut denied = [0xa5; 5];
        assert_eq!(
            recovered.copy_file(absent, 0, &mut denied),
            Err(mrml_storage::OwnedCowFileError::MissingFile)
        );
        assert_eq!(denied, [0; 5]);

        // Both data extents change in one successor, after selection and before
        // verified copy. The original selected state must use its original pin.
        assert_eq!(
            backing.publish_range(writer, owner(8), (10 * BLOCK_BYTES - 2) as u64, &[b'C'; 4]),
            Ok(2)
        );
        let fresh = backing.pin().unwrap();
        assert_eq!(fresh.generation(), 2);
        let mut crossing = [0; 2 * BLOCK_BYTES];
        fresh.read(9, &mut crossing).unwrap();
        assert_eq!(&crossing[..BLOCK_BYTES - 2], &[b'A'; BLOCK_BYTES - 2]);
        assert_eq!(&crossing[BLOCK_BYTES - 2..BLOCK_BYTES + 2], &[b'C'; 4]);
        assert_eq!(&crossing[BLOCK_BYTES + 2..], &[b'B'; BLOCK_BYTES - 2]);

        let mut output = [0xa5; 2 * BLOCK_BYTES + 5];
        assert_eq!(recovered.copy_file(file, 0, &mut output), Ok(output.len()));
        assert_eq!(&output[..BLOCK_BYTES], &[b'A'; BLOCK_BYTES]);
        assert_eq!(&output[BLOCK_BYTES..2 * BLOCK_BYTES], &[0; BLOCK_BYTES]);
        assert_eq!(&output[2 * BLOCK_BYTES..], &[b'B'; 5]);

        output.fill(0xa5);
        let fresh_recovered = fresh.recover_image::<32, 16, 16, 16>().unwrap();
        assert!(fresh_recovered.copy_file(file, 0, &mut output).is_err());
        assert_eq!(output, [0; 2 * BLOCK_BYTES + 5]);
        assert_eq!(recovered.copy_file(file, 0, &mut output), Ok(output.len()));
        assert_eq!(&output[..BLOCK_BYTES], &[b'A'; BLOCK_BYTES]);
        assert_eq!(&output[2 * BLOCK_BYTES..], &[b'B'; 5]);
        drop(recovered);
        original.release();
        assert_eq!(backing.reclaim_inactive(), Ok(true));
        fresh.read(9, &mut crossing).unwrap();
        assert_eq!(&crossing[BLOCK_BYTES - 2..BLOCK_BYTES + 2], &[b'C'; 4]);
        backing.revoke_original_read().unwrap();
        let mut empty = [];
        assert_eq!(
            fresh_recovered.copy_file(file, 0, &mut empty),
            Err(mrml_storage::OwnedCowFileError::Session(OwnedMemoryCowError::Session(
                BlockServiceError::StaleHandle
            )))
        );
        drop(fresh_recovered);
        fresh.release();
    }