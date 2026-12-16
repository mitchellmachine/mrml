use mrml_storage::{
    AllocationImage, AllocationKind, AllocationRecord, DIRECTORY_METADATA_BYTES, DirectoryEntry,
    DirectoryImage, DirectoryMetadata, ExtentImage, ExtentRecord, FILE_METADATA_BYTES, FileMetadata,
    MetadataPointer, ObjectIdAllocatorImage, SUPERBLOCK_BYTES, StorageName, StorageObjectId,
    StorageObjectKind, Superblock, VOLUME_HEADER_BYTES, VolumeHeader, VolumeId,
};

pub(super) const BLOCK: usize = 4096;
pub(super) const LOGICAL_EOF: u64 = 2 * BLOCK as u64 + 5;
pub(super) const FILE_ID: u64 = 7;

pub(super) fn image() -> Vec<u8> {
    let volume = VolumeId::new([7; 16]).unwrap();
    let header = VolumeHeader::new(volume, BLOCK as u32, 11, 1, 2).unwrap();
    let root = StorageObjectId::new(volume, 1).unwrap();
    let file = StorageObjectId::new(volume, FILE_ID).unwrap();
    let pointer = |block| MetadataPointer::new(block, 1).unwrap();
    let mut image = vec![0; 11 * BLOCK];
    let mut blocks = image.chunks_exact_mut(BLOCK);
    header.encode(blocks.next().unwrap()[..VOLUME_HEADER_BYTES].as_mut().try_into().unwrap());
    let superblock = Superblock::new(header, 5, 4, root, pointer(3), pointer(7)).unwrap();
    for slot in blocks.by_ref().take(2) {
        superblock.encode(slot[..SUPERBLOCK_BYTES].as_mut().try_into().unwrap());
    }
    DirectoryMetadata::new(header, root, 2, None, 1, pointer(4))
        .unwrap()
        .encode(blocks.next().unwrap()[..DIRECTORY_METADATA_BYTES].as_mut().try_into().unwrap());
    let entry = DirectoryEntry::new(
        StorageName::new("sparse").unwrap(), file, StorageObjectKind::File, 3,
    ).unwrap();
    DirectoryImage::<1>::build(header, root, 2, pointer(4), &[entry])
        .unwrap().encode(blocks.next().unwrap()).unwrap();
    FileMetadata::new(header, file, 3, LOGICAL_EOF, 3, pointer(6), hex(LOGICAL_DIGEST))
        .unwrap()
        .encode(blocks.next().unwrap()[..FILE_METADATA_BYTES].as_mut().try_into().unwrap());
    let extents = [
        ExtentRecord::data(file, 3, 0, 1, 9, hex(FIRST_DIGEST)).unwrap(),
        ExtentRecord::hole(file, 3, 1, 1).unwrap(),
        ExtentRecord::data(file, 3, 2, 1, 10, hex(LAST_DIGEST)).unwrap(),
    ];
    ExtentImage::<3>::build(header, file, 3, LOGICAL_EOF, pointer(6), &extents)
        .unwrap().encode(blocks.next().unwrap()).unwrap();
    let records = [
        (root, 2, 3, AllocationKind::ObjectMetadata),
        (root, 2, 4, AllocationKind::DirectoryEntries),
        (file, 3, 5, AllocationKind::ObjectMetadata),
        (file, 3, 6, AllocationKind::FileExtents),
        (root, 5, 7, AllocationKind::AllocationMetadata),
        (root, 5, 8, AllocationKind::ObjectIdAllocatorMetadata),
        (file, 3, 9, AllocationKind::FileData),
        (file, 3, 10, AllocationKind::FileData),
    ].map(|(id, generation, block, kind)| {
        AllocationRecord::new(id, generation, block, 1, kind).unwrap()
    });
    AllocationImage::<8>::build(header, 5, pointer(7), &records)
        .unwrap().encode(blocks.next().unwrap()).unwrap();
    ObjectIdAllocatorImage::build(header, 5, Some(8), pointer(8))
        .unwrap().encode(blocks.next().unwrap()).unwrap();
    blocks.next().unwrap().fill(b'A');
    blocks.next().unwrap().fill(b'B');
    image
}

pub(super) fn hex(text: &str) -> [u8; 32] {
    assert_eq!(text.len(), 64);
    std::array::from_fn(|index| u8::from_str_radix(&text[2 * index..][..2], 16).unwrap())
}

// Independently derived SHA3-256 of each complete padded extent and the logical file.
const FIRST_DIGEST: &str = "d83ed197f063082934b3a2ad7d5ed2f628effaa6779e7fef194724bec4f750d5";
const LAST_DIGEST: &str = "66517844ec4c830a57adb1a997dba2a558aa66f740cdd2e6c770f58c6b2ece1c";
const LOGICAL_DIGEST: &str = "e9f561b59cc367631ce70a6b757f5a27c67fa8d32de50fc8242872331beb50f0";
