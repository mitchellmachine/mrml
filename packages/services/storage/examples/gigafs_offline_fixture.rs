use mrml_crypto::Sha3_256;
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
    build_image(Layout::InteriorHole)
}

pub(super) fn trailing_hole_image() -> Vec<u8> {
    build_image(Layout::TrailingHole)
}

pub(super) fn adjacent_data_image() -> Vec<u8> {
    build_image(Layout::AdjacentData)
}

pub(super) fn range_cap_image() -> Vec<u8> {
    build_image(Layout::RangeCap)
}

pub(super) fn single_file_image(payload: &[u8]) -> Vec<u8> {
    assert!(!payload.is_empty() && payload.len() <= BLOCK);
    build_image(Layout::SingleFile(payload))
}

enum Layout<'a> {
    SingleFile(&'a [u8]),
    RangeCap,
    InteriorHole,
    TrailingHole,
    AdjacentData,
}

fn build_image(layout: Layout<'_>) -> Vec<u8> {
    let trailing_hole = matches!(layout, Layout::TrailingHole | Layout::RangeCap);
    let range_cap = matches!(layout, Layout::RangeCap);
    let single_file = match layout {
        Layout::SingleFile(payload) => Some(payload),
        _ => None,
    };
    let blocks_count = if range_cap { 17 } else if single_file.is_some() { 10 } else { 11 };
    let logical_eof = if let Some(payload) = single_file {
        payload.len() as u64
    } else if range_cap {
        17 * BLOCK as u64
    } else {
        LOGICAL_EOF
    };
    let volume = VolumeId::new([7; 16]).unwrap();
    let header = VolumeHeader::new(volume, BLOCK as u32, blocks_count, 1, 2).unwrap();
    let root = StorageObjectId::new(volume, 1).unwrap();
    let file = StorageObjectId::new(volume, FILE_ID).unwrap();
    let pointer = |block| MetadataPointer::new(block, 1).unwrap();
    let mut image = vec![0; blocks_count as usize * BLOCK];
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
        StorageName::new(if single_file.is_some() { "candidate.bin" } else { "sparse" }).unwrap(), file, StorageObjectKind::File, 3,
    ).unwrap();
    DirectoryImage::<1>::build(header, root, 2, pointer(4), &[entry])
        .unwrap().encode(blocks.next().unwrap()).unwrap();
    let mut single_block = [0; BLOCK];
    let first_digest = if let Some(payload) = single_file {
        single_block[..payload.len()].copy_from_slice(payload);
        digest(&single_block)
    } else {
        hex(FIRST_DIGEST)
    };
    let first = ExtentRecord::data(file, 3, 0, 1, 9, first_digest).unwrap();
    let single_extent = [first];
    let interior_hole = [
        first,
        ExtentRecord::hole(file, 3, 1, 1).unwrap(),
        ExtentRecord::data(file, 3, 2, 1, 10, hex(LAST_DIGEST)).unwrap(),
    ];
    let final_hole = [first, ExtentRecord::hole(file, 3, 1, 2).unwrap()];
    let adjacent_data = [
        first,
        ExtentRecord::data(file, 3, 1, 1, 10, hex(LAST_DIGEST)).unwrap(),
        ExtentRecord::hole(file, 3, 2, 1).unwrap(),
    ];
    let long_hole = [first, ExtentRecord::hole(file, 3, 1, 16).unwrap()];
    let (extents, logical_digest): (&[ExtentRecord], [u8; 32]) = match layout {
        Layout::SingleFile(payload) => (&single_extent, digest(payload)),
        Layout::RangeCap => (&long_hole, hex(RANGE_CAP_DIGEST)),
        Layout::InteriorHole => (&interior_hole, hex(LOGICAL_DIGEST)),
        Layout::TrailingHole => (&final_hole, hex(TRAILING_HOLE_DIGEST)),
        Layout::AdjacentData => (&adjacent_data, hex(ADJACENT_DATA_DIGEST)),
    };
    FileMetadata::new(
        header, file, 3, logical_eof, extents.len() as u32, pointer(6), logical_digest,
    )
        .unwrap()
        .encode(blocks.next().unwrap()[..FILE_METADATA_BYTES].as_mut().try_into().unwrap());
    ExtentImage::<3>::build(header, file, 3, logical_eof, pointer(6), extents)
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
    let record_count = if trailing_hole || single_file.is_some() { 7 } else { 8 };
    AllocationImage::<8>::build(header, 5, pointer(7), &records[..record_count])
        .unwrap().encode(blocks.next().unwrap()).unwrap();
    ObjectIdAllocatorImage::build(header, 5, Some(8), pointer(8))
        .unwrap().encode(blocks.next().unwrap()).unwrap();
    if single_file.is_some() {
        blocks.next().unwrap().copy_from_slice(&single_block);
    } else {
        blocks.next().unwrap().fill(b'A');
        if !trailing_hole {
            blocks.next().unwrap().fill(b'B');
        }
    }
    image
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    let mut sha3 = Sha3_256::new();
    sha3.update(bytes);
    sha3.finalize()
}

pub(super) fn hex(text: &str) -> [u8; 32] {
    assert_eq!(text.len(), 64);
    std::array::from_fn(|index| u8::from_str_radix(&text[2 * index..][..2], 16).unwrap())
}

// Independently derived SHA3-256 of each complete padded extent and the logical file.
const FIRST_DIGEST: &str = "d83ed197f063082934b3a2ad7d5ed2f628effaa6779e7fef194724bec4f750d5";
const LAST_DIGEST: &str = "66517844ec4c830a57adb1a997dba2a558aa66f740cdd2e6c770f58c6b2ece1c";
const LOGICAL_DIGEST: &str = "e9f561b59cc367631ce70a6b757f5a27c67fa8d32de50fc8242872331beb50f0";
const TRAILING_HOLE_DIGEST: &str = "b3868a624236a0a417353933544665c83ed01a64ce5b9afdb75cc364863c46db";
const ADJACENT_DATA_DIGEST: &str = "17e666f9d69f80f5a7bfe15c5cc585a6dea105b4629b72fccdd05e5dbb716084";
const RANGE_CAP_DIGEST: &str = "37216767f0657b36fc58b47522ac4bf722cf6f48797ba1b68f5c51d2dac01f59";
