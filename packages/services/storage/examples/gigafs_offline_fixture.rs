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

#[cfg(test)]
pub(super) fn image() -> Vec<u8> {
    build_image(Layout::InteriorHole)
}

#[cfg(test)]
pub(super) fn trailing_hole_image() -> Vec<u8> {
    build_image(Layout::TrailingHole)
}

#[cfg(test)]
pub(super) fn adjacent_data_image() -> Vec<u8> {
    build_image(Layout::AdjacentData)
}

#[cfg(test)]
pub(super) fn range_cap_image() -> Vec<u8> {
    build_image(Layout::RangeCap)
}

/// Encode one nonempty payload into the ordinary 10-block hosted image layout.
/// This operation uses only the supplied bytes and acquires no output handle.
pub(super) fn encode_single_payload(payload: &[u8]) -> Option<Vec<u8>> {
    if payload.is_empty() || payload.len() > BLOCK {
        return None;
    }
    Some(build_image(Layout::SingleFile(payload, None)))
}

#[cfg(test)]
pub(super) fn single_file_image(payload: &[u8]) -> Vec<u8> {
    encode_single_payload(payload).expect("fixture payload must fit in one block")
}

enum Layout<'a> {
    SingleFile(&'a [u8], Option<&'a [u8]>),
    #[cfg(test)]
    RangeCap,
    #[cfg(test)]
    InteriorHole,
    #[cfg(test)]
    TrailingHole,
    #[cfg(test)]
    AdjacentData,
}

fn build_image(layout: Layout<'_>) -> Vec<u8> {
    #[cfg(test)]
    let trailing_hole = matches!(layout, Layout::TrailingHole | Layout::RangeCap);
    #[cfg(test)]
    let range_cap = matches!(layout, Layout::RangeCap);
    #[cfg(not(test))]
    let (trailing_hole, range_cap) = (false, false);
    let (single_file, sibling) = match layout {
        Layout::SingleFile(payload, sibling) => (Some(payload), sibling),
        #[cfg(test)]
        _ => (None, None),
    };
    let data_blocks = single_file.map_or(1, |payload| payload.len().div_ceil(BLOCK));
    let blocks_count = if sibling.is_some() { 13 } else if range_cap { 17 } else if single_file.is_some() { 9 + data_blocks as u64 } else { 11 };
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
    DirectoryMetadata::new(header, root, 2, None, 1 + u32::from(sibling.is_some()), pointer(4))
        .unwrap()
        .encode(blocks.next().unwrap()[..DIRECTORY_METADATA_BYTES].as_mut().try_into().unwrap());
    let entry = DirectoryEntry::new(
        StorageName::new(if single_file.is_some() { "candidate.bin" } else { "sparse" }).unwrap(), file, StorageObjectKind::File, 3,
    ).unwrap();
    let other = StorageObjectId::new(volume, 8).unwrap();
    let other_entry = DirectoryEntry::new(
        StorageName::new("candidate.bak").unwrap(), other, StorageObjectKind::File, 3,
    ).unwrap();
    let entries = [entry, other_entry];
    let entry_count = 1 + usize::from(sibling.is_some());
    DirectoryImage::<2>::build(header, root, 2, pointer(4), &entries[..entry_count])
        .unwrap().encode(blocks.next().unwrap()).unwrap();
    let mut single_extent_bytes = [0; 2 * BLOCK];
    let first_digest = if let Some(payload) = single_file {
        single_extent_bytes[..payload.len()].copy_from_slice(payload);
        digest(&single_extent_bytes[..data_blocks * BLOCK])
    } else {
        hex(FIRST_DIGEST)
    };
    let first = ExtentRecord::data(file, 3, 0, data_blocks as u32, 9, first_digest).unwrap();
    let single_extent = [first];
    #[cfg(test)]
    let interior_hole = [
        first,
        ExtentRecord::hole(file, 3, 1, 1).unwrap(),
        ExtentRecord::data(file, 3, 2, 1, 10, hex(LAST_DIGEST)).unwrap(),
    ];
    #[cfg(test)]
    let final_hole = [first, ExtentRecord::hole(file, 3, 1, 2).unwrap()];
    #[cfg(test)]
    let adjacent_data = [
        first,
        ExtentRecord::data(file, 3, 1, 1, 10, hex(LAST_DIGEST)).unwrap(),
        ExtentRecord::hole(file, 3, 2, 1).unwrap(),
    ];
    #[cfg(test)]
    let long_hole = [first, ExtentRecord::hole(file, 3, 1, 16).unwrap()];
    let (extents, logical_digest): (&[ExtentRecord], [u8; 32]) = match layout {
        Layout::SingleFile(payload, _) => (&single_extent, digest(payload)),
        #[cfg(test)]
        Layout::RangeCap => (&long_hole, hex(RANGE_CAP_DIGEST)),
        #[cfg(test)]
        Layout::InteriorHole => (&interior_hole, hex(LOGICAL_DIGEST)),
        #[cfg(test)]
        Layout::TrailingHole => (&final_hole, hex(TRAILING_HOLE_DIGEST)),
        #[cfg(test)]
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
        let count = if block == 9 { data_blocks as u32 } else { 1 };
        AllocationRecord::new(id, generation, block, count, kind).unwrap()
    });
    let record_count = if trailing_hole || single_file.is_some() { 7 } else { 8 };
    let mut records = records[..record_count].to_vec();
    if sibling.is_some() {
        for (block, kind) in [
            (10, AllocationKind::ObjectMetadata),
            (11, AllocationKind::FileExtents),
            (12, AllocationKind::FileData),
        ] {
            records.push(AllocationRecord::new(other, 3, block, 1, kind).unwrap());
        }
    }
    AllocationImage::<10>::build(header, 5, pointer(7), &records)
        .unwrap().encode(blocks.next().unwrap()).unwrap();
    ObjectIdAllocatorImage::build(header, 5, Some(if sibling.is_some() { 9 } else { 8 }), pointer(8))
        .unwrap().encode(blocks.next().unwrap()).unwrap();
    if single_file.is_some() {
        for (target, source) in blocks.by_ref().take(data_blocks).zip(single_extent_bytes.chunks_exact(BLOCK)) {
            target.copy_from_slice(source);
        }
    } else {
        blocks.next().unwrap().fill(b'A');
        if !trailing_hole {
            blocks.next().unwrap().fill(b'B');
        }
    }
    if let Some(payload) = sibling {
        let mut padded = [0; BLOCK];
        padded[..payload.len()].copy_from_slice(payload);
        let length = payload.len() as u64;
        FileMetadata::new(header, other, 3, length, 1, pointer(11), digest(payload))
            .unwrap()
            .encode(blocks.next().unwrap()[..FILE_METADATA_BYTES].as_mut().try_into().unwrap());
        let extent = ExtentRecord::data(other, 3, 0, 1, 12, digest(&padded)).unwrap();
        ExtentImage::<1>::build(header, other, 3, length, pointer(11), &[extent])
            .unwrap().encode(blocks.next().unwrap()).unwrap();
        blocks.next().unwrap().copy_from_slice(&padded);
    }
    image
}

#[cfg(test)]
pub(super) fn two_named_files_image() -> Vec<u8> {
    build_image(Layout::SingleFile(b"chosen!", Some(b"sibling")))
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
#[cfg(test)]
const LAST_DIGEST: &str = "66517844ec4c830a57adb1a997dba2a558aa66f740cdd2e6c770f58c6b2ece1c";
#[cfg(test)]
const LOGICAL_DIGEST: &str = "e9f561b59cc367631ce70a6b757f5a27c67fa8d32de50fc8242872331beb50f0";
#[cfg(test)]
const TRAILING_HOLE_DIGEST: &str = "b3868a624236a0a417353933544665c83ed01a64ce5b9afdb75cc364863c46db";
#[cfg(test)]
const ADJACENT_DATA_DIGEST: &str = "17e666f9d69f80f5a7bfe15c5cc585a6dea105b4629b72fccdd05e5dbb716084";
#[cfg(test)]
const RANGE_CAP_DIGEST: &str = "37216767f0657b36fc58b47522ac4bf722cf6f48797ba1b68f5c51d2dac01f59";

#[test]
fn bounded_single_payload_preserves_qualified_image_bytes() {
    let payload = b"GigaFS disposable candidate payload\n";
    let image = encode_single_payload(payload).unwrap();
    assert_eq!(image.len(), 10 * BLOCK);
    assert_eq!(
        digest(&image),
        hex("b0d1aed4294e0077f0d00fc62bd914db1477acec0fddd1cfe65fa09d8de47150"),
    );
    assert!(encode_single_payload(&[]).is_none());
    assert!(encode_single_payload(&[0; BLOCK + 1]).is_none());
    for length in [1, BLOCK] {
        let payload = vec![0x35; length];
        let bytes = encode_single_payload(&payload).unwrap();
        let mut scratch = vec![0; bytes.len()];
        let image = mrml_storage::OfflineGigaFsImage::<16, 16>::open::<32, 16>(
            &bytes, digest(&bytes), &mut scratch,
        ).unwrap();
        let mut readback = vec![0; length];
        assert_eq!(image.read_file(FILE_ID, 0, &mut readback).unwrap(), length);
        assert_eq!(readback, payload);
    }
}

#[cfg(test)]
fn write_and_verify_fixture<S>(
    sink: &mut S,
    image: &[u8],
    finish_write: impl FnOnce(&mut S) -> std::io::Result<()>,
) -> std::io::Result<()>
where
    S: std::io::Read + std::io::Write + std::io::Seek,
{
    use std::io::{Error, ErrorKind, SeekFrom};

    // The owner supplies a fresh, empty sink positioned at byte zero.
    sink.write_all(image)?;
    finish_write(sink)?;
    sink.seek(SeekFrom::Start(0))?;

    let mut buffer = [0; BLOCK];
    for expected in image.chunks(BLOCK) {
        let actual = &mut buffer[..expected.len()];
        sink.read_exact(actual)?;
        if actual != expected {
            return Err(Error::new(ErrorKind::InvalidData, "fixture readback differs"));
        }
    }

    match sink.read_exact(&mut [0]) {
        Err(error) if error.kind() == ErrorKind::UnexpectedEof => Ok(()),
        Err(error) => Err(error),
        Ok(()) => Err(Error::new(ErrorKind::InvalidData, "fixture readback has trailing bytes")),
    }
}

#[test]
fn single_payload_sink_requires_complete_same_handle_readback() {
    use std::io::{Cursor, ErrorKind, Write};

    let image = encode_single_payload(b"same-handle fixture").unwrap();
    let mut complete = Cursor::new(Vec::new());
    write_and_verify_fixture(&mut complete, &image, Write::flush).unwrap();
    assert_eq!(complete.into_inner(), image);

    let mut short = Cursor::new(Vec::new());
    let error = write_and_verify_fixture(&mut short, &image, |sink| {
        sink.flush()?;
        // Model an otherwise successful write and finish with one unreadable byte.
        assert_eq!(sink.get_ref(), &image);
        sink.get_mut().truncate(image.len() - 1);
        Ok(())
    })
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
}

#[test]
fn single_payload_sink_refuses_same_length_readback_mismatch() {
    use std::io::{Cursor, ErrorKind, Write};

    let image = encode_single_payload(b"same-length readback fixture").unwrap();
    let mut sink = Cursor::new(Vec::new());
    let last = image.len() - 1;
    let error = write_and_verify_fixture(&mut sink, &image, |sink| {
        sink.flush()?;
        assert_eq!(sink.get_ref(), &image);
        sink.get_mut()[last] ^= 1;
        Ok(())
    })
    .unwrap_err();

    assert_eq!(sink.get_ref().len(), image.len());
    assert_eq!(error.kind(), ErrorKind::InvalidData);
    assert_eq!(error.to_string(), "fixture readback differs");
}

#[test]
fn contiguous_two_block_offline_read() {
    let mut payload = [b'A'; BLOCK + 1];
    payload[BLOCK - 1] = b'B';
    payload[BLOCK] = b'C';
    let bytes = build_image(Layout::SingleFile(&payload, None));
    let pin = hex("64adfc4e4ee0ba690044df44eae1078ccc0ffa956e574ab1288790baf20cee4f");
    let mut scratch = [0; 11 * BLOCK];
    let image = mrml_storage::OfflineGigaFsImage::<16, 16>::open::<32, 16>(
        &bytes, pin, &mut scratch,
    ).unwrap();

    let mut whole = [0; BLOCK + 1];
    assert_eq!(image.read_file(FILE_ID, 0, &mut whole).unwrap(), whole.len());
    assert_eq!(whole, payload);

    let mut boundary = [0; 3];
    assert_eq!(image.read_file(FILE_ID, (BLOCK - 2) as u64, &mut boundary).unwrap(), 3);
    assert_eq!(&boundary, b"ABC");
}
