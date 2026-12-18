//! File inspection over one independently digest-pinned offline image.

use mrml_crypto::Sha3_256;

use crate::provider_owned_generation::{
    MAX_PROVIDER_OWNED_BYTES, ProviderGenerationRead, ProviderGenerationReadError,
    ProviderOwnedGeneration,
};
use crate::recovery::{ExactMetadataReader, recover_reachable_from_exact_reader};
use crate::{
    ExtentRecord, FileReadError, FileState, GigaFsImageReadError, GigaFsImageView, MetadataPointer,
    ReachableFileSelection, RecoveredReachableState, RecoveryError, StorageObjectId,
    MAX_APPLICATION_FILE_READ, SUPERBLOCK_BYTES, VolumeHeader,
};

pub const MAX_OFFLINE_IMAGE_BYTES: usize = MAX_PROVIDER_OWNED_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OfflineImageError {
    ImageTooLarge,
    WrongDigest,
    Image(GigaFsImageReadError),
    Recovery(RecoveryError<OfflineBackingError>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OfflineBackingError {
    InvalidRange,
    DigestMismatch,
}

#[derive(Debug, Eq, PartialEq)]
pub enum OfflineFileReadError {
    FileNotFound,
    TooLarge,
    Read(FileReadError<OfflineBackingError>),
}

/// A bounded hosted image whose bytes belong to this provider. This is an
/// offline data source, not an admitted block session or mounted-file grant.
/// There is no mutable byte access while a read guard exists.
pub struct OwnedOfflineImage<const N: usize> {
    owner: ProviderOwnedGeneration<N>,
}

/// One noncopyable borrow of the provider's original bytes and generation.
/// Replacing the image requires an exclusive borrow of the provider, so safe
/// Rust cannot replace it during recovery, verification, or a file read.
pub struct OwnedOfflineRead<'a, const N: usize> {
    read: ProviderGenerationRead<'a, N>,
}

#[derive(Debug, Eq, PartialEq)]
pub enum OwnedOfflineReadError {
    WrongProvider,
    WrongGeneration,
    InvalidBlock,
    MissingFile,
    Image(OfflineImageError),
}

impl<const N: usize> OwnedOfflineImage<N> {
    pub fn new(bytes: [u8; N]) -> Result<Self, [u8; N]> {
        ProviderOwnedGeneration::new(bytes).map(|owner| Self { owner })
    }

    /// The caller retains the original replacement on generation exhaustion.
    /// This cannot run while a guard or recovered view borrows this provider.
    pub fn replace(&mut self, bytes: [u8; N]) -> Result<(), [u8; N]> {
        self.owner.replace(bytes)
    }

    pub fn read_guard(&self) -> OwnedOfflineRead<'_, N> {
        OwnedOfflineRead { read: self.owner.read() }
    }
}

impl<const N: usize> OwnedOfflineRead<'_, N> {
    pub const fn generation(&self) -> u64 {
        self.read.generation()
    }

    /// Exact block data from this provider's original immutable image.
    /// This is a hosted data borrow, not a block-session or file grant.
    pub fn read_block(
        &self,
        block: u64,
        block_bytes: usize,
        output: &mut [u8],
    ) -> Result<(), OwnedOfflineReadError> {
        self.read.read_block(block, block_bytes, output).map_err(|error| match error {
            ProviderGenerationReadError::InvalidBlock => OwnedOfflineReadError::InvalidBlock,
        })
    }

    /// Identity and generation only narrow an owned read; they never grant
    /// authority. The digest must come from an independent trusted source.
    pub fn open_recovered<'a, const E: usize, const O: usize,
        const A: usize, const D: usize>(
        &'a self,
        expected_provider: &OwnedOfflineImage<N>,
        expected_generation: u64,
        expected_digest: [u8; 32],
        scratch: &mut [u8],
    ) -> Result<OfflineGigaFsImage<'a, E, O>, OwnedOfflineReadError> {
        if !self.read.same_owner(&expected_provider.owner) {
            return Err(OwnedOfflineReadError::WrongProvider);
        }
        if self.generation() != expected_generation {
            return Err(OwnedOfflineReadError::WrongGeneration);
        }
        OfflineGigaFsImage::open::<A, D>(
            self.read.bytes(), expected_digest, scratch,
        ).map_err(OwnedOfflineReadError::Image)
    }

    /// Visits one recovered file while its graph and bytes remain borrowed
    /// from this owned image. The independent digest checks offline content;
    /// it does not authenticate a mounted session or issue READ authority.
    pub fn with_recovered_file<'a, const E: usize, const O: usize,
        const A: usize, const D: usize, R>(
        &'a self,
        expected_provider: &OwnedOfflineImage<N>,
        expected_generation: u64,
        expected_digest: [u8; 32],
        object: StorageObjectId,
        scratch: &mut [u8],
        visitor: impl for<'view> FnOnce(OfflineSelectedFile<'view, 'a, E, O>) -> R,
    ) -> Result<R, OwnedOfflineReadError> {
        let image = self.open_recovered::<E, O, A, D>(
            expected_provider, expected_generation, expected_digest, scratch,
        )?;
        let selected = image.recovered.select_file(object)
            .ok_or(OwnedOfflineReadError::MissingFile)?;
        Ok(visitor(OfflineSelectedFile { image: &image, selected }))
    }
}

/// A selected file and its original recovered backing under one owned image
/// guard. This is offline data custody, not a mounted READ or launch grant.
pub struct OfflineSelectedFile<'view, 'image, const E: usize, const O: usize> {
    image: &'view OfflineGigaFsImage<'image, E, O>,
    selected: ReachableFileSelection<'view, E>,
}

impl<'view, const E: usize, const O: usize> OfflineSelectedFile<'view, '_, E, O> {
    pub const fn file_state(&self) -> &'view FileState<E> {
        self.selected.file_state()
    }

    pub const fn root_generation(&self) -> u64 {
        self.selected.root_generation()
    }

    /// A failed read publishes no partial bytes. The file state and backing
    /// are both borrowed from the same immutable recovered image.
    pub fn copy_bounded(&self, offset: u64, output: &mut [u8]) -> Result<usize, OfflineFileReadError> {
        output.fill(0);
        if output.len() > MAX_APPLICATION_FILE_READ {
            return Err(OfflineFileReadError::TooLarge);
        }
        let result = self.selected.file_state().read_verified_ranges(
            offset,
            output,
            |record, extent_offset, destination| {
                self.image.backing.read_extent(record, extent_offset, destination)
            },
        );
        if result.is_err() {
            output.fill(0);
        }
        result.map_err(OfflineFileReadError::Read)
    }
}

/// A recovered view tied to the immutable bytes selected by an offline caller.
/// The expected SHA3-256 digest must come from the caller's independent trusted
/// source. This view conveys only offline inspection of the supplied bytes.
pub struct OfflineGigaFsImage<'a, const E: usize, const O: usize> {
    backing: ImageBytes<'a>,
    recovered: RecoveredReachableState<E, O>,
}

impl<'a, const E: usize, const O: usize> OfflineGigaFsImage<'a, E, O> {
    pub fn open<const A: usize, const D: usize>(
        bytes: &'a [u8],
        expected_digest: [u8; 32],
        scratch: &mut [u8],
    ) -> Result<Self, OfflineImageError> {
        if bytes.len() > MAX_OFFLINE_IMAGE_BYTES {
            return Err(OfflineImageError::ImageTooLarge);
        }
        if digest(bytes) != expected_digest {
            return Err(OfflineImageError::WrongDigest);
        }

        let header = GigaFsImageView::new(bytes).map_err(OfflineImageError::Image)?.header();
        let backing = ImageBytes { bytes, header };
        let slot = |block| {
            backing.blocks(block, 1)
                .map_err(|_| OfflineImageError::Image(GigaFsImageReadError::BlockOutOfRange))
        };
        let recovered = recover_reachable_from_exact_reader::<_, A, D, E, O>(
            header,
            &slot(header.primary_superblock())?[..SUPERBLOCK_BYTES],
            &slot(header.secondary_superblock())?[..SUPERBLOCK_BYTES],
            backing,
            scratch,
        )
        .map_err(OfflineImageError::Recovery)?;
        Ok(Self { backing, recovered })
    }

    /// Reads exactly the requested bytes from a file in the selected graph.
    /// The local object ID is scoped to this image. Logical holes read as zero.
    pub fn read_file(
        &self,
        local: u64,
        offset: u64,
        output: &mut [u8],
    ) -> Result<usize, OfflineFileReadError> {
        let file = StorageObjectId::new(self.backing.header.volume(), local)
            .ok()
            .and_then(|id| self.recovered.file(id))
            .ok_or(OfflineFileReadError::FileNotFound)?;
        file.read_verified_ranges(offset, output, |record, offset, destination| {
            self.backing.read_extent(record, offset, destination)
        })
        .map_err(OfflineFileReadError::Read)
    }
}

#[derive(Clone, Copy)]
struct ImageBytes<'a> {
    bytes: &'a [u8],
    header: VolumeHeader,
}

impl<'a> ImageBytes<'a> {
    fn blocks(&self, block: u64, count: u32) -> Result<&'a [u8], OfflineBackingError> {
        let size = u64::from(self.header.block_size());
        let start = block.checked_mul(size).and_then(|n| usize::try_from(n).ok())
            .ok_or(OfflineBackingError::InvalidRange)?;
        let length = usize::try_from(u64::from(count) * size)
            .map_err(|_| OfflineBackingError::InvalidRange)?;
        self.bytes.get(start..start.checked_add(length).ok_or(OfflineBackingError::InvalidRange)?)
            .ok_or(OfflineBackingError::InvalidRange)
    }

    fn read_extent(
        &self,
        record: ExtentRecord,
        offset: u64,
        output: &mut [u8],
    ) -> Result<(), OfflineBackingError> {
        let block = record.physical_block().ok_or(OfflineBackingError::InvalidRange)?;
        let bytes = self.blocks(block, record.block_count())?;
        if digest(bytes) != record.content_digest() {
            return Err(OfflineBackingError::DigestMismatch);
        }
        let start = usize::try_from(offset).map_err(|_| OfflineBackingError::InvalidRange)?;
        let end = start.checked_add(output.len()).ok_or(OfflineBackingError::InvalidRange)?;
        output.copy_from_slice(bytes.get(start..end).ok_or(OfflineBackingError::InvalidRange)?);
        Ok(())
    }
}

impl ExactMetadataReader for ImageBytes<'_> {
    type Error = OfflineBackingError;

    fn read_exact_metadata(
        &mut self,
        pointer: MetadataPointer,
        output: &mut [u8],
    ) -> Result<(), Self::Error> {
        let bytes = self.blocks(pointer.block(), pointer.blocks())?;
        if bytes.len() != output.len() {
            return Err(OfflineBackingError::InvalidRange);
        }
        output.copy_from_slice(bytes);
        Ok(())
    }
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    let mut sha3 = Sha3_256::new();
    sha3.update(bytes);
    sha3.finalize()
}

#[cfg(test)]
mod owned_block_tests {
    use super::*;

    #[test]
    fn owned_block_borrow_reads_one_generation_and_clears_refusal() {
        let mut image = OwnedOfflineImage::new([0x53; 8192]).unwrap();
        let first_generation;
        {
            let guard = image.read_guard();
            first_generation = guard.generation();
            let mut output = [0; 4096];
            guard.read_block(1, 4096, &mut output).unwrap();
            assert_eq!(output, [0x53; 4096]);
            output.fill(0xa5);
            assert_eq!(
                guard.read_block(2, 4096, &mut output),
                Err(OwnedOfflineReadError::InvalidBlock)
            );
            assert_eq!(output, [0; 4096]);
        }
        image.replace([0x62; 8192]).unwrap();
        let guard = image.read_guard();
        assert_ne!(guard.generation(), first_generation);
        let mut output = [0; 4096];
        guard.read_block(1, 4096, &mut output).unwrap();
        assert_eq!(output, [0x62; 4096]);
    }
}

#[cfg(test)]
mod boot_sized_fixture {
    extern crate std;

    use super::*;
    use crate::{
        AllocationImage, AllocationKind, AllocationRecord, DirectoryEntry, DirectoryImage,
        DirectoryMetadata, ExtentImage, FileMetadata, ObjectIdAllocatorImage, StorageName,
        StorageObjectKind, Superblock, VolumeId,
    };

    const BLOCK: usize = 4096;
    const KERNEL_LEN: usize = 2_336_389;
    const RELEASE_LEN: usize = 98_816;
    const KERNEL_BLOCKS: usize = KERNEL_LEN.div_ceil(BLOCK);
    const RELEASE_BLOCKS: usize = RELEASE_LEN.div_ceil(BLOCK);
    const IMAGE_CAP: usize = (11 + KERNEL_BLOCKS + RELEASE_BLOCKS) * BLOCK;

    fn block(bytes: &mut [u8], index: usize) -> &mut [u8] {
        &mut bytes[index * BLOCK..(index + 1) * BLOCK]
    }

    fn build() -> std::boxed::Box<[u8]> {
        let mut image = std::vec![0; IMAGE_CAP];
        let volume = VolumeId::new([7; 16]).unwrap();
        let header = VolumeHeader::new(volume, BLOCK as u32, (IMAGE_CAP / BLOCK) as u64, 1, 2).unwrap();
        let pointer = |n| MetadataPointer::new(n, 1).unwrap();
        let root = StorageObjectId::new(volume, 1).unwrap();
        let mut records = std::vec![
            AllocationRecord::new(root, 2, 3, 1, AllocationKind::ObjectMetadata).unwrap(),
            AllocationRecord::new(root, 2, 4, 1, AllocationKind::DirectoryEntries).unwrap(),
            AllocationRecord::new(root, 5, 7, 1, AllocationKind::AllocationMetadata).unwrap(),
            AllocationRecord::new(root, 5, 8, 1, AllocationKind::ObjectIdAllocatorMetadata).unwrap(),
        ];
        header.encode(block(&mut image, 0)[..crate::VOLUME_HEADER_BYTES].as_mut().try_into().unwrap());
        let sb = Superblock::new(header, 5, 4, root, pointer(3), pointer(7)).unwrap();
        for slot in [1, 2] {
            sb.encode(block(&mut image, slot)[..SUPERBLOCK_BYTES].as_mut().try_into().unwrap());
        }
        DirectoryMetadata::new(header, root, 2, None, 2, pointer(4)).unwrap()
            .encode(block(&mut image, 3)[..crate::DIRECTORY_METADATA_BYTES].as_mut().try_into().unwrap());

        let mut entries = std::vec::Vec::new();
        for (id, name, metadata, extents, start, count, length, fill) in [
            (7, "KERNEL.mrp", 5, 6, 11, KERNEL_BLOCKS, KERNEL_LEN, b'A'),
            (8, "SYSTEM.mrs", 9, 10, 11 + KERNEL_BLOCKS, RELEASE_BLOCKS, RELEASE_LEN, b'B'),
        ] {
            let file = StorageObjectId::new(volume, id).unwrap();
            entries.push(DirectoryEntry::new(
                StorageName::new(name).unwrap(), file, StorageObjectKind::File, 3,
            ).unwrap());
            let data = &mut image[start * BLOCK..(start + count) * BLOCK];
            data[..length].fill(fill);
            let logical_digest = digest(&data[..length]);
            let extent = ExtentRecord::data(file, 3, 0, count as u32, start as u64, digest(data)).unwrap();
            FileMetadata::new(header, file, 3, length as u64, 1, pointer(extents), logical_digest)
                .unwrap()
                .encode(block(&mut image, metadata as usize)[..crate::FILE_METADATA_BYTES]
                    .as_mut().try_into().unwrap());
            ExtentImage::<1>::build(header, file, 3, length as u64, pointer(extents), &[extent])
                .unwrap().encode(block(&mut image, extents as usize)).unwrap();
            for (first, blocks, kind) in [
                (metadata, 1, AllocationKind::ObjectMetadata),
                (extents, 1, AllocationKind::FileExtents),
                (start as u64, count as u32, AllocationKind::FileData),
            ] {
                records.push(AllocationRecord::new(file, 3, first, blocks, kind).unwrap());
            }
        }

        records.sort_unstable_by_key(|record| record.block());
        DirectoryImage::<2>::build(header, root, 2, pointer(4), &entries)
            .unwrap().encode(block(&mut image, 4)).unwrap();
        AllocationImage::<10>::build(header, 5, pointer(7), &records)
            .unwrap().encode(block(&mut image, 7)).unwrap();
        ObjectIdAllocatorImage::build(header, 5, Some(9), pointer(8))
            .unwrap().encode(block(&mut image, 8)).unwrap();
        image.into_boxed_slice()
    }

    fn hex(value: &str) -> [u8; 32] {
        core::array::from_fn(|i| u8::from_str_radix(&value[2 * i..2 * i + 2], 16).unwrap())
    }

    fn recover(
        image: &[u8],
        expected: [u8; 32],
    ) -> Result<(ImageBytes<'_>, RecoveredReachableState<2, 4>), OfflineImageError> {
        if image.len() > IMAGE_CAP {
            return Err(OfflineImageError::ImageTooLarge);
        }
        if digest(image) != expected {
            return Err(OfflineImageError::WrongDigest);
        }
        let header = GigaFsImageView::new(image).map_err(OfflineImageError::Image)?.header();
        let backing = ImageBytes { bytes: image, header };
        let superblock = |slot| {
            backing.blocks(slot, 1).map(|bytes| &bytes[..SUPERBLOCK_BYTES])
                .map_err(|_| OfflineImageError::Image(GigaFsImageReadError::BlockOutOfRange))
        };
        let recovered = recover_reachable_from_exact_reader::<_, 16, 2, 2, 4>(
            header,
            superblock(header.primary_superblock())?,
            superblock(header.secondary_superblock())?,
            backing,
            &mut [0; BLOCK],
        ).map_err(OfflineImageError::Recovery)?;
        Ok((backing, recovered))
    }

    #[test]
    fn boot_sized_named_files_recover_from_one_immutable_image() {
        let image = build();
        assert_eq!(image.len(), IMAGE_CAP);
        assert!(matches!(recover(&image, [0; 32]), Err(OfflineImageError::WrongDigest)));
        let image_digest = "f209f5daab96f14674dba7288cb8f219bed81b232634fa5687263a39d21ecf4c";
        let (backing, recovered) = recover(&image, hex(image_digest)).unwrap();
        let header = backing.header;
        std::println!("image bytes={} SHA3-256 {image_digest}", image.len());

        let root = recovered.selected().superblock();
        let root_bytes = backing.blocks(root.root_metadata().block(), 1).unwrap();
        let metadata = DirectoryMetadata::decode(&root_bytes[..crate::DIRECTORY_METADATA_BYTES], header).unwrap();
        let directory = DirectoryImage::<2>::decode(
            header, metadata.object(), metadata.generation(), metadata.entries(),
            backing.blocks(metadata.entries().block(), 1).unwrap(),
        ).unwrap();
        assert_eq!(directory.state().len(), 2);
        for (name, length, hash) in [
            ("KERNEL.mrp", KERNEL_LEN, "adc77209d182d80cdf280e37676fc7031b234628759bde0ec93b8cf420af0347"),
            ("SYSTEM.mrs", RELEASE_LEN, "958b17dbc126117ffa180dd04d1934cbb717b07a2e0f745038209aabfe105909"),
        ] {
            let name = StorageName::new(name).unwrap();
            let mut rows = (0..directory.state().len()).filter_map(|i| directory.state().entry(i))
                .filter(|row| row.name() == name);
            let row = rows.next().unwrap();
            assert!(rows.next().is_none());
            assert_eq!(row.kind(), StorageObjectKind::File);
            let file = recovered.select_file(row.object()).unwrap().file_state();
            assert_eq!(file.length(), length as u64);
            let mut output = std::vec![0; length];
            for (index, chunk) in output.chunks_mut(crate::MAX_APPLICATION_FILE_READ).enumerate() {
                let offset = (index * crate::MAX_APPLICATION_FILE_READ) as u64;
                assert_eq!(file.read_verified_ranges(offset, chunk, |extent, start, destination| {
                    backing.read_extent(extent, start, destination)
                }).unwrap(), chunk.len());
            }
            assert_eq!(digest(&output), hex(hash));
            std::println!("{length} bytes SHA3-256 {hash}");
        }
    }
}
