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


    /// Stages the complete padded data extent at an index in this selected file.
    ///
    /// The selected view supplies both the extent record and its immutable
    /// backing. The caller supplies exact-size private scratch, bounded by
    /// `MAX_FILE_READ_BYTES`. Padding is included in the verified slice.
    pub fn stage_data_extent<'scratch>(
        &self,
        index: usize,
        scratch: &'scratch mut [u8],
    ) -> Result<&'scratch [u8], OfflineBackingError> {
        let record = self.file_state().extents().record(index)
            .ok_or(OfflineBackingError::InvalidRange)?;
        let physical = record.physical_block().ok_or(OfflineBackingError::InvalidRange)?;
        let bytes = self.image.backing.blocks(physical, record.block_count())?;
        if bytes.len() != scratch.len() || bytes.len() > crate::MAX_FILE_READ_BYTES {
            return Err(OfflineBackingError::InvalidRange);
        }
        scratch.copy_from_slice(bytes);
        if digest(scratch) != record.content_digest() {
            scratch.fill(0);
            return Err(OfflineBackingError::DigestMismatch);
        }
        Ok(scratch)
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
        Self::open_snapshot::<A, D>(bytes, expected_digest, scratch)
    }

    fn open_snapshot<const A: usize, const D: usize>(
        bytes: &'a [u8],
        expected_digest: [u8; 32],
        scratch: &mut [u8],
    ) -> Result<Self, OfflineImageError> {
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

    /// Returns the exact root file bindings for KERNEL.mrp and SYSTEM.mrs,
    /// in that order, from this image's recovered generation.
    pub fn select_boot_files(&self) -> Option<[ReachableFileSelection<'_, E>; 2]> {
        self.recovered.select_boot_files()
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
            if u64::from(record.block_count()) * u64::from(self.backing.header.block_size())
                > crate::MAX_FILE_READ_BYTES as u64
            {
                return Err(OfflineBackingError::InvalidRange);
            }
            self.backing.read_extent(record, offset, destination)
        })
        .map_err(OfflineFileReadError::Read)
    }
}

pub const BOOT_VOLUME_SNAPSHOT_BYTES: usize = 2_494_464;

impl<'a> OfflineGigaFsImage<'a, 4, 4> {
    /// Open the separate fixed-size host boot-pair inventory snapshot.
    /// The caller owns the bytes and supplies an independently recorded pin.
    /// Successful recovery conveys byte integrity only.
    pub fn open_boot_volume_snapshot(
        bytes: &'a [u8],
        expected_digest: [u8; 32],
        scratch: &mut [u8],
    ) -> Result<Self, OfflineImageError> {
        if bytes.len() != BOOT_VOLUME_SNAPSHOT_BYTES {
            return Err(OfflineImageError::Image(GigaFsImageReadError::InvalidExtent));
        }
        Self::open_snapshot::<16, 2>(bytes, expected_digest, scratch)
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
    mod development_binding {
        include!("gigafs_development_binding_fixture.rs");
    }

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
    const SYNTHETIC_IMAGE_LEN: usize = (11 + KERNEL_BLOCKS + RELEASE_BLOCKS) * BLOCK;
    const PAIRED_KERNEL_LEN: usize = 2_346_054;
    const IMAGE_CAP: usize = (11 + PAIRED_KERNEL_LEN.div_ceil(BLOCK) + RELEASE_BLOCKS) * BLOCK;

    fn block(bytes: &mut [u8], index: usize) -> &mut [u8] {
        &mut bytes[index * BLOCK..(index + 1) * BLOCK]
    }

    fn build(files: [(&str, &[u8]); 2]) -> std::boxed::Box<[u8]> {
        build_with_extent_blocks(files, IMAGE_CAP / BLOCK)
    }

    #[test]
    #[ignore = "writes only the two explicit synthetic boot-pair CLI fixtures"]
    fn write_boot_pair_inventory_fixtures() {
        use std::io::Write as _;

        let output = std::path::Path::new("target/gigafs-boot-pair-fixtures");
        for (file, second) in [("pair.img", "SYSTEM.mrs"), ("missing-release.img", "INERT.txt")] {
            let image = build([
                ("KERNEL.mrp", b"kernel fixture\n"),
                (second, b"release fixture\n"),
            ]);
            assert_eq!(image.len(), 13 * BLOCK);
            let mut target = std::fs::OpenOptions::new().write(true).create_new(true)
                .open(output.join(file)).unwrap();
            target.write_all(&image).unwrap();
        }
    }

    #[test]
    #[ignore = "creates one disposable regular case-lookalike image"]
    fn write_case_lookalike_boot_pair_inventory_fixture() {
        let root = std::env::current_dir().unwrap().canonicalize().unwrap();
        let work = root.join("target/gigafs-boot-pair-case-lookalike");
        assert_eq!(work.canonicalize().unwrap(), work);
        assert!(std::fs::read_dir(&work).unwrap().next().is_none());

        let kernel = b"kernel fixture\n";
        let release = b"release fixture\n";
        let image = build([("KERNEL.mrp", kernel), ("SYSTEM.MRS", release)]);
        assert_eq!(image.len(), 13 * BLOCK);
        let pin = digest(&image);
        let (backing, recovered) = recover(&image, pin).unwrap();
        assert_eq!(recovered.file_count(), 2);
        assert!(recovered.select_boot_files().is_none());
        for (name, expected) in [
            ("KERNEL.mrp", kernel.as_slice()),
            ("SYSTEM.MRS", release.as_slice()),
        ] {
            assert_eq!(read_named(backing, &recovered, name, expected.len()).unwrap(), expected);
        }

        let output = work.join("case-lookalike.img");
        create_fixture_file(&output, &image).unwrap();
        assert_eq!(read_fixture_file(&output, image.len()).as_slice(), image.as_ref());

        std::print!("image_sha3_256=");
        for byte in pin {
            std::print!("{byte:02x}");
        }
        std::println!();
    }

    fn build_with_extent_blocks(files: [(&str, &[u8]); 2], extent_blocks: usize) -> std::boxed::Box<[u8]> {
        let first_blocks = files[0].1.len().div_ceil(BLOCK);
        let second_blocks = files[1].1.len().div_ceil(BLOCK);
        build_with_geometry(&files, 11 + first_blocks + second_blocks, extent_blocks)
    }

    fn build_with_geometry(
        files: &[(&str, &[u8])],
        total_blocks: usize,
        extent_blocks: usize,
    ) -> std::boxed::Box<[u8]> {
        assert!((1..=2).contains(&files.len()));
        assert!(files.iter().all(|(_, payload)| !payload.is_empty()));
        let first_blocks = files[0].1.len().div_ceil(BLOCK);
        let populated_blocks = files.iter().map(|(_, payload)| payload.len().div_ceil(BLOCK)).sum::<usize>();
        assert!(11 + populated_blocks <= total_blocks && total_blocks <= IMAGE_CAP / BLOCK);
        let image_len = total_blocks * BLOCK;
        let mut image = std::vec![0; image_len];
        let volume = VolumeId::new([7; 16]).unwrap();
        let header = VolumeHeader::new(volume, BLOCK as u32, (image_len / BLOCK) as u64, 1, 2).unwrap();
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
        DirectoryMetadata::new(header, root, 2, None, files.len() as u32, pointer(4)).unwrap()
            .encode(block(&mut image, 3)[..crate::DIRECTORY_METADATA_BYTES].as_mut().try_into().unwrap());

        let mut entries = std::vec::Vec::new();
        for ((name, payload), (id, metadata, extents, start)) in files.iter().copied().zip([
            (7, 5, 6, 11),
            (8, 9, 10, 11 + first_blocks),
        ]) {
            let length = payload.len();
            let count = length.div_ceil(BLOCK);
            let file = StorageObjectId::new(volume, id).unwrap();
            entries.push(DirectoryEntry::new(
                StorageName::new(name).unwrap(), file, StorageObjectKind::File, 3,
            ).unwrap());
            let data = &mut image[start * BLOCK..(start + count) * BLOCK];
            data[..length].copy_from_slice(payload);
            let logical_digest = digest(&data[..length]);
            let mut data_extents = std::vec::Vec::new();
            for (index, bytes) in data.chunks(extent_blocks * BLOCK).enumerate() {
                let logical = index * extent_blocks;
                let physical = (start + logical) as u64;
                let blocks = (bytes.len() / BLOCK) as u32;
                data_extents.push(ExtentRecord::data(
                    file, 3, logical as u64, blocks, physical, digest(bytes),
                ).unwrap());
                records.push(AllocationRecord::new(file, 3, physical, blocks, AllocationKind::FileData).unwrap());
            }
            FileMetadata::new(header, file, 3, length as u64, data_extents.len() as u32, pointer(extents), logical_digest)
                .unwrap()
                .encode(block(&mut image, metadata as usize)[..crate::FILE_METADATA_BYTES]
                    .as_mut().try_into().unwrap());
            ExtentImage::<4>::build(header, file, 3, length as u64, pointer(extents), &data_extents)
                .unwrap().encode(block(&mut image, extents as usize)).unwrap();
            for (first, blocks, kind) in [
                (metadata, 1, AllocationKind::ObjectMetadata),
                (extents, 1, AllocationKind::FileExtents),
            ] {
                records.push(AllocationRecord::new(file, 3, first, blocks, kind).unwrap());
            }
        }

        records.sort_unstable_by_key(|record| record.block());
        DirectoryImage::<2>::build(header, root, 2, pointer(4), &entries)
            .unwrap().encode(block(&mut image, 4)).unwrap();
        AllocationImage::<12>::build(header, 5, pointer(7), &records)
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
    ) -> Result<(ImageBytes<'_>, RecoveredReachableState<4, 4>), OfflineImageError> {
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
        let recovered = recover_reachable_from_exact_reader::<_, 16, 2, 4, 4>(
            header,
            superblock(header.primary_superblock())?,
            superblock(header.secondary_superblock())?,
            backing,
            &mut [0; BLOCK],
        ).map_err(OfflineImageError::Recovery)?;
        Ok((backing, recovered))
    }

    #[test]
    fn full_size_inert_boot_pair_round_trips_without_local_inputs() {
        let kernel = [0x4b; BLOCK + 1];
        let release = b"inert release fixture";
        let bytes = build_with_geometry(
            &[("KERNEL.mrp", &kernel), ("SYSTEM.mrs", release)],
            609,
            1,
        );
        assert_eq!(bytes.len(), BOOT_VOLUME_SNAPSHOT_BYTES);
        let image = OfflineGigaFsImage::open_boot_volume_snapshot(
            &bytes, digest(&bytes), &mut [0; BLOCK],
        ).unwrap();
        let [kernel_file, release_file] = image.select_boot_files().unwrap();
        assert!(kernel_file.same_recovered_root(&release_file));
        for (file, object, expected) in [
            (kernel_file, 7, kernel.as_slice()),
            (release_file, 8, release.as_slice()),
        ] {
            assert_eq!(file.object().local(), object);
            assert_eq!(file.file_state().length(), expected.len() as u64);
            let mut readback = std::vec![0; expected.len()];
            assert_eq!(image.read_file(object, 0, &mut readback).unwrap(), expected.len());
            assert_eq!(readback, expected);
            assert_eq!(
                image.read_file(object, expected.len() as u64, &mut []).unwrap(),
                0,
            );
            assert_eq!(
                image.read_file(object, expected.len() as u64, &mut [0]),
                Err(OfflineFileReadError::Read(FileReadError::OutOfRange)),
            );
        }
    }


    #[test]
    fn boot_sized_named_files_recover_from_one_immutable_image() {
        let image = build([
            ("KERNEL.mrp", &std::vec![b'A'; KERNEL_LEN]),
            ("SYSTEM.mrs", &std::vec![b'B'; RELEASE_LEN]),
        ]);
        assert_eq!(image.len(), SYNTHETIC_IMAGE_LEN);
        assert!(matches!(recover(&image, [0; 32]), Err(OfflineImageError::WrongDigest)));
        let image_digest = "f209f5daab96f14674dba7288cb8f219bed81b232634fa5687263a39d21ecf4c";
        let (backing, recovered) = recover(&image, hex(image_digest)).unwrap();
        std::println!("image bytes={} SHA3-256 {image_digest}", image.len());

        for (name, length, hash) in [
            ("KERNEL.mrp", KERNEL_LEN, "adc77209d182d80cdf280e37676fc7031b234628759bde0ec93b8cf420af0347"),
            ("SYSTEM.mrs", RELEASE_LEN, "958b17dbc126117ffa180dd04d1934cbb717b07a2e0f745038209aabfe105909"),
        ] {
            let output = read_named(backing, &recovered, name, length).unwrap();
            assert_eq!(digest(&output), hex(hash));
            std::println!("{length} bytes SHA3-256 {hash}");
        }
    }
    fn read_named(
        backing: ImageBytes<'_>,
        recovered: &RecoveredReachableState<4, 4>,
        name: &str,
        length: usize,
    ) -> Option<std::vec::Vec<u8>> {
        read_named_with(backing, recovered, name, length, None)
    }

    fn read_named_with(
        backing: ImageBytes<'_>,
        recovered: &RecoveredReachableState<4, 4>,
        name: &str,
        length: usize,
        stage_cap: Option<usize>,
    ) -> Option<std::vec::Vec<u8>> {
        let root = recovered.selected().superblock();
        let root_bytes = backing.blocks(root.root_metadata().block(), 1).ok()?;
        let metadata = DirectoryMetadata::decode(&root_bytes[..crate::DIRECTORY_METADATA_BYTES], backing.header).ok()?;
        let directory = DirectoryImage::<2>::decode(
            backing.header, metadata.object(), metadata.generation(), metadata.entries(),
            backing.blocks(metadata.entries().block(), 1).ok()?,
        ).ok()?;

        let name = StorageName::new(name).ok()?;
        let mut rows = (0..directory.state().len()).filter_map(|i| directory.state().entry(i))
            .filter(|row| row.name() == name);
        let row = rows.next()?;
        if rows.next().is_some() || row.kind() != StorageObjectKind::File { return None; }
        let file = recovered.select_file(row.object())?.file_state();
        if file.length() != length as u64 { return None; }
        let mut output = std::vec![0; length];
        let mut staging = std::vec![0; stage_cap.unwrap_or(0)];
        let chunk_size = crate::MAX_APPLICATION_FILE_READ - usize::from(stage_cap.is_some());
        for (index, chunk) in output.chunks_mut(chunk_size).enumerate() {
            let offset = (index * chunk_size) as u64;
            assert_eq!(file.read_verified_ranges(offset, chunk, |extent, start, destination| {
                if stage_cap.is_some() {
                    let bytes = backing.blocks(
                        extent.physical_block().ok_or(OfflineBackingError::InvalidRange)?,
                        extent.block_count(),
                    )?;
                    let staged = staging.get_mut(..bytes.len()).ok_or(OfflineBackingError::InvalidRange)?;
                    staged.copy_from_slice(bytes);
                    if digest(staged) != extent.content_digest() {
                        return Err(OfflineBackingError::DigestMismatch);
                    }
                    let first = usize::try_from(start).map_err(|_| OfflineBackingError::InvalidRange)?;
                    let end = first.checked_add(destination.len()).ok_or(OfflineBackingError::InvalidRange)?;
                    destination.copy_from_slice(staged.get(first..end).ok_or(OfflineBackingError::InvalidRange)?);
                    return Ok(());
                }
                backing.read_extent(extent, start, destination)
            }).ok()?, chunk.len());
        }
        Some(output)
    }

    #[test]
    #[ignore = "explicit disposable image replay using kernel.mrp and kernel.mrp.expected"]
    fn signed_kernel_package_survives_named_gigafs_extraction() {
        use std::io::{Read, Write};
        use std::path::Path;

        const CONTROL: &[u8] = b"Inert fixture control; no release data.\n";
        const MAX_RECORD_BYTES: u64 = 96;
        const MAX_PACKAGE_LEN: usize = SYNTHETIC_IMAGE_LEN - (11 + CONTROL.len().div_ceil(BLOCK)) * BLOCK;

        let root = std::env::current_dir().unwrap().canonicalize().unwrap();
        let input = root.join("target/gigafs-disposable-kernel-v1/kernel.mrp");
        let record_path = input.with_extension("mrp.expected");
        let open_regular = |path: &Path| {
            assert_eq!(path.canonicalize().unwrap(), path);
            assert!(std::fs::symlink_metadata(path).unwrap().is_file());
            let file = std::fs::File::open(path).unwrap();
            assert!(file.metadata().unwrap().is_file());
            file
        };

        // One LF-terminated ASCII line: decimal byte length, space, lowercase SHA3-256.
        let mut record = std::string::String::new();
        open_regular(&record_path).take(MAX_RECORD_BYTES + 1).read_to_string(&mut record).unwrap();
        assert!(record.len() as u64 <= MAX_RECORD_BYTES);
        let (length, hash) = record.strip_suffix('\n').and_then(|line| line.split_once(' '))
            .expect("expected LENGTH SHA3-256 followed by LF");
        assert!(!length.is_empty() && length.bytes().all(|byte| byte.is_ascii_digit()));
        let length = length.parse::<usize>().unwrap();
        assert!((1..=MAX_PACKAGE_LEN).contains(&length));
        assert!(hash.len() == 64 && hash.bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
        let package_hash = hex(hash);

        let mut source = std::vec::Vec::new();
        open_regular(&input).take((length + 1) as u64).read_to_end(&mut source).unwrap();
        assert_eq!(source.len(), length);
        assert_eq!(digest(&source), package_hash);

        let directory = root.join("target/gigafs-signed-kernel-replay");
        assert_eq!(directory.canonicalize().unwrap(), directory);
        let write_new = |path: &Path, bytes: &[u8]| {
            let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(path).unwrap();
            file.write_all(bytes).unwrap();
            file.sync_all().unwrap();
        };
        let image = build([("KERNEL.mrp", &source), ("INERT.txt", CONTROL)]);
        let expected = digest(&image);
        let image_path = directory.join("fixture.img");
        write_new(&image_path, &image);
        drop(image);

        let image_file = std::fs::File::open(image_path).unwrap();
        assert!(image_file.metadata().unwrap().is_file());
        let mut snapshot = std::vec::Vec::new();
        image_file.take((IMAGE_CAP + 1) as u64).read_to_end(&mut snapshot).unwrap();
        let (backing, recovered) = recover(&snapshot, expected).unwrap();
        assert_eq!(read_named(backing, &recovered, "INERT.txt", CONTROL.len()).unwrap(), CONTROL);
        let package = read_named(backing, &recovered, "KERNEL.mrp", length).unwrap();
        assert_eq!(digest(&package), package_hash);
        assert_eq!(package, source);
        write_new(&directory.join("extracted-kernel.mrp"), &package);
        std::println!("image bytes={} SHA3-256 {expected:02x?}", snapshot.len());
        std::println!("recovered KERNEL.mrp bytes={} SHA3-256 {hash}", package.len());
    }

    #[test]
    #[ignore = "explicit disposable signed kernel and release replay"]
    fn recover_signed_boot_pair() {
        use std::io::{Read, Write};

        let root = std::env::current_dir().unwrap().canonicalize().unwrap();
        let work = root.join("target/gigafs-single-run-image");
        assert_eq!(work.canonicalize().unwrap(), work);
        let read = |path: &std::path::Path, limit: usize| {
            assert_eq!(path.canonicalize().unwrap(), path);
            assert!(std::fs::symlink_metadata(path).unwrap().is_file());
            let file = std::fs::File::open(path).unwrap();
            assert!(file.metadata().unwrap().is_file());
            let mut bytes = std::vec::Vec::new();
            file.take((limit + 1) as u64).read_to_end(&mut bytes).unwrap();
            assert!(bytes.len() <= limit);
            bytes
        };
        let write = |name: &str, bytes: &[u8]| {
            let mut file = std::fs::OpenOptions::new().write(true).create_new(true)
                .open(work.join(name)).unwrap();
            file.write_all(bytes).unwrap();
            file.sync_all().unwrap();
        };
        let kernel = read(&root.join("target/gigafs-disposable-kernel-v1/kernel.mrp"), PAIRED_KERNEL_LEN);
        let release = read(&root.join("target/gigafs-single-run-v1/SYSTEM.mrs"), RELEASE_LEN);
        assert_eq!(kernel.len(), PAIRED_KERNEL_LEN);
        assert_eq!(release.len(), RELEASE_LEN);
        let image = build([("KERNEL.mrp", &kernel), ("SYSTEM.mrs", &release)]);
        let pin = digest(&image);
        write("fixture.img", &image);
        drop(image);
        let image = read(&work.join("fixture.img"), IMAGE_CAP);
        let (backing, recovered) = recover(&image, pin).unwrap();
        for (name, output, expected) in [
            ("KERNEL.mrp", "extracted-kernel.mrp", kernel),
            ("SYSTEM.mrs", "extracted-system.mrs", release),
        ] {
            let bytes = read_named(backing, &recovered, name, expected.len()).unwrap();
            assert_eq!(bytes, expected);
            write(output, &bytes);
        }
    }


    fn read_boot_pair(image: &[u8], pin: [u8; 32]) -> Option<[std::vec::Vec<u8>; 2]> {
        let (backing, recovered) = recover(image, pin).ok()?;
        Some([
            read_named(backing, &recovered, "KERNEL.mrp", PAIRED_KERNEL_LEN)?,
            read_named(backing, &recovered, "SYSTEM.mrs", RELEASE_LEN)?,
        ])
    }

    #[test]
    #[ignore = "explicit replay of the retained public boot-source image"]
    fn boot_source_requires_pinned_image_and_both_exact_names() {
        use std::io::Read;
        let image_file = std::fs::File::open("target/gigafs-single-run-image/fixture.img").unwrap();
        assert!(image_file.metadata().unwrap().is_file());
        let mut image = std::vec::Vec::new();
        image_file.take((IMAGE_CAP + 1) as u64).read_to_end(&mut image).unwrap();
        let pin = hex("80cc216686f42b2e8c3891081f20b165af9121b982deb64976b889b85ec85db8");
        let [kernel, release] = read_boot_pair(&image, pin).unwrap();
        assert_eq!(kernel, std::fs::read("target/gigafs-single-run-image/extracted-kernel.mrp").unwrap());
        assert_eq!(release, std::fs::read("target/gigafs-single-run-image/extracted-system.mrs").unwrap());

        let (_, recovered) = recover(&image, pin).unwrap();
        let [kernel_file, release_file] = recovered.select_boot_files().unwrap();
        assert_eq!(kernel_file.object().local(), 7);
        assert_eq!(release_file.object().local(), 8);
        assert!(kernel_file.same_recovered_root(&release_file));
        assert_eq!(kernel_file.file_state().length(), kernel.len() as u64);
        assert_eq!(release_file.file_state().length(), release.len() as u64);

        let missing = build([("KERNEL.mrp", &kernel), ("INERT.txt", &release)]);
        let (_, incomplete) = recover(&missing, digest(&missing)).unwrap();
        assert!(incomplete.select_boot_files().is_none());
        assert!(read_boot_pair(&missing, digest(&missing)).is_none());
        assert!(read_boot_pair(&missing, pin).is_none());
    }


    fn read_fixture_file(path: &std::path::Path, limit: usize) -> std::vec::Vec<u8> {
        use std::io::Read as _;

        assert_eq!(path.canonicalize().unwrap(), path);
        assert!(std::fs::symlink_metadata(path).unwrap().is_file());
        let file = std::fs::File::open(path).unwrap();
        assert!(file.metadata().unwrap().is_file());
        let mut bytes = std::vec::Vec::new();
        file.take((limit + 1) as u64).read_to_end(&mut bytes).unwrap();
        assert!(bytes.len() <= limit);
        bytes
    }

    fn create_fixture_file(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
        use std::io::Write as _;

        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(path)?;
        file.write_all(bytes)?;
        file.sync_all()
    }

    fn read_boot_pair_fixture_inputs(root: &std::path::Path) -> [std::vec::Vec<u8>; 2] {
        let kernel = read_fixture_file(
            &root.join("target/gigafs-disposable-kernel-v1/kernel.mrp"), PAIRED_KERNEL_LEN,
        );
        let release = read_fixture_file(
            &root.join("target/gigafs-single-run-v1/SYSTEM.mrs"), RELEASE_LEN,
        );
        assert_eq!(kernel.len(), PAIRED_KERNEL_LEN);
        assert_eq!(release.len(), RELEASE_LEN);
        [kernel, release]
    }

    fn encode_bounded_boot_pair(kernel: &[u8], release: &[u8]) -> std::boxed::Box<[u8]> {
        build_with_extent_blocks(
            [("KERNEL.mrp", kernel), ("SYSTEM.mrs", release)], crate::MAX_FILE_READ_BYTES / BLOCK,
        )
    }

    #[test]
    #[ignore = "requires the exact retained public kernel fixture"]
    fn full_size_boot_volume_recovers_kernel_without_system() {
        let root = std::env::current_dir().unwrap().canonicalize().unwrap();
        let kernel = read_fixture_file(
            &root.join("target/gigafs-disposable-kernel-v1/kernel.mrp"), PAIRED_KERNEL_LEN,
        );
        assert_eq!(kernel.len(), PAIRED_KERNEL_LEN);
        assert_eq!(digest(&kernel), hex("df31639fc996ed9782bb6d751bb3dad3dafb2e463a977fb1d39494478767445e"));

        let bytes = build_with_geometry(&[("KERNEL.mrp", &kernel)], 609, crate::MAX_FILE_READ_BYTES / BLOCK);
        assert_eq!(bytes.len(), 2_494_464);
        let header = GigaFsImageView::new(&bytes).unwrap().header();
        assert_eq!((header.block_size(), header.block_count()), (4096, 609));
        let image = OfflineGigaFsImage::open_boot_volume_snapshot(&bytes, digest(&bytes), &mut [0; BLOCK]).unwrap();
        assert_eq!(image.recovered.selected().superblock().generation(), 5);
        assert_eq!(image.recovered.file_count(), 1);
        assert!(image.select_boot_files().is_none());
        let recovered_kernel = read_named_with(
            image.backing, &image.recovered, "KERNEL.mrp", kernel.len(), Some(crate::MAX_FILE_READ_BYTES),
        ).unwrap();
        assert_eq!(recovered_kernel, kernel);
        let root_pointer = image.recovered.selected().superblock().root_metadata();
        let root_metadata = image.backing.blocks(root_pointer.block(), 1).unwrap();
        let metadata = DirectoryMetadata::decode(&root_metadata[..crate::DIRECTORY_METADATA_BYTES], header).unwrap();
        let directory = DirectoryImage::<2>::decode(
            header, metadata.object(), metadata.generation(), metadata.entries(),
            image.backing.blocks(metadata.entries().block(), 1).unwrap(),
        ).unwrap();
        assert_eq!(directory.state().len(), 1);
        let row = directory.state().entry(0).unwrap();
        assert_eq!(row.name(), StorageName::new("KERNEL.mrp").unwrap());
        assert_eq!(row.object().local(), 7);
    }

    fn encode_pinned_boot_pair_fixture(
        kernel: &[u8],
        release: &[u8],
        pins: [[u8; 32]; 2],
    ) -> std::io::Result<std::boxed::Box<[u8]>> {
        use std::io::{Error, ErrorKind};

        if kernel.len() != PAIRED_KERNEL_LEN || release.len() != RELEASE_LEN {
            return Err(Error::new(ErrorKind::InvalidData, "boot fixture payload length mismatch"));
        }
        if digest(kernel) != pins[0] || digest(release) != pins[1] {
            return Err(Error::new(ErrorKind::InvalidData, "boot fixture payload digest mismatch"));
        }

        let image = encode_bounded_boot_pair(kernel, release);
        assert_eq!(image.len(), 2_494_464);
        let header = GigaFsImageView::new(&image).unwrap().header();
        assert_eq!(header.block_size(), 4096);
        assert_eq!(header.block_count(), 609);
        assert_eq!((header.primary_superblock(), header.secondary_superblock()), (1, 2));
        assert_eq!(digest(&image), hex("f7b1885c0685183886bf78fcd0b5237eeea30bcfe225d6c54e424077535f175c"));

        Ok(image)
    }

    #[test]
    fn pinned_boot_pair_encoder_refuses_wrong_length_without_a_sink() {
        let kernel = std::vec![0; PAIRED_KERNEL_LEN];
        let release = std::vec![0; RELEASE_LEN];
        for (kernel, release) in [
            (&kernel[..PAIRED_KERNEL_LEN - 1], release.as_slice()),
            (kernel.as_slice(), &release[..RELEASE_LEN - 1]),
        ] {
            let error = encode_pinned_boot_pair_fixture(kernel, release, [[0; 32]; 2]).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
            assert_eq!(std::format!("{error}"), "boot fixture payload length mismatch");
        }
    }

    fn create_pinned_boot_pair_fixture(
        output: &std::path::Path,
        kernel: &[u8],
        release: &[u8],
        pins: [[u8; 32]; 2],
    ) -> std::io::Result<std::boxed::Box<[u8]>> {
        let image = encode_pinned_boot_pair_fixture(kernel, release, pins)?;
        create_fixture_file(output, &image)?;
        Ok(image)
    }

    #[test]
    #[ignore = "reads only the retained rehearsal inputs and reference image"]
    fn pinned_boot_pair_encoder_matches_retained_image_and_refuses_wrong_pins() {
        let root = std::env::current_dir().unwrap().canonicalize().unwrap();
        let [kernel, release] = read_boot_pair_fixture_inputs(&root);
        let pins = [
            hex("df31639fc996ed9782bb6d751bb3dad3dafb2e463a977fb1d39494478767445e"),
            hex("dae8b462176c55486c85c522fed60a6d0e4c7d94f5e2555d804c0e578d6accb4"),
        ];
        let retained = read_fixture_file(
            &root.join("target/gigafs-bounded-extents/creation-only.img"), IMAGE_CAP,
        );
        let image = encode_pinned_boot_pair_fixture(&kernel, &release, pins).unwrap();
        assert_eq!(image.as_ref(), retained.as_slice());

        for index in 0..pins.len() {
            let mut incorrect = pins;
            incorrect[index][0] ^= 1;
            let error = encode_pinned_boot_pair_fixture(&kernel, &release, incorrect).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        }
    }

    #[test]
    #[ignore = "explicit create-new replay using the exact retained public fixture inputs"]
    fn create_retained_boot_pair_image_without_extraction() {
        let root = std::env::current_dir().unwrap().canonicalize().unwrap();
        let work = root.join("target/gigafs-bounded-extents");
        assert_eq!(work.canonicalize().unwrap(), work);
        let [kernel, release] = read_boot_pair_fixture_inputs(&root);
        let pins = [
            hex("df31639fc996ed9782bb6d751bb3dad3dafb2e463a977fb1d39494478767445e"),
            hex("dae8b462176c55486c85c522fed60a6d0e4c7d94f5e2555d804c0e578d6accb4"),
        ];
        let output = work.join("creation-only.img");
        let image = create_pinned_boot_pair_fixture(&output, &kernel, &release, pins).unwrap();
        assert_eq!(
            create_fixture_file(&output, b"replacement must be refused").unwrap_err().kind(),
            std::io::ErrorKind::AlreadyExists,
        );
        assert_eq!(read_fixture_file(&output, IMAGE_CAP).as_slice(), image.as_ref());
    }

    #[test]
    #[ignore = "requires an empty worktree writer-wrong-digest scratch directory"]
    fn boot_pair_fixture_writer_refuses_wrong_pin_before_creation() {
        let root = std::env::current_dir().unwrap().canonicalize().unwrap();
        let work = root.join("target/gigafs-bounded-extents/writer-wrong-digest");
        assert_eq!(work.canonicalize().unwrap(), work);
        assert!(std::fs::read_dir(&work).unwrap().next().is_none());
        let output = work.join("wrong-digest.img");
        let kernel = std::vec![b'A'; PAIRED_KERNEL_LEN];
        let release = std::vec![b'B'; RELEASE_LEN];
        let mut pins = [digest(&kernel), digest(&release)];
        pins[1][0] ^= 1;

        let error = create_pinned_boot_pair_fixture(&output, &kernel, &release, pins).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(std::format!("{error}"), "boot fixture payload digest mismatch");
        assert!(std::fs::read_dir(&work).unwrap().next().is_none());
    }

    #[test]
    #[ignore = "explicit disposable signed kernel and release replay"]
    fn recover_signed_boot_pair_in_bounded_extents() {
        let root = std::env::current_dir().unwrap().canonicalize().unwrap();
        let work = root.join("target/gigafs-bounded-extents");
        assert_eq!(work.canonicalize().unwrap(), work);
        let [kernel, release] = read_boot_pair_fixture_inputs(&root);
        let image = encode_bounded_boot_pair(&kernel, &release);
        let pin = digest(&image);
        create_fixture_file(&work.join("fixture.img"), &image).unwrap();
        drop(image);
        let image = read_fixture_file(&work.join("fixture.img"), IMAGE_CAP);
        let (backing, recovered) = recover(&image, pin).unwrap();
        for (name, output, expected) in [
            ("KERNEL.mrp", "extracted-kernel.mrp", kernel),
            ("SYSTEM.mrs", "extracted-system.mrs", release),
        ] {
            let bytes = read_named_with(backing, &recovered, name, expected.len(), Some(crate::MAX_FILE_READ_BYTES)).unwrap();
            assert_eq!(bytes, expected);
            create_fixture_file(&work.join(output), &bytes).unwrap();
        }
    }

    #[test]
    #[ignore = "read-only replay of the retained boot-sized image"]
    fn inventory_retained_boot_pair_from_one_owned_snapshot() {
        inventory_retained_boot_pair("f7b1885c0685183886bf78fcd0b5237eeea30bcfe225d6c54e424077535f175c");
    }

    // Developer invocation from the worktree root:
    // Set MRML_GIGAFS_DEV_IMAGE_SHA3_256 to an independently recorded pin,
    // then run the Storage test harness with --ignored --nocapture --exact
    // offline_image::boot_sized_fixture::inventory_retained_boot_pair_with_operator_pin
    #[test]
    #[ignore = "requires an independently supplied pin for the retained boot-sized fixture"]
    fn inventory_retained_boot_pair_with_operator_pin() {
        let pin = std::env::var("MRML_GIGAFS_DEV_IMAGE_SHA3_256")
            .expect("set MRML_GIGAFS_DEV_IMAGE_SHA3_256 to the independent image pin");
        assert!(
            pin.len() == 64 && pin.bytes().all(|byte| {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            }),
            "expected a lowercase SHA3-256 hex digest",
        );
        inventory_retained_boot_pair(&pin);
    }

    fn inventory_retained_boot_pair(pin: &str) {
        use std::io::Read;

        let path = std::path::Path::new("target/gigafs-bounded-extents/fixture.img");
        assert!(std::fs::symlink_metadata(path).unwrap().is_file());
        let mut input = std::fs::File::open(path).unwrap();
        assert!(input.metadata().unwrap().is_file());

        // The file only supplies bytes for acquisition. Recovery and both
        // reads use the same owned, independently digest-pinned slice.
        let mut snapshot = std::vec![0; IMAGE_CAP].into_boxed_slice();
        input.read_exact(&mut snapshot).unwrap();
        assert_eq!(input.read(&mut [0]).unwrap(), 0);
        drop(input);
        let snapshot = snapshot;

        assert!(matches!(recover(&snapshot, [0; 32]), Err(OfflineImageError::WrongDigest)));
        let (backing, recovered) = recover(&snapshot, hex(pin)).unwrap();
        let [kernel, release] = recovered.select_boot_files().unwrap();
        assert!(kernel.same_recovered_root(&release));
        assert_eq!(kernel.root_generation(), 5);

        let rows = [
            ("KERNEL.mrp", kernel, 7, PAIRED_KERNEL_LEN,
             "df31639fc996ed9782bb6d751bb3dad3dafb2e463a977fb1d39494478767445e"),
            ("SYSTEM.mrs", release, 8, RELEASE_LEN,
             "dae8b462176c55486c85c522fed60a6d0e4c7d94f5e2555d804c0e578d6accb4"),
        ];
        for (name, selected, object, length, expected) in rows {
            assert_eq!(selected.object().local(), object);
            let bytes = read_named_with(
                backing, &recovered, name, length, Some(crate::MAX_FILE_READ_BYTES),
            ).unwrap();
            assert_eq!(digest(&bytes), hex(expected));
        }

        std::println!(
            "image_bytes={} image_sha3_256={pin} root_generation={} verification=bytes_only",
            snapshot.len(), kernel.root_generation(),
        );
        for (name, _, object, length, hash) in rows {
            std::println!("name={name} object={object} bytes={length} sha3_256={hash}");
        }
    }

    // The positional source is used only to populate caller-owned storage.
    // Recovery and file reads never return to the source after pin verification.
    fn boot_pair_inventory_from_reader(
        source: &mut impl crate::GigaFsReadAt,
        snapshot: &mut [u8],
        pin: [u8; 32],
    ) -> Option<(u64, [(u64, usize, [u8; 32]); 2])> {
        if snapshot.len() != IMAGE_CAP {
            return None;
        }
        for (index, chunk) in snapshot.chunks_mut(BLOCK).enumerate() {
            if source.read_at((index * BLOCK) as u64, chunk).ok()? != chunk.len() {
                return None;
            }
        }

        let (backing, recovered) = recover(snapshot, pin).ok()?;
        let [kernel, release] = recovered.select_boot_files()?;
        let row = |name: &str, selected: crate::ReachableFileSelection<'_, 4>| {
            let length = usize::try_from(selected.file_state().length()).ok()?;
            if length > IMAGE_CAP {
                return None;
            }
            let bytes = read_named_with(
                backing, &recovered, name, length, Some(crate::MAX_FILE_READ_BYTES),
            )?;
            Some((selected.object().local(), length, digest(&bytes)))
        };
        Some((kernel.root_generation(), [row("KERNEL.mrp", kernel)?, row("SYSTEM.mrs", release)?]))
    }

    #[test]
    #[ignore = "requires the retained public boot-sized image"]
    fn retained_boot_pair_positional_inventory() {
        use std::io::{Read as _, Seek as _, SeekFrom};

        struct RegularImage(std::fs::File);
        impl crate::GigaFsReadAt for RegularImage {
            type Error = std::io::Error;

            fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, Self::Error> {
                self.0.seek(SeekFrom::Start(offset))?;
                self.0.read_exact(output)?;
                Ok(output.len())
            }
        }

        let path = std::path::Path::new("target/gigafs-bounded-extents/fixture.img");
        assert!(std::fs::symlink_metadata(path).unwrap().is_file());
        let file = std::fs::File::open(path).unwrap();
        let metadata = file.metadata().unwrap();
        assert!(metadata.is_file());
        assert_eq!(metadata.len(), IMAGE_CAP as u64);
        let mut snapshot = std::vec![0; IMAGE_CAP].into_boxed_slice();
        struct ShortRead;
        impl crate::GigaFsReadAt for ShortRead {
            type Error = ();

            fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, Self::Error> {
                assert_eq!(offset, 0);
                assert_eq!(output.len(), BLOCK);
                Ok(BLOCK - 1)
            }
        }
        assert!(boot_pair_inventory_from_reader(&mut ShortRead, &mut snapshot, [0; 32]).is_none());
        assert_eq!(
            boot_pair_inventory_from_reader(
                &mut RegularImage(file),
                &mut snapshot,
                hex("f7b1885c0685183886bf78fcd0b5237eeea30bcfe225d6c54e424077535f175c"),
            ),
            Some((5, [
                (7, 2_346_054, hex("df31639fc996ed9782bb6d751bb3dad3dafb2e463a977fb1d39494478767445e")),
                (8, 98_816, hex("dae8b462176c55486c85c522fed60a6d0e4c7d94f5e2555d804c0e578d6accb4")),
            ])),
        );
    }

    #[test]
    fn owned_selected_file_stages_one_extent_from_its_original_view() {
        let image = build([("KERNEL.mrp", b"retained kernel"), ("SYSTEM.mrs", b"control")]);
        let pin = digest(&image);
        let bytes: [u8; 13 * BLOCK] = image.as_ref().try_into().unwrap();
        let owner = OwnedOfflineImage::new(bytes).unwrap();
        let other = OwnedOfflineImage::new(bytes).unwrap();
        let guard = owner.read_guard();
        let mut metadata = [0; BLOCK];
        let file = StorageObjectId::new(VolumeId::new([7; 16]).unwrap(), 7).unwrap();
        assert_eq!(
            guard.with_recovered_file::<4, 4, 16, 2, _>(
                &other, guard.generation(), pin, file, &mut metadata, |_| (),
            ),
            Err(OwnedOfflineReadError::WrongProvider),
        );
        guard.with_recovered_file::<4, 4, 16, 2, _>(
            &owner, guard.generation(), pin, file, &mut metadata, |selected| {
                let mut staging = [0xcc; BLOCK];
                assert_eq!(selected.stage_data_extent(1, &mut staging), Err(OfflineBackingError::InvalidRange));
                assert_eq!(staging, [0xcc; BLOCK]);
                let mut short = [0xcc; BLOCK - 1];
                assert_eq!(selected.stage_data_extent(0, &mut short), Err(OfflineBackingError::InvalidRange));
                assert_eq!(short, [0xcc; BLOCK - 1]);
                let bytes = selected.stage_data_extent(0, &mut staging).unwrap();
                assert_eq!(&bytes[..15], b"retained kernel");
                assert!(bytes[15..].iter().all(|&byte| byte == 0));
            },
        ).unwrap();
    }

}
