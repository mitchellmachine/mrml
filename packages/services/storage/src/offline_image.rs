//! File inspection over one independently digest-pinned offline image.

use mrml_crypto::Sha3_256;

use crate::recovery::{ExactMetadataReader, recover_reachable_from_exact_reader};
use crate::{
    ExtentRecord, FileReadError, GigaFsImageReadError, GigaFsImageView, MetadataPointer,
    RecoveredReachableState, RecoveryError, StorageObjectId, SUPERBLOCK_BYTES, VolumeHeader,
};

pub const MAX_OFFLINE_IMAGE_BYTES: usize = 1024 * 1024;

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
    Read(FileReadError<OfflineBackingError>),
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
