//! Read-only diagnostic access via a caller-owned byte source.

use crate::{
    DIRECTORY_ENTRY_BYTES, DIRECTORY_IMAGE_HEADER_BYTES, DIRECTORY_METADATA_BYTES,
    DirectoryImage, DirectoryImageError, DirectoryMetadata, GigaFsImageReadError,
    MetadataError, MetadataPointer,
    SUPERBLOCK_BYTES, Superblock, VOLUME_HEADER_BYTES, VolumeHeader,
};

/// Bounded random access. A successful call reports the bytes initialized in
/// the supplied buffer. A short transfer is distinct from a source error.
pub trait GigaFsReadAt {
    type Error;

    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, Self::Error>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GigaFsReadAtError<E> {
    Image(GigaFsImageReadError),
    Source(E),
    ShortRead { expected: usize, actual: usize },
    InvalidReadCount,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GigaFsRootEntriesError<E> {
    Read(GigaFsReadAtError<E>),
    UnsupportedExtent,
    EntryLimit,
    Directory(DirectoryImageError),
    EntryCountMismatch,
}

/// Borrows the supplied diagnostic source. The owner supplies and maintains
/// the exact extent and a stable observation of the bytes.
pub struct GigaFsImageReader<'a, R: GigaFsReadAt> {
    source: &'a mut R,
    header: VolumeHeader,
    extent: u64,
}

impl<'a, R: GigaFsReadAt> GigaFsImageReader<'a, R> {
    pub fn new(source: &'a mut R, extent: u64) -> Result<Self, GigaFsReadAtError<R::Error>> {
        let mut encoded = [0; VOLUME_HEADER_BYTES];
        if extent < VOLUME_HEADER_BYTES as u64 {
            return Err(GigaFsReadAtError::Image(GigaFsImageReadError::InvalidExtent));
        }
        read_exact_at(source, 0, &mut encoded)?;
        let header = VolumeHeader::decode(&encoded)
            .map_err(|error| GigaFsReadAtError::Image(GigaFsImageReadError::Metadata(error)))?;
        if header.block_count().checked_mul(u64::from(header.block_size())) != Some(extent) {
            return Err(GigaFsReadAtError::Image(GigaFsImageReadError::InvalidExtent));
        }
        Ok(Self { source, header, extent })
    }

    pub const fn header(&self) -> VolumeHeader {
        self.header
    }

    /// Read one block with caller-owned scratch. Output must be exactly one
    /// block and scratch must hold at least one block. A refusal keeps output
    /// unchanged. A failed source transfer may modify scratch.
    pub fn read_block_exact(
        &mut self,
        block: u64,
        scratch: &mut [u8],
        output: &mut [u8],
    ) -> Result<(), GigaFsReadAtError<R::Error>> {
        let block_size = self.header.block_size() as usize;
        if output.len() != block_size || scratch.len() < block_size {
            return Err(GigaFsReadAtError::Image(GigaFsImageReadError::WrongBufferLength));
        }
        if block >= self.header.block_count() {
            return Err(GigaFsReadAtError::Image(GigaFsImageReadError::BlockOutOfRange));
        }
        self.read_range_exact(block * u64::from(self.header.block_size()), scratch, output)
    }

    /// Read a byte range of at most one logical block in length, even across
    /// a block boundary. The output length defines the range length. Scratch
    /// must hold that many bytes. A range outside the verified extent is
    /// refused before calling the source. Empty ranges at or within the
    /// extent succeed without a source call.
    ///
    /// The output stays untouched on refusal. A failed source transfer may
    /// modify scratch. This makes at most one source call.
    pub fn read_range_exact(
        &mut self,
        offset: u64,
        scratch: &mut [u8],
        output: &mut [u8],
    ) -> Result<(), GigaFsReadAtError<R::Error>> {
        let length = output.len();
        if length > self.header.block_size() as usize || scratch.len() < length {
            return Err(GigaFsReadAtError::Image(GigaFsImageReadError::WrongBufferLength));
        }
        if offset.checked_add(length as u64).is_none_or(|end| end > self.extent) {
            return Err(GigaFsReadAtError::Image(GigaFsImageReadError::InvalidExtent));
        }
        if length == 0 {
            return Ok(());
        }
        let scratch = &mut scratch[..length];
        read_exact_at(self.source, offset, scratch)?;
        output.copy_from_slice(scratch);
        Ok(())
    }

    /// Read and decode exactly one canonical record prefix from the selected
    /// slot. This leaves generation selection to the caller.
    pub fn inspect_superblock(
        &mut self,
        secondary: bool,
    ) -> Result<Superblock, GigaFsReadAtError<R::Error>> {
        self.read_superblock_prefix(secondary, &mut [0; SUPERBLOCK_BYTES])
    }

    fn read_superblock_prefix(
        &mut self,
        secondary: bool,
        encoded: &mut [u8],
    ) -> Result<Superblock, GigaFsReadAtError<R::Error>> {
        let block = if secondary {
            self.header.secondary_superblock()
        } else {
            self.header.primary_superblock()
        };
        read_exact_at(self.source, block * u64::from(self.header.block_size()), encoded)?;
        Superblock::decode(encoded, self.header)
            .map_err(|error| GigaFsReadAtError::Image(GigaFsImageReadError::Metadata(error)))
    }

    /// Inspect the root directory record referenced by one explicitly chosen
    /// superblock slot. At most two source calls follow the open header read.
    /// The scratch prefix is reused for both records. The returned metadata
    /// is diagnostic only: directory entries and allocation are not visited.
    pub fn inspect_root_directory(
        &mut self,
        secondary: bool,
        scratch: &mut [u8],
    ) -> Result<DirectoryMetadata, GigaFsReadAtError<R::Error>> {
        self.inspect_root_record(secondary, scratch).map(|(_, directory)| directory)
    }

    fn inspect_root_record(
        &mut self,
        secondary: bool,
        scratch: &mut [u8],
    ) -> Result<(Superblock, DirectoryMetadata), GigaFsReadAtError<R::Error>> {
        const NEEDED: usize = if SUPERBLOCK_BYTES > DIRECTORY_METADATA_BYTES {
            SUPERBLOCK_BYTES
        } else {
            DIRECTORY_METADATA_BYTES
        };
        if scratch.len() < NEEDED {
            return Err(GigaFsReadAtError::Image(GigaFsImageReadError::WrongBufferLength));
        }
        let block_size = u64::from(self.header.block_size());
        let root = self.read_superblock_prefix(secondary, &mut scratch[..SUPERBLOCK_BYTES])?;
        let encoded = &mut scratch[..DIRECTORY_METADATA_BYTES];
        read_exact_at(self.source, root.root_metadata().block() * block_size, encoded)?;
        let directory = DirectoryMetadata::decode(encoded, self.header)
            .map_err(|error| GigaFsReadAtError::Image(GigaFsImageReadError::Metadata(error)))?;
        if directory.object() != root.root() || directory.parent().is_some() {
            return Err(GigaFsReadAtError::Image(GigaFsImageReadError::Metadata(
                MetadataError::InvalidDirectory,
            )));
        }
        Ok((root, directory))
    }

    /// Inspect the immediate entries of one explicitly selected root.
    /// Supports a single entries block, at most N records, and a caller-owned
    /// block-sized scratch slice. Uses at most three reads after opening.
    /// No child records or allocation blocks are read.
    pub fn inspect_root_entries<const N: usize>(
        &mut self,
        secondary: bool,
        scratch: &mut [u8],
    ) -> Result<DirectoryImage<N>, GigaFsRootEntriesError<R::Error>> {
        let size = self.header.block_size() as usize;
        let scratch = scratch.get_mut(..size).ok_or(GigaFsRootEntriesError::Read(
            GigaFsReadAtError::Image(GigaFsImageReadError::WrongBufferLength),
        ))?;
        let (root, directory) = self.inspect_root_record(secondary, scratch)
            .map_err(GigaFsRootEntriesError::Read)?;
        let pointer = directory.entries();
        let block = pointer.block();
        let in_extent = |metadata: MetadataPointer| {
            block >= metadata.block() && block - metadata.block() < u64::from(metadata.blocks())
        };
        if pointer.blocks() != 1 || block == 0
            || block == self.header.primary_superblock() || block == self.header.secondary_superblock()
            || in_extent(root.root_metadata()) || in_extent(root.allocation_metadata())
        {
            return Err(GigaFsRootEntriesError::UnsupportedExtent);
        }
        let count = directory.entry_count() as usize;
        if count > N || count > (size - DIRECTORY_IMAGE_HEADER_BYTES) / DIRECTORY_ENTRY_BYTES {
            return Err(GigaFsRootEntriesError::EntryLimit);
        }
        read_exact_at(self.source, block * u64::from(self.header.block_size()), scratch)
            .map_err(GigaFsRootEntriesError::Read)?;
        let image = DirectoryImage::decode(
            self.header, directory.object(), directory.generation(), pointer, scratch,
        ).map_err(GigaFsRootEntriesError::Directory)?;
        if image.state().len() != count {
            return Err(GigaFsRootEntriesError::EntryCountMismatch);
        }
        Ok(image)
    }

}

fn read_exact_at<R: GigaFsReadAt>(
    source: &mut R,
    offset: u64,
    output: &mut [u8],
) -> Result<(), GigaFsReadAtError<R::Error>> {
    let expected = output.len();
    let actual = source.read_at(offset, output).map_err(GigaFsReadAtError::Source)?;
    match actual.cmp(&expected) {
        core::cmp::Ordering::Equal => Ok(()),
        core::cmp::Ordering::Less => Err(GigaFsReadAtError::ShortRead { expected, actual }),
        core::cmp::Ordering::Greater => Err(GigaFsReadAtError::InvalidReadCount),
    }
}
