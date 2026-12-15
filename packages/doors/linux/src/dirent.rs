//! Relative byte layout of one x86-64 Linux directory record.

use core::ops::Range;

/// Pure layout for one x86-64 `linux_dirent64` record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Dirent64Layout {
    name_len: u16,
    record_len: u16,
}

impl Dirent64Layout {
    /// Byte offset of the 64-bit inode number.
    pub const INODE_OFFSET: usize = 0;
    /// Byte offset of the 64-bit directory-stream position.
    pub const STREAM_POSITION_OFFSET: usize = 8;
    /// Byte offset of the 16-bit record length.
    pub const RECORD_LENGTH_OFFSET: usize = 16;
    /// Byte offset of the one-byte entry type.
    pub const FILE_TYPE_OFFSET: usize = 18;
    /// Byte offset of the first name byte.
    pub const NAME_OFFSET: usize = 19;
    /// Alignment of the next record relative to this record's start.
    pub const ALIGNMENT: usize = 8;

    const MAX_RECORD_LEN: usize = u16::MAX as usize / Self::ALIGNMENT * Self::ALIGNMENT;
    const MAX_NAME_LEN: usize = Self::MAX_RECORD_LEN - Self::NAME_OFFSET - 1;

    /// Describes an already validated name by its byte length, excluding the NUL.
    /// The bound is the width of `d_reclen`. Name validation belongs to the caller.
    pub const fn for_name_len(name_len: usize) -> Option<Self> {
        if name_len == 0 || name_len > Self::MAX_NAME_LEN {
            return None;
        }

        let unpadded = Self::NAME_OFFSET + name_len + 1;
        Some(Self {
            name_len: name_len as u16,
            record_len: unpadded.next_multiple_of(Self::ALIGNMENT) as u16,
        })
    }

    /// Byte range of the name, excluding the trailing NUL.
    pub const fn name_range(&self) -> Range<usize> {
        Self::NAME_OFFSET..self.terminator_offset()
    }

    /// Byte offset reserved for the trailing NUL.
    pub const fn terminator_offset(&self) -> usize {
        Self::NAME_OFFSET + self.name_len as usize
    }

    /// The total record length including the terminator and alignment padding.
    pub const fn record_len(&self) -> u16 {
        self.record_len
    }
}

/// A record that cannot be written to the caller's destination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Dirent64WriteError {
    /// The supplied name length cannot be represented in this layout.
    NameLength,
    /// The complete padded record does not fit in the destination.
    DestinationTooShort,
}

/// Writes one little-endian x86-64 `linux_dirent64` into caller-owned memory.
///
/// Supply an already validated name without its terminator and the caller's
/// inode, opaque stream position, and type. A successful write returns the
/// full record length, including the NUL and zeroed padding. It preserves
/// the unused destination suffix. An error leaves the destination unchanged.
pub fn write_record(
    destination: &mut [u8],
    inode: u64,
    stream_position: i64,
    file_type: u8,
    name: &[u8],
) -> Result<usize, Dirent64WriteError> {
    let layout = Dirent64Layout::for_name_len(name.len()).ok_or(Dirent64WriteError::NameLength)?;
    let record_len = usize::from(layout.record_len());
    let record = destination
        .get_mut(..record_len)
        .ok_or(Dirent64WriteError::DestinationTooShort)?;

    record[Dirent64Layout::INODE_OFFSET..Dirent64Layout::STREAM_POSITION_OFFSET]
        .copy_from_slice(&inode.to_le_bytes());
    record[Dirent64Layout::STREAM_POSITION_OFFSET..Dirent64Layout::RECORD_LENGTH_OFFSET]
        .copy_from_slice(&stream_position.to_le_bytes());
    record[Dirent64Layout::RECORD_LENGTH_OFFSET..Dirent64Layout::FILE_TYPE_OFFSET]
        .copy_from_slice(&layout.record_len().to_le_bytes());
    record[Dirent64Layout::FILE_TYPE_OFFSET] = file_type;
    record[layout.name_range()].copy_from_slice(name);
    record[layout.terminator_offset()..].fill(0);
    Ok(record_len)
}

/// Values supplied by the caller for a single admitted directory entry.
pub struct Dirent64Entry<Name> {
    pub inode: u64,
    pub stream_position: i64,
    pub file_type: u8,
    pub name: Name,
}
