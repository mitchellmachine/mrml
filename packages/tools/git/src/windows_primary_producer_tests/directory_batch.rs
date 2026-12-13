//! Standalone FILE_ID_BOTH_DIR_INFO buffer parser.
//! Accepts one successful batch. The last record ends that batch only.
//! A future caller must establish directory-scan completion separately.
#![forbid(unsafe_code)]

use core::num::NonZeroU64;

pub const BUFFER_BYTES: usize = 4096;
const HEADER_BYTES: usize = 104;
const SHORT_NAME_OFFSET: usize = 70;
const SHORT_NAME_BYTES: usize = 24;
const MAX_RECORDS: usize = BUFFER_BYTES / (HEADER_BYTES + 2);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParseError {
    BufferLength,
    RecordOffset,
    NameLength,
    EmbeddedNul,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Record<'a> {
    pub file_id: Option<NonZeroU64>,
    pub attributes: u32,
    long_name_le: &'a [u8],
    short_name_le: &'a [u8],
}

impl Record<'_> {
    pub fn long_name(&self) -> impl Iterator<Item = u16> + '_ {
        name_units(self.long_name_le)
    }

}

fn name_units(bytes: &[u8]) -> impl Iterator<Item = u16> + '_ {
    bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
}

#[derive(Debug)]
pub struct Batch<'a> {
    records: [Record<'a>; MAX_RECORDS],
    count: usize,
}

impl<'a> Batch<'a> {
    pub fn records(&self) -> &[Record<'a>] {
        &self.records[..self.count]
    }
}

/// Validates the entire batch before returning any records.
/// Bytes after the terminal record may be unused buffer capacity.
pub fn parse_batch(buffer: &[u8]) -> Result<Batch<'_>, ParseError> {
    if !(HEADER_BYTES..=BUFFER_BYTES).contains(&buffer.len()) {
        return Err(ParseError::BufferLength);
    }
    let mut batch = Batch { records: [Record::default(); MAX_RECORDS], count: 0 };
    let mut remaining = buffer;

    loop {
        let header = remaining.get(..HEADER_BYTES).ok_or(ParseError::RecordOffset)?;
        let next = u32::from_le_bytes(header[..4].try_into().unwrap()) as usize;
        let attributes = u32::from_le_bytes(header[56..60].try_into().unwrap());
        let long_bytes = u32::from_le_bytes(header[60..64].try_into().unwrap()) as usize;
        let short_bytes = usize::from(header[68]);
        let file_id = NonZeroU64::new(u64::from_le_bytes(header[96..104].try_into().unwrap()));

        if long_bytes == 0 || long_bytes % 2 != 0
            || short_bytes > SHORT_NAME_BYTES || short_bytes % 2 != 0
        {
            return Err(ParseError::NameLength);
        }
        let record_end = if next == 0 { remaining.len() } else {
            if next % 8 != 0 || next < HEADER_BYTES || next > remaining.len() - HEADER_BYTES {
                return Err(ParseError::RecordOffset);
            }
            next
        };
        let long_name_le = remaining[HEADER_BYTES..record_end]
            .get(..long_bytes)
            .ok_or(ParseError::NameLength)?;
        let short_name_le = &header[SHORT_NAME_OFFSET..SHORT_NAME_OFFSET + short_bytes];
        if name_units(long_name_le).chain(name_units(short_name_le)).any(|unit| unit == 0) {
            return Err(ParseError::EmbeddedNul);
        }

        let slot = batch.records.get_mut(batch.count).ok_or(ParseError::RecordOffset)?;
        *slot = Record { file_id, attributes, long_name_le, short_name_le };
        batch.count += 1;
        if next == 0 {
            return Ok(batch);
        }
        remaining = &remaining[next..];
    }
}
