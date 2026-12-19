//! Git pack index v2 parsing and construction with repository-wide hash width.

use mrml_runtime::Vector;

use crate::{ObjectFormat, ObjectId};

const MAGIC: [u8; 4] = [0xff, b't', b'O', b'c'];
const VERSION: u32 = 2;
pub const DEFAULT_MAX_PACK_INDEX_OBJECTS: u32 = 10_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PackIndexError {
    InputTooLarge,
    Truncated,
    UnsupportedVersion,
    InvalidFanout,
    InvalidObjectId,
    DuplicateObjectId,
    InvalidOffset,
    ChecksumMismatch,
    TrailingData,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PackIndexEntry {
    pub id: ObjectId,
    pub crc32: u32,
    pub offset: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackIndex {
    format: ObjectFormat,
    entries: Vector<PackIndexEntry>,
    pack_checksum: ObjectId,
}

impl PackIndex {
    pub const fn format(&self) -> ObjectFormat {
        self.format
    }

    pub fn entries(&self) -> &[PackIndexEntry] {
        &self.entries
    }

    pub const fn pack_checksum(&self) -> ObjectId {
        self.pack_checksum
    }

    pub fn find(&self, id: ObjectId) -> Option<&PackIndexEntry> {
        if id.format() != self.format {
            return None;
        }
        self.entries
            .binary_search_by(|entry| entry.id.as_bytes().cmp(id.as_bytes()))
            .ok()
            .map(|index| &self.entries[index])
    }
}

pub fn build_pack_index_v2(
    format: ObjectFormat,
    entries: &[PackIndexEntry],
    pack_checksum: ObjectId,
) -> Result<Vector<u8>, PackIndexError> {
    if pack_checksum.format() != format || pack_checksum.is_zero() {
        return Err(PackIndexError::InvalidObjectId);
    }
    let count = u32::try_from(entries.len()).map_err(|_| PackIndexError::InputTooLarge)?;
    let mut sorted =
        Vector::with_capacity(entries.len()).map_err(|_| PackIndexError::InputTooLarge)?;
    sorted
        .try_extend_from_slice(entries)
        .map_err(|_| PackIndexError::InputTooLarge)?;
    sort_entries(&mut sorted);
    validate_entries(format, &sorted)?;

    let large_count = sorted
        .iter()
        .filter(|entry| entry.offset >= 0x8000_0000)
        .count();
    if large_count > 0x7fff_ffff {
        return Err(PackIndexError::InvalidOffset);
    }
    let capacity = 8usize
        .checked_add(256 * 4)
        .and_then(|value| value.checked_add(entries.len().checked_mul(format.hash_len())?))
        .and_then(|value| value.checked_add(entries.len().checked_mul(8)?))
        .and_then(|value| value.checked_add(large_count.checked_mul(8)?))
        .and_then(|value| value.checked_add(format.hash_len().checked_mul(2)?))
        .ok_or(PackIndexError::InputTooLarge)?;
    let mut output = Vector::with_capacity(capacity).map_err(|_| PackIndexError::InputTooLarge)?;
    append(&mut output, &MAGIC)?;
    append(&mut output, &VERSION.to_be_bytes())?;
    let mut fanout = [0u32; 256];
    for entry in &sorted {
        let first = usize::from(entry.id.as_bytes()[0]);
        fanout[first] = fanout[first]
            .checked_add(1)
            .ok_or(PackIndexError::InputTooLarge)?;
    }
    let mut cumulative = 0u32;
    for value in fanout {
        cumulative = cumulative
            .checked_add(value)
            .ok_or(PackIndexError::InputTooLarge)?;
        append(&mut output, &cumulative.to_be_bytes())?;
    }
    if cumulative != count {
        return Err(PackIndexError::InvalidFanout);
    }
    for entry in &sorted {
        append(&mut output, entry.id.as_bytes())?;
    }
    for entry in &sorted {
        append(&mut output, &entry.crc32.to_be_bytes())?;
    }
    let mut next_large = 0u32;
    for entry in &sorted {
        if entry.offset < 0x8000_0000 {
            append(&mut output, &(entry.offset as u32).to_be_bytes())?;
        } else {
            append(&mut output, &(0x8000_0000 | next_large).to_be_bytes())?;
            next_large += 1;
        }
    }
    for entry in &sorted {
        if entry.offset >= 0x8000_0000 {
            append(&mut output, &entry.offset.to_be_bytes())?;
        }
    }
    append(&mut output, pack_checksum.as_bytes())?;
    let checksum = format.hash_bytes(&output);
    append(&mut output, checksum.as_bytes())?;
    Ok(output)
}

pub fn parse_pack_index_v2(
    format: ObjectFormat,
    input: &[u8],
    max_objects: u32,
) -> Result<PackIndex, PackIndexError> {
    if max_objects == 0 {
        return Err(PackIndexError::InputTooLarge);
    }
    let hash_len = format.hash_len();
    let minimum = 8 + 256 * 4 + hash_len * 2;
    if input.len() < minimum {
        return Err(PackIndexError::Truncated);
    }
    if input[..4] != MAGIC {
        return Err(PackIndexError::UnsupportedVersion);
    }
    if u32::from_be_bytes(input[4..8].try_into().unwrap()) != VERSION {
        return Err(PackIndexError::UnsupportedVersion);
    }
    let mut fanout = [0u32; 256];
    let mut previous = 0u32;
    for (index, value) in fanout.iter_mut().enumerate() {
        let start = 8 + index * 4;
        *value = u32::from_be_bytes(input[start..start + 4].try_into().unwrap());
        if *value < previous {
            return Err(PackIndexError::InvalidFanout);
        }
        previous = *value;
    }
    let count = fanout[255];
    if count > max_objects {
        return Err(PackIndexError::InputTooLarge);
    }
    let count = count as usize;
    let names_start: usize = 8 + 256 * 4;
    let names_end = names_start
        .checked_add(
            count
                .checked_mul(hash_len)
                .ok_or(PackIndexError::InputTooLarge)?,
        )
        .ok_or(PackIndexError::InputTooLarge)?;
    let crc_end = names_end
        .checked_add(count.checked_mul(4).ok_or(PackIndexError::InputTooLarge)?)
        .ok_or(PackIndexError::InputTooLarge)?;
    let offsets_end = crc_end
        .checked_add(count.checked_mul(4).ok_or(PackIndexError::InputTooLarge)?)
        .ok_or(PackIndexError::InputTooLarge)?;
    let fixed_tail = hash_len
        .checked_mul(2)
        .ok_or(PackIndexError::InputTooLarge)?;
    if offsets_end
        .checked_add(fixed_tail)
        .ok_or(PackIndexError::InputTooLarge)?
        > input.len()
    {
        return Err(PackIndexError::Truncated);
    }
    let mut large_count = 0usize;
    for index in 0..count {
        let start = crc_end + index * 4;
        let value = u32::from_be_bytes(input[start..start + 4].try_into().unwrap());
        if value & 0x8000_0000 != 0 {
            large_count = large_count.max((value & 0x7fff_ffff) as usize + 1);
        }
    }
    let large_end = offsets_end
        .checked_add(
            large_count
                .checked_mul(8)
                .ok_or(PackIndexError::InputTooLarge)?,
        )
        .ok_or(PackIndexError::InputTooLarge)?;
    let expected_end = large_end
        .checked_add(fixed_tail)
        .ok_or(PackIndexError::InputTooLarge)?;
    if expected_end > input.len() {
        return Err(PackIndexError::Truncated);
    }
    if expected_end != input.len() {
        return Err(PackIndexError::TrailingData);
    }
    let stored_index_checksum = &input[input.len() - hash_len..];
    let actual_index_checksum = format.hash_bytes(&input[..input.len() - hash_len]);
    if actual_index_checksum.as_bytes() != stored_index_checksum {
        return Err(PackIndexError::ChecksumMismatch);
    }
    let pack_checksum_start = input.len() - hash_len * 2;
    let pack_checksum = ObjectId::from_bytes(
        format,
        &input[pack_checksum_start..pack_checksum_start + hash_len],
    )
    .ok_or(PackIndexError::InvalidObjectId)?;
    if pack_checksum.is_zero() {
        return Err(PackIndexError::InvalidObjectId);
    }

    let mut entries = Vector::with_capacity(count).map_err(|_| PackIndexError::InputTooLarge)?;
    let mut used_large =
        Vector::with_capacity(large_count).map_err(|_| PackIndexError::InputTooLarge)?;
    for _ in 0..large_count {
        used_large.push(false);
    }
    for index in 0..count {
        let name_start = names_start + index * hash_len;
        let id = ObjectId::from_bytes(format, &input[name_start..name_start + hash_len])
            .ok_or(PackIndexError::InvalidObjectId)?;
        let crc_start = names_end + index * 4;
        let crc32 = u32::from_be_bytes(input[crc_start..crc_start + 4].try_into().unwrap());
        let offset_start = crc_end + index * 4;
        let offset32 =
            u32::from_be_bytes(input[offset_start..offset_start + 4].try_into().unwrap());
        let offset = if offset32 & 0x8000_0000 == 0 {
            u64::from(offset32)
        } else {
            let large_index = (offset32 & 0x7fff_ffff) as usize;
            if large_index >= large_count {
                return Err(PackIndexError::InvalidOffset);
            }
            if used_large[large_index] {
                return Err(PackIndexError::InvalidOffset);
            }
            used_large[large_index] = true;
            let start = offsets_end + large_index * 8;
            let large = u64::from_be_bytes(input[start..start + 8].try_into().unwrap());
            if large < 0x8000_0000 {
                return Err(PackIndexError::InvalidOffset);
            }
            large
        };
        entries.push(PackIndexEntry { id, crc32, offset });
    }
    validate_entries(format, &entries)?;
    if used_large.iter().any(|used| !used) {
        return Err(PackIndexError::InvalidOffset);
    }
    for (byte, window) in fanout.iter().copied().enumerate() {
        let expected = entries
            .iter()
            .take_while(|entry| usize::from(entry.id.as_bytes()[0]) <= byte)
            .count() as u32;
        if window != expected {
            return Err(PackIndexError::InvalidFanout);
        }
    }
    Ok(PackIndex {
        format,
        entries,
        pack_checksum,
    })
}

fn validate_entries(
    format: ObjectFormat,
    entries: &[PackIndexEntry],
) -> Result<(), PackIndexError> {
    for (index, entry) in entries.iter().enumerate() {
        if entry.id.format() != format || entry.id.is_zero() {
            return Err(PackIndexError::InvalidObjectId);
        }
        if index != 0 {
            match entries[index - 1].id.as_bytes().cmp(entry.id.as_bytes()) {
                core::cmp::Ordering::Less => {}
                core::cmp::Ordering::Equal => return Err(PackIndexError::DuplicateObjectId),
                core::cmp::Ordering::Greater => return Err(PackIndexError::InvalidObjectId),
            }
        }
    }
    Ok(())
}

fn sort_entries(entries: &mut [PackIndexEntry]) {
    if entries.len() < 2 {
        return;
    }
    for root in (0..entries.len() / 2).rev() {
        sift_down(entries, root, entries.len());
    }
    for end in (1..entries.len()).rev() {
        entries.swap(0, end);
        sift_down(entries, 0, end);
    }
}

fn sift_down(entries: &mut [PackIndexEntry], mut root: usize, end: usize) {
    loop {
        let left = root * 2 + 1;
        if left >= end {
            return;
        }
        let right = left + 1;
        let child = if right < end && entries[left].id.as_bytes() < entries[right].id.as_bytes() {
            right
        } else {
            left
        };
        if entries[root].id.as_bytes() >= entries[child].id.as_bytes() {
            return;
        }
        entries.swap(root, child);
        root = child;
    }
}

fn append(output: &mut Vector<u8>, bytes: &[u8]) -> Result<(), PackIndexError> {
    output
        .try_extend_from_slice(bytes)
        .map_err(|_| PackIndexError::InputTooLarge)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oid(format: ObjectFormat, first: u8, last: u8) -> ObjectId {
        let mut bytes = [0u8; 32];
        bytes[0] = first;
        bytes[format.hash_len() - 1] = last;
        ObjectId::from_bytes(format, &bytes[..format.hash_len()]).unwrap()
    }

    #[test]
    fn v2_round_trips_both_hash_widths_and_large_offsets() {
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let pack_checksum = oid(format, 0xaa, 1);
            let encoded = build_pack_index_v2(
                format,
                &[
                    PackIndexEntry {
                        id: oid(format, 0xfe, 2),
                        crc32: 7,
                        offset: 0x1_0000_0000,
                    },
                    PackIndexEntry {
                        id: oid(format, 1, 3),
                        crc32: 9,
                        offset: 12,
                    },
                ],
                pack_checksum,
            )
            .unwrap();
            let parsed = parse_pack_index_v2(format, &encoded, 2).unwrap();
            assert_eq!(parsed.pack_checksum(), pack_checksum);
            assert_eq!(parsed.entries()[0].offset, 12);
            assert_eq!(parsed.entries()[1].offset, 0x1_0000_0000);
            assert_eq!(parsed.find(oid(format, 0xfe, 2)).unwrap().crc32, 7);
        }
    }

    #[test]
    fn tampering_trailing_data_duplicates_and_limits_fail_closed() {
        let format = ObjectFormat::Sha256;
        let entry = PackIndexEntry {
            id: oid(format, 1, 1),
            crc32: 3,
            offset: 44,
        };
        let encoded = build_pack_index_v2(format, &[entry], oid(format, 2, 2)).unwrap();
        let mut tampered = encoded.clone();
        tampered[8 + 256 * 4] ^= 1;
        assert_eq!(
            parse_pack_index_v2(format, &tampered, 1),
            Err(PackIndexError::ChecksumMismatch)
        );
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert_eq!(
            parse_pack_index_v2(format, &trailing, 1),
            Err(PackIndexError::TrailingData)
        );
        assert_eq!(
            parse_pack_index_v2(format, &encoded, 0),
            Err(PackIndexError::InputTooLarge)
        );
        assert_eq!(
            build_pack_index_v2(format, &[entry, entry], oid(format, 2, 2)),
            Err(PackIndexError::DuplicateObjectId)
        );
    }
}


#[cfg(any(test, feature = "paged_index_fixture"))]
pub(crate) mod paged_sha1 {
    use super::{MAGIC, PackIndexEntry, PackIndexError, VERSION};
    use crate::{ObjectFormat, ObjectId, Sha1};
    use core::cell::Cell;
    use core::cmp::Ordering;

    const SHA1_BYTES: usize = 20;
    const FANOUT_BYTES: usize = 256 * 4;
    const NAMES_START: usize = 8 + FANOUT_BYTES;
    const PAGE_ROWS: usize = 2;
    const CHECKSUM_PAGE_BYTES: usize = 256;
    const FILE_LIMIT: usize = 16 * 1024 * 1024;

    struct RowPage {
        len: usize,
        names: [u8; PAGE_ROWS * SHA1_BYTES],
        crcs: [u8; PAGE_ROWS * 4],
        offsets: [u8; PAGE_ROWS * 4],
    }

    impl RowPage {
        fn row(&self, slot: usize) -> Option<PackIndexEntry> {
            if slot >= self.len {
                return None;
            }
            let name = slot * SHA1_BYTES;
            let word = slot * 4;
            Some(PackIndexEntry {
                id: ObjectId::Sha1(self.names[name..name + SHA1_BYTES].try_into().unwrap()),
                crc32: u32::from_be_bytes(self.crcs[word..word + 4].try_into().unwrap()),
                offset: u64::from(u32::from_be_bytes(
                    self.offsets[word..word + 4].try_into().unwrap(),
                )),
            })
        }
    }

    // This fixture seam requires a single immutable input for the lifetime of the view.
    // A successful open checks index metadata only. It does not verify a pack or its objects.
    struct PagedIndex<'a, R> {
        read_at: R,
        remaining: &'a Cell<usize>,
        index_len: usize,
        fanout: [usize; 256],
        count: usize,
        crc_start: usize,
        offsets_start: usize,
        pack_checksum: ObjectId,
    }

    impl<'a, R> PagedIndex<'a, R>
    where
        R: FnMut(usize, &mut [u8]) -> Result<usize, PackIndexError>,
    {
        fn open(
            read_at: R,
            remaining: &'a Cell<usize>,
            index_len: usize,
            pack_len: usize,
            max_objects: u32,
        ) -> Result<Self, PackIndexError> {
            if max_objects == 0 || index_len > FILE_LIMIT || pack_len > FILE_LIMIT {
                return Err(PackIndexError::InputTooLarge);
            }
            if index_len < NAMES_START + 2 * SHA1_BYTES || pack_len < 12 + SHA1_BYTES {
                return Err(PackIndexError::Truncated);
            }
            let mut index = Self {
                read_at,
                remaining,
                index_len,
                fanout: [0; 256],
                count: 0,
                crc_start: 0,
                offsets_start: 0,
                pack_checksum: ObjectId::Sha1([0; SHA1_BYTES]),
            };
            let mut header = [0; 8];
            index.read_exact(0, &mut header)?;
            if header[..4] != MAGIC || header[4..] != VERSION.to_be_bytes() {
                return Err(PackIndexError::UnsupportedVersion);
            }
            let mut previous = 0;
            let mut words = [0; CHECKSUM_PAGE_BYTES];
            for offset in (0..FANOUT_BYTES).step_by(CHECKSUM_PAGE_BYTES) {
                index.read_exact(8 + offset, &mut words)?;
                for (slot, word) in words.as_chunks::<4>().0.iter().enumerate() {
                    let value = u32::from_be_bytes(*word);
                    if value < previous {
                        return Err(PackIndexError::InvalidFanout);
                    }
                    index.fanout[offset / 4 + slot] =
                        usize::try_from(value).map_err(|_| PackIndexError::InputTooLarge)?;
                    previous = value;
                }
            }
            if previous > max_objects {
                return Err(PackIndexError::InputTooLarge);
            }
            index.count = index.fanout[255];
            index.crc_start = table_end(NAMES_START, index.count, SHA1_BYTES)?;
            index.offsets_start = table_end(index.crc_start, index.count, 4)?;
            let pack_checksum_at = table_end(index.offsets_start, index.count, 4)?;
            match table_end(pack_checksum_at, 2, SHA1_BYTES)?.cmp(&index_len) {
                Ordering::Greater => return Err(PackIndexError::Truncated),
                Ordering::Less => return Err(PackIndexError::TrailingData),
                Ordering::Equal => {}
            }

            let index_checksum_at = pack_checksum_at + SHA1_BYTES;
            let mut hash = Sha1::new();
            for offset in (0..index_checksum_at).step_by(CHECKSUM_PAGE_BYTES) {
                let chunk = &mut words[..(index_checksum_at - offset).min(CHECKSUM_PAGE_BYTES)];
                index.read_exact(offset, chunk)?;
                hash.update(chunk);
            }
            let mut checksum = [0; SHA1_BYTES];
            index.read_exact(index_checksum_at, &mut checksum)?;
            if hash.finalize() != checksum {
                return Err(PackIndexError::ChecksumMismatch);
            }
            index.read_exact(pack_checksum_at, &mut checksum)?;
            index.pack_checksum = ObjectId::Sha1(checksum);
            if index.pack_checksum.is_zero() {
                return Err(PackIndexError::InvalidObjectId);
            }

            let mut previous_id: Option<ObjectId> = None;
            for first in (0..index.count).step_by(PAGE_ROWS) {
                let page = index.page(first)?;
                for slot in 0..page.len {
                    let entry = page.row(slot).unwrap();
                    if entry.id.is_zero() {
                        return Err(PackIndexError::InvalidObjectId);
                    }
                    if let Some(previous) = previous_id {
                        match previous.as_bytes().cmp(entry.id.as_bytes()) {
                            Ordering::Less => {}
                            Ordering::Equal => return Err(PackIndexError::DuplicateObjectId),
                            Ordering::Greater => return Err(PackIndexError::InvalidObjectId),
                        }
                    }
                    let bucket = usize::from(entry.id.as_bytes()[0]);
                    let (start, end) = index.bucket(bucket);
                    if !(start..end).contains(&(first + slot)) {
                        return Err(PackIndexError::InvalidFanout);
                    }
                    if !(12..(pack_len - SHA1_BYTES) as u64).contains(&entry.offset) {
                        return Err(PackIndexError::InvalidOffset);
                    }
                    previous_id = Some(entry.id);
                }
            }
            Ok(index)
        }

        fn bucket(&self, byte: usize) -> (usize, usize) {
            let start = if byte == 0 { 0 } else { self.fanout[byte - 1] };
            (start, self.fanout[byte])
        }

        fn read_exact(&mut self, offset: usize, output: &mut [u8]) -> Result<(), PackIndexError> {
            if offset > self.index_len || output.len() > self.index_len - offset {
                return Err(PackIndexError::Truncated);
            }
            let remaining = self
                .remaining
                .get()
                .checked_sub(output.len())
                .ok_or(PackIndexError::InputTooLarge)?;
            self.remaining.set(remaining);
            if (self.read_at)(offset, output)? != output.len() {
                return Err(PackIndexError::Truncated);
            }
            Ok(())
        }

        fn page(&mut self, first: usize) -> Result<RowPage, PackIndexError> {
            let len = self.count.saturating_sub(first).min(PAGE_ROWS);
            let mut page = RowPage {
                len,
                names: [0; PAGE_ROWS * SHA1_BYTES],
                crcs: [0; PAGE_ROWS * 4],
                offsets: [0; PAGE_ROWS * 4],
            };
            if len != 0 {
                self.read_exact(
                    NAMES_START + first * SHA1_BYTES,
                    &mut page.names[..len * SHA1_BYTES],
                )?;
                self.read_exact(self.crc_start + first * 4, &mut page.crcs[..len * 4])?;
                self.read_exact(
                    self.offsets_start + first * 4,
                    &mut page.offsets[..len * 4],
                )?;
            }
            Ok(page)
        }

        #[cfg(test)]
        fn find(&mut self, id: ObjectId) -> Result<Option<PackIndexEntry>, PackIndexError> {
            let ObjectId::Sha1(bytes) = id else {
                return Ok(None);
            };
            let (mut low, mut high) = self.bucket(usize::from(bytes[0]));
            while low < high {
                let middle = low + (high - low) / 2;
                let row = self.page(middle)?.row(0).unwrap();
                match row.id.as_bytes().cmp(&bytes) {
                    Ordering::Less => low = middle + 1,
                    Ordering::Greater => high = middle,
                    Ordering::Equal => return Ok(Some(row)),
                }
            }
            Ok(None)
        }
    }

    fn table_end(start: usize, count: usize, width: usize) -> Result<usize, PackIndexError> {
        count.checked_mul(width)
            .and_then(|size| start.checked_add(size))
            .ok_or(PackIndexError::InputTooLarge)
    }

    // The non-repeating bytes of the retained stock indexes are copied verbatim.
    // Expand the fanout runs and compare the complete bytes to the archived digests.
    const COLD: &str = concat!(
        "2e65268ea0ef831df056ebadd124f4f378202220",
        "36d523c2bdbad462d28b3872ae505ddc5fce9f1b",
        "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
        "d47d997cda61ea2dc2b642580000000c0000009100000133",
        "a52a5284e8cc24d7ad78dd255ca009162236ead9",
        "477dea284ffab07a69bd4311a40a9d6e8c1e278e",
    );
    const INCREMENTAL: &str = concat!(
        "36d523c2bdbad462d28b3872ae505ddc5fce9f1b",
        "da61ea2d0000000c",
        "72d8c7d9725c451c0aa918af67b13703f27b24d5",
        "fd88593269dd04ee82983f915b593126136809fb",
    );

    fn decode_hex(text: &str, output: &mut [u8]) {
        assert_eq!(text.len(), output.len() * 2);
        for (hex, byte) in text.as_bytes().as_chunks::<2>().0.iter().zip(output) {
            let hex = core::str::from_utf8(hex).unwrap();
            *byte = u8::from_str_radix(hex, 16).unwrap();
        }
    }

    fn fixture_bytes<const LEN: usize>(buckets: &[u8], suffix: &str) -> [u8; LEN] {
        let mut bytes = [0; LEN];
        decode_hex("ff744f6300000002", &mut bytes[..8]);
        for (bucket, word) in bytes[8..NAMES_START].as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let count = buckets.iter().filter(|&&value| usize::from(value) <= bucket).count();
            *word = (count as u32).to_be_bytes();
        }
        decode_hex(suffix, &mut bytes[NAMES_START..]);
        bytes
    }

    fn slice_reader(input: &[u8]) -> impl FnMut(usize, &mut [u8]) -> Result<usize, PackIndexError> + '_ {
        move |offset, output| {
            let source = input.get(offset..offset + output.len()).ok_or(PackIndexError::Truncated)?;
            output.copy_from_slice(source);
            Ok(output.len())
        }
    }

    const COLD_DIGEST: &str = "ea55f8f84208d9e6dd71a0ce6f995f1eb77750cfd650071eac8c875490bec572";
    const INCREMENTAL_DIGEST: &str = "1a22f8df7889237ac6c07f8755d310e93e90a2d85203f05457b554b3b8f10f33";

    fn open_bound_index<'a>(
        bytes: &'a [u8],
        remaining: &'a Cell<usize>,
        index_digest: &str,
        pack_len: usize,
        pack_id: &str,
        entries: u32,
    ) -> Result<
        PagedIndex<'a, impl FnMut(usize, &mut [u8]) -> Result<usize, PackIndexError> + 'a>,
        PackIndexError,
    > {
        let after_digest = remaining.get().checked_sub(bytes.len())
            .ok_or(PackIndexError::InputTooLarge)?;
        remaining.set(after_digest);
        let mut expected = [0; 32];
        decode_hex(index_digest, &mut expected);
        if ObjectFormat::Sha256.hash_bytes(bytes) != ObjectId::Sha256(expected) {
            return Err(PackIndexError::ChecksumMismatch);
        }

        let index = PagedIndex::open(slice_reader(bytes), remaining, bytes.len(), pack_len, entries)?;
        let mut trailer = [0; SHA1_BYTES];
        decode_hex(pack_id, &mut trailer);
        if index.pack_checksum != ObjectId::Sha1(trailer) || index.count != entries as usize {
            return Err(PackIndexError::ChecksumMismatch);
        }
        Ok(index)
    }

    #[cfg(feature = "paged_index_fixture")]
    fn rows<R>(
        mut index: PagedIndex<'_, R>,
    ) -> impl Iterator<Item = Result<PackIndexEntry, PackIndexError>>
    where
        R: FnMut(usize, &mut [u8]) -> Result<usize, PackIndexError>,
    {
        let mut position = 0;
        let mut page: Option<RowPage> = None;
        core::iter::from_fn(move || {
            if position == index.count {
                return None;
            }
            let slot = position % PAGE_ROWS;
            if slot == 0 {
                match index.page(position) {
                    Ok(next) => page = Some(next),
                    Err(error) => {
                        position = index.count;
                        return Some(Err(error));
                    }
                }
            }
            position += 1;
            Some(page.as_ref().and_then(|page| page.row(slot)).ok_or(PackIndexError::Truncated))
        })
    }

    /// Lend the exact two stock fixture indexes for one in-memory comparison.
    /// The independently pinned companion IDs identify the packs; no pack body is read.
    #[cfg(feature = "paged_index_fixture")]
    pub fn with_stock_paged_index_rows<T>(
        remaining: &Cell<usize>,
        compare: impl FnOnce(
            &mut dyn Iterator<Item = Result<PackIndexEntry, PackIndexError>>,
            &mut dyn Iterator<Item = Result<PackIndexEntry, PackIndexError>>,
        ) -> T,
    ) -> Result<T, PackIndexError> {
        let cold = fixture_bytes::<1156>(&[46, 54, 75], COLD);
        let incremental = fixture_bytes::<1100>(&[54], INCREMENTAL);
        let cold_index = open_bound_index(
            &cold, remaining, COLD_DIGEST, 336, "a52a5284e8cc24d7ad78dd255ca009162236ead9", 3,
        )?;
        let incremental_index = open_bound_index(
            &incremental, remaining, INCREMENTAL_DIGEST, 194, "72d8c7d9725c451c0aa918af67b13703f27b24d5", 1,
        )?;
        Ok(compare(&mut rows(cold_index), &mut rows(incremental_index)))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn fixture<const LEN: usize>(buckets: &[u8], suffix: &str, digest: &str) -> [u8; LEN] {
            let bytes = fixture_bytes(buckets, suffix);
            let mut expected = [0; 32];
            decode_hex(digest, &mut expected);
            assert_eq!(ObjectFormat::Sha256.hash_bytes(&bytes).as_bytes(), &expected);
            bytes
        }

        fn cold() -> [u8; 1156] {
            fixture(&[46, 54, 75], COLD, COLD_DIGEST)
        }

        fn incremental() -> [u8; 1100] {
            fixture(&[54], INCREMENTAL, INCREMENTAL_DIGEST)
        }

        fn oid(hex: &str) -> ObjectId {
            let mut id = [0; SHA1_BYTES];
            decode_hex(hex, &mut id);
            ObjectId::Sha1(id)
        }

        #[test]
        fn paged_sha1_rows_preserve_stock_ids_crcs_and_offsets() {
            let cold = cold();
            let incremental = incremental();
            let remaining = Cell::new(8192);
            let shared = oid("36d523c2bdbad462d28b3872ae505ddc5fce9f1b");
            let expected_first = PackIndexEntry {
                id: oid("2e65268ea0ef831df056ebadd124f4f378202220"),
                crc32: 0xd47d_997c,
                offset: 12,
            };
            let expected_shared = PackIndexEntry { id: shared, crc32: 0xda61_ea2d, offset: 145 };
            let expected_last = PackIndexEntry {
                id: oid("4b825dc642cb6eb9a060e54bf8d69288fbee4904"),
                crc32: 0xc2b6_4258,
                offset: 307,
            };
            {
                let mut index = PagedIndex::open(slice_reader(&cold), &remaining, cold.len(), 336, 3).unwrap();
                assert_eq!(index.count, 3);
                assert_eq!(index.pack_checksum, oid("a52a5284e8cc24d7ad78dd255ca009162236ead9"));
                let first = index.page(0).unwrap();
                assert_eq!(first.row(0), Some(expected_first));
                assert_eq!(first.row(1), Some(expected_shared));
                assert_eq!(first.row(2), None);
                let last = index.page(PAGE_ROWS).unwrap();
                assert_eq!(last.row(0), Some(expected_last));
                assert_eq!(last.row(1), None);
                assert_eq!(index.find(shared).unwrap(), Some(expected_shared));
                assert_eq!(index.find(expected_last.id).unwrap(), Some(expected_last));
            }
            let mut index = PagedIndex::open(
                slice_reader(&incremental), &remaining, incremental.len(), 194, 1,
            ).unwrap();
            assert_eq!(index.count, 1);
            assert_eq!(index.pack_checksum, oid("72d8c7d9725c451c0aa918af67b13703f27b24d5"));
            let repeated = PackIndexEntry { offset: 12, ..expected_shared };
            assert_eq!(index.page(0).unwrap().row(0), Some(repeated));
            assert_eq!(index.find(shared).unwrap(), Some(repeated));
        }

        #[test]
        fn paged_sha1_lookup_matches_stock_rows_and_meters_two_batches() {
            fn lookup(
                cold: &[u8],
                incremental: &[u8],
                remaining: &Cell<usize>,
            ) -> Result<(PackIndexEntry, PackIndexEntry), PackIndexError> {
                let shared = oid("36d523c2bdbad462d28b3872ae505ddc5fce9f1b");
                let absent = oid("36d523c2bdbad462d28b3872ae505ddc5fce9f1c");
                let first = {
                    let mut index = PagedIndex::open(slice_reader(cold), remaining, cold.len(), 336, 3)?;
                    assert_eq!(index.find(absent)?, None);
                    index.find(shared)?.unwrap()
                };
                let mut index = PagedIndex::open(
                    slice_reader(incremental), remaining, incremental.len(), 194, 1,
                )?;
                Ok((first, index.find(shared)?.unwrap()))
            }

            let cold = cold();
            let incremental = incremental();
            let initial = 8192;
            let remaining = Cell::new(initial);
            let rows = lookup(&cold, &incremental, &remaining).unwrap();
            assert_eq!(rows.0.offset, 145);
            assert_eq!(rows.1.offset, 12);
            assert_eq!(rows.0.id, rows.1.id);
            let exact = Cell::new(initial - remaining.get());
            let short = Cell::new(exact.get() - 1);
            assert_eq!(lookup(&cold, &incremental, &exact), Ok(rows));
            assert_eq!(exact.get(), 0);
            assert_eq!(lookup(&cold, &incremental, &short), Err(PackIndexError::InputTooLarge));
        }

        #[test]
        fn paged_sha1_fixture_binds_index_and_companion_to_one_budget() {
            let bytes = cold();
            let wrong_pair_budget = Cell::new(8192);
            assert!(matches!(
                open_bound_index(
                    &bytes, &wrong_pair_budget, COLD_DIGEST, 336,
                    "72d8c7d9725c451c0aa918af67b13703f27b24d5", 3,
                ),
                Err(PackIndexError::ChecksumMismatch),
            ));

            // 1,156 for the manifest digest, 2,292 for the ordinary open,
            // then 56 and 28 for the two exposed pages.
            let remaining = Cell::new(3532);
            {
                let mut view = open_bound_index(
                    &bytes, &remaining, COLD_DIGEST, 336,
                    "a52a5284e8cc24d7ad78dd255ca009162236ead9", 3,
                ).unwrap();
                assert_eq!(view.page(0).unwrap().row(1).unwrap().offset, 145);
                assert_eq!(view.page(PAGE_ROWS).unwrap().row(0).unwrap().offset, 307);
                assert!(matches!(view.page(0), Err(PackIndexError::InputTooLarge)));
            }
            assert_eq!(remaining.get(), 0);
        }

        #[test]
        fn paged_sha1_interleaves_open_readers_on_one_budget() {
            fn compare(
                cold: &[u8],
                incremental: &[u8],
                remaining: &Cell<usize>,
            ) -> Result<(PackIndexEntry, PackIndexEntry), PackIndexError> {
                let mut cold_index = PagedIndex::open(slice_reader(cold), remaining, cold.len(), 336, 3)?;
                let mut incremental_index = PagedIndex::open(
                    slice_reader(incremental), remaining, incremental.len(), 194, 1,
                )?;

                let cold_tail = cold_index.page(PAGE_ROWS)?.row(0).unwrap();
                assert_eq!(cold_tail.offset, 307);
                let incremental_row = incremental_index.page(0)?.row(0).unwrap();
                let cold_row = cold_index.page(0)?.row(1).unwrap();
                assert_eq!(cold_row.id, incremental_row.id);
                assert_eq!(cold_row.crc32, incremental_row.crc32);
                Ok((cold_row, incremental_row))
            }

            let cold = cold();
            let incremental = incremental();
            // Opens charge 2,292 and 2,180 bytes. The interleaved pages
            // charge 28, 28 and 56 bytes on the same allowance.
            let exact = Cell::new(4584);
            let (cold_row, incremental_row) = compare(&cold, &incremental, &exact).unwrap();
            assert_eq!(cold_row.id, oid("36d523c2bdbad462d28b3872ae505ddc5fce9f1b"));
            assert_eq!(cold_row.crc32, 0xda61_ea2d);
            assert_eq!((cold_row.offset, incremental_row.offset), (145, 12));
            assert_eq!(exact.get(), 0);

            let short = Cell::new(4583);
            assert_eq!(compare(&cold, &incremental, &short), Err(PackIndexError::InputTooLarge));
            // Seven bytes remain when the final eight-byte offset read refuses.
            assert_eq!(short.get(), 7);
        }

        #[test]
        fn paged_sha1_open_refuses_an_unavailable_read() {
            let cold = cold();
            let remaining = Cell::new(8192);
            let mut read = slice_reader(&cold);
            let short_read = |offset, output: &mut [u8]| {
                if offset == cold.len() - SHA1_BYTES {
                    let available = output.len() - 1;
                    return read(offset, &mut output[..available]);
                }
                read(offset, output)
            };
            assert!(matches!(
                PagedIndex::open(short_read, &remaining, cold.len(), 336, 3),
                Err(PackIndexError::Truncated),
            ));
        }
    }
}
