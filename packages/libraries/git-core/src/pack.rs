use crate::deflate::{DeflateOutput, encode_zlib, stream_zlib};
use crate::inflate::inflate_zlib_prefix_bounded;
use crate::object_id_set::ObjectIdMap;
use crate::pack_delta::select_deltas;
use crate::{
    ObjectFormat, ObjectId, ObjectKind, PackIndexEntry, Sha1, encode_loose_object_with_format,
};
use core::fmt;
use mrml_crypto::Sha256;
use mrml_runtime::Vector;

const MAX_OBJECTS: usize = 1_000_000;
const MAX_OBJECT: usize = 512 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackObject {
    pub id: ObjectId,
    pub kind: ObjectKind,
    pub contents: Vector<u8>,
}

pub trait PackStreamOutput {
    fn write(&mut self, bytes: &[u8]) -> Result<(), PackError>;
    /// External service budgets may deny the next bounded compression block.
    /// Local callers still use the encoder's fixed per-block work ceiling.
    fn charge_compression(&mut self, _units: u64) -> Result<(), PackError> {
        Ok(())
    }
}

pub struct PackStreamEncoder<'a> {
    format: ObjectFormat,
    expected_objects: usize,
    written_objects: usize,
    failed: bool,
    writer: AuthenticatedPackWriter<'a>,
}

impl<'a> PackStreamEncoder<'a> {
    pub fn new(
        object_count: usize,
        format: ObjectFormat,
        output: &'a mut dyn PackStreamOutput,
    ) -> Result<Self, PackError> {
        if object_count > MAX_OBJECTS {
            return Err(PackError::TooManyObjects);
        }
        let mut writer = AuthenticatedPackWriter::new(format, output);
        writer.write(b"PACK")?;
        writer.write(&2u32.to_be_bytes())?;
        writer.write(
            &u32::try_from(object_count)
                .map_err(|_| PackError::TooManyObjects)?
                .to_be_bytes(),
        )?;
        Ok(Self {
            format,
            expected_objects: object_count,
            written_objects: 0,
            failed: false,
            writer,
        })
    }

    pub fn write_object(&mut self, object: &PackObject) -> Result<(), PackError> {
        if self.failed {
            return Err(PackError::Compression);
        }
        if self.written_objects >= self.expected_objects {
            return Err(PackError::TooManyObjects);
        }
        if object.contents.len() > MAX_OBJECT {
            return Err(PackError::TooLarge);
        }
        if object.id.format() != self.format
            || object.id != hash_object(self.format, object.kind, &object.contents)
        {
            return Err(PackError::ObjectId);
        }
        let kind = match object.kind {
            ObjectKind::Commit => 1,
            ObjectKind::Tree => 2,
            ObjectKind::Blob => 3,
            ObjectKind::Tag => 4,
        };
        let mut header = Vector::new();
        encode_object_header(kind, object.contents.len(), &mut header);
        let result = self
            .writer
            .write(&header)
            .and_then(|()| stream_zlib(&[&object.contents], &mut self.writer));
        if let Err(error) = result {
            self.failed = true;
            return Err(error);
        }
        self.written_objects += 1;
        Ok(())
    }

    pub fn finish(self) -> Result<(), PackError> {
        if self.failed {
            return Err(PackError::Compression);
        }
        if self.written_objects != self.expected_objects {
            return Err(PackError::Truncated);
        }
        self.writer.finish()
    }
}

/// Writes a valid pack without deltas while retaining only one fixed-size
/// DEFLATE block and the caller-owned object contents. This is the bounded
/// production profile used when output backpressure matters more than delta
/// compression ratio.
pub fn write_pack_without_deltas(
    objects: &[PackObject],
    format: ObjectFormat,
    output: &mut dyn PackStreamOutput,
) -> Result<(), PackError> {
    let mut encoder = PackStreamEncoder::new(objects.len(), format, output)?;
    for object in objects {
        encoder.write_object(object)?;
    }
    encoder.finish()
}

enum PackHasher {
    Sha1(Sha1),
    Sha256(Sha256),
}

impl PackHasher {
    fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Sha1(hash) => hash.update(bytes),
            Self::Sha256(hash) => hash.update(bytes),
        }
    }

    fn finish(self, output: &mut dyn PackStreamOutput) -> Result<(), PackError> {
        match self {
            Self::Sha1(hash) => output.write(&hash.finalize()),
            Self::Sha256(hash) => output.write(&hash.finalize()),
        }
    }
}

struct AuthenticatedPackWriter<'a> {
    hash: Option<PackHasher>,
    output: &'a mut dyn PackStreamOutput,
}

impl<'a> AuthenticatedPackWriter<'a> {
    fn new(format: ObjectFormat, output: &'a mut dyn PackStreamOutput) -> Self {
        Self {
            hash: Some(match format {
                ObjectFormat::Sha1 => PackHasher::Sha1(Sha1::new()),
                ObjectFormat::Sha256 => PackHasher::Sha256(Sha256::new()),
            }),
            output,
        }
    }

    fn write(&mut self, bytes: &[u8]) -> Result<(), PackError> {
        self.hash.as_mut().ok_or(PackError::Checksum)?.update(bytes);
        self.output.write(bytes)
    }

    fn finish(mut self) -> Result<(), PackError> {
        self.hash
            .take()
            .ok_or(PackError::Checksum)?
            .finish(self.output)
    }
}

pub fn hash_object(format: ObjectFormat, kind: ObjectKind, contents: &[u8]) -> ObjectId {
    let header = mrml_runtime::mrml_format!("{} {}\0", kind.name(), contents.len());
    match format {
        ObjectFormat::Sha1 => {
            let mut hash = Sha1::new();
            hash.update(header.as_bytes());
            hash.update(contents);
            ObjectId::Sha1(hash.finalize())
        }
        ObjectFormat::Sha256 => {
            let mut hash = Sha256::new();
            hash.update(header.as_bytes());
            hash.update(contents);
            ObjectId::Sha256(hash.finalize())
        }
    }
}

impl DeflateOutput for AuthenticatedPackWriter<'_> {
    type Error = PackError;
    fn charge(&mut self, units: u64) -> Result<(), PackError> {
        self.output.charge_compression(units)
    }
    fn write(&mut self, bytes: &[u8]) -> Result<(), PackError> {
        AuthenticatedPackWriter::write(self, bytes)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PackError {
    Truncated,
    Signature,
    Version,
    Checksum,
    TooManyObjects,
    TooLarge,
    ObjectType,
    Compression,
    Delta,
    MissingBase,
    TrailingData,
    ObjectId,
}

struct Decoded {
    offset: usize,
    end: usize,
    object: PackObject,
}

#[derive(Clone, Copy)]
enum Base {
    None,
    Offset(usize),
    Id(ObjectId),
}

struct Packed {
    offset: usize,
    end: usize,
    object_type: u8,
    base: Base,
    inflated: Vector<u8>,
}

pub fn parse_pack(source: &[u8]) -> Result<Vector<PackObject>, PackError> {
    parse_pack_with_format(source, ObjectFormat::Sha1)
}

pub fn parse_pack_with_format(
    source: &[u8],
    format: ObjectFormat,
) -> Result<Vector<PackObject>, PackError> {
    parse_pack_with_index(source, format).map(|(objects, _)| objects)
}

pub fn parse_pack_with_index(
    source: &[u8],
    format: ObjectFormat,
) -> Result<(Vector<PackObject>, Vector<PackIndexEntry>), PackError> {
    let mut remaining = usize::MAX;
    parse_pack_with_index_bounded(source, format, &mut remaining)
}

pub fn parse_pack_with_index_bounded(
    source: &[u8],
    format: ObjectFormat,
    expanded_remaining: &mut usize,
) -> Result<(Vector<PackObject>, Vector<PackIndexEntry>), PackError> {
    let hash_length = format.hash_len();
    if source.len() < 12 + hash_length {
        return Err(PackError::Truncated);
    }
    let data_end = source.len() - hash_length;
    if &source[..4] != b"PACK" {
        return Err(PackError::Signature);
    }
    let version = be_u32(source, 4)?;
    if !matches!(version, 2 | 3) {
        return Err(PackError::Version);
    }
    let count = be_u32(source, 8)? as usize;
    if count > MAX_OBJECTS {
        return Err(PackError::TooManyObjects);
    }
    if format.hash_bytes(&source[..data_end]).as_bytes() != &source[data_end..] {
        return Err(PackError::Checksum);
    }
    let mut cursor = 12usize;
    let mut packed = Vector::new();
    for _ in 0..count {
        let offset = cursor;
        let first = take(source, &mut cursor, data_end)?;
        let object_type = (first >> 4) & 7;
        let mut size = (first & 15) as usize;
        let mut shift = 4;
        let mut header = first;
        while header & 0x80 != 0 {
            header = take(source, &mut cursor, data_end)?;
            if shift >= usize::BITS as usize {
                return Err(PackError::TooLarge);
            }
            size |= ((header & 0x7f) as usize)
                .checked_shl(shift as u32)
                .ok_or(PackError::TooLarge)?;
            shift += 7;
        }
        if size > MAX_OBJECT {
            return Err(PackError::TooLarge);
        }
        let base = match object_type {
            6 => {
                let mut byte = take(source, &mut cursor, data_end)?;
                let mut distance = (byte & 0x7f) as usize;
                while byte & 0x80 != 0 {
                    byte = take(source, &mut cursor, data_end)?;
                    distance = distance
                        .checked_add(1)
                        .and_then(|value| value.checked_shl(7))
                        .and_then(|value| value.checked_add((byte & 0x7f) as usize))
                        .ok_or(PackError::Delta)?;
                }
                let base_offset = offset.checked_sub(distance).ok_or(PackError::Delta)?;
                Base::Offset(base_offset)
            }
            7 => {
                let id = ObjectId::from_bytes(
                    format,
                    source
                        .get(cursor..cursor + hash_length)
                        .ok_or(PackError::Truncated)?,
                )
                .ok_or(PackError::ObjectId)?;
                cursor += hash_length;
                Base::Id(id)
            }
            _ => Base::None,
        };
        *expanded_remaining = expanded_remaining.checked_sub(size).ok_or(PackError::TooLarge)?;
        let (inflated, consumed) =
            inflate_zlib_prefix_bounded(source.get(cursor..data_end).ok_or(PackError::Truncated)?, size)
                .map_err(|_| PackError::Compression)?;
        cursor = cursor.checked_add(consumed).ok_or(PackError::TooLarge)?;
        if inflated.len() != size {
            return Err(PackError::TooLarge);
        }
        if !matches!(object_type, 1 | 2 | 3 | 4 | 6 | 7) {
            return Err(PackError::ObjectType);
        }
        packed.push(Packed {
            offset,
            end: cursor,
            object_type,
            base,
            inflated,
        });
    }
    if cursor != data_end {
        return Err(PackError::TrailingData);
    }
    let mut object_offsets = Vector::new();
    object_offsets
        .try_reserve_exact(packed.len())
        .map_err(|_| PackError::TooLarge)?;
    object_offsets.extend(packed.iter().map(|entry| entry.offset));
    let mut resolved_by_offset: Vector<Option<usize>> = Vector::new();
    resolved_by_offset
        .try_reserve_exact(packed.len())
        .map_err(|_| PackError::TooLarge)?;
    resolved_by_offset.resize(packed.len(), None);
    let mut resolved_by_id: ObjectIdMap<usize> =
        ObjectIdMap::new(packed.len().max(1)).map_err(|_| PackError::TooLarge)?;
    let mut waiting_ids = Vector::new();
    let mut waiting_offsets = Vector::new();
    let mut ready = Vector::new();
    waiting_ids
        .try_reserve_exact(packed.len())
        .map_err(|_| PackError::TooLarge)?;
    waiting_offsets
        .try_reserve_exact(packed.len())
        .map_err(|_| PackError::TooLarge)?;
    ready
        .try_reserve_exact(packed.len())
        .map_err(|_| PackError::TooLarge)?;
    for (index, entry) in packed.iter().enumerate() {
        match entry.base {
            Base::None => {}
            Base::Offset(offset) => waiting_offsets.push((offset, index)),
            Base::Id(id) => waiting_ids.push((id, index)),
        }
        ready.push(index);
    }
    waiting_ids.sort_unstable_by_key(|entry| entry.0);
    waiting_offsets.sort_unstable_by_key(|entry| entry.0);
    let mut pending: Vector<Option<Packed>> = packed.into_iter().map(Some).collect();
    let mut decoded: Vector<Decoded> = Vector::new();
    decoded
        .try_reserve_exact(pending.len())
        .map_err(|_| PackError::TooLarge)?;
    while let Some(index) = ready.pop() {
        let Some(entry) = pending[index].take() else {
            continue;
        };
        let base_index = match entry.base {
            Base::None => None,
            Base::Offset(offset) => {
                let Some(resolved) = object_offsets
                    .binary_search(&offset)
                    .ok()
                    .and_then(|slot| resolved_by_offset[slot])
                else {
                    pending[index] = Some(entry);
                    continue;
                };
                Some(resolved)
            }
            Base::Id(id) => {
                let Some(resolved) = resolved_by_id.get(&id) else {
                    pending[index] = Some(entry);
                    continue;
                };
                Some(resolved)
            }
        };
        let (kind, contents) = if let Some(base_index) = base_index {
            let base = &decoded[base_index];
            (
                base.object.kind,
                apply_delta(&base.object.contents, &entry.inflated, expanded_remaining)?,
            )
        } else {
            let kind = match entry.object_type {
                1 => ObjectKind::Commit,
                2 => ObjectKind::Tree,
                3 => ObjectKind::Blob,
                4 => ObjectKind::Tag,
                _ => return Err(PackError::ObjectType),
            };
            (kind, entry.inflated)
        };
        let id = hash_object(format, kind, &contents);
        let decoded_index = decoded.len();
        decoded.push(Decoded {
            offset: entry.offset,
            end: entry.end,
            object: PackObject { id, kind, contents },
        });
        let offset_slot = object_offsets
            .binary_search(&entry.offset)
            .map_err(|_| PackError::Delta)?;
        resolved_by_offset[offset_slot] = Some(decoded_index);
        resolved_by_id
            .try_insert(id, decoded_index)
            .map_err(|_| PackError::ObjectId)?;
        enqueue_waiting(&waiting_offsets, &entry.offset, &mut ready);
        enqueue_waiting(&waiting_ids, &id, &mut ready);
    }
    if pending.iter().any(Option::is_some) {
        return Err(PackError::MissingBase);
    }
    decoded.sort_unstable_by_key(|entry| entry.offset);
    let mut objects = Vector::new();
    let mut index = Vector::new();
    objects
        .try_reserve_exact(decoded.len())
        .map_err(|_| PackError::TooLarge)?;
    index
        .try_reserve_exact(decoded.len())
        .map_err(|_| PackError::TooLarge)?;
    for entry in decoded {
        let crc32 = crc32(
            source
                .get(entry.offset..entry.end)
                .ok_or(PackError::Truncated)?,
        );
        index.push(PackIndexEntry {
            id: entry.object.id,
            crc32,
            offset: u64::try_from(entry.offset).map_err(|_| PackError::TooLarge)?,
        });
        objects.push(entry.object);
    }
    Ok((objects, index))
}

fn enqueue_waiting<K: Ord>(waiting: &[(K, usize)], key: &K, ready: &mut Vector<usize>) {
    let start = waiting.partition_point(|(candidate, _)| candidate < key);
    let end = waiting.partition_point(|(candidate, _)| candidate <= key);
    ready.extend(waiting[start..end].iter().map(|(_, index)| *index));
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320u32 & (0u32.wrapping_sub(crc & 1)));
        }
    }
    !crc
}

#[cfg(test)]
#[test]
fn provisional_non_delta_hash_waits_for_size_and_accounting() {
    use crate::inflate::{InflateByteReader, InflateError, hash_non_delta_payload};

    // Existing stock Git direct blob entry (pack header plus its zlib stream).
    let entry = [
        0xb8, 0x01, 0x78, 0x9c, 0xf3, 0x2f, 0x4a, 0xc9, 0xcc, 0x4b, 0x2c, 0xaa,
        0x54, 0xc8, 0x4b, 0x2d, 0x2e, 0x49, 0x4d, 0x51, 0x28, 0x48, 0xac, 0xcc,
        0xc9, 0x4f, 0x4c, 0xe1, 0x02, 0x00, 0x74, 0x33, 0x09, 0x00,
    ];
    let payload = b"Ordinary nested payload\n";
    struct EntryReader<'a> {
        entry: &'a [u8],
        cursor: usize,
        work: usize,
    }
    impl InflateByteReader for EntryReader<'_> {
        fn read_byte(&mut self) -> Result<u8, InflateError> {
            let byte = *self.entry.get(self.cursor).ok_or(InflateError::Truncated)?;
            self.work = self.work.checked_sub(1).ok_or(InflateError::TooLarge)?;
            self.cursor += 1;
            Ok(byte)
        }
        fn consumed(&self) -> usize { self.cursor }
    }

    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        for (declared, budget, work, expected, closes) in [
            (24, 24, 58, Ok(hash_object(format, ObjectKind::Blob, payload)), true),
            (24, 23, 58, Err(PackError::TooLarge), false),
            (23, 24, 58, Err(PackError::Compression), false),
            (25, 25, 59, Err(PackError::TooLarge), false),
            (24, 24, 57, Err(PackError::TooLarge), true),
        ] {
            // Model the caller having already consumed the two entry header bytes.
            let mut reader = EntryReader { entry: &entry, cursor: 2, work: work - 2 };
            let mut expanded = budget;
            let mut closed = false;
            let result = hash_non_delta_payload(
                &mut reader, format, ObjectKind::Blob, declared, &mut expanded, |reader, size| {
                    closed = true;
                    assert_eq!(reader.consumed(), entry.len());
                    assert_eq!(crc32(&entry[..reader.consumed()]), 0x1f7a9fb2);
                    reader.work = reader.work.checked_sub(size).ok_or(PackError::TooLarge)?;
                    assert_eq!(reader.work, 0);
                    Ok(())
                },
            );
            assert_eq!(result, expected);
            assert_eq!(closed, closes);
            assert_eq!(expanded, budget.checked_sub(declared).unwrap_or(budget));
            if budget < declared {
                assert_eq!(reader.consumed(), 2);
            }
        }
    }
}

pub fn encode_pack(objects: &[PackObject]) -> Result<Vector<u8>, PackError> {
    encode_pack_with_format(objects, ObjectFormat::Sha1)
}

pub fn encode_pack_with_format(
    objects: &[PackObject],
    format: ObjectFormat,
) -> Result<Vector<u8>, PackError> {
    if objects.len() > MAX_OBJECTS {
        return Err(PackError::TooManyObjects);
    }
    let mut pack = Vector::from(*b"PACK");
    pack.extend(2u32.to_be_bytes());
    pack.extend((objects.len() as u32).to_be_bytes());
    for object in objects {
        if object.contents.len() > MAX_OBJECT {
            return Err(PackError::TooLarge);
        }
        let (expected, _) = encode_loose_object_with_format(format, object.kind, &object.contents);
        if object.id.format() != format || object.id != expected {
            return Err(PackError::ObjectId);
        }
    }
    let deltas = select_deltas(objects)?;
    let mut offsets = Vector::new();
    offsets
        .try_reserve_exact(objects.len())
        .map_err(|_| PackError::TooLarge)?;
    for (index, object) in objects.iter().enumerate() {
        let offset = pack.len();
        offsets.push(offset);
        if let Some(delta) = &deltas[index] {
            encode_object_header(6, delta.bytes.len(), &mut pack);
            encode_ofs_distance(offset - offsets[delta.base_index], &mut pack);
            pack.extend(encode_zlib(&delta.bytes));
        } else {
            let kind = match object.kind {
                ObjectKind::Commit => 1,
                ObjectKind::Tree => 2,
                ObjectKind::Blob => 3,
                ObjectKind::Tag => 4,
            };
            encode_object_header(kind, object.contents.len(), &mut pack);
            pack.extend(encode_zlib(&object.contents));
        }
    }
    let checksum = format.hash_bytes(&pack);
    pack.extend(checksum.as_bytes().iter().copied());
    Ok(pack)
}

fn encode_ofs_distance(mut distance: usize, output: &mut Vector<u8>) {
    let mut bytes = [0u8; 16];
    let mut cursor = bytes.len();
    cursor -= 1;
    bytes[cursor] = (distance & 0x7f) as u8;
    while distance >> 7 != 0 {
        distance = (distance >> 7) - 1;
        cursor -= 1;
        bytes[cursor] = 0x80 | (distance & 0x7f) as u8;
    }
    output.extend(bytes[cursor..].iter().copied());
}

fn encode_object_header(kind: u8, mut size: usize, output: &mut Vector<u8>) {
    let mut first = (kind << 4) | (size as u8 & 15);
    size >>= 4;
    if size != 0 {
        first |= 0x80;
    }
    output.push(first);
    while size != 0 {
        let mut byte = (size & 0x7f) as u8;
        size >>= 7;
        if size != 0 {
            byte |= 0x80;
        }
        output.push(byte);
    }
}
#[cfg(test)]
fn deflate_stored(source: &[u8], output: &mut Vector<u8>) {
    output.extend([0x78, 0x01]);
    let mut offset = 0usize;
    loop {
        let length = (source.len() - offset).min(65_535);
        let final_block = offset + length == source.len();
        output.push(final_block as u8);
        output.extend((length as u16).to_le_bytes());
        output.extend((!(length as u16)).to_le_bytes());
        output.extend(source[offset..offset + length].iter().copied());
        offset += length;
        if final_block {
            break;
        }
    }
    output.extend(adler32(source).to_be_bytes());
}

#[cfg(test)]
fn adler32(source: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in source.chunks(5552) {
        for byte in chunk {
            a += *byte as u32;
            b += a;
        }
        a %= 65_521;
        b %= 65_521;
    }
    b << 16 | a
}

fn apply_delta(base: &[u8], delta: &[u8], remaining: &mut usize) -> Result<Vector<u8>, PackError> {
    let mut cursor = 0;
    let base_size = delta_varint(delta, &mut cursor)?;
    if base_size != base.len() {
        return Err(PackError::Delta);
    }
    let result_size = delta_varint(delta, &mut cursor)?;
    if result_size > MAX_OBJECT {
        return Err(PackError::TooLarge);
    }
    *remaining = remaining
        .checked_sub(result_size)
        .ok_or(PackError::TooLarge)?;
    let mut output = Vector::new();
    while cursor < delta.len() {
        let opcode = delta[cursor];
        cursor += 1;
        if opcode & 0x80 != 0 {
            let mut offset = 0usize;
            let mut size = 0usize;
            for bit in 0..4 {
                if opcode & (1 << bit) != 0 {
                    offset |= (take_delta(delta, &mut cursor)? as usize) << (bit * 8);
                }
            }
            for bit in 0..3 {
                if opcode & (0x10 << bit) != 0 {
                    size |= (take_delta(delta, &mut cursor)? as usize) << (bit * 8);
                }
            }
            if size == 0 {
                size = 65_536;
            }
            let end = offset.checked_add(size).ok_or(PackError::Delta)?;
            let slice = base.get(offset..end).ok_or(PackError::Delta)?;
            if output
                .len()
                .checked_add(size)
                .is_none_or(|length| length > result_size)
            {
                return Err(PackError::Delta);
            }
            output.extend(slice.iter().copied());
        } else if opcode != 0 {
            let size = opcode as usize;
            let end = cursor.checked_add(size).ok_or(PackError::Delta)?;
            let slice = delta.get(cursor..end).ok_or(PackError::Truncated)?;
            if output
                .len()
                .checked_add(size)
                .is_none_or(|length| length > result_size)
            {
                return Err(PackError::Delta);
            }
            output.extend(slice.iter().copied());
            cursor = end;
        } else {
            return Err(PackError::Delta);
        }
    }
    if output.len() != result_size {
        return Err(PackError::Delta);
    }
    Ok(output)
}

fn delta_varint(source: &[u8], cursor: &mut usize) -> Result<usize, PackError> {
    let mut value = 0usize;
    let mut shift = 0;
    loop {
        let byte = take_delta(source, cursor)?;
        if shift >= usize::BITS as usize {
            return Err(PackError::TooLarge);
        }
        value |= ((byte & 0x7f) as usize)
            .checked_shl(shift as u32)
            .ok_or(PackError::TooLarge)?;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
    }
}
fn take_delta(source: &[u8], cursor: &mut usize) -> Result<u8, PackError> {
    let value = *source.get(*cursor).ok_or(PackError::Truncated)?;
    *cursor += 1;
    Ok(value)
}
fn take(source: &[u8], cursor: &mut usize, end: usize) -> Result<u8, PackError> {
    if *cursor >= end {
        return Err(PackError::Truncated);
    }
    let value = source[*cursor];
    *cursor += 1;
    Ok(value)
}
fn be_u32(source: &[u8], offset: usize) -> Result<u32, PackError> {
    Ok(u32::from_be_bytes(
        source
            .get(offset..offset + 4)
            .ok_or(PackError::Truncated)?
            .try_into()
            .map_err(|_| PackError::Truncated)?,
    ))
}
impl fmt::Display for PackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "truncated pack",
            Self::Signature => "invalid pack signature",
            Self::Version => "unsupported pack version",
            Self::Checksum => "pack checksum mismatch",
            Self::TooManyObjects => "too many packed objects",
            Self::TooLarge => "packed object exceeds limit",
            Self::ObjectType => "unsupported packed object type",
            Self::Compression => "invalid packed DEFLATE stream",
            Self::Delta => "invalid pack delta",
            Self::MissingBase => "thin pack or missing delta base",
            Self::TrailingData => "unexpected trailing pack data",
            Self::ObjectId => "packed object ID does not match its object format or contents",
        })
    }
}
impl core::error::Error for PackError {}

#[cfg(test)]
mod tests {
    use super::*;
    fn raw_stored(data: &[u8]) -> Vector<u8> {
        let mut out = Vector::new();
        deflate_stored(data, &mut out);
        out
    }
    fn pack_blob_with_format(data: &[u8], format: ObjectFormat) -> Vector<u8> {
        let mut pack = Vector::from(*b"PACK");
        pack.extend(2u32.to_be_bytes());
        pack.extend(1u32.to_be_bytes());
        pack.push(0x30 | data.len() as u8);
        pack.extend(raw_stored(data));
        let sum = format.hash_bytes(&pack);
        pack.extend(sum.as_bytes().iter().copied());
        pack
    }
    fn pack_blob(data: &[u8]) -> Vector<u8> {
        pack_blob_with_format(data, ObjectFormat::Sha1)
    }
    #[test]
    fn parses_and_authenticates_blob_pack() {
        let objects = parse_pack(&pack_blob(b"native")).unwrap();
        assert_eq!(objects[0].kind, ObjectKind::Blob);
        assert_eq!(&*objects[0].contents, b"native");
        assert_eq!(objects[0].id, ObjectId::blob(b"native"));
    }
    #[test]
    fn rejects_pack_checksum_tampering() {
        let mut pack = pack_blob(b"native");
        pack[12] ^= 1;
        assert_eq!(parse_pack(&pack), Err(PackError::Checksum));
    }
    #[test]
    fn applies_copy_and_insert_delta() {
        let delta = [6, 7, 0x90, 3, 4, b'X', b'Y', b'Z', b'!'];
        assert_eq!(
            &*apply_delta(b"native", &delta, &mut 32).unwrap(),
            b"natXYZ!"
        );
    }
    #[test]
    fn resolves_ofs_delta_in_pack() {
        let base = b"native";
        let delta = [6, 7, 0x90, 3, 4, b'X', b'Y', b'Z', b'!'];
        let mut pack = Vector::from(*b"PACK");
        pack.extend(2u32.to_be_bytes());
        pack.extend(2u32.to_be_bytes());
        let base_offset = pack.len();
        pack.push(0x36);
        pack.extend(raw_stored(base));
        let delta_offset = pack.len();
        pack.push(0x69);
        pack.push((delta_offset - base_offset) as u8);
        pack.extend(raw_stored(&delta));
        let sum = ObjectFormat::Sha1.hash_bytes(&pack);
        pack.extend(sum.as_bytes().iter().copied());
        let objects = parse_pack(&pack).unwrap();
        assert_eq!(&*objects[1].contents, b"natXYZ!");
        assert_eq!(objects[1].id, ObjectId::blob(b"natXYZ!"));
    }
    #[test]
    fn resolves_ref_delta_whose_base_appears_later() {
        let base = b"native";
        let delta = [6, 7, 0x90, 3, 4, b'X', b'Y', b'Z', b'!'];
        let mut pack = Vector::from(*b"PACK");
        pack.extend(2u32.to_be_bytes());
        pack.extend(2u32.to_be_bytes());
        encode_object_header(7, delta.len(), &mut pack);
        pack.extend(ObjectId::blob(base).as_bytes().iter().copied());
        pack.extend(raw_stored(&delta));
        encode_object_header(3, base.len(), &mut pack);
        pack.extend(raw_stored(base));
        let sum = ObjectFormat::Sha1.hash_bytes(&pack);
        pack.extend(sum.as_bytes().iter().copied());
        let objects = parse_pack(&pack).unwrap();
        assert!(objects.iter().any(|object| &*object.contents == base));
        assert!(objects.iter().any(
            |object| &*object.contents == b"natXYZ!" && object.id == ObjectId::blob(b"natXYZ!")
        ));
    }

    fn parse_reverse_ordered_ref_delta_chain(count: usize) {
        fn append_delta_varint(mut value: usize, output: &mut Vector<u8>) {
            loop {
                let mut byte = (value & 0x7f) as u8;
                value >>= 7;
                if value != 0 {
                    byte |= 0x80;
                }
                output.push(byte);
                if value == 0 {
                    break;
                }
            }
        }
        let format = ObjectFormat::Sha256;
        let mut contents = Vector::new();
        contents.push(Vector::from([b'a']));
        for index in 1..=count {
            let mut next = contents[index - 1].clone();
            next.push((index as u8).wrapping_add(31));
            contents.push(next);
        }
        let mut pack = Vector::from(*b"PACK");
        pack.extend(2u32.to_be_bytes());
        pack.extend(((count + 1) as u32).to_be_bytes());
        for index in (1..=count).rev() {
            let base = &contents[index - 1];
            let result = &contents[index];
            let mut delta = Vector::new();
            append_delta_varint(base.len(), &mut delta);
            append_delta_varint(result.len(), &mut delta);
            delta.extend([0x90, base.len() as u8, 1, result[result.len() - 1]]);
            encode_object_header(7, delta.len(), &mut pack);
            pack.extend(
                ObjectId::blob_with_format(format, base)
                    .as_bytes()
                    .iter()
                    .copied(),
            );
            pack.extend(raw_stored(&delta));
        }
        encode_object_header(3, 1, &mut pack);
        pack.extend(raw_stored(&contents[0]));
        let sum = format.hash_bytes(&pack);
        pack.extend(sum.as_bytes().iter().copied());
        let objects = parse_pack_with_format(&pack, format).unwrap();
        assert_eq!(objects.len(), count + 1);
        assert!(objects.iter().any(|object| {
            object.id == ObjectId::blob_with_format(format, &contents[count])
                && object.contents == contents[count]
        }));
    }

    #[test]
    fn full_buffer_reverse_ref_delta_scale_50() {
        parse_reverse_ordered_ref_delta_chain(50);
    }

    #[test]
    fn full_buffer_reverse_ref_delta_scale_100() {
        parse_reverse_ordered_ref_delta_chain(100);
    }

    #[test]
    fn full_buffer_reverse_ref_delta_scale_200() {
        parse_reverse_ordered_ref_delta_chain(200);
    }

    #[test]
    fn ordinary_packs_share_an_expansion_budget() {
        let format = ObjectFormat::Sha256;
        let pack = encode_pack_with_format(
            &[PackObject {
                id: hash_object(format, ObjectKind::Blob, b"note"),
                kind: ObjectKind::Blob,
                contents: Vector::from(*b"note"),
            }],
            format,
        )
        .unwrap();
        let mut remaining = 7;
        assert!(parse_pack_with_index_bounded(&pack, format, &mut remaining).is_ok());
        assert_eq!(remaining, 3);
        assert!(matches!(
            parse_pack_with_index_bounded(&pack, format, &mut remaining),
            Err(PackError::TooLarge)
        ));
    }

    #[test]
    fn generated_pack_round_trips_large_and_empty_objects() {
        let inputs = Vector::from([
            PackObject {
                id: ObjectId::blob(b""),
                kind: ObjectKind::Blob,
                contents: Vector::new(),
            },
            PackObject {
                id: ObjectId::blob(&[7; 70_000]),
                kind: ObjectKind::Blob,
                contents: Vector::from([7; 70_000]),
            },
        ]);
        let encoded = encode_pack(&inputs).unwrap();
        let decoded = parse_pack(&encoded).unwrap();
        assert_eq!(decoded, inputs);
    }

    #[test]
    fn generated_pack_uses_ofs_delta_for_a_compressible_predecessor() {
        let mut changed = Vector::from([b'a'; 4096]);
        changed[2048] = b'b';
        let inputs = Vector::from([
            PackObject {
                id: ObjectId::blob(&[b'a'; 4096]),
                kind: ObjectKind::Blob,
                contents: Vector::from([b'a'; 4096]),
            },
            PackObject {
                id: ObjectId::blob(&changed),
                kind: ObjectKind::Blob,
                contents: changed,
            },
        ]);
        let encoded = encode_pack(&inputs).unwrap();
        assert_eq!((encoded[12] >> 4) & 7, 3);
        let (_, entries) = parse_pack_with_index(&encoded, ObjectFormat::Sha1).unwrap();
        assert_eq!((encoded[entries[1].offset as usize] >> 4) & 7, 6);
        assert_eq!(parse_pack(&encoded).unwrap(), inputs);
    }

    #[test]
    fn generated_packs_preserve_incrementally_edited_documents() {
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let mut inputs = Vector::new();
            for title in [b"Draft".as_slice(), b"Reviewed", b"Published"] {
                let mut contents = Vector::new();
                contents.extend(title.iter().copied());
                contents.push(b'\n');
                for _ in 0..18 {
                    contents.extend(b"Record the current revision and describe the verified build results.\n".iter().copied());
                }
                inputs.push(PackObject {
                    id: ObjectId::blob_with_format(format, &contents),
                    kind: ObjectKind::Blob,
                    contents,
                });
            }
            let encoded = encode_pack_with_format(&inputs, format).unwrap();
            let (decoded, index) = parse_pack_with_index(&encoded, format).unwrap();
            assert_eq!(decoded, inputs);
            assert!(index.iter().any(|entry| ((encoded[entry.offset as usize] >> 4) & 7) == 6));
        }
    }

    #[test]
    fn sha256_pack_round_trips_with_sha256_trailer() {
        let input = PackObject {
            id: ObjectId::blob_with_format(ObjectFormat::Sha256, b"native"),
            kind: ObjectKind::Blob,
            contents: Vector::from(*b"native"),
        };
        let encoded = encode_pack_with_format(&[input.clone()], ObjectFormat::Sha256).unwrap();
        assert_eq!(
            &encoded[encoded.len() - ObjectFormat::Sha256.hash_len()..],
            ObjectFormat::Sha256
                .hash_bytes(&encoded[..encoded.len() - ObjectFormat::Sha256.hash_len()])
                .as_bytes()
        );
        assert_eq!(
            &*parse_pack_with_format(&encoded, ObjectFormat::Sha256).unwrap(),
            &[input]
        );
        assert_eq!(parse_pack(&encoded), Err(PackError::Checksum));
    }

    #[test]
    fn validated_pack_pass_produces_byte_exact_v2_index_entries() {
        let inputs = [
            PackObject {
                id: ObjectId::blob_with_format(ObjectFormat::Sha256, b"alpha"),
                kind: ObjectKind::Blob,
                contents: Vector::from(*b"alpha"),
            },
            PackObject {
                id: ObjectId::blob_with_format(ObjectFormat::Sha256, b"beta beta beta"),
                kind: ObjectKind::Blob,
                contents: Vector::from(*b"beta beta beta"),
            },
        ];
        let pack = encode_pack_with_format(&inputs, ObjectFormat::Sha256).unwrap();
        let (objects, entries) = parse_pack_with_index(&pack, ObjectFormat::Sha256).unwrap();
        assert_eq!(&objects[..], &inputs);
        assert_eq!(entries.len(), inputs.len());
        assert!(entries[0].offset >= 12 && entries[0].offset < entries[1].offset);
        assert_ne!(entries[0].crc32, entries[1].crc32);
        let trailer = ObjectId::from_bytes(
            ObjectFormat::Sha256,
            &pack[pack.len() - ObjectFormat::Sha256.hash_len()..],
        )
        .unwrap();
        let encoded_index =
            crate::build_pack_index_v2(ObjectFormat::Sha256, &entries, trailer).unwrap();
        let parsed = crate::parse_pack_index_v2(ObjectFormat::Sha256, &encoded_index, 2).unwrap();
        for object in inputs {
            assert!(parsed.find(object.id).is_some());
        }
    }

    #[test]
    fn sha256_ref_delta_uses_full_width_base_id() {
        let base = b"native";
        let delta = [6, 7, 0x90, 3, 4, b'X', b'Y', b'Z', b'!'];
        let base_id = ObjectId::blob_with_format(ObjectFormat::Sha256, base);
        let mut pack = Vector::from(*b"PACK");
        pack.extend(2u32.to_be_bytes());
        pack.extend(2u32.to_be_bytes());
        encode_object_header(7, delta.len(), &mut pack);
        pack.extend(base_id.as_bytes().iter().copied());
        pack.extend(raw_stored(&delta));
        encode_object_header(3, base.len(), &mut pack);
        pack.extend(raw_stored(base));
        let sum = ObjectFormat::Sha256.hash_bytes(&pack);
        pack.extend(sum.as_bytes().iter().copied());
        let objects = parse_pack_with_format(&pack, ObjectFormat::Sha256).unwrap();
        assert!(objects.iter().any(|object| object.id == base_id));
        assert!(objects.iter().any(|object| {
            &*object.contents == b"natXYZ!"
                && object.id == ObjectId::blob_with_format(ObjectFormat::Sha256, b"natXYZ!")
        }));
    }

    #[test]
    fn exact_encoder_rejects_mixed_or_incorrect_ids() {
        let mixed = PackObject {
            id: ObjectId::blob(b"native"),
            kind: ObjectKind::Blob,
            contents: Vector::from(*b"native"),
        };
        assert_eq!(
            encode_pack_with_format(&[mixed], ObjectFormat::Sha256),
            Err(PackError::ObjectId)
        );
        let incorrect = PackObject {
            id: ObjectId::blob_with_format(ObjectFormat::Sha256, b"other"),
            kind: ObjectKind::Blob,
            contents: Vector::from(*b"native"),
        };
        assert_eq!(
            encode_pack_with_format(&[incorrect], ObjectFormat::Sha256),
            Err(PackError::ObjectId)
        );
    }

    struct MeasuringSink {
        bytes: Vector<u8>,
        maximum_write: usize,
    }

    impl PackStreamOutput for MeasuringSink {
        fn write(&mut self, bytes: &[u8]) -> Result<(), PackError> {
            self.maximum_write = self.maximum_write.max(bytes.len());
            self.bytes
                .try_extend_from_slice(bytes)
                .map_err(|_| PackError::TooLarge)
        }
    }

    #[test]
    fn no_delta_stream_is_valid_and_uses_fixed_size_writes() {
        let contents = Vector::from_iter((0..200_000).map(|index| (index % 251) as u8));
        let object = PackObject {
            id: ObjectId::blob_with_format(ObjectFormat::Sha256, &contents),
            kind: ObjectKind::Blob,
            contents,
        };
        let mut sink = MeasuringSink {
            bytes: Vector::new(),
            maximum_write: 0,
        };
        write_pack_without_deltas(&[object.clone()], ObjectFormat::Sha256, &mut sink).unwrap();
        assert!(sink.maximum_write <= u16::MAX as usize);
        assert_eq!(
            parse_pack_with_format(&sink.bytes, ObjectFormat::Sha256).unwrap(),
            &[object][..]
        );
        let trailer = &sink.bytes[sink.bytes.len() - 32..];
        assert_eq!(
            trailer,
            Sha256::digest(&sink.bytes[..sink.bytes.len() - 32])
        );
    }

    #[test]
    fn streaming_large_compressible_object_preserves_hash_and_compresses() {
        let contents: Vector<u8> = core::iter::repeat_n(b'x', 1024 * 1024 + 1).collect();
        let object = PackObject {
            id: ObjectId::blob_with_format(ObjectFormat::Sha256, &contents),
            kind: ObjectKind::Blob,
            contents,
        };
        let mut sink = MeasuringSink {
            bytes: Vector::new(),
            maximum_write: 0,
        };
        write_pack_without_deltas(&[object.clone()], ObjectFormat::Sha256, &mut sink).unwrap();
        assert!(sink.bytes.len() < object.contents.len() / 10);
        assert_eq!(
            parse_pack_with_format(&sink.bytes, ObjectFormat::Sha256).unwrap(),
            &[object][..]
        );
    }

    #[test]
    fn incremental_stream_requires_the_declared_object_count() {
        let object = PackObject {
            id: ObjectId::blob(b"bounded"),
            kind: ObjectKind::Blob,
            contents: Vector::from(*b"bounded"),
        };
        let mut incomplete = MeasuringSink {
            bytes: Vector::new(),
            maximum_write: 0,
        };
        let encoder = PackStreamEncoder::new(1, ObjectFormat::Sha1, &mut incomplete).unwrap();
        assert_eq!(encoder.finish(), Err(PackError::Truncated));

        let mut excessive = MeasuringSink {
            bytes: Vector::new(),
            maximum_write: 0,
        };
        let mut encoder = PackStreamEncoder::new(1, ObjectFormat::Sha1, &mut excessive).unwrap();
        encoder.write_object(&object).unwrap();
        assert_eq!(
            encoder.write_object(&object),
            Err(PackError::TooManyObjects)
        );
        encoder.finish().unwrap();
    }
}
