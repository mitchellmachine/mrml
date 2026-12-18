//! Constant-memory authentication pass for quarantined pack files.

use mrml_runtime::{File, Vector};

use mrml_git_core::{InflateByteReader, inflate_zlib_reader};
use mrml_git_core::ObjectIdMap;
use mrml_git_core::GitObjectHasher;
use crate::{ObjectFormat, ObjectId, ObjectKind, PackError, PackIndexEntry};

const MAX_DELTA_DEPTH: u8 = 50;
const MAX_DELTA_INSTRUCTIONS: u64 = 16 * 1024 * 1024;
const PACK_FILE_READ_BUFFER_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PackFileScan {
    pub(crate) bytes: u64,
    pub(crate) object_count: u32,
    pub(crate) checksum: ObjectId,
}

#[cfg(any(test, feature = "gitd_intake_fixture"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct PackFileAccounting {
    pub(crate) charged_work: u64,
    pub(crate) delta_objects: u64,
    pub(crate) delta_instructions: u64,
    pub(crate) largest_delta_program: u64,
    pub(crate) deepest_delta: u8,
}
pub(crate) struct ValidatedDirectPack {
    pub(crate) objects: mrml_runtime::Vector<(ObjectId, ObjectKind)>,
    pub(crate) entries: mrml_runtime::Vector<PackIndexEntry>,
    pub(crate) expanded_bytes: u64,
    pub(crate) largest_object: u64,
    pub(crate) checksum: ObjectId,
    #[cfg(any(test, feature = "gitd_intake_fixture"))]
    pub(crate) accounting: PackFileAccounting,
}

#[derive(Clone)]
enum DeltaBase {
    Offset(u64),
    Id(ObjectId),
}

#[derive(Clone)]
struct PendingDelta {
    offset: u64,
    payload_offset: u64,
    declared_size: u64,
    base: DeltaBase,
    crc32: u32,
}

#[derive(Clone, Copy)]
struct ResolvedObject {
    offset: Option<u64>,
    id: ObjectId,
    kind: ObjectKind,
    depth: u8,
    crc32: u32,
}

struct FileCursor<'a> {
    file: &'a mut File,
    position: u64,
    data_end: u64,
    work_remaining: u64,
    crc: Option<u32>,
    buffer: [u8; PACK_FILE_READ_BUFFER_BYTES],
    buffer_at: usize,
    buffer_len: usize,
}

impl FileCursor<'_> {
    fn read_protocol_byte(&mut self) -> Result<u8, PackError> {
        self.read_byte().map_err(|_| PackError::Truncated)
    }

    fn start_crc(&mut self) {
        self.crc = Some(0xffff_ffff);
    }

    fn finish_crc(&mut self) -> Result<u32, PackError> {
        self.crc.take().map(|crc| !crc).ok_or(PackError::TooLarge)
    }
}

impl InflateByteReader for FileCursor<'_> {
    fn read_byte(&mut self) -> Result<u8, mrml_git_core::InflateError> {
        if self.position >= self.data_end || self.work_remaining == 0 {
            return Err(mrml_git_core::InflateError::Truncated);
        }
        if self.buffer_at == self.buffer_len {
            let remaining = self
                .data_end
                .checked_sub(self.position)
                .ok_or(mrml_git_core::InflateError::Truncated)?;
            let wanted = usize::try_from(remaining.min(PACK_FILE_READ_BUFFER_BYTES as u64))
                .map_err(|_| mrml_git_core::InflateError::Truncated)?;
            let read = self
                .file
                .read(&mut self.buffer[..wanted])
                .map_err(|_| mrml_git_core::InflateError::Truncated)?;
            if read == 0 || read > wanted {
                return Err(mrml_git_core::InflateError::Truncated);
            }
            self.buffer_at = 0;
            self.buffer_len = read;
        }
        let byte = self.buffer[self.buffer_at];
        self.buffer_at += 1;
        self.position += 1;
        self.work_remaining -= 1;
        if let Some(crc) = &mut self.crc {
            *crc = crc32_update(*crc, byte);
        }
        Ok(byte)
    }

    fn consumed(&self) -> usize {
        usize::try_from(self.position).unwrap_or(usize::MAX)
    }
}

fn crc32_update(mut crc: u32, byte: u8) -> u32 {
    crc ^= u32::from(byte);
    for _ in 0..8 {
        crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
    }
    crc
}

#[allow(dead_code)] // compatibility entry point; production retained-capability callers use an opener
pub(crate) fn scan_pack_file(
    path: &str,
    format: ObjectFormat,
    max_pack_bytes: u64,
    max_objects: u32,
    max_work_units: u64,
) -> Result<PackFileScan, PackError> {
    let mut file = File::open_regular(path).map_err(|_| PackError::Truncated)?;
    scan_open_pack_file(&mut file, format, max_pack_bytes, max_objects, max_work_units)
}

fn scan_open_pack_file(
    file: &mut File,
    format: ObjectFormat,
    max_pack_bytes: u64,
    max_objects: u32,
    max_work_units: u64,
) -> Result<PackFileScan, PackError> {
    let bytes = file.len().map_err(|_| PackError::Truncated)?;
    let hash_len = format.hash_len() as u64;
    let data_bytes = bytes.checked_sub(hash_len).ok_or(PackError::Truncated)?;
    if bytes > max_pack_bytes || data_bytes < 12 || bytes > max_work_units {
        return Err(PackError::TooLarge);
    }

    let mut hash = GitObjectHasher::new(format);
    let mut header = [0u8; 12];
    let mut header_used = 0usize;
    let mut remaining = data_bytes;
    let mut buffer = [0u8; 64 * 1024];
    while remaining != 0 {
        let wanted =
            usize::try_from(remaining.min(buffer.len() as u64)).map_err(|_| PackError::TooLarge)?;
        let read = file
            .read(&mut buffer[..wanted])
            .map_err(|_| PackError::Truncated)?;
        if read == 0 || read > wanted {
            return Err(PackError::Truncated);
        }
        let copy = read.min(header.len() - header_used);
        header[header_used..header_used + copy].copy_from_slice(&buffer[..copy]);
        header_used += copy;
        hash.update(&buffer[..read]);
        remaining = remaining
            .checked_sub(read as u64)
            .ok_or(PackError::TooLarge)?;
    }
    if header_used != header.len() || &header[..4] != b"PACK" {
        return Err(PackError::Signature);
    }
    let version = u32::from_be_bytes(header[4..8].try_into().map_err(|_| PackError::Truncated)?);
    if !matches!(version, 2 | 3) {
        return Err(PackError::Version);
    }
    let object_count =
        u32::from_be_bytes(header[8..12].try_into().map_err(|_| PackError::Truncated)?);
    if object_count == 0 || object_count > max_objects {
        return Err(PackError::TooManyObjects);
    }
    let mut trailer = [0u8; 32];
    file.read_exact(&mut trailer[..format.hash_len()])
        .map_err(|_| PackError::Truncated)?;
    let expected =
        ObjectId::from_bytes(format, &trailer[..format.hash_len()]).ok_or(PackError::ObjectId)?;
    let checksum = hash.finalize();
    if checksum != expected {
        return Err(PackError::Checksum);
    }
    Ok(PackFileScan {
        bytes,
        object_count,
        checksum,
    })
}

/// Validates direct (non-delta) objects from an already authenticated regular
/// file while retaining at most one configured object in memory. Delta types
/// fail closed until the scratch-object resolver is connected.
#[allow(dead_code)] // compatibility entry point for direct-only callers
pub(crate) fn validate_direct_pack_file(
    path: &str,
    format: ObjectFormat,
    max_pack_bytes: u64,
    max_objects: u32,
    max_expanded_bytes: u64,
    max_individual_bytes: u64,
    max_work_units: u64,
) -> Result<ValidatedDirectPack, PackError> {
    validate_direct_pack_file_with_sink(
        path,
        format,
        max_pack_bytes,
        max_objects,
        max_expanded_bytes,
        max_individual_bytes,
        max_work_units,
        |_, _, _| Ok(()),
    )
}

#[allow(dead_code)] // compatibility entry point for direct-only callers
pub(crate) fn validate_direct_pack_file_with_sink<F>(
    path: &str,
    format: ObjectFormat,
    max_pack_bytes: u64,
    max_objects: u32,
    max_expanded_bytes: u64,
    max_individual_bytes: u64,
    max_work_units: u64,
    mut sink: F,
) -> Result<ValidatedDirectPack, PackError>
where
    F: FnMut(ObjectId, ObjectKind, &[u8]) -> Result<(), PackError>,
{
    validate_pack_file_with_bases(
        path,
        format,
        max_pack_bytes,
        max_objects,
        max_expanded_bytes,
        max_individual_bytes,
        max_work_units,
        &mut sink,
        |_, _| Ok(None),
    )
}

/// Validates direct and delta objects without retaining the whole pack. The
/// sink must make accepted objects available to `load_base`; an external base
/// is accepted only after its exact Git object ID is recomputed.
pub(crate) fn validate_pack_file_with_bases<F, B>(
    path: &str,
    format: ObjectFormat,
    max_pack_bytes: u64,
    max_objects: u32,
    max_expanded_bytes: u64,
    max_individual_bytes: u64,
    max_work_units: u64,
    sink: &mut F,
    load_base: B,
) -> Result<ValidatedDirectPack, PackError>
where
    F: FnMut(ObjectId, ObjectKind, &[u8]) -> Result<(), PackError>,
    B: FnMut(ObjectId, u64) -> Result<Option<(ObjectKind, mrml_runtime::Vector<u8>)>, PackError>,
{
    validate_pack_file_with_bases_from_opener(
        || File::open_regular(path).map_err(|_| PackError::Truncated),
        format,
        max_pack_bytes,
        max_objects,
        max_expanded_bytes,
        max_individual_bytes,
        max_work_units,
        sink,
        load_base,
    )
}

pub(crate) fn validate_pack_file_with_bases_from_opener<F, B, O>(
    mut open_pack: O,
    format: ObjectFormat,
    max_pack_bytes: u64,
    max_objects: u32,
    max_expanded_bytes: u64,
    max_individual_bytes: u64,
    max_work_units: u64,
    sink: &mut F,
    mut load_base: B,
) -> Result<ValidatedDirectPack, PackError>
where
    F: FnMut(ObjectId, ObjectKind, &[u8]) -> Result<(), PackError>,
    B: FnMut(ObjectId, u64) -> Result<Option<(ObjectKind, mrml_runtime::Vector<u8>)>, PackError>,
    O: FnMut() -> Result<File, PackError>,
{
    let scan = scan_open_pack_file(
        &mut open_pack()?,
        format,
        max_pack_bytes,
        max_objects,
        max_work_units,
    )?;
    let data_end = checked_replay_end(&scan, format, max_work_units)?;
    let mut replay_file = open_pack()?;
    replay_pack(
        &mut replay_file,
        scan,
        data_end,
        format,
        max_expanded_bytes,
        max_individual_bytes,
        max_work_units,
        sink,
        |id, limit, _| load_base(id, limit),
        |_, offset, data_end, max_output, work_remaining| {
            let mut delta_file = open_pack()?;
            inflate_at(&mut delta_file, offset, data_end, max_output, work_remaining)
        },
    )
}

/// Scans and decodes the same retained regular file, including delta rereads.
/// Private staging and publisher authentication are caller responsibilities.
#[cfg(any(test, feature = "gitd_intake_fixture"))]
pub(crate) fn validate_open_pack_file_with_bases<F, B>(
    file: &mut File,
    format: ObjectFormat,
    max_pack_bytes: u64,
    max_objects: u32,
    max_expanded_bytes: u64,
    max_individual_bytes: u64,
    max_work_units: u64,
    sink: &mut F,
    mut load_base: B,
) -> Result<ValidatedDirectPack, PackError>
where
    F: FnMut(ObjectId, ObjectKind, &[u8]) -> Result<(), PackError>,
    B: FnMut(ObjectId, u64) -> Result<Option<(ObjectKind, mrml_runtime::Vector<u8>)>, PackError>,
{
    validate_open_pack_file_with_metered_bases(
        file, format, max_pack_bytes, max_objects, max_expanded_bytes,
        max_individual_bytes, max_work_units, None, sink, |id, limit, _| load_base(id, limit),
    )
}

/// A staged base loader can charge its actual extra reads and hashing to the
/// same remaining decoder allowance before accessing scratch.
#[cfg(any(test, feature = "gitd_intake_fixture", feature = "gitd_offline_graph_fixture"))]
pub(crate) fn validate_open_pack_file_with_metered_bases<F, B>(
    file: &mut File,
    format: ObjectFormat,
    max_pack_bytes: u64,
    max_objects: u32,
    max_expanded_bytes: u64,
    max_individual_bytes: u64,
    max_work_units: u64,
    decode_remaining: Option<&mut u64>,
    sink: &mut F,
    load_base: B,
) -> Result<ValidatedDirectPack, PackError>
where
    F: FnMut(ObjectId, ObjectKind, &[u8]) -> Result<(), PackError>,
    B: FnMut(ObjectId, u64, &mut u64) -> Result<Option<(ObjectKind, mrml_runtime::Vector<u8>)>, PackError>,
{
    file.seek(0).map_err(|_| PackError::Truncated)?;
    let scan = scan_open_pack_file(
        file,
        format,
        max_pack_bytes,
        max_objects,
        max_work_units,
    )?;
    let data_end = checked_replay_end(&scan, format, max_work_units)?;
    replay_pack_with_decode_budget(
        file, scan, data_end, format, max_expanded_bytes, max_individual_bytes, max_work_units,
        decode_remaining, sink, load_base, inflate_at,
    )
}

fn checked_replay_end(
    scan: &PackFileScan,
    format: ObjectFormat,
    max_work_units: u64,
) -> Result<u64, PackError> {
    let data_end = scan.bytes.checked_sub(format.hash_len() as u64).ok_or(PackError::Truncated)?;
    let minimum_work = scan.bytes.checked_add(data_end).ok_or(PackError::TooLarge)?;
    if minimum_work > max_work_units {
        return Err(PackError::TooLarge);
    }
    Ok(data_end)
}

fn replay_pack<F, B, D>(
    file: &mut File,
    scan: PackFileScan,
    data_end: u64,
    format: ObjectFormat,
    max_expanded_bytes: u64,
    max_individual_bytes: u64,
    max_work_units: u64,
    sink: &mut F,
    load_base: B,
    inflate_delta: D,
) -> Result<ValidatedDirectPack, PackError>
where
    F: FnMut(ObjectId, ObjectKind, &[u8]) -> Result<(), PackError>,
    B: FnMut(ObjectId, u64, &mut u64) -> Result<Option<(ObjectKind, mrml_runtime::Vector<u8>)>, PackError>,
    D: FnMut(&mut File, u64, u64, u64, &mut u64) -> Result<mrml_runtime::Vector<u8>, PackError>,
{
    replay_pack_with_decode_budget(
        file, scan, data_end, format, max_expanded_bytes, max_individual_bytes, max_work_units,
        None, sink, load_base, inflate_delta,
    )
}

fn replay_pack_with_decode_budget<F, B, D>(
    file: &mut File,
    scan: PackFileScan,
    data_end: u64,
    format: ObjectFormat,
    max_expanded_bytes: u64,
    max_individual_bytes: u64,
    max_work_units: u64,
    mut decode_remaining: Option<&mut u64>,
    sink: &mut F,
    mut load_base: B,
    mut inflate_delta: D,
) -> Result<ValidatedDirectPack, PackError>
where
    F: FnMut(ObjectId, ObjectKind, &[u8]) -> Result<(), PackError>,
    B: FnMut(ObjectId, u64, &mut u64) -> Result<Option<(ObjectKind, mrml_runtime::Vector<u8>)>, PackError>,
    D: FnMut(&mut File, u64, u64, u64, &mut u64) -> Result<mrml_runtime::Vector<u8>, PackError>,
{
    file.seek(12).map_err(|_| PackError::Truncated)?;
    let mut cursor = FileCursor {
        file,
        position: 12,
        data_end,
        work_remaining: max_work_units - scan.bytes - 12,
        crc: None,
        buffer: [0; PACK_FILE_READ_BUFFER_BYTES],
        buffer_at: 0,
        buffer_len: 0,
    };
    let mut resolved = mrml_runtime::Vector::new();
    let mut pending = mrml_runtime::Vector::new();
    let mut object_offsets = mrml_runtime::Vector::new();
    resolved
        .try_reserve_exact(scan.object_count as usize)
        .map_err(|_| PackError::TooLarge)?;
    pending
        .try_reserve_exact(scan.object_count as usize)
        .map_err(|_| PackError::TooLarge)?;
    object_offsets
        .try_reserve_exact(scan.object_count as usize)
        .map_err(|_| PackError::TooLarge)?;
    let mut expanded_bytes = 0u64;
    let mut largest_object = 0u64;
    for _ in 0..scan.object_count {
        let offset = cursor.position;
        object_offsets.push(offset);
        cursor.start_crc();
        let first = cursor.read_protocol_byte()?;
        let object_type = (first >> 4) & 7;
        let mut size = u64::from(first & 15);
        let mut shift = 4u32;
        let mut header = first;
        while header & 0x80 != 0 {
            header = cursor.read_protocol_byte()?;
            if shift >= 64 {
                return Err(PackError::TooLarge);
            }
            size |= u64::from(header & 0x7f)
                .checked_shl(shift)
                .ok_or(PackError::TooLarge)?;
            shift += 7;
        }
        let base = match object_type {
            1..=4 => None,
            6 => {
                let mut byte = cursor.read_protocol_byte()?;
                let mut distance = u64::from(byte & 0x7f);
                while byte & 0x80 != 0 {
                    byte = cursor.read_protocol_byte()?;
                    distance = distance
                        .checked_add(1)
                        .and_then(|value| value.checked_shl(7))
                        .and_then(|value| value.checked_add(u64::from(byte & 0x7f)))
                        .ok_or(PackError::Delta)?;
                }
                Some(DeltaBase::Offset(
                    offset.checked_sub(distance).ok_or(PackError::Delta)?,
                ))
            }
            7 => {
                let mut bytes = [0u8; 32];
                for byte in &mut bytes[..format.hash_len()] {
                    *byte = cursor.read_protocol_byte()?;
                }
                Some(DeltaBase::Id(
                    ObjectId::from_bytes(format, &bytes[..format.hash_len()])
                        .ok_or(PackError::ObjectId)?,
                ))
            }
            _ => return Err(PackError::ObjectType),
        };
        if size > max_individual_bytes {
            return Err(PackError::TooLarge);
        }
        // Charge each representation once. A delta's resolution reread
        // still consumes the separate decoder work allowance.
        let inflate_limit = if let Some(remaining) = decode_remaining.as_deref_mut() {
            debit_decode_bytes(remaining, size)?;
            size
        } else {
            max_individual_bytes
        };
        let payload_offset = cursor.position;
        let contents = inflate_zlib_reader(
            &mut cursor,
            usize::try_from(inflate_limit).map_err(|_| PackError::TooLarge)?,
        )
        .map_err(|_| PackError::Compression)?;
        if contents.len() as u64 != size {
            return Err(PackError::TooLarge);
        }
        if contents.len() as u64 > cursor.work_remaining {
            return Err(PackError::TooLarge);
        }
        cursor.work_remaining -= contents.len() as u64;
        let crc32 = cursor.finish_crc()?;
        if let Some(base) = base {
            pending.push(PendingDelta {
                offset,
                payload_offset,
                declared_size: size,
                base,
                crc32,
            });
        } else {
            let kind = match object_type {
                1 => ObjectKind::Commit,
                2 => ObjectKind::Tree,
                3 => ObjectKind::Blob,
                4 => ObjectKind::Tag,
                _ => return Err(PackError::ObjectType),
            };
            expanded_bytes = charge_expanded(expanded_bytes, size, max_expanded_bytes)?;
            largest_object = largest_object.max(size);
            let id = hash_object(format, kind, &contents);
            sink(id, kind, &contents)?;
            resolved.push(ResolvedObject {
                offset: Some(offset),
                id,
                kind,
                depth: 0,
                crc32,
            });
        }
    }
    if cursor.position != cursor.data_end {
        return Err(PackError::TrailingData);
    }
    let mut work_remaining = cursor.work_remaining;
    let mut resolved_by_id =
        ObjectIdMap::new(scan.object_count as usize).map_err(|_| PackError::TooLarge)?;
    let mut resolved_by_offset = Vector::new();
    resolved_by_offset
        .try_reserve_exact(object_offsets.len())
        .map_err(|_| PackError::TooLarge)?;
    resolved_by_offset.resize(object_offsets.len(), None);
    for object in &resolved {
        let offset = object.offset.ok_or(PackError::Delta)?;
        let slot = object_offsets
            .binary_search(&offset)
            .map_err(|_| PackError::Delta)?;
        resolved_by_offset[slot] = Some(*object);
        resolved_by_id
            .try_insert(object.id, *object)
            .map_err(|_| PackError::ObjectId)?;
    }

    let mut waiting_ids = Vector::new();
    let mut waiting_offsets = Vector::new();
    let mut ready = Vector::new();
    waiting_ids
        .try_reserve_exact(pending.len())
        .map_err(|_| PackError::TooLarge)?;
    waiting_offsets
        .try_reserve_exact(pending.len())
        .map_err(|_| PackError::TooLarge)?;
    ready
        .try_reserve_exact(pending.len())
        .map_err(|_| PackError::TooLarge)?;
    for (index, delta) in pending.iter().enumerate() {
        charge_work(&mut work_remaining, 1)?;
        match delta.base {
            DeltaBase::Offset(offset) => waiting_offsets.push((offset, index)),
            DeltaBase::Id(id) => waiting_ids.push((id, index)),
        }
        ready.push(index);
    }
    waiting_ids.sort_unstable_by_key(|entry| entry.0);
    waiting_offsets.sort_unstable_by_key(|entry| entry.0);
    let mut pending: Vector<Option<PendingDelta>> = pending.into_iter().map(Some).collect();
    let mut resolved_delta_count = 0usize;
    #[cfg(any(test, feature = "gitd_intake_fixture"))]
    let mut accounting = PackFileAccounting::default();

    while let Some(index) = ready.pop() {
        let Some(delta) = pending[index].clone() else {
            continue;
        };
        charge_work(&mut work_remaining, 1)?;
        let known = match delta.base {
            DeltaBase::Offset(base_offset) => object_offsets
                .binary_search(&base_offset)
                .ok()
                .and_then(|slot| resolved_by_offset[slot]),
            DeltaBase::Id(id) => resolved_by_id.get(&id),
        };
        let (base_meta, base_contents) = if let Some(object) = known {
            let contents =
                load_base(object.id, max_individual_bytes, &mut work_remaining)?.ok_or(PackError::MissingBase)?;
            if contents.0 != object.kind {
                return Err(PackError::ObjectId);
            }
            (object, contents.1)
        } else if let DeltaBase::Id(id) = delta.base {
            let Some((kind, contents)) = load_base(id, max_individual_bytes, &mut work_remaining)? else {
                continue;
            };
            if hash_object(format, kind, &contents) != id {
                return Err(PackError::ObjectId);
            }
            (
                ResolvedObject {
                    offset: None,
                    id,
                    kind,
                    depth: 0,
                    crc32: 0,
                },
                contents,
            )
        } else {
            continue;
        };
        let depth = base_meta.depth.checked_add(1).ok_or(PackError::Delta)?;
        if depth > MAX_DELTA_DEPTH {
            return Err(PackError::Delta);
        }
        let program = inflate_delta(
            cursor.file,
            delta.payload_offset,
            cursor.data_end,
            max_individual_bytes,
            &mut work_remaining,
        )?;
        if program.len() as u64 != delta.declared_size {
            return Err(PackError::TooLarge);
        }
        let output_limit = decode_remaining.as_deref()
            .map_or(max_individual_bytes, |remaining| max_individual_bytes.min(*remaining));
        let (contents, _instructions) = apply_delta_bounded(
            &base_contents,
            &program,
            output_limit,
            &mut work_remaining,
        )?;
        if let Some(remaining) = decode_remaining.as_deref_mut() {
            debit_decode_bytes(remaining, contents.len() as u64)?;
        }
        #[cfg(any(test, feature = "gitd_intake_fixture"))]
        {
            accounting.delta_instructions = accounting.delta_instructions
                .checked_add(_instructions).ok_or(PackError::TooLarge)?;
            accounting.largest_delta_program = accounting.largest_delta_program.max(delta.declared_size);
            accounting.deepest_delta = accounting.deepest_delta.max(depth);
        }
        let size = contents.len() as u64;
        expanded_bytes = charge_expanded(expanded_bytes, size, max_expanded_bytes)?;
        largest_object = largest_object.max(size);
        let id = hash_object(format, base_meta.kind, &contents);
        sink(id, base_meta.kind, &contents)?;
        let object = ResolvedObject {
            offset: Some(delta.offset),
            id,
            kind: base_meta.kind,
            depth,
            crc32: delta.crc32,
        };
        let slot = object_offsets
            .binary_search(&delta.offset)
            .map_err(|_| PackError::Delta)?;
        resolved_by_offset[slot] = Some(object);
        resolved_by_id
            .try_insert(id, object)
            .map_err(|_| PackError::ObjectId)?;
        resolved.push(object);
        pending[index] = None;
        resolved_delta_count += 1;
        enqueue_waiting(
            &waiting_offsets,
            &delta.offset,
            &mut ready,
            &mut work_remaining,
        )?;
        enqueue_waiting(&waiting_ids, &id, &mut ready, &mut work_remaining)?;
    }
    if resolved_delta_count != pending.len() {
        return Err(PackError::MissingBase);
    }
    resolved.sort_unstable_by_key(|object| object.offset.unwrap_or(u64::MAX));
    let mut objects = mrml_runtime::Vector::new();
    let mut entries = mrml_runtime::Vector::new();
    for object in resolved.iter().filter(|object| object.offset.is_some()) {
        let offset = object.offset.ok_or(PackError::Delta)?;
        objects.push((object.id, object.kind));
        entries.push(PackIndexEntry {
            id: object.id,
            crc32: object.crc32,
            offset,
        });
    }
    #[cfg(any(test, feature = "gitd_intake_fixture"))]
    {
        accounting.charged_work = max_work_units.checked_sub(work_remaining).ok_or(PackError::TooLarge)?;
        accounting.delta_objects = u64::try_from(resolved_delta_count).map_err(|_| PackError::TooLarge)?;
    }
    Ok(ValidatedDirectPack {
        objects,
        entries,
        expanded_bytes,
        largest_object,
        checksum: scan.checksum,
        #[cfg(any(test, feature = "gitd_intake_fixture"))]
        accounting,
    })
}

fn charge_work(remaining: &mut u64, amount: u64) -> Result<(), PackError> {
    *remaining = remaining.checked_sub(amount).ok_or(PackError::TooLarge)?;
    Ok(())
}

fn enqueue_waiting<K: Ord>(
    waiting: &[(K, usize)],
    key: &K,
    ready: &mut Vector<usize>,
    work_remaining: &mut u64,
) -> Result<(), PackError> {
    let start = waiting.partition_point(|(candidate, _)| candidate < key);
    let end = waiting.partition_point(|(candidate, _)| candidate <= key);
    for (_, index) in &waiting[start..end] {
        charge_work(work_remaining, 1)?;
        ready.push(*index);
    }
    Ok(())
}

fn debit_decode_bytes(remaining: &mut u64, amount: u64) -> Result<(), PackError> {
    *remaining = remaining.checked_sub(amount).ok_or(PackError::TooLarge)?;
    Ok(())
}

fn charge_expanded(current: u64, amount: u64, limit: u64) -> Result<u64, PackError> {
    current
        .checked_add(amount)
        .filter(|total| *total <= limit)
        .ok_or(PackError::TooLarge)
}

fn hash_object(format: ObjectFormat, kind: ObjectKind, contents: &[u8]) -> ObjectId {
    let header = mrml_runtime::mrml_format!("{} {}\0", kind.name(), contents.len());
    let mut hash = GitObjectHasher::new(format);
    hash.update(header.as_bytes());
    hash.update(contents);
    hash.finalize()
}

fn inflate_at(
    file: &mut File,
    offset: u64,
    data_end: u64,
    max_output: u64,
    work_remaining: &mut u64,
) -> Result<mrml_runtime::Vector<u8>, PackError> {
    let mut cursor = FileCursor {
        file,
        position: offset,
        data_end,
        work_remaining: *work_remaining,
        crc: None,
        buffer: [0; PACK_FILE_READ_BUFFER_BYTES],
        buffer_at: 0,
        buffer_len: 0,
    };
    cursor.file.seek(offset).map_err(|_| PackError::Truncated)?;
    let output = inflate_zlib_reader(
        &mut cursor,
        usize::try_from(max_output).map_err(|_| PackError::TooLarge)?,
    )
    .map_err(|_| PackError::Compression)?;
    *work_remaining = cursor.work_remaining;
    Ok(output)
}

fn delta_varint(source: &[u8], cursor: &mut usize) -> Result<u64, PackError> {
    let mut value = 0u64;
    let mut shift = 0u32;
    loop {
        let byte = *source.get(*cursor).ok_or(PackError::Truncated)?;
        *cursor = cursor.checked_add(1).ok_or(PackError::Delta)?;
        value |= u64::from(byte & 0x7f)
            .checked_shl(shift)
            .ok_or(PackError::Delta)?;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift = shift.checked_add(7).ok_or(PackError::Delta)?;
        if shift >= 64 {
            return Err(PackError::Delta);
        }
    }
}

fn apply_delta_bounded(
    base: &[u8],
    delta: &[u8],
    max_output: u64,
    work_remaining: &mut u64,
) -> Result<(mrml_runtime::Vector<u8>, u64), PackError> {
    let mut cursor = 0usize;
    if delta_varint(delta, &mut cursor)? != base.len() as u64 {
        return Err(PackError::Delta);
    }
    let result_size = delta_varint(delta, &mut cursor)?;
    if result_size > max_output {
        return Err(PackError::TooLarge);
    }
    let mut output = mrml_runtime::Vector::new();
    output
        .try_reserve_exact(usize::try_from(result_size).map_err(|_| PackError::TooLarge)?)
        .map_err(|_| PackError::TooLarge)?;
    let instructions = walk_delta_operations(delta, cursor, work_remaining, |op, work| {
        let bytes = match op {
            DeltaOperation::Copy(range) => base.get(range).ok_or(PackError::Delta)?,
            DeltaOperation::Insert(bytes) => bytes,
        };
        append_delta_output(&mut output, bytes, result_size, work)
    })?;
    if output.len() as u64 != result_size {
        return Err(PackError::Delta);
    }
    Ok((output, instructions))
}

enum DeltaOperation<'a> {
    Copy(core::ops::Range<usize>),
    Insert(&'a [u8]),
}

fn walk_delta_operations<'a>(
    delta: &'a [u8],
    mut cursor: usize,
    work_remaining: &mut u64,
    mut emit: impl FnMut(DeltaOperation<'a>, &mut u64) -> Result<(), PackError>,
) -> Result<u64, PackError> {
    let mut instructions = 0u64;
    while cursor < delta.len() {
        instructions = instructions.checked_add(1).ok_or(PackError::TooLarge)?;
        if instructions > MAX_DELTA_INSTRUCTIONS || *work_remaining == 0 {
            return Err(PackError::TooLarge);
        }
        *work_remaining -= 1;
        let opcode = delta[cursor];
        cursor += 1;
        if opcode & 0x80 != 0 {
            let mut offset = 0usize;
            let mut size = 0usize;
            for bit in 0..4 {
                if opcode & (1 << bit) != 0 {
                    offset |=
                        usize::from(*delta.get(cursor).ok_or(PackError::Truncated)?) << (bit * 8);
                    cursor += 1;
                }
            }
            for bit in 0..3 {
                if opcode & (0x10 << bit) != 0 {
                    size |=
                        usize::from(*delta.get(cursor).ok_or(PackError::Truncated)?) << (bit * 8);
                    cursor += 1;
                }
            }
            if size == 0 {
                size = 65_536;
            }
            let end = offset.checked_add(size).ok_or(PackError::Delta)?;
            emit(DeltaOperation::Copy(offset..end), work_remaining)?;
        } else if opcode != 0 {
            let size = usize::from(opcode);
            let end = cursor.checked_add(size).ok_or(PackError::Delta)?;
            let slice = delta.get(cursor..end).ok_or(PackError::Truncated)?;
            emit(DeltaOperation::Insert(slice), work_remaining)?;
            cursor = end;
        } else {
            return Err(PackError::Delta);
        }
    }
    Ok(instructions)
}

fn append_delta_output(
    output: &mut mrml_runtime::Vector<u8>,
    bytes: &[u8],
    result_size: u64,
    work_remaining: &mut u64,
) -> Result<(), PackError> {
    let next = output
        .len()
        .checked_add(bytes.len())
        .ok_or(PackError::Delta)?;
    if next as u64 > result_size || bytes.len() as u64 > *work_remaining {
        return Err(PackError::TooLarge);
    }
    output
        .try_extend_from_slice(bytes)
        .map_err(|_| PackError::TooLarge)?;
    *work_remaining -= bytes.len() as u64;
    Ok(())
}

#[cfg(test)]
mod tests {
    use core::cell::RefCell;
    use mrml_runtime::{Vector, join_path};

    use super::*;
    use crate::{ObjectKind, PackObject, encode_pack_with_format};

    #[cfg(feature = "direct_id_fixture")]
    #[test]
    fn direct_id_fixture_uses_real_pack_cursor() {
        fn verify(
            file: &mut File, work: u64, expanded: usize, charged: &mut u64,
        ) -> Result<ObjectId, PackError> {
            let format = ObjectFormat::Sha1;
            file.seek(0).map_err(|_| PackError::Truncated)?;
            let scan = scan_open_pack_file(file, format, 333, 1, work)?;
            if scan.bytes != 333 || scan.object_count != 1 {
                return Err(PackError::TooLarge);
            }
            let data_end = checked_replay_end(&scan, format, work)?;
            file.seek(12).map_err(|_| PackError::Truncated)?;
            let mut cursor = FileCursor {
                file, position: 12, data_end, work_remaining: work - scan.bytes - 12,
                crc: None, buffer: [0; PACK_FILE_READ_BUFFER_BYTES], buffer_at: 0, buffer_len: 0,
            };

            cursor.start_crc();
            let mut byte = cursor.read_protocol_byte()?;
            if (byte >> 4) & 7 != 3 {
                return Err(PackError::ObjectType);
            }
            let mut size = usize::from(byte & 15);
            let mut shift = 4;
            while byte & 0x80 != 0 {
                byte = cursor.read_protocol_byte()?;
                if shift >= usize::BITS {
                    return Err(PackError::TooLarge);
                }
                size |= usize::from(byte & 0x7f).checked_shl(shift).ok_or(PackError::TooLarge)?;
                shift += 7;
            }
            if size != 98_304 {
                return Err(PackError::TooLarge);
            }
            let mut remaining = expanded;
            let id = mrml_git_core::hash_non_delta_payload(
                &mut cursor, format, ObjectKind::Blob, size, &mut remaining, |cursor, count| {
                    cursor.work_remaining = cursor.work_remaining.checked_sub(count as u64)
                        .ok_or(PackError::TooLarge)?;
                    if cursor.finish_crc()? != 0x6ef0_4b37 {
                        return Err(PackError::Checksum);
                    }
                    charge_expanded(0, count as u64, expanded as u64)?;
                    if cursor.position != data_end {
                        return Err(PackError::TrailingData);
                    }
                    Ok(())
                },
            )?;
            assert_eq!(remaining, expanded - size);
            assert_eq!(cursor.position, 313);
            *charged = work - cursor.work_remaining;
            Ok(id)
        }

        let path = mrml_runtime::environment_variable("MRML_DIRECT_ID_FIXTURE_PACK")
            .expect("path to the retained stock Git pack");
        let mut file = File::open_regular(&path).unwrap();
        let expected = ObjectId::parse_for(ObjectFormat::Sha1, "22f2a621b24c764d1deb6124d1335c676c34df0e").unwrap();
        let mut charged = 0;
        assert_eq!(verify(&mut file, 100_000, 98_304, &mut charged), Ok(expected));
        let exact = charged;
        assert_eq!(verify(&mut file, exact, 98_304, &mut charged), Ok(expected));
        assert_eq!(charged, exact);
        charged = 0;
        assert_eq!(verify(&mut file, exact - 1, 98_304, &mut charged), Err(PackError::TooLarge));
        assert_eq!(verify(&mut file, exact, 98_303, &mut charged), Err(PackError::TooLarge));
        assert_eq!(charged, 0);
        mrml_runtime::mrml_println!("direct ID {expected}; consumed entry 301 bytes; decoded 98304; CRC 6ef04b37; charged work {exact}; both one-short limits refused");
    }

    #[cfg(feature = "direct_id_fixture")]
    #[test]
    fn selected_ref_fixture_hashes_metered_snapshot_chunks() {
        use mrml_git_core::GitObjectHasher;
        let dir = mrml_runtime::environment_variable("MRML_SELECTED_REF_FIXTURE_DIR").unwrap();
        let base = mrml_runtime::read_file_bounded(&join_path(&dir, "base.commit"), 947).unwrap();
        let format = ObjectFormat::Sha1;
        let base_id = ObjectId::parse_for(format, "27ade3510ec24a3b5826b57ded62c8cd88fc58d4").unwrap();
        let expected = ObjectId::parse_for(format, "5ddbb913602f48c1d64bbc48316e1647b287f03f").unwrap();
        assert_eq!(hash_object(format, ObjectKind::Commit, &base), base_id);

        // Only the retained 400-byte entry is admitted to this fixture.
        let mut file = File::open_regular(&join_path(&dir, "selected.entry")).unwrap();
        let mut cursor = FileCursor {
            file: &mut file, position: 0, data_end: 400, work_remaining: 400, crc: None,
            buffer: [0; PACK_FILE_READ_BUFFER_BYTES], buffer_at: 0, buffer_len: 0,
        };
        cursor.start_crc();
        assert_eq!(cursor.read_protocol_byte(), Ok(0xff));
        assert_eq!(cursor.read_protocol_byte(), Ok(0x19));
        let mut named_base = [0; 20];
        for byte in &mut named_base {
            *byte = cursor.read_protocol_byte().unwrap();
        }
        assert_eq!(&named_base[..], base_id.as_bytes());
        let program = inflate_zlib_reader(&mut cursor, 415).unwrap();
        assert_eq!(program.len(), 415);
        assert_eq!(cursor.position, 400);
        assert_eq!(cursor.work_remaining, 0);
        assert_eq!(cursor.finish_crc(), Ok(0xd7b6_db22));

        // Immutable in-memory fixture snapshot only. The live file owner
        // contract is deliberately outside this proof.
        let run = |mut read_allowance: u64| -> Result<(ObjectId, u64, u64), PackError> {
            let mut at = 0;
            assert_eq!(delta_varint(&program, &mut at)?, base.len() as u64);
            let result_len = delta_varint(&program, &mut at)?;
            assert_eq!(result_len, 934);
            let mut hash = GitObjectHasher::new(format);
            hash.update(b"commit 934\0");
            let mut work = 4096;
            let mut emitted = 0u64;
            let mut read = 0u64;
            let mut scratch = [0; 64];
            walk_delta_operations(&program, at, &mut work, |op, work| {
                let (bytes, copy) = match op {
                    DeltaOperation::Copy(range) => (base.get(range).ok_or(PackError::Delta)?, true),
                    DeltaOperation::Insert(bytes) => (bytes, false),
                };
                let next = emitted.checked_add(bytes.len() as u64).ok_or(PackError::TooLarge)?;
                if next > result_len {
                    return Err(PackError::TooLarge);
                }
                charge_work(work, bytes.len() as u64)?;
                if copy {
                    for part in bytes.chunks(scratch.len()) {
                        let len = part.len() as u64;
                        charge_work(&mut read_allowance, len)?;
                        charge_work(work, len)?;
                        scratch[..part.len()].copy_from_slice(part);
                        hash.update(&scratch[..part.len()]);
                        read += len;
                    }
                } else {
                    hash.update(bytes);
                }
                emitted = next;
                Ok(())
            })?;
            if emitted != result_len {
                return Err(PackError::Delta);
            }
            Ok((hash.finalize(), read, 4096 - work))
        };

        let (id, exact, work) = run(947).unwrap();
        assert_eq!(id, expected);
        assert!(exact > 0);
        assert_eq!(run(exact), Ok((expected, exact, work)));
        assert_eq!(run(exact - 1), Err(PackError::TooLarge));
        mrml_runtime::mrml_println!("selected REF {id}; copied {exact} bytes; delta work {work}; one-short refused");
    }

    fn stored(source: &[u8]) -> Vector<u8> {
        let mut output = Vector::from([0x78, 0x01]);
        output.push(1);
        output.extend((source.len() as u16).to_le_bytes());
        output.extend((!(source.len() as u16)).to_le_bytes());
        output.extend(source.iter().copied());
        let mut a = 1u32;
        let mut b = 0u32;
        for byte in source {
            a = (a + u32::from(*byte)) % 65_521;
            b = (b + a) % 65_521;
        }
        output.extend((b << 16 | a).to_be_bytes());
        output
    }

    fn header(kind: u8, mut size: usize, output: &mut Vector<u8>) {
        let mut first = kind << 4 | (size as u8 & 15);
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

    fn finish(mut pack: Vector<u8>, format: ObjectFormat) -> Vector<u8> {
        let checksum = format.hash_bytes(&pack);
        pack.extend(checksum.as_bytes().iter().copied());
        pack
    }

    #[test]
    fn constant_memory_scan_authenticates_both_git_formats() {
        let root = join_path(
            &mrml_runtime::temporary_directory(),
            &mrml_runtime::mrml_format!("mrml-pack-scan-{}", mrml_runtime::process_id()),
        );
        let _ = mrml_runtime::remove_dir_all(&root);
        mrml_runtime::create_dir_all(&root).unwrap();
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let object = PackObject {
                id: ObjectId::blob_with_format(format, b"streamed scan"),
                kind: ObjectKind::Blob,
                contents: Vector::from(*b"streamed scan"),
            };
            let mut pack = encode_pack_with_format(&[object], format).unwrap();
            let path = join_path(&root, format.name());
            mrml_runtime::write_file(&path, &pack).unwrap();
            let scan =
                scan_pack_file(&path, format, pack.len() as u64, 1, pack.len() as u64).unwrap();
            assert_eq!(scan.bytes, pack.len() as u64);
            assert_eq!(scan.object_count, 1);
            let validated = validate_direct_pack_file(
                &path,
                format,
                pack.len() as u64,
                1,
                1024,
                1024,
                pack.len() as u64 * 2 + 1024,
            )
            .unwrap();
            assert_eq!(
                &*validated.objects,
                &[(
                    ObjectId::blob_with_format(format, b"streamed scan"),
                    ObjectKind::Blob
                )]
            );
            assert_eq!(validated.entries.len(), 1);
            assert_eq!(validated.expanded_bytes, 13);
            assert_eq!(validated.largest_object, 13);
            assert_eq!(validated.checksum, scan.checksum);

            #[cfg(target_os = "linux")]
            let directory = mrml_runtime::DirectoryCapability::open_root(&root).unwrap();
            #[cfg(target_os = "linux")]
            let open_pack = || {
                directory
                    .open_regular(format.name())
                    .map_err(|_| PackError::Truncated)
            };
            #[cfg(windows)]
            let open_pack = || File::open_regular(&path).map_err(|_| PackError::Truncated);
            let capability_validated = validate_pack_file_with_bases_from_opener(
                open_pack,
                format,
                pack.len() as u64,
                1,
                1024,
                1024,
                pack.len() as u64 * 2 + 1024,
                &mut |_, _, _| Ok(()),
                |_, _| Ok(None),
            )
            .unwrap();
            assert_eq!(capability_validated.checksum, scan.checksum);

            let last = pack.len() - 1;
            pack[last] ^= 1;
            mrml_runtime::write_file(&path, &pack).unwrap();
            assert_eq!(
                scan_pack_file(&path, format, pack.len() as u64, 1, pack.len() as u64),
                Err(PackError::Checksum)
            );
        }
        mrml_runtime::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn staged_pack_index_matches_legacy_in_both_formats() {
        struct OwnedStage(mrml_runtime::Text);
        impl Drop for OwnedStage {
            fn drop(&mut self) {
                let _ = mrml_runtime::remove_dir_all(&self.0);
            }
        }

        let root = join_path(
            &mrml_runtime::temporary_directory(),
            &mrml_runtime::mrml_format!("mrml-staged-index-{}", mrml_runtime::process_id()),
        );
        mrml_runtime::create_new_directory(&root).unwrap();
        let stage = OwnedStage(root);
        let blob = b"streamed scan";
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let tree = hash_object(format, ObjectKind::Tree, b"");
            if format == ObjectFormat::Sha1 {
                assert_eq!(tree.to_hex().as_str(), "4b825dc642cb6eb9a060e54bf8d69288fbee4904");
            }
            let blob_id = ObjectId::blob_with_format(format, blob);
            let pack = encode_pack_with_format(
                &[
                    PackObject { id: tree, kind: ObjectKind::Tree, contents: Vector::new() },
                    PackObject { id: blob_id, kind: ObjectKind::Blob, contents: Vector::from(*blob) },
                ],
                format,
            )
            .unwrap();
            let path = join_path(&stage.0, format.name());
            let mut writer = File::create_new(&path).unwrap();
            writer.write_all(&pack).unwrap();
            writer.sync().unwrap();
            drop(writer);

            // The fixture pins the whole staged file independently of its Git
            // trailer. Publisher signature and ref admission belong to Gitd.
            let expected = ObjectFormat::Sha256.hash_bytes(&pack);
            let raw = pack.len() as u64;
            let expanded = blob.len() as u64;
            let work = raw * 2 + expanded;
            let validate = |case, raw_limit, object_limit, expanded_limit, work_limit| {
                let scratch = join_path(&stage.0, case);
                mrml_runtime::create_new_directory(&scratch).unwrap();
                let mut scratch_bytes = expanded + 2;
                let result = validate_pack_file_with_bases_from_opener(
                    || {
                        let mut file = File::open_regular(&path).map_err(|_| PackError::Truncated)?;
                        if file.len().map_err(|_| PackError::Truncated)? != raw {
                            return Err(PackError::Checksum);
                        }
                        let mut hash = GitObjectHasher::new(ObjectFormat::Sha256);
                        let mut remaining = raw;
                        let mut buffer = [0u8; 64];
                        while remaining != 0 {
                            let amount = remaining.min(buffer.len() as u64) as usize;
                            file.read_exact(&mut buffer[..amount])
                                .map_err(|_| PackError::Truncated)?;
                            hash.update(&buffer[..amount]);
                            remaining -= amount as u64;
                        }
                        if hash.finalize() != expected {
                            return Err(PackError::Checksum);
                        }
                        file.seek(0).map_err(|_| PackError::Truncated)?;
                        Ok(file)
                    },
                    format,
                    raw_limit,
                    object_limit,
                    expanded_limit,
                    expanded,
                    work_limit,
                    &mut |id, kind, bytes| {
                        crate::arrival_pack::write_scratch_object(&scratch, id, kind, bytes, &mut scratch_bytes)
                            .map_err(|_| PackError::TooLarge)
                    },
                    |id, limit| crate::arrival_pack::read_scratch_object(&scratch, id, limit),
                );
                mrml_runtime::remove_dir_all(&scratch).unwrap();
                assert!(!mrml_runtime::path_exists(&scratch));
                result
            };

            let validated = validate("success", raw, 2, expanded, work).unwrap();
            assert_eq!(validated.expanded_bytes, expanded);
            assert!(validated.entries.iter().any(|entry| entry.id == tree));
            let index = crate::build_pack_index_v2(format, &validated.entries, validated.checksum).unwrap();

            // Only the regression oracle decodes the in-memory fixture.
            let mut legacy_limit = 16 * 1024 * 1024;
            let (_, legacy_entries) =
                mrml_git_core::parse_pack_with_index_bounded(&pack, format, &mut legacy_limit).unwrap();
            let trailer = ObjectId::from_bytes(format, &pack[pack.len() - format.hash_len()..]).unwrap();
            let legacy_index = crate::build_pack_index_v2(format, &legacy_entries, trailer).unwrap();
            assert_eq!(index, legacy_index);

            for (case, raw_limit, count, total, work_limit, error) in [
                ("raw", raw - 1, 2, expanded, work, PackError::TooLarge),
                ("count", raw, 1, expanded, work, PackError::TooManyObjects),
                ("expanded", raw, 2, expanded - 1, work, PackError::TooLarge),
                ("work", raw, 2, expanded, raw, PackError::TooLarge),
            ] {
                assert_eq!(validate(case, raw_limit, count, total, work_limit).err(), Some(error));
            }
        }
    }

    #[test]
    fn file_validator_resolves_ofs_and_forward_ref_deltas() {
        let root = join_path(
            &mrml_runtime::temporary_directory(),
            "mrml-pack-file-deltas",
        );
        let _ = mrml_runtime::remove_dir_all(&root);
        mrml_runtime::create_dir_all(&root).unwrap();
        let format = ObjectFormat::Sha256;
        let base = b"native";
        let result = b"natXYZ!";
        let base_id = ObjectId::blob_with_format(format, base);
        let delta = [6, 7, 0x90, 3, 4, b'X', b'Y', b'Z', b'!'];

        let expected_accounting = |pack_len: usize| PackFileAccounting {
            // Two encoded passes, both initial inflates, one delta reread,
            // initial queue and pop, two instructions and reconstructed output.
            charged_work: (2 * pack_len - format.hash_len() + base.len() + delta.len()
                + stored(&delta).len() + 2 + 2 + result.len()) as u64,
            delta_objects: 1,
            delta_instructions: 2,
            largest_delta_program: delta.len() as u64,
            deepest_delta: 1,
        };
        // Forward REF delta first, followed by its direct base.
        let mut pack = Vector::from(*b"PACK");
        pack.extend(2u32.to_be_bytes());
        pack.extend(2u32.to_be_bytes());
        header(7, delta.len(), &mut pack);
        pack.extend(base_id.as_bytes().iter().copied());
        pack.extend(stored(&delta));
        header(3, base.len(), &mut pack);
        pack.extend(stored(base));
        let pack = finish(pack, format);
        let path = join_path(&root, "ref.pack");
        mrml_runtime::write_file(&path, &pack).unwrap();
        let stored_objects = RefCell::new(Vector::<(ObjectId, ObjectKind, Vector<u8>)>::new());
        let opens = core::cell::Cell::new(0);
        let validated = validate_pack_file_with_bases_from_opener(
            || {
                opens.set(opens.get() + 1);
                File::open_regular(&path).map_err(|_| PackError::Truncated)
            },
            format,
            pack.len() as u64,
            2,
            64,
            64,
            4096,
            &mut |id, kind, bytes| {
                assert_eq!(opens.get(), if id == base_id { 2 } else { 3 });
                let mut copied = Vector::new();
                copied
                    .try_extend_from_slice(bytes)
                    .map_err(|_| PackError::TooLarge)?;
                stored_objects.borrow_mut().push((id, kind, copied));
                Ok(())
            },
            |id, _| {
                assert_eq!(opens.get(), 2);
                Ok(stored_objects
                    .borrow()
                    .iter()
                    .find(|entry| entry.0 == id)
                    .map(|entry| (entry.1, entry.2.clone())))
            },
        )
        .unwrap();
        assert_eq!(opens.get(), 3);
        assert_eq!(validated.objects.len(), 2);
        assert_eq!(validated.accounting, expected_accounting(pack.len()));
        assert!(validated.objects.iter().any(|(id, _)| *id == base_id));
        assert!(
            validated
                .objects
                .iter()
                .any(|(id, _)| *id == ObjectId::blob_with_format(format, result))
        );

        // OFS delta follows its base and resolves through the same scratch view.
        let mut pack = Vector::from(*b"PACK");
        pack.extend(2u32.to_be_bytes());
        pack.extend(2u32.to_be_bytes());
        let base_offset = pack.len();
        header(3, base.len(), &mut pack);
        pack.extend(stored(base));
        let delta_offset = pack.len();
        header(6, delta.len(), &mut pack);
        let distance = delta_offset - base_offset;
        assert!(distance < 128);
        pack.push(distance as u8);
        pack.extend(stored(&delta));
        let pack = finish(pack, format);
        let path = join_path(&root, "ofs.pack");
        mrml_runtime::write_file(&path, &pack).unwrap();
        let stored_objects = RefCell::new(Vector::<(ObjectId, ObjectKind, Vector<u8>)>::new());
        let validated = validate_pack_file_with_bases(
                &path,
                format,
                pack.len() as u64,
                2,
                64,
                64,
                4096,
                &mut |id, kind, bytes| {
                    let mut copied = Vector::new();
                    copied
                        .try_extend_from_slice(bytes)
                        .map_err(|_| PackError::TooLarge)?;
                    stored_objects.borrow_mut().push((id, kind, copied));
                    Ok(())
                },
                |id, _| Ok(stored_objects
                    .borrow()
                    .iter()
                    .find(|e| e.0 == id)
                    .map(|e| (e.1, e.2.clone()))),
            )
            .unwrap();
        assert_eq!(validated.accounting, expected_accounting(pack.len()));
        mrml_runtime::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn thin_ref_base_is_rehashed_and_missing_base_fails_closed() {
        let root = join_path(&mrml_runtime::temporary_directory(), "mrml-pack-file-thin");
        let _ = mrml_runtime::remove_dir_all(&root);
        mrml_runtime::create_dir_all(&root).unwrap();
        let format = ObjectFormat::Sha256;
        let base = b"native";
        let base_id = ObjectId::blob_with_format(format, base);
        let delta = [6, 7, 0x90, 3, 4, b'X', b'Y', b'Z', b'!'];
        let mut pack = Vector::from(*b"PACK");
        pack.extend(2u32.to_be_bytes());
        pack.extend(1u32.to_be_bytes());
        header(7, delta.len(), &mut pack);
        pack.extend(base_id.as_bytes().iter().copied());
        pack.extend(stored(&delta));
        let pack = finish(pack, format);
        let path = join_path(&root, "thin.pack");
        mrml_runtime::write_file(&path, &pack).unwrap();
        let mut sink = |_: ObjectId, _: ObjectKind, _: &[u8]| Ok(());
        assert!(matches!(
            validate_pack_file_with_bases(
                &path,
                format,
                pack.len() as u64,
                1,
                64,
                64,
                4096,
                &mut sink,
                |_, _| Ok(None)
            ),
            Err(PackError::MissingBase)
        ));
        assert!(
            validate_pack_file_with_bases(
                &path,
                format,
                pack.len() as u64,
                1,
                64,
                64,
                4096,
                &mut sink,
                |id, _| Ok((id == base_id).then(|| (ObjectKind::Blob, Vector::from(*base))))
            )
            .is_ok()
        );
        assert!(matches!(
            validate_pack_file_with_bases(
                &path,
                format,
                pack.len() as u64,
                1,
                64,
                64,
                4096,
                &mut sink,
                |id, _| Ok((id == base_id).then(|| (ObjectKind::Blob, Vector::from(*b"forged"))))
            ),
            Err(PackError::ObjectId)
        ));
        mrml_runtime::remove_dir_all(&root).unwrap();
    }

    fn verify_reverse_ordered_ref_delta_chain(count: usize) {
        let root = join_path(
            &mrml_runtime::temporary_directory(),
            &mrml_runtime::mrml_format!("mrml-pack-ref-chain-{count}"),
        );
        let _ = mrml_runtime::remove_dir_all(&root);
        mrml_runtime::create_dir_all(&root).unwrap();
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
            let delta = [
                base.len() as u8,
                result.len() as u8,
                0x90,
                base.len() as u8,
                1,
                result[result.len() - 1],
            ];
            header(7, delta.len(), &mut pack);
            pack.extend(
                ObjectId::blob_with_format(format, base)
                    .as_bytes()
                    .iter()
                    .copied(),
            );
            pack.extend(stored(&delta));
        }
        header(3, contents[0].len(), &mut pack);
        pack.extend(stored(&contents[0]));
        let pack = finish(pack, format);
        let path = join_path(&root, "reverse-ref.pack");
        mrml_runtime::write_file(&path, &pack).unwrap();
        let stored_objects = RefCell::new(Vector::<(ObjectId, ObjectKind, Vector<u8>)>::new());
        let loads = RefCell::new(0usize);
        let validated = validate_pack_file_with_bases(
            &path,
            format,
            pack.len() as u64,
            (count + 1) as u32,
            16_384,
            128,
            1_000_000,
            &mut |id, kind, bytes| {
                let mut copied = Vector::new();
                copied
                    .try_extend_from_slice(bytes)
                    .map_err(|_| PackError::TooLarge)?;
                stored_objects.borrow_mut().push((id, kind, copied));
                Ok(())
            },
            |id, _| {
                *loads.borrow_mut() += 1;
                Ok(stored_objects
                    .borrow()
                    .iter()
                    .find(|entry| entry.0 == id)
                    .map(|entry| (entry.1, entry.2.clone())))
            },
        )
        .unwrap();
        assert_eq!(validated.objects.len(), count + 1);
        assert_eq!(*loads.borrow(), count);
        assert!(
            validated
                .objects
                .iter()
                .any(|(id, _)| *id == ObjectId::blob_with_format(format, &contents[count]))
        );
        mrml_runtime::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn reverse_ref_delta_scale_10() {
        verify_reverse_ordered_ref_delta_chain(10);
    }

    #[test]
    fn reverse_ref_delta_scale_25() {
        verify_reverse_ordered_ref_delta_chain(25);
    }

    #[test]
    fn reverse_ref_delta_scale_50() {
        verify_reverse_ordered_ref_delta_chain(50);
    }
}

#[cfg(test)]
mod stock_index_oracle {
    extern crate std;

    use self::std::{env, format, fs, io::Read, path::Path, process::Command};
    use super::*;
    use crate::{PackObject, build_pack_index_v2, encode_pack_with_format};

    fn stock_git(directory: &Path, args: &[&str]) {
        let mut command = Command::new("git");
        for (name, _) in env::vars_os() {
            if name.to_string_lossy().starts_with("GIT_") {
                command.env_remove(name);
            }
        }
        let result = command
            .current_dir(directory)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", directory.join("no-global-config"))
            .env("GIT_ALLOW_PROTOCOL", "")
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(args)
            .output()
            .expect("the explicit pack-index oracle requires stock Git");
        assert!(
            result.status.success(),
            "git {args:?} failed in {}: {}",
            directory.display(),
            std::string::String::from_utf8_lossy(&result.stderr)
        );
    }

    #[test]
    #[ignore = "explicit local stock Git index-pack oracle"]
    fn matches_stock_git_v2_index_for_both_formats() {
        let root = env::temp_dir().join(format!("mrml-stock-index-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        std::eprintln!("pack-index fixture: {}", root.display());

        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let directory = root.join(format.name());
            fs::create_dir(&directory).unwrap();
            let object = |kind, contents: &[u8]| PackObject {
                id: hash_object(format, kind, contents),
                kind,
                contents: contents.iter().copied().collect(),
            };
            let original =
                b"Pack index interoperability uses the same compressed bytes.\n".repeat(8);
            let mut revised = original.clone();
            revised.extend_from_slice(b"An ordinary second file.\n");
            let first = object(ObjectKind::Blob, &original);
            let second = object(ObjectKind::Blob, &revised);
            let mut tree = b"100644 first.txt\0".to_vec();
            tree.extend_from_slice(first.id.as_bytes());
            tree.extend_from_slice(b"100644 second.txt\0");
            tree.extend_from_slice(second.id.as_bytes());
            let tree = object(ObjectKind::Tree, &tree);
            let commit = format!(
                "tree {}\nauthor Pack Test <pack@example.invalid> 1700000000 +0000\ncommitter Pack Test <pack@example.invalid> 1700000000 +0000\n\nFixture\n",
                tree.id.to_hex().as_str()
            );
            let commit = object(ObjectKind::Commit, commit.as_bytes());
            let pack = encode_pack_with_format(&[first, second, tree, commit], format).unwrap();
            let pack_path = directory.join("fixture.pack");
            fs::write(&pack_path, &pack[..]).unwrap();
            let scratch = directory.join("scratch");
            fs::create_dir(&scratch).unwrap();
            let scratch = scratch.to_str().unwrap();
            let mut scratch_remaining = 8192;
            let validated = validate_pack_file_with_bases(
                pack_path.to_str().unwrap(),
                format,
                4096,
                4,
                4096,
                2048,
                32768,
                &mut |id, kind, bytes| {
                    crate::arrival_pack::write_scratch_object(
                        scratch, id, kind, bytes, &mut scratch_remaining,
                    )
                    .map_err(|_| PackError::TooLarge)
                },
                |id, limit| crate::arrival_pack::read_scratch_object(scratch, id, limit),
            )
            .unwrap();
            assert_eq!(validated.entries.len(), 4);
            assert_eq!(validated.accounting.delta_objects, 1);
            let file_index =
                build_pack_index_v2(format, &validated.entries, validated.checksum).unwrap();
            let mut expanded_remaining = 4096;
            let (_, entries) =
                mrml_git_core::parse_pack_with_index_bounded(&pack, format, &mut expanded_remaining)
                    .unwrap();
            let core_index = build_pack_index_v2(format, &entries, validated.checksum).unwrap();
            fs::write(directory.join("mrml-file.idx"), &file_index[..]).unwrap();
            fs::write(directory.join("mrml-core.idx"), &core_index[..]).unwrap();

            let object_format = format!("--object-format={}", format.name());
            stock_git(&directory, &["init", "--bare", "--template=", &object_format, "."]);
            stock_git(
                &directory,
                &["index-pack", "--strict", "--index-version=2", "-o", "stock.idx", "fixture.pack"],
            );
            assert_eq!(fs::read(pack_path).unwrap(), &pack[..]);
            let mut index_file = fs::File::open(directory.join("stock.idx")).unwrap();
            let expected_length = 8 + 256 * 4 + 4 * (format.hash_len() + 8) + 2 * format.hash_len();
            assert_eq!(index_file.metadata().unwrap().len(), expected_length as u64);
            let mut oracle = std::vec![0; expected_length];
            index_file.read_exact(&mut oracle).unwrap();
            assert_eq!(&file_index[..], oracle, "{} file-backed index", format.name());
            assert_eq!(&core_index[..], oracle, "{} Git Core index", format.name());
            let index_digest = ObjectFormat::Sha256.hash_bytes(&oracle).to_hex();
            let pack_digest = ObjectFormat::Sha256.hash_bytes(&pack).to_hex();
            std::eprintln!(
                "{}: {} pack bytes {}, {} v2 index bytes {}",
                format.name(), pack.len(), pack_digest.as_str(), oracle.len(), index_digest.as_str()
            );
        }
        fs::remove_dir_all(root).unwrap();
    }
}
