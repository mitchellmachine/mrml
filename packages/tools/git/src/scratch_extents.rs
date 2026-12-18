//! Private, fixed-file scratch for the offline intake fixture.

extern crate std;

use core::cell::RefCell;
use mrml_git_core::{ObjectIdMap, hash_object};
use mrml_runtime::{File, Vector};
#[cfg(any(test, feature = "gitd_intake_fixture"))]
use mrml_runtime::FileAllocationError;
use std::path::Path;

use crate::pack_file::{ValidatedDirectPack, validate_open_pack_file_with_metered_bases};
use crate::{FetchPackLimits, ObjectFormat, ObjectId, ObjectKind, PackError};
#[cfg(any(test, feature = "gitd_intake_fixture"))]
use crate::RepositoryError;

#[derive(Clone, Copy)]
struct Extent {
    member: usize,
    offset: u64,
    payload: u64,
    kind: ObjectKind,
}

fn checked_end(offset: u64, payload: u64, next_free: u64, capacity: u64) -> Result<u64, PackError> {
    if offset < next_free {
        return Err(PackError::ObjectId);
    }
    offset
        .checked_add(1)
        .and_then(|start| start.checked_add(payload))
        .filter(|end| *end <= capacity)
        .ok_or(PackError::TooLarge)
}

fn kind_byte(kind: ObjectKind) -> u8 {
    match kind {
        ObjectKind::Commit => 1,
        ObjectKind::Tree => 2,
        ObjectKind::Blob => 3,
        ObjectKind::Tag => 4,
    }
}

const MAX_SCRATCH_FILES: usize = 16;
#[cfg(any(test, feature = "gitd_intake_fixture"))]
const MAX_ALLOCATED_FIXTURE_BYTES: u64 = 4 * 1024 * 1024;

struct ExtentSlot {
    capacity: u64,
    next_free: u64,
}

/// A bounded set of append cursors and one generation-wide ID map.
struct ExtentCatalog {
    slots: Vector<ExtentSlot>,
    remaining_bytes: u64,
    remaining_objects: usize,
    format: ObjectFormat,
    entries: ObjectIdMap<Extent>,
}

impl ExtentCatalog {
    fn new(
        capacities: &[u64],
        format: ObjectFormat,
        max_objects: usize,
        max_bytes: u64,
    ) -> Result<Self, PackError> {
        let reserved = pool_capacity(capacities.iter().copied(), max_bytes)?;
        let mut slots = Vector::new();
        slots
            .try_reserve_exact(capacities.len())
            .map_err(|_| PackError::TooLarge)?;
        for &capacity in capacities {
            slots.push(ExtentSlot {
                capacity,
                next_free: 0,
            });
        }
        Ok(Self {
            slots,
            remaining_bytes: reserved,
            remaining_objects: max_objects,
            format,
            entries: ObjectIdMap::new(max_objects).map_err(|_| PackError::TooManyObjects)?,
        })
    }

    fn lookup(&self, id: ObjectId) -> Result<Option<Extent>, PackError> {
        if id.format() != self.format {
            return Err(PackError::ObjectId);
        }
        Ok(self.entries.get(&id))
    }

    fn append(
        &mut self,
        id: ObjectId,
        kind: ObjectKind,
        payload: u64,
        write: impl FnOnce(Extent) -> Result<(), PackError>,
    ) -> Result<(), PackError> {
        if self.lookup(id)?.is_some() {
            return Err(PackError::ObjectId);
        }
        let length = payload.checked_add(1).ok_or(PackError::TooLarge)?;
        let remaining_bytes = self
            .remaining_bytes
            .checked_sub(length)
            .ok_or(PackError::TooLarge)?;
        let (member, offset, end) = self
            .slots
            .iter()
            .enumerate()
            .find_map(|(member, slot)| {
                checked_end(slot.next_free, payload, slot.next_free, slot.capacity)
                    .ok()
                    .map(|end| (member, slot.next_free, end))
            })
            .ok_or(PackError::TooLarge)?;
        let remaining = self
            .remaining_objects
            .checked_sub(1)
            .ok_or(PackError::TooManyObjects)?;
        let extent = Extent {
            member,
            offset,
            payload,
            kind,
        };
        write(extent)?;
        self.entries
            .try_insert(id, extent)
            .map_err(|_| PackError::TooManyObjects)?;
        self.slots[member].next_free = end;
        self.remaining_bytes = remaining_bytes;
        self.remaining_objects = remaining;
        Ok(())
    }
}

fn pool_capacity(
    capacities: impl ExactSizeIterator<Item = u64>,
    max_bytes: u64,
) -> Result<u64, PackError> {
    if capacities.len() == 0 || capacities.len() > MAX_SCRATCH_FILES {
        return Err(PackError::TooLarge);
    }
    capacities.into_iter().try_fold(0u64, |sum, capacity| {
        if capacity == 0 {
            return Err(PackError::TooLarge);
        }
        sum.checked_add(capacity)
            .filter(|total| *total <= max_bytes)
            .ok_or(PackError::TooLarge)
    })
}

struct ScratchMember<'a> {
    file: File,
    path: &'a str,
    identity: (u64, u64),
    length: u64,
}

impl ScratchMember<'_> {
    fn check_owner(&self) -> Result<(), PackError> {
        let pinned = (self.identity, 1);
        if self.file.regular_file_identity().ok() != Some(pinned)
            || File::regular_path_identity(self.path).ok() != Some(pinned)
        {
            return Err(PackError::ObjectId);
        }
        Ok(())
    }

    fn check_length(&self) -> Result<(), PackError> {
        self.check_owner()?;
        if self.file.len().ok() != Some(self.length) {
            return Err(PackError::Truncated);
        }
        Ok(())
    }
}

pub(crate) struct ScratchExtents<'a> {
    members: Vector<ScratchMember<'a>>,
    catalog: ExtentCatalog,
}

impl<'a> ScratchExtents<'a> {
    /// Require filesystem allocation for this bounded fixture. A partial
    /// pool is never returned after any allocation or ownership refusal.
    #[cfg(any(test, feature = "gitd_intake_fixture"))]
    pub(crate) fn create_allocated(
        slots: &[(&'a Path, u64)],
        pack: &File,
        protected: &[&File],
        format: ObjectFormat,
        limits: FetchPackLimits,
    ) -> Result<Self, RepositoryError> {
        pool_capacity(
            slots.iter().map(|(_, length)| *length),
            limits.max_expanded_bytes.min(MAX_ALLOCATED_FIXTURE_BYTES),
        )?;
        if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            return Err(RepositoryError::ScratchAllocation(
                FileAllocationError::Unsupported,
            ));
        }
        let scratch = Self::prepare(slots, pack, protected, format, limits)?;
        for member in &scratch.members {
            member.check_owner()?;
            member
                .file
                .allocate_prefix(member.length)
                .map_err(RepositoryError::ScratchAllocation)?;
            member.check_length()?;
        }
        Ok(scratch)
    }

    #[cfg(any(test, feature = "gitd_offline_graph_fixture"))]
    fn create(
        slots: &[(&'a Path, u64)],
        pack: &File,
        protected: &[&File],
        format: ObjectFormat,
        limits: FetchPackLimits,
    ) -> Result<Self, PackError> {
        let mut scratch = Self::prepare(slots, pack, protected, format, limits)?;
        for member in &mut scratch.members {
            member
                .file
                .seek(member.length - 1)
                .and_then(|_| member.file.write_all(&[0]))
                .map_err(|_| PackError::TooLarge)?;
            member.check_length()?;
        }
        Ok(scratch)
    }

    // The caller owns the private directory and cleanup. Validate all held
    // descriptors before either constructor writes or allocates any range.
    fn prepare(
        slots: &[(&'a Path, u64)],
        pack: &File,
        protected: &[&File],
        format: ObjectFormat,
        limits: FetchPackLimits,
    ) -> Result<Self, PackError> {
        if protected.len() > MAX_SCRATCH_FILES {
            return Err(PackError::TooManyObjects);
        }
        pool_capacity(
            slots.iter().map(|(_, length)| *length),
            limits.max_expanded_bytes,
        )?;
        let sizes: Vector<_> = slots.iter().map(|(_, length)| *length).collect();
        let catalog = ExtentCatalog::new(
            &sizes,
            format,
            limits.max_objects as usize,
            limits.max_expanded_bytes,
        )?;
        let mut identities = Vector::new();
        identities
            .try_reserve_exact(1 + protected.len() + slots.len())
            .map_err(|_| PackError::TooLarge)?;
        for file in core::iter::once(pack).chain(protected.iter().copied()) {
            let (identity, _) = file
                .regular_file_identity()
                .map_err(|_| PackError::ObjectId)?;
            if identities.contains(&identity) {
                return Err(PackError::ObjectId);
            }
            identities.push(identity);
        }

        let mut members = Vector::new();
        members
            .try_reserve_exact(slots.len())
            .map_err(|_| PackError::TooLarge)?;
        for &(path, length) in slots {
            let path = path.to_str().ok_or(PackError::ObjectId)?;
            let file = File::create_new_read_write(path).map_err(|_| PackError::Truncated)?;
            let (identity, links) = file
                .regular_file_identity()
                .map_err(|_| PackError::ObjectId)?;
            if links != 1 || identities.contains(&identity) {
                return Err(PackError::ObjectId);
            }
            identities.push(identity);
            members.push(ScratchMember {
                file,
                path,
                identity,
                length,
            });
        }
        for member in &members {
            member.check_owner()?;
        }
        Ok(Self { members, catalog })
    }

    pub(crate) fn check_members(&self) -> Result<(), PackError> {
        self.members
            .iter()
            .try_for_each(ScratchMember::check_length)
    }

    fn append(&mut self, id: ObjectId, kind: ObjectKind, body: &[u8]) -> Result<(), PackError> {
        let payload = u64::try_from(body.len()).map_err(|_| PackError::TooLarge)?;
        let members = &mut self.members;
        self.catalog.append(id, kind, payload, |extent| {
            let member = &mut members[extent.member];
            member.check_length()?;
            let file = &mut member.file;
            file.seek(extent.offset)
                .and_then(|_| file.write_all(&[kind_byte(kind)]))
                .and_then(|_| file.write_all(body))
                .map_err(|_| PackError::Truncated)
        })
    }

    pub(crate) fn read(
        &mut self,
        id: ObjectId,
        max_bytes: u64,
        remaining_work: &mut u64,
    ) -> Result<Option<(ObjectKind, Vector<u8>)>, PackError> {
        let Some(extent) = self.catalog.lookup(id)? else {
            return Ok(None);
        };
        read_metered_body(
            extent, self.catalog.format, id, max_bytes, remaining_work,
            || {
                let member = &mut self.members[extent.member];
                member.check_length()?;
                Ok(&mut member.file)
            },
        ).map(Some)
    }

    #[cfg(any(test, feature = "gitd_intake_fixture"))]
    pub(crate) fn validate_pack(
        &mut self,
        pack: &mut File,
        limits: FetchPackLimits,
    ) -> Result<ValidatedDirectPack, PackError> {
        self.validate_pack_with_decode_budget(pack, limits, None)
    }

    fn validate_pack_with_decode_budget(
        &mut self,
        pack: &mut File,
        limits: FetchPackLimits,
        decode_remaining: Option<&mut u64>,
    ) -> Result<ValidatedDirectPack, PackError> {
        let format = self.catalog.format;
        let scratch = RefCell::new(self);
        let validated = validate_open_pack_file_with_metered_bases(
            pack,
            format,
            limits.max_pack_bytes,
            limits.max_objects,
            limits.max_expanded_bytes,
            limits.max_individual_bytes,
            limits.max_work_units,
            decode_remaining,
            &mut |id, kind, body| scratch.borrow_mut().append(id, kind, body),
            |id, limit, work| scratch.borrow_mut().read(id, limit, work),
        )?;
        for member in &scratch.borrow().members {
            member.file.sync().map_err(|_| PackError::Truncated)?;
        }
        Ok(validated)
    }
}

fn read_metered_body<'a>(
    extent: Extent,
    format: ObjectFormat,
    id: ObjectId,
    max_bytes: u64,
    remaining_work: &mut u64,
    member: impl FnOnce() -> Result<&'a mut File, PackError>,
) -> Result<(ObjectKind, Vector<u8>), PackError> {
    if extent.payload > max_bytes {
        return Err(PackError::TooLarge);
    }
    // Read marker and body, then hash the canonical Git header and body.
    // Check and debit both operations once in the caller's phase ledger.
    let header = extent.kind.name().len() as u64
        + 3
        + u64::from(extent.payload.checked_ilog10().unwrap_or(0));
    let work = extent
        .payload
        .checked_mul(2)
        .and_then(|bytes| bytes.checked_add(header + 1))
        .ok_or(PackError::TooLarge)?;
    *remaining_work = remaining_work
        .checked_sub(work)
        .ok_or(PackError::TooLarge)?;
    let file = member()?;
    let size = usize::try_from(extent.payload).map_err(|_| PackError::TooLarge)?;
    let mut body = Vector::new();
    body.try_reserve_exact(size)
        .map_err(|_| PackError::TooLarge)?;
    body.resize(size, 0);
    let mut marker = [0u8; 1];
    file.seek(extent.offset)
        .and_then(|_| file.read_exact(&mut marker))
        .and_then(|_| file.read_exact(&mut body))
        .map_err(|_| PackError::Truncated)?;
    if marker != [kind_byte(extent.kind)]
        || hash_object(format, extent.kind, &body) != id
    {
        return Err(PackError::ObjectId);
    }
    Ok((extent.kind, body))
}

#[cfg(feature = "gitd_offline_graph_fixture")]
const GRAPH_FIXTURE_EXTENT_BYTES: u64 = 4096;

/// Body reads from one verified synthetic SHA-1 pack/index pair. The retained
/// scratch handle stays private. This interface carries no Storage authority.
#[cfg(feature = "gitd_offline_graph_fixture")]
pub struct RetainedFixturePack {
    catalog: ExtentCatalog,
    file: File,
}

#[cfg(feature = "gitd_offline_graph_fixture")]
impl RetainedFixturePack {
    pub fn verify(
        pack: File,
        index: &[u8],
        scratch_path: &Path,
    ) -> Result<Self, PackError> {
        Self::verify_inner(pack, index, scratch_path, None)
    }

    /// Charge the inflated representations and reconstructed delta bodies
    /// against the caller's fixture budget. Discard the budget on refusal.
    pub fn verify_with_decode_budget(
        pack: File,
        index: &[u8],
        scratch_path: &Path,
        remaining: &mut u64,
    ) -> Result<Self, PackError> {
        Self::verify_inner(pack, index, scratch_path, Some(remaining))
    }

    fn verify_inner(
        mut pack: File,
        index: &[u8],
        scratch_path: &Path,
        decode_remaining: Option<&mut u64>,
    ) -> Result<Self, PackError> {
        let limits = FetchPackLimits {
            max_pack_bytes: GRAPH_FIXTURE_EXTENT_BYTES,
            max_objects: 16,
            max_expanded_bytes: GRAPH_FIXTURE_EXTENT_BYTES,
            max_individual_bytes: GRAPH_FIXTURE_EXTENT_BYTES,
            max_work_units: 64 * 1024,
        };
        if index.len() > GRAPH_FIXTURE_EXTENT_BYTES as usize {
            return Err(PackError::TooLarge);
        }
        let format = ObjectFormat::Sha1;
        let mut scratch = ScratchExtents::create(
            &[(scratch_path, GRAPH_FIXTURE_EXTENT_BYTES)], &pack, &[], format, limits,
        )?;
        let verified = scratch.validate_pack_with_decode_budget(&mut pack, limits, decode_remaining)?;
        let rebuilt = crate::build_pack_index_v2(format, &verified.entries, verified.checksum)
            .map_err(|_| PackError::ObjectId)?;
        if rebuilt.as_ref() != index {
            return Err(PackError::ObjectId);
        }
        scratch.check_members()?;
        let file = scratch.members.pop().ok_or(PackError::Truncated)?.file;
        Ok(Self { catalog: scratch.catalog, file })
    }

    /// Charge a body read only for a member of this pair. Repeated hits cost
    /// another read and rehash. No pathname is used after verification.
    pub fn read(
        &mut self,
        id: ObjectId,
        remaining_reads: &mut usize,
        remaining_work: &mut u64,
    ) -> Result<Option<(ObjectKind, Vector<u8>)>, PackError> {
        let Some(extent) = self.catalog.lookup(id)? else {
            return Ok(None);
        };
        *remaining_reads = remaining_reads.checked_sub(1).ok_or(PackError::TooLarge)?;
        read_metered_body(
            extent, self.catalog.format, id, GRAPH_FIXTURE_EXTENT_BYTES, remaining_work,
            || {
                if self.file.len().ok() != Some(GRAPH_FIXTURE_EXTENT_BYTES) {
                    return Err(PackError::Truncated);
                }
                Ok(&mut self.file)
            },
        ).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::std::fs;
    use super::std::path::PathBuf;
    use super::*;
    use crate::{PackObject, encode_pack_with_format};

    #[cfg(feature = "direct_id_fixture")]
    #[test]
    fn stock_delta_fixture_meters_verified_base_read() {
        use core::cell::{Cell, RefCell};

        let dir = mrml_runtime::environment_variable("MRML_DELTA_FIXTURE_DIR")
            .expect("directory with the retained stock packs and indexes");
        let format = ObjectFormat::Sha1;
        let base = ObjectId::parse_for(format, "615e3d7c1134ed3edad090c85eba3884ffca589f").unwrap();
        let leaf = ObjectId::parse_for(format, "405a0f16159ec936bb9f7fce164ee4b1cc299942").unwrap();
        for (name, crc) in [("two-ref", 0x5665_1992), ("two", 0x87d8_889c)] {
            let path = mrml_runtime::mrml_format!("{dir}/{name}");
            let mut pack = File::open_regular(&mrml_runtime::mrml_format!("{path}.pack")).unwrap();
            let stock_bytes = mrml_runtime::read_file_bounded(
                &mrml_runtime::mrml_format!("{path}.idx"), 1128,
            ).unwrap();
            let stock = crate::parse_pack_index_v2(format, &stock_bytes, 2).unwrap();
            let base_entry = stock.find(base).unwrap();
            assert_eq!((base_entry.offset, base_entry.crc32), (12, 0xffb9_e72e));
            let leaf_entry = stock.find(leaf).unwrap();
            assert_eq!((leaf_entry.offset, leaf_entry.crc32), (5305, crc));

            let file = RefCell::new(File::create_new_read_write(
                &mrml_runtime::mrml_format!("{path}.verified-body"),
            ).unwrap());
            let extent = Extent { member: 0, offset: 0, payload: 88_064, kind: ObjectKind::Blob };
            let mut run = |read_limit: u64| -> Result<(ObjectId, u64, u64), PackError> {
                let base_verified = Cell::new(false);
                let leaf_seen = Cell::new(false);
                let read_count = Cell::new(0);
                let read_work = Cell::new(0);
                let mut decode_remaining = 88_064 + 26 + 88_063;
                let validated = validate_open_pack_file_with_metered_bases(
                    &mut pack, format, 5382, 2, 88_064 + 88_063, 88_064, 1_000_000,
                    Some(&mut decode_remaining),
                    &mut |id, kind, body| {
                        if id == base {
                            assert_eq!(kind, extent.kind);
                            assert_eq!(body.len() as u64, extent.payload);
                            let mut file = file.borrow_mut();
                            file.seek(0).and_then(|_| file.write_all(&[kind_byte(kind)]))
                                .and_then(|_| file.write_all(body)).map_err(|_| PackError::Truncated)?;
                            base_verified.set(true);
                        } else {
                            assert_eq!(id, leaf);
                            assert_eq!(kind, ObjectKind::Blob);
                            assert_eq!(body.len(), 88_063);
                            leaf_seen.set(true);
                        }
                        Ok(())
                    },
                    |id, maximum, remaining_work| {
                        assert_eq!(id, base, "the full indexed base ID");
                        assert!(base_verified.get());
                        let available = (*remaining_work).min(read_limit);
                        let mut remaining_read = available;
                        let mut member = file.borrow_mut();
                        let output = read_metered_body(extent, format, id, maximum, &mut remaining_read, || {
                            read_count.set(read_count.get() + 1);
                            Ok(&mut *member)
                        });
                        let debit = available - remaining_read;
                        *remaining_work -= debit;
                        read_work.set(debit);
                        output.map(Some)
                    },
                );
                if validated.is_err() {
                    assert_eq!(read_count.get(), 0);
                    assert!(!leaf_seen.get());
                }
                let validated = validated?;
                assert_eq!(read_count.get(), 1);
                assert!(leaf_seen.get());
                assert_eq!(decode_remaining, 0);
                let rebuilt = crate::build_pack_index_v2(format, &validated.entries, validated.checksum)
                    .map_err(|_| PackError::ObjectId)?;
                assert_eq!(&rebuilt[..], &stock_bytes[..]);
                Ok((leaf, read_work.get(), validated.accounting.charged_work))
            };
            let (actual, exact, total) = run(u64::MAX).unwrap();
            assert_eq!(actual, leaf);
            assert!(exact > extent.payload);
            assert_eq!(run(exact), Ok((leaf, exact, total)));
            assert_eq!(run(exact - 1), Err(PackError::TooLarge));
            mrml_runtime::mrml_println!(
                "{name}: verified {leaf} CRC {crc:08x}; base read work {exact}, total {total}; one-short refused before read",
            );
        }
    }

    struct PrivateFiles(PathBuf);

    impl Drop for PrivateFiles {
        fn drop(&mut self) {
            for name in [
                "input.pack",
                "scratch",
                "second",
                "empty",
                "alias",
                "displaced",
            ] {
                let _ = fs::remove_file(self.0.join(name));
            }
            let _ = fs::remove_dir(&self.0);
        }
    }

    #[test]
    fn checked_extents_refuse_overlap_and_overflow() {
        assert_eq!(checked_end(4, 2, 5, 16), Err(PackError::ObjectId));
        assert_eq!(
            checked_end(u64::MAX, 0, 0, u64::MAX),
            Err(PackError::TooLarge)
        );
        assert_eq!(
            checked_end(u64::MAX - 1, 1, 0, u64::MAX),
            Err(PackError::TooLarge)
        );
        assert_eq!(checked_end(5, 2, 5, 8), Ok(8));
        assert_eq!(checked_end(5, 3, 5, 8), Err(PackError::TooLarge));
    }

    #[test]
    fn measured_generation_catalog_uses_exact_64_bit_ranges() {
        const COUNT: u64 = 68_246;
        const DECODED: u64 = 3_393_073_442;
        const LARGEST: u64 = 2_318_886;
        const SCRATCH: u64 = 3_393_141_688;
        const STAGING_FLOOR: u64 = 3_414_791_925;
        let even = (DECODED - LARGEST) / (COUNT - 1);
        let extra = (DECODED - LARGEST) % (COUNT - 1);
        let length = |i: u64| {
            if i == 0 {
                LARGEST
            } else {
                even + u64::from(i <= extra)
            }
        };
        let start = |i: u64| {
            if i == 0 {
                0
            } else {
                LARGEST + 1 + (i - 1) * (even + 1) + (i - 1).min(extra)
            }
        };

        let mut limited = ExtentCatalog::new(&[8], ObjectFormat::Sha1, 1, 8).unwrap();
        let first = hash_object(ObjectFormat::Sha1, ObjectKind::Tree, b"");
        let other = hash_object(ObjectFormat::Sha1, ObjectKind::Blob, b"");
        let wrong_format = hash_object(ObjectFormat::Sha256, ObjectKind::Tree, b"");
        assert!(matches!(
            limited.lookup(wrong_format),
            Err(PackError::ObjectId)
        ));
        limited
            .append(first, ObjectKind::Tree, 0, |_| Ok(()))
            .unwrap();
        assert_eq!(limited.slots[0].next_free, 1);
        assert_eq!(
            limited.append(other, ObjectKind::Blob, 0, |_| panic!("past object budget")),
            Err(PackError::TooManyObjects),
        );

        // Only in-memory range metadata. The IDs stand in for the validator's
        // exact digests and the callback stands in for a completed write.
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let mut catalog =
                ExtentCatalog::new(&[SCRATCH], format, COUNT as usize, SCRATCH).unwrap();
            let id = |i: u64| hash_object(format, ObjectKind::Blob, &i.to_le_bytes());
            assert_eq!(
                catalog.append(id(0), ObjectKind::Blob, LARGEST, |_| Err(
                    PackError::Truncated
                )),
                Err(PackError::Truncated),
            );
            assert_eq!(catalog.slots[0].next_free, 0);
            assert!(catalog.lookup(id(0)).unwrap().is_none());

            let mut writes = 0;
            for i in 0..COUNT {
                catalog
                    .append(id(i), ObjectKind::Blob, length(i), |extent| {
                        assert_eq!(extent.offset, start(i));
                        assert_eq!(extent.payload, length(i));
                        writes += 1;
                        Ok(())
                    })
                    .unwrap();
            }
            assert_eq!(writes, COUNT);
            assert_eq!(catalog.slots[0].next_free, SCRATCH);
            let mut above_i32 = 0;
            for i in (0..COUNT).rev() {
                let extent = catalog.lookup(id(i)).unwrap().unwrap();
                assert_eq!(extent.offset, start(i));
                assert_eq!(extent.payload, length(i));
                assert_eq!(extent.kind, ObjectKind::Blob);
                if extent.offset > i32::MAX as u64 {
                    above_i32 += 1;
                }
            }
            assert_eq!(above_i32, 25_070);
            assert_eq!(
                catalog.append(id(COUNT), ObjectKind::Blob, 0, |_| panic!("past end")),
                Err(PackError::TooLarge),
            );
            assert!(catalog.lookup(id(COUNT)).unwrap().is_none());
            assert_eq!(
                catalog.append(id(0), ObjectKind::Blob, LARGEST, |_| panic!(
                    "duplicate extent"
                )),
                Err(PackError::ObjectId),
            );
        }

        assert_eq!(
            SCRATCH
                .checked_add(19_738_277)
                .and_then(|n| n.checked_add(1_911_960)),
            Some(STAGING_FLOOR)
        );
        // The staging envelope is separate from the scratch file. Verify the
        // same range arithmetic at that boundary without seeking or writing.
        assert_eq!(
            checked_end(STAGING_FLOOR - 8, 7, STAGING_FLOOR - 8, STAGING_FLOOR),
            Ok(STAGING_FLOOR)
        );
        assert_eq!(
            checked_end(STAGING_FLOOR - 8, 8, STAGING_FLOOR - 8, STAGING_FLOOR),
            Err(PackError::TooLarge)
        );
    }

    #[test]
    fn fixed_scratch_reads_checked_objects_and_refuses_changed_bytes() {
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let root = std::env::temp_dir().join(std::format!(
                "mrml-fixed-scratch-{}-{}",
                std::process::id(),
                format.name(),
            ));
            fs::create_dir(&root).unwrap();
            let root = PrivateFiles(root);
            let path = root.0.join("scratch");
            let second_path = root.0.join("second");
            let limits = FetchPackLimits {
                max_pack_bytes: 4096,
                max_objects: 3,
                max_expanded_bytes: 128,
                max_individual_bytes: 128,
                max_work_units: 8192,
            };
            let data = [b"first object".as_slice(), b"second object".as_slice()];
            let mut objects: Vector<_> = data
                .iter()
                .map(|body| PackObject {
                    id: hash_object(format, ObjectKind::Blob, body),
                    kind: ObjectKind::Blob,
                    contents: body.iter().copied().collect(),
                })
                .collect();
            let empty_tree = hash_object(format, ObjectKind::Tree, b"");
            objects.push(PackObject {
                id: empty_tree,
                kind: ObjectKind::Tree,
                contents: Vector::new(),
            });
            let packed = encode_pack_with_format(&objects, format).unwrap();
            let input = root.0.join("input.pack");
            let mut pack_writer = File::create_new(input.to_str().unwrap()).unwrap();
            pack_writer.write_all(&packed).unwrap();
            drop(pack_writer);
            let alias = root.0.join("alias");
            fs::hard_link(&input, &alias).unwrap();
            let mut pack = File::open_regular(input.to_str().unwrap()).unwrap();
            let beyond_fixture = MAX_ALLOCATED_FIXTURE_BYTES + 1;
            assert!(matches!(
                ScratchExtents::create_allocated(
                    &[(&path, beyond_fixture)],
                    &pack,
                    &[],
                    format,
                    FetchPackLimits {
                        max_expanded_bytes: beyond_fixture,
                        ..limits
                    },
                ),
                Err(RepositoryError::Pack(PackError::TooLarge)),
            ));
            assert!(!path.exists());
            #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
            {
                assert!(matches!(
                    ScratchExtents::create_allocated(&[(&path, 13)], &pack, &[], format, limits),
                    Err(RepositoryError::ScratchAllocation(
                        FileAllocationError::Unsupported
                    )),
                ));
                assert!(!path.exists());
            }
            let same_pack = File::open_regular(alias.to_str().unwrap()).unwrap();
            assert!(matches!(
                ScratchExtents::create(&[(&path, 13)], &pack, &[&same_pack], format, limits),
                Err(PackError::ObjectId),
            ));
            assert!(!path.exists());
            drop(same_pack);
            assert!(matches!(
                ScratchExtents::create(&[(&path, 13), (&alias, 16)], &pack, &[], format, limits),
                Err(PackError::Truncated),
            ));
            assert_eq!(fs::metadata(&path).unwrap().len(), 0);
            assert_eq!(&*fs::read(&alias).unwrap(), &*packed);
            fs::remove_file(&path).unwrap();
            let empty = root.0.join("empty");
            assert!(matches!(
                ScratchExtents::create(&[(&empty, 0)], &pack, &[], format, limits),
                Err(PackError::TooLarge),
            ));
            assert!(!empty.exists());
            assert!(matches!(
                ScratchExtents::create(
                    &[(&empty, u64::MAX), (&path, 1)],
                    &pack,
                    &[],
                    format,
                    limits
                ),
                Err(PackError::TooLarge),
            ));
            assert!(!empty.exists() && !path.exists());
            assert!(matches!(
                ScratchExtents::create(&[(&empty, 1), (&empty, 1)], &pack, &[], format, limits),
                Err(PackError::Truncated),
            ));
            assert_eq!(fs::metadata(&empty).unwrap().len(), 0);
            fs::remove_file(&empty).unwrap();
            let mut scratch = ScratchExtents::create(
                &[(&path, 13), (&second_path, 16)],
                &pack,
                &[],
                format,
                limits,
            )
            .unwrap();
            let checked = scratch.validate_pack(&mut pack, limits).unwrap();
            assert_eq!(checked.objects.len(), 3);
            let mut work = limits.max_work_units;
            let marker_only = scratch.catalog.lookup(empty_tree).unwrap().unwrap();
            assert_eq!(marker_only.payload, 0);
            let (kind, body) = scratch.read(empty_tree, 0, &mut work).unwrap().unwrap();
            assert_eq!(kind, ObjectKind::Tree);
            assert!(body.is_empty());
            let first = objects[0].id;
            let first_cost = (1 + 2 * data[0].len() + b"blob 12\0".len()) as u64;
            let mut short = first_cost - 1;
            assert!(matches!(
                scratch.read(first, 128, &mut short),
                Err(PackError::TooLarge)
            ));
            assert_eq!(short, first_cost - 1);
            let mut exact = 2 * first_cost;
            assert!(scratch.read(first, 128, &mut exact).unwrap().is_some());
            assert_eq!(exact, first_cost);
            assert!(scratch.read(first, 128, &mut exact).unwrap().is_some());
            assert_eq!(exact, 0);
            let second = objects[1].id;
            assert_eq!(
                &*scratch.read(first, 128, &mut work).unwrap().unwrap().1,
                data[0]
            );
            assert_eq!(
                &*scratch.read(second, 128, &mut work).unwrap().unwrap().1,
                data[1]
            );
            assert!(matches!(
                scratch.read(first, data[0].len() as u64 - 1, &mut work),
                Err(PackError::TooLarge)
            ));
            assert_eq!(
                scratch.append(first, ObjectKind::Blob, data[0]),
                Err(PackError::ObjectId)
            );
            let extra = [0u8; 128];
            let extra_id = hash_object(format, ObjectKind::Blob, &extra);
            assert_eq!(
                scratch.append(extra_id, ObjectKind::Blob, &extra),
                Err(PackError::TooLarge)
            );
            assert!(scratch.read(extra_id, 128, &mut work).unwrap().is_none());
            assert_eq!(scratch.members[0].file.len().unwrap(), 13);
            assert_eq!(scratch.members[1].file.len().unwrap(), 16);

            let first_extent = scratch.catalog.lookup(first).unwrap().unwrap();
            assert_eq!(first_extent.member, 0);
            assert_eq!(scratch.catalog.lookup(second).unwrap().unwrap().member, 1);
            let writer = &mut scratch.members[0].file;
            writer.seek(first_extent.offset + 1).unwrap();
            writer.write_all(b"X").unwrap();
            assert!(matches!(
                scratch.read(first, 128, &mut work),
                Err(PackError::ObjectId)
            ));
            assert_eq!(
                &*scratch.read(second, 128, &mut work).unwrap().unwrap().1,
                data[1]
            );
            let displaced = root.0.join("displaced");
            #[cfg(unix)]
            {
                fs::rename(&second_path, &displaced).unwrap();
                fs::write(&second_path, [0xa5; 16]).unwrap();
                assert_eq!(scratch.check_members(), Err(PackError::ObjectId));
                assert!(matches!(
                    scratch.read(second, 128, &mut work),
                    Err(PackError::ObjectId)
                ));
                assert_eq!(fs::read(&second_path).unwrap(), [0xa5; 16]);
                fs::remove_file(&second_path).unwrap();
                fs::rename(&displaced, &second_path).unwrap();
            }
            #[cfg(windows)]
            {
                assert!(fs::rename(&second_path, &displaced).is_err());
                assert!(scratch.check_members().is_ok());
            }
            let writer = &mut scratch.members[1].file;
            writer.seek(16).unwrap();
            writer.write_all(&[0]).unwrap();
            assert!(matches!(
                scratch.read(second, 128, &mut work),
                Err(PackError::Truncated)
            ));
            drop((scratch, pack));
            let cleanup = root.0.clone();
            drop(root);
            assert!(!cleanup.exists());
        }
    }
}
