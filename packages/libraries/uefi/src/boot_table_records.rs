//! Original loader page-table frame bookkeeping. This is data retained inside
//! the loader transition, not a mapping, allocation, or kernel owner handle.

#[cfg(any(feature = "boot-table-custody-v5-prototype", test))]
use crate::final_firmware_map::NormalizedFinalMap;
use crate::{NormalizedMemoryKind, NormalizedRegion, verify_boot_host_table_backing};

pub(super) const MAX_BOOT_TABLE_RECORDS: usize = 256;
const PAGE_BYTES: u64 = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RecordError {
    InvalidCount,
    InvalidFrame,
    DuplicateFrame,
    MissingRoot,
    InvalidArena,
    ArenaOverlap,
    UnretainedFrame,
}

/// Holds the exact list moved out of the original firmware page-table store.
/// It is deliberately neither `Copy` nor `Clone` and confers no write right.
pub(super) struct BootTableRecords {
    root: u64,
    frames: [u64; MAX_BOOT_TABLE_RECORDS],
    count: usize,
    arena: Option<(u64, u16)>,
    release: u64,
}

/// A one-use producer-side acceptance of the original record list. This
/// remains in the loader; it is not a pinned cross-image writer or grant.
#[cfg(any(feature = "boot-table-custody-v5-prototype", test))]
pub(super) struct AcceptedBootTableRecords(BootTableRecords);

#[cfg(any(feature = "boot-table-custody-v5-prototype", test))]
impl AcceptedBootTableRecords {
    pub(super) fn root(&self) -> u64 {
        self.0.root
    }
}

impl BootTableRecords {
    /// Refusal leaves the caller's original array unchanged. Only a successful
    /// check moves its contents, replacing that array with an empty record set.
    pub(super) fn take(
        root: u64,
        frames: &mut [u64; MAX_BOOT_TABLE_RECORDS],
        count: usize,
        arena: Option<(u64, u16)>,
        release: u64,
    ) -> Result<Self, RecordError> {
        validate(root, frames, count, arena)?;
        Ok(Self {
            root,
            frames: core::mem::replace(frames, [0; MAX_BOOT_TABLE_RECORDS]),
            count,
            arena,
            release,
        })
    }

    /// Re-check the retained original records at the end of the transition.
    /// This matches internal data; it never proves active root or RAM custody.
    pub(super) fn matches(&self, root: u64, arena: Option<(u64, u16)>, release: u64) -> bool {
        self.root == root
            && self.arena == arena
            && self.release == release
            && validate(self.root, &self.frames, self.count, self.arena).is_ok()
    }

    /// Check every original allocation against the final firmware map and the
    /// normalized map that will be handed to the kernel. This is a retention
    /// check only: it grants neither table writes nor active-root ownership.
    /// Refusal does not consume or alter the original records.
    pub(super) fn check_retained_backing(
        &self,
        root: u64,
        arena: Option<(u64, u16)>,
        release: u64,
        raw_map: &[u8],
        descriptor_size: usize,
        regions: &[NormalizedRegion],
    ) -> Result<(), RecordError> {
        if !self.matches(root, arena, release) {
            return Err(RecordError::MissingRoot);
        }
        for &frame in &self.frames[..self.count] {
            verify_boot_host_table_backing(raw_map, descriptor_size, frame, 1)
                .map_err(|_| RecordError::UnretainedFrame)?;
            if !regions.iter().any(|region| {
                region.kind == NormalizedMemoryKind::Reserved
                    && region.start <= frame
                    && region.end() >= frame + PAGE_BYTES
            }) {
                return Err(RecordError::UnretainedFrame);
            }
        }
        Ok(())
    }

    /// Accept only the original moved records against the successful final
    /// map. On refusal the same non-copyable records return to the caller.
    #[cfg(any(feature = "boot-table-custody-v5-prototype", test))]
    pub(super) fn accept_final_map(
        self,
        root: u64,
        arena: Option<(u64, u16)>,
        release: u64,
        final_map: &NormalizedFinalMap<'_, '_>,
    ) -> Result<AcceptedBootTableRecords, (Self, RecordError)> {
        match self.check_retained_backing(
            root,
            arena,
            release,
            final_map.raw(),
            final_map.descriptor_size(),
            final_map.regions(),
        ) {
            Ok(()) => Ok(AcceptedBootTableRecords(self)),
            Err(error) => Err((self, error)),
        }
    }
}

fn validate(
    root: u64,
    frames: &[u64; MAX_BOOT_TABLE_RECORDS],
    count: usize,
    arena: Option<(u64, u16)>,
) -> Result<(), RecordError> {
    if count == 0 || count > frames.len() {
        return Err(RecordError::InvalidCount);
    }
    if root == 0 || !root.is_multiple_of(PAGE_BYTES) {
        return Err(RecordError::MissingRoot);
    }
    let arena_end = match arena {
        Some((base, pages)) => {
            let end = base
                .checked_add(u64::from(pages) * PAGE_BYTES)
                .ok_or(RecordError::InvalidArena)?;
            if base < 0x10000
                || !base.is_multiple_of(PAGE_BYTES)
                || !(1..=256).contains(&pages)
                || end > (1 << 47)
            {
                return Err(RecordError::InvalidArena);
            }
            Some((base, end))
        }
        None => None,
    };
    let mut root_present = false;
    for (index, &frame) in frames[..count].iter().enumerate() {
        if frame == 0 || !frame.is_multiple_of(PAGE_BYTES) || frame >= (1 << 52) {
            return Err(RecordError::InvalidFrame);
        }
        if frames[..index].contains(&frame) {
            return Err(RecordError::DuplicateFrame);
        }
        if arena_end.is_some_and(|(base, end)| (base..end).contains(&frame)) {
            return Err(RecordError::ArenaOverlap);
        }
        root_present |= frame == root;
    }
    if frames[count..].iter().any(|&frame| frame != 0) {
        return Err(RecordError::InvalidCount);
    }
    if !root_present {
        return Err(RecordError::MissingRoot);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::final_firmware_map::FinalFirmwareMap;
    use crate::{LOAD_ERROR, MAX_NORMALIZED_REGIONS, SUCCESS};

    fn raw_map(pages: u64) -> [u8; 80] {
        let mut raw = [0u8; 80];
        raw[..4].copy_from_slice(&2u32.to_le_bytes());
        raw[8..16].copy_from_slice(&0x20_000u64.to_le_bytes());
        raw[24..32].copy_from_slice(&pages.to_le_bytes());
        raw[40..44].copy_from_slice(&11u32.to_le_bytes());
        raw[48..56].copy_from_slice(&0xa0000u64.to_le_bytes());
        raw[64..72].copy_from_slice(&1u64.to_le_bytes());
        raw
    }

    #[test]
    fn original_records_move_once_with_exact_release_root_and_separate_arena() {
        let mut frames = [0; MAX_BOOT_TABLE_RECORDS];
        frames[..2].copy_from_slice(&[0x20_000, 0x24_000]);
        let records =
            BootTableRecords::take(0x20_000, &mut frames, 2, Some((0x30_000, 4)), 17).unwrap();
        assert_eq!(frames, [0; MAX_BOOT_TABLE_RECORDS]);
        assert!(matches!(
            BootTableRecords::take(0x20_000, &mut frames, 2, Some((0x30_000, 4)), 17),
            Err(RecordError::InvalidFrame)
        ));
        assert_eq!(records.frames[..records.count], [0x20_000, 0x24_000]);
        assert!(records.matches(0x20_000, Some((0x30_000, 4)), 17));
        assert!(!records.matches(0x24_000, Some((0x30_000, 4)), 17));
        assert!(!records.matches(0x20_000, Some((0x34_000, 4)), 17));
        assert!(!records.matches(0x20_000, Some((0x30_000, 4)), 18));
    }

    #[test]
    fn refusal_keeps_the_original_array_and_never_substitutes_the_arena() {
        let mut frames = [0; MAX_BOOT_TABLE_RECORDS];
        frames[..2].copy_from_slice(&[0x20_000, 0x20_000]);
        let original = frames;
        assert!(matches!(
            BootTableRecords::take(0x20_000, &mut frames, 2, Some((0x30_000, 4)), 17),
            Err(RecordError::DuplicateFrame)
        ));
        assert_eq!(frames, original);

        frames[1] = 0x30_000;
        let original = frames;
        assert!(matches!(
            BootTableRecords::take(0x20_000, &mut frames, 2, Some((0x30_000, 4)), 17),
            Err(RecordError::ArenaOverlap)
        ));
        assert_eq!(frames, original);
        assert!(matches!(
            BootTableRecords::take(0x34_000, &mut frames, 2, None, 17),
            Err(RecordError::MissingRoot)
        ));
        assert_eq!(frames, original);
    }

    #[test]
    fn bounded_record_storage_rejects_overflow_without_moving_input() {
        let mut frames = [0; MAX_BOOT_TABLE_RECORDS];
        for (index, frame) in frames.iter_mut().enumerate() {
            *frame = 0x20_000 + (index as u64) * PAGE_BYTES;
        }
        let original = frames;
        assert!(matches!(
            BootTableRecords::take(0x20_000, &mut frames, MAX_BOOT_TABLE_RECORDS + 1, None, 17),
            Err(RecordError::InvalidCount)
        ));
        assert_eq!(frames, original);
        let records =
            BootTableRecords::take(0x20_000, &mut frames, MAX_BOOT_TABLE_RECORDS, None, 17)
                .unwrap();
        assert!(records.matches(0x20_000, None, 17));
    }

    #[test]
    fn final_handoff_retains_every_original_frame_without_consuming_records_on_refusal() {
        let mut frames = [0; MAX_BOOT_TABLE_RECORDS];
        frames[..2].copy_from_slice(&[0x20_000, 0x24_000]);
        let records = BootTableRecords::take(0x20_000, &mut frames, 2, None, 17).unwrap();
        let mut raw = [0u8; 40];
        raw[..4].copy_from_slice(&2u32.to_le_bytes()); // EfiLoaderData
        raw[8..16].copy_from_slice(&0x20_000u64.to_le_bytes());
        raw[24..32].copy_from_slice(&5u64.to_le_bytes());
        let mut regions = [NormalizedRegion {
            start: 0x20_000,
            pages: 5,
            kind: NormalizedMemoryKind::Reserved,
        }];
        assert_eq!(
            records.check_retained_backing(0x20_000, None, 17, &raw, 40, &regions),
            Ok(())
        );
        assert_eq!(
            records.check_retained_backing(0x24_000, None, 17, &raw, 40, &regions),
            Err(RecordError::MissingRoot)
        );
        raw[..4].copy_from_slice(&7u32.to_le_bytes()); // EfiConventionalMemory
        assert_eq!(
            records.check_retained_backing(0x20_000, None, 17, &raw, 40, &regions),
            Err(RecordError::UnretainedFrame)
        );
        raw[..4].copy_from_slice(&2u32.to_le_bytes());
        regions[0].kind = NormalizedMemoryKind::Free;
        assert_eq!(
            records.check_retained_backing(0x20_000, None, 17, &raw, 40, &regions),
            Err(RecordError::UnretainedFrame)
        );
        regions[0].kind = NormalizedMemoryKind::Reserved;
        let partly_free = [
            NormalizedRegion {
                start: 0x20_000,
                pages: 1,
                kind: NormalizedMemoryKind::Reserved,
            },
            NormalizedRegion {
                start: 0x21_000,
                pages: 4,
                kind: NormalizedMemoryKind::Free,
            },
        ];
        assert_eq!(
            records.check_retained_backing(0x20_000, None, 17, &raw, 40, &partly_free),
            Err(RecordError::UnretainedFrame)
        );
        assert_eq!(
            records.check_retained_backing(0x20_000, None, 17, &raw, 40, &regions),
            Ok(())
        );
        assert_eq!(records.frames[..records.count], [0x20_000, 0x24_000]);
    }

    #[test]
    fn stale_exit_attempt_cannot_accept_original_records_but_fresh_map_can_once() {
        let mut frames = [0; MAX_BOOT_TABLE_RECORDS];
        frames[..2].copy_from_slice(&[0x20_000, 0x24_000]);
        let records = BootTableRecords::take(0x20_000, &mut frames, 2, None, 17).unwrap();
        let raw = raw_map(5);
        let mut regions = [NormalizedRegion::EMPTY; MAX_NORMALIZED_REGIONS];
        assert!(matches!(
            FinalFirmwareMap::from_exit_attempt(LOAD_ERROR, raw.len(), 40),
            Err(LOAD_ERROR)
        ));
        assert!(records.matches(0x20_000, None, 17));
        let fresh = FinalFirmwareMap::from_exit_attempt(SUCCESS, raw.len(), 40).unwrap();
        let bound = fresh
            .normalize_into(&raw, 0xa0000, 4096, &mut regions)
            .unwrap();
        let accepted = records
            .accept_final_map(0x20_000, None, 17, &bound)
            .unwrap_or_else(|_| panic!("fresh retained map should accept original records"));
        assert_eq!(accepted.root(), 0x20_000);
        assert_eq!(frames, [0; MAX_BOOT_TABLE_RECORDS]);
    }

    #[test]
    fn fresh_map_missing_one_original_frame_retains_original_holder() {
        let mut frames = [0; MAX_BOOT_TABLE_RECORDS];
        frames[..2].copy_from_slice(&[0x20_000, 0x24_000]);
        let records = BootTableRecords::take(0x20_000, &mut frames, 2, None, 17).unwrap();
        let raw = raw_map(1);
        let mut regions = [NormalizedRegion::EMPTY; MAX_NORMALIZED_REGIONS];
        let final_map = FinalFirmwareMap::from_exit_attempt(SUCCESS, raw.len(), 40).unwrap();
        let bound = final_map
            .normalize_into(&raw, 0xa0000, 4096, &mut regions)
            .unwrap();
        let (records, error) = match records.accept_final_map(0x20_000, None, 17, &bound) {
            Ok(_) => panic!("incomplete retained map must refuse"),
            Err(refused) => refused,
        };
        assert_eq!(error, RecordError::UnretainedFrame);
        assert_eq!(records.frames[..records.count], [0x20_000, 0x24_000]);
        assert!(records.matches(0x20_000, None, 17));
    }
}
