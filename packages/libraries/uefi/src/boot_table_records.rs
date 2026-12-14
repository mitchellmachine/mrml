//! Original loader page-table frame bookkeeping. This is data retained inside
//! the loader transition, not a mapping, allocation, or kernel owner handle.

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
}
