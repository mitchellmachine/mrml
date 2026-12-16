//! Inert hosted model of the proposed final-map/reservation-journal gate.
//! The checklist below is supplied by the test, not issued by a boot allocator.
//! This module grants no physical memory, table-writing, or receiver authority.

use crate::NormalizedMemoryKind;
use crate::boot_table_records::{AcceptedBootTableRecords, BootTableRecords, RecordError};
use crate::final_firmware_map::NormalizedFinalMap;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RequiredReservation {
    start: u64,
    pages: u64,
}

#[derive(Debug, Eq, PartialEq)]
enum ModelError {
    MissingReservation,
    Records(RecordError),
}

// The backing is deliberately ordinary owned bytes. It is neither a native
// allocation nor an alias of the loader's active page tables.
struct Pending<'a, 'b> {
    map: NormalizedFinalMap<'a, 'b>,
    records: BootTableRecords,
    required: [RequiredReservation; 2],
    backing: [u8; 64],
}

struct Accepted<'a, 'b> {
    map: NormalizedFinalMap<'a, 'b>,
    records: AcceptedBootTableRecords,
    backing: [u8; 64],
}

impl<'a, 'b> Pending<'a, 'b> {
    fn accept(self, root: u64, release: u64) -> Result<Accepted<'a, 'b>, (Self, ModelError)> {
        for required in self.required {
            let Some(end) = required
                .pages
                .checked_mul(4096)
                .and_then(|bytes| required.start.checked_add(bytes))
            else {
                return Err((self, ModelError::MissingReservation));
            };
            if required.pages == 0
                || !self.map.regions().iter().any(|region| {
                    region.kind == NormalizedMemoryKind::Reserved
                        && region.start <= required.start
                        && region.end() >= end
                })
            {
                return Err((self, ModelError::MissingReservation));
            }
        }

        let Self {
            map,
            records,
            required,
            backing,
        } = self;
        match records.accept_final_map(root, None, release, &map) {
            Ok(records) => Ok(Accepted {
                map,
                records,
                backing,
            }),
            Err((records, error)) => Err((
                Self {
                    map,
                    records,
                    required,
                    backing,
                },
                ModelError::Records(error),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boot_table_records::MAX_BOOT_TABLE_RECORDS;
    use crate::final_firmware_map::FinalFirmwareMap;
    use crate::{LOAD_ERROR, MAX_NORMALIZED_REGIONS, NormalizedRegion, SUCCESS};

    fn descriptor(raw: &mut [u8; 120], index: usize, kind: u32, start: u64, pages: u64) {
        let row = &mut raw[index * 40..(index + 1) * 40];
        row[..4].copy_from_slice(&kind.to_le_bytes());
        row[8..16].copy_from_slice(&start.to_le_bytes());
        row[24..32].copy_from_slice(&pages.to_le_bytes());
    }

    fn original_records() -> BootTableRecords {
        let mut frames = [0; MAX_BOOT_TABLE_RECORDS];
        frames[..2].copy_from_slice(&[0x20_000, 0x24_000]);
        BootTableRecords::take(0x20_000, &mut frames, 2, None, 17).unwrap()
    }

    #[test]
    fn successful_exact_map_and_complete_checklist_consume_once() {
        let mut raw = [0; 120];
        descriptor(&mut raw, 0, 2, 0x20_000, 5);
        descriptor(&mut raw, 1, 2, 0x30_000, 4);
        descriptor(&mut raw, 2, 7, 0x40_000, 4);
        let mut regions = [NormalizedRegion::EMPTY; MAX_NORMALIZED_REGIONS];
        let receipt = FinalFirmwareMap::from_exit_attempt(SUCCESS, raw.len(), 40).unwrap();
        let map = receipt
            .normalize_into(&raw, 0xa0000, 4096, &mut regions)
            .unwrap();
        let pending = Pending {
            map,
            records: original_records(),
            required: [
                RequiredReservation {
                    start: 0x20_000,
                    pages: 5,
                },
                RequiredReservation {
                    start: 0x30_000,
                    pages: 4,
                },
            ],
            backing: [0xa5; 64],
        };
        let mut slot = Some(pending);
        let accepted = slot
            .take()
            .unwrap()
            .accept(0x20_000, 17)
            .unwrap_or_else(|_| panic!("exact final map must accept"));
        assert!(slot.take().is_none());
        assert_eq!(accepted.records.root(), 0x20_000);
        assert_eq!(accepted.backing, [0xa5; 64]);
        assert_eq!(accepted.map.raw(), raw);
    }

    #[test]
    fn stale_or_missing_map_and_incomplete_checklist_keep_original_holder() {
        let mut raw = [0; 120];
        descriptor(&mut raw, 0, 2, 0x20_000, 5);
        descriptor(&mut raw, 1, 2, 0x30_000, 4);
        descriptor(&mut raw, 2, 7, 0x40_000, 4);
        let records = original_records();
        assert!(matches!(
            FinalFirmwareMap::from_exit_attempt(LOAD_ERROR, raw.len(), 40),
            Err(LOAD_ERROR)
        ));
        assert!(records.matches(0x20_000, None, 17));
        let mut regions = [NormalizedRegion::EMPTY; MAX_NORMALIZED_REGIONS];
        let receipt = FinalFirmwareMap::from_exit_attempt(SUCCESS, raw.len(), 40).unwrap();
        assert!(matches!(
            receipt.normalize_into(&raw[..80], 0xa0000, 4096, &mut regions),
            Err(crate::NormalizeError::Truncated)
        ));
        assert!(records.matches(0x20_000, None, 17));
        let receipt = FinalFirmwareMap::from_exit_attempt(SUCCESS, raw.len(), 40).unwrap();
        let map = receipt
            .normalize_into(&raw, 0xa0000, 4096, &mut regions)
            .unwrap();
        let pending = Pending {
            map,
            records,
            required: [
                RequiredReservation {
                    start: 0x20_000,
                    pages: 5,
                },
                RequiredReservation {
                    start: 0x30_000,
                    pages: 5,
                },
            ],
            backing: [0x5a; 64],
        };
        let (mut pending, error) = match pending.accept(0x20_000, 17) {
            Ok(_) => panic!("incomplete reservation must refuse"),
            Err(refused) => refused,
        };
        assert_eq!(error, ModelError::MissingReservation);
        assert!(pending.records.matches(0x20_000, None, 17));
        assert_eq!(pending.backing, [0x5a; 64]);
        pending.required[1].pages = 4;
        let (pending, error) = match pending.accept(0x20_000, 18) {
            Ok(_) => panic!("wrong release must refuse"),
            Err(refused) => refused,
        };
        assert_eq!(error, ModelError::Records(RecordError::MissingRoot));
        assert!(pending.records.matches(0x20_000, None, 17));
        assert_eq!(pending.backing, [0x5a; 64]);
        let accepted = pending
            .accept(0x20_000, 17)
            .unwrap_or_else(|_| panic!("original holder should remain usable"));
        assert_eq!(accepted.backing, [0x5a; 64]);
    }
}
