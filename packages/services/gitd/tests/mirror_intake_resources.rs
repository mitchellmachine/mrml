//! Request construction and consistency checks. No storage owner is implemented.

use super::LogicalFit;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectoryIdentity {
    pub device: u64,
    pub inode: u64,
    pub uid: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicationBinding {
    pub export: DirectoryIdentity,
    pub storage_owner_uid: u32,
    pub expected_active: Option<u64>,
    pub generation: u64,
    /// Digest of the exact Gitd snapshot statement, including refs and HEAD.
    pub statement_sha256: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Space {
    pub bytes: u64,
    pub inodes: u64,
}

impl Space {
    fn checked_add(self, other: Self) -> Option<Self> {
        Some(Self {
            bytes: self.bytes.checked_add(other.bytes)?,
            inodes: self.inodes.checked_add(other.inodes)?,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdditionalSpace {
    /// Additional regular-file payloads and slots, before block rounding.
    /// Include installed objects, indexes, refs, proof and pointer files.
    pub candidate_files: Space,
    /// Directory and filesystem metadata, already in allocation units.
    pub metadata: Space,
    /// Accounted retained generations sharing this reservation.
    pub retained: Space,
    /// Accounted rollback, interrupted staging and recovery headroom.
    pub recovery: Space,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerRequest {
    binding: PublicationBinding,
    logical: LogicalFit,
    extra: AdditionalSpace,
}

impl OwnerRequest {
    pub fn new(
        binding: PublicationBinding,
        logical: LogicalFit,
        extra: AdditionalSpace,
    ) -> Result<Self, Refusal> {
        if binding.generation == 0
            || binding.expected_active.is_some_and(|active| active == 0 || active >= binding.generation)
        {
            return Err(Refusal::Generation);
        }
        Ok(Self { binding, logical, extra })
    }

    pub fn binding(&self) -> PublicationBinding {
        self.binding
    }

    pub fn additional_space(&self) -> AdditionalSpace {
        self.extra
    }

    pub fn required(self, allocation_unit: u64) -> Result<Space, Refusal> {
        if !allocation_unit.is_power_of_two() {
            return Err(Refusal::AllocationUnit);
        }
        let bytes = self.logical.pack_bytes
            .checked_add(self.logical.scratch_bytes)
            .ok_or(Refusal::Overflow)?;
        let inodes = self.logical.scratch_slots.checked_add(1).ok_or(Refusal::Overflow)?;
        let files = Space { bytes, inodes }
            .checked_add(self.extra.candidate_files)
            .ok_or(Refusal::Overflow)?;
        let padding = files.inodes.checked_mul(allocation_unit - 1).ok_or(Refusal::Overflow)?;
        files
            .checked_add(Space { bytes: padding, inodes: 0 })
            .and_then(|space| space.checked_add(self.extra.metadata))
            .and_then(|space| space.checked_add(self.extra.retained))
            .and_then(|space| space.checked_add(self.extra.recovery))
            .ok_or(Refusal::Overflow)
    }
}

/// Plain data for checking a proposed resource record. It carries no authority.
/// The caller must independently authenticate and enforce any actual lease.
pub struct ResourceRecord {
    pub request: OwnerRequest,
    pub issuer_uid: u32,
    pub allocation_unit: u64,
    pub capacity: Space,
    /// Both window ends and both comparison times use the same owner clock.
    pub starts: u64,
    pub expires: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    Generation,
    RequestChanged,
    Issuer,
    Window,
    AllocationUnit,
    Overflow,
    Bytes,
    Inodes,
}

/// A successful comparison gives only the calculated demand for the record's
/// allocation unit. It cannot open storage, authenticate a lease or publish.
pub fn compare_record(
    request: OwnerRequest,
    record: &ResourceRecord,
    now: u64,
    finish_by: u64,
) -> Result<Space, Refusal> {
    if record.issuer_uid != request.binding.storage_owner_uid {
        return Err(Refusal::Issuer);
    }
    if record.request != request {
        return Err(Refusal::RequestChanged);
    }
    if record.starts > now || now >= finish_by || finish_by >= record.expires {
        return Err(Refusal::Window);
    }
    let required = request.required(record.allocation_unit)?;
    if required.bytes > record.capacity.bytes {
        return Err(Refusal::Bytes);
    }
    if required.inodes > record.capacity.inodes {
        return Err(Refusal::Inodes);
    }
    Ok(required)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Bound, Declared, Outcome, assess};
    use mrml_git::ObjectFormat;

    fn request() -> OwnerRequest {
        let declaration = Declared {
            format: ObjectFormat::Sha256,
            pack: 80,
            decoded: 40,
            objects: 2,
            largest: 30,
            decoder: Bound::Upper(200),
            index: Bound::Unused,
            scratch_capacity: None,
        };
        let Outcome::Fit(logical) = assess(&declaration).unwrap().outcome else {
            panic!("fixture must fit logical limits");
        };
        OwnerRequest::new(
            PublicationBinding {
                export: DirectoryIdentity { device: 2, inode: 3, uid: 1000 },
                storage_owner_uid: 1001,
                expected_active: Some(7),
                generation: 8,
                statement_sha256: [42; 32],
            },
            logical,
            AdditionalSpace {
                candidate_files: Space { bytes: 13, inodes: 3 },
                metadata: Space { bytes: 8, inodes: 1 },
                retained: Space { bytes: 64, inodes: 2 },
                recovery: Space { bytes: 9, inodes: 1 },
            },
        ).unwrap()
    }

    fn record(request: OwnerRequest) -> ResourceRecord {
        ResourceRecord {
            request,
            issuer_uid: 1001,
            allocation_unit: 8,
            capacity: Space { bytes: 258, inodes: 10 },
            starts: 10,
            expires: 30,
        }
    }

    #[test]
    fn exact_record_covers_candidate_retention_and_recovery() {
        let request = request();
        let mut record = record(request);
        assert_eq!(request.binding().generation, 8);
        assert_eq!(request.additional_space().retained, Space { bytes: 64, inodes: 2 });
        assert_eq!(compare_record(request, &record, 12, 20), Ok(Space { bytes: 258, inodes: 10 }));
        record.capacity.bytes -= 1;
        assert_eq!(compare_record(request, &record, 12, 20), Err(Refusal::Bytes));
        record.capacity.bytes += 1;
        record.capacity.inodes -= 1;
        assert_eq!(compare_record(request, &record, 12, 20), Err(Refusal::Inodes));
    }

    #[test]
    fn retained_candidate_counts_toward_next_candidates_bytes_and_inodes() {
        let first = request();
        let declaration = Declared {
            format: ObjectFormat::Sha256,
            pack: 96,
            decoded: 48,
            objects: 3,
            largest: 24,
            decoder: Bound::Upper(240),
            index: Bound::Unused,
            scratch_capacity: Some((51, 3)),
        };
        let Outcome::Fit(logical) = assess(&declaration).unwrap().outcome else {
            panic!("fixture must fit logical limits");
        };
        let binding = PublicationBinding {
            generation: 9,
            statement_sha256: [43; 32],
            ..first.binding()
        };
        let next = OwnerRequest::new(binding, logical, first.additional_space()).unwrap();
        let available = Space { bytes: 290, inodes: 11 };
        let first_record = ResourceRecord { capacity: available, ..record(first) };
        assert_eq!(compare_record(first, &first_record, 12, 20), Ok(Space { bytes: 258, inodes: 10 }));
        let next_record = ResourceRecord { request: next, ..first_record };
        assert_eq!(compare_record(next, &next_record, 12, 20), Ok(available));

        // The caller supplies this already-accounted footprint when the
        // first candidate remains resident under the same export.
        let mut extra = next.additional_space();
        extra.retained = extra.retained.checked_add(Space { bytes: 72, inodes: 4 }).unwrap();
        let overlapping = OwnerRequest::new(binding, logical, extra).unwrap();
        let mut overlapping_record = ResourceRecord { request: overlapping, ..next_record };
        assert_eq!(compare_record(overlapping, &overlapping_record, 12, 20), Err(Refusal::Bytes));
        overlapping_record.capacity.bytes = 362;
        assert_eq!(compare_record(overlapping, &overlapping_record, 12, 20), Err(Refusal::Inodes));
        overlapping_record.capacity.inodes = 15;
        assert_eq!(
            compare_record(overlapping, &overlapping_record, 12, 20),
            Ok(Space { bytes: 362, inodes: 15 }),
        );
    }

    #[test]
    fn replacement_estimate_counts_only_still_declared_holds() {
        let abandoned = request();
        let replacement_binding = PublicationBinding {
            generation: 9,
            statement_sha256: [43; 32],
            ..abandoned.binding()
        };
        let extra = abandoned.additional_space();
        let with_hold = AdditionalSpace {
            recovery: extra.recovery.checked_add(Space { bytes: 24, inodes: 2 }).unwrap(),
            ..extra
        };
        let pending = OwnerRequest::new(replacement_binding, abandoned.logical, with_hold).unwrap();
        let mut pending_record = record(pending);
        assert_eq!(compare_record(pending, &pending_record, 12, 20), Err(Refusal::Bytes));
        pending_record.capacity.bytes = 282;
        assert_eq!(compare_record(pending, &pending_record, 12, 20), Err(Refusal::Inodes));
        pending_record.capacity.inodes = 12;
        assert_eq!(
            compare_record(pending, &pending_record, 12, 20),
            Ok(Space { bytes: 282, inodes: 12 }),
        );

        // The new declaration drops only the abandoned candidate's hold.
        let replacement = OwnerRequest::new(replacement_binding, abandoned.logical, extra).unwrap();
        assert_eq!(replacement.additional_space().retained, with_hold.retained);
        assert_eq!(compare_record(replacement, &pending_record, 12, 20), Err(Refusal::RequestChanged));
        assert_eq!(
            compare_record(replacement, &record(replacement), 12, 20),
            Ok(Space { bytes: 258, inodes: 10 }),
        );
    }

    #[test]
    fn stale_record_cannot_follow_changed_publication_or_lease_window() {
        let initial = request();
        let observed = record(initial);
        for binding in [
            PublicationBinding { generation: 9, ..initial.binding },
            PublicationBinding { expected_active: Some(6), ..initial.binding },
            PublicationBinding {
                export: DirectoryIdentity { inode: 4, ..initial.binding.export },
                ..initial.binding
            },
            PublicationBinding { statement_sha256: [43; 32], ..initial.binding },
        ] {
            let next = OwnerRequest::new(binding, initial.logical, initial.extra).unwrap();
            assert_eq!(compare_record(next, &observed, 12, 20), Err(Refusal::RequestChanged));
        }
        let mut next = initial;
        next.extra.retained.bytes += 8;
        assert_eq!(compare_record(next, &observed, 12, 20), Err(Refusal::RequestChanged));
        assert_eq!(compare_record(initial, &observed, 12, 30), Err(Refusal::Window));
        let other_issuer = ResourceRecord { issuer_uid: 1002, ..observed };
        assert_eq!(compare_record(initial, &other_issuer, 12, 20), Err(Refusal::Issuer));
    }

    #[test]
    fn bad_allocation_units_and_oversized_accounting_are_refused() {
        let mut request = request();
        assert_eq!(request.required(3), Err(Refusal::AllocationUnit));
        request.extra.recovery.bytes = u64::MAX;
        assert_eq!(request.required(8), Err(Refusal::Overflow));
        let stale = PublicationBinding { generation: 7, ..request.binding };
        assert_eq!(OwnerRequest::new(stale, request.logical, request.extra), Err(Refusal::Generation));
    }
}
