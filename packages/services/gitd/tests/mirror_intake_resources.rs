//! Request construction and consistency checks. No storage owner is implemented.

use super::{Declared, LogicalFit, Outcome, assess};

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

/// A logical estimate by component. These values confer no storage authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpaceBreakdown {
    pub staged_pack: Space,
    pub scratch: Space,
    pub candidate_files: Space,
    /// At most one allocation unit minus one byte per staged, scratch or candidate file.
    pub alignment_headroom: Space,
    pub metadata: Space,
    pub retained: Space,
    pub recovery: Space,
    pub total: Space,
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
        self.required_breakdown(allocation_unit).map(|breakdown| breakdown.total)
    }

    /// Explain the same checked estimate as `required` using caller declarations.
    pub fn required_breakdown(self, allocation_unit: u64) -> Result<SpaceBreakdown, Refusal> {
        if !allocation_unit.is_power_of_two() {
            return Err(Refusal::AllocationUnit);
        }
        let staged_pack = Space { bytes: self.logical.pack_bytes(), inodes: 1 };
        let scratch = Space { bytes: self.logical.scratch_bytes(), inodes: self.logical.scratch_slots() };
        let AdditionalSpace { candidate_files, metadata, retained, recovery } = self.extra;
        let files = staged_pack
            .checked_add(scratch)
            .and_then(|space| space.checked_add(candidate_files))
            .ok_or(Refusal::Overflow)?;
        let padding = files.inodes.checked_mul(allocation_unit - 1).ok_or(Refusal::Overflow)?;
        let alignment_headroom = Space { bytes: padding, inodes: 0 };
        let total = files
            .checked_add(alignment_headroom)
            .and_then(|space| space.checked_add(metadata))
            .and_then(|space| space.checked_add(retained))
            .and_then(|space| space.checked_add(recovery))
            .ok_or(Refusal::Overflow)?;
        Ok(SpaceBreakdown {
            staged_pack,
            scratch,
            candidate_files,
            alignment_headroom,
            metadata,
            retained,
            recovery,
            total,
        })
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

/// Caller data for the selected statement. This value carries no read proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclaredSelection {
    pub export: DirectoryIdentity,
    /// None declares that the export has no active snapshot.
    pub active: Option<SelectedStatement>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelectedStatement {
    pub generation: u64,
    pub statement_sha256: [u8; 32],
}

/// A dry-run outcome. Prepared means there is a request to give a storage
/// owner. Neither outcome says that the storage or active pointer is durable.
#[derive(Debug, PartialEq, Eq)]
pub enum Handoff {
    Prepared { request: OwnerRequest, required: Space },
    Unchanged,
}

#[derive(Debug, PartialEq, Eq)]
pub enum HandoffDenial {
    SelectionUnavailable,
    ExportChanged,
    SelectionChanged,
    StatementChanged,
    InvalidDeclaration,
    Indeterminate,
    OverLimit { budget: &'static str, required: u64, limit: u64 },
    Request(Refusal),
}

/// Compare declarations and, for a new generation, prepare a logical demand.
/// None for the whole observed selection means no observation was available.
/// The caller must check the exact export and active snapshot independently.
pub fn plan_handoff(
    input: &Declared,
    binding: PublicationBinding,
    observed: Option<DeclaredSelection>,
    extra: AdditionalSpace,
    allocation_unit: u64,
) -> Result<Handoff, HandoffDenial> {
    let observed = observed.ok_or(HandoffDenial::SelectionUnavailable)?;
    if observed.export != binding.export {
        return Err(HandoffDenial::ExportChanged);
    }
    let active_generation = observed.active.map(|active| active.generation);
    if binding.generation == 0 || active_generation == Some(0) {
        return Err(HandoffDenial::Request(Refusal::Generation));
    }
    if active_generation != binding.expected_active {
        return Err(HandoffDenial::SelectionChanged);
    }
    if let Some(active) = observed.active
        && active.generation == binding.generation
    {
        if active.statement_sha256 == binding.statement_sha256 {
            return Ok(Handoff::Unchanged);
        }
        return Err(HandoffDenial::StatementChanged);
    }

    let logical = match assess(input).ok_or(HandoffDenial::InvalidDeclaration)?.outcome {
        Outcome::Fit(logical) => logical,
        Outcome::Indeterminate => return Err(HandoffDenial::Indeterminate),
        Outcome::Over(budget, required, limit) => {
            return Err(HandoffDenial::OverLimit { budget, required, limit });
        }
    };
    let request = OwnerRequest::new(binding, logical, extra).map_err(HandoffDenial::Request)?;
    let required = request.required(allocation_unit).map_err(HandoffDenial::Request)?;
    Ok(Handoff::Prepared { request, required })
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

    fn handoff_input() -> Declared {
        Declared {
            format: ObjectFormat::Sha256,
            pack: 80,
            decoded: 40,
            objects: 2,
            largest: 30,
            decoder: Bound::Upper(200),
            index: Bound::Unused,
            scratch_capacity: None,
        }
    }

    fn selected(binding: PublicationBinding) -> DeclaredSelection {
        DeclaredSelection {
            export: binding.export,
            active: Some(SelectedStatement { generation: 7, statement_sha256: [41; 32] }),
        }
    }

    #[test]
    fn handoff_prepares_demand_only_for_the_expected_selection() {
        let request = request();
        let binding = request.binding();
        let extra = request.additional_space();
        let observed = selected(binding);
        assert_eq!(
            plan_handoff(&handoff_input(), binding, Some(observed), extra, 8),
            Ok(Handoff::Prepared { request, required: Space { bytes: 258, inodes: 10 } }),
        );
        let genesis = PublicationBinding { expected_active: None, generation: 1, ..binding };
        let empty = DeclaredSelection { active: None, ..observed };
        assert!(matches!(
            plan_handoff(&handoff_input(), genesis, Some(empty), extra, 8),
            Ok(Handoff::Prepared { .. }),
        ));
        assert_eq!(
            plan_handoff(&handoff_input(), genesis, None, extra, 8),
            Err(HandoffDenial::SelectionUnavailable),
        );
    }

    #[test]
    fn exact_scratch_fit_prepares_only_an_owner_request() {
        let expected = request();
        let binding = expected.binding();
        let input = Declared { scratch_capacity: Some((42, 2)), ..handoff_input() };
        let Handoff::Prepared { request, required } = plan_handoff(
            &input,
            binding,
            Some(selected(binding)),
            expected.additional_space(),
            8,
        )
        .unwrap() else {
            panic!("advancing a declared selection should prepare a request");
        };

        assert_eq!(request, expected);
        assert_eq!(required, Space { bytes: 258, inodes: 10 });
        assert_eq!(compare_record(request, &record(request), 12, 20), Ok(required));
    }

    #[test]
    fn handoff_reports_unchanged_only_for_the_same_statement() {
        let request = request();
        let binding = PublicationBinding { expected_active: Some(8), ..request.binding() };
        let extra = request.additional_space();
        let active = SelectedStatement { generation: 8, statement_sha256: binding.statement_sha256 };
        let observed = DeclaredSelection { export: binding.export, active: Some(active) };
        let input = Declared { decoder: Bound::Unknown, ..handoff_input() };
        assert_eq!(plan_handoff(&input, binding, Some(observed), extra, 8), Ok(Handoff::Unchanged));

        let changed = SelectedStatement { statement_sha256: [43; 32], ..active };
        let observed = DeclaredSelection { active: Some(changed), ..observed };
        assert_eq!(
            plan_handoff(&input, binding, Some(observed), extra, 8),
            Err(HandoffDenial::StatementChanged),
        );
    }

    #[test]
    fn handoff_denies_a_different_export_or_active_selection() {
        let request = request();
        let binding = request.binding();
        let extra = request.additional_space();
        let observed = selected(binding);
        let wrong_export = DirectoryIdentity { inode: 4, ..observed.export };
        assert_eq!(
            plan_handoff(
                &handoff_input(),
                binding,
                Some(DeclaredSelection { export: wrong_export, ..observed }),
                extra,
                8,
            ),
            Err(HandoffDenial::ExportChanged),
        );
        assert_eq!(
            plan_handoff(
                &handoff_input(),
                binding,
                Some(DeclaredSelection { active: None, ..observed }),
                extra,
                8,
            ),
            Err(HandoffDenial::SelectionChanged),
        );
    }

    #[test]
    fn handoff_distinguishes_declared_shortfall_from_unknown_work() {
        let request = request();
        let binding = request.binding();
        let observed = Some(selected(binding));
        let extra = request.additional_space();
        let short = Declared { scratch_capacity: Some((41, 2)), ..handoff_input() };
        assert_eq!(
            plan_handoff(&short, binding, observed, extra, 8),
            Err(HandoffDenial::OverLimit { budget: "scratch-bytes", required: 42, limit: 41 }),
        );
        let unknown = Declared { decoder: Bound::Unknown, ..handoff_input() };
        assert_eq!(
            plan_handoff(&unknown, binding, observed, extra, 8),
            Err(HandoffDenial::Indeterminate),
        );
        assert_eq!(
            plan_handoff(&handoff_input(), binding, observed, extra, 3),
            Err(HandoffDenial::Request(Refusal::AllocationUnit)),
        );
    }

    #[test]
    fn breakdown_matches_the_exact_requirement_and_record() {
        let request = request();
        let expected = SpaceBreakdown {
            staged_pack: Space { bytes: 80, inodes: 1 },
            scratch: Space { bytes: 42, inodes: 2 },
            candidate_files: Space { bytes: 13, inodes: 3 },
            alignment_headroom: Space { bytes: 42, inodes: 0 },
            metadata: Space { bytes: 8, inodes: 1 },
            retained: Space { bytes: 64, inodes: 2 },
            recovery: Space { bytes: 9, inodes: 1 },
            total: Space { bytes: 258, inodes: 10 },
        };
        assert_eq!(request.required_breakdown(8), Ok(expected));
        assert_eq!(request.required(8), Ok(expected.total));
        assert_eq!(compare_record(request, &record(request), 12, 20), Ok(expected.total));
    }

    #[test]
    fn allocation_unit_changes_only_alignment_and_total_bytes() {
        let request = request();
        let baseline = request.required_breakdown(8).unwrap();
        for (unit, padding, bytes) in [(1, 0, 216), (4, 18, 234), (16, 90, 306)] {
            let expected = SpaceBreakdown {
                alignment_headroom: Space { bytes: padding, inodes: 0 },
                total: Space { bytes, inodes: 10 },
                ..baseline
            };
            assert_eq!(request.required_breakdown(unit), Ok(expected));
            assert_eq!(request.required(unit), Ok(expected.total));
        }
    }

    #[test]
    fn retained_and_recovery_allowances_affect_the_total_separately() {
        let request = request();
        let baseline = request.required_breakdown(8).unwrap();
        let extra = request.additional_space();
        let retained = Space { bytes: 80, inodes: 3 };
        let recovery = Space { bytes: 33, inodes: 3 };
        let more_retained = OwnerRequest::new(
            request.binding(),
            request.logical,
            AdditionalSpace { retained, ..extra },
        ).unwrap();
        let more_recovery = OwnerRequest::new(
            request.binding(),
            request.logical,
            AdditionalSpace { recovery, ..extra },
        ).unwrap();
        assert_eq!(
            more_retained.required_breakdown(8),
            Ok(SpaceBreakdown { retained, total: Space { bytes: 274, inodes: 11 }, ..baseline }),
        );
        assert_eq!(
            more_recovery.required_breakdown(8),
            Ok(SpaceBreakdown { recovery, total: Space { bytes: 282, inodes: 12 }, ..baseline }),
        );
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
