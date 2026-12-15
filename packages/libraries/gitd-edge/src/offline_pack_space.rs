//! Logical scratch accounting for an offline sequence of caller-supplied pack results.

/// Logical bytes and file slots supplied or derived by the caller.
/// These values carry no backing or admission evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogicalSpace {
    pub bytes: u64,
    pub file_slots: u64,
}

impl LogicalSpace {
    fn checked_add(self, other: Self) -> Option<Self> {
        Some(Self {
            bytes: self.bytes.checked_add(other.bytes)?,
            file_slots: self.file_slots.checked_add(other.file_slots)?,
        })
    }
}

/// A bound on this development model's input list, independent of Git object format.
pub const MAX_PACKS: usize = 32;

/// Caller-supplied logical demand for one pack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackSpace {
    /// Output that stays allocated for the rest of the sequence.
    pub retained: LogicalSpace,
    /// Extra peak workspace, released before processing the next pack.
    pub temporary: LogicalSpace,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Refusal {
    PackLimitExceeded,
    Overflow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    WithinDeclaredCapacity,
    OverDeclaredCapacity { shortfall: LogicalSpace },
}

/// Demand in logical bytes and file slots. This carries no backing or admission evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Assessment {
    pub retained_output: LogicalSpace,
    pub peak_temporary: LogicalSpace,
    pub peak_occupied: LogicalSpace,
    pub outcome: Outcome,
}

const EMPTY: LogicalSpace = LogicalSpace { bytes: 0, file_slots: 0 };

fn component_max(left: LogicalSpace, right: LogicalSpace) -> LogicalSpace {
    LogicalSpace { bytes: left.bytes.max(right.bytes), file_slots: left.file_slots.max(right.file_slots) }
}

/// Account for the supplied order, with each pack's output conservatively overlapping
/// its temporary peak. Peaks in bytes and file slots can occur at different steps.
/// The estimate covers only this sequence and assumes inter-pack workspace release.
pub(super) fn assess(packs: &[PackSpace], declared_capacity: LogicalSpace) -> Result<Assessment, Refusal> {
    if packs.len() > MAX_PACKS {
        return Err(Refusal::PackLimitExceeded);
    }

    let mut retained_output = EMPTY;
    let mut peak_temporary = EMPTY;
    let mut peak_occupied = EMPTY;
    for pack in packs {
        retained_output = retained_output.checked_add(pack.retained).ok_or(Refusal::Overflow)?;
        let occupied = retained_output.checked_add(pack.temporary).ok_or(Refusal::Overflow)?;
        peak_temporary = component_max(peak_temporary, pack.temporary);
        peak_occupied = component_max(peak_occupied, occupied);
    }

    let shortfall = LogicalSpace {
        bytes: peak_occupied.bytes.saturating_sub(declared_capacity.bytes),
        file_slots: peak_occupied.file_slots.saturating_sub(declared_capacity.file_slots),
    };
    let outcome = if shortfall == EMPTY {
        Outcome::WithinDeclaredCapacity
    } else {
        Outcome::OverDeclaredCapacity { shortfall }
    };
    Ok(Assessment { retained_output, peak_temporary, peak_occupied, outcome })
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn space(bytes: u64, slots: u64) -> LogicalSpace {
        LogicalSpace { bytes, file_slots: slots }
    }

    const fn pack(retained: LogicalSpace, temporary: LogicalSpace) -> PackSpace {
        PackSpace { retained, temporary }
    }

    const PACKS: [PackSpace; 2] = [
        pack(space(7, 2), space(13, 1)),
        pack(space(5, 3), space(3, 4)),
    ];

    #[test]
    fn exact_fit_keeps_retained_temporary_and_occupied_peaks_separate() {
        assert_eq!(
            assess(&PACKS, space(20, 9)),
            Ok(Assessment {
                retained_output: space(12, 5),
                peak_temporary: space(13, 4),
                peak_occupied: space(20, 9),
                outcome: Outcome::WithinDeclaredCapacity,
            }),
        );
        let reversed = assess(&[PACKS[1], PACKS[0]], space(25, 7)).unwrap();
        assert_eq!(reversed.retained_output, space(12, 5));
        assert_eq!(reversed.peak_temporary, space(13, 4));
        assert_eq!(reversed.peak_occupied, space(25, 7));
        assert_eq!(reversed.outcome, Outcome::WithinDeclaredCapacity);
    }

    #[test]
    fn reports_one_short_in_each_unit_independently() {
        for (capacity, shortfall) in [
            (space(19, 9), space(1, 0)),
            (space(20, 8), space(0, 1)),
            (space(19, 8), space(1, 1)),
        ] {
            let result = assess(&PACKS, capacity).unwrap();
            assert_eq!(result.peak_occupied, space(20, 9));
            assert_eq!(result.outcome, Outcome::OverDeclaredCapacity { shortfall });
        }
    }

    #[test]
    fn rejects_pack_count_before_accounting() {
        let at_limit = [pack(EMPTY, EMPTY); MAX_PACKS];
        assert_eq!(assess(&at_limit, EMPTY).unwrap().outcome, Outcome::WithinDeclaredCapacity);

        let mut over_limit = [pack(EMPTY, EMPTY); MAX_PACKS + 1];
        over_limit[0] = pack(space(u64::MAX, 0), space(1, 0));
        assert_eq!(assess(&over_limit, EMPTY), Err(Refusal::PackLimitExceeded));
    }

    #[test]
    fn rejects_overflow_in_retained_output() {
        for (large, increment) in [
            (space(u64::MAX, 0), space(1, 0)),
            (space(0, u64::MAX), space(0, 1)),
        ] {
            let packs = [pack(large, EMPTY), pack(increment, EMPTY)];
            assert_eq!(assess(&packs, space(u64::MAX, u64::MAX)), Err(Refusal::Overflow));
        }
    }

    #[test]
    fn rejects_overflow_when_temporary_and_retained_overlap() {
        for (large, temporary) in [
            (space(u64::MAX, 0), space(1, 0)),
            (space(0, u64::MAX), space(0, 1)),
        ] {
            let packs = [pack(large, EMPTY), pack(EMPTY, temporary)];
            assert_eq!(assess(&packs, space(u64::MAX, u64::MAX)), Err(Refusal::Overflow));
        }
    }
}
