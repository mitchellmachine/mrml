//! Join synthetic pack results to an explicit offline processing order.

use super::offline_pack_space as sequential;

pub use sequential::{Assessment, LogicalSpace, MAX_PACKS, Outcome, PackSpace};

/// An opaque caller-supplied label. Equality is not proof of pack contents or provenance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackResultId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackResult {
    pub id: PackResultId,
    pub cost: PackSpace,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    PackLimitExceeded,
    EmptyOrder,
    DuplicateResult(PackResultId),
    DuplicateOrderEntry(PackResultId),
    OrderDoesNotCoverResults,
    MissingResult(PackResultId),
    Overflow,
}

/// Assess an explicit, complete permutation of the supplied results. Their input
/// order is irrelevant. Every ID must occur exactly once in each list before any
/// capacity check. This model produces logical estimates from caller declarations.
/// It has no path, wire format, pack verification, backing, or admission input.
pub fn assess(
    order: &[PackResultId],
    results: &[PackResult],
    declared_capacity: LogicalSpace,
) -> Result<Assessment, Refusal> {
    if order.len() > MAX_PACKS || results.len() > MAX_PACKS {
        return Err(Refusal::PackLimitExceeded);
    }
    if order.is_empty() {
        return Err(Refusal::EmptyOrder);
    }
    for (index, result) in results.iter().enumerate() {
        if results[..index].iter().any(|earlier| earlier.id == result.id) {
            return Err(Refusal::DuplicateResult(result.id));
        }
    }
    for (index, id) in order.iter().enumerate() {
        if order[..index].contains(id) {
            return Err(Refusal::DuplicateOrderEntry(*id));
        }
    }
    if order.len() != results.len() {
        return Err(Refusal::OrderDoesNotCoverResults);
    }

    const EMPTY: LogicalSpace = LogicalSpace { bytes: 0, file_slots: 0 };
    const EMPTY_PACK: PackSpace = PackSpace { retained: EMPTY, temporary: EMPTY };
    let mut ordered_costs = [EMPTY_PACK; MAX_PACKS];
    for (id, cost) in order.iter().zip(&mut ordered_costs) {
        let result = results
            .iter()
            .find(|result| result.id == *id)
            .ok_or(Refusal::MissingResult(*id))?;
        *cost = result.cost;
    }
    sequential::assess(&ordered_costs[..order.len()], declared_capacity).map_err(|reason| match reason {
        sequential::Refusal::PackLimitExceeded => Refusal::PackLimitExceeded,
        sequential::Refusal::Overflow => Refusal::Overflow,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST: PackResultId = PackResultId(10);
    const SECOND: PackResultId = PackResultId(20);
    const CAPACITY: LogicalSpace = space(20, 9);

    const fn space(bytes: u64, slots: u64) -> LogicalSpace {
        LogicalSpace { bytes, file_slots: slots }
    }

    const fn result(id: PackResultId, retained: LogicalSpace, temporary: LogicalSpace) -> PackResult {
        PackResult { id, cost: PackSpace { retained, temporary } }
    }

    const FIRST_RESULT: PackResult = result(FIRST, space(7, 2), space(13, 1));
    const SECOND_RESULT: PackResult = result(SECOND, space(5, 3), space(3, 4));
    const RESULTS: [PackResult; 2] = [FIRST_RESULT, SECOND_RESULT];

    #[test]
    fn explicit_order_changes_occupancy_without_changing_retention() {
        let forward = assess(&[FIRST, SECOND], &RESULTS, CAPACITY).unwrap();
        let same_order = assess(&[FIRST, SECOND], &[SECOND_RESULT, FIRST_RESULT], CAPACITY);
        assert_eq!(same_order, Ok(forward));
        assert_eq!(forward.retained_output, space(12, 5));
        assert_eq!(forward.peak_temporary, space(13, 4));
        assert_eq!(forward.peak_occupied, space(20, 9));
        assert_eq!(forward.outcome, Outcome::WithinDeclaredCapacity);

        let reverse = assess(&[SECOND, FIRST], &RESULTS, CAPACITY).unwrap();
        assert_eq!(reverse.retained_output, forward.retained_output);
        assert_eq!(reverse.peak_temporary, forward.peak_temporary);
        assert_eq!(reverse.peak_occupied, space(25, 7));
        assert_eq!(reverse.outcome, Outcome::OverDeclaredCapacity { shortfall: space(5, 0) });
    }

    #[test]
    fn duplicate_ids_refuse_before_accounting() {
        let overflowing = result(FIRST, space(u64::MAX, 0), space(1, 0));
        assert_eq!(
            assess(&[FIRST, SECOND], &[overflowing, FIRST_RESULT], CAPACITY),
            Err(Refusal::DuplicateResult(FIRST)),
        );
        assert_eq!(
            assess(&[FIRST, FIRST], &[overflowing, SECOND_RESULT], CAPACITY),
            Err(Refusal::DuplicateOrderEntry(FIRST)),
        );
    }

    #[test]
    fn refuses_empty_partial_and_unknown_orders() {
        let missing = PackResultId(30);
        assert_eq!(assess(&[], &RESULTS, CAPACITY), Err(Refusal::EmptyOrder));
        assert_eq!(assess(&[FIRST], &RESULTS, CAPACITY), Err(Refusal::OrderDoesNotCoverResults));
        assert_eq!(
            assess(&[FIRST, SECOND], &[FIRST_RESULT], CAPACITY),
            Err(Refusal::OrderDoesNotCoverResults),
        );
        assert_eq!(
            assess(&[FIRST, missing], &RESULTS, CAPACITY),
            Err(Refusal::MissingResult(missing)),
        );
    }

    #[test]
    fn enforces_the_pack_limit_on_both_lists() {
        assert_eq!(
            assess(&[FIRST; MAX_PACKS + 1], &RESULTS, CAPACITY),
            Err(Refusal::PackLimitExceeded),
        );
        assert_eq!(
            assess(&[FIRST, SECOND], &[FIRST_RESULT; MAX_PACKS + 1], CAPACITY),
            Err(Refusal::PackLimitExceeded),
        );
        let order: [PackResultId; MAX_PACKS] = core::array::from_fn(|index| PackResultId(index as u64));
        let empty_costs = order.map(|id| result(id, space(0, 0), space(0, 0)));
        assert_eq!(assess(&order, &empty_costs, CAPACITY).unwrap().outcome, Outcome::WithinDeclaredCapacity);
    }

    #[test]
    fn valid_plan_reports_checked_accounting_overflow() {
        let first = result(FIRST, space(u64::MAX, 0), space(0, 0));
        let second = result(SECOND, space(1, 0), space(0, 0));
        assert_eq!(
            assess(&[FIRST, SECOND], &[first, second], space(u64::MAX, u64::MAX)),
            Err(Refusal::Overflow),
        );
    }
}
