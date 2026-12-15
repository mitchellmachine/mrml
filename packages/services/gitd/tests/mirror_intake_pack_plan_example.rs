//! Standalone developer example for the portable logical planner.
//!
//! With no arguments, show the effect of order on peak occupancy. The named
//! cases exercise bounds and refusals using only synthetic labels and costs.

use std::process::ExitCode;

use mrml_gitd_edge::offline_pack_plan::{
    self, Assessment, LogicalSpace, MAX_PACKS, Outcome, PackResult, PackResultId, PackSpace, Refusal,
};

const FIRST: PackResultId = PackResultId(10);
const SECOND: PackResultId = PackResultId(20);
const NO_COST: LogicalSpace = space(0, 0);
const MAX_BUDGET: LogicalSpace = space(u64::MAX, u64::MAX);

const fn space(bytes: u64, file_slots: u64) -> LogicalSpace {
    LogicalSpace { bytes, file_slots }
}

const fn result(id: PackResultId, retained: LogicalSpace, temporary: LogicalSpace) -> PackResult {
    PackResult { id, cost: PackSpace { retained, temporary } }
}

fn report(label: &str, assessment: Assessment) {
    let (outcome, shortfall) = match assessment.outcome {
        Outcome::WithinDeclaredCapacity => ("within-declared-capacity", NO_COST),
        Outcome::OverDeclaredCapacity { shortfall } => ("over-declared-capacity", shortfall),
    };
    println!(
        "offline-pack-plan-example input=synthetic order={label} outcome={outcome} \
         retained_bytes={} retained_slots={} peak_bytes={} peak_slots={} \
         short_bytes={} short_slots={} backing=unverified admission=not-assessed",
        assessment.retained_output.bytes,
        assessment.retained_output.file_slots,
        assessment.peak_occupied.bytes,
        assessment.peak_occupied.file_slots,
        shortfall.bytes,
        shortfall.file_slots,
    );
}

fn order_examples() -> Result<(), Refusal> {
    let results = [
        result(FIRST, space(7, 2), space(13, 1)),
        result(SECOND, space(5, 3), space(3, 4)),
    ];
    for (order, label) in [([FIRST, SECOND], "forward"), ([SECOND, FIRST], "reverse")] {
        report(label, offline_pack_plan::assess(&order, &results, space(20, 9))?);
    }
    Ok(())
}

fn many_packs(order_count: usize, result_count: usize, budget: LogicalSpace) -> Result<Assessment, Refusal> {
    let order: [PackResultId; MAX_PACKS + 1] = std::array::from_fn(|index| PackResultId(index as u64));
    let results = order.map(|id| result(id, space(1, 1), space(2, 1)));
    offline_pack_plan::assess(&order[..order_count], &results[..result_count], budget)
}

fn byte_overflow(order: [PackResultId; 2]) -> Result<Assessment, Refusal> {
    let results = [
        result(FIRST, space(u64::MAX, 0), NO_COST),
        result(SECOND, space(1, 0), NO_COST),
    ];
    offline_pack_plan::assess(&order, &results, MAX_BUDGET)
}

fn slot_overflow() -> Result<Assessment, Refusal> {
    let results = [
        result(FIRST, space(0, u64::MAX), NO_COST),
        result(SECOND, NO_COST, space(0, 1)),
    ];
    offline_pack_plan::assess(&[FIRST, SECOND], &results, MAX_BUDGET)
}

fn refusal_label(refusal: Refusal) -> &'static str {
    match refusal {
        Refusal::PackLimitExceeded => "pack-limit-exceeded",
        Refusal::EmptyOrder => "empty-order",
        Refusal::DuplicateResult(_) => "duplicate-result",
        Refusal::DuplicateOrderEntry(_) => "duplicate-order-entry",
        Refusal::OrderDoesNotCoverResults => "order-does-not-cover-results",
        Refusal::MissingResult(_) => "missing-result",
        Refusal::Overflow => "overflow",
    }
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: offline-pack-plan-example [maximum|maximum-slot-short|order-over-max|\
         results-over-max|overflow-bytes|overflow-slots|duplicate-order|unknown-order]"
    );
    ExitCode::from(64)
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let result = match args.next() {
        None => order_examples(),
        Some(case) if args.next().is_none() => {
            let Some(label) = case.to_str() else {
                return usage();
            };
            let assessment = match label {
                "maximum" => many_packs(MAX_PACKS, MAX_PACKS, space(34, 33)),
                "maximum-slot-short" => many_packs(MAX_PACKS, MAX_PACKS, space(34, 32)),
                "order-over-max" => many_packs(MAX_PACKS + 1, MAX_PACKS, MAX_BUDGET),
                "results-over-max" => many_packs(MAX_PACKS, MAX_PACKS + 1, MAX_BUDGET),
                "overflow-bytes" => byte_overflow([FIRST, SECOND]),
                "overflow-slots" => slot_overflow(),
                "duplicate-order" => byte_overflow([FIRST, FIRST]),
                "unknown-order" => byte_overflow([FIRST, PackResultId(30)]),
                _ => return usage(),
            };
            assessment.map(|assessment| report(label, assessment))
        }
        Some(_) => return usage(),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(refusal) => {
            eprintln!(
                "offline-pack-plan-example input=synthetic result=refused reason={} \
                 backing=unverified admission=not-assessed",
                refusal_label(refusal)
            );
            ExitCode::from(2)
        }
    }
}
