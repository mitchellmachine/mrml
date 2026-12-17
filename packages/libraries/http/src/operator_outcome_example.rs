//! Socket-free example of an operator view over one returned result and report.

use super::{DirectAddressSource, DirectAttemptReason, DirectAttemptReport, HappyEyeballsError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Outcome {
    NotObserved,
    Response(DirectAddressSource),
    RouteWithdrawn,
    DeadlineExhausted,
    BudgetRejected,
    OtherFailure,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct OutcomeView {
    outcome: Outcome,
    last_started: Option<DirectAttemptReason>,
}

type Returned<T> = (Result<(T, DirectAddressSource), HappyEyeballsError>, DirectAttemptReport);

fn outcome_view<T>(observation: Option<&Returned<T>>) -> OutcomeView {
    let Some((result, report)) = observation else {
        return OutcomeView {
            outcome: Outcome::NotObserved,
            last_started: None,
        };
    };
    let outcome = match result {
        Ok((_, source)) => Outcome::Response(*source),
        Err(HappyEyeballsError::NetworkChanged) => Outcome::RouteWithdrawn,
        Err(HappyEyeballsError::Deadline) if report.deadline_exhausted => Outcome::DeadlineExhausted,
        Err(HappyEyeballsError::Deadline) => Outcome::BudgetRejected,
        Err(_) => Outcome::OtherFailure,
    };
    OutcomeView {
        outcome,
        last_started: report.last_started,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RecordResult {
    Pending,
    Recorded,
    AlreadyRecorded,
    OutOfRange,
}

#[derive(Debug, Default, Eq, PartialEq)]
struct TerminalTotals {
    responses: usize,
    route_withdrawals: usize,
    elapsed_deadlines: usize,
    rejected_budgets: usize,
    other_failures: usize,
}

/// Each slot belongs to one caller-assigned request for the life of the batch.
struct ObservationBatch<const CAPACITY: usize> {
    completed: [Option<Outcome>; CAPACITY],
}

impl<const CAPACITY: usize> ObservationBatch<CAPACITY> {
    fn new() -> Self {
        Self { completed: [None; CAPACITY] }
    }

    fn observe(&mut self, slot: usize, view: OutcomeView) -> RecordResult {
        let Some(completed) = self.completed.get_mut(slot) else {
            return RecordResult::OutOfRange;
        };
        if completed.is_some() {
            return RecordResult::AlreadyRecorded;
        }
        if view.outcome == Outcome::NotObserved {
            return RecordResult::Pending;
        }
        *completed = Some(view.outcome);
        RecordResult::Recorded
    }

    fn pending(&self) -> usize {
        self.completed.iter().filter(|result| result.is_none()).count()
    }

    fn terminal_totals(&self) -> TerminalTotals {
        let mut totals = TerminalTotals::default();
        for outcome in self.completed.iter().flatten() {
            match outcome {
                Outcome::Response(_) => totals.responses += 1,
                Outcome::RouteWithdrawn => totals.route_withdrawals += 1,
                Outcome::DeadlineExhausted => totals.elapsed_deadlines += 1,
                Outcome::BudgetRejected => totals.rejected_budgets += 1,
                Outcome::OtherFailure => totals.other_failures += 1,
                Outcome::NotObserved => {}
            }
        }
        totals
    }
}

#[test]
fn operator_view_distinguishes_returned_outcomes_from_no_observation() {
    assert_eq!(
        outcome_view::<()>(None),
        OutcomeView {
            outcome: Outcome::NotObserved,
            last_started: None,
        }
    );

    let started = DirectAttemptReport {
        last_started: Some(DirectAttemptReason::Initial),
        deadline_exhausted: false,
    };
    let elapsed = DirectAttemptReport {
        deadline_exhausted: true,
        ..started
    };
    let empty = DirectAttemptReport::default();
    let source = DirectAddressSource::AddressRecord;
    for (result, report, expected) in [
        (Ok(((), source)), started, Outcome::Response(source)),
        (
            Err(HappyEyeballsError::NetworkChanged),
            started,
            Outcome::RouteWithdrawn,
        ),
        (
            Err(HappyEyeballsError::Deadline),
            elapsed,
            Outcome::DeadlineExhausted,
        ),
        (
            Err(HappyEyeballsError::Deadline),
            empty,
            Outcome::BudgetRejected,
        ),
        (
            Err(HappyEyeballsError::NoConnection),
            started,
            Outcome::OtherFailure,
        ),
    ] {
        assert_eq!(
            outcome_view(Some(&(result, report))),
            OutcomeView {
                outcome: expected,
                last_started: report.last_started,
            }
        );
    }
}

#[test]
fn operator_batch_counts_each_terminal_request_once() {
    let pending = outcome_view::<()>(None);
    let report = DirectAttemptReport {
        last_started: Some(DirectAttemptReason::Initial),
        deadline_exhausted: false,
    };
    let response = outcome_view(Some(&(Ok(((), DirectAddressSource::AddressRecord)), report)));
    let withdrawn = outcome_view(Some(&(
        Err::<((), DirectAddressSource), _>(HappyEyeballsError::NetworkChanged),
        report,
    )));
    let deadline = outcome_view(Some(&(
        Err::<((), DirectAddressSource), _>(HappyEyeballsError::Deadline),
        DirectAttemptReport { deadline_exhausted: true, ..report },
    )));
    let mut batch = ObservationBatch::<4>::new();

    assert_eq!(batch.observe(0, pending), RecordResult::Pending);
    assert_eq!(batch.observe(1, pending), RecordResult::Pending);
    assert_eq!(batch.pending(), 4);
    assert_eq!(batch.terminal_totals(), TerminalTotals::default());

    // Request 1 finishes first, even though request 0 was observed first.
    assert_eq!(batch.observe(1, response), RecordResult::Recorded);
    assert_eq!(batch.observe(1, response), RecordResult::AlreadyRecorded);
    assert_eq!(batch.observe(1, pending), RecordResult::AlreadyRecorded);
    assert_eq!(batch.pending(), 3);
    assert_eq!(
        batch.terminal_totals(),
        TerminalTotals { responses: 1, ..TerminalTotals::default() }
    );

    // A distinct request can have the same final view and still count separately.
    assert_eq!(batch.observe(0, response), RecordResult::Recorded);
    assert_eq!(batch.observe(2, withdrawn), RecordResult::Recorded);
    assert_eq!(batch.observe(3, deadline), RecordResult::Recorded);
    assert_eq!(batch.observe(3, deadline), RecordResult::AlreadyRecorded);
    assert_eq!(batch.observe(4, response), RecordResult::OutOfRange);
    assert_eq!(batch.pending(), 0);
    assert_eq!(
        batch.terminal_totals(),
        TerminalTotals {
            responses: 2,
            route_withdrawals: 1,
            elapsed_deadlines: 1,
            ..TerminalTotals::default()
        }
    );
}
