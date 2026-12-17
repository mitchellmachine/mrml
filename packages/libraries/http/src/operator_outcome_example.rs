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
