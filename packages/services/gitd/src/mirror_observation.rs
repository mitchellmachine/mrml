use std::ffi::{OsStr, OsString};

pub(super) struct ExpectedTransition {
    pub(super) previous: u64,
    pub(super) candidate: u64,
}

pub(super) fn parse_compare_options(options: &[OsString]) -> Option<(ExpectedTransition, bool)> {
    let (previous, candidate, show_expected) = match options {
        [previous, candidate] => (previous, candidate, false),
        [previous, candidate, option] if option == "--show-expected" => (previous, candidate, true),
        _ => return None,
    };
    Some((ExpectedTransition::parse(previous, candidate)?, show_expected))
}

impl ExpectedTransition {
    pub(super) fn parse(previous: &OsStr, candidate: &OsStr) -> Option<Self> {
        let previous = canonical_generation(previous)?;
        let candidate = canonical_generation(candidate)?;
        (previous < candidate).then_some(Self { previous, candidate })
    }

    pub(super) fn report(&self, observed: Option<u64>) -> (String, i32) {
        let Some(generation) = observed else {
            return (
                "mirror-compare-v1 result=unavailable durability=unknown capacity-release=not-authorized"
                    .to_owned(),
                1,
            );
        };
        let (result, status) = if generation == self.previous {
            ("previous", 0)
        } else if generation == self.candidate {
            ("candidate", 0)
        } else {
            ("other", 2)
        };
        (
            format!(
                "mirror-compare-v1 result={result} generation={generation} durability=unknown capacity-release=not-authorized"
            ),
            status,
        )
    }

    pub(super) fn report_with_expected(&self, observed: Option<u64>) -> (String, i32) {
        let (mut report, status) = self.report(observed);
        let selection = if observed.is_some() { "authenticated" } else { "unavailable" };
        report.push_str(&format!(
            " expected_previous_generation={} expected_candidate_generation={} selection={selection}",
            self.previous, self.candidate,
        ));
        (report, status)
    }
}

fn canonical_generation(value: &OsStr) -> Option<u64> {
    let value = value.to_str()?;
    if value.len() > 20 {
        return None;
    }
    let generation: u64 = value.parse().ok()?;
    (generation != 0 && generation.to_string() == value).then_some(generation)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_previous_candidate_other_and_unavailable() {
        let expected = ExpectedTransition::parse(OsStr::new("2"), OsStr::new("5")).unwrap();
        for (observed, status, fields) in [
            (Some(2), 0, "previous generation=2"),
            (Some(5), 0, "candidate generation=5"),
            (Some(7), 2, "other generation=7"),
            (None, 1, "unavailable"),
        ] {
            assert_eq!(
                expected.report(observed),
                (
                    format!(
                        "mirror-compare-v1 result={fields} durability=unknown capacity-release=not-authorized"
                    ),
                    status,
                )
            );
        }
    }

    #[test]
    fn compare_readout_separates_expected_generations_from_observation() {
        let plain = ["2", "5"].map(OsString::from);
        let (expected, show_expected) = parse_compare_options(&plain).unwrap();
        assert!(!show_expected);
        assert_eq!((expected.previous, expected.candidate), (2, 5));

        let detailed = ["2", "5", "--show-expected"].map(OsString::from);
        let (expected, show_expected) = parse_compare_options(&detailed).unwrap();
        assert!(show_expected);
        for (observed, result, selection, status) in [
            (Some(2), "previous generation=2", "authenticated", 0),
            (Some(5), "candidate generation=5", "authenticated", 0),
            (Some(7), "other generation=7", "authenticated", 2),
            (None, "unavailable", "unavailable", 1),
        ] {
            let base = format!(
                "mirror-compare-v1 result={result} durability=unknown capacity-release=not-authorized"
            );
            assert_eq!(
                expected.report_with_expected(observed),
                (
                    format!(
                        "{base} expected_previous_generation=2 expected_candidate_generation=5 \
                         selection={selection}"
                    ),
                    status,
                ),
            );
            assert_eq!(expected.report(observed), (base, status));
        }
        for args in [
            ["2", "5", "--other"],
            ["2", "2", "--show-expected"],
            ["2", "--show-expected", "5"],
        ] {
            assert!(parse_compare_options(&args.map(OsString::from)).is_none());
        }
    }

    #[test]
    fn requires_ordered_distinct_canonical_nonzero_generations() {
        for (previous, candidate) in [
            ("0", "5"),
            ("02", "5"),
            ("2", "+5"),
            ("2", "5 "),
            ("2", ""),
            ("5", "5"),
            ("5", "2"),
            ("2", "18446744073709551616"),
        ] {
            assert!(ExpectedTransition::parse(OsStr::new(previous), OsStr::new(candidate)).is_none());
        }
        assert!(
            ExpectedTransition::parse(OsStr::new("2"), OsStr::new("18446744073709551615")).is_some()
        );
    }
}
