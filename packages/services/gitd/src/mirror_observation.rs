use std::ffi::OsStr;

pub(super) struct ExpectedTransition {
    pub(super) previous: u64,
    pub(super) candidate: u64,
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
