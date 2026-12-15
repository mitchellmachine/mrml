//! Pure development tooling for the local mirror intake preflight.

#[path = "../src/mirror_intake_assessment.rs"]
mod mirror_intake_assessment;
#[path = "mirror_intake_resources.rs"]
pub mod owner;

pub use mirror_intake_assessment::{Assessment, Bound, Declared, Deficit, LogicalFit, Outcome, assess};

#[cfg(test)]
use mirror_intake_assessment::MAX_PACK_BYTES;
#[cfg(test)]
use mrml_git::ObjectFormat;

#[cfg(test)]
mod deficit_tests {
    use super::*;

    fn sample() -> Declared {
        Declared {
            format: ObjectFormat::Sha256,
            pack: 128,
            decoded: 64,
            objects: 4,
            largest: 32,
            decoder: Bound::Upper(320),
            index: Bound::Unused,
            scratch_capacity: Some((68, 4)),
        }
    }

    #[test]
    fn reports_both_declared_scratch_deficits_in_first_blocker_order() {
        let input = Declared { scratch_capacity: Some((67, 3)), ..sample() };
        let result = assess(&input).unwrap();
        assert!(matches!(result.outcome, Outcome::Over("scratch-bytes", 68, 67)));
        assert_eq!(
            result.deficits().copied().collect::<Vec<_>>(),
            [
                Deficit { budget: "scratch-bytes", required: 68, limit: 67 },
                Deficit { budget: "scratch-slots", required: 4, limit: 3 },
            ]
        );
        assert_eq!(assess(&sample()).unwrap().deficits().count(), 0);
    }

    #[test]
    fn keeps_unknown_bounds_and_reports_only_proven_deficits() {
        let input = Declared {
            format: ObjectFormat::Sha1,
            decoder: Bound::Unknown,
            index: Bound::Unknown,
            ..sample()
        };
        let result = assess(&input).unwrap();
        assert!(matches!(result.outcome, Outcome::Indeterminate));
        assert_eq!(result.deficits().count(), 0);

        let input = Declared {
            pack: MAX_PACK_BYTES + 15,
            decoded: 64 << 20,
            scratch_capacity: None,
            ..input
        };
        let result = assess(&input).unwrap();
        assert!(matches!(result.outcome, Outcome::Over("pack", _, _)));
        assert_eq!(
            result.deficits().map(|deficit| deficit.budget).collect::<Vec<_>>(),
            ["pack", "logical-scratch", "decoder"]
        );
        assert_eq!(result.deficits().last().unwrap().required, result.decoder_floor);
    }

    #[test]
    fn refuses_a_declared_work_upper_below_the_computed_floor() {
        let input = Declared { decoder: Bound::Upper(287), ..sample() };
        assert!(assess(&input).is_none());
    }
}
