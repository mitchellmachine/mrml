#[cfg(feature = "stopped-replacement-fixture")]
pub use mixed_images::{check_completed_pair_constructor, FixtureRegistrationObservation, FixtureWorkloadError, FixtureWorkloadReceiver};
#[cfg(all(target_os = "linux", feature = "stopped-replacement-fixture"))]
pub use mixed_images::with_fixture_registration;

mod mixed_images {
    use super::*;
    use mrml_kernel::IsolationApplicationSpec;

    include!("mixed_pair_fixture.rs");

    fn exercise(
        app: &VerifiedExecutable<'_>,
        service: &VerifiedExecutable<'_>,
        maximum: RuntimeIsolationPlacement,
    ) {
        exercise_with_custody(app, service, maximum, |_| {});
    }

    #[test]
    fn recovered_mixed_pair_stages_and_unwinds() {
        let fixture = hosted_recovery_probe::tests::signed_recovery_image_fixture;
        let (a, ar) = fixture(0x61, ArtifactKind::ApplicationImage);
        let (s, sr) = fixture(0x62, ArtifactKind::ServiceImage);
        let app = SignedArtifact::decode(&a)
            .unwrap()
            .verify_executable(&ar, ArtifactKind::ApplicationImage)
            .unwrap();
        let service = SignedArtifact::decode(&s)
            .unwrap()
            .verify_executable(&sr, ArtifactKind::ServiceImage)
            .unwrap();
        for maximum in [
            RuntimeIsolationPlacement::Microvm,
            RuntimeIsolationPlacement::NativeService,
        ] {
            exercise(&app, &service, maximum);
        }
    }

    #[test]
    #[ignore = "requires the independently signed development Graphics image envelopes and public roots"]
    fn recovered_signed_graphics_pair_stages_and_unwinds() {
        exercise_signed_pair(|_| {});
    }

    include!("service_pair_tests.rs");
    include!("development_release_tests.rs");
}
