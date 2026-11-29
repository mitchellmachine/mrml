use super::*;
use crate::peer_pair::{PeerError, RenderPeerPair, RenderPeerPolicy, RenderServiceEndpoint};
use mrml_kernel::{
    IsolationAdmissionTable, IsolationApplicationSpec, IsolationMode, IsolationPlacement,
    IsolationServiceSpec, RoutedIsolationApplication, RoutedIsolationService, TotalMicrovmClass,
    prepare_isolation_application_route, prepare_isolation_service_route,
};

struct Roles {
    table: IsolationAdmissionTable<2>,
    client: RoutedIsolationApplication<()>,
    provider: RoutedIsolationService<RenderServiceEndpoint<()>>,
    policy: RenderPeerPolicy,
}
impl Roles {
    fn new() -> Self {
        Self::measured(
            [9; 64],
            RenderServiceEndpoint::fixture([10; 64], ()),
            [10; 64],
        )
    }

    fn measured(
        app_artifact: [u8; 64],
        endpoint: RenderServiceEndpoint<()>,
        service_artifact: [u8; 64],
    ) -> Self {
        let mut table = IsolationAdmissionTable::new(IsolationMode::TotalMicrovm, 3, 4).unwrap();
        let application = IsolationApplicationSpec::new(
            ObjectId(100),
            ObjectId(104),
            1,
            app_artifact,
            3,
            4,
            IsolationPlacement::Microvm,
        )
        .unwrap();
        let graphics = IsolationServiceSpec::new(
            ObjectId(101),
            ObjectId(105),
            wire::INTERFACE_GENERATION,
            2,
            3,
            4,
            TotalMicrovmClass::MicrovmEligible,
            IsolationPlacement::Microvm,
        )
        .unwrap();
        let client = prepare_isolation_application_route(&mut table, application)
            .unwrap()
            .commit(&mut table, ())
            .unwrap();
        let provider = prepare_isolation_service_route(&mut table, graphics)
            .unwrap()
            .commit(&mut table, endpoint)
            .unwrap();
        Self {
            table,
            client,
            provider,
            policy: RenderPeerPolicy {
                application,
                graphics,
                service_artifact,
                call_objects: [ObjectId(106), ObjectId(107)],
                binding_generation: 5,
            },
        }
    }
    fn signals(&self, f: &mut Fixture) -> [Capability; 2] {
        self.policy
            .call_objects
            .map(|id| f.caps.insert(id, Rights::SIGNAL).unwrap())
    }
}

#[test]
#[ignore = "requires independently signed ordinary Graphics role fixtures and both pinned roots"]
fn signed_role_images_select_the_hosted_pair() {
    extern crate std;
    use mrml_kernel::{ArtifactKind, SignedArtifact, TrustRoot};
    use std::io::Read;

    fn root(key: &str, kind: ArtifactKind) -> TrustRoot {
        let text = std::env::var(key).unwrap();
        assert_eq!(text.len(), 128);
        let digest =
            core::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap());
        TrustRoot::new(kind, digest, 1)
    }
    fn read_bundle(name: &str) -> std::vec::Vec<u8> {
        let base =
            std::path::PathBuf::from(std::env::var_os("MRML_GRAPHICS_TASK_PROFILE").unwrap());
        let mut bytes = std::vec::Vec::new();
        std::fs::File::open(base.join(name))
            .unwrap()
            .take(1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .unwrap();
        assert!(bytes.len() <= 1024 * 1024);
        bytes
    }

    let client_bytes = read_bundle("app.signed");
    let provider_bytes = read_bundle("service.signed");
    let app_root = root("MRML_GRAPHICS_CLIENT_ROOT", ArtifactKind::ApplicationImage);
    let graphics_root = root("MRML_GRAPHICS_PROVIDER_ROOT", ArtifactKind::ServiceImage);
    let app = SignedArtifact::decode(&client_bytes)
        .unwrap()
        .verify_executable(&app_root, ArtifactKind::ApplicationImage)
        .unwrap();
    let graphics = SignedArtifact::decode(&provider_bytes)
        .unwrap()
        .verify_executable(&graphics_root, ArtifactKind::ServiceImage)
        .unwrap();
    let app_artifact = *app.artifact().digest();
    let service_artifact = *graphics.artifact().digest();
    assert_ne!(app_artifact, service_artifact);
    for (image, selected) in [(&app, &app_artifact), (&graphics, &app_artifact)] {
        assert!(matches!(
            RenderServiceEndpoint::<()>::launch(image, selected, |_| -> Result<(), ()> {
                panic!("rejected role reached backend")
            }),
            Err(crate::peer_pair::RenderServiceLaunchError::WrongImage)
        ));
    }
    let provider =
        RenderServiceEndpoint::launch(&graphics, &service_artifact, |_| Ok::<(), ()>(())).unwrap();
    let r = Roles::measured(app_artifact, provider, service_artifact);
    let mut f = Fixture::new(1130);
    let signals = r.signals(&mut f);
    let mut page = [0; PAGE_SIZE as usize];
    let mut pair = RenderPeerPair::bind(
        r.policy,
        &r.client,
        &r.provider,
        &f.projection,
        f.peers,
        signals,
        &r.table,
        &f.caps,
        &mut page,
    )
    .unwrap();
    let frame = request().encode().unwrap();
    let note = pair
        .submit(&r.table, &f.caps, signals[0], &mut page, &frame)
        .unwrap();
    assert_eq!(
        pair.receive(&r.table, &f.caps, signals[1], &page, note),
        Ok(frame)
    );
    let reply = wire::encode_response(Ok(4));
    let done = pair
        .respond(&r.table, &f.caps, signals[1], &mut page, note, &reply)
        .unwrap();
    f.caps.revoke(signals[1]).unwrap();
    assert_eq!(
        pair.collect(&r.table, &f.caps, signals[0], &mut page, done),
        Err(PeerError::GrantDenied)
    );
}

#[test]
fn each_direction_requires_its_own_grant_and_exact_reply() {
    let mut f = Fixture::new(1101);
    let r = Roles::new();
    let signals = r.signals(&mut f);
    let mut page = [0; PAGE_SIZE as usize];
    let mut pair = RenderPeerPair::bind(
        r.policy,
        &r.client,
        &r.provider,
        &f.projection,
        f.peers,
        signals,
        &r.table,
        &f.caps,
        &mut page,
    )
    .unwrap();
    let frame = request().encode().unwrap();
    assert_eq!(
        pair.submit(&r.table, &f.caps, signals[1], &mut page, &frame),
        Err(PeerError::GrantDenied)
    );
    let note = pair
        .submit(&r.table, &f.caps, signals[0], &mut page, &frame)
        .unwrap();
    assert_eq!(
        pair.receive(&r.table, &f.caps, signals[0], &page, note),
        Err(PeerError::GrantDenied)
    );
    assert_eq!(
        pair.receive(&r.table, &f.caps, signals[1], &page, note),
        Ok(frame)
    );
    let reply = wire::encode_response(Ok(4));
    assert_eq!(
        pair.respond(
            &r.table,
            &f.caps,
            signals[1],
            &mut page,
            note,
            &wire::encode_response(Ok(5))
        ),
        Err(PeerError::InvalidFrame)
    );
    let done = pair
        .respond(&r.table, &f.caps, signals[1], &mut page, note, &reply)
        .unwrap();
    assert_eq!(
        pair.collect(&r.table, &f.caps, signals[1], &mut page, done),
        Err(PeerError::GrantDenied)
    );
    assert_eq!(
        pair.collect(&r.table, &f.caps, signals[0], &mut page, done),
        Ok(reply)
    );
    assert!(
        pair.collect(&r.table, &f.caps, signals[0], &mut page, done)
            .is_err()
    );
}

#[test]
fn retirement_relaunch_and_revocation_cut_off_in_flight_calls() {
    for loss in 0..4 {
        let mut f = Fixture::new(1110 + loss);
        let mut r = Roles::new();
        let signals = r.signals(&mut f);
        let mut page = [0; PAGE_SIZE as usize];
        let mut pair = RenderPeerPair::bind(
            r.policy,
            &r.client,
            &r.provider,
            &f.projection,
            f.peers,
            signals,
            &r.table,
            &f.caps,
            &mut page,
        )
        .unwrap();
        let note = pair
            .submit(
                &r.table,
                &f.caps,
                signals[0],
                &mut page,
                &request().encode().unwrap(),
            )
            .unwrap();
        let expected = match loss {
            0 => {
                r.client.retire_in(&mut r.table).unwrap();
                let next = prepare_isolation_application_route(&mut r.table, r.policy.application)
                    .unwrap()
                    .commit(&mut r.table, ())
                    .unwrap();
                assert!(next.is_live_in(&r.table));
                PeerError::StaleLaunch
            }
            1 => {
                r.table.retire(r.provider.domain()).unwrap();
                let next = prepare_isolation_service_route(&mut r.table, r.policy.graphics)
                    .unwrap()
                    .commit(&mut r.table, ())
                    .unwrap();
                assert!(next.is_live_in(&r.table));
                PeerError::StaleLaunch
            }
            i => {
                let index = usize::from(i - 2);
                f.caps.revoke(signals[index]).unwrap();
                let fresh = f
                    .caps
                    .insert(r.policy.call_objects[index], Rights::SIGNAL)
                    .unwrap();
                assert_ne!(fresh, signals[index]);
                PeerError::GrantDenied
            }
        };
        assert_eq!(
            pair.receive(&r.table, &f.caps, signals[1], &page, note),
            Err(expected)
        );
    }
}

#[test]
fn owner_selection_and_ordered_peer_projection_precede_publication() {
    let mut f = Fixture::new(1120);
    let r = Roles::new();
    let signals = r.signals(&mut f);
    let mut page = [0; PAGE_SIZE as usize];
    let mut wrong = r.policy;
    wrong.application = IsolationApplicationSpec::new(
        ObjectId(100),
        ObjectId(104),
        1,
        [8; 64],
        3,
        4,
        IsolationPlacement::Microvm,
    )
    .unwrap();
    assert!(matches!(
        RenderPeerPair::bind(
            wrong,
            &r.client,
            &r.provider,
            &f.projection,
            f.peers,
            signals,
            &r.table,
            &f.caps,
            &mut page
        ),
        Err(PeerError::WrongPair)
    ));
    let swapped = [f.peers[1], f.peers[0]];
    assert!(
        RenderPeerPair::bind(
            r.policy,
            &r.client,
            &r.provider,
            &f.projection,
            swapped,
            signals,
            &r.table,
            &f.caps,
            &mut page
        )
        .is_err()
    );
    let broad = f
        .caps
        .insert(r.policy.call_objects[0], Rights::SIGNAL.union(Rights::READ))
        .unwrap();
    assert!(matches!(
        RenderPeerPair::bind(
            r.policy,
            &r.client,
            &r.provider,
            &f.projection,
            f.peers,
            [broad, signals[1]],
            &r.table,
            &f.caps,
            &mut page
        ),
        Err(PeerError::GrantDenied)
    ));
    assert_eq!(page, [0; PAGE_SIZE as usize]);
}
