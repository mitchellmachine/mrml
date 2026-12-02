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
    for scenario in 0..8 {
        let loss = scenario % 4;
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
        let note = if scenario < 4 {
            pair.submit(
                &r.table,
                &f.caps,
                signals[0],
                &mut page,
                &request().encode().unwrap(),
            )
        } else {
            let mut storage = [0; wire::ready::MAX_REQUEST];
            let group = wire::ready::encode(&[request(); 2], &mut storage).unwrap();
            assert_eq!(
                pair.submit_ready(&r.table, &f.caps, signals[1], &mut page, group),
                Err(PeerError::GrantDenied)
            );
            pair.submit_ready(&r.table, &f.caps, signals[0], &mut page, group)
        }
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
            pair.receive_ready(
                &r.table,
                &f.caps,
                signals[1],
                &page,
                note,
                &mut [0; wire::ready::MAX_REQUEST]
            ),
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

#[test]
fn ready_and_scalar_turns_match_through_the_routed_pair_and_guest_renderer() {
    use crate::guest_service::{GuestRenderIo, Receipt, TARGET_BYTES, serve_once};
    use mrml_kernel::TaskId;
    const LOCAL: TaskId = TaskId::from_token((1 << 32) | 4);

    struct Io<'a> {
        input: &'a [u8],
        image: &'a mut [u8; TARGET_BYTES],
        output: [u8; wire::ready::MAX_REPLY],
        bytes: usize,
    }
    impl GuestRenderIo for Io<'_> {
        fn receive(&mut self, frame: &mut [u8]) -> Option<Receipt> {
            frame[..self.input.len()].copy_from_slice(self.input);
            Some(Receipt {
                sender: LOCAL,
                bytes: self.input.len(),
                capabilities: 0,
            })
        }
        fn authorize_target_write(&mut self) -> bool {
            true
        }
        fn write_target(&mut self, offset: usize, bytes: &[u8]) -> bool {
            self.image[offset..offset + bytes.len()].copy_from_slice(bytes);
            true
        }
        fn reply(&mut self, frame: &[u8]) -> bool {
            assert_eq!(self.bytes, 0);
            self.output[..frame.len()].copy_from_slice(frame);
            self.bytes = frame.len();
            true
        }
    }

    let mut calls = [request(); wire::ready::MAX_CALLS];
    for (i, call) in calls.iter_mut().enumerate() {
        call.x = (i % 3) as u32;
        call.rgb = 0x120030 + i as u32;
    }
    calls[4].x = 4; // Canonical call, rejected by target bounds.
    let mut scalar = None;
    for group in [1, wire::ready::MAX_CALLS] {
        let mut f = Fixture::new(1140 + group as u16);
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
        let mut image = [7; TARGET_BYTES];
        let mut results = [0; wire::ready::MAX_REPLY];
        let mut written = 0;
        let mut exchanges = 0;
        for chunk in calls.chunks(group) {
            let mut buffer = [0; wire::ready::MAX_REQUEST];
            let frame = wire::ready::encode(chunk, &mut buffer).unwrap();
            let note = if group == 1 {
                pair.submit(&r.table, &f.caps, signals[0], &mut page, frame)
            } else {
                assert_eq!(
                    pair.submit(&r.table, &f.caps, signals[0], &mut page, frame),
                    Err(PeerError::InvalidFrame)
                );
                pair.submit_ready(&r.table, &f.caps, signals[0], &mut page, frame)
            }
            .unwrap();
            exchanges += 1;
            assert_eq!(note.sequence(), exchanges);
            assert_eq!(
                pair.submit_ready(&r.table, &f.caps, signals[0], &mut page, frame),
                Err(PeerError::PendingCall)
            );
            let mut received = [0; wire::ready::MAX_REQUEST];
            let n = pair
                .receive_ready(&r.table, &f.caps, signals[1], &page, note, &mut received)
                .unwrap();
            assert_eq!(frame, &received[..n]);
            let mut io = Io {
                input: &received[..n],
                image: &mut image,
                output: [0; wire::ready::MAX_REPLY],
                bytes: 0,
            };
            serve_once(&mut io, LOCAL).unwrap();
            let reply = &io.output[..io.bytes];
            assert_eq!(
                pair.respond(
                    &r.table,
                    &f.caps,
                    signals[1],
                    &mut page,
                    note,
                    &reply[..reply.len() - 1]
                ),
                Err(PeerError::InvalidFrame)
            );
            let done = pair
                .respond(&r.table, &f.caps, signals[1], &mut page, note, reply)
                .unwrap();
            assert_eq!(done.sequence(), exchanges);
            written += pair
                .collect_ready(
                    &r.table,
                    &f.caps,
                    signals[0],
                    &mut page,
                    done,
                    &mut results[written..],
                )
                .unwrap();
            assert!(
                pair.collect_ready(&r.table, &f.caps, signals[0], &mut page, done, &mut [])
                    .is_err()
            );
        }
        assert_eq!(exchanges as usize, calls.len() / group);
        assert_eq!(written, wire::ready::MAX_REPLY);
        for (i, (call, reply)) in calls
            .iter()
            .zip(results.chunks_exact(wire::RESPONSE_BYTES))
            .enumerate()
        {
            let expected = if i == 4 {
                Err(wire::ReplaceOpaqueError::InvalidRequest)
            } else {
                Ok(4)
            };
            assert_eq!(call.decode_response(reply), Some(expected));
        }
        if group == 1 {
            scalar = Some((image, results));
        } else {
            assert_eq!(Some((image, results)), scalar);
        }
    }
}
