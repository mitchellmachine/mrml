//! Signed explicit test profile. The client originates every request, the
//! provider executes the renderer, and the client validates both completions.
//! The monitor schedules one vCPU at a time and carries only bounded frames.
use super::*;
use mrml_interface_graphics_render_v1 as wire;
use mrml_kernel::{
    IoReadCompleter, IsolationAdmissionTable, IsolationMode, IsolationPlacement,
    IsolationServiceSpec, MicrovmInterfaceQueueError, MicrovmInterfaceQueueIdentity,
    MicrovmInterfaceQueuePair, TotalMicrovmClass, VmDeadlineOutcome,
    prepare_isolation_service_route,
};

const PAGE: u64 = 0xffff_8001_400f_0000;
const MAILBOX: usize = 1024;

fn prepare(
    system: &KvmSystem,
    variable: &str,
    bundle_name: &str,
    root_name: &str,
) -> (PreparedKvmGuest<8>, [u8; 64]) {
    let path =
        mrml_runtime::environment_variable(variable).expect("set both diagnostic image paths");
    let image = mrml_runtime::read_file_bounded(path.as_str(), 1024 * 1024).unwrap();
    let profile = mrml_runtime::environment_variable("MRML_GRAPHICS_QUEUE_PROFILE")
        .expect("set the signed test profile directory");
    let bundle_path = mrml_runtime::join_path(&profile, bundle_name);
    let root_path = mrml_runtime::join_path(&profile, root_name);
    let signed =
        mrml_runtime::read_file_bounded(&bundle_path, SIGNED_ARTIFACT_OVERHEAD_BYTES + 1024 * 1024)
            .unwrap();
    let public = mrml_runtime::read_file_bounded(&root_path, LAMPORT_PUBLIC_KEY_BYTES).unwrap();
    assert_eq!(public.len(), LAMPORT_PUBLIC_KEY_BYTES);
    let root = TrustRoot::new(ArtifactKind::VmImage, Sha3_512::digest(&public), 1);
    let artifact = SignedArtifact::decode(&signed).unwrap();
    let executable = artifact
        .verify_executable(&root, ArtifactKind::VmImage)
        .unwrap();
    let expected = Sha3_512::digest(&image);
    assert_eq!(
        executable.artifact().digest(),
        &expected,
        "signed fixture does not match the selected role image"
    );
    let layout = KvmLaunchLayout::new(
        0x10_0000,
        16,
        0x20_0000,
        0xffff_8001_4000_0000,
        0x30_0000,
        0xffff_8001_5000_0000,
        0x40_0000,
        0xffff_8001_6000_0000,
        PRIVILEGE_STACK_ARENA_PAGES,
        false,
    )
    .unwrap();
    (
        system
            .prepare_guest(0, &executable, &valid_handoff(), layout)
            .unwrap(),
        expected,
    )
}

fn halt(guest: &mut PreparedKvmGuest<8>) {
    assert_eq!(
        guest.run_with_deadline(0, 1_000_000).unwrap(),
        VmDeadlineOutcome::Exit(VmExit::Halted)
    );
}

fn complete_read(guest: &mut PreparedKvmGuest<8>, port: u16, value: u32) {
    let outcome = guest.run_with_deadline(0, 1_000_000).unwrap();
    assert!(
        matches!(outcome, VmDeadlineOutcome::Exit(VmExit::Io {port: actual,size:4,write:false,..}) if actual == port),
        "unexpected exit {outcome:?}"
    );
    guest.complete_io_read(0, port, 4, value).unwrap();
}

#[test]
#[ignore = "requires nested/live KVM and both release diagnostic images"]
fn signed_pair_draws_and_rejects_revoked_write() {
    let system = KvmSystem::open().unwrap();
    let mut admission =
        IsolationAdmissionTable::<2>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
    let spec = |domain, interface| {
        IsolationServiceSpec::new(
            ObjectId(domain),
            ObjectId(interface),
            1,
            1,
            1,
            1,
            TotalMicrovmClass::MicrovmEligible,
            IsolationPlacement::Microvm,
        )
        .unwrap()
    };
    let pending = prepare_isolation_service_route(&mut admission, spec(0xd41, 0xd42)).unwrap();
    let (mut client, client_digest) = prepare(
        &system,
        "MRML_GRAPHICS_QUEUE_CLIENT",
        "client.signed",
        "client.public",
    );
    let caller = pending.commit(&mut admission, client_digest).unwrap();
    let pending = prepare_isolation_service_route(&mut admission, spec(0xd43, 0xd44)).unwrap();
    let (mut provider, provider_digest) = prepare(
        &system,
        "MRML_GRAPHICS_QUEUE_PROVIDER",
        "provider.signed",
        "provider.public",
    );
    assert_ne!(client_digest, provider_digest);
    let service = pending.commit(&mut admission, provider_digest).unwrap();

    let mut caps = CapabilitySpace::<8>::new();
    let mut memory = MemoryPoolTable::<1, 1, 2>::new(0xd45).unwrap();
    let (pool, quota) = memory
        .create_root(
            1,
            2,
            0,
            Rights::ALLOCATE
                .union(Rights::CONTROL)
                .union(Rights::INSPECT),
            &mut caps,
        )
        .unwrap();
    let rights = Rights::MAP.union(Rights::CONTROL).union(Rights::INSPECT);
    let first = caps.insert(caller.domain(), rights).unwrap();
    let second = caps.insert(service.domain(), rights).unwrap();
    let (projection, _) = reserve_microvm_peer_page_projection(
        &mut memory,
        pool,
        quota,
        first,
        second,
        PAGE / PAGE_SIZE,
        PAGE / PAGE_SIZE,
        &mut caps,
    )
    .unwrap();
    let identity = MicrovmInterfaceQueueIdentity::new(
        wire::INTERFACE_FINGERPRINT,
        wire::INTERFACE_GENERATION,
        1,
        1,
        1,
        1,
    )
    .unwrap();
    let (mut tx, mut rx) =
        MicrovmInterfaceQueuePair::bind(identity, &projection, first, second, &caps)
            .unwrap()
            .split();
    let target = ObjectId(0xd49);
    let write = caps.insert(target, Rights::WRITE).unwrap();
    let mut peer = PreparedKvmPeerPage::prepare(
        &mut client,
        &mut provider,
        &projection,
        first,
        second,
        &caps,
        0x70_0000,
        0x80_0000,
    )
    .unwrap_or_else(|error| panic!("map peer page: {:?}", error.error()));
    let mut page = [0; PAGE_SIZE as usize];
    tx.initialize(&mut page, &projection, &caps).unwrap();
    peer.write_first(&page).unwrap();

    for granted in [true, false] {
        assert!(caller.is_live_in(&admission) && service.is_live_in(&admission));
        halt(peer.first);
        peer.read_first(&mut page).unwrap();
        let frame: [u8; wire::REQUEST_BYTES] = page[MAILBOX..MAILBOX + wire::REQUEST_BYTES]
            .try_into()
            .unwrap();
        let note = tx
            .submit(
                &mut page,
                &projection,
                &caps,
                wire::OP_REPLACE_OPAQUE,
                &frame,
            )
            .unwrap();
        peer.write_first(&page).unwrap();
        peer.read_second(&mut page).unwrap();
        let mut request = [0; wire::REQUEST_BYTES];
        let (seq, op, n) = rx
            .receive_request(&page, &projection, &caps, note, &mut request)
            .unwrap();
        assert_eq!((op, n), (wire::OP_REPLACE_OPAQUE, request.len()));
        page[MAILBOX..MAILBOX + n].copy_from_slice(&request);
        peer.write_second(&page).unwrap();
        if !granted {
            caps.revoke(write).unwrap();
        }
        // The explicit profile maps this authenticated caller to task slot 1,
        // generation 1. No sender token or grant comes from the shared page.
        complete_read(peer.second, 0x50b, 1);
        for _ in 0..if granted { 3 } else { 1 } {
            let authorized = caps.authorize_exact(write, Rights::WRITE) == Ok(target);
            complete_read(peer.second, 0x50c, u32::from(authorized));
        }
        halt(peer.second);
        peer.read_second(&mut page).unwrap();
        let result: [u8; wire::RESPONSE_BYTES] = page[MAILBOX..MAILBOX + wire::RESPONSE_BYTES]
            .try_into()
            .unwrap();
        let note = rx
            .respond(&mut page, &projection, &caps, seq, op, &result)
            .unwrap();
        peer.write_second(&page).unwrap();
        peer.read_first(&mut page).unwrap();
        let mut delivered = [0; wire::RESPONSE_BYTES];
        assert_eq!(
            tx.consume_response(&mut page, &projection, &caps, note, &mut delivered)
                .unwrap(),
            (op, delivered.len())
        );
        page[MAILBOX..MAILBOX + delivered.len()].copy_from_slice(&delivered);
        peer.write_first(&page).unwrap();
    }
    halt(peer.first); // Client independently accepted count 4, then PermissionDenied.
    caps.revoke(first).unwrap();
    assert!(matches!(
        tx.submit(&mut page, &projection, &caps, wire::OP_REPLACE_OPAQUE, &[]),
        Err(MicrovmInterfaceQueueError::Authority(_))
    ));
    peer.retire()
        .unwrap_or_else(|(error, _)| panic!("retire: {error:?}"));
    for guest in [&client, &provider] {
        assert_eq!(guest.page_walk(PAGE).unwrap().physical_address(PAGE), None);
    }
    admission.retire(caller.domain()).unwrap();
    admission.retire(service.domain()).unwrap();
    assert!(!caller.is_live_in(&admission) && !service.is_live_in(&admission));
}
