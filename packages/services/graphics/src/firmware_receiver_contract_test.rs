//! Stand-alone receiver contract exercised by the ConfigService host tests.
//! The release, activated selection, task IDs and data are disposable fixtures.
//! No firmware interface is registered by the release or graphics service.
extern crate std;
use crate::*;
use mrml_crypto::{
    LAMPORT_PRIVATE_KEY_BYTES, LAMPORT_PUBLIC_KEY_BYTES, Sha3_512, Sha256, lamport_public_key,
};
use mrml_kernel::{
    ArtifactKind, Endpoint, TaskId, TotalMicrovmClass, bind_component_service_handoff,
};
use mrml_package_format::{
    ActivatedSystemGeneration, ActivatedSystemRelease, ComponentInterfaceProvider,
    ComponentInterfaceRequirement, ComponentProviderForms, ComponentServiceLaunchHandoff,
    ComponentServicePlacement, MAX_SYSTEM_RELEASE_BYTES, RuntimeInventoryRecord,
    RuntimeIsolationClass, RuntimeIsolationPlacement, SystemGenerationDigestRecord,
    encode_interface_catalog, encode_runtime_inventory, encode_system_generation,
    encode_system_release_with_runtime_inventory, parse_system_release,
    resolve_activated_interface_catalog,
};
#[path = "firmware_validation.rs"]
mod validation;

const SOURCE: &str = "org.mrml.fixture.firmware-source";
const DISPLAY: &str = "org.mrml.service.graphics";
// Local fixture name and fingerprint. Neither is a production catalog assignment.
const INPUT: &str = "org.mrml.interface.fixture.firmware-input";
const SRC_DOMAIN: ObjectId = ObjectId(41);
const DISPLAY_DOMAIN: ObjectId = ObjectId(42);
const INTERFACE: ObjectId = ObjectId(43);
const MANIFEST: &[u8] = b"synthetic-pair-v1";
const RUNTIME: &[u8] = b"abc";
const COMPANION: &[u8] = b"123";

fn selected_release(
    digests: [[u8; 64]; 2],
) -> (BootTotalAdmission<2>, ComponentServiceLaunchHandoff) {
    let packages = [SOURCE, DISPLAY];
    let records = [0, 1].map(|i| SystemGenerationDigestRecord {
        package_id: packages[i],
        version: 1,
        artifact_digest: &digests[i],
    });
    let mut gen_bytes = [0; 512];
    let n = encode_system_generation(1, &records, &mut gen_bytes).unwrap();
    let generation = &gen_bytes[..n];
    let mut cat_bytes = [0; 512];
    let n = encode_interface_catalog(
        1,
        &[ComponentInterfaceRequirement::exact(SOURCE, INPUT, 1, [17; 32]).unwrap()],
        &[ComponentInterfaceProvider::exact(
            DISPLAY,
            INPUT,
            1,
            [17; 32],
            ComponentProviderForms::MICROVM,
        )
        .unwrap()],
        &mut cat_bytes,
    )
    .unwrap();
    let catalog = &cat_bytes[..n];
    let runtime = records.map(|record| RuntimeInventoryRecord {
        package_id: record.package_id,
        version: record.version,
        artifact_digest: record.artifact_digest,
        class: RuntimeIsolationClass::MicrovmEligible,
        must_run: true,
        preferred: RuntimeIsolationPlacement::Microvm,
        minimum: RuntimeIsolationPlacement::Microvm,
        maximum: RuntimeIsolationPlacement::Microvm,
        supported: RuntimeIsolationPlacement::Microvm.bit(),
        reason: "",
    });
    let mut inventory = [0; 512];
    let n = encode_runtime_inventory(1, &runtime, &mut inventory).unwrap();
    // Single deterministic statement signed with this dedicated synthetic Lamport key.
    let private = [0xb7; LAMPORT_PRIVATE_KEY_BYTES];
    let mut public = [0; LAMPORT_PUBLIC_KEY_BYTES];
    lamport_public_key(&private, &mut public).unwrap();
    let mut release = std::vec![0;MAX_SYSTEM_RELEASE_BYTES];
    let n = encode_system_release_with_runtime_inventory(
        generation,
        catalog,
        &inventory[..n],
        &private,
        &mut release,
    )
    .unwrap();
    let parsed = parse_system_release(&release[..n]).unwrap();
    let active = ActivatedSystemGeneration::new(
        1,
        parsed.generation().digest(),
        parsed.interface_catalog().digest(),
        1,
        91,
        1,
    )
    .unwrap();
    let selected = ActivatedSystemRelease::new(active, parsed.identity());
    assert!(RuntimeDomainAssignmentPlan::<2>::new(&release[..n], &[0; 64], selected, 1).is_err());
    let mut plan = RuntimeDomainAssignmentPlan::<2>::new(
        &release[..n],
        &Sha3_512::digest(&public),
        selected,
        1,
    )
    .unwrap();
    plan.assign_from_policy(|record| {
        RuntimeDomainAssignment::new(
            record.package_id,
            match record.package_id {
                SOURCE => SRC_DOMAIN,
                DISPLAY => DISPLAY_DOMAIN,
                _ => panic!("unselected package"),
            },
        )
    })
    .unwrap();
    let policy = AppliedIsolationPolicy {
        mode: IsolationMode::TotalMicrovm,
        component_request: Some(IsolationPlacement::Microvm),
        system_selection: OwnerIsolationSelection::TotalMicrovm,
        component_selection: OwnerIsolationSelection::Microvm,
        policy_generation: 1,
    }
    .compose_boot_override(None);
    let total = policy.bind_release_inventory(plan.seal().unwrap()).unwrap();
    let resolve = |name| {
        resolve_activated_interface_catalog(
            active,
            generation,
            catalog,
            SOURCE,
            name,
            1,
            DISPLAY_DOMAIN.0,
            INTERFACE.0,
            ComponentServicePlacement::Microvm,
        )
    };
    assert!(resolve("org.mrml.interface.graphics.render").is_err());
    (total, resolve(INPUT).unwrap())
}

fn prepare(
    total: &mut BootTotalAdmission<2>,
    domain: ObjectId,
    interface: ObjectId,
) -> Result<PreparedIsolationServiceRoute, ConfiguredIsolationPreparationError> {
    let bounds = IsolationServiceBounds::new(
        IsolationPlacement::Microvm,
        IsolationPlacement::Microvm,
        IsolationPlacement::Microvm,
        false,
        true,
    )
    .unwrap();
    let identity =
        IsolationServiceIdentity::new(domain, interface, 1, 1, TotalMicrovmClass::MicrovmEligible)
            .unwrap();
    total.prepare_service(bounds, identity)
}

type Tasks = TaskRuntime<3, 4>;
type Route = RoutedIsolationService<TaskId>;

fn new_task(tasks: &mut Tasks, root: u64) -> TaskId {
    let context = mrml_kernel::arch::x86_64::UserContext::new(
        mrml_kernel::PhysAddr::new(root).unwrap(),
        0x40_0000,
        0x7000_0000,
    )
    .unwrap();
    tasks.create(Priority::NORMAL, context).unwrap()
}

// The supervisor supplies the live tables and the two exact task routes. Each
// invocation uses its private Endpoint and checks the signal in the identified
// sender's own capability space. No payload field identifies or authorizes a peer.
struct Delivery {
    sender: Route,
    receiver: Route,
    signal: Capability,
    endpoint: Endpoint,
    call_object: ObjectId,
    pending: Option<u64>,
    step: Option<usize>,
}

impl Delivery {
    fn new(
        total: &mut BootTotalAdmission<2>,
        selected: ComponentServiceLaunchHandoff,
        images: [&mrml_kernel::VerifiedExecutable<'_>; 2],
        tasks: &mut Tasks,
        sender: TaskId,
        receiver: TaskId,
        call_object: ObjectId,
    ) -> Self {
        let route = prepare(total, DISPLAY_DOMAIN, INTERFACE).unwrap();
        let source = prepare(total, SRC_DOMAIN, ObjectId(44)).unwrap();
        assert!(total.release().matches_service_executable_set([
            (source.spec(), SOURCE, images[0]),
            (route.spec(), DISPLAY, images[1])
        ]));
        assert!(
            !total
                .release()
                .matches_service_executable(route.spec(), DISPLAY, images[0])
        );
        let bound = bind_component_service_handoff(route, selected).unwrap();
        assert!(
            bound
                .verify_artifacts(
                    ArtifactKind::ServiceImage,
                    &[0; 64],
                    ArtifactKind::ServiceImage,
                    bound.provider_artifact()
                )
                .is_err()
        );
        // Fixture measurements are independent of the signed catalog. No PE is launched.
        let verified = bound
            .verify(
                ArtifactKind::ServiceImage,
                images[0].artifact().digest(),
                ArtifactKind::ServiceImage,
                images[1].artifact().digest(),
            )
            .unwrap();
        let receiver = verified
            .into_route()
            .commit(total.admission_mut(), receiver)
            .unwrap();
        let sender = source.commit(total.admission_mut(), sender).unwrap();
        let signal = tasks
            .capabilities_mut(*sender.endpoint())
            .unwrap()
            .insert(call_object, Rights::SIGNAL)
            .unwrap();
        Self {
            sender,
            receiver,
            signal,
            endpoint: Endpoint::new(call_object),
            call_object,
            pending: None,
            step: Some(0),
        }
    }

    fn live(&self, total: &BootTotalAdmission<2>, tasks: &Tasks) -> bool {
        self.sender.is_live_in(total.admission())
            && self.receiver.is_live_in(total.admission())
            && tasks
                .capabilities(*self.sender.endpoint())
                .is_ok_and(|space| {
                    space.authorize_exact(self.signal, Rights::SIGNAL) == Ok(self.call_object)
                })
            && tasks.capabilities(*self.receiver.endpoint()).is_ok()
    }

    fn submit(
        &mut self,
        total: &BootTotalAdmission<2>,
        tasks: &mut Tasks,
        caller: TaskId,
        grant: Capability,
        bytes: &[u8],
    ) -> bool {
        if self.step.is_none()
            || self.pending.is_some()
            || caller != *self.sender.endpoint()
            || grant != self.signal
            || !self.live(total, tasks)
        {
            return false;
        }
        // One request in flight on a dedicated inbox. An old queued request
        // must be cancelled by the supervisor before a new delivery starts.
        if !matches!(
            tasks.peek_ipc_shape(*self.receiver.endpoint()),
            Err(mrml_kernel::TaskRuntimeError::InboxEmpty)
        ) || bytes.len() > 64
        {
            self.step = None;
            return false;
        }
        let Ok(sequence) = tasks.deliver_ipc(
            caller,
            *self.receiver.endpoint(),
            &mut self.endpoint,
            grant,
            bytes,
            &[],
        ) else {
            self.step = None;
            return false;
        };
        self.pending = Some(sequence);
        true
    }

    // Only the explicit commit can issue the single receipt, and only
    // after a second check of both launches and the unrevoked exact grant.
    fn receive(&mut self, total: &BootTotalAdmission<2>, tasks: &mut Tasks) -> Option<bool> {
        let step = self.step.take()?;
        let sequence = self.pending.take()?;
        if !self.live(total, tasks) {
            return None;
        }
        let receipt = tasks
            .receive_ipc_envelope_bounded(*self.receiver.endpoint(), 64, 0)
            .ok()?;
        if receipt.sender() != *self.sender.endpoint() || receipt.sequence() != sequence {
            return None;
        }
        let data = receipt.message().payload();
        let valid = match step {
            0 => {
                let (selector, record) = data.split_at_checked(8)?;
                let target = (
                    u16::from_le_bytes(selector[..2].try_into().ok()?),
                    u16::from_le_bytes(selector[2..4].try_into().ok()?),
                    u32::from_le_bytes(selector[4..].try_into().ok()?),
                );
                validation::valid_manifest(target, record, MANIFEST)
            }
            1 => validation::valid_image(
                data,
                3,
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            2 => validation::valid_image(
                data,
                3,
                "a665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3",
            ),
            3 => data == b"DONE",
            _ => false,
        };
        if !valid {
            return None;
        }
        if step < 3 {
            self.step = Some(step + 1);
        }
        Some(step == 3)
    }
}

#[test]
fn signed_synthetic_release_binds_sender_grant_and_receiving_launch_until_commit() {
    let bundles =
        [0xb5, 0xb6].map(crate::hosted_recovery_probe::tests::signed_recovery_service_fixture);
    let images = bundles.each_ref().map(|(bytes, root)| {
        mrml_kernel::SignedArtifact::decode(bytes)
            .unwrap()
            .verify_executable(root, ArtifactKind::ServiceImage)
            .unwrap()
    });
    let (mut total, selected) =
        selected_release(images.each_ref().map(|image| *image.artifact().digest()));
    assert!(prepare(&mut total, ObjectId(99), INTERFACE).is_err());
    let mut tasks = Tasks::new(1_000, 1).unwrap();
    let sender = new_task(&mut tasks, 0x20_0000);
    let receiver = new_task(&mut tasks, 0x30_0000);
    let other = new_task(&mut tasks, 0x50_0000);
    let header = b"\xde\x10\x05\x2c\0\0\x03\0synthetic-pair-v1";
    let mut retired: Option<Delivery> = None;
    for (index, loss) in ["grant", "sender", "receiver", "corrupt", "oversized", "success"]
        .into_iter()
        .enumerate()
    {
        let mut session = Delivery::new(
            &mut total,
            selected,
            images.each_ref(),
            &mut tasks,
            sender,
            receiver,
            ObjectId(50 + index as u64),
        );
        if let Some(old) = retired.take() {
            assert!(!old.sender.is_live_in(total.admission()));
            assert!(!old.receiver.is_live_in(total.admission()));
            assert!(!session.submit(&total, &mut tasks, sender, old.signal, header));
        }
        let unrelated = tasks
            .capabilities_mut(sender)
            .unwrap()
            .insert(ObjectId(80), Rights::SIGNAL)
            .unwrap();
        assert!(!session.submit(&total, &mut tasks, sender, unrelated, header));
        assert!(!session.submit(&total, &mut tasks, other, session.signal, header));
        tasks
            .capabilities_mut(sender)
            .unwrap()
            .revoke(unrelated)
            .unwrap();
        for frame in [
            &header[..],
            RUNTIME,
            if loss == "corrupt" { b"124" } else { COMPANION },
        ] {
            assert!(session.submit(&total, &mut tasks, sender, session.signal, frame));
            let ack = session.receive(&total, &mut tasks);
            if frame == b"124" {
                assert_eq!(ack, None);
            } else {
                assert_eq!(ack, Some(false));
            }
        }
        if loss == "oversized" {
            assert!(!session.submit(&total, &mut tasks, sender, session.signal, &[0; 65]));
            assert!(!session.submit(&total, &mut tasks, sender, session.signal, b"DONE"));
            assert_eq!(session.receive(&total, &mut tasks), None);
        } else if loss != "corrupt" {
            assert!(session.submit(&total, &mut tasks, sender, session.signal, b"DONE"));
            match loss {
                "grant" => {
                    tasks
                        .capabilities_mut(sender)
                        .unwrap()
                        .revoke(session.signal)
                        .unwrap();
                }
                "sender" => total.admission_mut().retire(SRC_DOMAIN).unwrap(),
                "receiver" => total.admission_mut().retire(DISPLAY_DOMAIN).unwrap(),
                _ => (),
            }
            assert_eq!(
                session.receive(&total, &mut tasks),
                if loss == "success" { Some(true) } else { None }
            );
        }
        assert!(!session.submit(&total, &mut tasks, sender, session.signal, b"DONE"));
        if loss != "grant" {
            tasks
                .capabilities_mut(sender)
                .unwrap()
                .revoke(session.signal)
                .unwrap();
        }
        if session.sender.is_live_in(total.admission()) {
            total.admission_mut().retire(SRC_DOMAIN).unwrap();
        }
        if session.receiver.is_live_in(total.admission()) {
            total.admission_mut().retire(DISPLAY_DOMAIN).unwrap();
        }
        // The stand-alone supervisor cancels any queued request before reuse.
        if ["grant", "sender", "receiver"].contains(&loss) {
            assert_eq!(
                tasks
                    .receive_ipc_envelope_bounded(receiver, 64, 0)
                    .unwrap()
                    .message()
                    .payload(),
                b"DONE"
            );
        }
        assert!(!session.live(&total, &tasks));
        retired = Some(session);
    }
}
