use super::handoff::{ReleaseRequest, RetiredRelease, Selection};
use super::{CapabilitySpace, ObjectId, ReadError, TorMetadataService};
use core::{cell::Cell, num::NonZeroU64, task::Poll, time::Duration};
use mrml_config::{
    ConfigTransaction, ConfigUpdate, ConfigurationService, OnlineUpdateKeyRoles, SettingId,
    SettingSchema,
};
use mrml_crypto::{
    LAMPORT_PRIVATE_KEY_BYTES, LAMPORT_PUBLIC_KEY_BYTES, Sha3_512, ed25519_public,
    lamport_public_key,
};
use mrml_kernel::Rights;
use mrml_network_lease::{
    StreamOperation,
    guest::{self, Binding},
};
use std::{fs::File, io::Read, path::Path};

fn read_fixture(directory: &Path, name: &str, maximum: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    File::open(directory.join(name))
        .unwrap()
        .take(maximum as u64 + 1)
        .read_to_end(&mut bytes)
        .unwrap();
    assert!(!bytes.is_empty() && bytes.len() <= maximum);
    bytes
}

fn response(body: &[u8]) -> Vec<u8> {
    let mut frame =
        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    frame.extend_from_slice(body);
    frame
}

#[test]
#[ignore = "requires the retained disposable TLS and signed release fixtures; socket-free"]
fn verified_snapshot_survives_interrupted_successor_until_fresh_retry_retires() {
    let directory = std::env::var_os("MRML_JOINED_WITNESS_FIXTURE").unwrap();
    let directory = Path::new(&directory);
    let release = read_fixture(
        directory,
        "release.bin",
        mrml_package_format::MAX_SYSTEM_RELEASE_BYTES,
    );
    let initial = read_fixture(directory, "fresh.bin", 106_000);
    let successor = read_fixture(directory, "alternate.bin", 106_000);
    assert_ne!(initial, successor);
    let initial_frame = response(&initial);
    let successor_frame = response(&successor);

    let root = ObjectId(800);
    let setting_object = ObjectId(801);
    let endpoint = ObjectId(810);
    let setting = SettingId::new(1).unwrap();
    let schema = SettingSchema::bytes(setting, setting_object, 64).unwrap();
    let mut config = ConfigurationService::<1, 8>::new(root, &[schema]).unwrap();
    let mut caps = CapabilitySpace::<5>::new();
    let control = caps.insert(root, Rights::CONTROL).unwrap();
    let read_checkpoint = caps.insert(root, Rights::READ).unwrap();
    let read_policy = caps.insert(setting_object, Rights::READ).unwrap();
    let write_policy = caps.insert(setting_object, Rights::WRITE).unwrap();
    let read_endpoint = caps.insert(endpoint, Rights::READ).unwrap();
    // The existing development fixture selects these public roles independently
    // of the response files.
    let mut release_public = [0; LAMPORT_PUBLIC_KEY_BYTES];
    lamport_public_key(&[0x5a; LAMPORT_PRIVATE_KEY_BYTES], &mut release_public).unwrap();
    let release_key = Sha3_512::digest(&release_public);
    let statement_key = ed25519_public(&[0x42; 32]);
    let statement_key_id = Sha3_512::digest(&statement_key);
    let roles = OnlineUpdateKeyRoles::new(release_key, statement_key_id).unwrap();
    let mut tx = ConfigTransaction::<1>::new(config.revision());
    tx.push(ConfigUpdate::new(
        setting,
        write_policy,
        roles.policy_value().unwrap(),
    ))
    .unwrap();
    let revision = config.commit(&caps, control, &tx).unwrap();
    let mut before = [0; 4096];
    let checkpoint = config
        .export_checkpoint(&caps, read_checkpoint, &mut before)
        .unwrap();

    let service = TorMetadataService::new(endpoint);
    let verify = |service: &TorMetadataService,
                  config: &ConfigurationService<1, 8>,
                  retired: &RetiredRelease| {
        let body = service
            .parse_release_response(&caps, read_endpoint, retired.response())
            .unwrap();
        let (signature, statement) = body.split_first_chunk::<64>().unwrap();
        config
            .verify_online_statement(
                &caps,
                control,
                read_policy,
                setting,
                revision,
                OnlineUpdateKeyRoles::new(release_key, statement_key_id).unwrap(),
                &statement_key,
                &release,
                statement,
                signature,
            )
            .unwrap()
    };

    let budget = Duration::from_secs(10);
    let select = |id| Selection {
        endpoint,
        consumer: root,
        attempt: id,
        circuit: id,
        operation: StreamOperation {
            provider_generation: NonZeroU64::MIN,
            stream: id,
            operation: id,
            scratch: id,
        },
        started: mrml_runtime::Instant::now(),
        budget,
    };
    let first = select(NonZeroU64::MIN);
    let mut initial_request = ReleaseRequest::new(first);
    let binding = Binding {
        operation: first.operation,
        circuit: first.circuit,
    };
    let prior = mrml_tls::with_installed_fixture(
        &initial_frame,
        binding,
        std::time::Instant::now() + budget,
        |origin, peer, link, drain| {
            let mut lease = guest::acquire(link, peer, binding, first).unwrap();
            let mut pending = service
                .begin_installed_release(
                    &caps,
                    read_endpoint,
                    &mut initial_request,
                    first,
                    Some(&mut lease),
                    Some(origin),
                    &|| false,
                )
                .unwrap();
            assert!(pending.poll_finish().is_pending());
            drain();
            let Poll::Ready(Ok(retired)) = pending.poll_finish() else {
                panic!("initial response did not retire");
            };
            retired
        },
    );
    let verified_prior = verify(&service, &config, &prior);
    let release_digest = Sha3_512::digest(&release);
    let prior_digest = Sha3_512::digest(&initial[64..]);
    let assert_prior = |config: &ConfigurationService<1, 8>| {
        config
            .recheck_statement_policy(&caps, control, read_policy, &verified_prior)
            .unwrap();
        assert_eq!(prior.response(), initial_frame);
        assert_eq!(verified_prior.statement_digest(), &prior_digest);
        assert_eq!(verified_prior.release_digest(), &release_digest);
        assert_eq!(verified_prior.validity_interval(), (1830297500, 1830297700));
    };
    assert_prior(&config);

    let original = select(NonZeroU64::new(2).unwrap());
    let fresh_id = NonZeroU64::new(3).unwrap();
    let owner_deadline = std::time::Instant::now() + budget;
    let retry = Selection {
        attempt: fresh_id,
        circuit: fresh_id,
        operation: StreamOperation {
            stream: fresh_id,
            operation: fresh_id,
            ..original.operation
        },
        ..original
    };
    let mut request = ReleaseRequest::new(original);
    let binding = Binding {
        operation: original.operation,
        circuit: original.circuit,
    };
    let (config, service) = mrml_tls::with_installed_fixture(
        &successor_frame,
        binding,
        owner_deadline,
        |origin, peer, link, drain| {
            let mut lease = guest::acquire(link, peer, binding, original).unwrap();
            let cancelled = Cell::new(false);
            let is_cancelled = || cancelled.get();
            let mut pending = service
                .begin_installed_release(
                    &caps,
                    read_endpoint,
                    &mut request,
                    original,
                    Some(&mut lease),
                    Some(origin),
                    &is_cancelled,
                )
                .unwrap();
            assert!(pending.poll_finish().is_pending());
            cancelled.set(true);
            assert!(pending.poll_finish().is_pending());
            assert_prior(&config);
            drain();
            assert!(matches!(
                pending.poll_finish(),
                Poll::Ready(Err(ReadError::Unavailable))
            ));
            let mut after_cancel = [0; 4096];
            let after = config
                .export_checkpoint(&caps, read_checkpoint, &mut after_cancel)
                .unwrap();
            assert_eq!(
                (after.length, after.digest),
                (checkpoint.length, checkpoint.digest)
            );
            assert_eq!(after_cancel[..after.length], before[..checkpoint.length]);
            let recovered = ConfigurationService::<1, 8>::recover_checkpoint(
                &caps,
                control,
                &after_cancel[..after.length],
                checkpoint.digest,
            )
            .unwrap();

            let restarted = TorMetadataService::new(endpoint);
            // Keep the in-flight request and original deadline with its owner.
            // A recovered Config checkpoint carries policy, not a stream lease.
            for selected in [original, retry] {
                assert!(matches!(
                    restarted.begin_installed_release(
                        &caps,
                        read_endpoint,
                        &mut request,
                        selected,
                        Some(&mut lease),
                        Some(origin),
                        &|| false,
                    ),
                    Err(ReadError::Denied)
                ));
            }
            (recovered, restarted)
        },
    );
    assert_prior(&config);

    let binding = Binding {
        operation: retry.operation,
        circuit: retry.circuit,
    };
    let retired = mrml_tls::with_installed_fixture(
        &successor_frame,
        binding,
        owner_deadline,
        |origin, peer, link, drain| {
            let mut lease = guest::acquire(link, peer, binding, retry).unwrap();
            let extended = Selection {
                budget: budget + Duration::from_secs(1),
                ..retry
            };
            assert!(matches!(
                service.begin_installed_release(
                    &caps,
                    read_endpoint,
                    &mut request,
                    extended,
                    Some(&mut lease),
                    Some(origin),
                    &|| false,
                ),
                Err(ReadError::Denied)
            ));
            let mut pending = service
                .begin_installed_release(
                    &caps,
                    read_endpoint,
                    &mut request,
                    retry,
                    Some(&mut lease),
                    Some(origin),
                    &|| false,
                )
                .unwrap();
            assert!(pending.poll_finish().is_pending());
            assert_prior(&config);
            drain();
            let Poll::Ready(Ok(retired)) = pending.poll_finish() else {
                panic!("fresh response did not retire");
            };
            retired
        },
    );
    assert_eq!(retired.response(), successor_frame);
    let checked = verify(&service, &config, &retired);
    assert_eq!(checked.statement_digest(), &Sha3_512::digest(&successor[64..]));
    assert_ne!(checked.statement_digest(), &prior_digest);
    assert_eq!(checked.release_digest(), &release_digest);
    assert_eq!(checked.validity_interval(), (1830297500, 1830297701));
    assert_prior(&config);
    assert_eq!(checked.channel(), b"stable");
    assert_eq!(config.revision(), revision);
    let mut after_verified = [0; 4096];
    let after = config
        .export_checkpoint(&caps, read_checkpoint, &mut after_verified)
        .unwrap();
    assert_eq!(
        (after.length, after.digest),
        (checkpoint.length, checkpoint.digest)
    );
    assert_eq!(after_verified[..after.length], before[..checkpoint.length]);
}

#[test]
#[ignore = "requires the retained disposable TLS and signed release fixtures; socket-free"]
fn abandoned_response_stays_closed_through_exact_lease_cleanup() {
    let directory = std::env::var_os("MRML_JOINED_WITNESS_FIXTURE").unwrap();
    let frame = response(&read_fixture(Path::new(&directory), "fresh.bin", 106_000));
    let endpoint = ObjectId(810);
    let service = TorMetadataService::new(endpoint);
    let mut caps = CapabilitySpace::<1>::new();
    let read_endpoint = caps.insert(endpoint, Rights::READ).unwrap();
    let id = NonZeroU64::MIN;
    let budget = Duration::from_secs(10);
    let selection = Selection {
        endpoint,
        consumer: ObjectId(800),
        attempt: id,
        circuit: id,
        operation: StreamOperation {
            provider_generation: id,
            stream: id,
            operation: id,
            scratch: id,
        },
        started: mrml_runtime::Instant::now(),
        budget,
    };
    let binding = Binding {
        operation: selection.operation,
        circuit: selection.circuit,
    };
    let mut request = ReleaseRequest::new(selection);
    mrml_tls::with_installed_fixture(
        &frame,
        binding,
        std::time::Instant::now() + budget,
        |origin, peer, link, drain| {
            let mut lease = guest::acquire(link, peer, binding, selection).unwrap();
            {
                let mut pending = service
                    .begin_installed_release(
                        &caps,
                        read_endpoint,
                        &mut request,
                        selection,
                        Some(&mut lease),
                        Some(origin),
                        &|| false,
                    )
                    .unwrap();
                assert!(pending.poll_finish().is_pending());
            }

            let reset_deadline = Selection {
                budget: budget + Duration::from_secs(1),
                ..selection
            };
            assert_eq!(
                service.poll_cancel_release(&caps, read_endpoint, reset_deadline, &mut lease),
                Err(ReadError::Denied)
            );
            assert_eq!(
                service.poll_cancel_release(&caps, read_endpoint, selection, &mut lease),
                Ok(Poll::Pending)
            );
            drain();
            assert_eq!(
                service.poll_cancel_release(&caps, read_endpoint, selection, &mut lease),
                Ok(Poll::Ready(()))
            );
            assert!(matches!(
                service.begin_installed_release(
                    &caps,
                    read_endpoint,
                    &mut request,
                    selection,
                    Some(&mut lease),
                    Some(origin),
                    &|| false,
                ),
                Err(ReadError::Denied)
            ));
        },
    );
}
