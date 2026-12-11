//! Offline certificate inputs for the renewal coordinator's authenticated store.

use super::*;
use crate::{
    DurableDeploymentReceipt, DurableDeploymentStage, DurableError, DurableNamespace,
    DurableObjectId, DurableRenewalCheckpointSink, DurableRenewalStage,
    HmacSha256DurableAuthenticator, HostedDurableStateStore, MAX_DURABLE_RECORD_BYTES,
};
use mrml_crypto::Sha256;
use mrml_tls::{Certificate, verify_server_chain_at};
use std::fs;
use std::path::{Path, PathBuf};

const FIXTURE: &str = include_str!("../../../tests/fixtures/renewal-64day-p384.pem");
const HOST: &str = "renewal.fixture.invalid";
const DAY: u64 = 86_400;
const JAN_26: u64 = 1_800_921_600;
const FEB_10: u64 = 1_802_217_600;
const APR_15: u64 = 1_807_747_200;
const APR_26: u64 = 1_808_697_600;
const MAY_11: u64 = 1_809_993_600;
const IDENTITY: TlsIdentityId = TlsIdentityId([1; 16]);
const JOURNAL: DurableObjectId = DurableObjectId([2; 16]);
const DEPLOYMENT: DurableObjectId = DurableObjectId([3; 16]);
const AUTHENTICATION_KEY: [u8; 32] = [0x57; 32];

struct FixtureDirectory(PathBuf);

impl FixtureDirectory {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(std::format!("mrml-renewal-64day-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path.canonicalize().unwrap())
    }
}

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

struct FixtureIssuer {
    candidate: Option<IssuedRenewalCandidate>,
    retired: Option<TlsSigningRoute>,
}

impl CandidateKeyRetirementTarget for FixtureIssuer {
    fn retire_candidate_key(
        &mut self,
        route: TlsSigningRoute,
    ) -> Result<CandidateKeyRetirementReceipt, IdentityError> {
        assert!(self.retired.replace(route).is_none());
        Ok(CandidateKeyRetirementReceipt {
            identity: route.identity,
            identity_generation: route.identity_generation,
            key_identity: route.key_identity,
            route_generation: route.route_generation,
        })
    }
}

impl RenewalIssuer for FixtureIssuer {
    type Error = ();

    fn issue_replacement(
        &mut self,
        _lease: RenewalLease,
        _previous: RenewalSchedule,
    ) -> Result<IssuedRenewalCandidate, Self::Error> {
        self.candidate.take().ok_or(())
    }
}

fn identifiers() -> [Option<AcmeIdentifier>; MAX_IDENTITY_NAMES] {
    let mut names = [None; MAX_IDENTITY_NAMES];
    names[0] = Some(AcmeIdentifier::Dns(
        DnsIdentifier::parse(HOST, false).unwrap(),
    ));
    names
}

fn leaf_chain(der: &[u8]) -> PemCertificateChain {
    PemCertificateChain::from_der_certificates(&[der]).unwrap()
}

fn verified(
    der: &[u8],
    root: &[u8],
    order: u8,
    expected: (u64, u64),
) -> (PemCertificateChain, VerifiedCertificateReceipt) {
    let chain = leaf_chain(der);
    let leaf = Certificate::parse(der).unwrap();
    verify_server_chain_at(&[der], &[root], FEB_10, 2).unwrap();
    leaf.verify_time(FEB_10).unwrap();
    leaf.require_server_auth().unwrap();
    leaf.require_no_tls_features().unwrap();
    leaf.require_exact_dns_names(&[HOST]).unwrap();
    leaf.require_p384_public_key().unwrap();
    assert_eq!((leaf.not_before(), leaf.not_after()), expected);
    assert!(leaf.not_after() - FEB_10 >= 7 * DAY);
    let receipt = VerifiedCertificateReceipt {
        policy_generation: 1,
        ca_class: CaClass::Staging,
        profile: CertificateProfile::parse("classic", 1).unwrap(),
        order_url_digest: [order; 32],
        chain_digest: chain.chain_digest(),
        leaf_spki_digest: leaf.spki_sha256(),
        not_before: leaf.not_before(),
        not_after: leaf.not_after(),
        trust_store_digest: Sha256::digest(root),
        ari_certificate_id: AriCertificateId::derive(
            leaf.authority_key_identifier().unwrap(),
            leaf.serial(),
        )
        .unwrap(),
    };
    (chain, receipt)
}

fn route(receipt: VerifiedCertificateReceipt, generation: u8) -> TlsSigningRoute {
    TlsSigningRoute {
        identity: IDENTITY,
        identity_generation: u64::from(generation),
        key_identity: TlsKeyIdentity(receipt.leaf_spki_digest),
        route_generation: u64::from(generation),
        capability_id: [generation; 16],
    }
}

fn persist_active_deployment(
    path: &Path,
    prepared: PreparedIdentityReceipt,
    activation: ActivationReceipt,
    previous_record_generation: u64,
) {
    let tested = TestedIdentityReceipt {
        prepared,
        target_generation: activation.target_generation,
        tls13_ok: true,
        http3_quic_v2_ok: true,
    };
    let deployment = DurableDeploymentReceipt::prepared(prepared, previous_record_generation)
        .published(activation.target_generation)
        .unwrap()
        .tested(tested)
        .unwrap()
        .active(activation)
        .unwrap();
    let mut auth = HmacSha256DurableAuthenticator::new(AUTHENTICATION_KEY);
    let mut store = HostedDurableStateStore::open(path).unwrap();
    deployment
        .prepare_persist(DEPLOYMENT, &mut auth, &mut store)
        .unwrap()
        .commit(&mut store)
        .unwrap();
}

fn reopen(
    path: &Path,
    chain: PemCertificateChain,
    verified: VerifiedCertificateReceipt,
    route: TlsSigningRoute,
) -> (std::boxed::Box<CertificateManager>, RenewalJournal) {
    let store = HostedDurableStateStore::open(path).unwrap();
    let mut auth = HmacSha256DurableAuthenticator::new(AUTHENTICATION_KEY);
    let mut bytes = [0; MAX_DURABLE_RECORD_BYTES];
    let len = store
        .load_authoritative(DurableNamespace::PublicState, JOURNAL, &mut bytes)
        .unwrap()
        .unwrap();
    let journal = RenewalJournal::recover(&bytes[..len], JOURNAL, &mut auth).unwrap();
    let mut unauthorized = HmacSha256DurableAuthenticator::new([0x58; 32]);
    assert!(matches!(
        RenewalJournal::recover(&bytes[..len], JOURNAL, &mut unauthorized),
        Err(RenewalJournalError::Durable(
            DurableError::AuthenticationFailed
        ))
    ));
    if journal.record_generation > 1 {
        let len = store
            .load_committed_generation(DurableNamespace::PublicState, JOURNAL, 1, &mut bytes)
            .unwrap();
        let stale = RenewalJournal::recover(&bytes[..len], JOURNAL, &mut auth).unwrap();
        assert_eq!(stale.stage, DurableRenewalStage::LeaseAcquired);
        assert!(stale.record_generation < journal.record_generation);
    }
    let len = store
        .load_authoritative(DurableNamespace::PublicState, DEPLOYMENT, &mut bytes)
        .unwrap()
        .unwrap();
    let deployment =
        DurableDeploymentReceipt::recover(&bytes[..len], DEPLOYMENT, &mut auth).unwrap();
    assert_eq!(deployment.stage, DurableDeploymentStage::Active);
    let material = RecoveredIdentityMaterial {
        verified,
        chain,
        route,
        identifiers: identifiers(),
        identifier_count: 1,
        deployment,
    };
    validate_recovered_renewal_material(&journal, &material, RenewalRecoveryMaterialRole::Active)
        .unwrap();
    let mut manager = empty_recovery_manager(IDENTITY);
    manager
        .get_mut(IDENTITY)
        .unwrap()
        .restore_generation(material)
        .unwrap();
    manager.restore_renewal_transaction(journal).unwrap();
    (manager, journal)
}

fn attempt(
    path: &Path,
    manager: &mut CertificateManager,
    runtime: &mut Runtime,
    issuer: &mut FixtureIssuer,
    lease_generation: u64,
    record_generation: u64,
) -> Result<ActivationReceipt, RenewalExecutionError<()>> {
    let mut store = HostedDurableStateStore::open(path).unwrap();
    let mut auth = HmacSha256DurableAuthenticator::new(AUTHENTICATION_KEY);
    execute_due_renewal(
        manager,
        IDENTITY,
        FEB_10,
        lease_generation,
        600,
        record_generation,
        policy(),
        &mut Entropy,
        issuer,
        runtime,
        &mut DurableRenewalCheckpointSink::new(JOURNAL, &mut auth, &mut store),
    )
}

fn issuer(
    chain: PemCertificateChain,
    verified: VerifiedCertificateReceipt,
    previous_certificate_id: AriCertificateId,
) -> FixtureIssuer {
    FixtureIssuer {
        candidate: Some(IssuedRenewalCandidate {
            replacement: ReplacementBinding {
                previous_certificate_id,
                replacement_order_url_digest: verified.order_url_digest,
                policy_generation: 1,
            },
            verified,
            chain,
            route: route(verified, 2),
            identifiers: identifiers(),
            identifier_count: 1,
        }),
        retired: None,
    }
}

#[test]
fn earlier_expiry_is_refused_and_later_expiry_reopens_with_exact_identity() {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(run_renewal_lifetime_fixture)
        .unwrap()
        .join()
        .unwrap();
}

fn run_renewal_lifetime_fixture() {
    let directory = FixtureDirectory::new();
    let path = &directory.0;
    let fixture = PemCertificateChain::parse(FIXTURE.as_bytes()).unwrap();
    assert_eq!(fixture.count(), 4);
    let root = fixture.certificate(0).unwrap();
    let old_der = fixture.certificate(1).unwrap();
    let later_der = fixture.certificate(3).unwrap();
    let (old_chain, old) = verified(old_der, root, 1, (JAN_26, APR_26));
    let (short_chain, short) = verified(fixture.certificate(2).unwrap(), root, 2, (FEB_10, APR_15));
    let (later_chain, later) = verified(later_der, root, 3, (FEB_10, MAY_11));
    assert_eq!(old.not_after - old.not_before, 90 * DAY);
    assert_eq!(short.not_after - short.not_before, 64 * DAY);
    assert!(old.leaf_spki_digest != short.leaf_spki_digest);
    assert_eq!(short.leaf_spki_digest, later.leaf_spki_digest);

    let mut manager = empty_recovery_manager(IDENTITY);
    let mut runtime = Runtime::new();
    let old_route = route(old, 1);
    let old_manager = manager.get_mut(IDENTITY).unwrap();
    let prepared = old_manager
        .prepare_candidate(
            old,
            leaf_chain(old_der),
            old_route.key_identity,
            old_route.route_generation,
            old_route.capability_id,
            identifiers(),
            1,
        )
        .unwrap();
    old_manager
        .publish_candidate(prepared, &mut runtime)
        .unwrap();
    let tested = old_manager.test_candidate(prepared, &mut runtime).unwrap();
    let previous_activation = old_manager.activate(tested, &mut runtime).unwrap();
    persist_active_deployment(path, prepared, previous_activation, 0);
    let ari = mrml_acme::RenewalInfo::parse(
        r#"{"suggestedWindow":{"start":"2027-02-09T23:59:53Z","end":"2027-02-11T00:00:00Z"}}"#,
        FEB_10 - 7,
        60,
    )
    .unwrap();
    let previous = RenewalSchedule::from_ari(
        IDENTITY,
        1,
        &old,
        old.ari_certificate_id,
        ari,
        policy(),
        FEB_10 - 7,
        &mut Entropy,
    )
    .unwrap();
    assert_eq!(previous.source, RenewalSource::Ari);
    assert_eq!(previous.renew_at_unix, FEB_10);
    assert_eq!(previous.not_after_unix, APR_26);
    manager.install_renewal_schedule(previous).unwrap();

    let early_schedule =
        RenewalSchedule::fallback(IDENTITY, 2, &short, policy(), FEB_10, &mut Entropy).unwrap();
    let lease = manager.begin_renewal(IDENTITY, FEB_10, 1, 600).unwrap();
    assert!(matches!(
        manager.stage_renewal_replacement(lease, early_schedule),
        Err(CertificateManagerError::ReplacementMismatch)
    ));
    let early_prepared = PreparedIdentityReceipt {
        identity: IDENTITY,
        generation: 2,
        descriptor_digest: [0x42; 32],
        chain_digest: short.chain_digest,
    };
    assert!(matches!(
        RenewalJournal::lease_acquired(lease, previous, 0)
            .unwrap()
            .replacement_staged(early_schedule, route(short, 2), early_prepared),
        Err(RenewalJournalError::ReceiptMismatch)
    ));
    let unsupported_recovery = RenewalJournal {
        stage: DurableRenewalStage::ReplacementStaged,
        replacement: Some(early_schedule),
        candidate: Some(crate::RenewalCandidateBinding {
            route: route(short, 2),
            prepared: early_prepared,
            target_generation: 0,
        }),
        ..RenewalJournal::lease_acquired(lease, previous, 0).unwrap()
    };
    let mut auth = HmacSha256DurableAuthenticator::new(AUTHENTICATION_KEY);
    let record = unsupported_recovery
        .authenticated_record(JOURNAL, &mut auth)
        .unwrap();
    let mut bytes = [0; MAX_DURABLE_RECORD_BYTES];
    let len = record.encode(&mut bytes).unwrap();
    assert!(matches!(
        RenewalJournal::recover(&bytes[..len], JOURNAL, &mut auth),
        Err(RenewalJournalError::ReceiptMismatch)
    ));
    assert!(matches!(
        empty_recovery_manager(IDENTITY).restore_renewal_transaction(unsupported_recovery),
        Err(CertificateManagerError::ReplacementMismatch)
    ));
    manager.finish_renewal(lease).unwrap();

    let mut short_issuer = issuer(short_chain, short, old.ari_certificate_id);
    assert!(matches!(
        attempt(path, &mut manager, &mut runtime, &mut short_issuer, 2, 0),
        Err(RenewalExecutionError::CandidateBinding)
    ));
    assert!(short_issuer.retired == Some(route(short, 2)));
    assert_eq!(
        runtime.active,
        Some((1, previous_activation.descriptor_digest))
    );
    assert!(runtime.candidate.is_none());
    drop(manager);

    let (mut manager, aborted) = reopen(path, leaf_chain(old_der), old, old_route);
    assert_eq!(aborted.stage, DurableRenewalStage::Aborted);
    assert!(aborted.replacement.is_none() && aborted.candidate.is_none());
    assert!(manager.renewal_schedule(IDENTITY).unwrap() == previous);

    let mut stale_issuer = issuer(leaf_chain(later_der), later, short.ari_certificate_id);
    assert!(matches!(
        attempt(
            path,
            &mut manager,
            &mut runtime,
            &mut stale_issuer,
            3,
            aborted.record_generation
        ),
        Err(RenewalExecutionError::CandidateBinding)
    ));
    assert!(stale_issuer.retired == Some(route(later, 2)));
    assert_eq!(
        runtime.active,
        Some((1, previous_activation.descriptor_digest))
    );
    drop(manager);
    let (mut manager, stale_abort) = reopen(path, old_chain, old, old_route);
    assert_eq!(stale_abort.stage, DurableRenewalStage::Aborted);
    assert!(manager.renewal_schedule(IDENTITY).unwrap() == previous);

    let mut valid_issuer = issuer(leaf_chain(later_der), later, old.ari_certificate_id);
    let activation = attempt(
        path,
        &mut manager,
        &mut runtime,
        &mut valid_issuer,
        4,
        stale_abort.record_generation,
    )
    .unwrap();
    assert_eq!(activation.previous_generation, Some(1));
    assert_eq!(activation.generation, 2);
    assert!(valid_issuer.retired.is_none());
    assert_eq!(runtime.active, Some((2, activation.descriptor_digest)));
    persist_active_deployment(
        path,
        PreparedIdentityReceipt {
            identity: IDENTITY,
            generation: 2,
            descriptor_digest: activation.descriptor_digest,
            chain_digest: later.chain_digest,
        },
        activation,
        1,
    );
    drop(manager);

    let (manager, active) = reopen(path, later_chain, later, route(later, 2));
    assert_eq!(active.stage, DurableRenewalStage::Active);
    let replacement = manager.renewal_schedule(IDENTITY).unwrap();
    assert_eq!(replacement.identity_generation, 2);
    assert!(replacement.certificate_id == later.ari_certificate_id);
    assert_eq!(replacement.not_after_unix, MAY_11);
    assert_eq!(
        manager
            .get(IDENTITY)
            .unwrap()
            .active_descriptor()
            .unwrap()
            .binding_digest(),
        activation.descriptor_digest,
    );

    let store = HostedDurableStateStore::open(path).unwrap();
    let mut bytes = [0; MAX_DURABLE_RECORD_BYTES];
    let len = store
        .load_committed_generation(DurableNamespace::PublicState, DEPLOYMENT, 1, &mut bytes)
        .unwrap();
    let mut auth = HmacSha256DurableAuthenticator::new(AUTHENTICATION_KEY);
    let first = DurableDeploymentReceipt::recover(&bytes[..len], DEPLOYMENT, &mut auth).unwrap();
    assert_eq!(
        first.descriptor_digest,
        previous_activation.descriptor_digest
    );
}
