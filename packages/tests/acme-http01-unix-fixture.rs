//! Disposable Linux HTTP-01 fixture. Its framing is private to this executable.

use mrml_acme::{
    AccountCreateBuffers, AccountLifecycle, AccountPolicy, AcmeIdentifier, AcmeUrl,
    AuthorizationState, CaClass, ChallengeError, ChallengeKind, ChallengeLifecycle,
    ChallengePublicationRequest, ChallengePublisher, ChallengeToken, DeterministicAcmeAuthority,
    DnsIdentifier, FirstPartyRsaJwsVerifier, JwkThumbprint, LOCAL_ACCOUNT_URL,
    LOCAL_AUTHORIZATION_URL, LOCAL_DIRECTORY_URL, LOCAL_ORDER_URL, LocalAuthorityState,
    MAX_ACME_PAYLOAD_BYTES, MAX_DIRECTORY_BYTES, MAX_JWS_REQUEST_BYTES, MAX_KEY_AUTHORIZATION,
    OrderCreateBuffers, OwnerTermsApproval, PublicationReceipt, PublicationState,
    account_contacts_digest, execute_prepared_account_create, execute_prepared_order_create,
    fetch_authorization, prepare_order_creation, publication_binding_digest,
    trigger_published_challenge, validate_http01_identifier_request, write_key_authorization,
};
use mrml_acmed::{AcmedConfig, LocalHttp01Worker, parse_acmed_config};
use mrml_certificate::{
    AccountRsaSigningKey, CertdChannelPolicy, CertdChannelRole, CertdPeerIdentity,
    DurableNamespace, DurableObjectId, DurableRecord, DurableRecordKind, DurableStateStore,
    HmacSha256DurableAuthenticator, HostedDurableStateStore, HostedSecret, HostedSecretError,
    MAX_DURABLE_RECORD_BYTES, RSA3072_SIGNATURE_BYTES, Rsa3072ProviderError,
    Rsa3072SigningProvider, TemporaryRsa3072SigningProvider, UnixCertdChannelError,
    UnixCertdListener, UnixCertdSession,
};
use mrml_crypto::Sha256;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::{Duration, Instant};

const PUBLIC_EXPONENT: &[u8] = &[1, 0, 1];
#[path = "../services/certificate/src/rsa_signer/test_key.rs"]
mod test_key;

const OWNER_DIR: &str = "/run/mrml/http01-owner-fixture";
const GRANT: &str = "/run/mrml/http01-owner-fixture/grant.bin";
const SOCKET: &str = "/run/mrml/http01-publisher-fixture/lifecycle.sock";
const SAVED_RECEIPT: &str = "/run/mrml/http01-worker-fixture/receipt.bin";
const OWNER_UID: u32 = 0;
const MODE: u32 = 0o444;
const GENERATION: u64 = 1;
const GRANT_BYTES: usize = 96;
const WORKER: CertdPeerIdentity = CertdPeerIdentity {
    uid: 21003,
    gid: 21003,
};
const PUBLISHER: CertdPeerIdentity = CertdPeerIdentity {
    uid: 21005,
    gid: 21005,
};
const REQUEST: &[u8] =
    b"GET /.well-known/acme-challenge/local-token HTTP/1.1\r\nHost: git.example\r\n\r\n";
const WRONG_HOST_REQUEST: &[u8] =
    b"GET /.well-known/acme-challenge/local-token HTTP/1.1\r\nHost: other.example\r\n\r\n";
const ROUTE: &str = "fixture-route";

fn account_thumbprint() -> JwkThumbprint {
    test_key::fixture_key(0).public.thumbprint().unwrap()
}

#[derive(Debug, Eq, PartialEq)]
enum AdmissionError {
    File(HostedSecretError),
    OwnerDirectory,
    Scope,
}

fn owner_directory() -> bool {
    fs::symlink_metadata(OWNER_DIR).is_ok_and(|metadata| {
        metadata.is_dir() && metadata.uid() == OWNER_UID && metadata.mode() & 0o7777 == 0o755
    })
}

fn scoped_request(generation: u64) -> ChallengePublicationRequest {
    let hostname = DnsIdentifier::parse("git.example", false).unwrap();
    let request = ChallengeLifecycle::new(
        3,
        &AcmeUrl::parse(LOCAL_ORDER_URL, false).unwrap(),
        &AcmeUrl::parse(LOCAL_AUTHORIZATION_URL, false).unwrap(),
        AcmeIdentifier::Dns(hostname),
        ChallengeKind::Http01,
        ChallengeToken::parse("local-token").unwrap(),
        account_thumbprint(),
        100,
        200,
        generation,
    )
    .unwrap();
    request.request
}

fn expected_record(generation: u64, route: &str) -> [u8; GRANT_BYTES] {
    let binding = publication_binding_digest(&scoped_request(generation));
    let mut scope = Sha256::new();
    scope.update(b"HTTP-01 fixture lifecycle scope v1\0");
    scope.update(&OWNER_UID.to_be_bytes());
    for peer in [WORKER, PUBLISHER] {
        scope.update(&peer.uid.to_be_bytes());
        scope.update(&peer.gid.to_be_bytes());
    }
    scope.update(&generation.to_be_bytes());
    scope.update(&binding);
    for value in [LOCAL_DIRECTORY_URL, LOCAL_ACCOUNT_URL, SOCKET, route] {
        scope.update(&(value.len() as u64).to_be_bytes());
        scope.update(value.as_bytes());
    }

    let mut record = [0u8; GRANT_BYTES];
    record[..8].copy_from_slice(b"HT1LIFE1");
    record[8..16].copy_from_slice(&generation.to_be_bytes());
    record[16..48].copy_from_slice(&binding);
    record[48..80].copy_from_slice(&scope.finalize());
    record
}

fn read_grant(
    expected_owner: u32,
    expected: [u8; GRANT_BYTES],
) -> Result<[u8; GRANT_BYTES], AdmissionError> {
    if !owner_directory() {
        return Err(AdmissionError::OwnerDirectory);
    }
    let grant = HostedSecret::open(Path::new(GRANT), expected_owner, MODE, GRANT_BYTES)
        .map_err(AdmissionError::File)?;
    if grant.expose() != expected {
        return Err(AdmissionError::Scope);
    }
    Ok(expected)
}

fn provision(generation: u64, route: &str) -> io::Result<()> {
    if !owner_directory() {
        return Err(io::Error::other("untrusted fixture provisioning directory"));
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(MODE)
        .open(GRANT)?;
    file.write_all(&expected_record(generation, route))?;
    println!("owner fixture record installed read-only");
    Ok(())
}

fn local_http01_config() -> AcmedConfig {
    let config = r#"{
        "directory_url":"https://local-ca.invalid/acme/directory",
        "directory_generation":1,
        "directory_class":"local-test",
        "production_enabled":false,
        "terms_of_service_url":"https://local-ca.invalid/terms/v1",
        "terms_content_sha256":"1111111111111111111111111111111111111111111111111111111111111111",
        "dns_provider":"cloudflare",
        "challenge_mode":"http-01",
        "zone_id":"0123456789abcdef0123456789abcdef",
        "zone":"git.example",
        "identity":"11111111111111111111111111111111",
        "account_identity":"22222222222222222222222222222222",
        "account_generation":1,
        "key_generation":1,
        "policy_generation":1,
        "certificate_profile":"classic",
        "order_lifetime_seconds":3600,
        "order_retry_limit":6,
        "authoritative_dns_ipv4":"192.0.2.53",
        "authoritative_dns_port":53,
        "recursive_dns_ipv4":"198.51.100.53",
        "recursive_dns_port":53,
        "propagation_attempts":12,
        "propagation_interval_seconds":5,
        "propagation_timeout_seconds":300,
        "identifiers":["git.example"],
        "wildcard_enabled":false,
        "poll_interval_seconds":30,
        "global_concurrency":2,
        "renewal_elapsed_numerator":2,
        "renewal_elapsed_denominator":3,
        "minimum_renewal_lead_seconds":604800,
        "warning_lead_seconds":1209600,
        "critical_lead_seconds":259200,
        "initial_backoff_seconds":60,
        "maximum_backoff_seconds":21600,
        "ari_requery_min_seconds":21600,
        "ari_requery_max_seconds":43200
    }"#;
    parse_acmed_config(config).unwrap()
}

const RECEIPT_OFFSET: usize = GRANT_BYTES + 2;
const BODY_OFFSET: usize = RECEIPT_OFFSET + 48 + 2;
const FRAME_BYTES: usize = BODY_OFFSET + MAX_KEY_AUTHORIZATION;
type Frame = [u8; FRAME_BYTES];

#[derive(Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
enum Step {
    Observe = 1,
    ObserveOther,
    Prepare,
    Activate,
    PrepareRemoval,
    Remove,
    ReadRemoved,
    Finish,
    Handoff,
    ReadActive,
}

impl Step {
    fn parse(byte: u8) -> Result<Self, String> {
        [
            Self::Observe,
            Self::ObserveOther,
            Self::Prepare,
            Self::Activate,
            Self::PrepareRemoval,
            Self::Remove,
            Self::ReadRemoved,
            Self::Finish,
            Self::Handoff,
            Self::ReadActive,
        ]
        .into_iter()
        .find(|step| *step as u8 == byte)
        .ok_or_else(|| "unknown fixture operation".into())
    }
}

fn receipt_for(request: ChallengePublicationRequest) -> PublicationReceipt {
    PublicationReceipt {
        challenge_generation: request.challenge_generation,
        publisher_generation: request.publisher_policy_generation,
        binding_digest: publication_binding_digest(&request),
        kind: request.kind,
    }
}

fn frame(
    grant: [u8; GRANT_BYTES],
    step: Step,
    reply: bool,
    receipt: PublicationReceipt,
    body: &[u8],
) -> Frame {
    assert!(body.len() <= MAX_KEY_AUTHORIZATION);
    // This fixture has one implicit kind (HTTP-01), also bound by the exact grant digest.
    assert!(receipt.kind == ChallengeKind::Http01);
    let mut frame = [0; FRAME_BYTES];
    frame[..GRANT_BYTES].copy_from_slice(&grant);
    frame[GRANT_BYTES] = step as u8;
    frame[GRANT_BYTES + 1] = u8::from(reply);
    frame[RECEIPT_OFFSET..RECEIPT_OFFSET + 8]
        .copy_from_slice(&receipt.challenge_generation.to_be_bytes());
    frame[RECEIPT_OFFSET + 8..RECEIPT_OFFSET + 16]
        .copy_from_slice(&receipt.publisher_generation.to_be_bytes());
    frame[RECEIPT_OFFSET + 16..BODY_OFFSET - 2].copy_from_slice(&receipt.binding_digest);
    frame[BODY_OFFSET - 2..BODY_OFFSET].copy_from_slice(&(body.len() as u16).to_be_bytes());
    frame[BODY_OFFSET..BODY_OFFSET + body.len()].copy_from_slice(body);
    frame
}

fn recv(session: &mut UnixCertdSession) -> Result<Frame, String> {
    let mut bytes = [0; FRAME_BYTES];
    let length = session
        .read_frame(&mut bytes)
        .map_err(|error| format!("fixture read: {error:?}"))?;
    if length != bytes.len() {
        return Err("fixture frame size".into());
    }
    Ok(bytes)
}

fn send(session: &mut UnixCertdSession, bytes: &Frame) -> Result<(), String> {
    session
        .write_frame(bytes)
        .map_err(|error| format!("fixture write: {error:?}"))
}

fn verify_admission(
    session: &UnixCertdSession,
    peer: CertdPeerIdentity,
    grant: [u8; GRANT_BYTES],
) -> Result<(), String> {
    if session.observed_peer() != peer {
        return Err("kernel peer changed or differs from provisioned scope".into());
    }
    read_grant(OWNER_UID, grant).map_err(|error| format!("owner record refused: {error:?}"))?;
    Ok(())
}

fn key_authorization(request: ChallengePublicationRequest) -> ([u8; MAX_KEY_AUTHORIZATION], usize) {
    let mut body = [0; MAX_KEY_AUTHORIZATION];
    let length = write_key_authorization(&request.token, account_thumbprint(), &mut body).unwrap();
    (body, length)
}

fn accept_fixture_session(listener: &UnixCertdListener) -> Result<UnixCertdSession, String> {
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        match listener.try_accept() {
            Ok(session) => return Ok(session),
            Err(UnixCertdChannelError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => return Err(format!("accept: {error:?}")),
        }
    }
}

fn serve_lookup(
    listener: &UnixCertdListener,
    grant: [u8; GRANT_BYTES],
    request: ChallengePublicationRequest,
    state: PublicationState,
) -> Result<(), String> {
    let mut session = accept_fixture_session(listener)?;
    let receipt = receipt_for(request);
    let (body, body_length) = key_authorization(request);
    let active = state == PublicationState::Active
        && (request.not_before_unix..request.expires_unix).contains(&150);
    let retired = state == PublicationState::Removed;
    for _ in 0..(4 + usize::from(retired)) {
        let bytes = recv(&mut session)?;
        verify_admission(&session, WORKER, grant)?;
        let step = Step::parse(bytes[GRANT_BYTES])?;
        let mut reply = [0; FRAME_BYTES];
        if bytes == frame(grant, step, false, receipt, &[]) {
            reply = match step {
                Step::ReadActive if active => {
                    println!("separate Unix session verified the exact saved receipt");
                    frame(grant, step, true, receipt, b"active")
                }
                Step::ReadRemoved if retired => frame(grant, step, true, receipt, b"retired"),
                Step::ReadActive if retired => [0; FRAME_BYTES],
                Step::Observe | Step::ObserveOther if retired => {
                    frame(grant, step, true, receipt, &[])
                }
                Step::Observe if active => {
                    validate_http01_identifier_request(
                        REQUEST,
                        &request.identifier,
                        &request.token,
                    )
                    .map_err(|error| format!("fixture HTTP observation: {error:?}"))?;
                    frame(grant, step, true, receipt, &body[..body_length])
                }
                Step::ObserveOther if active => {
                    if validate_http01_identifier_request(
                        WRONG_HOST_REQUEST,
                        &request.identifier,
                        &request.token,
                    )
                    .is_ok()
                    {
                        return Err("alternate host unexpectedly matched publisher scope".into());
                    }
                    frame(grant, step, true, receipt, &[])
                }
                _ => return Err("operation not supported by fixture lookup session".into()),
            };
        } else if step == Step::ReadActive {
            println!("saved-receipt lookup refused a different receipt");
        } else {
            return Err("fixture lookup observation differed from its admitted scope".into());
        }
        send(&mut session, &reply)?;
    }
    Ok(())
}

const PUBLISHER_STATE: &str = "/run/mrml/http01-publisher-fixture/state";
const PUBLICATION_OBJECT: DurableObjectId = DurableObjectId(*b"http01-publisher");

#[derive(Clone, Copy)]
enum JournalPhase {
    Active,
    Retired,
}

impl JournalPhase {
    fn previous_generation(self) -> u64 {
        match self {
            Self::Active => 0,
            Self::Retired => 1,
        }
    }
}

fn publication_record(
    phase: JournalPhase,
    grant: [u8; GRANT_BYTES],
    receipt: PublicationReceipt,
) -> [u8; 152] {
    let mut payload = [0; 152];
    payload[..8].copy_from_slice(match phase {
        JournalPhase::Active => b"ACTIVE01",
        JournalPhase::Retired => b"RETIRED1",
    });
    payload[8..104].copy_from_slice(&grant);
    let encoded = frame(grant, Step::ReadActive, false, receipt, &[]);
    payload[104..].copy_from_slice(&encoded[RECEIPT_OFFSET..BODY_OFFSET - 2]);
    payload
}

fn record_authenticator() -> HmacSha256DurableAuthenticator {
    // The public test vector used by the separate restart fixture.
    HmacSha256DurableAuthenticator::new([0x11; 32])
}

fn commit_publication(
    phase: JournalPhase,
    grant: [u8; GRANT_BYTES],
    receipt: PublicationReceipt,
) -> Result<(), String> {
    let path = Path::new(PUBLISHER_STATE);
    if matches!(phase, JournalPhase::Active) {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(path)
            .map_err(|error| format!("create publisher journal: {error}"))?;
    }
    let mut store = HostedDurableStateStore::open(path)
        .map_err(|error| format!("open publisher journal: {error:?}"))?;
    let record = DurableRecord::prepare(
        DurableNamespace::PublicState,
        DurableRecordKind::Challenge,
        PUBLICATION_OBJECT,
        phase.previous_generation(),
        &publication_record(phase, grant, receipt),
        &mut record_authenticator(),
    )
    .map_err(|error| format!("encode publisher journal: {error:?}"))?;
    let prepared = store
        .prepare(&record)
        .map_err(|error| format!("prepare publisher journal: {error:?}"))?;
    store
        .commit(prepared)
        .map_err(|error| format!("commit publisher journal: {error:?}"))?;
    Ok(())
}

fn matches_record(
    record: &DurableRecord,
    phase: JournalPhase,
    grant: [u8; GRANT_BYTES],
    receipt: PublicationReceipt,
) -> bool {
    record.kind == DurableRecordKind::Challenge
        && record.object == PUBLICATION_OBJECT
        && record.previous_generation == phase.previous_generation()
        && record.generation == phase.previous_generation() + 1
        && record.payload() == publication_record(phase, grant, receipt)
}

fn recover_publication(
    grant: [u8; GRANT_BYTES],
    request: ChallengePublicationRequest,
) -> Result<PublicationState, String> {
    let path = Path::new(PUBLISHER_STATE);
    let metadata = fs::symlink_metadata(path)
        .map_err(|_| "publisher observation unresolved: journal unavailable")?;
    if !metadata.is_dir() || metadata.uid() != PUBLISHER.uid || metadata.mode() & 0o777 != 0o700 {
        return Err("publisher observation unresolved: journal owner or mode".into());
    }
    let store = HostedDurableStateStore::open(path)
        .map_err(|error| format!("publisher observation unresolved: {error:?}"))?;
    let mut encoded = [0; MAX_DURABLE_RECORD_BYTES];
    let length = store
        .load_authoritative(
            DurableNamespace::PublicState,
            PUBLICATION_OBJECT,
            &mut encoded,
        )
        .map_err(|error| format!("publisher observation unresolved: {error:?}"))?
        .ok_or("publisher observation unresolved: publication record missing")?;
    let record = DurableRecord::decode(&encoded[..length], &mut record_authenticator())
        .map_err(|error| format!("publisher observation unresolved: {error:?}"))?;
    let receipt = receipt_for(request);
    if matches_record(&record, JournalPhase::Active, grant, receipt) {
        return Ok(PublicationState::Active);
    }
    if !matches_record(&record, JournalPhase::Retired, grant, receipt) {
        return Err(
            "publisher observation unresolved: record differs from current grant or receipt".into(),
        );
    }

    let length = store
        .load_committed_generation(
            DurableNamespace::PublicState,
            PUBLICATION_OBJECT,
            1,
            &mut encoded,
        )
        .map_err(|error| format!("publisher retirement predecessor unresolved: {error:?}"))?;
    let prior = DurableRecord::decode(&encoded[..length], &mut record_authenticator())
        .map_err(|error| format!("publisher retirement predecessor unresolved: {error:?}"))?;
    if !matches_record(&prior, JournalPhase::Active, grant, receipt) {
        return Err(
            "publisher retirement predecessor differs from the exact active receipt".into(),
        );
    }
    Ok(PublicationState::Removed)
}

fn recover_publisher(generation: u64) -> Result<(), String> {
    let grant = expected_record(generation, ROUTE);
    read_grant(OWNER_UID, grant)
        .map_err(|error| format!("publisher recovery admission denied: {error:?}"))?;
    let request = scoped_request(generation);
    let state = recover_publication(grant, request)?;
    let listener = bind_publisher()?;
    println!("restarted publisher recovered its own {state:?} journal record");
    serve_lookup(&listener, grant, request, state)
}

fn bind_publisher() -> Result<UnixCertdListener, String> {
    // Use ordinary Unix framing and kernel credentials without the Certd application codec.
    UnixCertdListener::bind(
        Path::new(SOCKET),
        0o660,
        CertdChannelPolicy {
            role: CertdChannelRole::Acmed,
            peer: WORKER,
        },
    )
    .map_err(|error| format!("bind: {error:?}"))
}

enum PublisherRun {
    Lifecycle,
    JournalHandoff,
    JournalRetirement,
}

fn publisher(run: PublisherRun) -> Result<(), String> {
    let grant = expected_record(GENERATION, ROUTE);
    read_grant(OWNER_UID, grant)
        .map_err(|error| format!("publisher admission denied: {error:?}"))?;
    let request = scoped_request(GENERATION);
    let receipt = receipt_for(request);
    let (body, body_length) = key_authorization(request);
    let listener = bind_publisher()?;
    println!("fixture publisher ready");
    let mut session = accept_fixture_session(&listener)?;

    let mut state = None;
    for _ in 0..10 {
        let bytes = recv(&mut session)?;
        verify_admission(&session, WORKER, grant)?;
        let step = Step::parse(bytes[GRANT_BYTES])?;
        if bytes != frame(grant, step, false, receipt, &[]) {
            return Err("message differs from exact owner record or receipt".into());
        }
        let mut served = &[][..];
        match (step, state) {
            (Step::Prepare, None) => state = Some(PublicationState::Prepared),
            (Step::Activate, Some(PublicationState::Prepared)) => {
                state = Some(PublicationState::Active);
                if matches!(run, PublisherRun::JournalRetirement) {
                    commit_publication(JournalPhase::Active, grant, receipt)?;
                }
                println!("worker peer and owner record verified, receipt activated");
            }
            (Step::PrepareRemoval, Some(PublicationState::Active)) => {
                state = Some(PublicationState::RemovalPrepared);
            }
            (Step::Remove, Some(PublicationState::RemovalPrepared)) => {
                state = Some(PublicationState::Removed);
                if matches!(run, PublisherRun::JournalRetirement) {
                    commit_publication(JournalPhase::Retired, grant, receipt)?;
                    println!("publisher committed retirement of its exact active receipt");
                }
                println!("worker peer and owner record verified, same receipt retired");
            }
            (Step::Observe | Step::ObserveOther, _) => {
                let input = if step == Step::Observe {
                    REQUEST
                } else {
                    WRONG_HOST_REQUEST
                };
                if matches!(
                    state,
                    Some(PublicationState::Active | PublicationState::RemovalPrepared)
                ) && (request.not_before_unix..request.expires_unix).contains(&150)
                    && validate_http01_identifier_request(
                        input,
                        &request.identifier,
                        &request.token,
                    )
                    .is_ok()
                {
                    served = &body[..body_length];
                }
            }
            (Step::Handoff, Some(PublicationState::Active)) => {
                if matches!(run, PublisherRun::JournalHandoff) {
                    commit_publication(JournalPhase::Active, grant, receipt)?;
                    println!("publisher committed its own observed active receipt");
                }
                send(&mut session, &frame(grant, step, true, receipt, &[]))?;
                drop(session);
                println!("first session released with the receipt still active");
                if matches!(run, PublisherRun::JournalHandoff) {
                    return Ok(());
                }
                return serve_lookup(&listener, grant, request, PublicationState::Active);
            }
            (Step::ReadRemoved | Step::Finish, Some(PublicationState::Removed)) => {}
            _ => return Err("fixture lifecycle operation refused in current state".into()),
        }
        send(&mut session, &frame(grant, step, true, receipt, served))?;
        if step == Step::Finish {
            return Ok(());
        }
    }
    Err("fixture exceeded operation budget".into())
}

struct RemotePublisher {
    session: UnixCertdSession,
    grant: [u8; GRANT_BYTES],
    request: ChallengePublicationRequest,
    receipt: PublicationReceipt,
}

impl RemotePublisher {
    fn check(
        &mut self,
        step: Step,
        receipt: PublicationReceipt,
        expected_body: &[u8],
    ) -> Result<(), String> {
        verify_admission(&self.session, PUBLISHER, self.grant)?;
        if receipt != self.receipt {
            return Err("local receipt mismatch".into());
        }
        send(
            &mut self.session,
            &frame(self.grant, step, false, receipt, &[]),
        )?;
        if recv(&mut self.session)? != frame(self.grant, step, true, receipt, expected_body) {
            return Err("fixture response differs from exact scope or expected body".into());
        }
        Ok(())
    }

    fn call(
        &mut self,
        step: Step,
        receipt: PublicationReceipt,
        body: &[u8],
    ) -> Result<(), ChallengeError> {
        if receipt != self.receipt {
            return Err(ChallengeError::ReceiptMismatch);
        }
        self.check(step, receipt, body).map_err(|error| {
            eprintln!("{error}");
            ChallengeError::WrongPublisher
        })
    }
}

impl ChallengePublisher for RemotePublisher {
    fn prepare(
        &mut self,
        request: ChallengePublicationRequest,
    ) -> Result<PublicationReceipt, ChallengeError> {
        if request != self.request {
            return Err(ChallengeError::ReceiptMismatch);
        }
        self.call(Step::Observe, self.receipt, &[])?;
        self.call(Step::Prepare, self.receipt, &[])?;
        Ok(self.receipt)
    }

    fn activate(&mut self, receipt: PublicationReceipt) -> Result<(), ChallengeError> {
        let (body, length) = key_authorization(self.request);
        self.call(Step::Activate, receipt, &[])?;
        self.call(Step::Observe, receipt, &body[..length])?;
        self.call(Step::ObserveOther, receipt, &[])
    }

    fn prepare_removal(
        &mut self,
        receipt: PublicationReceipt,
    ) -> Result<PublicationReceipt, ChallengeError> {
        self.call(Step::PrepareRemoval, receipt, &[])?;
        Ok(receipt)
    }

    fn commit_removal(&mut self, receipt: PublicationReceipt) -> Result<(), ChallengeError> {
        self.call(Step::Remove, receipt, &[])?;
        self.call(Step::Observe, receipt, &[])
    }

    fn authoritative_state(
        &mut self,
        receipt: PublicationReceipt,
    ) -> Result<PublicationState, ChallengeError> {
        self.call(Step::ReadRemoved, receipt, &[])?;
        Ok(PublicationState::Removed)
    }
}

#[derive(Clone, Copy)]
enum WorkerRun {
    Lifecycle,
    Handoff,
    Retirement,
}

fn worker(run: WorkerRun) -> Result<(), String> {
    let grant = expected_record(GENERATION, ROUTE);
    read_grant(OWNER_UID, grant).map_err(|error| format!("worker admission denied: {error:?}"))?;
    let session = UnixCertdSession::connect(Path::new(SOCKET))
        .map_err(|error| format!("connect: {error:?}"))?;
    verify_admission(&session, PUBLISHER, grant)?;
    let request = scoped_request(GENERATION);
    let receipt = receipt_for(request);
    let mut publisher = RemotePublisher {
        session,
        grant,
        request,
        receipt,
    };
    let handoff = matches!(run, WorkerRun::Handoff);
    signed_lifecycle(&mut publisher, handoff);
    if !matches!(run, WorkerRun::Lifecycle) {
        let encoded = frame(grant, Step::Handoff, false, receipt, &[]);
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(SAVED_RECEIPT)
            .and_then(|mut file| file.write_all(&encoded[RECEIPT_OFFSET..BODY_OFFSET - 2]))
            .map_err(|error| format!("save fixture receipt: {error}"))?;
    }
    if handoff {
        return publisher.check(Step::Handoff, receipt, &[]);
    }
    publisher.check(Step::Finish, receipt, &[])?;
    println!(
        "publisher peer verified; exact challenge absent, active, wrong host absent, retired and absent"
    );
    Ok(())
}

fn lookup(retired: bool) -> Result<(), String> {
    let grant = expected_record(GENERATION, ROUTE);
    read_grant(OWNER_UID, grant).map_err(|error| format!("lookup admission denied: {error:?}"))?;

    let mut saved = [0; 48];
    let mut file =
        fs::File::open(SAVED_RECEIPT).map_err(|error| format!("saved receipt: {error}"))?;
    file.read_exact(&mut saved)
        .map_err(|error| format!("saved receipt: {error}"))?;
    if file
        .read(&mut [0])
        .map_err(|error| format!("saved receipt: {error}"))?
        != 0
    {
        return Err("saved receipt has trailing bytes".into());
    }
    let receipt = PublicationReceipt {
        challenge_generation: u64::from_be_bytes(saved[..8].try_into().unwrap()),
        publisher_generation: u64::from_be_bytes(saved[8..16].try_into().unwrap()),
        binding_digest: saved[16..].try_into().unwrap(),
        kind: ChallengeKind::Http01,
    };
    let request = scoped_request(GENERATION);
    if receipt != receipt_for(request) {
        return Err("saved receipt differs from independently provisioned scope".into());
    }
    let session = UnixCertdSession::connect(Path::new(SOCKET))
        .map_err(|error| format!("lookup connect: {error:?}"))?;
    verify_admission(&session, PUBLISHER, grant)?;
    let mut publisher = RemotePublisher {
        session,
        grant,
        request,
        receipt,
    };

    let mut unrelated_receipt = receipt;
    unrelated_receipt.binding_digest[0] ^= 1;
    send(
        &mut publisher.session,
        &frame(grant, Step::ReadActive, false, unrelated_receipt, &[]),
    )?;
    if recv(&mut publisher.session)? != [0; FRAME_BYTES] {
        return Err("unrelated receipt did not receive the expected refusal".into());
    }
    if retired {
        send(
            &mut publisher.session,
            &frame(grant, Step::ReadActive, false, receipt, &[]),
        )?;
        if recv(&mut publisher.session)? != [0; FRAME_BYTES] {
            return Err("retired receipt did not receive the expected Active refusal".into());
        }
        publisher.check(Step::ReadRemoved, receipt, b"retired")?;
        publisher.check(Step::Observe, receipt, &[])?;
        publisher.check(Step::ObserveOther, receipt, &[])?;
        println!(
            "fresh worker verified: Active refused, exact receipt retired, neither host returned a challenge body"
        );
        return Ok(());
    }
    publisher.check(Step::ReadActive, receipt, b"active")?;
    let (body, length) = key_authorization(request);
    publisher.check(Step::Observe, receipt, &body[..length])?;
    publisher.check(Step::ObserveOther, receipt, &[])?;
    println!(
        "new worker verified unrelated-receipt refusal, saved active receipt, unchanged HTTP challenge and alternate-host refusal"
    );
    Ok(())
}

fn signed_lifecycle(publisher: &mut RemotePublisher, handoff: bool) {
    let config = local_http01_config();
    let hostname = config.identifiers[0].unwrap();
    let key = test_key::fixture_key(0);
    let public = key.public;
    let mut signer =
        AccountRsaSigningKey::new(public, key, config.directory_generation, 0).unwrap();
    let mut authority = DeterministicAcmeAuthority::new(FirstPartyRsaJwsVerifier, public);
    let mut response = [0; MAX_DIRECTORY_BYTES];
    let mut worker =
        LocalHttp01Worker::start(&config, Some(publisher), &mut authority, &mut response).unwrap();
    let mut jws = [0; MAX_JWS_REQUEST_BYTES];
    let mut payload = [0; MAX_ACME_PAYLOAD_BYTES];
    let mut resources = [None];
    let identifiers = [AcmeIdentifier::Dns(hostname)];
    let (directory, exchange, authority) = worker.acme();
    let terms = OwnerTermsApproval::new(
        directory.generation,
        directory.terms_of_service.as_ref().unwrap(),
        b"synthetic test terms",
    );
    let policy = AccountPolicy {
        ca_class: CaClass::Staging,
        policy_generation: config.policy_generation,
        contact_digest: account_contacts_digest(&[]).unwrap(),
    };
    let (mut account, prepared) =
        AccountLifecycle::prepare_create(directory, policy, &public, Some(&terms), false).unwrap();
    execute_prepared_account_create(
        &mut account,
        prepared,
        directory,
        &[],
        None,
        &public,
        exchange,
        authority,
        &mut signer,
        AccountCreateBuffers {
            payload: &mut payload,
            response: &mut response,
            jws: &mut jws,
        },
    )
    .unwrap_or_else(|_| panic!("signed fixture account creation failed"));
    assert_eq!(
        account.account_url.as_ref().unwrap().as_str(),
        LOCAL_ACCOUNT_URL
    );
    assert_eq!(account.generation, config.account_generation);
    signer.authorize_generation(directory.generation, account.generation);
    let prepared = prepare_order_creation(
        directory,
        &account,
        &identifiers,
        &config.certificate_profile,
        None,
        200,
        config.order_retry_limit,
        false,
        &mut payload,
    )
    .unwrap();
    let mut order = execute_prepared_order_create(
        prepared,
        directory,
        &account,
        &identifiers,
        config.certificate_profile,
        None,
        false,
        150,
        exchange,
        authority,
        &mut signer,
        OrderCreateBuffers {
            payload: &mut payload,
            response: &mut response,
            jws: &mut jws,
            authorizations: &mut resources,
        },
    )
    .unwrap_or_else(|_| panic!("signed fixture order creation failed"));
    let resource = resources[0].unwrap();
    let authorization = fetch_authorization(
        resource,
        identifiers[0],
        Some(ChallengeKind::Http01),
        1,
        150,
        directory,
        &account,
        &mut order,
        exchange,
        authority,
        &mut signer,
        &mut response,
        &mut jws,
    )
    .unwrap_or_else(|_| panic!("signed fixture authorization fetch failed"));
    assert!(authorization.status == AuthorizationState::Pending);
    let challenge = *authorization.challenges().next().unwrap();
    let mut lifecycle = ChallengeLifecycle::new(
        3,
        &order.order_url,
        &resource.url,
        identifiers[0],
        challenge.kind,
        challenge.token,
        account.key,
        100,
        200,
        config.policy_generation,
    )
    .unwrap();
    assert!(lifecycle.request == scoped_request(GENERATION));
    let receipt = lifecycle
        .publish(&mut worker.bind_publication(lifecycle.request).unwrap())
        .unwrap();
    let (directory, exchange, authority) = worker.acme();
    assert_eq!(authority.state(), LocalAuthorityState::OrderPending);
    trigger_published_challenge(
        resource,
        challenge,
        &lifecycle,
        150,
        directory,
        &account,
        &order,
        exchange,
        authority,
        &mut signer,
        &mut response,
        &mut jws,
    )
    .unwrap_or_else(|_| panic!("signed fixture challenge trigger failed"));
    assert_eq!(authority.state(), LocalAuthorityState::AuthorizationValid);
    println!("signed local account/order/challenge advanced to AuthorizationValid");
    if handoff {
        assert!(lifecycle.require_active(150).unwrap() == receipt);
        return;
    }
    // Release the worker's publication borrow before retiring through the same Unix session.
    lifecycle.remove(publisher).unwrap();
    assert_eq!(
        publisher.authoritative_state(receipt),
        Ok(PublicationState::Removed)
    );
    assert_eq!(
        lifecycle.require_active(150).err(),
        Some(ChallengeError::InvalidState)
    );
    assert!(receipt == publisher.receipt);
}

fn main() -> Result<(), String> {
    match std::env::args().nth(1).as_deref() {
        Some("hold") => {
            std::thread::sleep(Duration::from_secs(65));
            Ok(())
        }
        Some("provision") => {
            provision(GENERATION, ROUTE).map_err(|error| format!("provision: {error}"))
        }
        Some("provision-other-route") => provision(GENERATION, "other-fixture-route")
            .map_err(|error| format!("provision alternate: {error}")),
        Some("publisher") => publisher(PublisherRun::Lifecycle),
        Some("publisher-journal") => publisher(PublisherRun::JournalHandoff),
        Some("publisher-recover") => recover_publisher(GENERATION),
        Some("worker") => worker(WorkerRun::Lifecycle),
        Some("worker-handoff") => worker(WorkerRun::Handoff),
        Some("lookup") => lookup(false),
        Some("publisher-retire") => publisher(PublisherRun::JournalRetirement),
        Some("worker-retire") => worker(WorkerRun::Retirement),
        Some("lookup-retired") => lookup(true),
        Some("provision-next-policy") => provision(GENERATION + 1, ROUTE)
            .map_err(|error| format!("provision next policy: {error}")),
        Some("publisher-recover-next-policy") => recover_publisher(GENERATION + 1),
        Some("withdraw-grant") => {
            fs::remove_file(GRANT).map_err(|error| format!("withdraw synthetic grant: {error}"))
        }
        _ => Err("expected fixture mode".into()),
    }
}
