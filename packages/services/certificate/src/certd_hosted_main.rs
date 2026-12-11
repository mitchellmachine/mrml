mod certd_hosted_lifecycle;
mod certd_hosted_p384;
mod certd_hosted_signers;

use certd_hosted_signers::{HostedAccountKey, HostedCertificateKey, HostedSigningKeys};

use mrml_acme::{AcmeIdentifier, CaClass};
use mrml_certificate::{
    AcmeJwsOperation, CERTD_CHANNEL_HEADER_BYTES, CertdAccountKeyRequest, CertdActivationRequest,
    CertdCandidateStage, CertdCandidateState, CertdChannelCapability, CertdChannelOperation,
    CertdChannelPolicy, CertdChannelRequest, CertdChannelRole, CertdConfig, CertdDirectoryClass,
    CertdPeerIdentity, CertdReplayWindow, CertdTlsKeyRequest, CertificateChainVerifier,
    CertificateValidationPolicy, ConstrainedAcmeJwsPolicy, DurableNamespace, DurableObjectId,
    DurableRecord, DurableRecordKind, DurableStateStore, HmacSha256DurableAuthenticator,
    HostedBackupRole, HostedBackupSource, HostedCertificateChainVerifier, HostedDurableStateStore,
    CertdPublicKey, HostedSecret, MAX_CERTD_CHANNEL_PAYLOAD_BYTES, MAX_CERTD_CONFIG_BYTES,
    MAX_CERTIFICATE_CHAIN_BYTES, MAX_CERTIFICATES, MAX_CSR_BYTES, MAX_CSR_IDENTIFIERS,
    PRODUCTION_SECRET_MODE, PemCertificateChain, RSA3072_SIGNATURE_BYTES, UnixCertdListener,
    create_hosted_backup_manifest, create_hosted_component_backup,
    decode_certd_account_key_request, decode_certd_candidate_request, decode_certd_channel_request,
    decode_certd_jws_request, decode_certd_tls_key_request, encode_certd_candidate_request,
    encode_certd_channel_request, parse_certd_config, restore_hosted_component_backup,
    verify_hosted_backup_manifest, verify_hosted_component_backup, write_constrained_acme_jws,
};
use mrml_crypto::{Sha256, erase_secret_bytes, hmac_sha256};
use mrml_tls::{Certificate, RSA_PSS_RSAE_SHA256};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const CERTD_UID: u32 = 21003;
const GITD_PEER: CertdPeerIdentity = CertdPeerIdentity {
    uid: 21001,
    gid: 21001,
};
const ACMED_PEER: CertdPeerIdentity = CertdPeerIdentity {
    uid: 21004,
    gid: 21004,
};
const CERTD_PEER: CertdPeerIdentity = CertdPeerIdentity {
    uid: CERTD_UID,
    gid: CERTD_UID,
};
const GITD_SOCKET: &str = "/run/mrml/certd-gitd/certd.sock";
const ACMED_SOCKET: &str = "/run/mrml/certd-acmed/certd.sock";
const UNLOCK_SECRET: &str = "/run/secrets/certd-unlock.key";

const CANDIDATE_STATE_ROOT: &str = "/var/lib/mrml/certd/state";
const PUBLICATION_ROOT: &str = "/var/lib/mrml/publications";
const CANDIDATE_FILE: &str = "candidate.bin";
const CANDIDATE_TEMP_FILE: &str = "candidate.tmp";
const ACTIVE_FILE: &str = "active.bin";
const ACTIVE_TEMP_FILE: &str = "active.tmp";
const CONFIG_PATH: &str = "/etc/mrml/certd/config.json";
const TRUST_ROOTS_PATH: &str = "/etc/mrml/certd/acme-trust-roots.pem";
const GITD_CAPABILITY: &str = "/run/secrets/certd-gitd.cap";
const ACMED_CAPABILITY: &str = "/run/secrets/certd-acmed.cap";
const BACKUP_CAPABILITY: &str = "/run/secrets/backup-auth.key";
const BACKUP_ROOT: &str = "/var/lib/mrml/backups";
const MAX_FRAME_BYTES: usize = CERTD_CHANNEL_HEADER_BYTES + MAX_CERTD_CHANNEL_PAYLOAD_BYTES;
const LINUX_O_NOFOLLOW: i32 = 0x20_000;
const IDENTITY_REQUEST_MAGIC: &[u8; 8] = b"MRGIDR01";
const IDENTITY_SNAPSHOT_MAGIC: &[u8; 8] = b"MRGIDS01";
const CERTIFICATE_VERIFY_REQUEST_MAGIC: &[u8; 8] = b"MRGSGN01";
const CERTIFICATE_VERIFY_RESPONSE_MAGIC: &[u8; 8] = b"MRGSGS01";
const GENERATION_WAIT_REQUEST_MAGIC: &[u8; 8] = b"MRGWAI01";
const GENERATION_WAIT_RESPONSE_MAGIC: &[u8; 8] = b"MRGWAS01";

const MAX_GENERATION_WAIT_MILLISECONDS: u32 = 30_000;

struct CertdHostedState {
    config: CertdConfig,
    account_key: Mutex<HostedAccountKey>,
    certificate_keys: Mutex<Vec<HostedCertificateKey>>,
    trust_roots: PemCertificateChain,
    candidate: Mutex<Option<StagedCandidate>>,
    durable_authenticator: Mutex<HmacSha256DurableAuthenticator>,
    durable_state: Mutex<HostedDurableStateStore>,
    publication: PublicationFiles,
}

struct PublicationFiles {
    root: PathBuf,
    owner_uid: u32,
}

struct StagedCandidate {
    chain: PemCertificateChain,
    identity_generation: u64,
    order_url_digest: [u8; 32],
    leaf_spki_digest: [u8; 32],
    not_before: u64,
    not_after: u64,
}

fn main() {
    if let Err(error) = application_main() {
        eprintln!("mrml-certd: {error}");
        std::process::exit(1);
    }
}

fn application_main() -> Result<(), &'static str> {
    let command = std::env::args().nth(1).unwrap_or_else(|| "serve".into());
    if command == "serve-p384-identity" {
        if std::env::args_os().nth(2).is_some() {
            return Err("serve-p384-identity takes no arguments");
        }
        return certd_hosted_p384::serve();
    }
    let config = load_config()?;

    match command.as_str() {
        "check-config" => {
            let _keys = HostedSigningKeys::load(config)?;
            let _authenticator = load_certd_authenticator()?;
            let _trust_roots = load_trust_roots(config)?;
            let _gitd = load_channel_capability(GITD_CAPABILITY)?;
            println!("mrml-certd configuration valid");
            Ok(())
        }
        "config-status" => {
            println!(
                "directory_generation={} account_generation={} key_generation={} policy_generation={}",
                config.directory_generation,
                config.account_generation,
                config.key_generation,
                config.policy_generation
            );
            Ok(())
        }
        "backup-create" => backup_component_command(true),
        "backup-verify" => backup_component_command(false),
        "backup-restore" => backup_restore_command(),
        "backup-manifest-create" => backup_manifest_command(true),
        "backup-manifest-verify" => backup_manifest_command(false),
        "restore-check" => {
            require_offline_restore_context()?;
            check_hosted_identity(config)
        }
        "health" => check_hosted_health(config),
        "lifecycle-health" => check_hosted_lifecycle_health(config),
        "serve" => serve(config),
        _ => Err(
            "usage: mrml-certd [serve|serve-p384-identity|check-config|config-status|health|lifecycle-health|restore-check|backup-create GENERATION|backup-verify GENERATION|backup-restore GENERATION|backup-manifest-create GENERATION|backup-manifest-verify GENERATION]",
        ),
    }
}

fn backup_restore_command() -> Result<(), &'static str> {
    if std::env::var("MRML_CERTD_OFFLINE_BACKUP").as_deref() != Ok("1") {
        return Err("backup operation requires the stopped-certd one-shot context");
    }
    let generation = backup_generation_argument()?;
    let secret = HostedSecret::open(
        Path::new(BACKUP_CAPABILITY),
        CERTD_UID,
        PRODUCTION_SECRET_MODE,
        32,
    )
    .map_err(|_| "invalid certd backup capability")?;
    let mut key: [u8; 32] = secret
        .expose()
        .try_into()
        .map_err(|_| "invalid certd backup capability")?;
    let component =
        std::path::PathBuf::from(std::format!("{}/certd-{}.mrb", BACKUP_ROOT, generation));
    let result = restore_hosted_component_backup(
        HostedBackupRole::Certd,
        generation,
        CERTD_UID,
        &key,
        &component,
        Path::new("/restore"),
    );
    erase_secret_bytes(&mut key);
    let receipt = result.map_err(|_| "certd clean-target restore failed")?;
    println!(
        "role=certd generation={} restore_receipt={}",
        generation,
        hex(&receipt)
    );
    Ok(())
}

fn backup_manifest_command(create: bool) -> Result<(), &'static str> {
    if std::env::var("MRML_CERTD_OFFLINE_BACKUP").as_deref() != Ok("1") {
        return Err("backup operation requires the stopped-certd one-shot context");
    }
    let generation = backup_generation_argument()?;
    let secret = HostedSecret::open(
        Path::new(BACKUP_CAPABILITY),
        CERTD_UID,
        PRODUCTION_SECRET_MODE,
        32,
    )
    .map_err(|_| "invalid certd backup capability")?;
    let mut key: [u8; 32] = secret
        .expose()
        .try_into()
        .map_err(|_| "invalid certd backup capability")?;
    let certd = std::path::PathBuf::from(std::format!(
        "{}/certd/certd-{}.mrb",
        BACKUP_ROOT,
        generation
    ));
    let acmed = std::path::PathBuf::from(std::format!(
        "{}/acmed/acmed-{}.mrb",
        BACKUP_ROOT,
        generation
    ));
    let manifest = std::path::PathBuf::from(std::format!(
        "{}/certd/manifest-{}.mrm",
        BACKUP_ROOT,
        generation
    ));
    let result = if create {
        create_hosted_backup_manifest(generation, &key, &certd, &acmed, &manifest)
    } else {
        verify_hosted_backup_manifest(generation, &key, &certd, &acmed, &manifest)
    };
    erase_secret_bytes(&mut key);
    let digest = result.map_err(|_| "combined backup manifest operation failed")?;
    println!("generation={} manifest_sha256={}", generation, hex(&digest));
    Ok(())
}

fn backup_component_command(create: bool) -> Result<(), &'static str> {
    if std::env::var("MRML_CERTD_OFFLINE_BACKUP").as_deref() != Ok("1") {
        return Err("backup operation requires the stopped-certd one-shot context");
    }
    let generation = backup_generation_argument()?;
    let secret = HostedSecret::open(
        Path::new(BACKUP_CAPABILITY),
        CERTD_UID,
        PRODUCTION_SECRET_MODE,
        32,
    )
    .map_err(|_| "invalid certd backup capability")?;
    let mut key: [u8; 32] = secret
        .expose()
        .try_into()
        .map_err(|_| "invalid certd backup capability")?;
    let path = std::path::PathBuf::from(std::format!("{}/certd-{}.mrb", BACKUP_ROOT, generation));
    let result = if create {
        create_hosted_component_backup(
            HostedBackupRole::Certd,
            generation,
            CERTD_UID,
            &[
                HostedBackupSource {
                    source: Path::new("/var/lib/mrml/certd"),
                    archive_name: "certd",
                },
                HostedBackupSource {
                    source: Path::new("/var/lib/mrml/publications"),
                    archive_name: "certd/publications",
                },
                HostedBackupSource {
                    source: Path::new(UNLOCK_SECRET),
                    archive_name: "secrets/certd/certd-unlock.key",
                },
                HostedBackupSource {
                    source: Path::new(GITD_CAPABILITY),
                    archive_name: "secrets/channels/certd-gitd.cap.certd",
                },
                HostedBackupSource {
                    source: Path::new(ACMED_CAPABILITY),
                    archive_name: "secrets/channels/certd-acmed.cap.certd",
                },
            ],
            &key,
            &path,
        )
    } else {
        verify_hosted_component_backup(HostedBackupRole::Certd, &key, &path)
    };
    erase_secret_bytes(&mut key);
    let descriptor = result.map_err(|_| "certd backup component operation failed")?;
    println!(
        "role=certd generation={} files={} plaintext_sha256={}",
        descriptor.generation,
        descriptor.file_count,
        hex(&descriptor.plaintext_digest)
    );
    Ok(())
}

fn backup_generation_argument() -> Result<u64, &'static str> {
    let generation = std::env::args()
        .nth(2)
        .ok_or("backup generation is required")?
        .parse::<u64>()
        .map_err(|_| "backup generation must be a nonzero decimal integer")?;
    if generation == 0 || std::env::args().nth(3).is_some() {
        Err("backup generation must be a nonzero decimal integer")
    } else {
        Ok(generation)
    }
}

fn hex(value: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut output = String::with_capacity(value.len() * 2);
    for byte in value {
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}

fn check_hosted_health(config: CertdConfig) -> Result<(), &'static str> {
    check_hosted_process()?;
    check_hosted_identity(config)
}

fn check_hosted_process() -> Result<(), &'static str> {
    let executable = std::fs::read_link("/proc/1/exe").map_err(|_| "cannot inspect certd pid 1")?;
    if executable.file_name().and_then(|name| name.to_str()) != Some("mrml-certd") {
        return Err("mrml-certd is not container pid 1");
    }
    Ok(())
}

fn check_hosted_lifecycle_health(config: CertdConfig) -> Result<(), &'static str> {
    check_hosted_process()?;
    let _keys = HostedSigningKeys::load(config)?;
    let _authenticator = load_certd_authenticator()?;
    let _trust_roots = load_trust_roots(config)?;
    // Lifecycle health proves initialization and live exact-UID listeners.
    // It neither requires a certificate nor grants any channel operation.
    // The server rejects this health process as an application peer and keeps
    // accepting; no request/capability is sent on either connection.
    for path in [GITD_SOCKET, ACMED_SOCKET] {
        let session = mrml_certificate::UnixCertdSession::connect(Path::new(path))
            .map_err(|_| "certd lifecycle channel unavailable")?;
        if session.observed_peer() != CERTD_PEER {
            return Err("certd lifecycle peer mismatch");
        }
    }
    println!("mrml-certd lifecycle ready");
    Ok(())
}

fn require_offline_restore_context() -> Result<(), &'static str> {
    if std::env::var("MRML_CERTD_OFFLINE_RESTORE").as_deref() == Ok("1") {
        Ok(())
    } else {
        Err("restore validation requires the stopped-certd one-shot context")
    }
}

fn check_hosted_identity(config: CertdConfig) -> Result<(), &'static str> {
    let state = open_hosted_state(config)?;
    let (active, _, _) = load_active_candidate(&state)?;
    println!("mrml-certd ready generation={}", active.identity_generation);
    Ok(())
}

fn open_hosted_state(config: CertdConfig) -> Result<CertdHostedState, &'static str> {
    let keys = HostedSigningKeys::load(config)?;
    let durable_authenticator = load_certd_authenticator()?;
    let trust_roots = load_trust_roots(config)?;
    let durable_state = HostedDurableStateStore::open(Path::new(CANDIDATE_STATE_ROOT))
        .map_err(|_| "cannot open certd candidate state")?;
    Ok(CertdHostedState {
        config,
        account_key: Mutex::new(keys.account),
        certificate_keys: Mutex::new(keys.certificates),
        trust_roots,
        candidate: Mutex::new(None),
        durable_authenticator: Mutex::new(durable_authenticator),
        durable_state: Mutex::new(durable_state),
        publication: PublicationFiles {
            root: PathBuf::from(PUBLICATION_ROOT),
            owner_uid: CERTD_UID,
        },
    })
}

fn serve(config: CertdConfig) -> Result<(), &'static str> {
    certd_hosted_lifecycle::install_termination_handlers()?;
    let state = Arc::new(open_hosted_state(config)?);
    let gitd_capability = load_channel_capability(GITD_CAPABILITY)?;
    let acmed_capability = load_channel_capability(ACMED_CAPABILITY)?;
    let gitd = UnixCertdListener::bind(
        Path::new(GITD_SOCKET),
        0o660,
        CertdChannelPolicy {
            role: CertdChannelRole::Gitd,
            peer: GITD_PEER,
        },
    )
    .map_err(|_| "cannot bind Gitd channel")?;
    let acmed = UnixCertdListener::bind(
        Path::new(ACMED_SOCKET),
        0o660,
        CertdChannelPolicy {
            role: CertdChannelRole::Acmed,
            peer: ACMED_PEER,
        },
    )
    .map_err(|_| "cannot bind ACME channel")?;

    std::thread::scope(|scope| {
        let gitd_state = Arc::clone(&state);
        let gitd_worker = scope.spawn(move || {
            serve_channel(
                gitd,
                gitd_capability,
                CertdChannelRole::Gitd,
                GITD_PEER,
                |operation, payload, output| {
                    dispatch_channel_request(
                        &gitd_state,
                        CertdChannelRole::Gitd,
                        operation,
                        payload,
                        output,
                    )
                },
            )
        });
        let acmed_worker = scope.spawn(move || {
            serve_channel(
                acmed,
                acmed_capability,
                CertdChannelRole::Acmed,
                ACMED_PEER,
                |operation, payload, output| {
                    dispatch_channel_request(
                        &state,
                        CertdChannelRole::Acmed,
                        operation,
                        payload,
                        output,
                    )
                },
            )
        });
        let gitd_result = gitd_worker
            .join()
            .map_err(|_| "Gitd channel worker panicked")?;
        let acmed_result = acmed_worker
            .join()
            .map_err(|_| "ACME channel worker panicked")?;
        gitd_result?;
        acmed_result
    })
}

fn serve_channel(
    listener: UnixCertdListener,
    capability: CertdChannelCapability,
    role: CertdChannelRole,
    expected_peer: CertdPeerIdentity,
    mut dispatch: impl FnMut(CertdChannelOperation, &[u8], &mut [u8]) -> Result<usize, ()>,
) -> Result<(), &'static str> {
    let _stop_on_exit = certd_hosted_lifecycle::StopOnWorkerExit;
    let mut replay = CertdReplayWindow::new();
    loop {
        let Some(mut session) =
            certd_hosted_lifecycle::next_session(&listener, &certd_hosted_lifecycle::STOPPING)?
        else {
            return Ok(());
        };
        let mut frame = [0u8; MAX_FRAME_BYTES];
        let Ok(length) = session.read_frame(&mut frame) else {
            continue;
        };
        let Ok(request) = decode_certd_channel_request(
            &frame[..length],
            session.observed_peer(),
            CertdChannelPolicy {
                role,
                peer: expected_peer,
            },
            &capability,
            &mut replay,
        ) else {
            continue;
        };
        let operation = request.operation;
        let request_id = request.request_id;
        let mut response_payload = [0u8; MAX_CERTD_CHANNEL_PAYLOAD_BYTES];
        let Ok(response_length) = dispatch(operation, request.payload, &mut response_payload)
        else {
            continue;
        };
        let response = CertdChannelRequest {
            role,
            operation,
            request_id,
            peer: CERTD_PEER,
            payload: &response_payload[..response_length],
        };
        let Ok(written) = encode_certd_channel_request(response, &capability, &mut frame) else {
            continue;
        };
        let _ = session.write_frame(&frame[..written]);
    }
}

fn dispatch_channel_request(
    state: &CertdHostedState,
    role: CertdChannelRole,
    operation: CertdChannelOperation,
    payload: &[u8],
    output: &mut [u8],
) -> Result<usize, ()> {
    match operation {
        CertdChannelOperation::Health => {
            if !payload.is_empty()
                || state.config.identity == [0; 16]
                || state.account_key.is_poisoned()
                || state.certificate_keys.is_poisoned()
                || output.len() < 5
                || (role == CertdChannelRole::Gitd && load_active_candidate(state).is_err())
            {
                return Err(());
            }
            output[..5].copy_from_slice(b"ready");
            Ok(5)
        }
        CertdChannelOperation::GetIdentitySnapshot => {
            write_identity_snapshot(state, payload, output)
        }
        CertdChannelOperation::SignTls13CertificateVerify => {
            sign_gitd_certificate_verify(state, payload, output)
        }
        CertdChannelOperation::WaitForIdentityGeneration => {
            write_generation_wait(state, payload, output)
        }
        CertdChannelOperation::GetAcmeAccountPublicIdentity => {
            let request = decode_certd_account_key_request(payload).map_err(|_| ())?;
            require_account_request(state.config, request)?;
            let account = state.account_key.lock().map_err(|_| ())?;
            CertdPublicKey::Rsa3072(*account.public_jwk())
                .write(output)
                .map_err(|_| ())
        }
        CertdChannelOperation::SignAcmeJws => {
            let request = decode_certd_jws_request(
                payload,
                state.config.directory_class == CertdDirectoryClass::LocalTest,
            )
            .map_err(|_| ())?;
            if request.account_generation != state.config.account_generation
                || matches!(
                    request.operation,
                    AcmeJwsOperation::NewAccount
                        | AcmeJwsOperation::KeyChange
                        | AcmeJwsOperation::LookupExistingAccount
                )
            {
                return Err(());
            }
            let mut account = state.account_key.lock().map_err(|_| ())?;
            let public = *account.public_jwk();
            let jws = write_constrained_acme_jws(
                ConstrainedAcmeJwsPolicy {
                    directory_url: state.config.directory_url,
                    directory_generation: state.config.directory_generation,
                    account_generation: request.account_generation,
                    account_identity: state.config.account_identity,
                },
                request,
                &public,
                &mut *account,
                output,
            )
            .map_err(|_| ())?;
            Ok(jws.len())
        }
        CertdChannelOperation::CreateTlsKeyGeneration => {
            let request = decode_certd_tls_key_request(payload).map_err(|_| ())?;
            require_tls_request(state.config, request)?;
            let mut certificates = state.certificate_keys.lock().map_err(|_| ())?;
            let certificate = certificates
                .iter_mut()
                .find(|key| key.key_generation() == state.config.key_generation)
                .ok_or(())?;
            let length = certificate.public().write(output).map_err(|_| ())?;
            let mut offset = length;
            append(output, &mut offset, &certificate.route().key_identity.0)?;
            Ok(offset)
        }
        CertdChannelOperation::CreateCertificateSigningRequest => {
            let request = decode_certd_tls_key_request(payload).map_err(|_| ())?;
            require_tls_request(state.config, request)?;
            let count = usize::from(state.config.identifier_count);
            let first = state.config.identifiers[0].ok_or(())?;
            let mut identifiers = [first; MAX_CSR_IDENTIFIERS];
            for (target, source) in identifiers
                .iter_mut()
                .zip(state.config.identifiers.iter().take(count))
            {
                *target = source.ok_or(())?;
            }
            let mut certificates = state.certificate_keys.lock().map_err(|_| ())?;
            let certificate = certificates
                .iter_mut()
                .find(|key| key.key_generation() == state.config.key_generation)
                .ok_or(())?;
            let csr = certificate
                .write_csr(
                    &identifiers[..count],
                    state.config.wildcard_enabled,
                    output.get_mut(..MAX_CSR_BYTES).ok_or(())?,
                )
                .map_err(|_| ())?;
            Ok(csr.len())
        }
        CertdChannelOperation::StageCertificateCandidate => {
            let request = decode_certd_candidate_request(payload).map_err(|_| ())?;
            request.chain.require_rsa_tls_chain().map_err(|_| ())?;
            if request.identity != state.config.identity
                || request.directory_generation != state.config.directory_generation
                || request.account_generation != state.config.account_generation
                || request.key_generation != state.config.key_generation
                || request.policy_generation != state.config.policy_generation
                || request.profile != state.config.certificate_profile
            {
                return Err(());
            }
            let now_unix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| ())?
                .as_secs();
            let count = usize::from(state.config.identifier_count);
            let mut identifiers = [None; mrml_certificate::MAX_IDENTITY_NAMES];
            for (target, source) in identifiers
                .iter_mut()
                .zip(state.config.identifiers.iter().take(count))
            {
                *target = Some(AcmeIdentifier::Dns(source.ok_or(())?));
            }
            let mut certificates = state.certificate_keys.lock().map_err(|_| ())?;
            let certificate = certificates
                .iter_mut()
                .find(|key| key.key_generation() == state.config.key_generation)
                .ok_or(())?;
            let expected_key = certificate.public();
            let mut approved_roots = [&[][..]; MAX_CERTIFICATES];
            for (index, root) in approved_roots
                .iter_mut()
                .enumerate()
                .take(state.trust_roots.count())
            {
                *root = state.trust_roots.certificate(index).ok_or(())?;
            }
            let ca_class = if state.config.directory_class
                == mrml_certificate::CertdDirectoryClass::PublicProduction
            {
                CaClass::Production
            } else {
                CaClass::Staging
            };
            let mut verifier = HostedCertificateChainVerifier {
                ca_class,
                trust_store_digest: state.config.trust_store_sha256,
                approved_roots: &approved_roots[..state.trust_roots.count()],
            };
            let verified = verifier
                .verify(
                    &request.chain,
                    &CertificateValidationPolicy {
                        policy_generation: state.config.policy_generation,
                        ca_class,
                        profile: state.config.certificate_profile,
                        order_url_digest: request.order_url_digest,
                        expected_key: expected_key.into(),
                        identifiers,
                        identifier_count: state.config.identifier_count,
                        allow_ip_identifiers: false,
                        now_unix,
                        maximum_validity_seconds: state.config.maximum_validity_seconds,
                        minimum_remaining_lifetime_seconds: state
                            .config
                            .minimum_remaining_lifetime_seconds,
                        maximum_chain_length: state.config.maximum_chain_length,
                        trust_store_digest: state.config.trust_store_sha256,
                    },
                )
                .map_err(|_| ())?;
            let leaf =
                Certificate::parse(request.chain.certificate(0).ok_or(())?).map_err(|_| ())?;
            let mut proof_digest = Sha256::new();
            proof_digest.update(b"MRML Certd candidate TLS proof v1\0");
            proof_digest.update(&Sha256::digest(payload));
            certificate.sign_for_leaf(
                &leaf,
                proof_digest.finalize(),
                &mut [0; RSA3072_SIGNATURE_BYTES],
            )?;
            publish_after_certificate_validation(certificates, || {
                let mut candidate = state.candidate.lock().map_err(|_| ())?;
                if let Some(existing) = candidate.as_ref() {
                    if existing.chain.chain_digest() != verified.chain_digest
                        || existing.identity_generation != request.identity_generation
                        || existing.order_url_digest != request.order_url_digest
                        || existing.leaf_spki_digest != verified.leaf_spki_digest
                        || existing.not_before != verified.not_before
                        || existing.not_after != verified.not_after
                    {
                        return Err(());
                    }
                } else {
                    persist_staged_candidate(
                        state,
                        payload,
                        verified.chain_digest,
                        verified.leaf_spki_digest,
                        verified.not_before,
                        verified.not_after,
                        request.order_url_digest,
                        request.identity_generation,
                        verified.ari_certificate_id,
                        now_unix,
                    )
                    .map_err(|_| ())?;
                    *candidate = Some(StagedCandidate {
                        chain: request.chain,
                        identity_generation: request.identity_generation,
                        order_url_digest: request.order_url_digest,
                        leaf_spki_digest: verified.leaf_spki_digest,
                        not_before: verified.not_before,
                        not_after: verified.not_after,
                    });
                }
                if output.len() < 32 {
                    return Err(());
                }
                output[..32].copy_from_slice(&verified.chain_digest);
                Ok(32)
            })
        }
        CertdChannelOperation::ActivateCertificateGeneration => {
            let request = CertdActivationRequest::decode(payload).map_err(|_| ())?;
            if request.identity != state.config.identity
                || request.directory_generation != state.config.directory_generation
                || request.account_generation != state.config.account_generation
                || request.key_generation != state.config.key_generation
                || request.policy_generation != state.config.policy_generation
            {
                return Err(());
            }
            activate_staged_candidate(state, request).map_err(|_| ())?;
            if output.len() < 32 {
                return Err(());
            }
            output[..32].copy_from_slice(&request.chain_digest);
            Ok(32)
        }
        CertdChannelOperation::GetCertificateLifecycleStatus => {
            if !payload.is_empty() {
                return Err(());
            }
            let (active, _, _) = load_active_candidate(state).map_err(|_| ())?;
            active.encode(output).map_err(|_| ())
        }
        CertdChannelOperation::GetActiveCertificateForRevocation => {
            if role != CertdChannelRole::Acmed || !payload.is_empty() {
                return Err(());
            }
            let (_, active, _) = load_active_candidate(state).map_err(|_| ())?;
            encode_certd_candidate_request(&active, output).map_err(|_| ())
        }
        _ => Err(()),
    }
}

fn publish_after_certificate_validation<T, K>(
    certificates: std::sync::MutexGuard<'_, Vec<K>>,
    publish: impl FnOnce() -> Result<T, ()>,
) -> Result<T, ()> {
    // Key membership is fixed at daemon initialization. Verification and its
    // signing proof are complete; publication must not retain the key mutex
    // while waiting for durable state used by the concurrent Gitd reader.
    drop(certificates);
    publish()
}

fn parse_identity_name(payload: &[u8]) -> Result<&str, ()> {
    if payload.len() < 10 || payload.get(..8) != Some(IDENTITY_REQUEST_MAGIC) {
        return Err(());
    }
    let name_length = usize::from(u16::from_be_bytes(
        payload[8..10].try_into().map_err(|_| ())?,
    ));
    if payload.len() != 10usize.checked_add(name_length).ok_or(())? {
        return Err(());
    }
    core::str::from_utf8(&payload[10..]).map_err(|_| ())
}

fn write_identity_snapshot(
    state: &CertdHostedState,
    payload: &[u8],
    output: &mut [u8],
) -> Result<usize, ()> {
    let server_name = parse_identity_name(payload)?;
    if !configured_server_name(state.config, server_name) {
        return Err(());
    }
    let (candidate, request, scheme) = load_active_candidate(state).map_err(|_| ())?;
    GitdIdentityPublication {
        chain: &request.chain,
        generation: candidate.identity_generation,
        leaf_spki_digest: candidate.leaf_spki_digest,
        leaf_validity: (candidate.not_before, candidate.not_after),
        scheme,
    }
    .write(server_name, output)
}

struct GitdIdentityPublication<'a> {
    chain: &'a PemCertificateChain,
    generation: u64,
    leaf_spki_digest: [u8; 32],
    leaf_validity: (u64, u64),
    scheme: u16,
}

impl GitdIdentityPublication<'_> {
    fn write(&self, server_name: &str, output: &mut [u8]) -> Result<usize, ()> {
        let name_length = u16::try_from(server_name.len()).map_err(|_| ())?;
        let mut offset = 0usize;
        append(output, &mut offset, IDENTITY_SNAPSHOT_MAGIC)?;
        append(output, &mut offset, &self.generation.to_be_bytes())?;
        append(output, &mut offset, &name_length.to_be_bytes())?;
        append(output, &mut offset, server_name.as_bytes())?;
        append(output, &mut offset, &[self.chain.count() as u8])?;
        for index in 0..self.chain.count() {
            let certificate = self.chain.certificate(index).ok_or(())?;
            let length = u32::try_from(certificate.len()).map_err(|_| ())?;
            append(output, &mut offset, &length.to_be_bytes())?;
            append(output, &mut offset, certificate)?;
        }
        append(output, &mut offset, &self.leaf_spki_digest)?;
        append(output, &mut offset, &self.leaf_validity.0.to_be_bytes())?;
        append(output, &mut offset, &self.leaf_validity.1.to_be_bytes())?;
        append(output, &mut offset, &[1])?;
        append(output, &mut offset, &self.scheme.to_be_bytes())?;
        let publication_digest = identity_snapshot_publication_digest(&output[..offset])?;
        append(output, &mut offset, &publication_digest)?;
        append(output, &mut offset, &[1])?;
        Ok(offset)
    }
}

// Gitd authenticates the complete published identity, independently of the
// durable candidate's certificate-chain digest. Hash the exact encoded fields
// in the protocol's canonical order before appending this digest and readiness.
fn identity_snapshot_publication_digest(encoded: &[u8]) -> Result<[u8; 32], ()> {
    if encoded.len() < 18 || encoded.get(..8) != Some(IDENTITY_SNAPSHOT_MAGIC) {
        return Err(());
    }
    let name_length = usize::from(u16::from_be_bytes(
        encoded[16..18].try_into().map_err(|_| ())?,
    ));
    let body_start = 18usize.checked_add(name_length).ok_or(())?;
    if name_length == 0 || body_start >= encoded.len() {
        return Err(());
    }
    let mut digest = Sha256::new();
    digest.update(b"MRML-GITD-TLS-IDENTITY-PUBLICATION-V1\0");
    digest.update(&encoded[16..body_start]);
    digest.update(&encoded[8..16]);
    digest.update(&encoded[body_start..]);
    Ok(digest.finalize())
}

struct GitdCertificateVerifyRequest {
    generation: u64,
    scheme: u16,
    transcript: [u8; 32],
    request_id: u64,
}

impl GitdCertificateVerifyRequest {
    fn parse(payload: &[u8]) -> Result<Self, ()> {
        if payload.len() != 58 || payload.get(..8) != Some(CERTIFICATE_VERIFY_REQUEST_MAGIC) {
            return Err(());
        }
        let generation = u64::from_be_bytes(payload[8..16].try_into().map_err(|_| ())?);
        let scheme = u16::from_be_bytes(payload[16..18].try_into().map_err(|_| ())?);
        let digest: [u8; 32] = payload[18..50].try_into().map_err(|_| ())?;
        let logical_request_id = u64::from_be_bytes(payload[50..58].try_into().map_err(|_| ())?);
        if logical_request_id == 0 {
            return Err(());
        }
        Ok(Self {
            generation,
            scheme,
            transcript: digest,
            request_id: logical_request_id,
        })
    }

    fn write_response(&self, signature: &[u8], output: &mut [u8]) -> Result<usize, ()> {
        let signature_length = u16::try_from(signature.len()).map_err(|_| ())?;
        let mut offset = 0usize;
        append(output, &mut offset, CERTIFICATE_VERIFY_RESPONSE_MAGIC)?;
        append(output, &mut offset, &self.generation.to_be_bytes())?;
        append(output, &mut offset, &self.scheme.to_be_bytes())?;
        append(output, &mut offset, &self.request_id.to_be_bytes())?;
        append(output, &mut offset, &signature_length.to_be_bytes())?;
        append(output, &mut offset, signature)?;
        Ok(offset)
    }
}

fn sign_gitd_certificate_verify(
    state: &CertdHostedState,
    payload: &[u8],
    output: &mut [u8],
) -> Result<usize, ()> {
    let approval = GitdCertificateVerifyRequest::parse(payload)?;
    let (candidate, request, active_scheme) = load_active_candidate(state).map_err(|_| ())?;
    if approval.generation != candidate.identity_generation || approval.scheme != active_scheme {
        return Err(());
    }
    let mut certificates = state.certificate_keys.lock().map_err(|_| ())?;
    let certificate = certificates
        .iter_mut()
        .find(|key| key.key_generation() == candidate.key_generation)
        .ok_or(())?;
    let leaf = Certificate::parse(request.chain.certificate(0).ok_or(())?).map_err(|_| ())?;
    let mut signature = [0; RSA3072_SIGNATURE_BYTES];
    let signature = certificate.sign_for_leaf(&leaf, approval.transcript, &mut signature)?;
    approval.write_response(signature, output)
}

fn parse_generation_wait_request(payload: &[u8]) -> Result<u64, ()> {
    if payload.len() != 20 || payload.get(..8) != Some(GENERATION_WAIT_REQUEST_MAGIC) {
        return Err(());
    }
    let current_generation = u64::from_be_bytes(payload[8..16].try_into().map_err(|_| ())?);
    let timeout_milliseconds = u32::from_be_bytes(payload[16..20].try_into().map_err(|_| ())?);
    if current_generation == 0
        || timeout_milliseconds == 0
        || timeout_milliseconds > MAX_GENERATION_WAIT_MILLISECONDS
    {
        return Err(());
    }
    Ok(current_generation)
}

fn write_generation_wait(
    state: &CertdHostedState,
    payload: &[u8],
    output: &mut [u8],
) -> Result<usize, ()> {
    let current_generation = parse_generation_wait_request(payload)?;
    let (active, _, _) = load_active_candidate(state).map_err(|_| ())?;
    write_generation_status(current_generation, active.identity_generation, output)
}

fn write_generation_status(
    current_generation: u64,
    active_generation: u64,
    output: &mut [u8],
) -> Result<usize, ()> {
    if active_generation < current_generation {
        return Err(());
    }
    let changed = u8::from(active_generation > current_generation);
    let mut offset = 0usize;
    append(output, &mut offset, GENERATION_WAIT_RESPONSE_MAGIC)?;
    append(output, &mut offset, &active_generation.to_be_bytes())?;
    append(output, &mut offset, &[changed])?;
    Ok(offset)
}

fn load_active_candidate(
    state: &CertdHostedState,
) -> Result<
    (
        CertdCandidateState,
        mrml_certificate::CertdCandidateRequest,
        u16,
    ),
    &'static str,
> {
    let object = DurableObjectId(state.config.identity);
    let durable_state = state
        .durable_state
        .lock()
        .map_err(|_| "candidate state poisoned")?;
    let mut authenticator = state
        .durable_authenticator
        .lock()
        .map_err(|_| "candidate authenticator poisoned")?;
    let mut encoded = [0u8; mrml_certificate::MAX_DURABLE_RECORD_BYTES];
    let length = durable_state
        .load_authoritative(DurableNamespace::PublicState, object, &mut encoded)
        .map_err(|_| "cannot load active state")?
        .ok_or("active state is absent")?;
    let record = DurableRecord::decode(&encoded[..length], &mut *authenticator)
        .map_err(|_| "cannot authenticate active state")?;
    let staged =
        CertdCandidateState::decode(record.payload()).map_err(|_| "cannot decode active state")?;
    if record.kind != DurableRecordKind::Certificate
        || record.object != object
        || record.namespace != DurableNamespace::PublicState
        || staged.identity != state.config.identity
    {
        return Err("certificate is not active");
    }
    let candidate = if staged.stage == CertdCandidateStage::Active {
        staged
    } else {
        // Keep serving exactly the authenticated predecessor until activation
        // commits. A replaced active file cannot authorize an early cutover.
        let generation = record.previous_generation;
        let length = durable_state
            .load_committed_generation(
                DurableNamespace::PublicState,
                object,
                generation,
                &mut encoded,
            )
            .map_err(|_| "cannot load previous active certificate state")?;
        let previous = DurableRecord::decode(&encoded[..length], &mut *authenticator)
            .map_err(|_| "cannot authenticate previous active certificate state")?;
        let active = CertdCandidateState::decode(previous.payload())
            .map_err(|_| "cannot decode previous active certificate state")?;
        if previous.namespace != DurableNamespace::PublicState
            || previous.kind != DurableRecordKind::Certificate
            || previous.object != object
            || previous.generation != generation
            || active.stage != CertdCandidateStage::Active
            || active.identity != staged.identity
            || active.identity_generation != staged.previous_identity_generation
            || active.identity_generation.checked_add(1) != Some(staged.identity_generation)
        {
            return Err("staged certificate does not bind the previous active state");
        }
        active
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "system time is before the Unix epoch")?
        .as_secs();
    if now < candidate.not_before || now >= candidate.not_after {
        return Err("active certificate is outside its validity interval");
    }
    let bytes = state.publication.read(ACTIVE_FILE)?;
    if Sha256::digest(&bytes) != candidate.request_digest {
        return Err("active publication substitution detected");
    }
    let request =
        decode_certd_candidate_request(&bytes).map_err(|_| "cannot decode active publication")?;
    if request.identity != candidate.identity
        || request.chain.chain_digest() != candidate.chain_digest
        || request.key_generation != candidate.key_generation
        || request.identity_generation != candidate.identity_generation
        || request.policy_generation != candidate.policy_generation
    {
        return Err("active publication binding mismatch");
    }
    // The owned snapshot and publication bytes are fully authenticated above.
    // Do not carry durable locks into key use on the independently served role.
    drop(authenticator);
    drop(durable_state);
    request.chain.require_rsa_tls_chain()
        .map_err(|_| "active publication requires an RSA-3072 leaf and RSA SHA-256 chain; complete migration with the verified predecessor")?;
    let keys = state
        .certificate_keys
        .lock()
        .map_err(|_| "certificate key store poisoned")?;
    let key = keys
        .iter()
        .find(|key| key.key_generation() == candidate.key_generation)
        .ok_or("active certificate key generation is unavailable")?;
    let leaf = Certificate::parse(
        request
            .chain
            .certificate(0)
            .ok_or("active leaf is absent")?,
    )
    .map_err(|_| "invalid active leaf")?;
    if leaf.spki_sha256() != candidate.leaf_spki_digest
        || leaf.not_before() != candidate.not_before
        || leaf.not_after() != candidate.not_after
        || key.require_leaf(&leaf).is_err()
    {
        return Err("active leaf disagrees with persisted signing key");
    }
    Ok((candidate, request, RSA_PSS_RSAE_SHA256))
}

fn configured_server_name(config: CertdConfig, server_name: &str) -> bool {
    config.identifiers.iter().flatten().any(|identifier| {
        let configured = identifier.as_str();
        configured == server_name
            || configured.strip_prefix("*.").is_some_and(|suffix| {
                server_name.strip_suffix(suffix).is_some_and(|prefix| {
                    !prefix.is_empty()
                        && prefix.ends_with('.')
                        && !prefix[..prefix.len() - 1].contains('.')
                })
            })
    })
}

fn append(output: &mut [u8], offset: &mut usize, bytes: &[u8]) -> Result<(), ()> {
    let end = offset.checked_add(bytes.len()).ok_or(())?;
    output
        .get_mut(*offset..end)
        .ok_or(())?
        .copy_from_slice(bytes);
    *offset = end;
    Ok(())
}

fn require_account_request(config: CertdConfig, request: CertdAccountKeyRequest) -> Result<(), ()> {
    if request.account_identity != config.account_identity
        || request.directory_generation != config.directory_generation
        || request.account_generation != config.account_generation
    {
        Err(())
    } else {
        Ok(())
    }
}

fn require_tls_request(config: CertdConfig, request: CertdTlsKeyRequest) -> Result<(), ()> {
    if request.identity != config.identity
        || request.key_generation != config.key_generation
        || request.policy_generation != config.policy_generation
        || request.identifier_set_digest != config.identifier_set_digest
    {
        Err(())
    } else {
        Ok(())
    }
}

fn persist_staged_candidate(
    state: &CertdHostedState,
    request: &[u8],
    chain_digest: [u8; 32],
    leaf_spki_digest: [u8; 32],
    not_before: u64,
    not_after: u64,
    order_url_digest: [u8; 32],
    identity_generation: u64,
    ari_certificate_id: mrml_acme::AriCertificateId,
    created_at_unix: u64,
) -> Result<(), &'static str> {
    let object = DurableObjectId(state.config.identity);
    let mut durable_state = state
        .durable_state
        .lock()
        .map_err(|_| "candidate state poisoned")?;
    let mut authenticator = state
        .durable_authenticator
        .lock()
        .map_err(|_| "candidate authenticator poisoned")?;
    let mut existing_bytes = [0u8; mrml_certificate::MAX_DURABLE_RECORD_BYTES];
    let existing = durable_state
        .load_authoritative(DurableNamespace::PublicState, object, &mut existing_bytes)
        .map_err(|_| "cannot load candidate state")?;
    let (previous_record_generation, previous_identity_generation) = if let Some(length) = existing
    {
        let existing = DurableRecord::decode(&existing_bytes[..length], &mut *authenticator)
            .map_err(|_| "cannot authenticate candidate state")?;
        if existing.kind != DurableRecordKind::Certificate || existing.object != object {
            return Err("candidate durable record type mismatch");
        }
        let decoded = CertdCandidateState::decode(existing.payload())
            .map_err(|_| "cannot decode candidate state")?;
        let request_digest = Sha256::digest(request);
        if decoded.request_digest == request_digest {
            if decoded.identity_generation != identity_generation
                || decoded.chain_digest != chain_digest
                || decoded.order_url_digest != order_url_digest
            {
                return Err("candidate request digest binding mismatch");
            }
            let file = state.publication.read(CANDIDATE_FILE)?;
            if Sha256::digest(&file) != request_digest || file != request {
                return Err("candidate publication substitution detected");
            }
            return Ok(());
        }
        if decoded.stage != CertdCandidateStage::Active
            || identity_generation
                != decoded
                    .identity_generation
                    .checked_add(1)
                    .ok_or("identity generation exhausted")?
        {
            return Err("different durable candidate already exists");
        }
        (existing.generation, decoded.identity_generation)
    } else {
        if identity_generation != state.config.key_generation {
            return Err("initial identity generation mismatch");
        }
        (0, 0)
    };
    let candidate_state = CertdCandidateState {
        stage: CertdCandidateStage::Staged,
        identity: state.config.identity,
        directory_generation: state.config.directory_generation,
        account_generation: state.config.account_generation,
        key_generation: state.config.key_generation,
        identity_generation,
        policy_generation: state.config.policy_generation,
        order_url_digest,
        chain_digest,
        leaf_spki_digest,
        not_before,
        not_after,
        request_digest: Sha256::digest(request),
        ari_certificate_id,
        created_at_unix,
        previous_identity_generation,
    };
    write_candidate_file(&state.publication, request)?;
    let mut payload = [0u8; mrml_certificate::MAX_DURABLE_PAYLOAD];
    let length = candidate_state
        .encode(&mut payload)
        .map_err(|_| "cannot encode candidate state")?;
    let durable = DurableRecord::prepare(
        DurableNamespace::PublicState,
        DurableRecordKind::Certificate,
        object,
        previous_record_generation,
        &payload[..length],
        &mut *authenticator,
    )
    .map_err(|_| "cannot authenticate candidate state")?;
    let prepared = durable_state
        .prepare(&durable)
        .map_err(|_| "cannot prepare candidate state")?;
    durable_state
        .commit(prepared)
        .map_err(|_| "candidate state commit uncertain")?;
    Ok(())
}

fn write_candidate_file(files: &PublicationFiles, request: &[u8]) -> Result<(), &'static str> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(LINUX_O_NOFOLLOW)
        .open(files.root.join(CANDIDATE_TEMP_FILE))
        .map_err(|_| "cannot create candidate publication")?;
    let metadata = file
        .metadata()
        .map_err(|_| "cannot inspect candidate publication")?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != files.owner_uid
        || metadata.mode() & 0o777 != 0o600
    {
        return Err("unsafe candidate publication file");
    }
    file.write_all(request)
        .map_err(|_| "cannot write candidate publication")?;
    file.sync_all()
        .map_err(|_| "cannot sync candidate publication")?;
    std::fs::rename(
        files.root.join(CANDIDATE_TEMP_FILE),
        files.root.join(CANDIDATE_FILE),
    )
    .map_err(|_| "cannot publish candidate file")?;
    std::fs::File::open(&files.root)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| "cannot sync candidate publication directory")
}

fn activate_staged_candidate(
    state: &CertdHostedState,
    request: CertdActivationRequest,
) -> Result<(), &'static str> {
    let object = DurableObjectId(state.config.identity);
    let mut durable_state = state
        .durable_state
        .lock()
        .map_err(|_| "candidate state poisoned")?;
    let mut authenticator = state
        .durable_authenticator
        .lock()
        .map_err(|_| "candidate authenticator poisoned")?;
    let mut encoded = [0u8; mrml_certificate::MAX_DURABLE_RECORD_BYTES];
    let length = durable_state
        .load_authoritative(DurableNamespace::PublicState, object, &mut encoded)
        .map_err(|_| "cannot load candidate state")?
        .ok_or("candidate state is absent")?;
    let existing = DurableRecord::decode(&encoded[..length], &mut *authenticator)
        .map_err(|_| "cannot authenticate candidate state")?;
    if existing.kind != DurableRecordKind::Certificate || existing.object != object {
        return Err("candidate durable record type mismatch");
    }
    let mut candidate = CertdCandidateState::decode(existing.payload())
        .map_err(|_| "cannot decode candidate state")?;
    if candidate.identity != request.identity
        || candidate.directory_generation != request.directory_generation
        || candidate.account_generation != request.account_generation
        || candidate.key_generation != request.key_generation
        || candidate.identity_generation != request.identity_generation
        || candidate.policy_generation != request.policy_generation
        || candidate.chain_digest != request.chain_digest
        || candidate.request_digest != request.request_digest
    {
        return Err("activation request does not bind staged candidate");
    }
    let publication = state.publication.read(CANDIDATE_FILE)?;
    if Sha256::digest(&publication) != candidate.request_digest {
        return Err("candidate publication substitution detected");
    }
    let binding =
        decode_certd_candidate_request(&publication).map_err(|_| "invalid staged publication")?;
    binding
        .chain
        .require_rsa_tls_chain()
        .map_err(|_| "staged publication requires an RSA-3072 leaf and RSA SHA-256 chain")?;
    if candidate.stage == CertdCandidateStage::Active {
        let active = state.publication.read(ACTIVE_FILE)?;
        return if active == publication {
            Ok(())
        } else {
            Err("active publication substitution detected")
        };
    }
    let leaf = Certificate::parse(binding.chain.certificate(0).ok_or("staged leaf absent")?)
        .map_err(|_| "invalid staged leaf")?;
    {
        let keys = state
            .certificate_keys
            .lock()
            .map_err(|_| "certificate key store poisoned")?;
        let key = keys
            .iter()
            .find(|key| key.key_generation() == candidate.key_generation)
            .ok_or("staged certificate key generation is unavailable")?;
        if leaf.spki_sha256() != candidate.leaf_spki_digest || key.require_leaf(&leaf).is_err() {
            return Err("staged leaf disagrees with persisted signing key");
        }
    }
    write_active_publication(
        &state.publication,
        &publication,
        candidate.identity_generation,
    )?;
    candidate.stage = CertdCandidateStage::Active;
    let mut payload = [0u8; mrml_certificate::MAX_DURABLE_PAYLOAD];
    let payload_length = candidate
        .encode(&mut payload)
        .map_err(|_| "cannot encode active candidate state")?;
    let active = DurableRecord::prepare(
        DurableNamespace::PublicState,
        DurableRecordKind::Certificate,
        object,
        existing.generation,
        &payload[..payload_length],
        &mut *authenticator,
    )
    .map_err(|_| "cannot authenticate active candidate state")?;
    let prepared = durable_state
        .prepare(&active)
        .map_err(|_| "cannot prepare active candidate state")?;
    durable_state
        .commit(prepared)
        .map_err(|_| "active candidate state commit uncertain")?;
    // Stage and activate execute serially on the single ACME-role worker.
    // This candidate-memory cleanup must not become a parallel RPC without
    // revisiting the candidate/durable ordering and transition serialization.
    *state
        .candidate
        .lock()
        .map_err(|_| "candidate memory state poisoned")? = None;
    Ok(())
}

impl PublicationFiles {
    fn read(&self, filename: &str) -> Result<Vec<u8>, &'static str> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(LINUX_O_NOFOLLOW)
            .open(self.root.join(filename))
            .map_err(|_| "cannot open certificate publication")?;
        let metadata = file
            .metadata()
            .map_err(|_| "cannot inspect certificate publication")?;
        if !metadata.is_file()
            || metadata.nlink() != 1
            || metadata.uid() != self.owner_uid
            || metadata.mode() & 0o777 != 0o600
            || metadata.len() > MAX_CERTD_CHANNEL_PAYLOAD_BYTES as u64
        {
            return Err("unsafe certificate publication file");
        }
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut std::io::BufReader::new(file), &mut bytes)
            .map_err(|_| "cannot read certificate publication")?;
        Ok(bytes)
    }
}

fn write_active_publication(
    files: &PublicationFiles,
    publication: &[u8],
    generation: u64,
) -> Result<(), &'static str> {
    let generation_file = format!("identity-{generation:016x}.bin");
    write_publication_file(files, &generation_file, publication, true)?;
    write_publication_file(files, ACTIVE_TEMP_FILE, publication, false)?;
    std::fs::rename(
        files.root.join(ACTIVE_TEMP_FILE),
        files.root.join(ACTIVE_FILE),
    )
    .map_err(|_| "cannot activate certificate publication")?;
    std::fs::File::open(&files.root)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| "cannot sync active publication directory")
}

fn write_publication_file(
    files: &PublicationFiles,
    filename: &str,
    publication: &[u8],
    immutable: bool,
) -> Result<(), &'static str> {
    let mut options = std::fs::OpenOptions::new();
    options
        .write(true)
        .mode(0o600)
        .custom_flags(LINUX_O_NOFOLLOW);
    if immutable {
        options.create_new(true);
    } else {
        options.create(true).truncate(true);
    }
    match options.open(files.root.join(filename)) {
        Ok(mut file) => {
            file.write_all(publication)
                .map_err(|_| "cannot write certificate publication")?;
            file.sync_all()
                .map_err(|_| "cannot sync certificate publication")
        }
        Err(error) if immutable && error.kind() == std::io::ErrorKind::AlreadyExists => {
            if files.read(filename)? == publication {
                Ok(())
            } else {
                Err("immutable certificate generation substitution detected")
            }
        }
        Err(_) => Err("cannot create certificate publication"),
    }
}

fn load_trust_roots(config: CertdConfig) -> Result<PemCertificateChain, &'static str> {
    load_trust_roots_at(Path::new(TRUST_ROOTS_PATH), 0, config.trust_store_sha256)
}

// Public CA material uses the certificate-chain bound, not the smaller secret
// custody buffer. Retain the opened file and authenticate exactly the bytes read.
fn load_trust_roots_at(
    path: &Path,
    expected_uid: u32,
    expected_digest: [u8; 32],
) -> Result<PemCertificateChain, &'static str> {
    const UNSAFE_ROOTS: &str = "unsafe certd trust roots";
    if !path.is_absolute()
        || path.components().any(|part| {
            matches!(
                part,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
    {
        return Err(UNSAFE_ROOTS);
    }
    let before = std::fs::symlink_metadata(path).map_err(|_| UNSAFE_ROOTS)?;
    let parent = path.parent().and_then(Path::to_str).ok_or(UNSAFE_ROOTS)?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(UNSAFE_ROOTS)?;
    let directory =
        mrml_runtime::DirectoryCapability::open_root(parent).map_err(|_| UNSAFE_ROOTS)?;
    let mut file = directory.open_regular(name).map_err(|_| UNSAFE_ROOTS)?;
    let metadata = file.metadata().map_err(|_| UNSAFE_ROOTS)?;
    if !before.is_file()
        || metadata.device != before.dev()
        || metadata.inode != before.ino()
        || metadata.mode & 0o170000 != 0o100000
        || metadata.mode & 0o7777 != 0o444
        || metadata.uid != expected_uid
        || metadata.links != 1
    {
        return Err(UNSAFE_ROOTS);
    }
    let length = file.len().map_err(|_| UNSAFE_ROOTS)?;
    if length == 0 || length > MAX_CERTIFICATE_CHAIN_BYTES as u64 {
        return Err(UNSAFE_ROOTS);
    }
    let mut roots = mrml_runtime::Vector::new();
    roots
        .try_resize(length as usize, 0u8)
        .map_err(|_| UNSAFE_ROOTS)?;
    file.read_exact(&mut roots).map_err(|_| UNSAFE_ROOTS)?;
    let mut trailing = [0u8; 1];
    if file.read(&mut trailing).map_err(|_| UNSAFE_ROOTS)? != 0
        || file.metadata().map_err(|_| UNSAFE_ROOTS)? != metadata
    {
        return Err(UNSAFE_ROOTS);
    }
    if Sha256::digest(&roots) != expected_digest {
        return Err("certd trust root digest mismatch");
    }
    PemCertificateChain::parse(&roots).map_err(|_| "invalid certd trust roots")
}

fn directory_binding(config: CertdConfig) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"mrml-certd-account-directory-binding-v1\0");
    digest.update(&config.directory_generation.to_be_bytes());
    digest.update(config.directory_url.as_str().as_bytes());
    digest.finalize()
}

fn route_capability(config: CertdConfig, key_generation: u64) -> [u8; 16] {
    let mut digest = Sha256::new();
    digest.update(b"mrml-certd-tls-route-capability-v1\0");
    digest.update(&config.identity);
    digest.update(&key_generation.to_be_bytes());
    digest.update(&config.policy_generation.to_be_bytes());
    digest.update(&config.identifier_set_digest);
    let digest = digest.finalize();
    digest[..16].try_into().unwrap_or([0; 16])
}

fn load_config() -> Result<CertdConfig, &'static str> {
    let config = HostedSecret::open(Path::new(CONFIG_PATH), 0, 0o444, MAX_CERTD_CONFIG_BYTES)
        .map_err(|_| "unsafe certd config")?;
    let source = core::str::from_utf8(config.expose()).map_err(|_| "certd config is not UTF-8")?;
    parse_certd_config(source).map_err(|error| match error {
        mrml_certificate::CertdConfigError::LegacyKeyRequiresMigration => {
            "legacy P-256 Certd configuration: finish RSA-3072 migration with the verified predecessor before starting this service"
        }
        _ => "invalid certd config",
    })
}

fn load_certd_authenticator() -> Result<HmacSha256DurableAuthenticator, &'static str> {
    let secret = HostedSecret::open(
        Path::new(UNLOCK_SECRET),
        CERTD_UID,
        PRODUCTION_SECRET_MODE,
        32,
    )
    .map_err(|_| "invalid certd unlock secret")?;
    let mut unlock_key: [u8; 32] = secret
        .expose()
        .try_into()
        .map_err(|_| "invalid certd unlock secret")?;
    let mut authentication_key =
        hmac_sha256(&unlock_key, &[b"mrml-certd-durable-authentication-key-v1"]);
    let authenticator = HmacSha256DurableAuthenticator::new(authentication_key);
    erase_secret_bytes(&mut authentication_key);
    erase_secret_bytes(&mut unlock_key);
    Ok(authenticator)
}

fn load_channel_capability(path: &'static str) -> Result<CertdChannelCapability, &'static str> {
    let secret = HostedSecret::open(Path::new(path), CERTD_UID, PRODUCTION_SECRET_MODE, 32)
        .map_err(|_| "invalid channel capability")?;
    let key: [u8; 32] = secret
        .expose()
        .try_into()
        .map_err(|_| "invalid channel capability")?;
    CertdChannelCapability::new(key).map_err(|_| "invalid channel capability")
}

#[cfg(test)]
mod certd_trust_roots_tests;

#[cfg(test)]
mod certd_publication_tests;

#[cfg(test)]
mod certd_lock_order_tests;

#[cfg(test)]
mod certd_rsa_hosted_tests;
