mod mirror_config_statement;
mod mirror_head_inventory {
    pub(super) use mrml_gitd::{DeclaredHead, inspect_declared_head};
}
mod mirror_ingest;
pub mod mirror_intake_preview;
mod mirror_observation;
use std::ffi::OsStr;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use mrml_certificate::{CertdChannelCapability, CertdPeerIdentity};
use mrml_crypto::erase_secret_bytes;
use mrml_git::RemoteProtectedReceiveAuthority;
use mrml_git_authority::{AuthorityCapability, AuthorityPeer};
use mrml_gitd::{
    GitAuthorityChannelClient, GitdBoundListeners, GitdCertdChannelClient, GitdCertdSigningRoute,
    GitdCompositionError, GitdHttp2WorkerPool, GitdHttp3Reactor, GitdHttp3WorkerPool,
    GitdTlsConfigStore, RetainedAuthenticationStore, TcpAdmissionController, TcpAdmissionLimits,
    admit_catalog_repository, build_certd_tls_server_config_with_route, compose_gitd_service,
    gitd_alpn_protocols, initialize_catalog_repository, initialize_empty_token_store,
    inspect_admitted_repository_recovery, issue_access_token, load_deployment_catalog,
    load_gitd_authentication, load_gitd_config, load_quic_retry_key, prove_identity_signing_route,
    recover_admitted_protected_repository, recover_admitted_repository, refresh_certd_tls_config,
    revoke_access_token, validate_identity_snapshot, validate_storage_layout,
};
use mrml_gitd_edge::{AccessScopes, GitdHealthDependency, RepositoryIdentity};
use mrml_openpgp::{MAX_OPENPGP_PUBLIC_KEY_BYTES, parse_public_key_v6_ascii};
use mrml_runtime::{DirectoryCapability, TcpListener};

const REQUEST_ID_LEASE_SIZE: u64 = 1 << 32;

fn main() {
    let mut probe_args = std::env::args_os().skip(1);
    let command = probe_args.next();
    if command.as_deref() == Some(OsStr::new("validate-config"))
        && probe_args.next().as_deref() == Some(OsStr::new("--offline-v1"))
    {
        let config = probe_args.next();
        let status = match (config.as_deref(), probe_args.next().as_deref()) {
            (Some(path), Some(option))
                if option == "--compare-statement-v1" && probe_args.next().is_none() =>
            {
                mirror_config_statement::compare(Path::new(path))
            }
            (path, extra) => offline_config_exit_code(path, extra.is_some()),
        };
        if status != 0 {
            std::process::exit(status);
        }
        return;
    }
    if command.as_deref() == Some(OsStr::new("mirror-intake-preview")) {
        let (record, status) = mirror_intake_preview::render(probe_args);
        println!("{record}");
        if status != 0 {
            std::process::exit(i32::from(status));
        }
        return;
    }
    if command.as_deref() == Some(OsStr::new("mirror-head-inventory-v1")) {
        let options: Vec<_> = probe_args.collect();
        match mirror_head_inventory(&options) {
            Ok((report, Some(ref_rows))) => println!("{report} ref_rows={ref_rows}"),
            Ok((report, None)) => println!("{report}"),
            Err((result, status)) => {
                println!("mirror-head-inventory-v1 result={result} input=unverified object=unchecked");
                std::process::exit(status);
            }
        }
        return;
    }
    if command.as_deref() == Some(OsStr::new("mirror-ref-counts-v1")) {
        let options: Vec<_> = probe_args.collect();
        if let [option] = options.as_slice()
            && option == "--help"
        {
            println!(
                "usage: mrml-gitd mirror-ref-counts-v1 REPOSITORY FORMAT PREVIOUS CANDIDATE \
                 PREVIOUS_REFS PREVIOUS_HEAD CANDIDATE_REFS CANDIDATE_HEAD\n\
                 Compare two unverified local inventories for one repository (sha1 or sha256).\n\
                 Each inventory must contain its symbolic HEAD branch. Empty inventories are invalid.\n\
                 Identical ref rows can still yield head_changed=true.\n\
                 This report grants no publication or storage authority. For an authenticated \
                 selection observation, use mirror-check CONFIG --compare-v1 PREVIOUS CANDIDATE."
            );
            return;
        }
        match mirror_ref_counts(&options) {
            Ok(report) => println!("mirror-ref-counts-v1 {report} input=unverified"),
            Err(RefCountsError::Usage) => {
                println!("mirror-ref-counts-v1 result=usage input=unverified");
                std::process::exit(64);
            }
            Err(RefCountsError::Invalid(side)) => {
                println!("mirror-ref-counts-v1 result=invalid-{side} input=unverified");
                std::process::exit(2);
            }
            Err(RefCountsError::EmptyWithSymbolicHead(side)) => {
                eprintln!(
                    "mirror-ref-counts-v1: the supplied {side} inventory has no ref rows and has a symbolic HEAD. \
                     Use mirror-head-inventory-v1 to inspect the supplied files."
                );
                std::process::exit(2);
            }
        }
        return;
    }
    if command.as_deref() == Some(OsStr::new("mirror-check"))
        && let Some(config) = probe_args.next()
    {
        let config = Path::new(&config);
        let status = match probe_args.next().as_deref().and_then(OsStr::to_str) {
            Some("--probe-v1") => {
                let options: Vec<_> = probe_args.collect();
                Some(mirror_probe_exit_code(config, &options))
            }
            Some("--metadata-v1") => Some(mirror_metadata_exit_code(config, probe_args.next().is_some())),
            Some("--compare-v1") => {
                let options: Vec<_> = probe_args.take(4).collect();
                Some(mirror_compare_exit_code(config, &options))
            }
            _ => None,
        };
        if let Some(status) = status {
            if status != 0 {
                std::process::exit(status);
            }
            return;
        }
    }
    if run().is_err() {
        eprintln!("mrml-gitd: health check failed closed");
        std::process::exit(1);
    }
}

fn run() -> Result<(), ()> {
    run_arguments(std::env::args().collect())
}

fn offline_config_exit_code(config: Option<&OsStr>, extra: bool) -> i32 {
    const SCOPE: &str =
        "network=disabled origin=unchecked ref_scope=unchecked backing=unverified admission=not-assessed";
    if config == Some(OsStr::new("--help")) && !extra {
        println!(
            "usage: mrml-gitd validate-config --offline-v1 CONFIG\n\
             Check only the configuration file and report its declared mirror repository and format."
        );
        return 0;
    }
    let Some(path) = config.filter(|_| !extra) else {
        println!("mirror-config-v1 result=usage {SCOPE}");
        return 64;
    };
    let Ok(config) = load_gitd_config(Path::new(path)) else {
        println!("mirror-config-v1 result=configuration-unavailable {SCOPE}");
        return 1;
    };
    let Some((repository, _, format)) = config.mirror else {
        println!("mirror-config-v1 result=no-mirror-declared {SCOPE}");
        return 2;
    };
    println!(
        "mirror-config-v1 result=declaration-valid repository={} format={} {SCOPE}",
        repository.as_str(),
        format.name()
    );
    0
}

struct MirrorSelection {
    generation: u64,
    head: mrml_git::FullRefName,
    tip: mrml_runtime::Text,
}

impl MirrorSelection {
    fn matches(&self, generation: &OsStr, head: &OsStr, tip: &OsStr) -> bool {
        generation == OsStr::new(&self.generation.to_string())
            && head == OsStr::new(self.head.as_str())
            && tip == OsStr::new(self.tip.as_str())
    }
}

#[derive(Debug, PartialEq, Eq)]
enum MirrorCheckFailure {
    RepositoryCheckpointChanged,
    VerificationUnavailable,
}

fn check_mirror_for_cli(
    config_path: &Path,
    report_error: impl FnOnce(&dyn std::fmt::Display),
) -> Result<MirrorSelection, MirrorCheckFailure> {
    let config = load_gitd_config(config_path).map_err(|_| MirrorCheckFailure::VerificationUnavailable)?;
    let catalog = load_deployment_catalog(&config).map_err(|_| MirrorCheckFailure::VerificationUnavailable)?;
    mirror_selection_from_check(mrml_gitd::check_configured_mirror(&config, &catalog), report_error)
}

fn mirror_selection_from_check(
    checked: Result<
        (u64, mrml_git::FullRefName, mrml_git_core::ObjectId),
        Box<dyn std::error::Error>,
    >,
    report_error: impl FnOnce(&dyn std::fmt::Display),
) -> Result<MirrorSelection, MirrorCheckFailure> {
    let (generation, head, tip) = checked.map_err(|error| {
        report_error(&error);
        match error.downcast_ref::<mrml_git::RepositoryError>() {
            Some(mrml_git::RepositoryError::CheckpointChanged) => {
                MirrorCheckFailure::RepositoryCheckpointChanged
            }
            _ => MirrorCheckFailure::VerificationUnavailable,
        }
    })?;
    Ok(MirrorSelection { generation, head, tip: tip.to_hex() })
}

fn mirror_probe_exit_code(config: &Path, options: &[std::ffi::OsString]) -> i32 {
    let expected = match options {
        [] => None,
        [option, generation, head, tip] if option == "--expect" => {
            Some((generation.as_os_str(), head.as_os_str(), tip.as_os_str()))
        }
        _ => {
            println!("mirror-check-v1 result=usage");
            return 64;
        }
    };
    let selected = check_mirror_for_cli(config, |_| {}).ok();
    let (record, status) = mirror_probe_report(selected.as_ref(), expected);
    println!("{record}");
    status
}

fn mirror_probe_report(
    selected: Option<&MirrorSelection>,
    expected: Option<(&OsStr, &OsStr, &OsStr)>,
) -> (String, i32) {
    let Some(selected) = selected else {
        return ("mirror-check-v1 result=unavailable".to_owned(), 1);
    };
    if let Some((generation, head, tip)) = expected
        && !selected.matches(generation, head, tip)
    {
        return ("mirror-check-v1 result=expectation-mismatch".to_owned(), 2);
    }
    (
        format!(
            "mirror-check-v1 result=ready generation={} head={} tip={}",
            selected.generation, selected.head.as_str(), selected.tip,
        ),
        0,
    )
}

fn mirror_metadata_exit_code(config: &Path, extra_argument: bool) -> i32 {
    if extra_argument {
        println!("mirror-metadata-v1 result=usage");
        return 64;
    }
    let result = (|| {
        let config = load_gitd_config(config).ok()?;
        let catalog = load_deployment_catalog(&config).ok()?;
        mrml_gitd::check_configured_mirror_metadata(&config, &catalog).ok()
    })();
    let Some(metadata) = result else {
        println!("mirror-metadata-v1 result=unavailable");
        return 1;
    };
    println!("{metadata}");
    0
}

fn mirror_compare_exit_code(config: &Path, options: &[std::ffi::OsString]) -> i32 {
    let Some((expected, show_expected)) = mirror_observation::parse_compare_options(options) else {
        println!("mirror-compare-v1 result=usage");
        return 64;
    };
    let observed = check_mirror_for_cli(config, |_| {}).ok().map(|selected| selected.generation);
    let (report, status) = if show_expected {
        expected.report_with_expected(observed)
    } else {
        expected.report(observed)
    };
    println!("{report}");
    status
}

fn mirror_head_inventory(
    options: &[std::ffi::OsString],
) -> Result<(mrml_gitd::DeclaredHead, Option<usize>), (&'static str, i32)> {
    use mrml_git_core::ObjectFormat;

    const USAGE: (&str, i32) = ("usage", 64);
    const INVALID: (&str, i32) = ("invalid-input", 2);
    let (options, show_ref_count) = match options {
        [flag, rest @ ..] if flag == "--show-ref-count" => (rest, true),
        _ => (options, false),
    };
    let (format, refs, head) = match options {
        [format, refs] => (format, refs, None),
        [format, refs, head] => (format, refs, Some(head)),
        _ => return Err(USAGE),
    };
    let format = match format.to_str() {
        Some("sha1") => ObjectFormat::Sha1,
        Some("sha256") => ObjectFormat::Sha256,
        _ => return Err(USAGE),
    };
    let read = |path: &OsStr, limit| {
        String::from_utf8(mirror_ingest::read_bytes(Path::new(path), limit).ok()?).ok()
    };
    let refs = read(refs, mirror_ingest::MAX_REFS_BYTES).ok_or(INVALID)?;
    let head = head.map(|path| read(path, mirror_ingest::MAX_HEAD_BYTES).ok_or(INVALID)).transpose()?;
    let declared = mrml_gitd::inspect_declared_head(format, &refs, head.as_deref())
        .map_err(|_| INVALID)?;
    let ref_rows = show_ref_count.then(|| refs.lines().count());
    Ok((declared, ref_rows))
}

enum RefCountsError {
    Usage,
    Invalid(&'static str),
    EmptyWithSymbolicHead(&'static str),
}

fn mirror_ref_counts(options: &[std::ffi::OsString]) -> Result<String, RefCountsError> {
    use mrml_git::FullRefName;
    use mrml_git_core::ObjectFormat;
    use mrml_gitd::{
        ExpectedSnapshotTransition, SnapshotComparisonError, SnapshotInventory,
        compare_snapshot_inventories,
    };

    let (options, show_ref) = match options {
        [flag, name, rest @ ..] if flag == "--show-ref" => {
            let name = FullRefName::parse(name.to_str().ok_or(RefCountsError::Usage)?).map_err(|_| RefCountsError::Usage)?;
            (rest, Some(name))
        }
        _ => (options, None),
    };
    let [repository, format, previous, candidate, previous_refs, previous_head, candidate_refs, candidate_head] =
        options else {
            return Err(RefCountsError::Usage);
        };
    let repository = RepositoryIdentity::parse(repository.to_str().ok_or(RefCountsError::Usage)?)
        .map_err(|_| RefCountsError::Usage)?;
    let format = match format.to_str() {
        Some("sha1") => ObjectFormat::Sha1,
        Some("sha256") => ObjectFormat::Sha256,
        _ => return Err(RefCountsError::Usage),
    };
    let transition = mirror_observation::ExpectedTransition::parse(previous, candidate)
        .ok_or(RefCountsError::Usage)?;
    let expected = ExpectedSnapshotTransition {
        repository: &repository,
        format,
        previous: transition.previous,
        candidate: transition.candidate,
    };
    let read = |path: &OsStr, limit| {
        String::from_utf8(mirror_ingest::read_bytes(Path::new(path), limit).ok()?).ok()
    };
    let old_refs = read(previous_refs, mirror_ingest::MAX_REFS_BYTES)
        .ok_or(RefCountsError::Invalid("previous"))?;
    let old_head = read(previous_head, mirror_ingest::MAX_HEAD_BYTES)
        .ok_or(RefCountsError::Invalid("previous"))?;
    let new_refs = read(candidate_refs, mirror_ingest::MAX_REFS_BYTES)
        .ok_or(RefCountsError::Invalid("candidate"))?;
    let new_head = read(candidate_head, mirror_ingest::MAX_HEAD_BYTES)
        .ok_or(RefCountsError::Invalid("candidate"))?;
    let invalid_inventory = |side, refs: &str, head| {
        if refs.is_empty()
            && matches!(
                mrml_gitd::inspect_declared_head(format, refs, Some(head)),
                Ok(mrml_gitd::DeclaredHead::SymbolicWithoutRef { .. }),
            )
        {
            RefCountsError::EmptyWithSymbolicHead(side)
        } else {
            RefCountsError::Invalid(side)
        }
    };
    let report = compare_snapshot_inventories(
        expected,
        SnapshotInventory {
            repository: &repository, format, generation: transition.previous,
            refs: &old_refs, head: &old_head,
        },
        SnapshotInventory {
            repository: &repository, format, generation: transition.candidate,
            refs: &new_refs, head: &new_head,
        },
    ).map_err(|error| match error {
        SnapshotComparisonError::InvalidPreviousInventory => {
            invalid_inventory("previous", &old_refs, &old_head)
        }
        SnapshotComparisonError::InvalidCandidateInventory => {
            invalid_inventory("candidate", &new_refs, &new_head)
        }
        SnapshotComparisonError::ScopeMismatch | SnapshotComparisonError::GenerationMismatch => RefCountsError::Usage,
    })?;
    let summary = format!(
        "result=ok format={} previous={} candidate={} {} head_changed={}",
        format.name(), transition.previous, transition.candidate,
        report.counts, report.previous_head != report.candidate_head,
    );
    let Some(name) = show_ref else {
        return Ok(summary);
    };
    let name = name.as_str();
    let contains_ref = |refs: &str| {
        refs.lines().any(|row| row.strip_prefix(name).is_some_and(|rest| rest.starts_with(' ')))
    };
    Ok(format!(
        "{summary} ref={name} previous_has_ref={} candidate_has_ref={}",
        contains_ref(&old_refs), contains_ref(&new_refs),
    ))
}

fn run_arguments(arguments: Vec<String>) -> Result<(), ()> {
    if let [_, command, config_path, generation, pack, refs, head, key, signature] =
        arguments.as_slice()
        && command == "mirror-ingest"
    {
        let config = load_gitd_config(Path::new(config_path)).map_err(|_| ())?;
        let catalog = load_deployment_catalog(&config).map_err(|_| ())?;
        let (identity, root, format) = config.mirror.as_ref().ok_or(())?;
        if !catalog.repositories.iter().any(|entry| entry.repository.as_str() == identity.as_str()) {
            return Err(());
        }
        let key = read_public_file(key, config.gitd_uid, 1, MAX_OPENPGP_PUBLIC_KEY_BYTES)?;
        if Some(mrml_crypto::Sha256::digest(&key)) != config.mirror_key_sha256 {
            return Err(());
        }
        mirror_ingest::ingest(
            root, identity.as_str(), *format, generation.parse().map_err(|_| ())?,
            Path::new(pack), Path::new(refs), Path::new(head), &key, Path::new(signature),
            |active, generation, candidate, statement| {
                mrml_gitd::verify_mirror_commit_transition(&config, active, generation, candidate, statement)
            },
        ).map_err(|error| eprintln!("component=mrml-gitd event=mirror_ingest_failed reason={error}"))?;
        return Ok(());
    }
    let mirror_check = match arguments.as_slice() {
        [_, command, config] if command == "mirror-check" => Some((config, None)),
        [_, command, config, option, generation, head, tip]
            if command == "mirror-check" && option == "--expect" =>
        {
            Some((config, Some((generation, head, tip))))
        }
        _ => None,
    };
    if let Some((config_path, expected)) = mirror_check {
        let selected = check_mirror_for_cli(Path::new(config_path), |error| {
            eprintln!("component=mrml-gitd event=mirror_check_failed reason={error}");
        })
        .map_err(|_| ())?;
        if let Some((generation, head, tip)) = expected
            && !selected.matches(generation.as_ref(), head.as_ref(), tip.as_ref())
        {
            eprintln!("component=mrml-gitd event=mirror_check_expected_selection_mismatch");
            return Err(());
        }
        println!(
            "generation={} head={} tip={}",
            selected.generation, selected.head.as_str(), selected.tip,
        );
        return Ok(());
    }

    if let [_, command, config_path] = arguments.as_slice()
        && command == "mirror-status"
    {
        let config = load_gitd_config(Path::new(config_path)).map_err(|_| ())?;
        let catalog = load_deployment_catalog(&config).map_err(|_| ())?;
        let (identity, root, format) = config.mirror.as_ref().ok_or(())?;
        if !catalog.repositories.iter().any(|entry| entry.repository.as_str() == identity.as_str()) {
            return Err(());
        }
        let generation = mrml_gitd::mirror_status(root, identity.as_str(), *format).map_err(|_| ())?;
        if let Some(generation) = generation {
            println!("repository={} object_format={} generation={generation}", identity.as_str(), format.name());
        } else {
            println!("repository={} object_format={} generation=none", identity.as_str(), format.name());
        }
        return Ok(());
    }

    if let [
        _,
        command,
        config_path,
        repository,
        openpgp_path,
        ml_dsa_path,
        valid_from,
        valid_until,
    ] = arguments.as_slice()
    {
        if command != "initialize-protected-policy" {
            return Err(());
        }
        let config = load_gitd_config(Path::new(config_path)).map_err(|error| {
            eprintln!(
                "component=mrml-gitd event=policy_initialization_failed category=config_{error:?}"
            );
        })?;
        let catalog = load_deployment_catalog(&config).map_err(|error| {
            eprintln!(
                "component=mrml-gitd event=policy_initialization_failed category=catalog_{error:?}"
            );
        })?;
        let entry = catalog
            .repositories
            .iter()
            .find(|entry| entry.repository.as_str() == repository)
            .ok_or(())?;
        let openpgp_bytes = read_public_file(
            openpgp_path,
            config.authority_uid,
            1,
            MAX_OPENPGP_PUBLIC_KEY_BYTES,
        )
        .map_err(|_| {
            eprintln!(
                "component=mrml-gitd event=policy_initialization_failed category=openpgp_input"
            );
        })?;
        let mut scratch = vec![0; MAX_OPENPGP_PUBLIC_KEY_BYTES];
        let openpgp = parse_public_key_v6_ascii(&openpgp_bytes, &mut scratch).map_err(|_| {
            eprintln!(
                "component=mrml-gitd event=policy_initialization_failed category=openpgp_encoding"
            );
        })?;
        let ml_dsa_bytes = read_public_file(
            ml_dsa_path,
            config.authority_uid,
            mrml_crypto::ML_DSA_65_PUBLIC_KEY_BYTES,
            mrml_crypto::ML_DSA_65_PUBLIC_KEY_BYTES,
        )
        .map_err(|_| {
            eprintln!(
                "component=mrml-gitd event=policy_initialization_failed category=ml_dsa_input"
            );
        })?;
        let mut ml_dsa = [0; mrml_crypto::ML_DSA_65_PUBLIC_KEY_BYTES];
        ml_dsa.copy_from_slice(&ml_dsa_bytes);
        let tip = mrml_gitd::initialize_catalog_protected_policy(
            &config,
            entry,
            &openpgp,
            &ml_dsa,
            valid_from.parse().map_err(|_| ())?,
            valid_until.parse().map_err(|_| ())?,
        )
        .map_err(|error| {
            eprintln!("component=mrml-gitd event=policy_initialization_failed category={error:?}");
        })?;
        println!(
            "repository={} protected_tip={} trust_generation={} revocation_generation={}",
            entry.repository.as_str(),
            tip.to_hex(),
            entry.trust_generation.0,
            entry.revocation_generation.0
        );
        return Ok(());
    }
    if let [_, command, config] = arguments.as_slice() {
        if command == "listener-health" {
            let config = load_gitd_config(Path::new(config)).map_err(|_| ())?;
            let connection = mrml_tls::TlsClientStream::connect_resolved_with_alpn(
                &config.server_name,
                [127, 0, 0, 1],
                config.listen_port,
                &["h2"],
            )
            .map_err(|_| ())?;
            if connection.negotiated_protocol() != Some("h2") {
                return Err(());
            }
            println!("ready");
            return Ok(());
        }
        if command == "recovery-status" {
            let config = load_gitd_config(Path::new(config)).map_err(|_| ())?;
            validate_storage_layout(&config).map_err(|_| ())?;
            let catalog = load_deployment_catalog(&config).map_err(|_| ())?;
            load_gitd_authentication(&config, &catalog).map_err(|_| ())?;
            let mut receipt = 0u32;
            let mut complete = 0u32;
            let mut discard = 0u32;
            let mut reverify = 0u32;
            let mut uncertain = 0u32;
            mrml_gitd::validate_configured_mirror(&config, &catalog).map_err(|_| ())?;
            for repository in &catalog.repositories {
                if config.is_mirror(repository.repository.as_str()) {
                    continue;
                }
                let admitted = admit_catalog_repository(&config, repository).map_err(|error| {
                    eprintln!(
                        "component=mrml-gitd event=recovery_admission_failed category={error:?}"
                    );
                })?;
                let status = inspect_admitted_repository_recovery(&config, &admitted).map_err(
                    |error| {
                        eprintln!("component=mrml-gitd event=recovery_inspection_failed category={error:?}");
                    },
                )?;
                receipt = receipt.checked_add(status.recover_receipt).ok_or(())?;
                complete = complete.checked_add(status.mark_complete).ok_or(())?;
                discard = discard
                    .checked_add(status.discard_before_activation)
                    .ok_or(())?;
                reverify = reverify
                    .checked_add(status.reverify_before_activation)
                    .ok_or(())?;
                uncertain = uncertain.checked_add(status.manual_uncertain).ok_or(())?;
            }
            println!(
                "recovery-status-v1 receipt={receipt} complete={complete} discard={discard} reverify={reverify} uncertain={uncertain}"
            );
            return Ok(());
        }
        if command != "validate-config" {
            return Err(());
        }
        let config = load_gitd_config(Path::new(config)).map_err(|error| {
            eprintln!(
                "component=mrml-gitd event=validation_configuration_failed category={error:?}"
            );
        })?;
        operational_event("validation_configuration_loaded");
        validate_storage_layout(&config).map_err(|_| ())?;
        operational_event("validation_storage_layout_valid");
        let catalog = load_deployment_catalog(&config).map_err(|_| ())?;
        operational_event("validation_catalog_authenticated");
        load_gitd_authentication(&config, &catalog).map_err(|_| ())?;
        operational_event("validation_authentication_loaded");
        mrml_gitd::validate_configured_mirror(&config, &catalog).map_err(|_| ())?;
        for repository in &catalog.repositories {
            if config.is_mirror(repository.repository.as_str()) {
                continue;
            }
            admit_catalog_repository(&config, repository).map_err(|error| {
                eprintln!(
                    "component=mrml-gitd event=validation_repository_admission_failed category={error:?}"
                );
            })?;
        }
        operational_event("validation_repositories_admitted");
        println!("valid");
        return Ok(());
    }
    if let [_, command, token_store, pepper, expected_uid] = arguments.as_slice() {
        let expected_uid = expected_uid.parse().map_err(|_| ())?;
        if command == "initialize-token-store" {
            initialize_empty_token_store(Path::new(token_store), Path::new(pepper), expected_uid)
                .map_err(|_| ())?;
            println!("initialized");
            return Ok(());
        }
        if command == "revoke-token" {
            let mut encoded = Vec::new();
            std::io::Read::read_to_end(&mut std::io::stdin().take(66), &mut encoded)
                .map_err(|_| ())?;
            while encoded
                .last()
                .is_some_and(|byte| matches!(byte, b'\n' | b'\r'))
            {
                encoded.pop();
            }
            let token = core::str::from_utf8(&encoded).map_err(|_| ())?;
            if token.len() != 64 {
                erase_secret_bytes(&mut encoded);
                return Err(());
            }
            let removed = revoke_access_token(
                Path::new(token_store),
                Path::new(pepper),
                expected_uid,
                token,
            );
            erase_secret_bytes(&mut encoded);
            if !removed.map_err(|_| ())? {
                return Err(());
            }
            println!("revoked");
            return Ok(());
        }
        return Err(());
    }
    if let [
        _,
        command,
        token_store,
        pepper,
        expected_uid,
        repository,
        scopes,
        valid_from,
        expires_at,
        revocation_generation,
        label,
    ] = arguments.as_slice()
    {
        if command != "issue-token" {
            return Err(());
        }
        let mut token = issue_access_token(
            Path::new(token_store),
            Path::new(pepper),
            expected_uid.parse().map_err(|_| ())?,
            RepositoryIdentity::parse(repository).map_err(|_| ())?,
            parse_scopes(scopes)?,
            valid_from.parse().map_err(|_| ())?,
            expires_at.parse().map_err(|_| ())?,
            revocation_generation.parse().map_err(|_| ())?,
            label,
        )
        .map_err(|_| ())?;
        token.expose_once(|value| println!("{value}")).ok_or(())?;
        return Ok(());
    }
    if let [_, command, config_path, signer_identity] = arguments.as_slice() {
        if command == "initialize-repository" {
            let config = load_gitd_config(Path::new(config_path)).map_err(|error| {
                eprintln!("component=mrml-gitd event=repository_initialization_failed category=config_{error:?}");
            })?;
            let catalog = load_deployment_catalog(&config).map_err(|error| {
                eprintln!("component=mrml-gitd event=repository_initialization_failed category=catalog_{error:?}");
            })?;
            let entry = catalog
                .repositories
                .iter()
                .find(|entry| entry.repository.as_str() == signer_identity)
                .ok_or(())?;
            let tip = initialize_catalog_repository(&config, entry).map_err(|error| {
                eprintln!(
                    "component=mrml-gitd event=repository_initialization_failed category={error:?}"
                );
            })?;
            println!(
                "repository={} initial_tip={} repository_generation={} trust_generation={} revocation_generation={}",
                entry.repository.as_str(),
                tip.to_hex(),
                entry.repository_generation.0,
                entry.trust_generation.0,
                entry.revocation_generation.0
            );
            return Ok(());
        }
        if command == "serve" || command == "serve-h2" {
            return serve(Path::new(config_path), signer_identity, command == "serve");
        }
        if command != "dependencies-health" && command != "recover-safe" {
            return Err(());
        }
        let config = load_gitd_config(Path::new(config_path)).map_err(|_| ())?;
        validate_storage_layout(&config).map_err(|_| ())?;
        let catalog = load_deployment_catalog(&config).map_err(|_| ())?;
        load_gitd_authentication(&config, &catalog).map_err(|_| ())?;
        mrml_gitd::validate_configured_mirror(&config, &catalog).map_err(|_| ())?;
        for repository in &catalog.repositories {
            if config.is_mirror(repository.repository.as_str()) {
                continue;
            }
            admit_catalog_repository(&config, repository).map_err(|_| ())?;
        }
        let authority_capability =
            load_authority_capability(config.authority_capability.as_path(), config.gitd_uid)?;
        let certd_capability =
            load_certd_capability(config.certd_capability.as_path(), config.gitd_uid)?;
        let (
            (authority_request_id, authority_request_id_limit),
            (certd_request_id, certd_request_id_limit),
        ) = reserve_request_id_leases(
            &config.state_root,
            config.gitd_uid,
            config.next_authority_request_id,
            config.next_certd_request_id,
        )?;
        let mut authority = GitAuthorityChannelClient::new(
            config.authority_socket.as_path(),
            authority_capability,
            AuthorityPeer {
                uid: config.gitd_uid,
                gid: config.gitd_gid,
            },
            AuthorityPeer {
                uid: config.authority_uid,
                gid: config.authority_gid,
            },
            parse_signer_identity(signer_identity)?,
            authority_request_id,
        )
        .map_err(|_| ())?
        .with_request_id_limit(authority_request_id_limit)
        .map_err(|_| ())?;
        let mut certd = GitdCertdChannelClient::new(
            config.certd_socket.as_path(),
            certd_capability,
            CertdPeerIdentity {
                uid: config.gitd_uid,
                gid: config.gitd_gid,
            },
            CertdPeerIdentity {
                uid: config.certd_uid,
                gid: config.certd_gid,
            },
            certd_request_id,
        )
        .map_err(|_| ())?
        .with_request_id_limit(certd_request_id_limit)
        .map_err(|_| ())?;
        authority.health().map_err(|_| ())?;
        certd.health().map_err(|_| ())?;
        let identity = certd
            .get_identity_snapshot(&config.server_name)
            .map_err(|_| ())?;
        let identity = validate_hosted_identity(identity).map_err(|_| ())?;
        prove_identity_signing_route(&mut certd, &identity, 1).map_err(|_| ())?;
        let mut receipt_authority = RemoteProtectedReceiveAuthority::new(authority);
        mrml_gitd::validate_configured_mirror(&config, &catalog).map_err(|_| ())?;
        for repository in &catalog.repositories {
            if config.is_mirror(repository.repository.as_str()) {
                continue;
            }
            let admitted = admit_catalog_repository(&config, repository).map_err(|_| ())?;
            if repository.profile.class == mrml_gitd::DeploymentRepositoryProfile::Protected {
                recover_admitted_protected_repository(
                    &config,
                    repository,
                    &admitted,
                    &mut receipt_authority,
                )
            } else {
                recover_admitted_repository(&config, repository, &admitted, &mut receipt_authority)
            }
            .map_err(|_| ())?;
        }
        println!(
            "{}",
            if command == "recover-safe" {
                "safe-recovery-complete"
            } else {
                "dependencies-ready"
            }
        );
        return Ok(());
    }
    let [
        _,
        command,
        socket,
        capability_path,
        own_uid,
        own_gid,
        authority_uid,
        authority_gid,
        signer_identity,
        request_id,
    ] = arguments.as_slice()
    else {
        eprintln!(
            "usage: mrml-gitd mirror-ingest CONFIG GENERATION PACK REFS HEAD KEY SIGNATURE | mirror-ref-counts-v1 REPOSITORY FORMAT PREVIOUS CANDIDATE PREVIOUS_REFS PREVIOUS_HEAD CANDIDATE_REFS CANDIDATE_HEAD | mirror-status CONFIG | mirror-check CONFIG [--probe-v1] [--expect GENERATION HEAD TIP] | mirror-check CONFIG --compare-v1 PREVIOUS CANDIDATE | mirror-check CONFIG --metadata-v1 | validate-config CONFIG | listener-health CONFIG | recovery-status CONFIG | initialize-repository CONFIG REPOSITORY | initialize-protected-policy CONFIG REPOSITORY OPENPGP_PUBLIC ML_DSA_PUBLIC VALID_FROM VALID_UNTIL | initialize-token-store TOKEN_STORE PEPPER EXPECTED_UID | issue-token TOKEN_STORE PEPPER EXPECTED_UID REPOSITORY SCOPES VALID_FROM EXPIRES_AT REVOCATION_GENERATION LABEL | revoke-token TOKEN_STORE PEPPER EXPECTED_UID < TOKEN | dependencies-health CONFIG SIGNER_IDENTITY_HEX | recover-safe CONFIG SIGNER_IDENTITY_HEX | serve-h2 CONFIG SIGNER_IDENTITY_HEX | serve CONFIG SIGNER_IDENTITY_HEX | authority-health SOCKET CAPABILITY OWN_UID OWN_GID AUTHORITY_UID AUTHORITY_GID SIGNER_IDENTITY_HEX REQUEST_ID"
        );
        std::process::exit(64);
    };
    if command != "authority-health" {
        return Err(());
    }
    let authority_peer = parse_peer(authority_uid, authority_gid)?;
    let mut bytes = read_capability(capability_path, authority_peer.uid)?;
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    erase_secret_bytes(&mut bytes);
    let capability = AuthorityCapability::new(key).map_err(|_| ())?;
    erase_secret_bytes(&mut key);
    let mut client = GitAuthorityChannelClient::new(
        Path::new(socket),
        capability,
        parse_peer(own_uid, own_gid)?,
        authority_peer,
        parse_signer_identity(signer_identity)?,
        request_id.parse().map_err(|_| ())?,
    )
    .map_err(|_| ())?;
    client.health().map_err(|_| ())?;
    println!("ready");
    Ok(())
}

fn parse_scopes(input: &str) -> Result<AccessScopes, ()> {
    match input {
        "read" => Ok(AccessScopes::READ),
        "write" => Ok(AccessScopes::READ.union(AccessScopes::WRITE)),
        "admin" => Ok(AccessScopes::READ
            .union(AccessScopes::WRITE)
            .union(AccessScopes::ADMINISTER)),
        _ => Err(()),
    }
}

fn serve(config_path: &Path, signer_identity: &str, enable_http3: bool) -> Result<(), ()> {
    mrml_tls::TlsServerConfig::require_public_gitd_signing().map_err(|_| {
        eprintln!("mrml-gitd: public TLS signing requires a qualified private-key provider");
    })?;
    let _termination_signals = TerminationSignals::install()?;
    let config = load_gitd_config(config_path).map_err(|_| ())?;
    validate_storage_layout(&config).map_err(|_| ())?;
    let authentication_store =
        Arc::new(RetainedAuthenticationStore::open(&config).map_err(|_| ())?);
    let catalog = load_deployment_catalog(&config).map_err(|_| ())?;
    operational_event("startup_configuration_valid");
    let authority_capability =
        load_authority_capability(config.authority_capability.as_path(), config.gitd_uid)?;
    let certd_capability =
        load_certd_capability(config.certd_capability.as_path(), config.gitd_uid)?;
    let (
        (authority_request_id, authority_request_id_limit),
        (certd_request_id, certd_request_id_limit),
    ) = reserve_request_id_leases(
        &config.state_root,
        config.gitd_uid,
        config.next_authority_request_id,
        config.next_certd_request_id,
    )?;
    let mut authority = GitAuthorityChannelClient::new(
        config.authority_socket.as_path(),
        authority_capability,
        AuthorityPeer {
            uid: config.gitd_uid,
            gid: config.gitd_gid,
        },
        AuthorityPeer {
            uid: config.authority_uid,
            gid: config.authority_gid,
        },
        parse_signer_identity(signer_identity)?,
        authority_request_id,
    )
    .map_err(|_| ())?
    .with_request_id_limit(authority_request_id_limit)
    .map_err(|_| ())?;
    let mut certd = GitdCertdChannelClient::new(
        config.certd_socket.as_path(),
        certd_capability,
        CertdPeerIdentity {
            uid: config.gitd_uid,
            gid: config.gitd_gid,
        },
        CertdPeerIdentity {
            uid: config.certd_uid,
            gid: config.certd_gid,
        },
        certd_request_id,
    )
    .map_err(|_| ())?
    .with_request_id_limit(certd_request_id_limit)
    .map_err(|_| ())?;
    authority.health().map_err(|error| {
        eprintln!("component=mrml-gitd event=startup_authority_health_failed category={error:?}");
    })?;
    let (identity, next_logical_request) =
        wait_for_initial_certd_identity(&mut certd, &config.server_name)?;
    operational_event("startup_dependencies_authenticated");
    let signing_route =
        GitdCertdSigningRoute::new(certd, next_logical_request).map_err(|error| {
            eprintln!("component=mrml-gitd event=startup_signing_route_failed category={error:?}");
        })?;
    let identity_generation = identity.snapshot().identity_generation;
    let identity_publication = identity.snapshot().publication_digest;
    let identity_validity = identity.validity_interval();
    let tls_config = build_certd_tls_server_config_with_route(identity, &signing_route)
        .and_then(|config| config.with_protocols(gitd_alpn_protocols(enable_http3)))
        .map_err(|error| {
            eprintln!(
                "component=mrml-gitd event=startup_tls_configuration_failed category={error:?}"
            );
        })?;
    let tls = Arc::new(
        GitdTlsConfigStore::new(
            identity_generation,
            identity_publication,
            identity_validity,
            tls_config,
        )
        .map_err(|_| ())?,
    );
    operational_event("startup_identity_authenticated");

    let receipt_authority = RemoteProtectedReceiveAuthority::new(authority);
    let service = compose_gitd_service(&config, &catalog, receipt_authority, 16 * 1024 * 1024)
        .map_err(|error| {
            if let GitdCompositionError::Admission(category) = error {
                eprintln!(
                    "component=mrml-gitd event=startup_repository_admission_failed category={category:?}"
                );
            }
            operational_event(match error {
                GitdCompositionError::Authentication(_) => "startup_authentication_failed",
                GitdCompositionError::Admission(_) => "startup_repository_admission_failed",
                GitdCompositionError::Recovery(_) => "startup_repository_recovery_failed",
                GitdCompositionError::Backend => "startup_backend_failed",
                GitdCompositionError::Cache => "startup_cache_failed",
            });
        })?;
    operational_event("startup_recovery_complete");
    let operational_health = service.operational_health();
    let authentication = service.authentication();
    let publication_source = authentication_store.clone();
    authentication.set_publication_source(move |generation, publish| {
        publication_source
            .with_current_generation(generation, publish)
            .map_err(|_| mrml_gitd_edge::AuthenticationError::Denied)
    });
    authentication_store
        .reload(&authentication, &catalog)
        .map_err(|_| ())?;
    let maximum_connections = usize::try_from(config.max_connections).map_err(|_| ())?;
    if !(4..=65_536).contains(&maximum_connections) {
        return Err(());
    }
    let http2_maximum = if enable_http3 {
        maximum_connections / 2
    } else {
        maximum_connections
    };
    let http3_maximum = maximum_connections - http2_maximum;
    let http2_workers = http2_maximum.min(16).min(http2_maximum / 2).max(1);
    let http2_queue = http2_maximum.checked_sub(http2_workers).ok_or(())?;
    if http2_queue == 0 {
        return Err(());
    }
    let tcp_admission = TcpAdmissionController::new(TcpAdmissionLimits {
        maximum_sources: http2_maximum.min(65_536),
        maximum_connections: u32::try_from(http2_maximum).map_err(|_| ())?,
        maximum_connections_per_source: GitdHttp2WorkerPool::source_occupancy_limit(http2_workers),
        maximum_handshakes: u32::try_from(http2_workers).map_err(|_| ())?,
        rate_capacity: 64,
        rate_refill_per_second: 8,
        source_retention_seconds: 300,
        maximum_queue_millis: u64::from(config.drain_seconds)
            .checked_mul(1_000)
            .ok_or(())?,
    })
    .map_err(|_| ())?;

    let mut http3_listener = None;
    let tcp = if enable_http3 {
        let http3_workers = http3_maximum.min(16).min(http3_maximum / 2).max(1);
        let http3_queue = http3_maximum.checked_sub(http3_workers).ok_or(())?;
        if http3_queue == 0 {
            return Err(());
        }
        let retry_key =
            load_quic_retry_key(&config.quic_retry_key, config.gitd_uid).map_err(|_| ())?;
        let mut listeners = GitdBoundListeners::bind(
            [0, 0, 0, 0],
            config.listen_port,
            u32::try_from(http3_maximum).map_err(|_| ())?,
        )
        .map_err(|_| ())?;
        listeners
            .configure_public_quic(
                retry_key,
                config.quic_retry_generation,
                u32::try_from(http3_maximum).map_err(|_| ())?,
            )
            .map_err(|_| ())?;
        let http3 = GitdHttp3WorkerPool::new(
            &service,
            tls.clone(),
            http3_workers,
            http3_queue,
            http3_maximum,
            8 * 1024 * 1024,
            config.max_body_bytes,
        )
        .map_err(|_| ())?;
        let reactor = GitdHttp3Reactor::new(http3, 256 * 1024, 64).map_err(|_| ())?;
        let (tcp, quic) = listeners.into_parts();
        http3_listener = Some((reactor, quic));
        tcp
    } else {
        TcpListener::bind([0, 0, 0, 0], config.listen_port).map_err(|_| ())?
    };
    let http2 = GitdHttp2WorkerPool::new(
        &service,
        tls.clone(),
        http2_workers,
        http2_queue,
        http2_maximum,
        8 * 1024 * 1024,
        config.max_body_bytes,
        u64::from(config.drain_seconds)
            .checked_mul(1_000)
            .ok_or(())?,
    )
    .map_err(|_| ())?;
    operational_event("startup_listeners_bound");
    let fatal = Arc::new(AtomicBool::new(false));
    let terminating = Arc::new(AtomicBool::new(false));
    let rotation_stop = Arc::new(AtomicBool::new(false));
    let authentication_stop = Arc::new(AtomicBool::new(false));
    let rotation_health = operational_health.clone();
    let worker_rotation_stop = rotation_stop.clone();
    let rotation_tls = tls.clone();
    let rotation_route = signing_route.clone();
    let rotation_server_name = config.server_name.clone();
    let rotation_worker = mrml_runtime::spawn_joinable(move || {
        let mut consecutive_failures = 0u32;
        while !worker_rotation_stop.load(Ordering::Acquire) {
            let attempt_started = std::time::Instant::now();
            match refresh_certd_tls_config(
                &rotation_server_name,
                &rotation_route,
                &rotation_tls,
                1_000,
                enable_http3,
            ) {
                Ok(changed) => {
                    if consecutive_failures != 0 {
                        operational_event("certificate_refresh_recovered");
                    }
                    consecutive_failures = 0;
                    rotation_health.recover_dependency(GitdHealthDependency::Certificate);
                    if changed {
                        operational_event("certificate_generation_activated");
                    }
                    mrml_gitd::wait_for_certificate_poll(&worker_rotation_stop, attempt_started);
                }
                Err(error) => {
                    let _ = rotation_tls.block_new_handshakes();
                    rotation_health.degrade_dependency(GitdHealthDependency::Certificate);
                    consecutive_failures = consecutive_failures.saturating_add(1);
                    let hard_failure = !matches!(error, mrml_gitd::GitdTlsRefreshError::Channel);
                    let delay = certd_retry_delay_millis(consecutive_failures, hard_failure);
                    eprintln!(
                        "component=mrml-gitd event=certificate_refresh_retry category={} consecutive_failures={} backoff_millis={}",
                        if hard_failure { "invalid_identity" } else { "channel" },
                        consecutive_failures,
                        delay
                    );
                    sleep_interruptibly(&worker_rotation_stop, delay);
                }
            }
        }
    })
    .map_err(|_| ())?;
    let reload_stop = authentication_stop.clone();
    let reload_health = operational_health.clone();
    let reload_catalog = catalog.clone();
    let authentication_worker = mrml_runtime::spawn_joinable(move || {
        while !reload_stop.load(Ordering::Acquire) {
            std::thread::sleep(std::time::Duration::from_millis(1_000));
            if reload_stop.load(Ordering::Acquire) {
                break;
            }
            match authentication_store.reload(&authentication, &reload_catalog) {
                Ok(changed) => {
                    reload_health.recover_dependency(GitdHealthDependency::Authentication);
                    if changed {
                        operational_event("authentication_generation_activated");
                    }
                }
                Err(_) => {
                    authentication.mark_unavailable();
                    reload_health.degrade_dependency(GitdHealthDependency::Authentication);
                    operational_event("authentication_reload_failed");
                }
            }
        }
    })
    .map_err(|_| ())?;
    let worker_fatal = fatal.clone();
    let worker_terminating = terminating.clone();
    let tcp_health = operational_health.clone();
    let tcp_admission = tcp_admission.clone();
    let _tcp_worker = mrml_runtime::spawn_joinable(move || {
        loop {
            let socket = match tcp.accept() {
                Ok(socket) => socket,
                Err(_) => break,
            };
            if worker_fatal.load(Ordering::Acquire) || worker_terminating.load(Ordering::Acquire) {
                break;
            }
            let admitted = match tcp_admission.admit(socket) {
                Ok(admitted) => admitted,
                Err(_) => {
                    operational_event("tcp_admission_rejected");
                    continue;
                }
            };
            if http2.submit(admitted).is_err() {
                break;
            }
        }
        tcp_health.fail();
        worker_fatal.store(true, Ordering::Release);
    })
    .map_err(|_| ())?;
    operational_health.mark_ready();
    operational_event("ready");
    loop {
        if TERMINATION_SIGNALLED.load(Ordering::Acquire) {
            terminating.store(true, Ordering::Release);
        }
        if terminating.load(Ordering::Acquire) {
            operational_event("shutdown_signal_received");
            operational_health.begin_drain();
            rotation_stop.store(true, Ordering::Release);
            authentication_stop.store(true, Ordering::Release);
            let _ = mrml_runtime::TcpStream::connect([127, 0, 0, 1], config.listen_port);
            let quic_result = http3_listener.take().map_or(Ok(()), |(reactor, mut quic)| {
                reactor.shutdown(&mut quic).map(|_| ())
            });
            let rotation_result = rotation_worker.join();
            let authentication_result = authentication_worker.join();
            let tcp_result = _tcp_worker.join();
            return if quic_result.is_ok() && rotation_result && authentication_result && tcp_result
            {
                operational_event("shutdown_complete");
                Ok(())
            } else {
                operational_event("shutdown_incomplete");
                Err(())
            };
        }
        if fatal.load(Ordering::Acquire) {
            operational_event("fatal_dependency_failure");
            operational_health.begin_drain();
            if let Some((reactor, mut quic)) = http3_listener.take() {
                let _ = reactor.shutdown(&mut quic);
            }
            rotation_stop.store(true, Ordering::Release);
            authentication_stop.store(true, Ordering::Release);
            let _ = rotation_worker.join();
            let _ = authentication_worker.join();
            return Err(());
        }
        let http3_failed = if let Some((reactor, quic)) = http3_listener.as_mut() {
            reactor.step(quic).is_err()
        } else {
            std::thread::sleep(std::time::Duration::from_millis(100));
            false
        };
        if http3_failed {
            if TERMINATION_SIGNALLED.load(Ordering::Acquire) {
                terminating.store(true, Ordering::Release);
                continue;
            }
            operational_health.fail();
            operational_event("fatal_http3_failure");
            if let Some((reactor, mut quic)) = http3_listener.take() {
                let _ = reactor.shutdown(&mut quic);
            }
            fatal.store(true, Ordering::Release);
            rotation_stop.store(true, Ordering::Release);
            authentication_stop.store(true, Ordering::Release);
            let _ = rotation_worker.join();
            let _ = authentication_worker.join();
            return Err(());
        }
    }
}

fn certd_retry_delay_millis(consecutive_failures: u32, hard_failure: bool) -> u64 {
    let mut random = [0u8; 2];
    let _ = mrml_runtime::fill_random(&mut random);
    certd_retry_delay_with_jitter(
        consecutive_failures,
        hard_failure,
        u16::from_le_bytes(random),
    )
}

fn certd_retry_delay_with_jitter(
    consecutive_failures: u32,
    hard_failure: bool,
    jitter: u16,
) -> u64 {
    const MAXIMUM_MILLIS: u64 = 30_000;
    let initial = if hard_failure { 5_000u64 } else { 250u64 };
    let shift = consecutive_failures.saturating_sub(1).min(16);
    let base = initial
        .checked_shl(shift)
        .unwrap_or(MAXIMUM_MILLIS)
        .min(MAXIMUM_MILLIS);
    let jitter_range = base / 4 + 1;
    base.saturating_add(u64::from(jitter) % jitter_range)
        .min(MAXIMUM_MILLIS)
}

fn sleep_interruptibly(stop: &AtomicBool, milliseconds: u64) {
    let mut remaining = milliseconds;
    while remaining != 0 && !stop.load(Ordering::Acquire) {
        let interval = remaining.min(100);
        std::thread::sleep(std::time::Duration::from_millis(interval));
        remaining -= interval;
    }
}

fn wait_for_initial_certd_identity(
    certd: &mut GitdCertdChannelClient,
    server_name: &str,
) -> Result<(mrml_gitd::ValidatedGitdIdentity, u64), ()> {
    let mut failures = 0u32;
    let mut next_logical_request = 1u64;
    loop {
        if TERMINATION_SIGNALLED.load(Ordering::Acquire) {
            return Err(());
        }
        let result = (|| {
            certd
                .health()
                .map_err(|_| mrml_gitd::GitdTlsRefreshError::Channel)?;
            let snapshot = certd
                .get_identity_snapshot(server_name)
                .map_err(|_| mrml_gitd::GitdTlsRefreshError::Channel)?;
            let identity = validate_hosted_identity(snapshot)
                .map_err(mrml_gitd::GitdTlsRefreshError::Identity)?;
            let request = next_logical_request;
            next_logical_request = next_logical_request
                .checked_add(1)
                .ok_or(mrml_gitd::GitdTlsRefreshError::Tls)?;
            prove_identity_signing_route(certd, &identity, request)
                .map_err(mrml_gitd::GitdTlsRefreshError::Identity)?;
            Ok(identity)
        })();
        match result {
            Ok(identity) => return Ok((identity, next_logical_request)),
            Err(mrml_gitd::GitdTlsRefreshError::Identity(
                mrml_gitd::GitdIdentityValidationError::Algorithm,
            )) => return Err(()),
            Err(error) => {
                failures = failures.saturating_add(1);
                let hard = !matches!(error, mrml_gitd::GitdTlsRefreshError::Channel);
                let delay = certd_retry_delay_millis(failures, hard);
                eprintln!(
                    "component=mrml-gitd event=startup_identity_wait category={} consecutive_failures={} backoff_millis={}",
                    if hard { "invalid_identity" } else { "channel" },
                    failures,
                    delay
                );
                sleep_interruptibly(&TERMINATION_SIGNALLED, delay);
            }
        }
    }
}

fn validate_hosted_identity(
    snapshot: mrml_gitd::GitdIdentitySnapshot,
) -> Result<mrml_gitd::ValidatedGitdIdentity, mrml_gitd::GitdIdentityValidationError> {
    validate_identity_snapshot(snapshot, None).inspect_err(|error| {
        if *error == mrml_gitd::GitdIdentityValidationError::Algorithm {
            eprintln!("mrml-gitd: TLS identity requires a bound RSA-3072 or P-384 leaf and its matching signature scheme. Use the verified RSA migration predecessor for an existing P-256 identity.");
        }
    })
}

fn operational_event(event: &'static str) {
    eprintln!("component=mrml-gitd event={event}");
}

static TERMINATION_SIGNALLED: AtomicBool = AtomicBool::new(false);

struct TerminationSignals;

impl TerminationSignals {
    fn install() -> Result<Self, ()> {
        const SIGINT: i32 = 2;
        const SIGTERM: i32 = 15;
        const SIG_ERR: usize = usize::MAX;
        TERMINATION_SIGNALLED.store(false, Ordering::Release);
        let handler = termination_signal_handler as *const () as usize;
        if unsafe { signal(SIGINT, handler) } == SIG_ERR
            || unsafe { signal(SIGTERM, handler) } == SIG_ERR
            || unsafe { siginterrupt(SIGINT, 1) } != 0
            || unsafe { siginterrupt(SIGTERM, 1) } != 0
        {
            return Err(());
        }
        Ok(Self)
    }
}

extern "C" fn termination_signal_handler(signal_number: i32) {
    if matches!(signal_number, 2 | 15) {
        TERMINATION_SIGNALLED.store(true, Ordering::Release);
    }
}

unsafe extern "C" {
    fn signal(signal_number: i32, handler: usize) -> usize;
    fn siginterrupt(signal_number: i32, interrupt: i32) -> i32;
}

fn parse_peer(uid: &str, gid: &str) -> Result<AuthorityPeer, ()> {
    let peer = AuthorityPeer {
        uid: uid.parse().map_err(|_| ())?,
        gid: gid.parse().map_err(|_| ())?,
    };
    if peer.uid == 0 || peer.gid == 0 {
        return Err(());
    }
    Ok(peer)
}

fn parse_signer_identity(input: &str) -> Result<[u8; 64], ()> {
    if input.len() != 128 || !input.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(());
    }
    let mut output = [0u8; 64];
    for (index, destination) in output.iter_mut().enumerate() {
        *destination =
            (hex(input.as_bytes()[index * 2])? << 4) | hex(input.as_bytes()[index * 2 + 1])?;
    }
    if output == [0; 64] {
        return Err(());
    }
    Ok(output)
}

fn hex(value: u8) -> Result<u8, ()> {
    match value {
        b'0'..=b'9' => Ok(value - b'0'),
        b'a'..=b'f' => Ok(value - b'a' + 10),
        b'A'..=b'F' => Ok(value - b'A' + 10),
        _ => Err(()),
    }
}

fn reserve_request_id_leases(
    state_root: &Path,
    expected_owner: u32,
    authority_floor: u64,
    certd_floor: u64,
) -> Result<((u64, u64), (u64, u64)), ()> {
    if !state_root.is_absolute() || authority_floor == 0 || certd_floor == 0 {
        return Err(());
    }
    let directory =
        DirectoryCapability::open_root(state_root.to_str().ok_or(())?).map_err(|_| ())?;
    reserve_request_id_leases_capability(&directory, expected_owner, authority_floor, certd_floor)
}

fn reserve_request_id_leases_capability(
    directory: &DirectoryCapability,
    expected_owner: u32,
    authority_floor: u64,
    certd_floor: u64,
) -> Result<((u64, u64), (u64, u64)), ()> {
    let metadata = directory.metadata().map_err(|_| ())?;
    if metadata.uid != expected_owner || metadata.mode & 0o077 != 0 {
        return Err(());
    }
    // The directory lock serializes every cooperating Gitd process while both
    // channel high-water marks are advanced and made durable.
    directory.lock_exclusive().map_err(|_| ())?;
    let authority = reserve_request_id_lease(
        &directory,
        "authority-request-id.v1",
        expected_owner,
        authority_floor,
    )?;
    let certd = reserve_request_id_lease(
        &directory,
        "certd-request-id.v1",
        expected_owner,
        certd_floor,
    )?;
    directory.sync().map_err(|_| ())?;
    Ok((authority, certd))
}

fn reserve_request_id_lease(
    state_root: &DirectoryCapability,
    name: &str,
    expected_owner: u32,
    configured_floor: u64,
) -> Result<(u64, u64), ()> {
    let persisted = match state_root.open_regular(name) {
        Ok(file) => read_request_id_high_watermark_file(file, expected_owner)?,
        Err(_)
            if state_root
                .read_directory()
                .map_err(|_| ())?
                .iter()
                .any(|entry| entry.name.as_str() == name) =>
        {
            return Err(());
        }
        Err(_) => configured_floor,
    };
    let start = persisted.max(configured_floor);
    let next = start.checked_add(REQUEST_ID_LEASE_SIZE).ok_or(())?;
    let temporary = format!(".{name}.{}.tmp", std::process::id());
    let result = (|| {
        let mut file = state_root
            .create_new_file(&temporary, 0o600)
            .map_err(|_| ())?;
        file.write_all(format!("{next}\n").as_bytes())
            .map_err(|_| ())?;
        file.sync().map_err(|_| ())?;
        state_root.rename_child(&temporary, name).map_err(|_| ())?;
        Ok(())
    })();
    if result.is_err() {
        let _ = state_root.remove_file(&temporary);
    }
    result?;
    Ok((start, next))
}

#[cfg(test)]
fn read_request_id_high_watermark(path: &Path, expected_owner: u32) -> Result<u64, ()> {
    let parent = path.parent().ok_or(())?;
    let name = path.file_name().and_then(|name| name.to_str()).ok_or(())?;
    let directory = DirectoryCapability::open_root(parent.to_str().ok_or(())?).map_err(|_| ())?;
    let file = directory.open_regular(name).map_err(|_| ())?;
    read_request_id_high_watermark_file(file, expected_owner)
}

fn read_request_id_high_watermark_file(
    mut file: mrml_runtime::File,
    expected_owner: u32,
) -> Result<u64, ()> {
    let metadata = file.metadata().map_err(|_| ())?;
    let length = file.len().map_err(|_| ())?;
    if metadata.links != 1
        || metadata.uid != expected_owner
        || metadata.mode & 0o777 != 0o600
        || length == 0
        || length > 21
    {
        return Err(());
    }
    let mut encoded = vec![0; length as usize];
    file.read_exact(&mut encoded).map_err(|_| ())?;
    let encoded = core::str::from_utf8(&encoded).map_err(|_| ())?;
    let value = encoded.strip_suffix('\n').ok_or(())?;
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(());
    }
    let value = value.parse::<u64>().map_err(|_| ())?;
    (value != 0).then_some(value).ok_or(())
}

fn read_capability(path: &str, expected_owner: u32) -> Result<Vec<u8>, ()> {
    let path = Path::new(path);
    let parent = path.parent().ok_or(())?;
    let name = path.file_name().and_then(|name| name.to_str()).ok_or(())?;
    let directory = DirectoryCapability::open_root(parent.to_str().ok_or(())?).map_err(|_| ())?;
    read_capability_from(&directory, name, expected_owner)
}

fn read_capability_from(
    directory: &DirectoryCapability,
    name: &str,
    expected_owner: u32,
) -> Result<Vec<u8>, ()> {
    let mut file = directory.open_regular(name).map_err(|_| ())?;
    let metadata = file.metadata().map_err(|_| ())?;
    let length = file.len().map_err(|_| ())?;
    let mode = metadata.mode & 0o777;
    if metadata.links != 1
        || metadata.uid != expected_owner
        || !matches!(mode, 0o400 | 0o440 | 0o600)
        || length != 32
    {
        return Err(());
    }
    let mut bytes = vec![0u8; 32];
    file.read_exact(&mut bytes).map_err(|_| ())?;
    Ok(bytes)
}

fn read_public_file(
    path: &str,
    expected_owner: u32,
    minimum: usize,
    maximum: usize,
) -> Result<Vec<u8>, ()> {
    let path = Path::new(path);
    let parent = path.parent().ok_or(())?;
    let name = path.file_name().and_then(|name| name.to_str()).ok_or(())?;
    let directory = DirectoryCapability::open_root(parent.to_str().ok_or(())?).map_err(|_| ())?;
    read_public_file_from(&directory, name, expected_owner, minimum, maximum)
}

fn read_public_file_from(
    directory: &DirectoryCapability,
    name: &str,
    expected_owner: u32,
    minimum: usize,
    maximum: usize,
) -> Result<Vec<u8>, ()> {
    let mut file = directory.open_regular(name).map_err(|_| ())?;
    let metadata = file.metadata().map_err(|_| ())?;
    let length = file.len().map_err(|_| ())?;
    if minimum == 0
        || minimum > maximum
        || metadata.links != 1
        || metadata.uid != expected_owner
        || metadata.mode & 0o777 != 0o444
        || length < minimum as u64
        || length > maximum as u64
    {
        return Err(());
    }
    let mut bytes = vec![0; length as usize];
    file.read_exact(&mut bytes).map_err(|_| ())?;
    Ok(bytes)
}

fn read_key(path: &Path, expected_owner: u32) -> Result<[u8; 32], ()> {
    let path = path.to_str().ok_or(())?;
    let mut bytes = read_capability(path, expected_owner)?;
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    erase_secret_bytes(&mut bytes);
    Ok(key)
}

fn load_authority_capability(path: &Path, expected_owner: u32) -> Result<AuthorityCapability, ()> {
    let mut key = read_key(path, expected_owner)?;
    let capability = AuthorityCapability::new(key).map_err(|_| ());
    erase_secret_bytes(&mut key);
    capability
}

fn load_certd_capability(path: &Path, expected_owner: u32) -> Result<CertdChannelCapability, ()> {
    let mut key = read_key(path, expected_owner)?;
    let capability = CertdChannelCapability::new(key).map_err(|_| ());
    erase_secret_bytes(&mut key);
    capability
}

#[cfg(test)]
mod tests {
    #[test]
    fn certificate_poll_interval_subtracts_real_wait_and_is_interruptible() {
        use std::time::{Duration, Instant};
        let stop = super::AtomicBool::new(false);
        let start = Instant::now();
        mrml_gitd::wait_for_certificate_poll(&stop, start - Duration::from_secs(1));
        assert!(start.elapsed() < Duration::from_millis(500));
        stop.store(true, super::Ordering::Release);
        mrml_gitd::wait_for_certificate_poll(&stop, Instant::now());
        assert!(start.elapsed() < Duration::from_millis(500));
    }

    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn probe_distinguishes_same_tip_head_switch_from_unavailable_selection() {
        const TIP: &str = "1111111111111111111111111111111111111111";
        let selected = MirrorSelection {
            generation: 7,
            head: mrml_git::FullRefName::parse("refs/heads/main").unwrap(),
            tip: mrml_git_core::ObjectId::parse_for(mrml_git_core::ObjectFormat::Sha1, TIP)
                .unwrap()
                .to_hex(),
        };
        let original = Some((
            OsStr::new("7"),
            OsStr::new("refs/heads/main"),
            OsStr::new(TIP),
        ));
        let switched = Some((
            OsStr::new("7"),
            OsStr::new("refs/heads/standby"),
            OsStr::new(TIP),
        ));

        assert_eq!(
            mirror_probe_report(Some(&selected), switched),
            ("mirror-check-v1 result=expectation-mismatch".to_owned(), 2),
        );
        assert_eq!(
            mirror_probe_report(None, switched),
            ("mirror-check-v1 result=unavailable".to_owned(), 1),
        );
        assert_eq!(
            mirror_probe_report(Some(&selected), original),
            (
                format!("mirror-check-v1 result=ready generation=7 head=refs/heads/main tip={TIP}"),
                0,
            ),
        );
    }

    #[test]
    fn local_mirror_check_keeps_private_failure_before_probe_reporting() {
        let changed = mrml_git::RepositoryError::CheckpointChanged;
        let unrelated = std::io::Error::new(std::io::ErrorKind::NotFound, changed.to_string());
        let cases: [(Box<dyn std::error::Error>, MirrorCheckFailure); 2] = [
            (changed.into(), MirrorCheckFailure::RepositoryCheckpointChanged),
            (unrelated.into(), MirrorCheckFailure::VerificationUnavailable),
        ];

        for (error, expected) in cases {
            let legacy_reason = error.to_string();
            let mut reported = None;
            let selection = mirror_selection_from_check(Err(error), |error| {
                reported = Some(error.to_string());
            });

            assert_eq!(selection.as_ref().err(), Some(&expected));
            assert_eq!(reported.as_deref(), Some(legacy_reason.as_str()));
            assert_eq!(
                mirror_probe_report(selection.as_ref().ok(), None),
                ("mirror-check-v1 result=unavailable".to_owned(), 1),
            );
        }
    }

    #[test]
    fn certd_retry_backoff_is_jittered_bounded_and_hard_failures_are_slower() {
        assert_eq!(certd_retry_delay_with_jitter(1, false, 0), 250);
        assert_eq!(certd_retry_delay_with_jitter(2, false, 0), 500);
        assert!(certd_retry_delay_with_jitter(2, false, u16::MAX) >= 500);
        assert_eq!(certd_retry_delay_with_jitter(1, true, 0), 5_000);
        assert_eq!(certd_retry_delay_with_jitter(32, false, u16::MAX), 30_000);
        assert_eq!(certd_retry_delay_with_jitter(32, true, u16::MAX), 30_000);
    }

    fn request_sequence_root(label: &str) -> (std::path::PathBuf, u32) {
        let root = std::env::temp_dir().join(format!(
            "mrml-gitd-request-sequence-{label}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&root).unwrap());
        (root, uid)
    }

    #[test]
    fn request_id_leases_advance_durably_across_restarts() {
        let (root, uid) = request_sequence_root("restart");
        assert_eq!(
            reserve_request_id_leases(&root, uid, 7, 11),
            Ok((
                (7, 7 + REQUEST_ID_LEASE_SIZE),
                (11, 11 + REQUEST_ID_LEASE_SIZE)
            ))
        );
        assert_eq!(
            reserve_request_id_leases(&root, uid, 7, 11),
            Ok((
                (7 + REQUEST_ID_LEASE_SIZE, 7 + 2 * REQUEST_ID_LEASE_SIZE),
                (11 + REQUEST_ID_LEASE_SIZE, 11 + 2 * REQUEST_ID_LEASE_SIZE)
            ))
        );
        assert_eq!(
            read_request_id_high_watermark(&root.join("authority-request-id.v1"), uid),
            Ok(7 + 2 * REQUEST_ID_LEASE_SIZE)
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn request_id_leases_fail_closed_on_corrupt_or_linked_state() {
        let (root, uid) = request_sequence_root("invalid");
        let authority = root.join("authority-request-id.v1");
        std::fs::write(&authority, b"not-a-number\n").unwrap();
        std::fs::set_permissions(&authority, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(reserve_request_id_leases(&root, uid, 1, 1).is_err());
        std::fs::remove_file(&authority).unwrap();
        let target = root.join("target");
        std::fs::write(&target, b"9\n").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&target, &authority).unwrap();
        assert!(reserve_request_id_leases(&root, uid, 1, 1).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn request_id_leases_remain_bound_to_retained_state_root() {
        let (root, uid) = request_sequence_root("retained");
        let retained = DirectoryCapability::open_root(root.to_str().unwrap()).unwrap();
        let displaced = root.with_extension("displaced");
        let _ = std::fs::remove_dir_all(&displaced);
        std::fs::rename(&root, &displaced).unwrap();
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

        assert_eq!(
            reserve_request_id_leases_capability(&retained, uid, 17, 19),
            Ok((
                (17, 17 + REQUEST_ID_LEASE_SIZE),
                (19, 19 + REQUEST_ID_LEASE_SIZE)
            ))
        );
        assert!(displaced.join("authority-request-id.v1").is_file());
        assert!(displaced.join("certd-request-id.v1").is_file());
        assert!(!root.join("authority-request-id.v1").exists());
        assert!(!root.join("certd-request-id.v1").exists());

        std::fs::remove_dir_all(root).unwrap();
        std::fs::remove_dir_all(displaced).unwrap();
    }

    #[test]
    fn gitd_capability_copy_requires_its_local_file_owner() {
        let root = std::env::temp_dir().join(format!(
            "mrml-gitd-local-capability-owner-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir(&root).unwrap();
        let capability = root.join("channel.cap");
        std::fs::write(&capability, [0x51u8; 32]).unwrap();
        std::fs::set_permissions(&capability, std::fs::Permissions::from_mode(0o400)).unwrap();
        let gitd_uid =
            std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&capability).unwrap());
        assert!(load_certd_capability(&capability, gitd_uid).is_ok());
        assert!(load_certd_capability(&capability, gitd_uid.saturating_add(1)).is_err());
        std::fs::remove_file(capability).unwrap();
        std::fs::remove_dir(root).unwrap();
    }

    #[test]
    fn bootstrap_public_file_requires_exact_read_only_regular_file() {
        let root =
            std::env::temp_dir().join(format!("mrml-gitd-public-key-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir(&root).unwrap();
        let key = root.join("public.key");
        std::fs::write(&key, [7u8; 32]).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o444)).unwrap();
        let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&key).unwrap());
        assert_eq!(
            read_public_file(key.to_str().unwrap(), uid, 32, 32).unwrap(),
            [7; 32]
        );
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_public_file(key.to_str().unwrap(), uid, 32, 32).is_err());
        let link = root.join("link.key");
        symlink(&key, &link).unwrap();
        assert!(read_public_file(link.to_str().unwrap(), uid, 1, 32).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn bootstrap_files_remain_bound_to_retained_parent_directory() {
        let root = std::env::temp_dir().join(format!(
            "mrml-gitd-bootstrap-retained-{}",
            std::process::id()
        ));
        let displaced = root.with_extension("displaced");
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&displaced);
        std::fs::create_dir(&root).unwrap();
        let capability = root.join("channel.cap");
        let public = root.join("public.key");
        std::fs::write(&capability, [0x71; 32]).unwrap();
        std::fs::set_permissions(&capability, std::fs::Permissions::from_mode(0o400)).unwrap();
        std::fs::write(&public, [0x72; 32]).unwrap();
        std::fs::set_permissions(&public, std::fs::Permissions::from_mode(0o444)).unwrap();
        let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&capability).unwrap());
        let retained = DirectoryCapability::open_root(root.to_str().unwrap()).unwrap();
        std::fs::rename(&root, &displaced).unwrap();
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("channel.cap"), [0x81; 32]).unwrap();
        std::fs::write(root.join("public.key"), [0x82; 32]).unwrap();

        assert_eq!(
            read_capability_from(&retained, "channel.cap", uid),
            Ok(vec![0x71; 32])
        );
        assert_eq!(
            read_public_file_from(&retained, "public.key", uid, 32, 32),
            Ok(vec![0x72; 32])
        );

        std::fs::remove_dir_all(root).unwrap();
        std::fs::remove_dir_all(displaced).unwrap();
    }
}
