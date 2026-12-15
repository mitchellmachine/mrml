use crate::mirror_commit_policy::MirrorCommitPolicy;
use mrml_git_core::{ObjectFormat, ObjectId};
use mrml_gitd_edge::{BackendError, BoundedRead, BoundedWrite, MirrorRead, RepositoryGeneration,
    RepositoryIdentity, SmartGitOperation, SmartGitRequest, SmartGitResponse, WorkBudget};
use mrml_runtime::{DirectoryCapability, Vector};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
    sync::Mutex,
};

pub(crate) type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const MAX_ISSUED_GENERATIONS: usize = 8;

pub(crate) fn read_small(path: &Path, limit: u64) -> Result<String> {
    let mut bytes = String::new();
    File::open(path)?
        .take(limit + 1)
        .read_to_string(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err("input exceeds size limit".into());
    }
    Ok(bytes)
}

pub(crate) fn active_generation(root: &Path) -> Result<Option<u64>> {
    let active = root.join("active");
    let value = match fs::symlink_metadata(&active) {
        Ok(metadata) if metadata.is_file() => read_small(&active, 21)?,
        Ok(_) => return Err("invalid active pointer".into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    parse_generation(&value).map(Some)
}

fn parse_generation(value: &str) -> Result<u64> {
    let generation = value.strip_suffix('\n').ok_or("invalid active pointer")?.parse()?;
    if generation == 0 {
        return Err("invalid active generation".into());
    }
    Ok(generation)
}

fn smart_active(root: &DirectoryCapability) -> Result<Option<u64>> {
    root.try_open_regular("active")?
        .map(|file| parse_generation(&read_capability_text(file, 21)?))
        .transpose()
}

struct Snapshot {
    git: PathBuf,
    pack: Option<[String; 2]>,
}

fn snapshot(root: &Path, generation: u64) -> Result<Snapshot> {
    let directory = root.join(format!("snapshot-{generation}"));
    let manifest = read_small(&directory.join("verified.snapshot"), 2048)?;
    if !manifest.starts_with("MRML Gitd SHA-1 snapshot v1\n") {
        return Err("missing verified mirror provenance".into());
    }
    let git = directory.join(".git");
    let inventory = read_small(&git.join("objects/info/packs"), 128)?;
    let pack = if inventory.is_empty() {
        None
    } else {
        let name = inventory
            .strip_prefix("P pack-")
            .and_then(|name| name.strip_suffix(".pack\n\n"))
            .filter(|name| {
                name.len() == 40 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            })
            .ok_or("invalid snapshot pack inventory")?;
        Some([
            format!("objects/pack/pack-{name}.pack"),
            format!("objects/pack/pack-{name}.idx"),
        ])
    };
    Ok(Snapshot { git, pack })
}

pub(crate) fn open_configured_mirror(
    config: &crate::GitdConfig,
    catalog: &crate::DeploymentCatalog,
) -> Result<Option<HostedMirror>> {
    let Some((identity, root, format)) = &config.mirror else {
        return Ok(None);
    };
    check_catalog(identity, catalog)?;
    let mut mirror = HostedMirror::open(identity.clone(), root.clone(), *format)?;
    mirror.commit_policy = MirrorCommitPolicy::load(config)?;
    if let Some(policy) = &mirror.commit_policy {
        check_active_snapshot(config, Some(policy))?;
    }
    Ok(Some(mirror))
}

pub fn validate_configured_mirror(
    config: &crate::GitdConfig,
    catalog: &crate::DeploymentCatalog,
) -> Result<()> {
    open_configured_mirror(config, catalog).map(|_| ())
}

pub(crate) struct HostedMirror {
    pub(crate) repository: RepositoryIdentity,
    root: PathBuf,
    smart_root: Option<DirectoryCapability>,
    commit_policy: Option<MirrorCommitPolicy>,
    issued: Mutex<BTreeMap<u64, Option<DirectoryCapability>>>,
}

impl HostedMirror {
    pub(crate) fn open(repository: RepositoryIdentity, root: PathBuf, format: ObjectFormat) -> Result<Self> {
        let smart_root = if format == ObjectFormat::Sha256 {
            let capability = DirectoryCapability::open_root(root.to_str().ok_or("invalid mirror root")?)?;
            let generation = smart_active(&capability)?.ok_or("no active snapshot")?;
            let directory = capability.open_directory(&format!("snapshot-{generation}"))?;
            let statement = capability_text(&directory, "verified.snapshot", 2048)?;
            open_smart_snapshot(&repository, &directory, generation, &statement)?;
            Some(capability)
        } else {
            snapshot(&root, active_generation(&root)?.ok_or("no active snapshot")?)?;
            None
        };
        Ok(Self {
            repository,
            root,
            smart_root,
            commit_policy: None,
            issued: Mutex::new(BTreeMap::new()),
        })
    }

    pub(crate) fn uses_smart_git(&self) -> bool {
        self.smart_root.is_some()
    }

    pub(crate) fn issued_smart_generation(&self, generation: RepositoryGeneration) -> std::result::Result<(), BackendError> {
        let issued = self.issued.lock().map_err(|_| BackendError::Storage)?;
        issued.get(&generation.0).and_then(Option::as_ref)
            .map(|_| ())
            .ok_or(BackendError::NotFound)
    }

    pub(crate) fn smart_git(
        &self,
        request: SmartGitRequest,
        input: &mut dyn BoundedRead,
        output: &mut dyn BoundedWrite,
        budget: WorkBudget,
    ) -> std::result::Result<SmartGitResponse, BackendError> {
        use crate::core_adapter::{ReadBridge, WriteBridge, map_error};
        if request.repository != self.repository
            || request.receive_publication.is_some()
            || !matches!(request.operation, SmartGitOperation::Discovery | SmartGitOperation::UploadPack)
        {
            return Err(BackendError::Private);
        }
        let dir = self.issued.lock().map_err(|_| BackendError::Storage)?
            .get(&request.generation.0).and_then(Option::as_ref)
            .ok_or(BackendError::NotFound)?
            .try_clone().map_err(|_| BackendError::Storage)?;
        let mut snapshot = self.open_smart_snapshot(&dir, request.generation.0)
            .map_err(|_| BackendError::Storage)?;
        let budget = mrml_git::WorkBudget {
            max_input_bytes: budget.max_input_bytes,
            max_output_bytes: budget.max_output_bytes,
            max_memory_bytes: budget.max_memory_bytes,
            max_work_units: budget.max_work_units,
        };
        let mut output = WriteBridge(output);
        if request.operation == SmartGitOperation::Discovery {
            let mut protocol = mrml_git::ProtocolBudget::new(budget);
            mrml_git::write_v2_capability_advertisement(&mut output, ObjectFormat::Sha256, &mut protocol)
                .map_err(map_error)?;
            return Ok(SmartGitResponse {
                generation: request.generation,
                bytes_read: 0,
                bytes_written: budget.max_output_bytes - protocol.output_remaining(),
                refs_activated: false,
            });
        }
        let result = snapshot.upload(
            mrml_git::SmartGitRequest {
                repository: mrml_git::RepositoryIdentity::parse(self.repository.as_str()).map_err(map_error)?,
                repository_generation: mrml_git::RepositoryGeneration(request.generation.0),
                object_format: ObjectFormat::Sha256,
                operation: mrml_git::SmartGitOperation::UploadPack,
            },
            &mut ReadBridge(input),
            &mut output,
            budget,
        ).map_err(map_error)?;
        Ok(SmartGitResponse {
            generation: RepositoryGeneration(result.repository_generation.0),
            bytes_read: result.bytes_read,
            bytes_written: result.bytes_written,
            refs_activated: result.refs_activated,
        })
    }

    fn open_smart_snapshot(
        &self,
        directory: &DirectoryCapability,
        generation: u64,
    ) -> Result<mrml_git::ImmutableUploadRepository> {
        let statement = capability_text(directory, "verified.snapshot", 2048)?;
        if let Some(policy) = &self.commit_policy {
            policy.check_frontier(directory, &statement)?;
        }
        open_smart_snapshot(&self.repository, directory, generation, &statement)
    }

    fn redirect(&self, target: &str) -> std::result::Result<MirrorRead, BackendError> {
        let generation = match &self.smart_root {
            Some(root) => smart_active(root),
            None => active_generation(&self.root),
        }
        .map_err(|_| BackendError::Storage)?
        .ok_or(BackendError::NotFound)?;
        if self.smart_root.is_none() {
            snapshot(&self.root, generation).map_err(|_| BackendError::Storage)?;
        }
        let mut issued = self.issued.lock().map_err(|_| BackendError::Storage)?;
        if !issued.contains_key(&generation) {
            if issued.len() == MAX_ISSUED_GENERATIONS {
                return Err(BackendError::StaleGeneration);
            }
            let capability = if let Some(root) = &self.smart_root {
                let dir = root.open_directory(&format!("snapshot-{generation}"))
                    .map_err(|_| BackendError::Storage)?;
                self.open_smart_snapshot(&dir, generation)
                    .map_err(|_| BackendError::Storage)?;
                Some(dir)
            } else {
                None
            };
            issued.insert(generation, capability);
        }
        Ok(MirrorRead::Redirect(mrml_runtime::mrml_format!(
            "/{repo}.git/generation/{generation}/{target}",
            repo = self.repository.as_str()
        )))
    }

    pub(crate) fn read(&self, target: &str) -> std::result::Result<MirrorRead, BackendError> {
        if self.uses_smart_git() {
            return if target == "info/refs?service=git-upload-pack" {
                self.redirect(target)
            } else {
                Err(BackendError::NotFound)
            };
        }
        if matches!(target, "info/refs" | "info/refs?service=git-upload-pack") {
            return self.redirect(target);
        }
        let (id, path) = target
            .strip_prefix("generation/")
            .and_then(|tail| tail.split_once('/'))
            .ok_or(BackendError::NotFound)?;
        let generation: u64 = id.parse().map_err(|_| BackendError::NotFound)?;
        if id != generation.to_string()
            || !self
                .issued
                .lock()
                .map_err(|_| BackendError::Storage)?
                .contains_key(&generation)
        {
            return Err(BackendError::NotFound);
        }
        let snapshot = snapshot(&self.root, generation).map_err(|_| BackendError::Storage)?;
        let file = open_file(&snapshot, Some(path)).ok_or(BackendError::NotFound)?;
        const LIMIT: u64 = 16 * 1024 * 1024;
        let mut bytes = Vec::new();
        file.take(LIMIT + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| BackendError::Storage)?;
        if bytes.len() as u64 > LIMIT {
            return Err(BackendError::ResourceLimit);
        }
        let mut body = Vector::new();
        body.try_extend_from_slice(&bytes)
            .map_err(|_| BackendError::ResourceLimit)?;
        Ok(MirrorRead::Bytes(body))
    }
}

fn capability_text(directory: &DirectoryCapability, path: &str, limit: u64) -> Result<String> {
    let file = directory.try_open_regular(path)?.ok_or("missing snapshot file")?;
    read_capability_text(file, limit)
}

fn read_capability_text(mut file: mrml_runtime::File, limit: u64) -> Result<String> {
    let length = file.len()?;
    if length > limit {
        return Err("snapshot file exceeds size limit".into());
    }
    let mut bytes = vec![0; length as usize];
    file.read_exact(&mut bytes)?;
    if file.read(&mut [0])? != 0 {
        return Err("snapshot file changed while reading".into());
    }
    Ok(String::from_utf8(bytes)?)
}

fn open_smart_snapshot(
    repository: &RepositoryIdentity,
    directory: &DirectoryCapability,
    generation: u64,
    statement: &str,
) -> Result<mrml_git::ImmutableUploadRepository> {
    let (default_branch, refs) =
        checked_snapshot_refs(repository, directory, generation, ObjectFormat::Sha256, statement)?;
    Ok(mrml_git::ImmutableUploadRepository::open(
        mrml_git::RepositoryIdentity::parse(repository.as_str())?,
        mrml_git::RepositoryGeneration(generation),
        directory.try_clone()?,
        default_branch,
        refs,
    )?)
}

/// Checks the retained ref inventory against an already authenticated snapshot statement.
pub fn check_snapshot_ref_inventory(
    repository: &str,
    directory: &DirectoryCapability,
    generation: u64,
    format: ObjectFormat,
    statement: &str,
) -> Result<(mrml_git::FullRefName, Vector<(mrml_git::FullRefName, ObjectId)>)> {
    let identity = RepositoryIdentity::parse(repository).map_err(|_| "invalid snapshot repository identity")?;
    checked_snapshot_refs(&identity, directory, generation, format, statement)
}
pub(crate) fn checked_snapshot_refs(
    repository: &RepositoryIdentity,
    directory: &DirectoryCapability,
    generation: u64,
    format: ObjectFormat,
    statement: &str,
) -> Result<(mrml_git::FullRefName, Vector<(mrml_git::FullRefName, mrml_git_core::ObjectId)>)> {
    use std::fmt::Write as _;
    let label = match format {
        ObjectFormat::Sha1 => "SHA-1",
        ObjectFormat::Sha256 => "SHA-256",
    };
    let prefix = format!("MRML Gitd {label} snapshot v1\nrepository={}\ngeneration={generation}\n", repository.as_str());
    let mut lines = statement.strip_prefix(&prefix).ok_or("invalid snapshot provenance")?.lines();
    let pack_digest = lines.next().and_then(|line| line.strip_prefix("pack-sha256="))
        .ok_or("missing snapshot pack digest")?;
    if pack_digest.len() != 64 || !pack_digest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err("invalid snapshot pack digest".into());
    }
    let git = directory.open_directory(".git")?;
    let head_file = capability_text(&git, "HEAD", 4096)?;
    let head = head_file.strip_prefix("ref: ").ok_or("expected symbolic snapshot HEAD")?;
    let default_branch = mrml_git::FullRefName::parse(head.strip_suffix('\n').ok_or("invalid HEAD")?)?;
    let packed = capability_text(&git, "packed-refs", 1024 * 1024)?;
    let mut refs = Vector::new();
    let mut source_rows = String::with_capacity(packed.len());
    let mut previous = "";
    for line in packed.lines() {
        let (hex, name) = line.split_once(' ').ok_or("invalid packed ref")?;
        let id = mrml_git_core::ObjectId::parse_for(format, hex)
            .ok_or("invalid mirror ref object ID")?;
        if name <= previous || name.starts_with("refs/replace/") || id.is_zero() || hex != id.to_hex().as_str() {
            return Err("noncanonical or out-of-order mirror ref".into());
        }
        previous = name;
        refs.try_push((mrml_git::FullRefName::parse(name)?, id)).map_err(|_| "ref budget exhausted")?;
        writeln!(source_rows, "{name} {hex}")?;
    }
    for (label, bytes) in [("refs-sha256=", source_rows.as_bytes()), ("head-sha256=", head.as_bytes())] {
        let digest: String = mrml_crypto::Sha256::digest(bytes)
            .iter().map(|byte| format!("{byte:02x}")).collect();
        if lines.next().and_then(|line| line.strip_prefix(label)) != Some(digest.as_str()) {
            return Err("snapshot ref or HEAD digest mismatch".into());
        }
    }
    if lines.next().is_some() || !statement.ends_with('\n') {
        return Err("invalid snapshot statement".into());
    }
    Ok((default_branch, refs))
}

/// Builds the canonical snapshot statement over an already computed pack digest.
pub fn snapshot_statement_for_digest(
    repository: &str,
    format: ObjectFormat,
    generation: u64,
    pack_digest: [u8; 32],
    refs: &str,
    head: &str,
) -> String {
    let hex = |digest: [u8; 32]| -> String {
        digest.iter().map(|byte| format!("{byte:02x}")).collect()
    };
    let header = match format {
        ObjectFormat::Sha1 => "MRML Gitd SHA-1 snapshot v1",
        ObjectFormat::Sha256 => "MRML Gitd SHA-256 snapshot v1",
    };
    format!(
        "{header}\nrepository={repository}\ngeneration={generation}\npack-sha256={}\nrefs-sha256={}\nhead-sha256={}\n",
        hex(pack_digest),
        hex(mrml_crypto::Sha256::digest(refs.as_bytes())),
        hex(mrml_crypto::Sha256::digest(head.as_bytes())),
    )
}
pub fn verify_snapshot_statement(statement: &[u8], public_key: &[u8], signature: &[u8]) -> Result<()> {
    use mrml_openpgp::{
        DigestAlgorithmSet, MAX_OPENPGP_PUBLIC_KEY_BYTES, MAX_OPENPGP_SIGNATURE_BYTES,
        VerificationPolicyV6, parse_public_key_v6_ascii, verify_detached_v6_ascii,
    };
    let mut scratch = vec![0; MAX_OPENPGP_PUBLIC_KEY_BYTES.max(MAX_OPENPGP_SIGNATURE_BYTES)];
    let key = parse_public_key_v6_ascii(public_key, &mut scratch)
        .map_err(|_| "invalid pinned mirror signing key")?;
    verify_detached_v6_ascii(
        &key,
        statement,
        signature,
        &VerificationPolicyV6 {
            expected_primary_fingerprint: key.fingerprint(),
            allowed_digests: DigestAlgorithmSet::SHA256_AND_SHA512,
            validation_time: Some(mrml_runtime::unix_time_seconds().ok_or("clock unavailable")?),
            key_not_after: None,
            key_revoked: false,
            enforce_signature_expiration: true,
        },
        &mut scratch,
    )
    .map(|_| ())
    .map_err(|_| "mirror snapshot signature verification failed".into())
}

/// Independently check the active snapshot on disk without opening a listener,
/// accepting a new generation or changing the selected pointer.
pub fn check_configured_mirror(
    config: &crate::GitdConfig,
    catalog: &crate::DeploymentCatalog,
) -> Result<(u64, mrml_git::FullRefName, mrml_git_core::ObjectId)> {
    let (_, _, selected) = check_configured_snapshot(config, catalog)?;
    Ok((selected.generation, selected.head, selected.tip))
}

/// A versioned readout of one verified mirror selection.
pub struct MirrorSelectionMetadata {
    repository: RepositoryIdentity,
    format: ObjectFormat,
    generation: u64,
    head: mrml_git::FullRefName,
    tip: ObjectId,
    statement: String,
}

impl std::fmt::Display for MirrorSelectionMetadata {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            output,
            "mirror-metadata-v1 result=verified repository={} object_format={} generation={} \
             head={} tip={} statement_sha256=",
            self.repository.as_str(),
            self.format.name(),
            self.generation,
            self.head.as_str(),
            self.tip.to_hex(),
        )?;
        for byte in mrml_crypto::Sha256::digest(self.statement.as_bytes()) {
            write!(output, "{byte:02x}")?;
        }
        output.write_str(" durability=unknown capacity-release=not-authorized")
    }
}

/// Reports the exact statement from the same check used by `check_configured_mirror`.
pub fn check_configured_mirror_metadata(
    config: &crate::GitdConfig,
    catalog: &crate::DeploymentCatalog,
) -> Result<MirrorSelectionMetadata> {
    let (repository, format, selected) = check_configured_snapshot(config, catalog)?;
    Ok(MirrorSelectionMetadata {
        repository: repository.clone(),
        format,
        generation: selected.generation,
        head: selected.head,
        tip: selected.tip,
        statement: selected.statement,
    })
}

fn check_configured_snapshot<'a>(
    config: &'a crate::GitdConfig,
    catalog: &crate::DeploymentCatalog,
) -> Result<(&'a RepositoryIdentity, ObjectFormat, CheckedSnapshot)> {
    let (identity, _, format) = config.mirror.as_ref().ok_or("mirror is not configured")?;
    check_catalog(identity, catalog)?;
    let policy = MirrorCommitPolicy::load(config)?;
    let selected = check_active_snapshot(config, policy.as_ref())?;
    Ok((identity, *format, selected))
}

fn check_catalog(identity: &RepositoryIdentity, catalog: &crate::DeploymentCatalog) -> Result<()> {
    if !catalog.repositories.iter().any(|entry| entry.repository.as_str() == identity.as_str()) {
        return Err("mirror repository is absent from the authenticated catalog".into());
    }
    Ok(())
}

pub(crate) struct CheckedSnapshot {
    pub(crate) generation: u64,
    head: mrml_git::FullRefName,
    tip: ObjectId,
    statement: String,
    pub(crate) directory: DirectoryCapability,
    pub(crate) refs: Vector<(mrml_git::FullRefName, ObjectId)>,
}

pub(crate) fn check_active_snapshot(
    config: &crate::GitdConfig,
    policy: Option<&MirrorCommitPolicy>,
) -> Result<CheckedSnapshot> {
    let (identity, root, format) = config.mirror.as_ref().ok_or("mirror is not configured")?;
    if fs::canonicalize(root)? != *root {
        return Err("mirror export must be a canonical directory".into());
    }
    let capability = DirectoryCapability::open_root(root.to_str().ok_or("invalid mirror root")?)?;
    let generation = smart_active(&capability)?.ok_or("no active snapshot")?;
    let name = format!("snapshot-{generation}");
    let directory = capability.open_directory(&name)?;
    let statement = capability_text(&directory, "verified.snapshot", 2048)?;
    if let Some(policy) = policy {
        policy.check_frontier(&directory, &statement)?;
    }
    let public_key = capability_text(
        &directory, "verified.snapshot.key", mrml_openpgp::MAX_OPENPGP_PUBLIC_KEY_BYTES as u64,
    )?;
    let signature = capability_text(
        &directory, "verified.snapshot.sig", mrml_openpgp::MAX_OPENPGP_SIGNATURE_BYTES as u64,
    )?;
    if Some(mrml_crypto::Sha256::digest(public_key.as_bytes())) != config.mirror_key_sha256 {
        return Err("retained snapshot key does not match the configured pin".into());
    }
    verify_snapshot_statement(statement.as_bytes(), public_key.as_bytes(), signature.as_bytes())?;
    let (head, refs) =
        checked_snapshot_refs(identity, &directory, generation, *format, &statement)?;
    let (_, tip) = refs.iter().find(|(name, _)| name == &head).ok_or("snapshot HEAD has no branch")?;
    if !head.as_str().starts_with("refs/heads/") {
        return Err("snapshot HEAD is not a branch".into());
    }
    if *format == ObjectFormat::Sha1 {
        use std::fmt::Write as _;
        let static_snapshot = snapshot(root, generation)?;
        let mut expected = String::new();
        for (name, id) in &refs {
            writeln!(expected, "{}\t{}", id.to_hex(), name.as_str())?;
        }
        if read_small(&static_snapshot.git.join("info/refs"), 1024 * 1024)? != expected {
            return Err("static snapshot refs differ from the signed inventory".into());
        }
    } else {
        mrml_git::Repository::open_sha256_capability(directory.try_clone()?)?;
    }
    let path = root.join(&name);
    if fs::canonicalize(&path)? != path {
        return Err("selected snapshot must be a canonical directory".into());
    }
    let path = path.to_str().ok_or("invalid snapshot path")?;
    let graph_refs = mrml_git::Repository::check_mirror_ref_graph_at(path)?;
    let ((actual_head, actual_tip), graph_refs) =
        graph_refs.split_first().ok_or("snapshot repository has no HEAD")?;
    if actual_head.as_str() != "HEAD" || actual_tip != tip || graph_refs.len() != refs.len()
        || graph_refs.iter().zip(&refs).any(|((name, id), (expected_name, expected_id))| {
            name.as_str() != expected_name.as_str() || id != expected_id
        })
    {
        return Err("snapshot repository refs differ from the signed inventory".into());
    }
    let selected = directory.metadata()?;
    let reopened = capability.open_directory(&name)?.metadata()?;
    if smart_active(&capability)? != Some(generation)
        || (selected.device, selected.inode) != (reopened.device, reopened.inode)
    {
        return Err("selected snapshot changed during check; retry".into());
    }
    Ok(CheckedSnapshot { generation, head, tip: *tip, statement, directory, refs })
}

fn open_file(snapshot: &Snapshot, target: Option<&str>) -> Option<File> {
    let pack = snapshot.pack.as_ref();
    let relative = match target {
        Some("info/refs" | "info/refs?service=git-upload-pack") => Some("info/refs"),
        Some(path @ ("HEAD" | "objects/info/packs")) => Some(path),
        Some(path) if pack.is_some_and(|files| files.iter().any(|file| file == path)) => Some(path),
        Some(path) if pack.is_none() && loose_object_path(path) => Some(path),
        _ => None,
    };
    relative.and_then(|path| File::open(snapshot.git.join(path)).ok())
}

fn loose_object_path(path: &str) -> bool {
    let Some((dir, name)) = path
        .strip_prefix("objects/")
        .and_then(|value| value.split_once('/'))
    else {
        return false;
    };
    dir.len() == 2
        && name.len() == 38
        && dir
            .bytes()
            .chain(name.bytes())
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn mirror_status(root: &Path, repository: &str, format: ObjectFormat) -> Result<Option<u64>> {
    let active = active_generation(root)?;
    if let Some(generation) = active {
        let directory = root.join(format!("snapshot-{generation}"));
        let statement = read_small(&directory.join("verified.snapshot"), 2048)?;
        let header = match format {
            ObjectFormat::Sha1 => "MRML Gitd SHA-1 snapshot v1",
            ObjectFormat::Sha256 => "MRML Gitd SHA-256 snapshot v1",
        };
        let prefix = format!("{header}\nrepository={repository}\ngeneration={generation}\n");
        if !statement.starts_with(&prefix) {
            return Err("selected mirror provenance does not match configuration".into());
        }
        if format == ObjectFormat::Sha1 {
            snapshot(root, generation)?;
        } else {
            let path = directory.to_str().ok_or("non-UTF-8 mirror path")?;
            let directory = mrml_runtime::DirectoryCapability::open_root(path)?;
            mrml_git::Repository::open_sha256_capability(directory)?;
        }
    }
    Ok(active)
}

#[cfg(test)]
#[path = "mirror_smart_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "mirror_inventory_tests.rs"]
mod inventory_tests;

#[cfg(test)]
mod metadata_tests {
    use super::{MirrorSelectionMetadata, snapshot_statement_for_digest};
    use mrml_git::FullRefName;
    use mrml_git_core::{ObjectFormat, ObjectId};
    use mrml_gitd_edge::RepositoryIdentity;

    #[test]
    fn mirror_metadata_v1_reports_exact_selected_statement() {
        let format = ObjectFormat::Sha256;
        let tip = "1111111111111111111111111111111111111111111111111111111111111111";
        let head = "refs/heads/main";
        let statement = snapshot_statement_for_digest(
            "owner/fixture",
            format,
            7,
            [0x22; 32],
            &format!("{head} {tip}\n"),
            &format!("{head}\n"),
        );
        let metadata = MirrorSelectionMetadata {
            repository: RepositoryIdentity::parse("owner/fixture").unwrap(),
            format,
            generation: 7,
            head: FullRefName::parse(head).unwrap(),
            tip: ObjectId::parse_for(format, tip).unwrap(),
            statement,
        };
        assert_eq!(
            format!("{metadata}\n"),
            concat!(
                "mirror-metadata-v1 result=verified repository=owner/fixture object_format=sha256 ",
                "generation=7 head=refs/heads/main ",
                "tip=1111111111111111111111111111111111111111111111111111111111111111 ",
                "statement_sha256=28aea3b81023d259ae61b965766ad4a7fa62644cea50a59115bdd2361b072bdd ",
                "durability=unknown capacity-release=not-authorized\n",
            ),
        );
    }

    #[test]
    fn mirror_metadata_v1_distinguishes_sha1_branches_with_the_same_tip() {
        let format = ObjectFormat::Sha1;
        let expected_tip = "1111111111111111111111111111111111111111";
        let rows = format!("refs/heads/main {expected_tip}\nrefs/heads/standby {expected_tip}\n");
        for (branch, expected_digest) in [
            (
                "refs/heads/main",
                "7cb4e5980d2a814a318dec4d4e57b1b4de3fee17e469fc5b15d36c239849994a",
            ),
            (
                "refs/heads/standby",
                "295bdfac5a80ad215f4b1c87235ac63d702fe147a27ae3a2d7deffdacb1d00a0",
            ),
        ] {
            let head_line = format!("{branch}\n");
            let (head, refs) = crate::parse_snapshot_inventory(format, &rows, &head_line).unwrap();
            let tip = refs.iter().find_map(|(name, id)| (name == &head).then_some(*id)).unwrap();
            let statement =
                snapshot_statement_for_digest("owner/fixture", format, 7, [0x22; 32], &rows, &head_line);
            let metadata = MirrorSelectionMetadata {
                repository: RepositoryIdentity::parse("owner/fixture").unwrap(),
                format,
                generation: 7,
                head,
                tip,
                statement,
            };
            assert_eq!(
                format!("{metadata}\n"),
                format!(
                    "mirror-metadata-v1 result=verified repository=owner/fixture object_format=sha1 \
                     generation=7 head={branch} tip={expected_tip} statement_sha256={expected_digest} \
                     durability=unknown capacity-release=not-authorized\n",
                ),
            );
        }
    }
}
