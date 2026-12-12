use crate::GitdConfig;
use crate::mirror_read::{Result, check_active_snapshot, checked_snapshot_refs};
use mrml_crypto::{Sha256, erase_secret_bytes, hmac_sha256};
use mrml_git::{Commit, GitSignatureFormat, Repository, RepositoryError};
use mrml_git_core::{ObjectFormat, ObjectId, ObjectKind};
use mrml_runtime::DirectoryCapability;
use mrml_ssh::P521GitPublicKey;
use std::collections::HashSet;
use std::path::Path;

pub const MIRROR_FRONTIER_FILE: &str = "verified.commits.p521";
const MAX_REACHABLE_OBJECTS: usize = 16_384;
const MAX_GRAPH_BYTES: usize = 64 * 1024 * 1024;

pub(crate) struct MirrorCommitPolicy {
    signer: P521GitPublicKey,
    signer_pin: [u8; 32],
    genesis_tip: Option<ObjectId>,
    frontier_key: [u8; 32],
    export: String,
}

impl Drop for MirrorCommitPolicy {
    fn drop(&mut self) {
        erase_secret_bytes(&mut self.frontier_key);
    }
}

impl MirrorCommitPolicy {
    pub(crate) fn load(config: &GitdConfig) -> Result<Option<Self>> {
        let Some(policy) = &config.mirror_p521 else {
            return Ok(None);
        };
        let (_, root, _) = config.mirror.as_ref().ok_or("mirror is not configured")?;
        let export = root.to_str().ok_or("invalid mirror root")?.to_owned();
        let mut file = open_policy_file(&policy.key, config.gitd_uid, &[0o444])?;
        let mut bytes = [0; 256];
        let length = usize::try_from(file.len()?)?;
        let public_key = bytes.get_mut(..length).ok_or("P-521 key exceeds size limit")?;
        file.read_exact(public_key)?;
        if file.read(&mut [0])? != 0 || Sha256::digest(public_key) != policy.key_sha256 {
            return Err("P-521 key does not match the configured pin".into());
        }
        let signer = P521GitPublicKey::parse(std::str::from_utf8(public_key)?)
            .map_err(|_| "invalid pinned P-521 public key")?;
        let mut file = open_policy_file(&policy.frontier_key, config.gitd_uid, &[0o400, 0o600])?;
        let mut loaded = Self {
            signer,
            signer_pin: policy.key_sha256,
            genesis_tip: policy.genesis_tip,
            frontier_key: [0; 32],
            export,
        };
        if file.len()? != 32 {
            return Err("invalid mirror frontier key size".into());
        }
        file.read_exact(&mut loaded.frontier_key)?;
        if file.read(&mut [0])? != 0 || loaded.frontier_key == [0; 32] {
            return Err("invalid mirror frontier key".into());
        }
        Ok(Some(loaded))
    }

    fn seal(&self, statement: &str) -> [u8; 32] {
        // The statement binds the repository, format, generation and exact pack,
        // refs and HEAD. The export path prevents sharing a frontier across roots.
        // Keep the unpinned v1 encoding intact. A pinned receipt carries
        // its original authorization forward even when later tips advance.
        let (domain, genesis): (&[u8], &[u8]) = match &self.genesis_tip {
            Some(tip) => (b"MRML Gitd P-521 frontier v2\0", tip.as_bytes()),
            None => (b"MRML Gitd P-521 frontier v1\0", &[]),
        };
        hmac_sha256(&self.frontier_key, &[
            domain,
            &(self.export.len() as u64).to_be_bytes(),
            self.export.as_bytes(),
            &self.signer_pin,
            genesis,
            &Sha256::digest(statement.as_bytes()),
        ])
    }

    pub(crate) fn check_frontier(&self, directory: &DirectoryCapability, statement: &str) -> Result<()> {
        let mut file = directory.try_open_regular(MIRROR_FRONTIER_FILE)?
            .ok_or("missing authenticated P-521 frontier")?;
        let mut actual = [0; 32];
        file.read_exact(&mut actual)?;
        let difference = self.seal(statement).iter().zip(actual)
            .fold(0, |difference, (expected, actual)| difference | (expected ^ actual));
        if file.read(&mut [0])? != 0 || difference != 0 {
            return Err("P-521 frontier authentication failed".into());
        }
        Ok(())
    }
}

fn open_policy_file(path: &Path, uid: u32, modes: &[u32]) -> Result<mrml_runtime::File> {
    let parent = path.parent().and_then(Path::to_str).ok_or("invalid mirror policy path")?;
    let name = path.file_name().and_then(|name| name.to_str()).ok_or("invalid mirror policy file")?;
    let file = DirectoryCapability::open_root(parent)?.open_regular(name)?;
    let metadata = file.metadata()?;
    if metadata.uid != uid || metadata.links != 1 || !modes.contains(&(metadata.mode & 0o7777)) {
        return Err("mirror policy file has unexpected owner, mode or link count".into());
    }
    Ok(file)
}

/// Check candidate history while the offline publisher holds its exclusive lock.
/// The resulting receipt has to be durable with the candidate before selection.
pub fn verify_mirror_commit_transition(
    config: &GitdConfig,
    active: Option<u64>,
    generation: u64,
    candidate: &Path,
    statement: &str,
) -> Result<Option<[u8; 32]>> {
    let Some(policy) = MirrorCommitPolicy::load(config)? else {
        return Ok(None);
    };
    let (identity, _, format) = config.mirror.as_ref().ok_or("mirror is not configured")?;
    let admitted = if let Some(generation) = active {
        let previous = check_active_snapshot(config, Some(&policy))?;
        if previous.generation != generation {
            return Err("selected snapshot changed during commit admission".into());
        }
        let repository = Repository::open_sha256_capability(previous.directory)?;
        walk(&repository, previous.refs.iter().map(|(_, id)| *id), &HashSet::new(), None)?
    } else {
        HashSet::new()
    };
    let directory = DirectoryCapability::open_root(candidate.to_str().ok_or("invalid candidate path")?)?;
    let (head, refs) = checked_snapshot_refs(identity, &directory, generation, *format, statement)?;
    if active.is_none()
        && let Some(expected) = policy.genesis_tip
        && !refs.iter().any(|(name, tip)| name == &head && *tip == expected)
    {
        return Err("signed snapshot HEAD does not match the configured P-521 genesis tip".into());
    }
    let repository = Repository::open_sha256_capability(directory)?;
    walk(&repository, refs.iter().map(|(_, id)| *id), &admitted, Some(&policy.signer))?;
    Ok(Some(policy.seal(statement)))
}

fn walk(
    repository: &Repository,
    roots: impl Iterator<Item = ObjectId>,
    admitted: &HashSet<ObjectId>,
    signer: Option<&P521GitPublicKey>,
) -> Result<HashSet<ObjectId>> {
    let mut seen = HashSet::new();
    let mut pending = Vec::new();
    for id in roots {
        enqueue(id, admitted, &mut seen, &mut pending)?;
    }
    let mut remaining_bytes = MAX_GRAPH_BYTES;
    while let Some(id) = pending.pop() {
        let object = repository.read_object(id)?;
        remaining_bytes = remaining_bytes.checked_sub(object.contents.len())
            .ok_or("P-521 commit graph byte budget exhausted")?;
        match object.kind {
            ObjectKind::Commit => {
                if let Some(signer) = signer {
                    repository.verify_commit_signature_with(id, GitSignatureFormat::Ssh, |payload, armor| {
                        signer.verify_git(payload, armor).map_err(|_| RepositoryError::Signing)
                    }).map_err(|_| format!("P-521 commit signature required for {id}"))?;
                }
                let commit = Commit::parse_with_format(&object.contents, ObjectFormat::Sha256)
                    .map_err(|_| "invalid commit in verified snapshot")?;
                for parent in commit.parents {
                    enqueue(parent, admitted, &mut seen, &mut pending)?;
                }
            }
            ObjectKind::Tag => {
                // Both repositories have already passed complete ref-graph validation.
                let target = std::str::from_utf8(&object.contents)?.lines().next()
                    .and_then(|line| line.strip_prefix("object "))
                    .and_then(|hex| ObjectId::parse_for(ObjectFormat::Sha256, hex))
                    .ok_or("invalid annotated tag in verified snapshot")?;
                enqueue(target, admitted, &mut seen, &mut pending)?;
            }
            ObjectKind::Tree | ObjectKind::Blob => {}
        }
    }
    Ok(seen)
}

fn enqueue(
    id: ObjectId,
    admitted: &HashSet<ObjectId>,
    seen: &mut HashSet<ObjectId>,
    pending: &mut Vec<ObjectId>,
) -> Result<()> {
    if !admitted.contains(&id) && seen.insert(id) {
        if seen.len() > MAX_REACHABLE_OBJECTS {
            return Err("P-521 commit graph object budget exhausted".into());
        }
        pending.push(id);
    }
    Ok(())
}
