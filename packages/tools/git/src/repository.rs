#[cfg(feature = "gitd_intake_fixture")]
extern crate std;

#[path = "checkpoint_plan.rs"]
mod checkpoint_plan;
pub use checkpoint_plan::{CheckpointPlan, PlannedCheckpointObject};
#[path = "local_clone_plan.rs"]
mod local_clone_plan;
pub use local_clone_plan::LocalClonePlan;
#[path = "diff_stat.rs"]
mod diff_stat;
#[path = "release_porcelain.rs"]
mod release_porcelain;
pub use release_porcelain::StatusUntracked;
#[path = "review_tar.rs"]
mod review_tar;
#[path = "recovery_log.rs"]
mod recovery_log;
#[cfg(windows)]
#[path = "worktree_list.rs"]
mod worktree_list;
#[cfg(windows)]
#[path = "linked_write.rs"]
mod linked_write;
#[path = "migration.rs"]
pub mod migration;
#[path = "mailbox.rs"]
pub mod mailbox;
#[path = "dual_commit.rs"]
mod dual_commit;
pub(crate) use dual_commit::NOTES;
pub use dual_commit::{DUAL_COMMIT_DOMAIN, DUAL_NOTE_HEADER, dual_commit_binding};

#[cfg(any(test, all(target_os = "linux", feature = "tor_readback_fixture")))]
#[path = "initial_fetch_metadata.rs"]
mod initial_fetch_metadata;
#[cfg(all(target_os = "linux", feature = "tor_readback_fixture"))]
pub use initial_fetch_metadata::{
    InitialFetchMetadata, InitialFetchReadbackError, InitialFetchReadbackEvidence,
    verify_initial_fetch_fixture,
};

use core::{cell::RefCell, fmt};
#[cfg(target_os = "linux")]
use mrml_runtime::{DirectoryCapability, Shared};
use mrml_runtime::{
    File, FileError, Text, Vector, canonical_path, create_dir_all, join_path, parent_path,
    path_exists, path_is_directory, path_is_file, read_directory, read_file_bounded,
    read_file_text_bounded, remove_file, rename_file, sync_directory, write_file,
};
use mrml_ssh::{RsaPrivateKey, RsaPublicKey, sign_sshsig, verify_sshsig};

use crate::{
    Commit, FileDiff, Index, IndexEntry, IndexError, Object, ObjectError, ObjectFormat, ObjectId,
    ObjectKind, PackError, PackObject, TreeEntry, decode_loose_object, encode_loose_object_with_format,
    encode_pack_with_format, parse_pack_with_format, parse_tree_with_format,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FetchPackLimits {
    pub max_pack_bytes: u64,
    pub max_objects: u32,
    pub max_expanded_bytes: u64,
    pub max_individual_bytes: u64,
    pub max_work_units: u64,
}

impl FetchPackLimits {
    pub fn production(max_pack_bytes: u64) -> Result<Self, RepositoryError> {
        if max_pack_bytes == 0 || max_pack_bytes > MAX_PACK_BYTES as u64 {
            return Err(RepositoryError::FileTooLarge);
        }
        Ok(Self {
            max_pack_bytes,
            max_objects: 1_000_000,
            max_expanded_bytes: max_pack_bytes
                .checked_mul(4)
                .ok_or(RepositoryError::FileTooLarge)?,
            max_individual_bytes: MAX_WORKTREE_FILE as u64,
            max_work_units: max_pack_bytes
                .checked_mul(6)
                .ok_or(RepositoryError::FileTooLarge)?,
        })
    }
}


#[cfg(any(test, feature = "gitd_intake_fixture"))]
#[derive(Clone, Copy)]
enum FixtureGraphState {
    Unseen,
    Queued(Option<ObjectKind>),
    Loaded(ObjectKind),
}

#[cfg(feature = "gitd_intake_fixture")]
#[derive(Clone, Copy)]
pub struct FixtureGraphLimits {
    pub objects: usize,
    pub frontier: usize,
    /// Graph read allowance. Fixed-file reads include kind byte and rehash work.
    pub bytes: u64,
}

#[cfg(any(test, feature = "gitd_intake_fixture"))]
#[derive(Debug, Default)]
pub struct FixtureGraphWork {
    pub objects: usize,
    pub peak_frontier: usize,
    pub links_examined: usize,
    #[cfg(feature = "gitd_intake_fixture")]
    pub pack_work_units: u64,
    #[cfg(feature = "gitd_intake_fixture")]
    pub delta_objects: u64,
    #[cfg(feature = "gitd_intake_fixture")]
    pub delta_instructions: u64,
    #[cfg(feature = "gitd_intake_fixture")]
    pub largest_delta_program: u64,
    #[cfg(feature = "gitd_intake_fixture")]
    pub deepest_delta: u8,
    #[cfg(feature = "gitd_intake_fixture")]
    pub decoded_scratch_bytes: u64,
    #[cfg(feature = "gitd_intake_fixture")]
    pub graph_payload_bytes: u64,
    #[cfg(feature = "gitd_intake_fixture")]
    pub graph_read_work_units: u64,
}

#[cfg(any(test, feature = "gitd_intake_fixture"))]
struct FixtureGraphFrontier<'a> {
    entries: &'a [crate::PackIndexEntry],
    states: Vector<FixtureGraphState>,
    pending: Vector<usize>,
    object_limit: usize,
    frontier_limit: usize,
    work: FixtureGraphWork,
}

#[cfg(any(test, feature = "gitd_intake_fixture"))]
impl<'a> FixtureGraphFrontier<'a> {
    fn new(
        entries: &'a [crate::PackIndexEntry],
        object_limit: usize,
        frontier_limit: usize,
    ) -> Result<Self, RepositoryError> {
        if !(1..=MAX_WORKTREE_ENTRIES).contains(&object_limit)
            || !(1..=MAX_WORKTREE_ENTRIES).contains(&frontier_limit)
        {
            return Err(RepositoryError::TooManyFiles);
        }
        let mut states = Vector::new();
        states.try_resize(entries.len(), FixtureGraphState::Unseen)
            .map_err(|_| RepositoryError::TooManyFiles)?;
        Ok(Self {
            entries, states, pending: Vector::new(), object_limit, frontier_limit,
            work: FixtureGraphWork::default(),
        })
    }

    fn queue(&mut self, id: ObjectId, expected: Option<ObjectKind>) -> Result<(), RepositoryError> {
        self.work.links_examined = self.work.links_examined.checked_add(1)
            .ok_or(RepositoryError::TooManyFiles)?;
        let index = self.entries.binary_search_by(|entry| entry.id.as_bytes().cmp(id.as_bytes()))
            .map_err(|_| RepositoryError::ReferenceMissing)?;
        if self.entries[index].id != id {
            return Err(RepositoryError::ReferenceMissing);
        }
        match self.states[index] {
            FixtureGraphState::Loaded(kind) if expected.is_some_and(|wanted| wanted != kind) => {
                Err(RepositoryError::InvalidReference)
            }
            FixtureGraphState::Loaded(_) => Ok(()),
            FixtureGraphState::Queued(queued) => {
                if let (Some(a), Some(b)) = (queued, expected) {
                    if a != b {
                        return Err(RepositoryError::InvalidReference);
                    }
                }
                self.states[index] = FixtureGraphState::Queued(queued.or(expected));
                Ok(())
            }
            FixtureGraphState::Unseen => {
                if self.work.objects >= self.object_limit || self.pending.len() >= self.frontier_limit {
                    return Err(RepositoryError::TooManyFiles);
                }
                self.pending.try_push(index).map_err(|_| RepositoryError::TooManyFiles)?;
                self.states[index] = FixtureGraphState::Queued(expected);
                self.work.objects += 1;
                self.work.peak_frontier = self.work.peak_frontier.max(self.pending.len());
                Ok(())
            }
        }
    }

    fn pop(&mut self) -> Option<(usize, ObjectId)> {
        let index = self.pending.pop()?;
        Some((index, self.entries[index].id))
    }

    fn mark_loaded(&mut self, index: usize, kind: ObjectKind) -> Result<(), RepositoryError> {
        let FixtureGraphState::Queued(expected) = self.states[index] else {
            return Err(RepositoryError::InvalidReference);
        };
        if expected.is_some_and(|wanted| wanted != kind) {
            return Err(RepositoryError::InvalidReference);
        }
        self.states[index] = FixtureGraphState::Loaded(kind);
        Ok(())
    }
}

#[cfg(any(test, feature = "gitd_intake_fixture"))]
struct FilePackImport {
    installed: Vector<ObjectId>,
    #[cfg(any(test, feature = "gitd_intake_fixture"))]
    entries: Vector<crate::PackIndexEntry>,
    #[cfg(any(test, feature = "gitd_intake_fixture"))]
    checksum: ObjectId,
    #[cfg(any(test, feature = "gitd_intake_fixture"))]
    pack: File,
}

/// Structural import result for an already privately staged pack. Its handle
/// identifies the exact file read by validation. Publisher proof is separate.
#[cfg(any(test, feature = "gitd_intake_fixture"))]
pub struct CheckedFilePackImport {
    objects: Vector<ObjectId>,
    format: ObjectFormat,
    checksum: ObjectId,
    index: Vector<u8>,
    pack: File,
}

#[cfg(feature = "gitd_intake_fixture")]
impl CheckedFilePackImport {
    pub fn into_parts(self) -> (ObjectFormat, ObjectId, Vector<ObjectId>, Vector<u8>, File) {
        (self.format, self.checksum, self.objects, self.index, self.pack)
    }
}
const MAX_INDEX_BYTES: usize = 64 * 1024 * 1024;
const MAX_PACK_BYTES: usize = 1024 * 1024 * 1024;
const MAX_FSCK_EXPANSION: usize = 512 * 1024 * 1024;
const MAX_PACKED_REFS_BYTES: usize = 64 * 1024 * 1024;
const MAX_WORKTREE_FILE: usize = 256 * 1024 * 1024;
const MAX_WORKTREE_ENTRIES: usize = 1_000_000;
const MAX_DEPTH: usize = 128;
const MAX_REMOTE_REFS_BYTES: usize = 64 * 1024 * 1024;

fn append_reachable_children(
    object: &Object,
    format: ObjectFormat,
    pending: &mut Vector<ObjectId>,
) -> Result<(), RepositoryError> {
    match object.kind {
        ObjectKind::Commit => {
            let commit = Commit::parse_with_format(&object.contents, format)?;
            pending.push(commit.tree);
            pending.extend(commit.parents.iter().copied());
        }
        ObjectKind::Tree => pending.extend(
            parse_tree_with_format(&object.contents, format)?
                .iter()
                .map(|entry| entry.id),
        ),
        ObjectKind::Tag => {
            let text = core::str::from_utf8(&object.contents)
                .map_err(|_| RepositoryError::InvalidReference)?;
            let target = text
                .lines()
                .find_map(|line| line.strip_prefix("object "))
                .and_then(|value| ObjectId::parse_for(format, value))
                .ok_or(RepositoryError::InvalidReference)?;
            pending.push(target);
        }
        ObjectKind::Blob => {}
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[derive(Clone)]
struct RetainedGitDirectory {
    capability: Shared<DirectoryCapability>,
    device: u64,
    inode: u64,
}

#[cfg(target_os = "linux")]
impl fmt::Debug for RetainedGitDirectory {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RetainedGitDirectory")
            .field("device", &self.device)
            .field("inode", &self.inode)
            .finish()
    }
}

#[cfg(target_os = "linux")]
impl PartialEq for RetainedGitDirectory {
    fn eq(&self, other: &Self) -> bool {
        self.device == other.device && self.inode == other.inode
    }
}

#[cfg(target_os = "linux")]
impl Eq for RetainedGitDirectory {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Repository {
    pub worktree: Text,
    pub git_dir: Text,
    linked_admin: Option<Text>,
    object_format: ObjectFormat,
    pack_cache: RefCell<Vector<PackObject>>,
    fsck_remaining: core::cell::Cell<Option<usize>>,
    #[cfg(target_os = "linux")]
    retained_git: Option<RetainedGitDirectory>,
}

/// Read-only access to the state used by local commit verification.
pub struct LocalCommitVerification<'a> {
    repository: &'a Repository,
}

impl LocalCommitVerification<'_> {
    pub fn worktree(&self) -> &str {
        &self.repository.worktree
    }

    pub fn config_value(&self, section: &str, key: &str) -> Result<Option<Text>, RepositoryError> {
        self.repository.config_value(section, key)
    }

    pub fn is_shallow(&self) -> Result<bool, RepositoryError> {
        self.repository.is_shallow()
    }


    pub fn reachable_commits(&self, start: ObjectId) -> Result<Vector<ObjectId>, RepositoryError> {
        self.repository.reachable_commits(start)
    }

    pub fn log_commit_order(&self, start: ObjectId) -> Result<Vector<ObjectId>, RepositoryError> {
        self.repository.log_commit_order(start)
    }

    pub fn read_object(&self, id: ObjectId) -> Result<Object, RepositoryError> {
        self.repository.read_object(id)
    }

    pub fn verify_commit_signature_with(
        &self,
        id: ObjectId,
        format: GitSignatureFormat,
        verifier: impl FnOnce(&[u8], &str) -> Result<(), RepositoryError>,
    ) -> Result<(), RepositoryError> {
        self.repository.verify_commit_signature_with(id, format, verifier)
    }

    pub fn verify_dual_commit(
        &self,
        id: ObjectId,
        ssh: &mrml_ssh::AllowedSigningKey,
        pq: &[u8; mrml_crypto::ML_DSA_65_PUBLIC_KEY_BYTES],
    ) -> Result<(), RepositoryError> {
        self.repository.verify_dual_commit(id, ssh, pq)
    }
}


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeChangeKind {
    Modified,
    Deleted,
    Untracked,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeChange {
    pub path: Text,
    pub kind: NativeChangeKind,
    pub staged: bool,
    pub unstaged: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlameLine {
    pub commit: ObjectId,
    pub author: Text,
    pub line_number: usize,
    pub text: Text,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MergeOutcome {
    UpToDate,
    FastForward(ObjectId),
    Merged(ObjectId),
    Conflicts(usize),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RebaseOutcome {
    UpToDate,
    Rebased { count: usize, head: ObjectId },
    Conflicts(usize),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GitSignatureFormat {
    OpenPgp,
    Ssh,
}

enum CommitSigning<'a> {
    Single(
        GitSignatureFormat,
        &'a mut dyn FnMut(&[u8]) -> Result<Text, RepositoryError>,
        &'a mut dyn FnMut(&[u8], &str) -> Result<(), RepositoryError>,
    ),
    Hybrid(
        &'a mut dyn FnMut(&[u8]) -> Result<Text, RepositoryError>,
        &'a mut dyn FnMut(&[u8]) -> Result<Text, RepositoryError>,
        &'a mut dyn FnMut(&[u8], &str) -> Result<(), RepositoryError>,
        &'a mut dyn FnMut(&[u8], &str) -> Result<(), RepositoryError>,
    ),
}

impl GitSignatureFormat {
    const fn begin_marker(self) -> &'static str {
        match self {
            Self::OpenPgp => "-----BEGIN PGP SIGNATURE-----",
            Self::Ssh => "-----BEGIN SSH SIGNATURE-----",
        }
    }

    const fn end_marker(self) -> &'static str {
        match self {
            Self::OpenPgp => "-----END PGP SIGNATURE-----",
            Self::Ssh => "-----END SSH SIGNATURE-----",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RepositoryError {
    File(FileError),
    Index(IndexError),
    NotRepository,
    AlreadyExists,
    UnsupportedLayout,
    InvalidStatusUntrackedMode,
    InvalidHead,
    InvalidReference,
    TooManyFiles,
    TooDeep,
    UnsupportedFileType,
    FileTooLarge,
    InvalidWorktreePath,
    ConflictedIndex,
    CheckpointChanged,
    DetachedHead,
    InvalidIdentity,
    ReferenceExists,
    ReferenceMissing,
    CurrentBranch,
    Object(ObjectError),
    Pack(PackError),
    #[cfg(any(test, feature = "gitd_intake_fixture"))]
    ScratchAllocation(mrml_runtime::FileAllocationError),
    WorktreeDirty,
    NoChanges,
    MergeRequired,
    MultipleMergeBases,
    BatchObjectLimit,
    BatchOutputLimit,
    GraphByteBudgetExceeded,
    Signing,
    UnsupportedObjectFormat,
}

#[cfg(any(windows, target_os = "linux"))]
struct VerifiedObjectBatch<T> {
    objects: Vector<(ObjectId, Option<T>)>,
    order: Vector<usize>,
}

/// The checked names and shared decode allowance for one fixed-ID batch.
#[cfg(any(windows, target_os = "linux"))]
struct BatchObjectReader<'repo> {
    repo: &'repo Repository,
    names: (Vector<ObjectId>, Vector<ObjectId>),
    root: Text,
    remaining: usize,
}

#[cfg(any(windows, target_os = "linux"))]
impl<'repo> BatchObjectReader<'repo> {
    fn inventory(repo: &Repository) -> Result<(Vector<ObjectId>, Vector<ObjectId>), RepositoryError> {
        repo.storage_names_with_reader(true, true, |path| {
            mrml_runtime::read_directory_complete(path, 4096)
        })
    }

    fn new(repo: &'repo Repository) -> Result<Self, RepositoryError> {
        Ok(Self {
            repo,
            names: Self::inventory(repo)?,
            root: join_path(&repo.git_dir, "objects"),
            remaining: 64 * 1024 * 1024,
        })
    }

    /// A missing loose ID says nothing about the packed inventory.
    fn read_loose(&mut self, id: ObjectId) -> Result<Option<Object>, RepositoryError> {
        if self.names.0.binary_search_by(|entry| entry.as_bytes().cmp(id.as_bytes())).is_err() {
            return Ok(None);
        }
        self.repo.read_verified_loose_bounded(&self.root, id, &mut self.remaining).map(Some)
    }

    fn finish(
        mut self,
        mut visit_pack: impl FnMut(&[PackObject]) -> Result<(), RepositoryError>,
    ) -> Result<(), RepositoryError> {
        // Verify every pack/index pair even when every requested object was loose.
        for &checksum in &self.names.1 {
            let (objects, _) = self.repo.verified_named_pack_contents(checksum, &mut self.remaining)?;
            visit_pack(&objects)?;
        }
        if Self::inventory(self.repo)? != self.names {
            return Err(RepositoryError::CheckpointChanged);
        }
        Ok(())
    }
}

impl Repository {
    /// Writes a deterministic pack containing every object reachable from
    /// local branches, tags, and HEAD. Existing objects and packs are retained.
    pub fn repack_local(&self) -> Result<crate::LocalRepackResult, RepositoryError> {
        crate::local_repack::repack(self)
    }

    pub fn discover(start: &str) -> Result<Self, RepositoryError> {
        Self::discover_layout(start, false)
    }

    pub fn commit_verification(&self) -> LocalCommitVerification<'_> {
        LocalCommitVerification { repository: self }
    }


    /// Resolve a revision for a local read-only verification operation. Linked
    /// checkouts use their own HEAD and the registered common object store.
    pub fn verify_selected_history_at<T, E>(
        start: &str,
        revision: &str,
        verify: impl FnOnce(&LocalCommitVerification<'_>, ObjectId) -> Result<T, E>,
    ) -> Result<Result<T, E>, RepositoryError> {
        let repo = Self::discover_layout(start, true)?;
        let id = repo.resolve_revision(revision)?;
        Ok(verify(&repo.commit_verification(), id))
    }

    /// Verify one exact local commit using a caller-selected public verifier.
    pub fn verify_exact_commit_at(
        start: &str,
        revision: &str,
        format: GitSignatureFormat,
        verifier: impl FnOnce(&[u8], &str) -> Result<(), RepositoryError>,
    ) -> Result<ObjectId, RepositoryError> {
        for key in [
            c"GIT_DIR", c"GIT_COMMON_DIR", c"GIT_WORK_TREE", c"GIT_IMPLICIT_WORK_TREE",
            c"GIT_CEILING_DIRECTORIES", c"GIT_DISCOVERY_ACROSS_FILESYSTEM", c"GIT_OBJECT_DIRECTORY",
            c"GIT_ALTERNATE_OBJECT_DIRECTORIES", c"GIT_CONFIG", c"GIT_CONFIG_COUNT",
            c"GIT_CONFIG_PARAMETERS", c"GIT_NAMESPACE", c"GIT_REPLACE_REF_BASE", c"GIT_GRAFT_FILE",
            c"GIT_SHALLOW_FILE", c"GIT_CONFIG_SYSTEM",
        ] {
            if mrml_runtime::environment_variable_is_set(key) {
                return Err(RepositoryError::UnsupportedLayout);
            }
        }
        let repo = Self::discover_layout(start, true)?;
        let id = ObjectId::parse_for(repo.object_format, revision)
            .ok_or(RepositoryError::InvalidReference)?;
        repo.verify_commit_signature_with(id, format, verifier)?;
        Ok(id)
    }

    pub fn status_snapshot(start: &str) -> Result<StatusSnapshot, RepositoryError> {
        let repo = Self::discover_layout(start, true)?;
        let branch = repo.current_branch()?;
        let upstream = if repo.linked_admin.is_some() && branch.is_none() {
            None
        } else {
            repo.upstream_status()?
        };
        Ok(StatusSnapshot {
            head: repo.head()?,
            changes: repo.changes()?,
            worktree: repo.worktree,
            branch,
            upstream,
        })
    }

    fn discover_layout(start: &str, _allow_linked_status: bool) -> Result<Self, RepositoryError> {
        let resolved = canonical_path(start)?;
        #[cfg(windows)]
        if _allow_linked_status {
            require_local_worktree_path(&resolved)?;
        }
        let directory = if path_is_directory(&resolved) {
            resolved
        } else {
            parent_path(&resolved)
                .ok_or(RepositoryError::NotRepository)?
                .into()
        };
        Self::discover_from_directory(directory, _allow_linked_status)
    }

    fn discover_from_directory(
        current: Text,
        allow_linked_status: bool,
    ) -> Result<Self, RepositoryError> {
        Self::discover_from_directory_with_policy(current, allow_linked_status, false)
    }

    fn discover_from_directory_with_policy(
        mut current: Text,
        _allow_linked_status: bool,
        stop_at_bare: bool,
    ) -> Result<Self, RepositoryError> {
        #[cfg(windows)]
        if _allow_linked_status {
            require_local_worktree_path(&current)?;
        }
        loop {
            let marker = join_path(&current, ".git");
            if path_is_directory(&marker) {
                let object_format = repository_object_format(&marker)?;
                return Ok(Self {
                    worktree: current,
                    git_dir: marker,
                    linked_admin: None,
                    object_format,
                    pack_cache: RefCell::new(Vector::new()),
            fsck_remaining: core::cell::Cell::new(None),
                    #[cfg(target_os = "linux")]
                    retained_git: None,
                });
            }
            if path_exists(&marker) {
                #[cfg(any(windows, target_os = "linux"))]
                if _allow_linked_status {
                    let (common, admin) = linked_status_directories(&marker)?;
                    return Ok(Self {
                        object_format: repository_object_format(&common)?,
                        worktree: current,
                        git_dir: common,
                        linked_admin: Some(admin),
                        #[cfg(target_os = "linux")]
                        retained_git: None,
                        pack_cache: RefCell::new(Vector::new()),
            fsck_remaining: core::cell::Cell::new(None),
                    });
                }
                return Err(RepositoryError::UnsupportedLayout);
            }
            // The ordinary-worktree query stops at a bare store instead of
            // discovering a different repository above it.
            if stop_at_bare
                && path_is_file(&join_path(&current, "HEAD"))
                && path_is_directory(&join_path(&current, "objects"))
                && path_is_directory(&join_path(&current, "refs"))
            {
                return Err(RepositoryError::UnsupportedLayout);
            }
            let Some(parent) = parent_path(&current) else {
                break;
            };
            if current == parent {
                break;
            }
            current = parent.into();
        }
        Err(RepositoryError::NotRepository)
    }

    pub fn init(path: &str) -> Result<Self, RepositoryError> {
        Self::init_with_format(path, ObjectFormat::Sha1)
    }

    pub fn init_with_format(
        path: &str,
        object_format: ObjectFormat,
    ) -> Result<Self, RepositoryError> {
        create_dir_all(path)?;
        let worktree = canonical_path(path)?;
        let git_dir = join_path(&worktree, ".git");
        if path_exists(&git_dir) {
            return Err(RepositoryError::AlreadyExists);
        }
        create_dir_all(&join_path(&git_dir, "info"))?;
        create_dir_all(&join_path(&git_dir, "objects/info"))?;
        create_dir_all(&join_path(&git_dir, "objects/pack"))?;
        create_dir_all(&join_path(&git_dir, "refs/heads"))?;
        create_dir_all(&join_path(&git_dir, "refs/tags"))?;
        write_file(&join_path(&git_dir, "HEAD"), b"ref: refs/heads/main\n")?;
        let config = initial_repository_config(object_format);
        write_file(&join_path(&git_dir, "config"), config.as_bytes())?;
        write_file(
            &join_path(&git_dir, "description"),
            b"Unnamed MRML repository\n",
        )?;
        Ok(Self {
            worktree,
            git_dir,
            linked_admin: None,
            object_format,
            pack_cache: RefCell::new(Vector::new()),
            fsck_remaining: core::cell::Cell::new(None),
            #[cfg(target_os = "linux")]
            retained_git: None,
        })
    }

    #[cfg(target_os = "linux")]
    pub fn initialize_sha256_capability(
        worktree: DirectoryCapability,
    ) -> Result<Self, RepositoryError> {
        if !worktree
            .read_directory()?
            .iter()
            .all(|entry| entry.name.as_str() != ".git")
        {
            return Err(RepositoryError::AlreadyExists);
        }
        let git = worktree.create_directory(".git", 0o700)?;
        let objects = git.create_directory("objects", 0o700)?;
        objects.create_directory("info", 0o700)?;
        objects.create_directory("pack", 0o700)?;
        let refs = git.create_directory("refs", 0o700)?;
        refs.create_directory("heads", 0o700)?;
        refs.create_directory("tags", 0o700)?;
        write_capability_file(&git, "HEAD", b"ref: refs/heads/main\n")?;
        write_capability_file(
            &git,
            "config",
            b"[extensions]\n\tobjectformat = sha256\n[core]\n\trepositoryformatversion = 1\n\tbare = false\n",
        )?;
        write_capability_file(&git, "description", b"Unnamed MRML repository\n")?;
        objects.sync()?;
        refs.sync()?;
        git.sync()?;
        worktree.sync()?;
        Self::from_git_capability(git, ObjectFormat::Sha256)
    }

    #[cfg(target_os = "linux")]
    pub fn open_sha256_capability(worktree: DirectoryCapability) -> Result<Self, RepositoryError> {
        let git = worktree.open_directory(".git")?;
        let config = read_capability_file(&git, "config", 1024 * 1024)?;
        let config =
            core::str::from_utf8(&config).map_err(|_| RepositoryError::UnsupportedObjectFormat)?;
        let format = parse_repository_object_format(config)?;
        if format != ObjectFormat::Sha256 {
            return Err(RepositoryError::UnsupportedObjectFormat);
        }
        git.open_directory("objects")?.open_directory("pack")?;
        Self::from_git_capability(git, format)
    }

    #[cfg(target_os = "linux")]
    fn from_git_capability(
        git: DirectoryCapability,
        object_format: ObjectFormat,
    ) -> Result<Self, RepositoryError> {
        let metadata = git.metadata()?;
        if metadata.mode & 0o170000 != 0o040000
            || metadata.mode & 0o022 != 0
            || metadata.mode & 0o700 != 0o700
        {
            return Err(RepositoryError::UnsupportedLayout);
        }
        Ok(Self {
            worktree: Text::new(),
            git_dir: Text::new(),
            linked_admin: None,
            object_format,
            pack_cache: RefCell::new(Vector::new()),
            fsck_remaining: core::cell::Cell::new(None),
            retained_git: Some(RetainedGitDirectory {
                capability: Shared::new(git),
                device: metadata.device,
                inode: metadata.inode,
            }),
        })
    }

    pub const fn object_format(&self) -> ObjectFormat {
        self.object_format
    }

    fn worktree_admin(&self) -> &str {
        self.linked_admin.as_deref().unwrap_or(&self.git_dir)
    }

    pub fn current_branch(&self) -> Result<Option<Text>, RepositoryError> {
        Ok(self.symbolic_head()?.and_then(|target| target.strip_prefix("refs/heads/").map(Into::into)))
    }

    /// Produce the root-relative, unquoted path list used to screen review archives.
    pub fn review_tree_names_at(start: &str, revision: &str) -> Result<Text, RepositoryError> {
        let repo = Self::discover_layout(start, true)?;
        if canonical_path(start)? != repo.worktree {
            return Err(RepositoryError::UnsupportedLayout);
        }
        let id = repo.resolve_revision(revision)?;
        let object = repo.read_object(id)?;
        let tree = match object.kind {
            ObjectKind::Tree => id,
            ObjectKind::Commit => Commit::parse_with_format(&object.contents, repo.object_format)?.tree,
            _ => return Err(RepositoryError::InvalidReference),
        };
        let mut names = Text::new();
        let mut budget = MAX_WORKTREE_ENTRIES;
        repo.append_review_names(tree, "", 0, &mut budget, &mut names)?;
        Ok(names)
    }

    fn append_review_names(&self, tree: ObjectId, prefix: &str, depth: usize,
        budget: &mut usize, names: &mut Text) -> Result<(), RepositoryError> {
        if depth > MAX_DEPTH { return Err(RepositoryError::TooDeep); }
        let object = self.read_object(tree)?;
        if object.kind != ObjectKind::Tree { return Err(RepositoryError::InvalidReference); }
        for entry in parse_tree_with_format(&object.contents, self.object_format)? {
            *budget = budget.checked_sub(1).ok_or(RepositoryError::TooManyFiles)?;
            // The review script screens literal paths one per line. Refuse names
            // requiring Git quoting rather than presenting escaped names to grep.
            if !entry.name.bytes().all(|b| matches!(b, 32..=126) && b != b'"')
                || prefix.len() + entry.name.len() > 4096 {
                return Err(RepositoryError::InvalidReference);
            }
            let mut path = mrml_runtime::mrml_format!("{prefix}{}", entry.name);
            match entry.mode {
                0o40000 => {
                    path.push('/');
                    self.append_review_names(entry.id, &path, depth + 1, budget, names)?;
                }
                0o100644 | 0o100755 | 0o120000 | 0o160000 => {
                    if names.len() + path.len() + 1 > MAX_INDEX_BYTES { return Err(RepositoryError::FileTooLarge); }
                    names.push_str(&path);
                    names.push('\n');
                }
                _ => return Err(RepositoryError::UnsupportedFileType),
            }
        }
        Ok(())
    }

    /// Inspect the canonical shallow marker in an admitted checkout's common directory.
    pub fn is_shallow_at(start: &str) -> Result<bool, RepositoryError> {
        #[cfg(any(windows, target_os = "linux"))]
        {
            let (repo, _) = Self::inspect_worktree_layout_at(start, true)?;
            let config = repo.check_worktree_inspection_config()?;
            if config.starts_with(b"\xef\xbb\xbf") || config.contains(&0) {
                return Err(RepositoryError::UnsupportedLayout);
            }

            const MAX_ENTRIES: usize = 4096;
            #[cfg(target_os = "linux")]
            let (file, entries) = {
                let common = DirectoryCapability::open_root(&repo.git_dir)?;
                let file = common.try_open_exact_regular_child("shallow", MAX_ENTRIES)?;
                (file, common.read_directory_complete(MAX_ENTRIES)?)
            };
            #[cfg(windows)]
            let (file, entries) = {
                // Pin the common directory and, when present, retain a plain
                // single-link file without write or delete sharing through the scan.
                let _common = File::pin_directory(&repo.git_dir)?;
                let file = File::try_open_regular(&join_path(&repo.git_dir, "shallow"))?;
                (file, mrml_runtime::read_directory_complete(&repo.git_dir, MAX_ENTRIES)?)
            };
            let mut observed = false;
            for entry in entries.iter().filter(|entry| entry.name.eq_ignore_ascii_case("shallow")) {
                if observed || entry.name != "shallow" || entry.is_directory || entry.is_symlink {
                    return Err(RepositoryError::UnsupportedLayout);
                }
                observed = true;
            }
            let file = match (file, observed) {
                (None, false) => return Ok(false),
                (Some(file), true) => file,
                _ => return Err(RepositoryError::UnsupportedLayout),
            };
            let bytes = read_open_file_bounded(file, MAX_INDEX_BYTES)?;
            let list = core::str::from_utf8(&bytes).map_err(|_| RepositoryError::InvalidReference)?;
            if list.is_empty() || list.lines().any(|line| {
                ObjectId::parse_for(repo.object_format, line)
                    .is_none_or(|id| id.as_bytes().iter().all(|&byte| byte == 0))
            }) {
                return Err(RepositoryError::InvalidReference);
            }
            Ok(true)
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = start;
            Err(RepositoryError::UnsupportedLayout)
        }
    }

    fn is_shallow(&self) -> Result<bool, RepositoryError> {
        for entry in read_directory(&self.git_dir)? {
            if entry.name.eq_ignore_ascii_case("shallow") {
                if entry.name != "shallow" || entry.is_directory || entry.is_symlink {
                    return Err(RepositoryError::UnsupportedLayout);
                }
                let bytes = read_open_file_bounded(File::open_regular(&join_path(&self.git_dir, "shallow"))?, MAX_INDEX_BYTES)?;
                let list = core::str::from_utf8(&bytes).map_err(|_| RepositoryError::InvalidReference)?;
                if list.lines().any(|line| ObjectId::parse_for(self.object_format, line).is_none()) {
                    return Err(RepositoryError::InvalidReference);
                }
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn absolute_git_dir_at(start: &str) -> Result<Text, RepositoryError> {
        Self::git_directory_at(start, false, Some(false))
    }

    /// Reports the root of the selected ordinary checkout.
    pub fn worktree_root_at(start: &str) -> Result<Text, RepositoryError> {
        Self::worktree_root_and_prefix_at(start).map(|(root, _)| root)
    }

    /// Reports the shared metadata directory of an admitted ordinary checkout.
    pub fn absolute_git_common_dir_at(start: &str) -> Result<Text, RepositoryError> {
        let (repo, _) = Self::inspect_worktree_at(start, true)?;
        if repo.git_dir.chars().any(char::is_control) {
            return Err(RepositoryError::UnsupportedLayout);
        }
        Ok(repo.git_dir)
    }

    /// Formats an admitted worktree's private or shared metadata directory.
    pub fn git_directory_at(
        start: &str,
        common: bool,
        relative: Option<bool>,
    ) -> Result<Text, RepositoryError> {
        let (repo, directory) = Self::inspect_worktree_at(start, true)?;
        repo.git_directory_path(&directory, common, relative)
    }

    /// Formats one common and one private directory from the same admitted worktree.
    pub fn git_directory_pair_at(
        start: &str,
        common_first: bool,
        relative: [Option<bool>; 2],
    ) -> Result<[Text; 2], RepositoryError> {
        let (repo, directory) = Self::inspect_worktree_at(start, true)?;
        let first = repo.git_directory_path(&directory, common_first, relative[0])?;
        let second = repo.git_directory_path(&directory, !common_first, relative[1])?;
        Ok([first, second])
    }

    fn git_directory_path(
        &self,
        directory: &str,
        common: bool,
        relative: Option<bool>,
    ) -> Result<Text, RepositoryError> {
        let target = if common { self.git_dir.as_str() } else { self.worktree_admin() };
        let use_relative = relative.unwrap_or(self.linked_admin.is_none() && (common || directory == self.worktree.as_str()));
        Self::format_git_metadata_directory(directory, target, use_relative)
    }

    /// Reports one fixed Git metadata path without opening the selected entry.
    pub fn git_path_at(
        start: &str,
        selector: &str,
        relative: Option<bool>,
    ) -> Result<Text, RepositoryError> {
        let common = match selector {
            "HEAD" | "index" | "logs/HEAD" | "ORIG_HEAD" | "MERGE_HEAD" | "MERGE_MSG" | "MERGE_MODE" | "CHERRY_PICK_HEAD" | "REVERT_HEAD" | "sequencer" => false,
            "config" | "objects" | "refs" | "packed-refs" | "shallow" | "info/exclude" => true,
            _ => return Err(RepositoryError::UnsupportedLayout),
        };
        let (repo, directory) = Self::inspect_worktree_layout_at(start, true)?;
        let config = repo.check_worktree_inspection_config()?;
        if config.starts_with(b"\xef\xbb\xbf") || config.contains(&0) {
            return Err(RepositoryError::UnsupportedLayout);
        }

        let target = if common { repo.git_dir.as_str() } else { repo.worktree_admin() };
        let use_relative = relative.unwrap_or(repo.linked_admin.is_none());
        let mut path = Self::format_git_metadata_directory(&directory, target, use_relative)?;
        path.push('/');
        path.push_str(selector);
        Ok(path)
    }

    fn format_git_metadata_directory(
        directory: &str,
        target: &str,
        use_relative: bool,
    ) -> Result<Text, RepositoryError> {
        if target.chars().chain(directory.chars()).any(char::is_control) {
            return Err(RepositoryError::UnsupportedLayout);
        }
        #[cfg(windows)]
        let target = Text::from(target).replace("\\", "/");
        #[cfg(not(windows))]
        let target = Text::from(target);
        if !use_relative {
            return Ok(target);
        }

        #[cfg(windows)]
        let directory = Text::from(directory).replace("\\", "/");
        #[cfg(windows)]
        let (directory, target) = {
            require_local_worktree_path(&directory)?;
            require_local_worktree_path(&target)?;
            if !directory[..2].eq_ignore_ascii_case(&target[..2]) {
                return Err(RepositoryError::UnsupportedLayout);
            }
            (&directory[3..], &target[3..])
        };
        #[cfg(not(windows))]
        let (directory, target) = (
            directory.strip_prefix('/').ok_or(RepositoryError::UnsupportedLayout)?,
            target.strip_prefix('/').ok_or(RepositoryError::UnsupportedLayout)?,
        );

        // The paths have already passed repository admission. Relativization
        // only formats them, without resolving or reopening a path.
        let from: Vector<_> = directory.split('/').filter(|part| !part.is_empty()).collect();
        let to: Vector<_> = target.split('/').filter(|part| !part.is_empty()).collect();
        if from.iter().chain(to.iter()).any(|part| matches!(*part, "." | "..")) {
            return Err(RepositoryError::UnsupportedLayout);
        }
        let mut shared = 0;
        for (from_part, to_part) in from.iter().zip(to.iter()) {
            if from_part != to_part {
                if cfg!(windows) && from_part.eq_ignore_ascii_case(to_part) {
                    return Err(RepositoryError::UnsupportedLayout);
                }
                break;
            }
            shared += 1;
        }
        let mut path = Text::new();
        for _ in shared..from.len() {
            path.push_str("../");
        }
        for part in &to[shared..] {
            if !path.is_empty() && !path.ends_with('/') {
                path.push('/');
            }
            path.push_str(part);
        }
        if path.ends_with('/') {
            path.pop();
        }
        if path.is_empty() {
            path.push('.');
        }
        Ok(path)
    }

    /// Reports the checkout root and prefix from one admitted worktree.
    pub fn worktree_root_and_prefix_at(start: &str) -> Result<(Text, Text), RepositoryError> {
        let (repo, directory) = Self::inspect_worktree_at(start, true)?;
        if repo.worktree.chars().any(char::is_control) {
            return Err(RepositoryError::UnsupportedLayout);
        }
        let prefix = repo.worktree_prefix(&directory)?;
        Ok((repo.worktree, prefix))
    }

    /// Returns Git's slash-terminated prefix within an admitted worktree.
    pub fn worktree_prefix_at(start: &str) -> Result<Text, RepositoryError> {
        let (repo, directory) = Self::inspect_worktree_at(start, true)?;
        repo.worktree_prefix(&directory)
    }

    fn worktree_prefix(&self, directory: &str) -> Result<Text, RepositoryError> {
        if directory == self.worktree.as_str() {
            return Ok(Text::new());
        }
        let separator = |ch| ch == '/' || (cfg!(windows) && ch == '\\');
        let root = self.worktree.as_str().trim_end_matches(separator);
        let relative = directory.strip_prefix(root)
            .and_then(|suffix| suffix.strip_prefix(separator))
            .filter(|suffix| !suffix.is_empty() && !suffix.chars().any(char::is_control))
            .ok_or(RepositoryError::UnsupportedLayout)?;
        #[cfg(windows)]
        let relative = if self.linked_admin.is_none() {
            // A selected Windows directory may retain a trailing separator.
            let relative = relative.trim_end_matches(separator);
            if relative.is_empty() {
                return Ok(Text::new());
            }
            relative
        } else {
            relative
        };
        #[cfg(windows)]
        let mut prefix = Text::from(relative).replace("\\", "/");
        #[cfg(not(windows))]
        let mut prefix = Text::from(relative);
        prefix.push('/');
        Ok(prefix)
    }

    fn inspect_worktree_at(start: &str, stop_at_bare: bool) -> Result<(Self, Text), RepositoryError> {
        let (repo, directory) = Self::inspect_worktree_layout_at(start, stop_at_bare)?;
        repo.check_worktree_inspection_config()?;
        Ok((repo, directory))
    }

    fn inspect_worktree_layout_at(start: &str, stop_at_bare: bool) -> Result<(Self, Text), RepositoryError> {
        let directory = canonical_path(start)?;
        #[cfg(windows)]
        require_local_worktree_path(&directory)?;
        if !path_is_directory(&directory) {
            return Err(RepositoryError::NotRepository);
        }
        let repo = Self::discover_from_directory_with_policy(directory.clone(), true, stop_at_bare)?;
        let relative = directory.strip_prefix(repo.worktree.as_str())
            .ok_or(RepositoryError::UnsupportedLayout)?;
        if relative.split(['/', '\\']).any(|part| {
            part == ".git" || (cfg!(windows) && part.eq_ignore_ascii_case(".git"))
        }) {
            return Err(RepositoryError::UnsupportedLayout);
        }
        Ok((repo, directory))
    }

    /// Reports the files ref backend of an admitted ordinary or registered worktree.
    pub fn worktree_ref_format_at(start: &str) -> Result<&'static str, RepositoryError> {
        let (repo, _) = Self::inspect_worktree_layout_at(start, true)?;
        let config = repo.check_worktree_inspection_config()?;
        // Git accepts a leading UTF-8 BOM. The checked config parser does not
        // recognize a section header preceded by one.
        if config.starts_with(b"\xef\xbb\xbf") || config.contains(&0) {
            return Err(RepositoryError::UnsupportedLayout);
        }
        // The checked config admits only the objectformat extension. In
        // particular it excludes refstorage and per-worktree configuration.
        Ok("files")
    }

    /// Reports the supported single object format of a discovered worktree.
    pub fn worktree_object_format_at(start: &str) -> Result<ObjectFormat, RepositoryError> {
        let repo = Self::discover_layout(start, true)?;
        repo.check_worktree_inspection_config()?;
        Ok(repo.object_format)
    }

    fn check_worktree_inspection_config(&self) -> Result<Vector<u8>, RepositoryError> {
        let file = File::open_regular(&join_path(&self.git_dir, "config"))?;
        let bytes = read_open_file_bounded(file, 1024 * 1024)?;
        let config = core::str::from_utf8(&bytes).map_err(|_| RepositoryError::UnsupportedLayout)?;
        if config.lines().map(str::trim).any(|line| {
            line.ends_with('\\')
                || line.strip_prefix('[')
                    .and_then(|header| header.trim_start().split([']', ' ', '\t', '.']).next())
                    .is_some_and(|section| {
                        section.eq_ignore_ascii_case("include")
                            || section.eq_ignore_ascii_case("includeif")
                    })
                || line.split(['#', ';']).next().is_some_and(|key| {
                    key.trim_end().eq_ignore_ascii_case("bare")
                        || key.trim_end().eq_ignore_ascii_case("worktree")
                })
        }) || config_text_value(config, "core", "worktree").is_some()
            || config_text_value(config, "core", "bare")
                .is_some_and(|value| !value.eq_ignore_ascii_case("false"))
        {
            return Err(RepositoryError::UnsupportedLayout);
        }
        let format = parse_repository_object_format(config)?;
        if format != self.object_format {
            return Err(RepositoryError::UnsupportedLayout);
        }
        Ok(bytes)
    }

    pub fn verified_revision_at(start: &str, revision: &str) -> Result<ObjectId, RepositoryError> {
        Self::discover_layout(start, true)?.verified_revision(revision)
    }

    /// Resolve a full local object ID to an existing tree, without ref resolution.
    pub fn verified_exact_tree_at(start: &str, revision: &str) -> Result<ObjectId, RepositoryError> {
        let (repo, id) = Self::exact_peel_repository(start, revision)?;
        // The shared walker verifies each tag's declared target type and
        // bounds the entire tag chain to 128 object reads.
        let id = repo.peeled_tag_target(id)?.unwrap_or(id);
        let object = repo.read_object(id)?;
        let (id, object) = match object.kind {
            ObjectKind::Tree => (id, object),
            ObjectKind::Commit => {
                let commit = Commit::parse_with_format(&object.contents, repo.object_format)?;
                (commit.tree, repo.read_object(commit.tree)?)
            }
            _ => return Err(RepositoryError::InvalidReference),
        };
        if object.kind != ObjectKind::Tree {
            return Err(RepositoryError::InvalidReference);
        }
        parse_tree_with_format(&object.contents, repo.object_format)?;
        Ok(id)
    }

    /// Resolve a full local object ID to a blob, following typed annotated tags.
    pub fn verified_exact_blob_at(start: &str, revision: &str) -> Result<ObjectId, RepositoryError> {
        let (repo, id) = Self::exact_peel_repository(start, revision)?;
        let id = repo.peeled_tag_target(id)?.unwrap_or(id);
        if repo.read_object(id)?.kind != ObjectKind::Blob {
            return Err(RepositoryError::InvalidReference);
        }
        Ok(id)
    }

    /// Report the decoded size of an exact blob in an admitted primary checkout.
    pub fn verified_primary_blob_size_at(start: &str, revision: &str) -> Result<usize, RepositoryError> {
        Self::verified_primary_blob_bytes_at(start, revision).map(|bytes| bytes.len())
    }

    /// Read a bounded exact blob from the verified store of an admitted primary checkout.
    pub fn verified_primary_blob_bytes_at(start: &str, revision: &str) -> Result<Vector<u8>, RepositoryError> {
        let (repo, id) = Self::exact_peel_repository(start, revision)?;
        if repo.linked_admin.is_some() || id.is_zero() {
            return Err(RepositoryError::UnsupportedLayout);
        }
        let object = repo.read_object(id)?;
        if object.kind != ObjectKind::Blob {
            return Err(RepositoryError::InvalidReference);
        }
        if object.contents.len() > crate::diff::MAX_DIFF_OUTPUT {
            return Err(RepositoryError::FileTooLarge);
        }
        Ok(object.contents)
    }

    /// Verify one full local object ID without following an annotated tag.
    pub fn verified_exact_object_at(start: &str, revision: &str) -> Result<ObjectId, RepositoryError> {
        let (repo, id) = Self::exact_peel_repository(start, revision)?;
        repo.read_object(id)?;
        Ok(id)
    }

    /// Maximum number of requested rows in an exact object batch.
    pub const EXACT_OBJECT_BATCH_LIMIT: usize = 64;

    /// Verify objects by full ID in request order. Only absence from the complete
    /// loose inventory and all verified pack/index pairs yields None.
    #[cfg(any(windows, target_os = "linux"))]
    pub fn exact_object_metadata_at(
        start: &str,
        revisions: &[&str],
    ) -> Result<Vector<(ObjectId, Option<(ObjectKind, usize)>)>, RepositoryError> {
        let batch = Self::verified_object_batch(start, revisions, |_, kind, bytes| Ok((kind, bytes.len())))?;
        Ok(batch.order.into_iter().map(|slot| batch.objects[slot]).collect())
    }

    /// Return the default Git framing for verified object payloads without text decoding.
    #[cfg(any(windows, target_os = "linux"))]
    pub fn exact_object_batch_bytes_at(
        start: &str, revisions: &[&str], nul: bool,
    ) -> Result<Vector<u8>, RepositoryError> {
        Self::framed_exact_object_batch(start, revisions, nul, None)
    }

    /// Return ordered metadata or raw contents for each verified full ID.
    pub fn exact_object_batch_commands_at(
        start: &str, revisions: &[&str], contents: &[bool],
    ) -> Result<Vector<u8>, RepositoryError> {
        Self::exact_object_batch_commands_framed_at(start, revisions, contents, false)
    }

    /// Return ordered metadata or raw contents with LF or NUL framing.
    pub fn exact_object_batch_commands_framed_at(
        start: &str, revisions: &[&str], contents: &[bool], nul: bool,
    ) -> Result<Vector<u8>, RepositoryError> {
        if revisions.len() != contents.len() {
            return Err(RepositoryError::InvalidReference);
        }
        Self::framed_exact_object_batch(start, revisions, nul, Some(contents))
    }

    fn framed_exact_object_batch(
        start: &str, revisions: &[&str], nul: bool, contents: Option<&[bool]>,
    ) -> Result<Vector<u8>, RepositoryError> {
        const MAX_OBJECT_OUTPUT: usize = 1 << 20;
        const MAX_BATCH_OUTPUT: usize = 4 << 20;
        let mut payload_budget = MAX_BATCH_OUTPUT;
        let batch = Self::verified_object_batch(start, revisions, |id, kind, bytes| {
            let want_payload = contents.is_none_or(|commands| {
                let hex = id.to_hex();
                revisions.iter().zip(commands).any(|(selector, want)| *want && selector.eq_ignore_ascii_case(&hex))
            });
            if !want_payload {
                return Ok((kind, bytes.len(), None));
            }
            if bytes.len() > MAX_OBJECT_OUTPUT {
                return Err(RepositoryError::BatchObjectLimit);
            }
            payload_budget = payload_budget.checked_sub(bytes.len())
                .ok_or(RepositoryError::BatchOutputLimit)?;
            let mut payload = Vector::new();
            payload.try_extend_from_slice(bytes).map_err(|_| RepositoryError::FileTooLarge)?;
            Ok((kind, bytes.len(), Some(payload)))
        })?;

        let terminator = if nul { '\0' } else { '\n' };
        let mut output = Vector::new();
        for (index, (selector, slot)) in revisions.iter().zip(batch.order).enumerate() {
            let (id, object) = &batch.objects[slot];
            let (header, payload) = match object {
                Some((kind, size, bytes)) => (
                    mrml_runtime::mrml_format!("{id} {} {size}{terminator}", kind.name()),
                    if contents.is_none_or(|commands| commands[index]) { bytes.as_deref() } else { None },
                ),
                None => (mrml_runtime::mrml_format!("{selector} missing{terminator}"), None),
            };
            let record_len = header.len() + payload.map_or(0, |bytes| bytes.len() + 1);
            if record_len > MAX_BATCH_OUTPUT.saturating_sub(output.len()) {
                return Err(RepositoryError::BatchOutputLimit);
            }
            output.try_extend_from_slice(header.as_bytes()).map_err(|_| RepositoryError::FileTooLarge)?;
            if let Some(bytes) = payload {
                output.try_extend_from_slice(bytes).map_err(|_| RepositoryError::FileTooLarge)?;
                output.try_extend_from_slice(&[terminator as u8]).map_err(|_| RepositoryError::FileTooLarge)?;
            }
        }
        Ok(output)
    }

    #[cfg(any(windows, target_os = "linux"))]
    fn verified_object_batch<T>(
        start: &str,
        revisions: &[&str],
        mut select: impl FnMut(ObjectId, ObjectKind, &[u8]) -> Result<T, RepositoryError>,
    ) -> Result<VerifiedObjectBatch<T>, RepositoryError> {
        if revisions.len() > Self::EXACT_OBJECT_BATCH_LIMIT {
            return Err(RepositoryError::TooManyFiles);
        }
        let (repo, _) = Self::inspect_worktree_at(start, true)?;
        if repo.linked_admin.is_some() || repo.physical_ref_records(true)?.iter()
            .any(|(name, _)| name.starts_with("refs/replace/"))
        {
            return Err(RepositoryError::UnsupportedLayout);
        }
        // Both vectors are bounded by EXACT_OBJECT_BATCH_LIMIT. The requested
        // order is separate from the result slot for each verified full ID.
        let mut rows = Vector::new();
        let mut order = Vector::new();
        for revision in revisions {
            let id = ObjectId::parse_for(repo.object_format, revision)
                .ok_or(RepositoryError::InvalidReference)?;
            let slot = match rows.iter().position(|(known, _)| *known == id) {
                Some(slot) => slot,
                None => {
                    let slot = rows.len();
                    rows.push((id, None));
                    slot
                }
            };
            order.push(slot);
        }
        let mut reader = BatchObjectReader::new(&repo)?;
        for (id, metadata) in &mut rows {
            if let Some(object) = reader.read_loose(*id)? {
                *metadata = Some(select(*id, object.kind, &object.contents)?);
            }
        }
        reader.finish(|objects| {
            for (id, metadata) in &mut rows {
                if metadata.is_none() {
                    if let Some(object) = objects.iter().find(|object| object.id == *id) {
                        *metadata = Some(select(*id, object.kind, &object.contents)?);
                    }
                }
            }
            Ok(())
        })?;
        Ok(VerifiedObjectBatch { objects: rows, order })
    }

    /// Verify a full local object ID and follow annotated tags to a non-tag.
    pub fn verified_exact_nontag_at(start: &str, revision: &str) -> Result<ObjectId, RepositoryError> {
        let (repo, id) = Self::exact_peel_repository(start, revision)?;
        Ok(repo.peeled_tag_target(id)?.unwrap_or(id))
    }

    fn exact_peel_repository(start: &str, revision: &str) -> Result<(Self, ObjectId), RepositoryError> {
        let (repo, _) = Self::inspect_worktree_at(start, true)?;
        let id = ObjectId::parse_for(repo.object_format, revision)
            .ok_or(RepositoryError::InvalidReference)?;
        repo.storage_names_with_pack_metadata(true, true)?;
        if repo.physical_ref_records(true)?.iter()
            .any(|(name, _)| name.starts_with("refs/replace/"))
        {
            return Err(RepositoryError::UnsupportedLayout);
        }
        repo.fsck_remaining.set(Some(64 * 1024 * 1024));
        Ok((repo, id))
    }

    /// Resolve and verify the complete object ID before choosing its display prefix.
    pub fn verified_short_revision_at(
        start: &str, revision: &str, minimum: Option<usize>,
    ) -> Result<Text, RepositoryError> {
        let name = revision.strip_prefix("refs/").unwrap_or(revision);
        if name.split_once('/').is_some_and(|(namespace, _)| {
            ["worktree", "bisect", "rewritten"]
                .iter()
                .any(|private| namespace.eq_ignore_ascii_case(private))
        }) {
            return Err(RepositoryError::UnsupportedLayout);
        }
        let repo = Self::discover_layout(start, true)?;
        let id = repo.verified_revision(revision)?;
        repo.read_object(id)?;
        let length = minimum.map_or(0, |length| length.max(4));
        let prefixes = repo.ref_display_prefixes(Some(length))?;
        Self::render_ref_id(id, prefixes.as_ref())
    }

    fn verified_revision(&self, revision: &str) -> Result<ObjectId, RepositoryError> {
        if revision == "HEAD^1" {
            let parent = self.resolve_revision(revision)?;
            self.read_commit(parent)?;
            return Ok(parent);
        }
        let tag_only = revision.strip_suffix("^{tag}");
        let (name, commit_only) = match revision.strip_suffix("^{commit}") {
            Some(name) => (name, true),
            None => (tag_only.unwrap_or(revision), false),
        };
        let id = if name == "FETCH_HEAD" {
            let file = File::open_regular(&join_path(self.worktree_admin(), "FETCH_HEAD"))?;
            let bytes = read_open_file_bounded(file, 8192)?;
            let line = core::str::from_utf8(&bytes).map_err(|_| RepositoryError::InvalidReference)?;
            let line = line.strip_suffix('\n').unwrap_or(line);
            let (oid, description) = line.split_once("\t\t").ok_or(RepositoryError::InvalidReference)?;
            if description.is_empty() || description.chars().any(char::is_control) {
                return Err(RepositoryError::InvalidReference);
            }
            let id = ObjectId::parse_for(self.object_format, oid).ok_or(RepositoryError::InvalidReference)?;
            self.read_object(id)?;
            id
        } else if name == "HEAD" || ObjectId::parse_for(self.object_format, name).is_some() {
            self.resolve_revision(name)?
        } else if name.starts_with("refs/") {
            self.read_reference(name)?.ok_or(RepositoryError::ReferenceMissing)?
        } else {
            // Search explicit ref namespaces in Git's precedence order.
            let mut found = None;
            for prefix in ["refs", "refs/tags", "refs/heads", "refs/remotes"] {
                let reference = mrml_runtime::mrml_format!("{prefix}/{name}");
                if let Some(id) = self.read_reference(&reference)? {
                    found = Some(id);
                    break;
                }
            }
            found.ok_or(RepositoryError::ReferenceMissing)?
        };
        if tag_only.is_some() && self.read_object(id)?.kind != ObjectKind::Tag {
            return Err(RepositoryError::InvalidReference);
        }
        if commit_only { self.peel_commit(id) } else { Ok(id) }
    }

    /// Verify the stored target of HEAD or a fully qualified local branch or tag.
    pub fn verified_local_ref_at(
        start: &str,
        reference: &str,
        dereference: bool,
    ) -> Result<Option<(ObjectId, Option<ObjectId>)>, RepositoryError> {
        validate_local_inspection_ref(reference)?;
        Self::discover_layout(start, true)?.verified_local_ref(reference, dereference)
    }

    fn verified_local_ref(
        &self, reference: &str, dereference: bool,
    ) -> Result<Option<(ObjectId, Option<ObjectId>)>, RepositoryError> {
        let id = if reference == "HEAD" {
            self.head()?
        } else {
            self.read_reference(reference)?
        };
        id.map(|id| self.inspect_ref_object(id, dereference).map(|peeled| (id, peeled)))
            .transpose()
    }

    /// Verify and display exact refs in order, returning the first missing ref.
    pub fn show_ref_verification<'a>(
        start: &str,
        references: &[&'a str],
        dereference: bool,
        abbreviation: Option<usize>,
        mut display: impl FnMut(&str, Text, Option<Text>),
    ) -> Result<Option<&'a str>, RepositoryError> {
        let repo = Self::discover_layout(start, true)?;
        let mut prefixes = None;
        for &reference in references {
            validate_local_inspection_ref(reference)?;
            let Some((id, peeled)) = repo.verified_local_ref(reference, dereference)? else {
                return Ok(Some(reference));
            };
            if abbreviation.is_some() && prefixes.is_none() {
                prefixes = repo.ref_display_prefixes(abbreviation)?;
            }
            let id = Self::render_ref_id(id, prefixes.as_ref())?;
            let peeled = peeled.map(|id| Self::render_ref_id(id, prefixes.as_ref())).transpose()?;
            display(reference, id, peeled);
        }
        Ok(None)
    }

    /// Check the exact ref record without dereferencing its object or symbolic target.
    pub fn local_ref_exists_at(start: &str, reference: &str) -> Result<bool, RepositoryError> {
        validate_local_inspection_ref(reference)?;
        let repo = Self::discover_layout(start, true)?;
        if repo.loose_ref_record_exists(reference)? {
            return Ok(true);
        }
        if reference == "HEAD" {
            return Ok(false);
        }
        Ok(repo.inspection_packed_refs()?.iter().any(|(name, _, _)| name == reference))
    }

    pub fn is_fully_qualified_ref(reference: &str) -> bool {
        reference.len() <= 4096 && validate_reference(reference).is_ok()
    }

    /// Inspect ref records without resolving objects. The packed file is read
    /// at most once, and a loose record takes precedence over any packed entry.
    pub fn reference_records_exist_at(
        start: &str,
        references: &[&str],
    ) -> Result<Vector<bool>, RepositoryError> {
        if references.len() > 1024 {
            return Err(RepositoryError::UnsupportedLayout);
        }
        let repo = Self::discover_layout(start, true)?;
        let mut packed = None;
        let mut results = Vector::new();
        for &reference in references {
            if !Self::is_fully_qualified_ref(reference) {
                return Err(RepositoryError::InvalidReference);
            }
            let exists = if repo.loose_ref_record_exists(reference)? {
                true
            } else {
                let records = match &mut packed {
                    Some(records) => records,
                    None => packed.insert(repo.inspection_packed_refs()?),
                };
                records.iter().any(|(name, _, _)| name == reference)
            };
            results.push(exists);
        }
        Ok(results)
    }

    fn loose_ref_record_exists(&self, reference: &str) -> Result<bool, RepositoryError> {
        let directory = if reference == "HEAD" {
            self.worktree_admin()
        } else {
            &self.git_dir
        };
        if let Some(file) = try_open_inspection_ref(directory, reference)? {
            let bytes = read_open_file_bounded(file, 4096)?;
            let value = core::str::from_utf8(&bytes)
                .map_err(|_| RepositoryError::InvalidReference)?
                .trim();
            if let Some(target) = value.strip_prefix("ref: ") {
                validate_reference(target)?;
            } else if ObjectId::parse_for(self.object_format, value).is_none() {
                return Err(RepositoryError::InvalidReference);
            }
            return Ok(true);
        }
        Ok(false)
    }

    fn inspection_packed_refs(&self) -> Result<Vector<(Text, ObjectId, Option<ObjectId>)>, RepositoryError> {
        let Some(file) = try_open_inspection_ref(&self.git_dir, "packed-refs")? else {
            return Ok(Vector::new());
        };
        let bytes = read_open_file_bounded(file, MAX_PACKED_REFS_BYTES)?;
        let text = core::str::from_utf8(&bytes).map_err(|_| RepositoryError::InvalidReference)?;
        self.parse_packed_reference_records(text)
    }

    pub fn branch_name_at(start: &str) -> Result<Option<Text>, RepositoryError> {
        let repo = Self::discover_layout(start, true)?;
        repo.symbolic_head()?.map(|target| {
            target.strip_prefix("refs/heads/").map(Into::into).ok_or(RepositoryError::InvalidHead)
        }).transpose()
    }

    /// Resolve the ordinary local-branch spelling of an admitted worktree HEAD.
    pub fn symbolic_head_at(start: &str, short: bool) -> Result<Option<Text>, RepositoryError> {
        let (repo, _) = Self::inspect_worktree_at(start, true)?;
        let head = repo.read_query_head()?;
        let Some(target) = repo.parse_symbolic_head(&head)? else {
            return Ok(None);
        };
        if !target.starts_with("refs/heads/") {
            return Err(RepositoryError::UnsupportedLayout);
        }
        // Use the bounded inventory so branch aliases and other layouts that
        // require recursive resolution cannot look like ordinary direct refs.
        let refs = repo.physical_ref_records(true)?;
        if short {
            return repo.short_local_head(&target, &refs).map(Some);
        }
        Ok(Some(target))
    }

    /// Abbreviate an admitted HEAD revision, or return None for an unborn branch.
    pub fn abbreviated_head_at(start: &str) -> Result<Option<Text>, RepositoryError> {
        let (repo, directory) = Self::inspect_worktree_at(start, true)?;
        let head = repo.read_query_head()?;
        let target = repo.parse_symbolic_head(&head)?;
        let refs = repo.physical_ref_records(true)?;
        if refs.iter().any(|(name, _)| {
            ["refs/HEAD", "refs/tags/HEAD", "refs/heads/HEAD", "refs/remotes/HEAD", "refs/remotes/HEAD/HEAD"]
                .iter().any(|candidate| same_query_ref(name, candidate))
        }) {
            return Err(RepositoryError::UnsupportedLayout);
        }
        if let Some(target) = target {
            let short = repo.short_local_head(&target, &refs)?;
            let Some((_, id)) = refs.iter().find(|(name, _)| name == &target) else {
                // Without --verify stock Git can treat the unborn operand as
                // a path. This profile is only for the HEAD revision.
                if read_directory(&directory)?.iter().any(|entry| same_query_ref(&entry.name, "HEAD")) {
                    return Err(RepositoryError::UnsupportedLayout);
                }
                return Ok(None);
            };
            repo.read_commit(*id)?;
            Ok(Some(short))
        } else {
            let id = ObjectId::parse_for(repo.object_format, &head).ok_or(RepositoryError::InvalidHead)?;
            repo.read_commit(id)?;
            Ok(Some("HEAD".into()))
        }
    }

    fn read_query_head(&self) -> Result<Text, RepositoryError> {
        let file = File::open_regular(&join_path(self.worktree_admin(), "HEAD"))?;
        let bytes = read_open_file_bounded(file, 4096)?;
        let value = core::str::from_utf8(&bytes).map_err(|_| RepositoryError::InvalidHead)?;
        Ok(value.trim_end_matches(['\r', '\n']).into())
    }

    fn short_local_head(&self, target: &str, refs: &[(Text, ObjectId)]) -> Result<Text, RepositoryError> {
        let branch = target.strip_prefix("refs/heads/").ok_or(RepositoryError::UnsupportedLayout)?;
        // Stock Git can lengthen the short spelling when another namespace
        // resolves it. Admit the ordinary unique spelling only.
        let alternatives = [
            mrml_runtime::mrml_format!("refs/{branch}"),
            mrml_runtime::mrml_format!("refs/tags/{branch}"),
            mrml_runtime::mrml_format!("refs/remotes/{branch}"),
            mrml_runtime::mrml_format!("refs/remotes/{branch}/HEAD"),
        ];
        let first_component = branch.split('/').next().ok_or(RepositoryError::InvalidHead)?;
        if refs.iter().any(|(name, _)| {
            (name.as_str() != target && same_query_ref(name, target))
                || alternatives.iter().any(|alternative| same_query_ref(name, alternative))
        }) || read_directory(self.worktree_admin())?.iter().any(|entry| same_query_ref(&entry.name, first_component))
            || (self.linked_admin.is_some()
                && read_directory(&self.git_dir)?.iter().any(|entry| same_query_ref(&entry.name, first_component)))
        {
            return Err(RepositoryError::UnsupportedLayout);
        }
        Ok(branch.into())
    }

    /// Immediate symbolic target of the private worktree HEAD, or None when detached.
    fn symbolic_head(&self) -> Result<Option<Text>, RepositoryError> {
        let head = read_file_text_bounded(&join_path(self.worktree_admin(), "HEAD"), 4096)?;
        self.parse_symbolic_head(head.trim())
    }

    fn parse_symbolic_head(&self, head: &str) -> Result<Option<Text>, RepositoryError> {
        if let Some(reference) = head.strip_prefix("ref: ") {
            validate_reference(reference)?;
            return Ok(Some(reference.into()));
        }
        ObjectId::parse_for(self.object_format, head)
            .map(|_| None)
            .ok_or(RepositoryError::InvalidHead)
    }

    pub fn head(&self) -> Result<Option<ObjectId>, RepositoryError> {
        let head = read_file_text_bounded(&join_path(self.worktree_admin(), "HEAD"), 4096)?;
        let head = head.trim();
        if let Some(reference) = head.strip_prefix("ref: ") {
            validate_reference(reference)?;
            return self.read_reference(reference);
        }
        ObjectId::parse_for(self.object_format, head)
            .map(Some)
            .ok_or(RepositoryError::InvalidHead)
    }

    pub fn index(&self) -> Result<Index, RepositoryError> {
        let path = join_path(self.worktree_admin(), "index");
        if !path_is_file(&path) {
            return Ok(Index::empty_with_format(self.object_format));
        }
        Ok(Index::parse_with_format(
            &read_file_bounded(&path, MAX_INDEX_BYTES)?,
            self.object_format,
        )?)
    }

    pub fn write_object(
        &self,
        kind: ObjectKind,
        contents: &[u8],
    ) -> Result<ObjectId, RepositoryError> {
        let (id, encoded) = encode_loose_object_with_format(self.object_format, kind, contents);
        let hex = id.to_hex();
        #[cfg(target_os = "linux")]
        if let Some(retained) = &self.retained_git {
            let objects = retained.capability.open_directory("objects")?;
            let prefix = match objects.open_directory(&hex[..2]) {
                Ok(prefix) => prefix,
                Err(_) => objects.create_directory(&hex[..2], 0o700)?,
            };
            let name = &hex[2..];
            if prefix.open_regular(name).is_err() {
                let mut file = prefix.create_new_file(name, 0o600)?;
                file.write_all(&encoded)?;
                file.sync()?;
                prefix.sync()?;
                objects.sync()?;
            }
            let stored = self.read_object(id)?;
            if stored.kind != kind || &stored.contents[..] != contents {
                return Err(RepositoryError::InvalidHead);
            }
            return Ok(id);
        }
        let directory = join_path(&join_path(&self.git_dir, "objects"), &hex[..2]);
        let path = join_path(&directory, &hex[2..]);
        #[cfg(windows)]
        if self.linked_admin.is_some() {
            linked_write::store_object(&directory, &path, &encoded)?;
        }
        if self.linked_admin.is_none() && !path_is_file(&path) {
            create_dir_all(&directory)?;
            write_file(&path, &encoded)?;
        }
        let stored = self.read_object(id)?;
        if stored.kind != kind || &stored.contents[..] != contents {
            return Err(RepositoryError::InvalidHead);
        }
        Ok(id)
    }

    pub fn read_object(&self, id: ObjectId) -> Result<Object, RepositoryError> {
        if id.format() != self.object_format {
            return Err(RepositoryError::InvalidReference);
        }
        let hex = id.to_hex();
        #[cfg(target_os = "linux")]
        if let Some(retained) = &self.retained_git {
            let objects = retained.capability.open_directory("objects")?;
            let prefix_name = &hex[..2];
            match objects.open_directory(prefix_name) {
                Ok(prefix) => {
                    let object_name = &hex[2..];
                    if let Some(entry) = prefix
                        .read_directory()?
                        .iter()
                        .find(|entry| entry.name.as_str() == object_name)
                    {
                        if entry.is_directory || entry.is_symlink {
                            return Err(RepositoryError::UnsupportedFileType);
                        }
                        return decode_retained_object(
                            prefix.open_regular(object_name)?,
                            id,
                            self.object_format,
                        );
                    }
                }
                Err(_) => {
                    if objects
                        .read_directory()?
                        .iter()
                        .any(|entry| entry.name.as_str() == prefix_name)
                    {
                        return Err(RepositoryError::UnsupportedFileType);
                    }
                }
            }
            if let Some(object) = self.cached_object(id) {
                return Ok(object);
            }
            let pack_root = objects.open_directory("pack")?;
            return self.read_packed_capability(&pack_root, id);
        }
        let path = join_path(
            &join_path(&self.git_dir, "objects"),
            &mrml_runtime::mrml_format!("{}/{}", &hex[..2], &hex[2..]),
        );
        if path_is_file(&path) {
            let encoded = read_file_bounded(&path, MAX_WORKTREE_FILE)?;
            let object = self.decode_graph_object(&encoded)?;
            let computed = mrml_git_core::hash_object(self.object_format, object.kind, &object.contents);
            if computed != id {
                return Err(RepositoryError::InvalidHead);
            }
            return Ok(object);
        }
        if let Some(object) = self.cached_object(id) {
            return Ok(object);
        }
        let pack_root = join_path(&self.git_dir, "objects/pack");
        if path_is_directory(&pack_root) {
            let mut inspected = 0usize;
            for entry in read_directory(&pack_root)? {
                if entry.is_symlink {
                    return Err(RepositoryError::UnsupportedFileType);
                }
                if !entry.is_directory && entry.name.ends_with(".pack") {
                    inspected = inspected
                        .checked_add(1)
                        .ok_or(RepositoryError::TooManyFiles)?;
                    if inspected > 4096 {
                        return Err(RepositoryError::TooManyFiles);
                    }
                    let bytes =
                        read_file_bounded(&join_path(&pack_root, &entry.name), MAX_PACK_BYTES)?;
                    let objects = self.parse_graph_pack(&bytes)?;
                    let found = objects.iter().find(|object| object.id == id).cloned();
                    let mut cache = self.pack_cache.borrow_mut();
                    cache.extend(objects);
                    cache.sort_unstable_by_key(|object| object.id);
                    if let Some(packed) = found {
                        return Ok(Object {
                            kind: packed.kind,
                            contents: packed.contents,
                        });
                    }
                }
            }
        }
        Err(RepositoryError::ReferenceMissing)
    }

    fn decode_graph_object(&self, bytes: &[u8]) -> Result<Object, RepositoryError> {
        let Some(remaining) = self.fsck_remaining.get() else {
            return Ok(decode_loose_object(bytes)?);
        };
        let (object, expanded) = mrml_git_core::decode_loose_object_bounded(bytes, remaining)?;
        self.fsck_remaining.set(Some(remaining - expanded));
        Ok(object)
    }

    fn parse_graph_pack(&self, bytes: &[u8]) -> Result<Vector<PackObject>, RepositoryError> {
        let Some(mut remaining) = self.fsck_remaining.get() else {
            return Ok(parse_pack_with_format(bytes, self.object_format)?);
        };
        let (objects, _) =
            mrml_git_core::parse_pack_with_index_bounded(bytes, self.object_format, &mut remaining)?;
        self.fsck_remaining.set(Some(remaining));
        Ok(objects)
    }

    fn cached_object(&self, id: ObjectId) -> Option<Object> {
        let cache = self.pack_cache.borrow();
        cache
            .binary_search_by_key(&id, |object| object.id)
            .ok()
            .map(|index| Object {
                kind: cache[index].kind,
                contents: cache[index].contents.clone(),
            })
    }

    #[cfg(target_os = "linux")]
    fn read_packed_capability(
        &self,
        pack_root: &DirectoryCapability,
        id: ObjectId,
    ) -> Result<Object, RepositoryError> {
        let mut inspected = 0usize;
        for entry in pack_root.read_directory()? {
            if entry.is_symlink {
                return Err(RepositoryError::UnsupportedFileType);
            }
            if !entry.is_directory && entry.name.ends_with(".pack") {
                inspected = inspected
                    .checked_add(1)
                    .ok_or(RepositoryError::TooManyFiles)?;
                if inspected > 4096 {
                    return Err(RepositoryError::TooManyFiles);
                }
                let bytes =
                    read_open_file_bounded(pack_root.open_regular(&entry.name)?, MAX_PACK_BYTES)?;
                let parsed = parse_pack_with_format(&bytes, self.object_format)?;
                let found = parsed.iter().find(|object| object.id == id).cloned();
                let mut cache = self.pack_cache.borrow_mut();
                cache.extend(parsed);
                cache.sort_unstable_by_key(|object| object.id);
                if let Some(packed) = found {
                    return Ok(Object {
                        kind: packed.kind,
                        contents: packed.contents,
                    });
                }
            }
        }
        Err(RepositoryError::ReferenceMissing)
    }

    pub fn import_pack(&self, source: &[u8]) -> Result<Vector<ObjectId>, RepositoryError> {
        let objects = parse_pack_with_format(source, self.object_format)?;
        self.install_parsed_pack(objects)
    }

    /// Authenticates and traverses all advertised commit tips against an
    /// isolated parsed candidate before any loose object becomes visible.
    pub fn import_pack_validated_commit_tips(
        &self,
        source: &[u8],
        tips: &[ObjectId],
    ) -> Result<Vector<ObjectId>, RepositoryError> {
        let objects = parse_pack_with_format(source, self.object_format)?;
        self.validate_commit_tips_with_candidates(tips, &objects)?;
        self.install_parsed_pack(objects)
    }

    /// Validate a streamed pack from an isolated regular file without loading
    /// the whole pack, traverse every required commit tip before installation,
    /// and leave reference activation to the caller as a separate final step.
    pub fn import_pack_file_validated_commit_tips(
        &self,
        pack_path: &str,
        scratch_directory: &str,
        tips: &[ObjectId],
        limits: FetchPackLimits,
    ) -> Result<Vector<ObjectId>, RepositoryError> {
        if tips.is_empty()
            || limits.max_pack_bytes == 0
            || limits.max_pack_bytes > MAX_PACK_BYTES as u64
            || limits.max_objects == 0
            || limits.max_objects > 1_000_000
            || limits.max_expanded_bytes == 0
            || limits.max_individual_bytes == 0
            || limits.max_individual_bytes > MAX_WORKTREE_FILE as u64
            || limits.max_work_units < limits.max_pack_bytes
            || path_exists(scratch_directory)
        {
            return Err(RepositoryError::FileTooLarge);
        }
        mrml_runtime::create_new_directory(scratch_directory)?;
        let mut scratch_bytes = limits.max_expanded_bytes;
        let result = (|| {
        let validated = crate::pack_file::validate_pack_file_with_bases(
            pack_path,
            self.object_format,
            limits.max_pack_bytes,
            limits.max_objects,
            limits.max_expanded_bytes,
            limits.max_individual_bytes,
            limits.max_work_units,
            &mut |id, kind, contents| {
                crate::arrival_pack::write_scratch_object(scratch_directory, id, kind, contents, &mut scratch_bytes)
                    .map_err(|_| PackError::TooLarge)
            },
            |id, limit| {
                if let Some(object) =
                    crate::arrival_pack::read_scratch_object(scratch_directory, id, limit)?
                {
                    return Ok(Some(object));
                }
                match self.read_object(id) {
                    Ok(object) if object.contents.len() as u64 <= limit => {
                        Ok(Some((object.kind, object.contents)))
                    }
                    Ok(_) => Err(PackError::TooLarge),
                    Err(RepositoryError::ReferenceMissing) => Ok(None),
                    Err(_) => Err(PackError::MissingBase),
                }
            },
        )?;
        if validated.objects.is_empty()
            || tips.iter().any(|tip| {
                tip.format() != self.object_format
                    || (!validated.objects.iter().any(|(id, _)| id == tip)
                        && self.read_object(*tip).is_err())
            })
        {
            return Err(RepositoryError::InvalidReference);
        }
        self.validate_commit_tips_with_loader(tips, |id| {
            if let Some((kind, contents)) = crate::arrival_pack::read_scratch_object(
                scratch_directory,
                id,
                limits.max_individual_bytes,
            )? {
                return Ok(Some(Object { kind, contents }));
            }
            Ok(None)
        })?;
        let mut installed = Vector::new();
        for (id, expected_kind) in validated.objects {
            let (kind, contents) = crate::arrival_pack::read_scratch_object(
                scratch_directory,
                id,
                limits.max_individual_bytes,
            )?
            .ok_or(RepositoryError::InvalidReference)?;
            if kind != expected_kind || self.write_object(kind, &contents)? != id {
                return Err(RepositoryError::InvalidReference);
            }
            installed.push(id);
        }
        Ok(installed)
        })();
        let cleanup = mrml_runtime::remove_dir_all(scratch_directory);
        match result {
            Ok(installed) => {
                cleanup?;
                Ok(installed)
            }
            Err(error) => Err(error),
        }
    }

    #[cfg(any(test, feature = "gitd_intake_fixture"))]
    fn import_staged_pack_with_index(
        &self,
        pack: File,
        scratch_directory: &str,
        tips: &[ObjectId],
        limits: FetchPackLimits,
        cleanup: impl FnOnce(&str) -> Result<(), FileError>,
    ) -> Result<CheckedFilePackImport, RepositoryError> {
        let imported = self.import_file_pack(|| Ok(pack), scratch_directory, tips, limits, cleanup)?;
        let index = crate::build_pack_index_v2(self.object_format, &imported.entries, imported.checksum)
            .map_err(|_| PackError::ObjectId)?;
        Ok(CheckedFilePackImport {
            objects: imported.installed,
            format: self.object_format,
            checksum: imported.checksum,
            index,
            pack: imported.pack,
        })
    }

    /// Available only to the restricted offline intake fixture.
    #[cfg(feature = "gitd_intake_fixture")]
    pub fn import_fixture_pack_with_index(
        &self,
        pack: File,
        scratch: &str,
        tips: &[ObjectId],
        limits: FetchPackLimits,
    ) -> Result<CheckedFilePackImport, RepositoryError> {
        self.import_staged_pack_with_index(pack, scratch, tips, limits, mrml_runtime::remove_dir_all)
    }
    /// Validate the signed inventory's roots against only the decoded scratch
    /// objects of this file. This restricted fixture path installs no objects.
    #[cfg(feature = "gitd_intake_fixture")]
    pub fn validate_fixture_pack_graph(
        &self,
        pack: File,
        scratch: &str,
        refs: &[(crate::FullRefName, ObjectId)],
        limits: FetchPackLimits,
        graph: FixtureGraphLimits,
    ) -> Result<(CheckedFilePackImport, FixtureGraphWork), RepositoryError> {
        Self::check_fixture_roots(refs)?;
        self.with_file_pack_scratch(
            || Ok(pack), scratch, limits, mrml_runtime::remove_dir_all, false,
            |pack, validated| {
                self.finish_fixture_pack_graph(pack, validated, refs, limits, graph, |id, limit, work| {
                    let object = crate::arrival_pack::read_scratch_object(scratch, id, limit)?;
                    if let Some((_, body)) = &object {
                        *work = work.checked_sub(body.len() as u64).ok_or(PackError::TooLarge)?;
                    }
                    Ok(object)
                })
            },
        )
    }

    /// Fixture-only variant requiring filesystem allocation in private scratch.
    /// The caller retains responsibility for removing its scratch files.
    #[cfg(feature = "gitd_intake_fixture")]
    pub fn validate_fixture_pack_graph_with_extents(
        &self,
        mut pack: File,
        scratch: &[(&std::path::Path, u64)],
        protected: &[&File],
        refs: &[(crate::FullRefName, ObjectId)],
        limits: FetchPackLimits,
        graph: FixtureGraphLimits,
    ) -> Result<(CheckedFilePackImport, FixtureGraphWork), RepositoryError> {
        Self::check_fixture_roots(refs)?;
        Self::check_file_pack_limits(limits)?;
        let mut scratch = crate::scratch_extents::ScratchExtents::create_allocated(
            scratch, &pack, protected, self.object_format, limits,
        )?;
        let validated = scratch.validate_pack(&mut pack, limits)?;
        let result = self.finish_fixture_pack_graph(pack, validated, refs, limits, graph, |id, limit, work| {
            scratch.read(id, limit, work)
        })?;
        scratch.check_members()?;
        Ok(result)
    }

    #[cfg(feature = "gitd_intake_fixture")]
    fn check_fixture_roots(refs: &[(crate::FullRefName, ObjectId)]) -> Result<(), RepositoryError> {
        if refs.is_empty() || refs.len() > MAX_WORKTREE_ENTRIES {
            return Err(RepositoryError::TooManyFiles);
        }
        Ok(())
    }

    #[cfg(feature = "gitd_intake_fixture")]
    fn finish_fixture_pack_graph(
        &self,
        pack: File,
        validated: crate::pack_file::ValidatedDirectPack,
        refs: &[(crate::FullRefName, ObjectId)],
        limits: FetchPackLimits,
        graph: FixtureGraphLimits,
        mut load: impl FnMut(ObjectId, u64, &mut u64) -> Result<Option<(ObjectKind, Vector<u8>)>, PackError>,
    ) -> Result<(CheckedFilePackImport, FixtureGraphWork), RepositoryError> {
        let index = crate::build_pack_index_v2(
            self.object_format, &validated.entries, validated.checksum,
        ).map_err(|_| PackError::ObjectId)?;
        let parsed = crate::parse_pack_index_v2(self.object_format, &index, limits.max_objects)
            .map_err(|_| PackError::ObjectId)?;
        let mut frontier = FixtureGraphFrontier::new(parsed.entries(), graph.objects, graph.frontier)?;
        for (name, id) in refs {
            let kind = name.as_str().starts_with("refs/heads/").then_some(ObjectKind::Commit);
            frontier.queue(*id, kind)?;
        }
        let mut remaining = graph.bytes;
        while let Some((slot, id)) = frontier.pop() {
            let (kind, contents) = load(id, limits.max_individual_bytes.min(remaining), &mut remaining)?
                .ok_or(RepositoryError::ReferenceMissing)?;
            frontier.work.graph_payload_bytes = frontier.work.graph_payload_bytes
                .checked_add(contents.len() as u64).ok_or(RepositoryError::FileTooLarge)?;
            frontier.mark_loaded(slot, kind)?;
            Self::visit_object_links(
                self.object_format, kind, &contents, true, MAX_WORKTREE_ENTRIES,
                |id, kind| frontier.queue(id, kind),
            )?;
        }
        frontier.work.pack_work_units = validated.accounting.charged_work;
        frontier.work.delta_objects = validated.accounting.delta_objects;
        frontier.work.delta_instructions = validated.accounting.delta_instructions;
        frontier.work.largest_delta_program = validated.accounting.largest_delta_program;
        frontier.work.deepest_delta = validated.accounting.deepest_delta;
        // The exclusive raw scratch writer stores exactly one kind
        // byte before the payload of each checked object.
        let count = u64::try_from(validated.objects.len())
            .map_err(|_| RepositoryError::TooManyFiles)?;
        frontier.work.decoded_scratch_bytes = validated.expanded_bytes.checked_add(count)
            .ok_or(RepositoryError::FileTooLarge)?;
        frontier.work.graph_read_work_units = graph.bytes.checked_sub(remaining)
            .ok_or(RepositoryError::FileTooLarge)?;
        Ok((CheckedFilePackImport {
            objects: validated.objects.into_iter().map(|(id, _)| id).collect(),
            format: self.object_format,
            checksum: validated.checksum,
            index,
            pack,
        }, frontier.work))
    }

    #[cfg(any(test, feature = "gitd_intake_fixture"))]
    fn import_file_pack(
        &self,
        open_pack: impl FnOnce() -> Result<File, PackError>,
        scratch_directory: &str,
        tips: &[ObjectId],
        limits: FetchPackLimits,
        cleanup: impl FnOnce(&str) -> Result<(), FileError>,
    ) -> Result<FilePackImport, RepositoryError> {
        if tips.is_empty() {
            return Err(RepositoryError::FileTooLarge);
        }
        self.with_file_pack_scratch(open_pack, scratch_directory, limits, cleanup, true, |_pack, validated| {
        if validated.objects.is_empty()
            || tips.iter().any(|tip| {
                tip.format() != self.object_format
                    || (!validated.objects.iter().any(|(id, _)| id == tip)
                        && self.read_object(*tip).is_err())
            })
        {
            return Err(RepositoryError::InvalidReference);
        }
        self.validate_commit_tips_with_loader(tips, |id| {
            if let Some((kind, contents)) = crate::arrival_pack::read_scratch_object(
                scratch_directory,
                id,
                limits.max_individual_bytes,
            )? {
                return Ok(Some(Object { kind, contents }));
            }
            Ok(None)
        })?;
        let mut installed = Vector::new();
        for (id, expected_kind) in validated.objects {
            let (kind, contents) = crate::arrival_pack::read_scratch_object(
                scratch_directory,
                id,
                limits.max_individual_bytes,
            )?
            .ok_or(RepositoryError::InvalidReference)?;
            if kind != expected_kind || self.write_object(kind, &contents)? != id {
                return Err(RepositoryError::InvalidReference);
            }
            installed.push(id);
        }
        Ok(FilePackImport {
            installed,
            #[cfg(any(test, feature = "gitd_intake_fixture"))]
            entries: validated.entries,
            #[cfg(any(test, feature = "gitd_intake_fixture"))]
            checksum: validated.checksum,
            #[cfg(any(test, feature = "gitd_intake_fixture"))]
            pack: _pack,
        })
        })
    }

    #[cfg(any(test, feature = "gitd_intake_fixture"))]
    fn check_file_pack_limits(limits: FetchPackLimits) -> Result<(), RepositoryError> {
        if limits.max_pack_bytes == 0
            || limits.max_pack_bytes > MAX_PACK_BYTES as u64
            || limits.max_objects == 0
            || limits.max_objects > 1_000_000
            || limits.max_expanded_bytes == 0
            || limits.max_individual_bytes == 0
            || limits.max_individual_bytes > MAX_WORKTREE_FILE as u64
            || limits.max_work_units < limits.max_pack_bytes
        {
            return Err(RepositoryError::FileTooLarge);
        }
        Ok(())
    }

    #[cfg(any(test, feature = "gitd_intake_fixture"))]
    fn with_file_pack_scratch<T>(
        &self,
        open_pack: impl FnOnce() -> Result<File, PackError>,
        scratch_directory: &str,
        limits: FetchPackLimits,
        cleanup: impl FnOnce(&str) -> Result<(), FileError>,
        allow_repository_bases: bool,
        finish: impl FnOnce(File, crate::pack_file::ValidatedDirectPack) -> Result<T, RepositoryError>,
    ) -> Result<T, RepositoryError> {
        Self::check_file_pack_limits(limits)?;
        if path_exists(scratch_directory) {
            return Err(RepositoryError::FileTooLarge);
        }
        mrml_runtime::create_new_directory(scratch_directory)?;
        let mut scratch_bytes = limits.max_expanded_bytes;
        let result = (|| {
        let mut pack = open_pack()?;
        let validated = crate::pack_file::validate_open_pack_file_with_bases(
            &mut pack,
            self.object_format,
            limits.max_pack_bytes,
            limits.max_objects,
            limits.max_expanded_bytes,
            limits.max_individual_bytes,
            limits.max_work_units,
            &mut |id, kind, contents| {
                crate::arrival_pack::write_scratch_object(scratch_directory, id, kind, contents, &mut scratch_bytes)
                    .map_err(|_| PackError::TooLarge)
            },
            |id, limit| {
                if let Some(object) =
                    crate::arrival_pack::read_scratch_object(scratch_directory, id, limit)?
                {
                    return Ok(Some(object));
                }
                if !allow_repository_bases {
                    return Ok(None);
                }
                match self.read_object(id) {
                    Ok(object) if object.contents.len() as u64 <= limit => {
                        Ok(Some((object.kind, object.contents)))
                    }
                    Ok(_) => Err(PackError::TooLarge),
                    Err(RepositoryError::ReferenceMissing) => Ok(None),
                    Err(_) => Err(PackError::MissingBase),
                }
            },
        )?;
        finish(pack, validated)
        })();
        let cleanup = cleanup(scratch_directory);
        match result {
            Ok(installed) => {
                cleanup?;
                Ok(installed)
            }
            Err(error) => Err(error),
        }
    }

    fn install_parsed_pack(
        &self,
        objects: Vector<PackObject>,
    ) -> Result<Vector<ObjectId>, RepositoryError> {
        let mut ids = Vector::new();
        for object in objects {
            let id = self.write_object(object.kind, &object.contents)?;
            if id != object.id {
                return Err(RepositoryError::InvalidHead);
            }
            ids.push(id);
        }
        Ok(ids)
    }

    pub fn pack_reachable(&self, tip: ObjectId) -> Result<Vector<u8>, RepositoryError> {
        self.pack_negotiated(&[tip], &[])
    }

    pub fn pack_negotiated(
        &self,
        wants: &[ObjectId],
        haves: &[ObjectId],
    ) -> Result<Vector<u8>, RepositoryError> {
        let ids = self.negotiated_object_ids(wants, haves)?;
        let mut objects = Vector::new();
        for id in ids {
            let object = self.read_object(id)?;
            objects.push(PackObject {
                id,
                kind: object.kind,
                contents: object.contents,
            });
        }
        encode_pack_with_format(&objects, self.object_format).map_err(Into::into)
    }

    pub fn write_negotiated_pack(
        &self,
        wants: &[ObjectId],
        haves: &[ObjectId],
        output: &mut dyn crate::PackStreamOutput,
    ) -> Result<usize, RepositoryError> {
        let ids = self.negotiated_object_ids(wants, haves)?;
        let count = ids.len();
        let mut encoder = crate::PackStreamEncoder::new(count, self.object_format, output)?;
        for id in ids {
            let object = self.read_object(id)?;
            encoder.write_object(&PackObject {
                id,
                kind: object.kind,
                contents: object.contents,
            })?;
        }
        encoder.finish()?;
        Ok(count)
    }

    fn negotiated_object_ids(
        &self,
        wants: &[ObjectId],
        haves: &[ObjectId],
    ) -> Result<Vector<ObjectId>, RepositoryError> {
        if wants.is_empty()
            || wants
                .iter()
                .chain(haves.iter())
                .any(|id| id.format() != self.object_format)
        {
            return Err(RepositoryError::InvalidReference);
        }
        let mut excluded = Vector::new();
        let mut pending: Vector<ObjectId> = haves.iter().copied().collect();
        while let Some(id) = pending.pop() {
            if excluded.contains(&id) {
                continue;
            }
            if excluded.len() >= 1_000_000 {
                return Err(RepositoryError::TooManyFiles);
            }
            let object = self.read_object(id)?;
            append_reachable_children(&object, self.object_format, &mut pending)?;
            excluded.push(id);
        }

        let mut pending: Vector<ObjectId> = wants.iter().copied().collect();
        let mut seen = Vector::new();
        while let Some(id) = pending.pop() {
            if excluded.contains(&id) || seen.contains(&id) {
                continue;
            }
            if seen.len() >= 1_000_000 {
                return Err(RepositoryError::TooManyFiles);
            }
            let object = self.read_object(id)?;
            append_reachable_children(&object, self.object_format, &mut pending)?;
            seen.push(id);
        }
        Ok(seen)
    }

    pub fn validate_commit_tips(&self, tips: &[ObjectId]) -> Result<(), RepositoryError> {
        self.validate_commit_tips_with_candidates(tips, &[])
    }

    fn validate_commit_tips_with_candidates(
        &self,
        tips: &[ObjectId],
        candidates: &[PackObject],
    ) -> Result<(), RepositoryError> {
        self.validate_commit_tips_with_loader(tips, |id| {
            Ok(candidates
                .iter()
                .find(|object| object.id == id)
                .map(|candidate| Object {
                    kind: candidate.kind,
                    contents: candidate.contents.clone(),
                }))
        })
    }

    fn validate_commit_tips_with_loader<F>(
        &self,
        tips: &[ObjectId],
        mut candidate: F,
    ) -> Result<(), RepositoryError>
    where
        F: FnMut(ObjectId) -> Result<Option<Object>, RepositoryError>,
    {
        if tips.iter().any(|id| id.format() != self.object_format) {
            return Err(RepositoryError::InvalidReference);
        }
        self.validate_object_links(
            tips.iter().map(|id| (*id, Some(ObjectKind::Commit))).collect(),
            &mut candidate,
            false,
        )
    }

    fn validate_object_links<F>(
        &self,
        pending: Vector<(ObjectId, Option<ObjectKind>)>,
        candidate: &mut F,
        check_tree_order: bool,
    ) -> Result<(), RepositoryError>
    where
        F: FnMut(ObjectId) -> Result<Option<Object>, RepositoryError>,
    {
        Self::walk_object_links(
            self.object_format,
            pending,
            |id| {
                let object = candidate(id)?.map_or_else(|| self.read_object(id), Ok)?;
                Ok((object.kind, object.contents))
            },
            check_tree_order,
            MAX_WORKTREE_ENTRIES,
        )
        .map(|_| ())
    }

    /// Run the strict graph walker against an offline caller-owned object collection.
    /// The loader is the only object source. No repository is opened or consulted.
    #[cfg(feature = "gitd_offline_graph_fixture")]
    pub fn verify_offline_object_closure<'a>(
        format: ObjectFormat,
        refs: &[(crate::FullRefName, ObjectId)],
        max_entries: usize,
        load: impl FnMut(ObjectId) -> Result<(ObjectKind, &'a [u8]), RepositoryError>,
    ) -> Result<usize, RepositoryError> {
        if max_entries == 0 || max_entries > MAX_WORKTREE_ENTRIES
            || refs.is_empty() || refs.len() > max_entries
        {
            return Err(RepositoryError::TooManyFiles);
        }
        if refs.iter().any(|(_, id)| id.format() != format) {
            return Err(RepositoryError::InvalidReference);
        }
        let roots = refs.iter().map(|(name, id)| {
            let kind = name.as_str().starts_with("refs/heads/").then_some(ObjectKind::Commit);
            (*id, kind)
        }).collect();
        Self::walk_object_links(format, roots, load, true, max_entries)
    }

    /// Give the offline fixture's bounded work list the same strict link rules.
    #[cfg(feature = "gitd_offline_graph_fixture")]
    pub fn visit_offline_fixture_links(
        format: ObjectFormat,
        kind: ObjectKind,
        contents: &[u8],
        max_children: usize,
        link: impl FnMut(ObjectId, Option<ObjectKind>) -> Result<(), RepositoryError>,
    ) -> Result<(), RepositoryError> {
        Self::visit_object_links(format, kind, contents, true, max_children, link)
    }

    fn walk_object_links<T: AsRef<[u8]>>(
        format: ObjectFormat,
        mut pending: Vector<(ObjectId, Option<ObjectKind>)>,
        mut load: impl FnMut(ObjectId) -> Result<(ObjectKind, T), RepositoryError>,
        check_tree_order: bool,
        max_entries: usize,
    ) -> Result<usize, RepositoryError> {
        let mut seen = Vector::new();
        while let Some((id, expected_kind)) = pending.pop() {
            let (kind, contents) = load(id)?;
            if expected_kind.is_some_and(|expected| kind != expected) {
                return Err(RepositoryError::InvalidReference);
            }
            if seen.contains(&id) {
                continue;
            }
            if seen.len() >= max_entries || pending.len() > max_entries {
                return Err(RepositoryError::TooManyFiles);
            }
            Self::visit_object_links(
                format,
                kind,
                contents.as_ref(),
                check_tree_order,
                max_entries - seen.len(),
                |id, kind| {
                    pending.push((id, kind));
                    Ok(())
                },
            )?;
            seen.push(id);
        }
        Ok(seen.len())
    }

    fn visit_object_links(
        format: ObjectFormat,
        kind: ObjectKind,
        contents: &[u8],
        check_tree_order: bool,
        max_children: usize,
        mut link: impl FnMut(ObjectId, Option<ObjectKind>) -> Result<(), RepositoryError>,
    ) -> Result<(), RepositoryError> {
        match kind {
            ObjectKind::Commit => {
                let commit = Commit::parse_with_format(contents, format)?;
                if commit.parents.len() > max_children {
                    return Err(RepositoryError::TooManyFiles);
                }
                link(commit.tree, Some(ObjectKind::Tree))?;
                for parent in commit.parents {
                    link(parent, Some(ObjectKind::Commit))?;
                }
            }
            ObjectKind::Tree => {
                let mut entries = parse_tree_with_format(contents, format)?;
                if entries.len() > max_children {
                    return Err(RepositoryError::TooManyFiles);
                }
                if check_tree_order {
                    validate_local_tree_order(&mut entries)?;
                }
                for entry in entries {
                    let kind = match entry.mode {
                        0o40000 => ObjectKind::Tree,
                        0o100644 | 0o100755 | 0o120000 => ObjectKind::Blob,
                        0o160000 => return Err(RepositoryError::UnsupportedFileType),
                        _ => return Err(RepositoryError::InvalidReference),
                    };
                    link(entry.id, Some(kind))?;
                }
            }
            ObjectKind::Tag => {
                let invalid = RepositoryError::InvalidReference;
                let text = core::str::from_utf8(contents).map_err(|_| invalid)?;
                let mut lines = text.lines();
                let target = lines.next().and_then(|line| line.strip_prefix("object "))
                    .and_then(|hex| ObjectId::parse_for(format, hex)).ok_or(invalid)?;
                let kind = match lines.next().and_then(|line| line.strip_prefix("type ")) {
                    Some("commit") => ObjectKind::Commit,
                    Some("tree") => ObjectKind::Tree,
                    Some("blob") => ObjectKind::Blob,
                    Some("tag") => ObjectKind::Tag,
                    _ => return Err(invalid),
                };
                link(target, Some(kind))?;
            }
            ObjectKind::Blob => {}
        }
        Ok(())
    }

    pub fn verify_named_pack(&self, checksum: ObjectId) -> Result<usize, RepositoryError> {
        let mut remaining = MAX_FSCK_EXPANSION;
        self.verify_named_pack_bounded(checksum, &mut remaining)
    }

    fn verify_named_pack_bounded(
        &self,
        checksum: ObjectId,
        remaining: &mut usize,
    ) -> Result<usize, RepositoryError> {
        Ok(self.verified_pack_index_entries(checksum, remaining)?.len())
    }

    pub(super) fn verified_pack_index_entries(
        &self,
        checksum: ObjectId,
        remaining: &mut usize,
    ) -> Result<Vector<mrml_git_core::PackIndexEntry>, RepositoryError> {
        self.verified_named_pack_contents(checksum, remaining).map(|(_, entries)| entries)
    }

    fn verified_named_pack_contents(
        &self,
        checksum: ObjectId,
        remaining: &mut usize,
    ) -> Result<(Vector<PackObject>, Vector<mrml_git_core::PackIndexEntry>), RepositoryError> {
        let stem = mrml_runtime::mrml_format!("objects/pack/pack-{}", checksum.to_hex());
        let open = |suffix: &str| -> Result<Vector<u8>, RepositoryError> {
            let path = join_path(&self.git_dir, &mrml_runtime::mrml_format!("{stem}.{suffix}"));
            Ok(read_open_file_bounded(File::open_regular(&path)?, 64 * 1024 * 1024)?)
        };
        let pack = open("pack")?;
        let (objects, entries) =
            mrml_git_core::parse_pack_with_index_bounded(&pack, self.object_format, remaining)?;
        if !pack.ends_with(checksum.as_bytes()) { return Err(RepositoryError::InvalidReference); }
        let expected = crate::build_pack_index_v2(self.object_format, &entries, checksum)
            .map_err(|_| RepositoryError::InvalidReference)?;
        if open("idx")? != expected { return Err(RepositoryError::InvalidReference); }
        Ok((objects, entries))
    }

    /// Default revision order selects the newest pending committer time, retaining
    /// insertion order for equal times and enqueuing parents in commit-header order.
    pub fn log_commit_order(&self, tip: ObjectId) -> Result<Vector<ObjectId>, RepositoryError> {
        self.log_commit_order_limited(tip, usize::MAX)
    }

    fn log_commit_order_limited(&self, tip: ObjectId, limit: usize) -> Result<Vector<ObjectId>, RepositoryError> {
        self.log_commit_order_with_parent_selection(tip, limit, false)
    }

    fn log_commit_order_with_parent_selection(
        &self, tip: ObjectId, limit: usize, first_parent: bool,
    ) -> Result<Vector<ObjectId>, RepositoryError> {
        let mut pending = Vector::from([(tip, 0u64)]);
        let mut seen = Vector::from([tip]);
        let mut ordered = Vector::new();
        while !pending.is_empty() {
            let mut newest = 0;
            for n in 1..pending.len() {
                if pending[n].1 > pending[newest].1 { newest = n; }
            }
            let (id, _) = pending.remove(newest);
            ordered.push(id);
            if ordered.len() == limit {
                break;
            }
            let parents = self.read_commit(id)?.parents;
            let parent_count = if first_parent { 1 } else { parents.len() };
            for parent in parents.into_iter().take(parent_count) {
                if seen.contains(&parent) { continue; }
                if seen.len() >= 16_384 { return Err(RepositoryError::TooManyFiles); }
                let raw = self.read_object(parent)?;
                let end = raw.contents.windows(2).position(|w| w == b"\n\n").ok_or(RepositoryError::InvalidReference)?;
                let headers = core::str::from_utf8(&raw.contents[..end]).map_err(|_| RepositoryError::InvalidReference)?;
                let mut fields = headers.lines().filter_map(|line| line.strip_prefix("committer "));
                let date = fields.next().and_then(|s| s.split_ascii_whitespace().rev().nth(1))
                    .and_then(|v| v.parse::<u64>().ok()).ok_or(RepositoryError::InvalidReference)?;
                if fields.next().is_some() { return Err(RepositoryError::InvalidReference); }
                seen.push(parent);
                pending.push((parent, date));
            }
        }
        Ok(ordered)
    }

    fn storage_names(&self, include_packs: bool) -> Result<(Vector<ObjectId>, Vector<ObjectId>), RepositoryError> {
        self.storage_names_with_pack_metadata(include_packs, false)
    }

    fn storage_names_with_pack_metadata(
        &self, include_packs: bool, allow_pack_metadata: bool,
    ) -> Result<(Vector<ObjectId>, Vector<ObjectId>), RepositoryError> {
        self.storage_names_with_reader(include_packs, allow_pack_metadata, read_directory)
    }

    fn storage_names_with_reader(
        &self,
        include_packs: bool,
        allow_pack_metadata: bool,
        mut read_entries: impl FnMut(&str) -> Result<Vector<mrml_runtime::DirectoryEntry>, FileError>,
    ) -> Result<(Vector<ObjectId>, Vector<ObjectId>), RepositoryError> {
        let root = join_path(&self.git_dir, "objects");
        if !read_entries(&self.git_dir)?.iter().any(|e| e.name == "objects" && e.is_directory && !e.is_symlink) {
            return Err(RepositoryError::UnsupportedLayout);
        }
        let lower_hex = |name: &str| name.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        let mut loose = Vector::new();
        let mut packs = Vector::new();
        let mut indexes = Vector::new();
        let mut reverse_indexes = Vector::new();
        for prefix in read_entries(&root)? {
            if prefix.is_symlink || !prefix.is_directory { return Err(RepositoryError::UnsupportedLayout); }
            let dir = join_path(&root, &prefix.name);
            {
                if !matches!(prefix.name.as_str(), "info" | "pack") && (prefix.name.len()!=2 || !lower_hex(&prefix.name)) {
                    return Err(RepositoryError::InvalidReference);
                }
            }
            for entry in read_entries(&dir)? {
                if entry.is_symlink || entry.is_directory {
                    return Err(RepositoryError::UnsupportedLayout);
                }
                if prefix.name == "info" {
                    // The dumb-transport listing is not used for local object lookup.
                    if allow_pack_metadata && entry.name == "packs" {
                        continue;
                    }
                    return Err(RepositoryError::UnsupportedLayout);
                }
                if prefix.name == "pack" {
                    if !include_packs { return Err(RepositoryError::UnsupportedLayout); }
                    let (hex, ext) = entry.name.strip_prefix("pack-").and_then(|s| s.split_once('.'))
                        .ok_or(RepositoryError::UnsupportedLayout)?;
                    let list = match ext {
                        "pack" => &mut packs,
                        "idx" => &mut indexes,
                        "rev" if allow_pack_metadata => &mut reverse_indexes,
                        _ => return Err(RepositoryError::UnsupportedLayout),
                    };
                    if list.len() >= 32 || !lower_hex(hex) { return Err(RepositoryError::UnsupportedLayout); }
                    list.push(ObjectId::parse_for(self.object_format, hex).ok_or(RepositoryError::InvalidReference)?);
                } else {
                    if loose.len() >= MAX_WORKTREE_ENTRIES || !lower_hex(&entry.name) { return Err(RepositoryError::InvalidReference); }
                    let hex = mrml_runtime::mrml_format!("{}{}", prefix.name, entry.name);
                    loose.push(ObjectId::parse_for(self.object_format, &hex).ok_or(RepositoryError::InvalidReference)?);
                }
            }
        }
        for list in [&mut loose, &mut packs, &mut indexes] {
            list.sort_unstable_by(|a,b| a.as_bytes().cmp(b.as_bytes()));
        }
        if packs != indexes || reverse_indexes.iter().any(|id| !packs.contains(id)) {
            return Err(RepositoryError::UnsupportedLayout);
        }
        Ok((loose, packs))
    }

    pub fn check_object_storage(
        &self,
        include_packs: bool,
    ) -> Result<(usize, usize), RepositoryError> {
        self.check_object_storage_with_pack_metadata(include_packs, false)
    }

    fn check_object_storage_with_pack_metadata(
        &self,
        include_packs: bool,
        allow_pack_metadata: bool,
    ) -> Result<(usize, usize), RepositoryError> {
        let names = self.storage_names_with_pack_metadata(include_packs, allow_pack_metadata)?;
        let root = join_path(&self.git_dir, "objects");
        let mut remaining = self.fsck_remaining.get().unwrap_or(MAX_FSCK_EXPANSION);
        for id in &names.0 {
            self.read_verified_loose_bounded(&root, *id, &mut remaining)?;
        }
        for id in &names.1 {
            self.verify_named_pack_bounded(*id, &mut remaining)?;
        }
        if self.fsck_remaining.get().is_some() {
            self.fsck_remaining.set(Some(remaining));
        }
        if self.storage_names_with_pack_metadata(include_packs, allow_pack_metadata)? != names {
            return Err(RepositoryError::CheckpointChanged);
        }
        Ok((names.0.len(),names.1.len()))
    }

    fn read_verified_loose_bounded(
        &self,
        root: &str,
        id: ObjectId,
        remaining: &mut usize,
    ) -> Result<Object, RepositoryError> {
        let hex = id.to_hex();
        let path = join_path(&join_path(root, &hex[..2]), &hex[2..]);
        let encoded = read_open_file_bounded(File::open_regular(&path)?, MAX_WORKTREE_FILE)?;
        let (object, expanded) = mrml_git_core::decode_loose_object_bounded(&encoded, *remaining)?;
        *remaining -= expanded;
        if mrml_git_core::hash_object(self.object_format, object.kind, &object.contents) != id {
            return Err(RepositoryError::InvalidHead);
        }
        Ok(object)
    }

    pub fn check_loose_hashes(&self) -> Result<usize, RepositoryError> {
        self.check_object_storage(false).map(|counts| counts.0)
    }

    /// Walk physical refs and HEAD. Packed rows shadowed by loose refs are
    /// outside the active graph, just as in Git's files ref backend.
    pub fn check_ref_graph_at(
        start: &str,
        selected_worktree: bool,
    ) -> Result<usize, RepositoryError> {
        Self::check_ref_graph_storage_at(start, selected_worktree, false).map(|refs| refs.len())
    }

    /// Checks a published mirror whose storage includes the derived transport
    /// pack listing. The ref graph and stored object checks are unchanged.
    pub fn check_mirror_ref_graph_at(start: &str) -> Result<Vector<(Text, ObjectId)>, RepositoryError> {
        Self::check_ref_graph_storage_at(start, false, true)
    }

    fn check_ref_graph_storage_at(
        start: &str,
        selected_worktree: bool,
        allow_pack_metadata: bool,
    ) -> Result<Vector<(Text, ObjectId)>, RepositoryError> {
        let repo = Self::discover_layout(start, true)?;
        repo.fsck_remaining.set(Some(MAX_FSCK_EXPANSION));
        repo.check_object_storage_with_pack_metadata(true, allow_pack_metadata)?;
        repo.check_ref_graph(selected_worktree)
    }

    fn check_ref_graph(&self, selected_worktree: bool) -> Result<Vector<(Text, ObjectId)>, RepositoryError> {
        let roots = self.ref_graph_roots()?;
        let admins = self.graph_worktree_admins(selected_worktree)?;
        let auxiliary = self.index_and_reflog_roots(&admins, &roots)?;
        let mut pending: Vector<_> = roots.iter().map(|(name, id)| {
            let kind = if name == "HEAD" || name.starts_with("refs/heads/") {
                Some(ObjectKind::Commit)
            } else {
                None
            };
            (*id, kind)
        }).collect();
        if auxiliary.len() > MAX_WORKTREE_ENTRIES.saturating_sub(pending.len()) {
            return Err(RepositoryError::TooManyFiles);
        }
        pending.extend(auxiliary.iter().copied());
        self.validate_object_links(pending, &mut |_| Ok(None), true)?;
        if self.ref_graph_roots()? != roots
            || self.graph_worktree_admins(selected_worktree)? != admins
            || self.index_and_reflog_roots(&admins, &roots)? != auxiliary
        {
            return Err(RepositoryError::CheckpointChanged);
        }
        Ok(roots)
    }

    fn graph_worktree_admins(&self, selected_worktree: bool) -> Result<Vector<Text>, RepositoryError> {
        if selected_worktree {
            return Ok(Vector::from([self.worktree_admin().into()]));
        }
        let mut admins = Vector::from([self.git_dir.clone()]);
        let Some(registry) = read_directory(&self.git_dir)?.into_iter().find(|e| e.name == "worktrees") else {
            return Ok(admins);
        };
        if !registry.is_directory || registry.is_symlink {
            return Err(RepositoryError::UnsupportedLayout);
        }
        let registry = join_path(&self.git_dir, "worktrees");
        for entry in read_directory(&registry)? {
            if !entry.is_directory || entry.is_symlink || admins.len() >= 128 {
                return Err(RepositoryError::UnsupportedLayout);
            }
            let admin = join_path(&registry, &entry.name);
            let file = File::open_regular(&join_path(&admin, "gitdir"))?;
            let bytes = read_open_file_bounded(file, 4096)?;
            let line = core::str::from_utf8(&bytes).map_err(|_| RepositoryError::UnsupportedLayout)?;
            let marker = line.trim_end_matches(['\r', '\n']);
            if !mrml_runtime::path_is_absolute(marker) || marker.chars().any(char::is_control)
                || !Text::from(marker).replace("\\", "/").ends_with("/.git")
            {
                return Err(RepositoryError::UnsupportedLayout);
            }
            #[cfg(any(windows, target_os = "linux"))]
            {
                let root = parent_path(marker).ok_or(RepositoryError::UnsupportedLayout)?;
                let marker = join_path(&canonical_path(root)?, ".git");
                let (common, linked) = linked_status_directories(&marker)?;
                if common != canonical_path(&self.git_dir)? || canonical_path(&admin)? != linked {
                    return Err(RepositoryError::UnsupportedLayout);
                }
                admins.push(linked);
            }
            #[cfg(not(any(windows, target_os = "linux")))]
            return Err(RepositoryError::UnsupportedLayout);
        }
        admins.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        if !admins.iter().any(|admin| admin == self.worktree_admin()) {
            return Err(RepositoryError::UnsupportedLayout);
        }
        Ok(admins)
    }

    fn index_and_reflog_roots(&self, admins: &[Text], refs: &[(Text, ObjectId)]) -> Result<Vector<(ObjectId, Option<ObjectKind>)>, RepositoryError> {
        let mut roots = Vector::new();
        let mut budget = MAX_INDEX_BYTES;
        let primary_included = admins.iter().any(|admin| admin == &self.git_dir);
        self.read_graph_logs(&self.git_dir, primary_included, true, &mut budget, &mut roots)?;
        for private in admins {
            let linked = private != &self.git_dir;
            if private.as_str() != self.worktree_admin() {
                roots.push((self.graph_head(private, refs)?, Some(ObjectKind::Commit)));
            }
            for entry in read_directory(private)? {
                let path = join_path(private, &entry.name);
                match entry.name.as_str() {
                    "index.lock" | "config.worktree" => return Err(RepositoryError::UnsupportedLayout),
                    "refs" if linked && entry.is_directory && !entry.is_symlink
                        && read_directory(&path)?.is_empty() => {}
                    "refs" | "packed-refs" if linked => {
                        return Err(RepositoryError::UnsupportedLayout);
                    }
                    "index" if !entry.is_directory && !entry.is_symlink => {
                        let bytes = read_open_file_bounded(File::open_regular(&path)?, MAX_INDEX_BYTES)?;
                        for entry in Index::parse_with_format(&bytes, self.object_format)?.entries {
                            if !matches!(entry.mode, 0o100644 | 0o100755 | 0o120000) || entry.id.is_zero() {
                                return Err(RepositoryError::UnsupportedFileType);
                            }
                            if roots.len() >= MAX_WORKTREE_ENTRIES {
                                return Err(RepositoryError::TooManyFiles);
                            }
                            roots.push((entry.id, Some(ObjectKind::Blob)));
                        }
                    }
                    "index" => return Err(RepositoryError::UnsupportedLayout),
                    _ => {}
                }
            }
            if linked {
                self.read_graph_logs(private, true, false, &mut budget, &mut roots)?;
            }
        }
        if roots.len() > MAX_WORKTREE_ENTRIES {
            return Err(RepositoryError::TooManyFiles);
        }
        roots.sort_unstable_by(|a,b| a.0.as_bytes().cmp(b.0.as_bytes()).then_with(|| a.1.is_some().cmp(&b.1.is_some())));
        Ok(roots)
    }

    fn read_graph_logs(
        &self, admin: &str, include_head: bool, include_refs: bool, budget: &mut usize,
        roots: &mut Vector<(ObjectId, Option<ObjectKind>)>,
    ) -> Result<(), RepositoryError> {
        if let Some(logs) = read_directory(admin)?.into_iter().find(|e| e.name == "logs") {
            if !logs.is_directory || logs.is_symlink {
                return Err(RepositoryError::UnsupportedLayout);
            }
            self.inventory_reflogs(admin, "logs", 0, include_head, include_refs, budget, roots)?;
        }
        Ok(())
    }

    fn inventory_reflogs(
        &self, admin: &str, prefix: &str, depth: usize,
        include_head: bool, include_refs: bool, budget: &mut usize,
        roots: &mut Vector<(ObjectId, Option<ObjectKind>)>,
    ) -> Result<(), RepositoryError> {
        if depth > MAX_DEPTH {
            return Err(RepositoryError::TooDeep);
        }
        for entry in read_directory(&join_path(admin, prefix))? {
            let name = mrml_runtime::mrml_format!("{prefix}/{}", entry.name);
            let relative = &name[5..];
            if relative == "HEAD" && !include_head {
                continue;
            }
            if relative != "HEAD" && !include_refs {
                return Err(RepositoryError::UnsupportedLayout);
            }
            if entry.is_symlink {
                return Err(RepositoryError::UnsupportedLayout);
            }
            if relative != "HEAD" && relative != "refs" {
                validate_reference(relative)?;
            }
            if *budget == 0 {
                return Err(RepositoryError::TooManyFiles);
            }
            *budget -= 1;
            if entry.is_directory && relative != "HEAD" {
                self.inventory_reflogs(admin, &name, depth + 1, include_head, include_refs, budget, roots)?;
                continue;
            }
            if relative == "refs" {
                return Err(RepositoryError::UnsupportedLayout);
            }
            let file = File::open_regular(&join_path(admin, &name))?;
            let bytes = read_open_file_bounded(file, (*budget).min(8 * 1024 * 1024))?;
            *budget -= bytes.len();
            if !bytes.is_empty() && !bytes.ends_with(b"\n") {
                return Err(RepositoryError::InvalidReference);
            }
            for line in bytes.strip_suffix(b"\n").into_iter().flat_map(|body| body.split(|b| *b == b'\n')) {
                let mut fields = line.splitn(3, |b| *b == b' ');
                for _ in 0..2 {
                    let id = fields.next().and_then(|field| core::str::from_utf8(field).ok())
                        .and_then(|hex| ObjectId::parse_for(self.object_format, hex))
                        .ok_or(RepositoryError::InvalidReference)?;
                    if !id.is_zero() {
                        if roots.len() >= MAX_WORKTREE_ENTRIES {
                            return Err(RepositoryError::TooManyFiles);
                        }
                        roots.push((id, None));
                    }
                }
                if fields.next().is_none_or(|metadata| metadata.is_empty()) {
                    return Err(RepositoryError::InvalidReference);
                }
            }
        }
        Ok(())
    }

    fn ref_graph_roots(&self) -> Result<Vector<(Text, ObjectId)>, RepositoryError> {
        self.physical_ref_roots(false)
    }

    fn sorted_ref_listing(
        &self,
        include_head: bool,
        mut select: impl FnMut(&str) -> bool,
    ) -> Result<Vector<(Text, ObjectId)>, RepositoryError> {
        let mut refs = self.physical_ref_records(true)?;
        if self.linked_admin.is_some() {
            let admin = self.worktree_admin();
            let admin_entries = read_directory(admin)?;
            if let Some(private) = admin_entries.iter().find(|entry| entry.name == "refs") {
                if private.is_symlink || !private.is_directory
                    || !read_directory(&join_path(admin, "refs"))?.is_empty()
                {
                    return Err(RepositoryError::UnsupportedLayout);
                }
            }
            if refs.iter().any(|(name, _)| {
                matches!(name.split('/').nth(1), Some("bisect" | "rewritten" | "worktree"))
            }) {
                return Err(RepositoryError::UnsupportedLayout);
            }
        }
        if include_head && let Some(id) = self.head_record(self.worktree_admin(), &refs)? {
            refs.push(("HEAD".into(), id));
        }
        refs.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        Ok(refs.into_iter()
            .filter(|(name, _)| name == "HEAD" || select(name)).collect())
    }

    pub fn show_ref_listing(
        start: &str,
        include_head: bool,
        dereference: bool,
        abbreviation: Option<usize>,
        select: impl FnMut(&str) -> bool,
    ) -> Result<Vector<(Text, Text, Option<Text>)>, RepositoryError> {
        let repo = Self::discover_layout(start, true)?;
        let refs = repo.sorted_ref_listing(include_head, select)?;
        let prefixes = if refs.is_empty() { None } else { repo.ref_display_prefixes(abbreviation)? };
        refs.into_iter().map(|(name, id)| {
            let peeled = repo.inspect_ref_object(id, dereference)?;
            let id = Self::render_ref_id(id, prefixes.as_ref())?;
            let peeled = peeled.map(|id| Self::render_ref_id(id, prefixes.as_ref())).transpose()?;
            Ok((name, id, peeled))
        }).collect()
    }

    /// Emit the fixed refname/objectname inventory used by local fixture tooling.
    pub fn ref_inventory_at(start: &str, patterns: &[Text]) -> Result<Text, RepositoryError> {
        Self::ref_inventory_with_kind_at(start, patterns, false)
    }

    /// Emit the same verified inventory with an optional direct object type.
    pub fn ref_inventory_with_kind_at(
        start: &str, patterns: &[Text], include_kind: bool,
    ) -> Result<Text, RepositoryError> {
        if patterns.len() > 64 || patterns.iter().any(|pattern| pattern.len() > 4096) {
            return Err(RepositoryError::TooManyFiles);
        }
        for pattern in patterns {
            let prefix = pattern.strip_suffix('/').unwrap_or(pattern);
            if prefix != "refs" {
                validate_reference(prefix)?;
            }
        }
        let selected = |name: &str| {
            patterns.is_empty() || patterns.iter().any(|pattern| {
                name.strip_prefix(pattern.as_str()).is_some_and(|suffix| {
                    pattern.ends_with('/') || suffix.is_empty() || suffix.starts_with('/')
                })
            })
        };
        let repo = Self::discover_layout(start, true)?;
        repo.fsck_remaining.set(Some(64 * 1024 * 1024));
        let refs = repo.sorted_ref_listing(false, selected)?;
        if refs.len() > 1024 {
            return Err(RepositoryError::TooManyFiles);
        }
        let mut verified = Vector::new();
        let mut output = Text::new();
        for (name, id) in &refs {
            let hex = id.to_hex();
            let row_len = name.len() + hex.len() + 2;
            let remaining = (1024 * 1024usize).saturating_sub(output.len());
            if row_len > remaining {
                return Err(RepositoryError::FileTooLarge);
            }
            let kind = match verified.iter().find(|(known, _)| known == id) {
                Some((_, kind)) => *kind,
                None => {
                    let kind = repo.read_object(*id)?.kind;
                    verified.push((*id, kind));
                    kind
                }
            };
            let extra = if include_kind { 1 + kind.name().len() } else { 0 };
            if extra > remaining - row_len {
                return Err(RepositoryError::FileTooLarge);
            }
            output.push_str(name);
            output.push(' ');
            output.push_str(&hex);
            if include_kind {
                output.push(' ');
                output.push_str(kind.name());
            }
            output.push('\n');
        }
        if repo.sorted_ref_listing(false, selected)? != refs {
            return Err(RepositoryError::CheckpointChanged);
        }
        Ok(output)
    }

    fn ref_display_prefixes(
        &self, abbreviation: Option<usize>,
    ) -> Result<Option<(Vector<ObjectId>, usize)>, RepositoryError> {
        let Some(length) = abbreviation.filter(|&length| length < self.object_format.hash_len() * 2) else {
            return Ok(None);
        };
        if length == 0 {
            self.recovery_log_config()?;
        }
        let (ids, automatic) = self.object_names_for_abbreviation(true)?;
        let minimum = if length == 0 { automatic } else { length.max(4) };
        Ok(Some((ids, minimum)))
    }

    fn render_ref_id(
        id: ObjectId, prefixes: Option<&(Vector<ObjectId>, usize)>,
    ) -> Result<Text, RepositoryError> {
        let hex = id.to_hex();
        if let Some((ids, minimum)) = prefixes {
            let length = Self::unique_object_prefix_len(ids, id, &hex, *minimum)?;
            return Ok(Text::from(&hex[..length]));
        }
        Ok(hex)
    }

    fn physical_ref_roots(&self, include_remote_head: bool) -> Result<Vector<(Text, ObjectId)>, RepositoryError> {
        let mut refs = self.physical_ref_records(include_remote_head)?;
        refs.push(("HEAD".into(), self.graph_head(self.worktree_admin(), &refs)?));
        refs.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        Ok(refs)
    }

    fn physical_ref_records(&self, include_remote_head: bool) -> Result<Vector<(Text, ObjectId)>, RepositoryError> {
        let admin = read_directory(&self.git_dir)?;
        for entry in &admin {
            if matches!(entry.name.as_str(), "shallow" | "commondir" | "reftable" | "packed-refs.lock")
                || (matches!(entry.name.as_str(), "HEAD" | "packed-refs") && (entry.is_symlink || entry.is_directory))
                || (entry.name == "refs" && (entry.is_symlink || !entry.is_directory))
            {
                return Err(RepositoryError::UnsupportedLayout);
            }
        }
        let mut refs = Vector::new();
        let mut remote_heads = Vector::new();
        if admin.iter().any(|entry| entry.name == "refs") {
            self.inventory_loose_refs("refs", 0, &mut refs, include_remote_head.then_some(&mut remote_heads))?;
        }
        for (name, id, peeled) in self.packed_reference_records()? {
            if let Some(expected) = peeled {
                self.verify_packed_peel(id, expected)?;
            }
            if !refs.iter().any(|(loose, _)| loose == &name) {
                refs.push((name, id));
            }
        }
        for (name, target) in remote_heads {
            let id = refs.iter().find(|(reference, _)| reference == &target)
                .map(|(_, id)| *id)
                .ok_or(RepositoryError::ReferenceMissing)?;
            if refs.iter().any(|(reference, _)| reference == &name) {
                return Err(RepositoryError::UnsupportedLayout);
            }
            refs.push((name, id));
        }
        if refs.len() > MAX_WORKTREE_ENTRIES {
            return Err(RepositoryError::TooManyFiles);
        }
        Ok(refs)
    }

    fn graph_head(&self, admin: &str, refs: &[(Text, ObjectId)]) -> Result<ObjectId, RepositoryError> {
        self.head_record(admin, refs)?.ok_or(RepositoryError::ReferenceMissing)
    }

    fn head_record(&self, admin: &str, refs: &[(Text, ObjectId)]) -> Result<Option<ObjectId>, RepositoryError> {
        let head_path = join_path(admin, "HEAD");
        let head = read_open_file_bounded(File::open_regular(&head_path)?, 4096)?;
        let value = core::str::from_utf8(&head).map_err(|_| RepositoryError::InvalidReference)?.trim_end_matches(['\r','\n']);
        if let Some(target) = value.strip_prefix("ref: ") {
            validate_reference(target)?;
            if !target.starts_with("refs/heads/") {
                return Err(RepositoryError::UnsupportedLayout);
            }
            Ok(refs.iter().find(|(name, _)| name == target).map(|(_, id)| *id))
        } else {
            ObjectId::parse_for(self.object_format, value).map(Some).ok_or(RepositoryError::InvalidReference)
        }
    }

    fn inventory_loose_refs(
        &self, prefix: &str, depth: usize, refs: &mut Vector<(Text, ObjectId)>,
        mut remote_heads: Option<&mut Vector<(Text, Text)>>,
    ) -> Result<(), RepositoryError> {
        if depth > MAX_DEPTH {
            return Err(RepositoryError::TooDeep);
        }
        for entry in read_directory(&join_path(&self.git_dir, prefix))? {
            if entry.is_symlink || refs.len() >= MAX_WORKTREE_ENTRIES {
                return Err(RepositoryError::UnsupportedLayout);
            }
            let name = mrml_runtime::mrml_format!("{prefix}/{}", entry.name);
            validate_reference(&name)?;
            if entry.is_directory {
                self.inventory_loose_refs(&name, depth + 1, refs, remote_heads.as_deref_mut())?;
            } else {
                let path = join_path(&self.git_dir, &name);
                let bytes = read_open_file_bounded(File::open_regular(&path)?, 4096)?;
                let value = core::str::from_utf8(&bytes).map_err(|_| RepositoryError::InvalidReference)?;
                let value = value.trim_end_matches(['\r', '\n']);
                if let Some(heads) = remote_heads.as_deref_mut()
                    && let Some(target) = value.strip_prefix("ref: ")
                {
                    let remote = name.strip_prefix("refs/remotes/").and_then(|v| v.strip_suffix("/HEAD"))
                        .filter(|v| !v.is_empty() && !v.contains('/'))
                        .ok_or(RepositoryError::UnsupportedLayout)?;
                    let target_tail = target.strip_prefix("refs/remotes/")
                        .and_then(|v| v.split_once('/'))
                        .filter(|(owner, branch)| *owner == remote && *branch != "HEAD");
                    validate_reference(target)?;
                    if target_tail.is_none() || heads.len() >= MAX_WORKTREE_ENTRIES {
                        return Err(RepositoryError::UnsupportedLayout);
                    }
                    heads.push((name, Text::from(target)));
                } else {
                    let id = ObjectId::parse_for(self.object_format, value)
                        .ok_or(RepositoryError::InvalidReference)?;
                    refs.push((name, id));
                }
            }
        }
        Ok(())
    }

    pub fn validate_reachable_refs(&self) -> Result<usize, RepositoryError> {
        let mut tips = Vector::new();
        for (_, id) in self.branches()? {
            if !tips.contains(&id) {
                tips.push(id);
            }
        }
        for (_, id) in self.tags()? {
            let commit = self.peel_commit(id)?;
            if !tips.contains(&commit) {
                tips.push(commit);
            }
        }
        if let Some(head) = self.head()? {
            let commit = self.peel_commit(head)?;
            if !tips.contains(&commit) {
                tips.push(commit);
            }
        }
        self.validate_commit_tips(&tips)?;
        Ok(tips.len())
    }

    /// Inspect an object's type without allowing linked-worktree mutation.
    pub fn object_kind_at(start: &str, revision: &str) -> Result<ObjectKind, RepositoryError> {
        let repo = Self::discover_layout(start, true)?;
        if repo.linked_admin.is_some() && revision == "HEAD" {
            repo.read_commit(repo.resolve_revision(revision)?)?;
            return Ok(ObjectKind::Commit);
        }
        let (name, expected_kind) = if let Some(name) = revision.strip_suffix("^{commit}") {
            (name, Some(ObjectKind::Commit))
        } else if let Some(name) = revision.strip_suffix("^{tag}") {
            (name, Some(ObjectKind::Tag))
        } else {
            (revision, None)
        };
        let tag = if name.starts_with("refs/tags/") {
            Some(repo.read_reference(name)?.ok_or(RepositoryError::ReferenceMissing)?)
        } else if name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
            && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
            && ObjectId::parse_for(repo.object_format, name).is_none()
        {
            let reference = mrml_runtime::mrml_format!("refs/tags/{name}");
            let tag = repo.read_reference(&reference)?;
            if tag.is_some()
                && repo.read_reference(&mrml_runtime::mrml_format!("refs/{name}"))?.is_some()
            {
                return Err(RepositoryError::InvalidReference);
            }
            tag
        } else {
            None
        };
        if let Some(id) = tag {
            let id = if expected_kind == Some(ObjectKind::Commit) { repo.peel_commit(id)? } else { id };
            let kind = repo.read_object(id)?.kind;
            if expected_kind.is_some_and(|expected| expected != kind) {
                return Err(RepositoryError::InvalidReference);
            }
            return Ok(kind);
        }
        let id = if repo.linked_admin.is_some() {
            ObjectId::parse_for(repo.object_format, revision)
                .ok_or(RepositoryError::InvalidReference)?
        } else {
            repo.resolve_revision(revision)?
        };
        Ok(repo.read_object(id)?.kind)
    }

    pub fn resolve_revision(&self, revision: &str) -> Result<ObjectId, RepositoryError> {
        if let Some(split) = revision.find(['~', '^']) {
            if split == 0 {
                return Err(RepositoryError::InvalidReference);
            }
            let mut id = self.resolve_revision(&revision[..split])?;
            let bytes = revision.as_bytes();
            let mut cursor = split;
            while cursor < bytes.len() {
                let operator = bytes[cursor];
                cursor += 1;
                let start = cursor;
                while cursor < bytes.len() && bytes[cursor].is_ascii_digit() {
                    cursor += 1;
                }
                let count = if start == cursor {
                    1
                } else {
                    revision[start..cursor]
                        .parse::<usize>()
                        .map_err(|_| RepositoryError::InvalidReference)?
                };
                if count > 1_000_000 {
                    return Err(RepositoryError::TooManyFiles);
                }
                id = self.peel_commit(id)?;
                if operator == b'~' {
                    for _ in 0..count {
                        id = self
                            .read_commit(id)?
                            .parents
                            .first()
                            .copied()
                            .ok_or(RepositoryError::ReferenceMissing)?;
                    }
                } else if count != 0 {
                    id = self
                        .read_commit(id)?
                        .parents
                        .get(count - 1)
                        .copied()
                        .ok_or(RepositoryError::ReferenceMissing)?;
                }
            }
            return Ok(id);
        }
        if revision == "HEAD" {
            return self.head()?.ok_or(RepositoryError::ReferenceMissing);
        }
        if let Some(id) = ObjectId::parse_for(self.object_format, revision) {
            return Ok(id);
        }
        if revision.starts_with("refs/") {
            validate_reference(revision)?;
            return self
                .read_reference(revision)?
                .ok_or(RepositoryError::ReferenceMissing);
        }
        for prefix in ["refs/heads", "refs/tags"] {
            let reference = mrml_runtime::mrml_format!("{prefix}/{revision}");
            validate_reference(&reference)?;
            if let Some(id) = self.read_reference(&reference)? {
                return Ok(id);
            }
        }
        Err(RepositoryError::ReferenceMissing)
    }

    fn peel_commit(&self, mut id: ObjectId) -> Result<ObjectId, RepositoryError> {
        for _ in 0..128 {
            let object = self.read_object(id)?;
            match object.kind {
                ObjectKind::Commit => return Ok(id),
                ObjectKind::Tag => {
                    id = core::str::from_utf8(&object.contents)
                        .map_err(|_| RepositoryError::InvalidReference)?
                        .lines()
                        .find_map(|line| line.strip_prefix("object "))
                        .and_then(|value| ObjectId::parse_for(self.object_format, value))
                        .ok_or(RepositoryError::InvalidReference)?;
                }
                _ => return Err(RepositoryError::InvalidReference),
            }
        }
        Err(RepositoryError::TooDeep)
    }

    fn read_reference(&self, reference: &str) -> Result<Option<ObjectId>, RepositoryError> {
        validate_reference(reference)?;
        if let Some(remote_reference) = reference.strip_prefix("refs/remotes/")
            && let Some((remote, branch)) = remote_reference.split_once('/')
            && let Some(refs) = self.active_remote_refs(remote)?
        {
            return Ok(refs
                .into_iter()
                .find(|(name, _)| name == branch)
                .map(|(_, id)| id));
        }
        let path = join_path(&self.git_dir, reference);
        if path_is_file(&path) {
            let value = read_file_text_bounded(&path, 4096)?;
            return ObjectId::parse_for(self.object_format, value.trim())
                .map(Some)
                .ok_or(RepositoryError::InvalidReference);
        }
        Ok(self
            .packed_references()?
            .into_iter()
            .find(|(name, _)| name == reference)
            .map(|(_, id)| id))
    }

    fn packed_references(&self) -> Result<Vector<(Text, ObjectId)>, RepositoryError> {
        Ok(self.packed_reference_records()?.into_iter().map(|(name, id, _)| (name, id)).collect())
    }

    fn verify_packed_peel(&self, id: ObjectId, expected: ObjectId) -> Result<(), RepositoryError> {
        if self.peeled_tag_target(id)? == Some(expected) {
            Ok(())
        } else {
            Err(RepositoryError::InvalidReference)
        }
    }

    fn inspect_ref_object(&self, id: ObjectId, dereference: bool) -> Result<Option<ObjectId>, RepositoryError> {
        if dereference {
            self.peeled_tag_target(id)
        } else {
            self.read_object(id)?;
            Ok(None)
        }
    }

    fn peeled_tag_target(&self, mut id: ObjectId) -> Result<Option<ObjectId>, RepositoryError> {
        let invalid = RepositoryError::InvalidReference;
        let mut target_kind = None;
        for _ in 0..128 {
            let object = self.read_object(id)?;
            if target_kind.is_some_and(|kind| object.kind != kind) {
                return Err(invalid);
            }
            if object.kind != ObjectKind::Tag {
                return Ok(target_kind.map(|_| id));
            }
            let text = core::str::from_utf8(&object.contents).map_err(|_| invalid)?;
            let mut lines = text.lines();
            id = lines.next().and_then(|line| line.strip_prefix("object "))
                .and_then(|hex| ObjectId::parse_for(self.object_format, hex)).ok_or(invalid)?;
            target_kind = Some(match lines.next().and_then(|line| line.strip_prefix("type ")) {
                Some("commit") => ObjectKind::Commit,
                Some("tree") => ObjectKind::Tree,
                Some("blob") => ObjectKind::Blob,
                Some("tag") => ObjectKind::Tag,
                _ => return Err(invalid),
            });
        }
        Err(RepositoryError::TooDeep)
    }

    fn packed_reference_records(&self) -> Result<Vector<(Text, ObjectId, Option<ObjectId>)>, RepositoryError> {
        let path = join_path(&self.git_dir, "packed-refs");
        if !path_is_file(&path) {
            return Ok(Vector::new());
        }
        let text = read_file_text_bounded(&path, MAX_PACKED_REFS_BYTES)?;
        self.parse_packed_reference_records(&text)
    }

    fn parse_packed_reference_records(
        &self,
        text: &str,
    ) -> Result<Vector<(Text, ObjectId, Option<ObjectId>)>, RepositoryError> {
        let mut output: Vector<(Text, ObjectId, Option<ObjectId>)> = Vector::new();
        let mut can_peel = false;
        for line in text.lines() {
            if line.is_empty() || line.starts_with('#') {
                can_peel = false;
                continue;
            }
            if let Some(hex) = line.strip_prefix('^') {
                if !can_peel || ObjectId::parse_for(self.object_format, hex).is_none() {
                    return Err(RepositoryError::InvalidReference);
                }
                output.last_mut().ok_or(RepositoryError::InvalidReference)?.2 =
                    ObjectId::parse_for(self.object_format, hex);
                can_peel = false;
                continue;
            }
            let (hex, reference) = line
                .split_once(' ')
                .ok_or(RepositoryError::InvalidReference)?;
            validate_reference(reference)?;
            let id = ObjectId::parse_for(self.object_format, hex)
                .ok_or(RepositoryError::InvalidReference)?;
            if output.len() >= MAX_WORKTREE_ENTRIES
                || output.iter().any(|(existing, _, _)| existing == reference)
            {
                return Err(RepositoryError::InvalidReference);
            }
            output.push((reference.into(), id, None));
            can_peel = reference.starts_with("refs/tags/");
        }
        Ok(output)
    }

    pub fn read_commit(&self, id: ObjectId) -> Result<Commit, RepositoryError> {
        self.read_commit_with_budget(id, None)
    }

    fn read_commit_with_budget(
        &self,
        id: ObjectId,
        remaining: Option<&mut usize>,
    ) -> Result<Commit, RepositoryError> {
        let object = self.read_object(id)?;
        if object.kind != ObjectKind::Commit {
            return Err(RepositoryError::InvalidReference);
        }
        if let Some(remaining) = remaining {
            *remaining = remaining.checked_sub(object.contents.len())
                .ok_or(RepositoryError::GraphByteBudgetExceeded)?;
        }
        Ok(Commit::parse_with_format(
            &object.contents,
            self.object_format,
        )?)
    }

    pub fn history(
        &self,
        start: ObjectId,
        limit: usize,
    ) -> Result<Vector<(ObjectId, Commit)>, RepositoryError> {
        let mut history = Vector::new();
        let mut next = Some(start);
        while let Some(id) = next {
            if history.len() >= limit {
                break;
            }
            let commit = self.read_commit(id)?;
            next = commit.parents.first().copied();
            history.push((id, commit));
        }
        Ok(history)
    }

    pub fn tree_index(&self, tree: ObjectId) -> Result<Index, RepositoryError> {
        let mut index = Index::empty_with_format(self.object_format);
        self.flatten_tree(tree, "", 0, &mut index)?;
        Ok(index)
    }

    fn flatten_tree(
        &self,
        id: ObjectId,
        prefix: &str,
        depth: usize,
        index: &mut Index,
    ) -> Result<(), RepositoryError> {
        if depth > MAX_DEPTH {
            return Err(RepositoryError::TooDeep);
        }
        let object = self.read_object(id)?;
        if object.kind != ObjectKind::Tree {
            return Err(RepositoryError::InvalidReference);
        }
        for entry in parse_tree_with_format(&object.contents, self.object_format)? {
            let path = if prefix.is_empty() {
                entry.name.clone()
            } else {
                mrml_runtime::mrml_format!("{prefix}/{}", entry.name)
            };
            if entry.mode == 0o40000 {
                self.flatten_tree(entry.id, &path, depth + 1, index)?;
            } else if matches!(entry.mode, 0o100644 | 0o100755) {
                if index.entries.len() >= MAX_WORKTREE_ENTRIES {
                    return Err(RepositoryError::TooManyFiles);
                }
                let object = self.read_object(entry.id)?;
                if object.kind != ObjectKind::Blob {
                    return Err(RepositoryError::InvalidReference);
                }
                index.upsert(IndexEntry {
                    path,
                    id: entry.id,
                    mode: entry.mode,
                    size: object
                        .contents
                        .len()
                        .try_into()
                        .map_err(|_| RepositoryError::FileTooLarge)?,
                    stage: 0,
                });
            } else {
                return Err(RepositoryError::UnsupportedFileType);
            }
        }
        Ok(())
    }

    pub fn switch_branch(&self, branch: &str) -> Result<ObjectId, RepositoryError> {
        validate_reference(&mrml_runtime::mrml_format!("refs/heads/{branch}"))?;
        if !self.changes()?.is_empty() {
            return Err(RepositoryError::WorktreeDirty);
        }
        let id = self.resolve_revision(branch)?;
        let commit = self.read_commit(id)?;
        let target = self.tree_index(commit.tree)?;
        let current = self.index()?;
        let smudge_crlf = self.autocrlf_mode()?.1;
        let mut files: Vector<(Text, Vector<u8>)> = Vector::new();
        for entry in &target.entries {
            let object = self.read_object(entry.id)?;
            if object.kind != ObjectKind::Blob {
                return Err(RepositoryError::InvalidReference);
            }
            files.push((entry.path.clone(), object.contents));
        }
        for entry in &current.entries {
            if target.entry(&entry.path).is_none() {
                let path = join_path(&self.worktree, &entry.path);
                if path_is_file(&path) {
                    mrml_runtime::remove_file(&path)?;
                }
            }
        }
        for (relative, contents) in files {
            let path = join_path(&self.worktree, &relative);
            if let Some(parent) = parent_path(&path) {
                create_dir_all(parent)?;
            }
            write_file(&path, &smudge_worktree_bytes(&contents, smudge_crlf))?;
        }
        self.write_index(&target)?;
        write_file(
            &join_path(&self.git_dir, "HEAD"),
            mrml_runtime::mrml_format!("ref: refs/heads/{branch}\n").as_bytes(),
        )?;
        Ok(id)
    }

    pub fn checkout_branch_at(
        &self,
        branch: &str,
        id: ObjectId,
    ) -> Result<ObjectId, RepositoryError> {
        let reference = mrml_runtime::mrml_format!("refs/heads/{branch}");
        validate_reference(&reference)?;
        let commit = self.read_commit(id)?;
        if !self.changes()?.is_empty() {
            return Err(RepositoryError::WorktreeDirty);
        }
        let target = self.tree_index(commit.tree)?;
        self.materialize_index(&target)?;
        let path = join_path(&self.git_dir, &reference);
        if let Some(parent) = parent_path(&path) {
            create_dir_all(parent)?;
        }
        write_file(&path, mrml_runtime::mrml_format!("{id}\n").as_bytes())?;
        write_file(
            &join_path(&self.git_dir, "HEAD"),
            mrml_runtime::mrml_format!("ref: {reference}\n").as_bytes(),
        )?;
        Ok(id)
    }

    pub fn fast_forward(&self, revision: &str) -> Result<MergeOutcome, RepositoryError> {
        if !self.changes()?.is_empty() {
            return Err(RepositoryError::WorktreeDirty);
        }
        let current = self.head()?.ok_or(RepositoryError::ReferenceMissing)?;
        let target = self.resolve_revision(revision)?;
        if self.is_ancestor(target, current)? {
            return Ok(MergeOutcome::UpToDate);
        }
        if !self.is_ancestor(current, target)? {
            return Err(RepositoryError::MergeRequired);
        }
        let commit = self.read_commit(target)?;
        let index = self.tree_index(commit.tree)?;
        self.materialize_index(&index)?;
        let branch = self
            .current_branch()?
            .ok_or(RepositoryError::DetachedHead)?;
        let path = join_path(
            &self.git_dir,
            &mrml_runtime::mrml_format!("refs/heads/{branch}"),
        );
        let lock = mrml_runtime::mrml_format!("{path}.lock");
        if path_exists(&lock) {
            return Err(RepositoryError::AlreadyExists);
        }
        write_file(&lock, mrml_runtime::mrml_format!("{target}\n").as_bytes())?;
        mrml_runtime::rename_file(&lock, &path)?;
        Ok(MergeOutcome::FastForward(target))
    }

    pub fn is_ancestor(
        &self,
        ancestor: ObjectId,
        descendant: ObjectId,
    ) -> Result<bool, RepositoryError> {
        const MAX_COMMITS: usize = 1_000_000;
        let mut pending = Vector::from([descendant]);
        let mut seen: Vector<ObjectId> = Vector::new();
        while let Some(id) = pending.pop() {
            if id == ancestor {
                return Ok(true);
            }
            if seen.iter().any(|value| *value == id) {
                continue;
            }
            if seen.len() >= MAX_COMMITS {
                return Err(RepositoryError::TooManyFiles);
            }
            seen.push(id);
            pending.extend(self.read_commit(id)?.parents.iter().copied());
        }
        Ok(false)
    }

    pub fn merge(
        &self,
        revision: &str,
        name: &str,
        email: &str,
        timestamp: u64,
    ) -> Result<MergeOutcome, RepositoryError> {
        validate_identity(name, email)?;
        if !self.changes()?.is_empty() {
            return Err(RepositoryError::WorktreeDirty);
        }
        let current = self.head()?.ok_or(RepositoryError::ReferenceMissing)?;
        let target = self.resolve_revision(revision)?;
        if self.is_ancestor(target, current)? {
            return Ok(MergeOutcome::UpToDate);
        }
        if !self.is_ancestor(current, target)? {
            write_file(
                &join_path(&self.git_dir, "ORIG_HEAD"),
                mrml_runtime::mrml_format!("{current}\n").as_bytes(),
            )?;
            return self.three_way_merge(current, target, revision, name, email, timestamp);
        }
        let commit = self.read_commit(target)?;
        let target_index = self.tree_index(commit.tree)?;
        self.materialize_index(&target_index)?;
        let branch = self
            .current_branch()?
            .ok_or(RepositoryError::DetachedHead)?;
        let reference = mrml_runtime::mrml_format!("refs/heads/{branch}");
        let path = join_path(&self.git_dir, &reference);
        let lock = mrml_runtime::mrml_format!("{path}.lock");
        if path_exists(&lock) {
            return Err(RepositoryError::AlreadyExists);
        }
        write_file(&lock, mrml_runtime::mrml_format!("{target}\n").as_bytes())?;
        mrml_runtime::rename_file(&lock, &path)?;
        Ok(MergeOutcome::FastForward(target))
    }

    fn merge_base(&self, ours: ObjectId, theirs: ObjectId) -> Result<ObjectId, RepositoryError> {
        const LIMIT: usize = 1_000_000;
        let mut ours_seen = Vector::new();
        let mut pending = Vector::from([ours]);
        while let Some(id) = pending.pop() {
            if ours_seen.iter().any(|value| *value == id) {
                continue;
            }
            if ours_seen.len() >= LIMIT {
                return Err(RepositoryError::TooManyFiles);
            }
            ours_seen.push(id);
            pending.extend(self.read_commit(id)?.parents.iter().copied());
        }
        let mut theirs_seen = Vector::new();
        let mut queue = Vector::from([theirs]);
        let mut cursor = 0;
        while cursor < queue.len() {
            let id = queue[cursor];
            cursor += 1;
            if ours_seen.iter().any(|value| *value == id) {
                return Ok(id);
            }
            if theirs_seen.iter().any(|value| *value == id) {
                continue;
            }
            if theirs_seen.len() >= LIMIT {
                return Err(RepositoryError::TooManyFiles);
            }
            theirs_seen.push(id);
            queue.extend(self.read_commit(id)?.parents.iter().copied());
        }
        Err(RepositoryError::MergeRequired)
    }

    fn three_way_merge(
        &self,
        ours: ObjectId,
        theirs: ObjectId,
        label: &str,
        name: &str,
        email: &str,
        timestamp: u64,
    ) -> Result<MergeOutcome, RepositoryError> {
        let base = self.merge_base(ours, theirs)?;
        let base_index = self.tree_index(self.read_commit(base)?.tree)?;
        let ours_index = self.tree_index(self.read_commit(ours)?.tree)?;
        let theirs_index = self.tree_index(self.read_commit(theirs)?.tree)?;
        let mut names: Vector<Text> = base_index
            .entries
            .iter()
            .map(|entry| entry.path.clone())
            .collect();
        for source in [&ours_index, &theirs_index] {
            for entry in &source.entries {
                if !names.iter().any(|path| path == &entry.path) {
                    names.push(entry.path.clone());
                }
            }
        }
        names.sort_unstable_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
        let mut merged = Index::empty_with_format(self.object_format);
        let mut conflicts: Vector<(Text, Option<Vector<u8>>, Option<Vector<u8>>)> = Vector::new();
        for path in names {
            let b = base_index.entry(&path);
            let o = ours_index.entry(&path);
            let t = theirs_index.entry(&path);
            let chosen = if same_entry(o, t) {
                o
            } else if same_entry(o, b) {
                t
            } else if same_entry(t, b) {
                o
            } else {
                None
            };
            if same_entry(o, t) || same_entry(o, b) || same_entry(t, b) {
                if let Some(entry) = chosen {
                    merged.upsert(entry.clone());
                }
            } else {
                if let Some(entry) = b {
                    let mut value = entry.clone();
                    value.stage = 1;
                    merged.upsert(value);
                }
                if let Some(entry) = o {
                    let mut value = entry.clone();
                    value.stage = 2;
                    merged.upsert(value);
                }
                if let Some(entry) = t {
                    let mut value = entry.clone();
                    value.stage = 3;
                    merged.upsert(value);
                }
                conflicts.push((
                    path,
                    match o {
                        Some(e) => Some(self.read_blob(e.id)?),
                        None => None,
                    },
                    match t {
                        Some(e) => Some(self.read_blob(e.id)?),
                        None => None,
                    },
                ));
            }
        }
        if !conflicts.is_empty() {
            let clean = Index {
                version: 2,
                format: self.object_format,
                entries: merged
                    .entries
                    .iter()
                    .filter(|entry| entry.stage == 0)
                    .cloned()
                    .collect(),
            };
            self.materialize_index(&clean)?;
            for (path, ours_bytes, theirs_bytes) in &conflicts {
                let disk = join_path(&self.worktree, path);
                if let Some(parent) = parent_path(&disk) {
                    create_dir_all(parent)?;
                }
                let ours_text = ours_bytes
                    .as_deref()
                    .and_then(|bytes| core::str::from_utf8(bytes).ok());
                let theirs_text = theirs_bytes
                    .as_deref()
                    .and_then(|bytes| core::str::from_utf8(bytes).ok());
                if let (Some(ours_text), Some(theirs_text)) = (ours_text, theirs_text) {
                    let marked = mrml_runtime::mrml_format!(
                        "<<<<<<< HEAD\n{}=======\n{}>>>>>>> {}\n",
                        ours_text,
                        theirs_text,
                        label
                    );
                    write_file(&disk, marked.as_bytes())?;
                } else if let Some(bytes) = ours_bytes {
                    write_file(&disk, bytes)?;
                }
            }
            self.write_index(&merged)?;
            write_file(
                &join_path(&self.git_dir, "MERGE_HEAD"),
                mrml_runtime::mrml_format!("{theirs}\n").as_bytes(),
            )?;
            return Ok(MergeOutcome::Conflicts(conflicts.len()));
        }
        self.materialize_index(&merged)?;
        let tree = self.write_tree_from_index(&merged)?;
        let message = mrml_runtime::mrml_format!("Merge {label}");
        let id =
            self.create_commit_object(tree, &[ours, theirs], &message, name, email, timestamp)?;
        self.update_current_branch(id)?;
        let original = join_path(&self.git_dir, "ORIG_HEAD");
        if path_is_file(&original) {
            mrml_runtime::remove_file(&original)?;
        }
        Ok(MergeOutcome::Merged(id))
    }

    pub fn abort_merge(&self) -> Result<ObjectId, RepositoryError> {
        let original_path = join_path(&self.git_dir, "ORIG_HEAD");
        let merge_path = join_path(&self.git_dir, "MERGE_HEAD");
        if !path_is_file(&original_path) || !path_is_file(&merge_path) {
            return Err(RepositoryError::ReferenceMissing);
        }
        let value = read_file_text_bounded(&original_path, 4096)?;
        let original = ObjectId::parse_for(self.object_format, value.trim())
            .ok_or(RepositoryError::InvalidReference)?;
        let index = self.tree_index(self.read_commit(original)?.tree)?;
        self.materialize_index(&index)?;
        self.update_current_branch(original)?;
        mrml_runtime::remove_file(&merge_path)?;
        mrml_runtime::remove_file(&original_path)?;
        Ok(original)
    }

    pub fn cherry_pick(
        &self,
        revision: &str,
        committer_name: &str,
        committer_email: &str,
        timestamp: u64,
    ) -> Result<MergeOutcome, RepositoryError> {
        validate_identity(committer_name, committer_email)?;
        if !self.changes()?.is_empty() {
            return Err(RepositoryError::WorktreeDirty);
        }
        let ours = self.head()?.ok_or(RepositoryError::ReferenceMissing)?;
        let theirs = self.resolve_revision(revision)?;
        let picked = self.read_commit(theirs)?;
        if picked.parents.len() > 1 {
            return Err(RepositoryError::MergeRequired);
        }
        let base_index = match picked.parents.first() {
            Some(id) => self.tree_index(self.read_commit(*id)?.tree)?,
            None => Index::empty_with_format(self.object_format),
        };
        let ours_index = self.tree_index(self.read_commit(ours)?.tree)?;
        let theirs_index = self.tree_index(picked.tree)?;
        let mut names: Vector<Text> = base_index
            .entries
            .iter()
            .map(|entry| entry.path.clone())
            .collect();
        for source in [&ours_index, &theirs_index] {
            for entry in &source.entries {
                if !names.iter().any(|path| path == &entry.path) {
                    names.push(entry.path.clone());
                }
            }
        }
        names.sort_unstable_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
        let mut merged = Index::empty_with_format(self.object_format);
        let mut conflicts: Vector<(Text, Option<Vector<u8>>, Option<Vector<u8>>)> = Vector::new();
        for path in names {
            let b = base_index.entry(&path);
            let o = ours_index.entry(&path);
            let t = theirs_index.entry(&path);
            let chosen = if same_entry(o, t) {
                o
            } else if same_entry(o, b) {
                t
            } else if same_entry(t, b) {
                o
            } else {
                None
            };
            if same_entry(o, t) || same_entry(o, b) || same_entry(t, b) {
                if let Some(entry) = chosen {
                    merged.upsert(entry.clone());
                }
            } else {
                if let Some(entry) = b {
                    let mut value = entry.clone();
                    value.stage = 1;
                    merged.upsert(value);
                }
                if let Some(entry) = o {
                    let mut value = entry.clone();
                    value.stage = 2;
                    merged.upsert(value);
                }
                if let Some(entry) = t {
                    let mut value = entry.clone();
                    value.stage = 3;
                    merged.upsert(value);
                }
                conflicts.push((
                    path,
                    match o {
                        Some(e) => Some(self.read_blob(e.id)?),
                        None => None,
                    },
                    match t {
                        Some(e) => Some(self.read_blob(e.id)?),
                        None => None,
                    },
                ));
            }
        }
        write_file(
            &join_path(&self.git_dir, "ORIG_HEAD"),
            mrml_runtime::mrml_format!("{ours}\n").as_bytes(),
        )?;
        if !conflicts.is_empty() {
            let clean = Index {
                version: 2,
                format: self.object_format,
                entries: merged
                    .entries
                    .iter()
                    .filter(|entry| entry.stage == 0)
                    .cloned()
                    .collect(),
            };
            self.materialize_index(&clean)?;
            for (path, ours_bytes, theirs_bytes) in &conflicts {
                let disk = join_path(&self.worktree, path);
                if let Some(parent) = parent_path(&disk) {
                    create_dir_all(parent)?;
                }
                if let (Some(a), Some(b)) = (
                    ours_bytes
                        .as_deref()
                        .and_then(|v| core::str::from_utf8(v).ok()),
                    theirs_bytes
                        .as_deref()
                        .and_then(|v| core::str::from_utf8(v).ok()),
                ) {
                    write_file(
                        &disk,
                        mrml_runtime::mrml_format!(
                            "<<<<<<< HEAD\n{a}=======\n{b}>>>>>>> {revision}\n"
                        )
                        .as_bytes(),
                    )?;
                } else if let Some(bytes) = ours_bytes {
                    write_file(&disk, bytes)?;
                }
            }
            self.write_index(&merged)?;
            write_file(
                &join_path(&self.git_dir, "CHERRY_PICK_HEAD"),
                mrml_runtime::mrml_format!("{theirs}\n").as_bytes(),
            )?;
            return Ok(MergeOutcome::Conflicts(conflicts.len()));
        }
        self.materialize_index(&merged)?;
        let tree = self.write_tree_from_index(&merged)?;
        let mut contents = mrml_runtime::mrml_format!(
            "tree {tree}\nparent {ours}\nauthor {}\ncommitter {committer_name} <{committer_email}> {timestamp} +0000\n\n{}",
            picked.author,
            picked.message
        );
        if !contents.ends_with('\n') {
            contents.push('\n');
        }
        let id = self.write_object(ObjectKind::Commit, contents.as_bytes())?;
        self.update_current_branch(id)?;
        let original = join_path(&self.git_dir, "ORIG_HEAD");
        if path_is_file(&original) {
            mrml_runtime::remove_file(&original)?;
        }
        Ok(MergeOutcome::Merged(id))
    }

    pub fn abort_cherry_pick(&self) -> Result<ObjectId, RepositoryError> {
        self.abort_operation("CHERRY_PICK_HEAD")
    }

    pub fn rebase(
        &self,
        revision: &str,
        committer_name: &str,
        committer_email: &str,
        timestamp: u64,
    ) -> Result<RebaseOutcome, RepositoryError> {
        validate_identity(committer_name, committer_email)?;
        if !self.changes()?.is_empty() {
            return Err(RepositoryError::WorktreeDirty);
        }
        let original = self.head()?.ok_or(RepositoryError::ReferenceMissing)?;
        let target = self.resolve_revision(revision)?;
        if self.is_ancestor(target, original)? {
            return Ok(RebaseOutcome::UpToDate);
        }
        let base = self.merge_base(original, target)?;
        let mut commits = Vector::new();
        let mut cursor = original;
        while cursor != base {
            let commit = self.read_commit(cursor)?;
            if commit.parents.len() != 1 {
                return Err(RepositoryError::MergeRequired);
            }
            commits.push(cursor);
            cursor = commit.parents[0];
            if commits.len() > 1_000_000 {
                return Err(RepositoryError::TooManyFiles);
            }
        }
        commits.reverse();
        write_file(
            &join_path(&self.git_dir, "REBASE_ORIG_HEAD"),
            mrml_runtime::mrml_format!("{original}\n").as_bytes(),
        )?;
        let target_index = self.tree_index(self.read_commit(target)?.tree)?;
        self.materialize_index(&target_index)?;
        self.update_current_branch(target)?;
        let mut head = target;
        for (offset, commit) in commits.iter().enumerate() {
            write_file(
                &join_path(&self.git_dir, "REBASE_HEAD"),
                mrml_runtime::mrml_format!("{commit}\n").as_bytes(),
            )?;
            match self.cherry_pick(
                &commit.to_hex(),
                committer_name,
                committer_email,
                timestamp.saturating_add(offset as u64),
            )? {
                MergeOutcome::Merged(id) => head = id,
                MergeOutcome::Conflicts(count) => return Ok(RebaseOutcome::Conflicts(count)),
                _ => return Err(RepositoryError::MergeRequired),
            }
        }
        for name in ["REBASE_HEAD", "REBASE_ORIG_HEAD"] {
            let path = join_path(&self.git_dir, name);
            if path_is_file(&path) {
                mrml_runtime::remove_file(&path)?;
            }
        }
        Ok(RebaseOutcome::Rebased {
            count: commits.len(),
            head,
        })
    }

    pub fn abort_rebase(&self) -> Result<ObjectId, RepositoryError> {
        let original_path = join_path(&self.git_dir, "REBASE_ORIG_HEAD");
        if !path_is_file(&original_path) {
            return Err(RepositoryError::ReferenceMissing);
        }
        let value = read_file_text_bounded(&original_path, 4096)?;
        let original = ObjectId::parse_for(self.object_format, value.trim())
            .ok_or(RepositoryError::InvalidReference)?;
        let index = self.tree_index(self.read_commit(original)?.tree)?;
        self.materialize_index(&index)?;
        self.update_current_branch(original)?;
        for name in [
            "REBASE_HEAD",
            "REBASE_ORIG_HEAD",
            "CHERRY_PICK_HEAD",
            "ORIG_HEAD",
        ] {
            let path = join_path(&self.git_dir, name);
            if path_is_file(&path) {
                mrml_runtime::remove_file(&path)?;
            }
        }
        Ok(original)
    }

    fn abort_operation(&self, state: &str) -> Result<ObjectId, RepositoryError> {
        let original_path = join_path(&self.git_dir, "ORIG_HEAD");
        let state_path = join_path(&self.git_dir, state);
        if !path_is_file(&original_path) || !path_is_file(&state_path) {
            return Err(RepositoryError::ReferenceMissing);
        }
        let value = read_file_text_bounded(&original_path, 4096)?;
        let original = ObjectId::parse_for(self.object_format, value.trim())
            .ok_or(RepositoryError::InvalidReference)?;
        let index = self.tree_index(self.read_commit(original)?.tree)?;
        self.materialize_index(&index)?;
        self.update_current_branch(original)?;
        mrml_runtime::remove_file(&state_path)?;
        mrml_runtime::remove_file(&original_path)?;
        Ok(original)
    }

    fn materialize_index(&self, target: &Index) -> Result<(), RepositoryError> {
        let current = self.index()?;
        let smudge_crlf = self.autocrlf_mode()?.1;
        let mut files: Vector<(Text, Vector<u8>)> = Vector::new();
        for entry in &target.entries {
            files.push((entry.path.clone(), self.read_blob(entry.id)?));
        }
        for entry in &current.entries {
            if target.entry(&entry.path).is_none() {
                let path = join_path(&self.worktree, &entry.path);
                if path_is_file(&path) {
                    mrml_runtime::remove_file(&path)?;
                }
            }
        }
        for (relative, contents) in files {
            let path = join_path(&self.worktree, &relative);
            if let Some(parent) = parent_path(&path) {
                create_dir_all(parent)?;
            }
            write_file(&path, &smudge_worktree_bytes(&contents, smudge_crlf))?;
        }
        self.write_index(target)
    }

    fn write_index(&self, index: &Index) -> Result<(), RepositoryError> {
        let encoded = index.encode()?;
        let lock = join_path(&self.git_dir, "index.lock");
        if path_exists(&lock) {
            return Err(RepositoryError::AlreadyExists);
        }
        write_file(&lock, &encoded)?;
        mrml_runtime::rename_file(&lock, &join_path(&self.git_dir, "index"))?;
        Ok(())
    }

    pub fn restore(&self, paths: &[Text]) -> Result<(), RepositoryError> {
        let index = self.index()?;
        let smudge_crlf = self.autocrlf_mode()?.1;
        let mut files: Vector<(Text, Vector<u8>)> = Vector::new();
        for path in paths {
            validate_worktree_path(path)?;
            let entry = index.entry(path).ok_or(RepositoryError::ReferenceMissing)?;
            let object = self.read_object(entry.id)?;
            if object.kind != ObjectKind::Blob {
                return Err(RepositoryError::InvalidReference);
            }
            files.push((path.clone(), object.contents));
        }
        for (relative, contents) in files {
            let path = join_path(&self.worktree, &relative);
            if let Some(parent) = parent_path(&path) {
                create_dir_all(parent)?;
            }
            write_file(&path, &smudge_worktree_bytes(&contents, smudge_crlf))?;
        }
        Ok(())
    }

    pub fn unstage(&self, paths: &[Text]) -> Result<(), RepositoryError> {
        let mut index = self.index()?;
        let head = match self.head()? {
            Some(id) => Some(self.tree_index(self.read_commit(id)?.tree)?),
            None => None,
        };
        for path in paths {
            validate_worktree_path(path)?;
            if let Some(entry) = head.as_ref().and_then(|value| value.entry(path)).cloned() {
                index.upsert(entry);
            } else {
                index.remove(path);
            }
        }
        self.write_index(&index)
    }

    pub fn unstage_all(&self) -> Result<(), RepositoryError> {
        let index = match self.head()? {
            Some(id) => self.tree_index(self.read_commit(id)?.tree)?,
            None => Index::empty_with_format(self.object_format),
        };
        self.write_index(&index)
    }

    pub fn diff(&self, staged: bool, paths: &[Text]) -> Result<Vector<FileDiff>, RepositoryError> {
        for path in paths {
            validate_worktree_path(path)?;
        }
        let index = self.index()?;
        let clean_crlf = self.autocrlf_mode()?.0;
        let base = if staged {
            match self.head()? {
                Some(id) => self.tree_index(self.read_commit(id)?.tree)?,
                None => Index::empty_with_format(self.object_format),
            }
        } else {
            index.clone()
        };
        let mut names: Vector<Text> = base
            .entries
            .iter()
            .filter(|entry| entry.stage == 0)
            .map(|entry| entry.path.clone())
            .collect();
        if staged {
            for entry in &index.entries {
                if entry.stage == 0 && !names.iter().any(|name| name == &entry.path) {
                    names.push(entry.path.clone());
                }
            }
        }
        names.sort_unstable_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
        let mut output = Vector::new();
        for name in names {
            if !paths.is_empty()
                && !paths.iter().any(|path| {
                    name.as_str() == path.as_str()
                        || name
                            .strip_prefix(path.as_str())
                            .is_some_and(|rest| rest.starts_with('/'))
                })
            {
                continue;
            }
            let old_entry = base.entry(&name);
            let new_entry = if staged {
                index.entry(&name)
            } else {
                old_entry
            };
            let old = match old_entry {
                Some(entry) => Some(self.read_blob(entry.id)?),
                None => None,
            };
            let new = if staged {
                match new_entry {
                    Some(entry) => Some(self.read_blob(entry.id)?),
                    None => None,
                }
            } else {
                let path = join_path(&self.worktree, &name);
                if path_is_file(&path) {
                    Some(clean_worktree_bytes(
                        &read_file_bounded(&path, MAX_WORKTREE_FILE)?,
                        clean_crlf,
                    ))
                } else {
                    None
                }
            };
            if old != new {
                output.push(FileDiff {
                    path: name,
                    old,
                    new,
                });
            }
        }
        Ok(output)
    }

    pub fn diff_revision(
        &self,
        revision: &str,
        paths: &[Text],
    ) -> Result<Vector<FileDiff>, RepositoryError> {
        for path in paths {
            validate_worktree_path(path)?;
        }
        let clean_crlf = self.autocrlf_mode()?.0;
        let id = self.resolve_revision(revision)?;
        let base = self.tree_index(self.read_commit(id)?.tree)?;
        let mut names: Vector<Text> = base
            .entries
            .iter()
            .map(|entry| entry.path.clone())
            .collect();
        let index = self.index()?;
        for entry in &index.entries {
            if entry.stage == 0 && !names.iter().any(|name| name == &entry.path) {
                names.push(entry.path.clone());
            }
        }
        names.sort_unstable_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
        let mut output = Vector::new();
        for name in names {
            if !paths.is_empty()
                && !paths.iter().any(|path| {
                    name.as_str() == path.as_str()
                        || name
                            .strip_prefix(path.as_str())
                            .is_some_and(|rest| rest.starts_with('/'))
                })
            {
                continue;
            }
            let old = match base.entry(&name) {
                Some(entry) => Some(self.read_blob(entry.id)?),
                None => None,
            };
            let disk = join_path(&self.worktree, &name);
            let new = if path_is_file(&disk) {
                Some(clean_worktree_bytes(
                    &read_file_bounded(&disk, MAX_WORKTREE_FILE)?,
                    clean_crlf,
                ))
            } else {
                None
            };
            if old != new {
                output.push(FileDiff {
                    path: name,
                    old,
                    new,
                });
            }
        }
        Ok(output)
    }

    pub fn conflicted_paths(&self) -> Result<Vector<Text>, RepositoryError> {
        let index = self.index()?;
        let mut paths = Vector::new();
        for entry in &index.entries {
            if entry.stage != 0 && !paths.iter().any(|path| path == &entry.path) {
                paths.push(entry.path.clone());
            }
        }
        Ok(paths)
    }

    pub fn file_history(
        &self,
        path: &str,
        limit: usize,
    ) -> Result<Vector<(ObjectId, Commit)>, RepositoryError> {
        validate_worktree_path(path)?;
        let mut result = Vector::new();
        let mut next = self.head()?;
        let mut previous_blob = None;
        while let Some(id) = next {
            let commit = self.read_commit(id)?;
            let tree = self.tree_index(commit.tree)?;
            let blob = tree.entry(path).map(|entry| entry.id);
            if blob != previous_blob {
                result.push((id, commit.clone()));
                previous_blob = blob;
            }
            next = commit.parents.first().copied();
            if result.len() >= limit {
                break;
            }
        }
        Ok(result)
    }

    pub fn blame(&self, path: &str) -> Result<Vector<BlameLine>, RepositoryError> {
        validate_worktree_path(path)?;
        let head = self.head()?.ok_or(RepositoryError::ReferenceMissing)?;
        let mut child_commit = self.read_commit(head)?;
        let child_index = self.tree_index(child_commit.tree)?;
        let child_blob = child_index
            .entry(path)
            .ok_or(RepositoryError::ReferenceMissing)?
            .id;
        let mut child_text = Text::try_from_utf8(self.read_blob(child_blob)?)
            .map_err(|_| RepositoryError::UnsupportedFileType)?;
        let final_lines: Vector<Text> = split_lines(&child_text)
            .iter()
            .map(|line| Text::from(*line))
            .collect();
        let mut origins: Vector<(Option<usize>, ObjectId, Text)> = final_lines
            .iter()
            .enumerate()
            .map(|(index, _)| (Some(index), head, child_commit.author.clone()))
            .collect();
        loop {
            let Some(parent_id) = child_commit.parents.first().copied() else {
                break;
            };
            let parent_commit = self.read_commit(parent_id)?;
            let parent_index = self.tree_index(parent_commit.tree)?;
            let Some(parent_entry) = parent_index.entry(path) else {
                break;
            };
            let parent_text = Text::try_from_utf8(self.read_blob(parent_entry.id)?)
                .map_err(|_| RepositoryError::UnsupportedFileType)?;
            let mapping = line_mapping(&split_lines(&child_text), &split_lines(&parent_text));
            for (position, commit, author) in &mut origins {
                if let Some(child_position) = *position {
                    if let Some(parent_position) = mapping.get(child_position).copied().flatten() {
                        *position = Some(parent_position);
                        *commit = parent_id;
                        *author = parent_commit.author.clone();
                    } else {
                        *position = None;
                    }
                }
            }
            child_commit = parent_commit;
            child_text = parent_text;
        }
        let mut output = Vector::new();
        for (index, line) in final_lines.into_iter().enumerate() {
            let (_, commit, author) = origins[index].clone();
            output.push(BlameLine {
                commit,
                author,
                line_number: index + 1,
                text: line,
            });
        }
        Ok(output)
    }

    fn read_blob(&self, id: ObjectId) -> Result<Vector<u8>, RepositoryError> {
        let object = self.read_object(id)?;
        if object.kind != ObjectKind::Blob {
            return Err(RepositoryError::InvalidReference);
        }
        Ok(object.contents)
    }

    pub fn branches(&self) -> Result<Vector<(Text, ObjectId)>, RepositoryError> {
        let mut branches = Vector::new();
        let root = join_path(&self.git_dir, "refs/heads");
        if path_is_directory(&root) {
            self.collect_references(&root, "", &mut branches)?;
        }
        for (reference, id) in self.packed_references()? {
            if let Some(name) = reference.strip_prefix("refs/heads/")
                && !branches.iter().any(|(existing, _)| existing == name)
            {
                branches.push((name.into(), id));
            }
        }
        branches.sort_unstable_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
        Ok(branches)
    }

    fn collect_references(
        &self,
        directory: &str,
        prefix: &str,
        output: &mut Vector<(Text, ObjectId)>,
    ) -> Result<(), RepositoryError> {
        for entry in read_directory(directory)? {
            if entry.is_symlink {
                return Err(RepositoryError::UnsupportedFileType);
            }
            let path = join_path(directory, &entry.name);
            let name = if prefix.is_empty() {
                entry.name.clone()
            } else {
                mrml_runtime::mrml_format!("{}/{}", prefix, entry.name)
            };
            if entry.is_directory {
                self.collect_references(&path, &name, output)?;
            } else {
                let value = read_file_text_bounded(&path, 4096)?;
                let id = ObjectId::parse_for(self.object_format, value.trim())
                    .ok_or(RepositoryError::InvalidReference)?;
                output.push((name, id));
            }
        }
        Ok(())
    }

    pub fn create_branch(&self, name: &str, switch: bool) -> Result<ObjectId, RepositoryError> {
        let reference = mrml_runtime::mrml_format!("refs/heads/{name}");
        validate_reference(&reference)?;
        let id = self.head()?.ok_or(RepositoryError::ReferenceMissing)?;
        let path = join_path(&self.git_dir, &reference);
        if self.read_reference(&reference)?.is_some() {
            return Err(RepositoryError::ReferenceExists);
        }
        if let Some(parent) = parent_path(&path) {
            create_dir_all(parent)?;
        }
        write_file(&path, mrml_runtime::mrml_format!("{id}\n").as_bytes())?;
        if switch {
            write_file(
                &join_path(&self.git_dir, "HEAD"),
                mrml_runtime::mrml_format!("ref: {reference}\n").as_bytes(),
            )?;
        }
        Ok(id)
    }

    pub fn delete_branch(&self, name: &str) -> Result<(), RepositoryError> {
        let reference = mrml_runtime::mrml_format!("refs/heads/{name}");
        validate_reference(&reference)?;
        if self.current_branch()?.as_deref() == Some(name) {
            return Err(RepositoryError::CurrentBranch);
        }
        let path = join_path(&self.git_dir, &reference);
        if self.read_reference(&reference)?.is_none() {
            return Err(RepositoryError::ReferenceMissing);
        }
        if path_is_file(&path) {
            mrml_runtime::remove_file(&path)?;
        }
        self.remove_packed_reference(&reference)?;
        Ok(())
    }

    pub fn tags(&self) -> Result<Vector<(Text, ObjectId)>, RepositoryError> {
        let mut tags = Vector::new();
        let root = join_path(&self.git_dir, "refs/tags");
        if path_is_directory(&root) {
            self.collect_references(&root, "", &mut tags)?;
        }
        for (reference, id) in self.packed_references()? {
            if let Some(name) = reference.strip_prefix("refs/tags/")
                && !tags.iter().any(|(existing, _)| existing == name)
            {
                tags.push((name.into(), id));
            }
        }
        tags.sort_unstable_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
        Ok(tags)
    }

    pub fn create_tag(&self, name: &str) -> Result<ObjectId, RepositoryError> {
        let reference = mrml_runtime::mrml_format!("refs/tags/{name}");
        validate_reference(&reference)?;
        let id = self.head()?.ok_or(RepositoryError::ReferenceMissing)?;
        let path = join_path(&self.git_dir, &reference);
        if self.read_reference(&reference)?.is_some() {
            return Err(RepositoryError::ReferenceExists);
        }
        if let Some(parent) = parent_path(&path) {
            create_dir_all(parent)?;
        }
        write_file(&path, mrml_runtime::mrml_format!("{id}\n").as_bytes())?;
        Ok(id)
    }

    fn remove_packed_reference(&self, reference: &str) -> Result<(), RepositoryError> {
        let path = join_path(&self.git_dir, "packed-refs");
        if !path_is_file(&path) {
            return Ok(());
        }
        let text = read_file_text_bounded(&path, MAX_PACKED_REFS_BYTES)?;
        let mut output = Text::new();
        let mut removed = false;
        let mut skip_peeled = false;
        for line in text.lines() {
            if skip_peeled && line.starts_with('^') {
                skip_peeled = false;
                continue;
            }
            skip_peeled = false;
            let matches = !line.starts_with(['#', '^'])
                && line
                    .split_once(' ')
                    .is_some_and(|(_, name)| name == reference);
            if matches {
                removed = true;
                skip_peeled = true;
            } else {
                output.push_str(line);
                output.push('\n');
            }
        }
        if removed {
            write_file(&path, output.as_bytes())?;
        }
        Ok(())
    }

    pub fn create_signed_tag(
        &self,
        name: &str,
        message: &str,
        tagger: &str,
        email: &str,
        timestamp: u64,
        key: &RsaPrivateKey,
    ) -> Result<ObjectId, RepositoryError> {
        self.create_signed_tag_with(
            name,
            message,
            tagger,
            email,
            timestamp,
            GitSignatureFormat::Ssh,
            |payload| sign_sshsig(key, "git", payload).map_err(|_| RepositoryError::Signing),
            |payload, armor| {
                verify_sshsig(key.public_key(), "git", payload, armor)
                    .map_err(|_| RepositoryError::Signing)
            },
        )
    }

    pub fn create_signed_tag_with<F, V>(
        &self,
        name: &str,
        message: &str,
        tagger: &str,
        email: &str,
        timestamp: u64,
        signature_format: GitSignatureFormat,
        signer: F,
        verifier: V,
    ) -> Result<ObjectId, RepositoryError>
    where
        F: FnOnce(&[u8]) -> Result<Text, RepositoryError>,
        V: FnOnce(&[u8], &str) -> Result<(), RepositoryError>,
    {
        let reference = mrml_runtime::mrml_format!("refs/tags/{name}");
        validate_reference(&reference)?;
        let path = join_path(&self.git_dir, &reference);
        if self.read_reference(&reference)?.is_some() {
            return Err(RepositoryError::ReferenceExists);
        }
        validate_identity(tagger, email)?;
        if message.trim().is_empty() || message.contains('\0') {
            return Err(RepositoryError::InvalidIdentity);
        }
        let target = self.head()?.ok_or(RepositoryError::ReferenceMissing)?;
        let mut unsigned = mrml_runtime::mrml_format!(
            "object {target}\ntype commit\ntag {name}\ntagger {tagger} <{email}> {timestamp} +0000\n\n"
        );
        unsigned.push_str(message.trim());
        unsigned.push('\n');
        let signature = signer(unsigned.as_bytes())?;
        validate_signature_armor(&signature, signature_format)?;
        verifier(unsigned.as_bytes(), &signature)?;
        let mut contents = unsigned;
        contents.push_str(&signature);
        let id = self.write_object(ObjectKind::Tag, contents.as_bytes())?;
        if let Some(parent) = parent_path(&path) {
            create_dir_all(parent)?;
        }
        write_file(&path, mrml_runtime::mrml_format!("{id}\n").as_bytes())?;
        Ok(id)
    }

    pub fn verify_tag_signature(
        &self,
        id: ObjectId,
        key: &RsaPublicKey,
    ) -> Result<(), RepositoryError> {
        self.verify_tag_signature_with(id, GitSignatureFormat::Ssh, |payload, armor| {
            verify_sshsig(key, "git", payload, armor).map_err(|_| RepositoryError::Signing)
        })
    }

    pub fn verify_tag_signature_with<F>(
        &self,
        id: ObjectId,
        signature_format: GitSignatureFormat,
        verifier: F,
    ) -> Result<(), RepositoryError>
    where
        F: FnOnce(&[u8], &str) -> Result<(), RepositoryError>,
    {
        let object = self.read_object(id)?;
        if object.kind != ObjectKind::Tag {
            return Err(RepositoryError::InvalidReference);
        }
        let (unsigned, armor) = split_tag_signature(&object.contents, signature_format)?;
        verifier(unsigned, armor)
    }

    pub fn remotes(&self) -> Result<Vector<(Text, Text)>, RepositoryError> {
        let config = read_file_text_bounded(&join_path(&self.git_dir, "config"), 1024 * 1024)?;
        let mut output = Vector::new();
        let mut current: Option<Text> = None;
        for raw in config.lines() {
            let line = raw.trim();
            if line.starts_with('[') {
                current = remote_section(line).map(Into::into);
            } else if let Some(name) = &current {
                if let Some((key, value)) = line.split_once('=') {
                    if key.trim() == "url" {
                        output.push((name.clone(), value.trim().into()));
                    }
                }
            }
        }
        Ok(output)
    }

    pub fn set_remote(
        &self,
        name: &str,
        url: &str,
        require_existing: bool,
    ) -> Result<(), RepositoryError> {
        validate_config_name(name)?;
        if url.is_empty() || url.chars().any(char::is_control) {
            return Err(RepositoryError::InvalidReference);
        }
        let path = join_path(&self.git_dir, "config");
        let config = read_file_text_bounded(&path, 1024 * 1024)?;
        let target = mrml_runtime::mrml_format!("[remote \"{name}\"]");
        let mut output = Text::new();
        let mut in_target = false;
        let mut found = false;
        let mut wrote_url = false;
        for raw in config.lines() {
            let line = raw.trim();
            if line.starts_with('[') {
                if in_target && !wrote_url {
                    output.push_str(&mrml_runtime::mrml_format!("\turl = {url}\n"));
                }
                in_target = target == line;
                found |= in_target;
                wrote_url = false;
            }
            if in_target
                && line
                    .split_once('=')
                    .is_some_and(|(key, _)| key.trim() == "url")
            {
                output.push_str(&mrml_runtime::mrml_format!("\turl = {url}\n"));
                wrote_url = true;
            } else {
                output.push_str(raw);
                output.push('\n');
            }
        }
        if in_target && !wrote_url {
            output.push_str(&mrml_runtime::mrml_format!("\turl = {url}\n"));
        }
        if !found {
            if require_existing {
                return Err(RepositoryError::ReferenceMissing);
            }
            output.push_str(&mrml_runtime::mrml_format!(
                "\n{target}\n\turl = {url}\n\tfetch = +refs/heads/*:refs/remotes/{name}/*\n"
            ));
        }
        write_file(&path, output.as_bytes())?;
        Ok(())
    }

    pub fn update_remote_ref(
        &self,
        remote: &str,
        source: &str,
        id: ObjectId,
    ) -> Result<(), RepositoryError> {
        if id.format() != self.object_format {
            return Err(RepositoryError::InvalidReference);
        }
        validate_config_name(remote)?;
        let branch = source
            .strip_prefix("refs/heads/")
            .ok_or(RepositoryError::InvalidReference)?;
        validate_reference(source)?;
        let reference = mrml_runtime::mrml_format!("refs/remotes/{remote}/{branch}");
        validate_reference(&reference)?;
        let path = join_path(&self.git_dir, &reference);
        if let Some(parent) = parent_path(&path) {
            create_dir_all(parent)?;
        }
        write_file(&path, mrml_runtime::mrml_format!("{id}\n").as_bytes())?;
        Ok(())
    }

    /// Durably selects one complete remote-tracking branch set with a single
    /// rename. Once present, this manifest is authoritative over legacy loose
    /// and packed remote refs, including for branches omitted by the new set.
    pub fn activate_remote_refs_atomically(
        &self,
        remote: &str,
        branches: &[(Text, ObjectId)],
    ) -> Result<(), RepositoryError> {
        validate_config_name(remote)?;
        if branches.len() > MAX_WORKTREE_ENTRIES {
            return Err(RepositoryError::TooManyFiles);
        }
        let mut sorted: Vector<(Text, ObjectId)> = branches.iter().cloned().collect();
        sorted.sort_unstable_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
        for (index, (branch, id)) in sorted.iter().enumerate() {
            validate_reference(&mrml_runtime::mrml_format!("refs/heads/{branch}"))?;
            if id.format() != self.object_format || index > 0 && sorted[index - 1].0 == *branch {
                return Err(RepositoryError::InvalidReference);
            }
        }
        let root = join_path(&self.git_dir, "mrml-remote-refs");
        create_dir_all(&root)?;
        let active = join_path(&root, &mrml_runtime::mrml_format!("{remote}.refs"));
        let temporary = mrml_runtime::mrml_format!("{active}.new");
        let lock = mrml_runtime::mrml_format!("{active}.lock");
        let lock_file = File::create_new(&lock).map_err(|_| RepositoryError::AlreadyExists)?;
        let result = (|| {
            if path_exists(&temporary) {
                return Err(RepositoryError::AlreadyExists);
            }
            let bytes = encode_remote_refs(self.object_format, &sorted)?;
            let mut file = File::create_new(&temporary)?;
            file.write_all(&bytes)?;
            file.sync()?;
            drop(file);
            rename_file(&temporary, &active)?;
            sync_directory(&root)?;
            if self.active_remote_refs(remote)? != Some(sorted.clone()) {
                return Err(RepositoryError::InvalidReference);
            }
            Ok(())
        })();
        drop(lock_file);
        let _ = remove_file(&lock);
        if result.is_err() && path_exists(&temporary) {
            let _ = remove_file(&temporary);
        }
        result
    }

    pub(crate) fn active_remote_refs(
        &self,
        remote: &str,
    ) -> Result<Option<Vector<(Text, ObjectId)>>, RepositoryError> {
        validate_config_name(remote)?;
        let path = join_path(
            &join_path(&self.git_dir, "mrml-remote-refs"),
            &mrml_runtime::mrml_format!("{remote}.refs"),
        );
        if !path_is_file(&path) {
            return Ok(None);
        }
        parse_remote_refs(
            self.object_format,
            &read_file_bounded(&path, MAX_REMOTE_REFS_BYTES)?,
        )
        .map(Some)
    }

    pub fn prune_remote_refs(
        &self,
        remote: &str,
        live_branches: &[Text],
    ) -> Result<usize, RepositoryError> {
        validate_config_name(remote)?;
        for branch in live_branches {
            validate_reference(&mrml_runtime::mrml_format!("refs/heads/{branch}"))?;
        }
        let root = join_path(
            &self.git_dir,
            &mrml_runtime::mrml_format!("refs/remotes/{remote}"),
        );
        if !path_exists(&root) {
            return Ok(0);
        }
        let mut removed = 0;
        self.prune_remote_directory(&root, "", live_branches, 0, &mut removed)?;
        Ok(removed)
    }

    fn prune_remote_directory(
        &self,
        directory: &str,
        prefix: &str,
        live_branches: &[Text],
        depth: usize,
        removed: &mut usize,
    ) -> Result<(), RepositoryError> {
        if depth > MAX_DEPTH {
            return Err(RepositoryError::TooDeep);
        }
        for entry in read_directory(directory)? {
            if entry.is_symlink {
                return Err(RepositoryError::UnsupportedFileType);
            }
            let path = join_path(directory, &entry.name);
            let branch = if prefix.is_empty() {
                entry.name.clone()
            } else {
                mrml_runtime::mrml_format!("{prefix}/{}", entry.name)
            };
            if entry.is_directory {
                self.prune_remote_directory(&path, &branch, live_branches, depth + 1, removed)?;
            } else if !live_branches.iter().any(|live| live == &branch) {
                mrml_runtime::remove_file(&path)?;
                *removed = removed
                    .checked_add(1)
                    .ok_or(RepositoryError::TooManyFiles)?;
            }
        }
        Ok(())
    }

    pub fn config_value(&self, section: &str, key: &str) -> Result<Option<Text>, RepositoryError> {
        validate_config_name(section)?;
        validate_config_name(key)?;
        let config = read_file_text_bounded(&join_path(&self.git_dir, "config"), 1024 * 1024)?;
        if let Some(value) = config_text_value(&config, section, key) {
            return Ok(Some(value));
        }
        if let Some(path) = global_git_config_path()
            && path_is_file(&path)
        {
            let global = read_file_text_bounded(&path, 1024 * 1024)?;
            return Ok(config_text_value(&global, section, key));
        }
        Ok(None)
    }

    fn autocrlf_mode(&self) -> Result<(bool, bool), RepositoryError> {
        let mut value = self.config_value("core", "autocrlf")?;
        if value.is_none() {
            let global = global_git_config_path();
            if let Some(path) = global
                && path_is_file(&path)
            {
                let text = read_file_text_bounded(&path, 1024 * 1024)?;
                value = config_text_value(&text, "core", "autocrlf");
            }
        }
        Ok(match value.as_deref() {
            Some(value) if value.eq_ignore_ascii_case("true") => (true, true),
            Some(value) if value.eq_ignore_ascii_case("input") => (true, false),
            _ if cfg!(windows) => (true, false),
            _ => (false, false),
        })
    }

    pub fn set_config_value(
        &self,
        section: &str,
        key: &str,
        value: &str,
    ) -> Result<(), RepositoryError> {
        validate_config_name(section)?;
        validate_config_name(key)?;
        if value.is_empty() || value.chars().any(char::is_control) {
            return Err(RepositoryError::InvalidReference);
        }
        let path = join_path(&self.git_dir, "config");
        let config = read_file_text_bounded(&path, 1024 * 1024)?;
        let target = mrml_runtime::mrml_format!("[{section}]");
        let mut output = Text::new();
        let mut active = false;
        let mut found_section = false;
        let mut wrote = false;
        for raw in config.lines() {
            let line = raw.trim();
            if line.starts_with('[') {
                if active && !wrote {
                    output.push_str(&mrml_runtime::mrml_format!("\t{key} = {value}\n"));
                    wrote = true;
                }
                active = config_section_matches(line, section);
                found_section |= active;
            }
            if active
                && line
                    .split_once('=')
                    .is_some_and(|(found, _)| found.trim().eq_ignore_ascii_case(key))
            {
                output.push_str(&mrml_runtime::mrml_format!("\t{key} = {value}\n"));
                wrote = true;
            } else {
                output.push_str(raw);
                output.push('\n');
            }
        }
        if active && !wrote {
            output.push_str(&mrml_runtime::mrml_format!("\t{key} = {value}\n"));
        }
        if !found_section {
            output.push_str(&mrml_runtime::mrml_format!(
                "\n{target}\n\t{key} = {value}\n"
            ));
        }
        write_file(&path, output.as_bytes())?;
        Ok(())
    }

    pub fn set_upstream(&self, spec: &str) -> Result<(), RepositoryError> {
        let (remote, branch) = spec
            .split_once('/')
            .ok_or(RepositoryError::InvalidReference)?;
        validate_config_name(remote)?;
        validate_reference(&mrml_runtime::mrml_format!("refs/heads/{branch}"))?;
        self.resolve_revision(&mrml_runtime::mrml_format!(
            "refs/remotes/{remote}/{branch}"
        ))?;
        let current = self
            .current_branch()?
            .ok_or(RepositoryError::DetachedHead)?;
        let path = join_path(&self.git_dir, "config");
        let config = read_file_text_bounded(&path, 1024 * 1024)?;
        let target = mrml_runtime::mrml_format!("[branch \"{current}\"]");
        let mut output = Text::new();
        let mut active = false;
        let mut found = false;
        let mut remote_written = false;
        let mut merge_written = false;
        for raw in config.lines() {
            let line = raw.trim();
            if line.starts_with('[') {
                if active {
                    if !remote_written {
                        output.push_str(&mrml_runtime::mrml_format!("\tremote = {remote}\n"));
                    }
                    if !merge_written {
                        output.push_str(&mrml_runtime::mrml_format!(
                            "\tmerge = refs/heads/{branch}\n"
                        ));
                    }
                }
                active = target == line;
                found |= active;
                remote_written = false;
                merge_written = false;
            }
            if active
                && line
                    .split_once('=')
                    .is_some_and(|(key, _)| key.trim() == "remote")
            {
                output.push_str(&mrml_runtime::mrml_format!("\tremote = {remote}\n"));
                remote_written = true;
            } else if active
                && line
                    .split_once('=')
                    .is_some_and(|(key, _)| key.trim() == "merge")
            {
                output.push_str(&mrml_runtime::mrml_format!(
                    "\tmerge = refs/heads/{branch}\n"
                ));
                merge_written = true;
            } else {
                output.push_str(raw);
                output.push('\n');
            }
        }
        if active {
            if !remote_written {
                output.push_str(&mrml_runtime::mrml_format!("\tremote = {remote}\n"));
            }
            if !merge_written {
                output.push_str(&mrml_runtime::mrml_format!(
                    "\tmerge = refs/heads/{branch}\n"
                ));
            }
        }
        if !found {
            output.push_str(&mrml_runtime::mrml_format!(
                "\n{target}\n\tremote = {remote}\n\tmerge = refs/heads/{branch}\n"
            ));
        }
        write_file(&path, output.as_bytes())?;
        Ok(())
    }

    pub fn upstream_status(&self) -> Result<Option<(Text, usize, usize)>, RepositoryError> {
        let branch = self
            .current_branch()?
            .ok_or(RepositoryError::DetachedHead)?;
        let config = read_file_text_bounded(&join_path(&self.git_dir, "config"), 1024 * 1024)?;
        let target = mrml_runtime::mrml_format!("[branch \"{branch}\"]");
        let mut active = false;
        let mut remote = None;
        let mut merge: Option<Text> = None;
        for raw in config.lines() {
            let line = raw.trim();
            if line.starts_with('[') {
                active = target == line;
            } else if active {
                if let Some((key, value)) = line.split_once('=') {
                    match key.trim() {
                        "remote" => remote = Some(Text::from(value.trim())),
                        "merge" => merge = value.trim().strip_prefix("refs/heads/").map(Into::into),
                        _ => {}
                    }
                }
            }
        }
        let (Some(remote), Some(upstream_branch)) = (remote, merge) else {
            return Ok(None);
        };
        let local = self.head()?.ok_or(RepositoryError::ReferenceMissing)?;
        let remote_id = self.resolve_revision(&mrml_runtime::mrml_format!(
            "refs/remotes/{remote}/{upstream_branch}"
        ))?;
        let left = self.reachable_commits(local)?;
        let right = self.reachable_commits(remote_id)?;
        let ahead = left.iter().filter(|id| !right.contains(id)).count();
        let behind = right.iter().filter(|id| !left.contains(id)).count();
        Ok(Some((
            mrml_runtime::mrml_format!("{remote}/{upstream_branch}"),
            ahead,
            behind,
        )))
    }

    /// Read a committed regular blob, including from a registered linked checkout.
    pub fn selected_blob_at(
        start: &str,
        revision: &str,
        path: &str,
    ) -> Result<Vector<u8>, RepositoryError> {
        let repo = Self::discover_layout(start, true)?;
        let id = repo.resolve_revision(revision)?;
        repo.selected_blob(id, path)
    }

    pub fn selected_blob(&self, commit: ObjectId, path: &str) -> Result<Vector<u8>, RepositoryError> {
        validate_worktree_path(path)?;
        if path.len() > 4096 || path.split('/').count() > MAX_DEPTH {
            return Err(RepositoryError::TooDeep);
        }
        let tree = self.read_commit(commit)?.tree;
        Self::read_selected_blob(self.object_format, tree, path, |id| self.read_object(id))
    }

    fn read_selected_blob(
        format: ObjectFormat,
        tree: ObjectId,
        path: &str,
        mut load: impl FnMut(ObjectId) -> Result<Object, RepositoryError>,
    ) -> Result<Vector<u8>, RepositoryError> {
        let (id, _) = Self::selected_regular_tree_entry(format, tree, path, &mut load)?;
        let blob = load(id)?;
        if blob.kind != ObjectKind::Blob {
            return Err(RepositoryError::InvalidReference);
        }
        Ok(blob.contents)
    }

    // The caller validates the path and supplies the existing object reader and its budget.
    fn selected_regular_tree_entry(
        format: ObjectFormat,
        mut tree: ObjectId,
        path: &str,
        mut load: impl FnMut(ObjectId) -> Result<Object, RepositoryError>,
    ) -> Result<(ObjectId, u32), RepositoryError> {
        let mut parts = path.split('/').peekable();
        while let Some(name) = parts.next() {
            let object = load(tree)?;
            if object.kind != ObjectKind::Tree {
                return Err(RepositoryError::InvalidReference);
            }
            let entries = parse_tree_with_format(&object.contents, format)?;
            let mut matching = entries.iter().filter(|entry| entry.name == name);
            let entry = matching.next().ok_or(RepositoryError::ReferenceMissing)?;
            if matching.next().is_some() {
                return Err(RepositoryError::InvalidReference);
            }
            if parts.peek().is_none() && matches!(entry.mode, 0o100644 | 0o100755) {
                return Ok((entry.id, entry.mode));
            }
            if entry.mode != 0o40000 {
                return Err(RepositoryError::UnsupportedFileType);
            }
            tree = entry.id;
        }
        Err(RepositoryError::UnsupportedFileType)
    }

    /// Test exact commit ancestry in an ordinary checkout with complete local history.
    pub fn exact_ancestry_at(
        start: &str,
        ancestor: &str,
        descendant: &str,
    ) -> Result<bool, RepositoryError> {
        let (repo, _) = Self::inspect_worktree_at(start, true)?;
        let ancestor = ObjectId::parse_for(repo.object_format, ancestor)
            .ok_or(RepositoryError::InvalidReference)?;
        let descendant = ObjectId::parse_for(repo.object_format, descendant)
            .ok_or(RepositoryError::InvalidReference)?;
        repo.prepare_exact_graph(MAX_FSCK_EXPANSION)?;

        // Validate both explicit operands and read the entire descendant walk.
        // Finding the requested ID must not hide an incomplete merge parent.
        repo.read_commit(ancestor)?;
        let reachable = repo.reachable_commits_with_pending_limit(
            descendant, MAX_WORKTREE_ENTRIES, MAX_WORKTREE_ENTRIES,
        )?;
        Ok(reachable.contains(&ancestor))
    }

    fn prepare_exact_graph(&self, max_expanded: usize) -> Result<(), RepositoryError> {
        if self.is_shallow()? {
            return Err(RepositoryError::UnsupportedLayout);
        }
        let admin = read_directory(&self.git_dir)?;
        if let Some(info) = admin.iter().find(|entry| entry.name.eq_ignore_ascii_case("info")) {
            if info.name != "info" || info.is_symlink || !info.is_directory
                || read_directory(&join_path(&self.git_dir, "info"))?
                    .iter().any(|entry| entry.name.eq_ignore_ascii_case("grafts"))
            {
                return Err(RepositoryError::UnsupportedLayout);
            }
        }
        self.storage_names_with_pack_metadata(true, true)?;
        self.fsck_remaining.set(Some(max_expanded));
        if self.physical_ref_records(true)?.iter()
            .any(|(name, _)| name.starts_with("refs/replace/"))
        {
            return Err(RepositoryError::UnsupportedLayout);
        }

        Ok(())
    }

    /// Return the single proven best common ancestor of two full commit IDs.
    pub fn exact_merge_base_at(
        start: &str,
        left: &str,
        right: &str,
    ) -> Result<Option<ObjectId>, RepositoryError> {
        const WALK_LIMIT: usize = 16_384;
        const EXPANSION_LIMIT: usize = 32 * 1024 * 1024;
        let (repo, _) = Self::inspect_worktree_at(start, true)?;
        let left = ObjectId::parse_for(repo.object_format, left)
            .ok_or(RepositoryError::InvalidReference)?;
        let right = ObjectId::parse_for(repo.object_format, right)
            .ok_or(RepositoryError::InvalidReference)?;
        // Keep storage decoding under the existing capped-count limit.
        repo.prepare_exact_graph(64 * 1024 * 1024)?;
        // Charge decoded bytes across both walks, including loose commits.
        let mut remaining = EXPANSION_LIMIT;
        let left_ids = Self::walk_reachable_commits(left, WALK_LIMIT, WALK_LIMIT, |id| {
            Ok(repo.read_commit_with_budget(id, Some(&mut remaining))?.parents)
        })?;
        let mut common = Vector::new();
        let mut dominated = mrml_git_core::ObjectIdSet::new(WALK_LIMIT)
            .map_err(|_| RepositoryError::TooManyFiles)?;
        Self::walk_reachable_commits(right, WALK_LIMIT, WALK_LIMIT, |id| {
            let parents = repo.read_commit_with_budget(id, Some(&mut remaining))?.parents;
            if left_ids.contains(&id) {
                common.push(id);
                // Common ancestry is closed over parents. Every non-best
                // common ancestor has a common child on a path to a better one.
                for parent in &parents {
                    dominated.try_insert(*parent).map_err(|_| RepositoryError::TooManyFiles)?;
                }
            }
            Ok(parents)
        })?;

        let mut best = common.into_iter().filter(|id| !dominated.contains(id));
        let base = best.next();
        if best.next().is_some() {
            return Err(RepositoryError::MultipleMergeBases);
        }
        Ok(base)
    }

    /// Count commits from a revision in the selected checkout, including a
    /// registered linked checkout. A shallow repository has no complete count.
    pub fn reachable_commit_count_at(
        start: &str,
        revision: &str,
    ) -> Result<Option<usize>, RepositoryError> {
        let repo = Self::discover_layout(start, true)?;
        if repo.is_shallow()? {
            return Ok(None);
        }
        let id = repo.resolve_revision(revision)?;
        repo.reachable_commit_count(id).map(Some)
    }

    /// Count up to an explicit output limit from a full commit ID.
    pub fn limited_exact_commit_count_at(
        start: &str,
        revision: &str,
        limit: usize,
    ) -> Result<usize, RepositoryError> {
        if limit > MAX_WORKTREE_ENTRIES {
            return Err(RepositoryError::TooManyFiles);
        }
        let (repo, id) = Self::prepare_exact_history_count(start, revision)?;
        // A display cap is not permission to stop before proving completeness.
        let count = repo.reachable_commits_bounded(id, MAX_WORKTREE_ENTRIES)?.len();
        Ok(count.min(limit))
    }

    /// Count the complete first-parent chain of a full commit ID.
    pub fn exact_first_parent_count_at(
        start: &str,
        revision: &str,
        limit: Option<usize>,
    ) -> Result<usize, RepositoryError> {
        let limit = limit.unwrap_or(MAX_WORKTREE_ENTRIES);
        if limit > MAX_WORKTREE_ENTRIES {
            return Err(RepositoryError::TooManyFiles);
        }
        Ok(Self::walk_exact_first_parent_at(start, revision, |_| {})?.min(limit))
    }

    /// List a bounded prefix of the verified first-parent chain.
    pub fn exact_first_parent_ids_at(
        start: &str,
        revision: &str,
        limit: usize,
    ) -> Result<Vector<ObjectId>, RepositoryError> {
        if limit > 1_000 {
            return Err(RepositoryError::TooManyFiles);
        }
        let mut ids = Vector::new();
        Self::walk_exact_first_parent_at(start, revision, |id| {
            if ids.len() < limit {
                ids.push(id);
            }
        })?;
        Ok(ids)
    }

    fn walk_exact_first_parent_at(
        start: &str,
        revision: &str,
        mut visit: impl FnMut(ObjectId),
    ) -> Result<usize, RepositoryError> {
        let (repo, id) = Self::prepare_exact_history_count(start, revision)?;
        let mut remaining = 64 * 1024 * 1024;
        let mut count = 0;
        Self::walk_reachable_commits(id, MAX_WORKTREE_ENTRIES, 1, |id| {
            let commit = repo.read_commit_with_budget(id, Some(&mut remaining))?;
            count += 1;
            visit(id);
            Ok(match commit.parents.first() {
                Some(parent) => Vector::from([*parent]),
                None => Vector::new(),
            })
        })?;
        Ok(count)
    }

    fn prepare_exact_history_count(start: &str, revision: &str) -> Result<(Self, ObjectId), RepositoryError> {
        let (repo, _) = Self::inspect_worktree_at(start, true)?;
        let id = ObjectId::parse_for(repo.object_format, revision)
            .ok_or(RepositoryError::InvalidReference)?;
        repo.prepare_exact_graph(64 * 1024 * 1024)?;
        Ok((repo, id))
    }

    pub fn reachable_commit_count(&self, start: ObjectId) -> Result<usize, RepositoryError> {
        Ok(self.reachable_commits(start)?.len())
    }

    pub fn reachable_commits(&self, start: ObjectId) -> Result<Vector<ObjectId>, RepositoryError> {
        self.reachable_commits_bounded(start, 1_000_000)
    }

    fn reachable_commits_bounded(
        &self,
        start: ObjectId,
        max_commits: usize,
    ) -> Result<Vector<ObjectId>, RepositoryError> {
        self.reachable_commits_with_pending_limit(start, max_commits, usize::MAX)
    }

    fn reachable_commits_with_pending_limit(
        &self,
        start: ObjectId,
        max_commits: usize,
        max_pending: usize,
    ) -> Result<Vector<ObjectId>, RepositoryError> {
        let mut commits = Vector::new();
        Self::walk_reachable_commits(start, max_commits, max_pending, |id| {
            let parents = self.read_commit(id)?.parents;
            commits.push(id);
            Ok(parents)
        })?;
        Ok(commits)
    }

    fn walk_reachable_commits(
        start: ObjectId,
        max_commits: usize,
        max_pending: usize,
        mut read_parents: impl FnMut(ObjectId) -> Result<Vector<ObjectId>, RepositoryError>,
    ) -> Result<mrml_git_core::ObjectIdSet, RepositoryError> {
        let mut pending = Vector::from([start]);
        let mut seen = mrml_git_core::ObjectIdSet::new(max_commits)
            .map_err(|_| RepositoryError::TooManyFiles)?;
        while let Some(id) = pending.pop() {
            if !seen.try_insert(id).map_err(|_| RepositoryError::TooManyFiles)? {
                continue;
            }
            let parents = read_parents(id)?;
            if parents.len() > max_pending.saturating_sub(pending.len()) {
                return Err(RepositoryError::TooManyFiles);
            }
            pending.extend(parents);
        }
        Ok(seen)
    }

    pub fn stage(&self, paths: &[Text]) -> Result<(), RepositoryError> {
        let mut index = self.index()?;
        let clean_crlf = self.autocrlf_mode()?.0;
        for relative in paths {
            validate_worktree_path(relative)?;
            index.remove(relative);
            let disk_path = join_path(&self.worktree, relative);
            if !path_exists(&disk_path) {
                continue;
            }
            if !path_is_file(&disk_path) {
                return Err(RepositoryError::UnsupportedFileType);
            }
            let contents = read_file_bounded(&disk_path, MAX_WORKTREE_FILE).map_err(|error| {
                if error == FileError::ReadFailed {
                    RepositoryError::FileTooLarge
                } else {
                    error.into()
                }
            })?;
            let contents = clean_worktree_bytes(&contents, clean_crlf);
            self.stage_blob(&mut index, relative, &contents, 0o100644)?;
        }
        let encoded = index.encode()?;
        let temporary = join_path(&self.git_dir, "index.lock");
        if path_exists(&temporary) {
            return Err(RepositoryError::AlreadyExists);
        }
        write_file(&temporary, &encoded)?;
        mrml_runtime::rename_file(&temporary, &join_path(&self.git_dir, "index"))?;
        Ok(())
    }

    fn stage_blob(&self, index: &mut Index, relative: &str, contents: &[u8], mode: u32) -> Result<(), RepositoryError> {
        let id = self.write_object(ObjectKind::Blob, contents)?;
        index.upsert(crate::IndexEntry {
            path: relative.into(),
            id,
            mode,
            size: contents.len() as u32,
            stage: 0,
        });
        Ok(())
    }

    pub fn remove_paths(&self, paths: &[Text]) -> Result<(), RepositoryError> {
        if paths.is_empty() {
            return Err(RepositoryError::InvalidWorktreePath);
        }
        let mut checked = Vector::new();
        checked
            .try_reserve_exact(paths.len())
            .map_err(|_| RepositoryError::TooManyFiles)?;
        let index = self.index()?;
        for relative in paths {
            validate_worktree_path(relative)?;
            let disk = join_path(&self.worktree, relative);
            if !path_is_file(&disk) || index.entry(relative).is_none() {
                return Err(RepositoryError::ReferenceMissing);
            }
            checked.push(disk);
        }
        for disk in checked {
            mrml_runtime::remove_file(&disk)?;
        }
        self.stage(paths)
    }

    pub fn move_path(&self, source: &str, destination: &str) -> Result<(), RepositoryError> {
        validate_worktree_path(source)?;
        validate_worktree_path(destination)?;
        if source == destination || self.index()?.entry(source).is_none() {
            return Err(RepositoryError::InvalidWorktreePath);
        }
        let source_disk = join_path(&self.worktree, source);
        let destination_disk = join_path(&self.worktree, destination);
        if !path_is_file(&source_disk) || path_exists(&destination_disk) {
            return Err(RepositoryError::AlreadyExists);
        }
        if let Some(parent) = parent_path(&destination_disk) {
            create_dir_all(parent)?;
        }
        mrml_runtime::rename_file(&source_disk, &destination_disk)?;
        self.stage(&[Text::from(source), Text::from(destination)])
    }

    pub fn write_tree(&self) -> Result<ObjectId, RepositoryError> {
        let index = self.index()?;
        self.write_tree_from_index(&index)
    }

    fn write_tree_from_index(&self, index: &Index) -> Result<ObjectId, RepositoryError> {
        Self::encode_tree_from_index(index, &mut |bytes| self.write_object(ObjectKind::Tree, &bytes))
    }

    fn encode_tree_from_index(
        index: &Index,
        record_tree: &mut impl FnMut(Vector<u8>) -> Result<ObjectId, RepositoryError>,
    ) -> Result<ObjectId, RepositoryError> {
        if index.entries.iter().any(|entry| entry.stage != 0) {
            return Err(RepositoryError::ConflictedIndex);
        }
        Self::encode_tree_prefix(index, "", record_tree)
    }

    fn encode_tree_prefix(
        index: &Index,
        prefix: &str,
        record_tree: &mut impl FnMut(Vector<u8>) -> Result<ObjectId, RepositoryError>,
    ) -> Result<ObjectId, RepositoryError> {
        let mut items: Vector<TreeItem> = Vector::new();
        for entry in &index.entries {
            let Some(remainder) = entry.path.strip_prefix(prefix) else {
                continue;
            };
            if let Some(split) = remainder.find('/') {
                let name = &remainder[..split];
                if items.iter().any(|item| item.directory && item.name == name) {
                    continue;
                }
                let mut child_prefix = Text::from(prefix);
                child_prefix.push_str(name);
                child_prefix.push('/');
                let id = Self::encode_tree_prefix(index, &child_prefix, record_tree)?;
                items.push(TreeItem {
                    name: name.into(),
                    mode: 0o40000,
                    id,
                    directory: true,
                });
            } else if !remainder.is_empty() {
                items.push(TreeItem {
                    name: remainder.into(),
                    mode: entry.mode,
                    id: entry.id,
                    directory: false,
                });
            }
        }
        items.sort_unstable_by(|left, right| {
            tree_name_cmp(&left.name, left.directory, &right.name, right.directory)
        });
        let mut contents = Vector::new();
        for item in items {
            let mode = mrml_runtime::mrml_format!("{:o}", item.mode);
            contents.extend(mode.as_bytes().iter().copied());
            contents.push(b' ');
            contents.extend(item.name.as_bytes().iter().copied());
            contents.push(0);
            contents.extend(item.id.as_bytes().iter().copied());
        }
        record_tree(contents)
    }

    pub fn commit(
        &self,
        message: &str,
        name: &str,
        email: &str,
        timestamp: u64,
    ) -> Result<ObjectId, RepositoryError> {
        self.commit_internal(message, name, email, timestamp, None)
    }

    pub fn commit_signed(
        &self,
        message: &str,
        name: &str,
        email: &str,
        timestamp: u64,
        key: &RsaPrivateKey,
    ) -> Result<ObjectId, RepositoryError> {
        self.commit_signed_with(
            message,
            name,
            email,
            timestamp,
            GitSignatureFormat::Ssh,
            |payload| sign_sshsig(key, "git", payload).map_err(|_| RepositoryError::Signing),
            |payload, armor| {
                verify_sshsig(key.public_key(), "git", payload, armor)
                    .map_err(|_| RepositoryError::Signing)
            },
        )
    }

    pub fn commit_signed_with<F, V>(
        &self,
        message: &str,
        name: &str,
        email: &str,
        timestamp: u64,
        signature_format: GitSignatureFormat,
        mut signer: F,
        mut verifier: V,
    ) -> Result<ObjectId, RepositoryError>
    where
        F: FnMut(&[u8]) -> Result<Text, RepositoryError>,
        V: FnMut(&[u8], &str) -> Result<(), RepositoryError>,
    {
        self.commit_internal(
            message,
            name,
            email,
            timestamp,
            Some(CommitSigning::Single(
                signature_format,
                &mut signer,
                &mut verifier,
            )),
        )
    }

    /// Create a commit whose canonical payload is signed first with ML-DSA-65,
    /// then covered (including that first signature) by an OpenPGP signature.
    /// Stock Git can verify the outer OpenPGP signature; MRML requires both.
    pub fn commit_hybrid_signed_with<M, P, PV, MV>(
        &self,
        message: &str,
        name: &str,
        email: &str,
        timestamp: u64,
        mut ml_dsa_signer: M,
        mut openpgp_signer: P,
        mut openpgp_verifier: PV,
        mut ml_dsa_verifier: MV,
    ) -> Result<ObjectId, RepositoryError>
    where
        M: FnMut(&[u8]) -> Result<Text, RepositoryError>,
        P: FnMut(&[u8]) -> Result<Text, RepositoryError>,
        PV: FnMut(&[u8], &str) -> Result<(), RepositoryError>,
        MV: FnMut(&[u8], &str) -> Result<(), RepositoryError>,
    {
        self.commit_internal(
            message,
            name,
            email,
            timestamp,
            Some(CommitSigning::Hybrid(
                &mut ml_dsa_signer,
                &mut openpgp_signer,
                &mut openpgp_verifier,
                &mut ml_dsa_verifier,
            )),
        )
    }

    fn commit_internal(
        &self,
        message: &str,
        name: &str,
        email: &str,
        timestamp: u64,
        signer: Option<CommitSigning<'_>>,
    ) -> Result<ObjectId, RepositoryError> {
        validate_identity(name, email)?;
        if message.trim().is_empty() || message.chars().any(|character| character == '\0') {
            return Err(RepositoryError::InvalidIdentity);
        }
        let branch = self
            .current_branch()?
            .ok_or(RepositoryError::DetachedHead)?;
        let tree = self.write_tree()?;
        let parent = self.head()?;
        let merge_head_path = join_path(&self.git_dir, "MERGE_HEAD");
        if !path_is_file(&merge_head_path)
            && parent
                .map(|id| self.read_commit(id).map(|commit| commit.tree == tree))
                .transpose()?
                .unwrap_or(false)
        {
            return Err(RepositoryError::NoChanges);
        }
        let mut contents = mrml_runtime::mrml_format!("tree {}\n", tree);
        if let Some(parent) = parent {
            contents.push_str(&mrml_runtime::mrml_format!("parent {}\n", parent));
        }
        if path_is_file(&merge_head_path) {
            let value = read_file_text_bounded(&merge_head_path, 4096)?;
            let merge_parent = ObjectId::parse_for(self.object_format, value.trim())
                .ok_or(RepositoryError::InvalidReference)?;
            contents.push_str(&mrml_runtime::mrml_format!("parent {merge_parent}\n"));
        }
        contents.push_str(&mrml_runtime::mrml_format!(
            "author {} <{}> {} +0000\ncommitter {} <{}> {} +0000\n",
            name,
            email,
            timestamp,
            name,
            email,
            timestamp
        ));
        let mut unsigned = contents.clone();
        unsigned.push('\n');
        unsigned.push_str(message.trim());
        unsigned.push('\n');
        if let Some(signer) = signer {
            let (signature_format, armor) = match signer {
                CommitSigning::Single(signature_format, signer, verifier) => {
                    let signature = signer(unsigned.as_bytes())?;
                    validate_signature_armor(&signature, signature_format)?;
                    verifier(unsigned.as_bytes(), &signature)?;
                    (signature_format, signature)
                }
                CommitSigning::Hybrid(
                    ml_dsa_signer,
                    openpgp_signer,
                    openpgp_verifier,
                    ml_dsa_verifier,
                ) => {
                    let ml_dsa = ml_dsa_signer(unsigned.as_bytes())?;
                    validate_ml_dsa_armor(&ml_dsa)?;
                    append_multiline_header(&mut contents, "mrml-mldsa65", &ml_dsa);
                    let mut outer_payload = contents.clone();
                    outer_payload.push('\n');
                    outer_payload.push_str(message.trim());
                    outer_payload.push('\n');
                    let openpgp = openpgp_signer(outer_payload.as_bytes())?;
                    validate_signature_armor(&openpgp, GitSignatureFormat::OpenPgp)?;
                    openpgp_verifier(outer_payload.as_bytes(), &openpgp)?;
                    ml_dsa_verifier(unsigned.as_bytes(), &ml_dsa)?;
                    (GitSignatureFormat::OpenPgp, openpgp)
                }
            };
            validate_signature_armor(&armor, signature_format)?;
            let header = match self.object_format {
                ObjectFormat::Sha1 => "gpgsig",
                ObjectFormat::Sha256 => "gpgsig-sha256",
            };
            append_multiline_header(&mut contents, header, &armor);
            contents.push('\n');
            contents.push_str(message.trim());
            contents.push('\n');
        } else {
            contents = unsigned;
        }
        let id = self.write_object(ObjectKind::Commit, contents.as_bytes())?;
        let reference = mrml_runtime::mrml_format!("refs/heads/{}", branch);
        validate_reference(&reference)?;
        let path = join_path(&self.git_dir, &reference);
        if let Some(parent) = parent_path(&path) {
            create_dir_all(parent)?;
        }
        let lock = mrml_runtime::mrml_format!("{}.lock", path);
        if path_exists(&lock) {
            return Err(RepositoryError::AlreadyExists);
        }
        write_file(&lock, mrml_runtime::mrml_format!("{}\n", id).as_bytes())?;
        mrml_runtime::rename_file(&lock, &path)?;
        if path_is_file(&merge_head_path) {
            mrml_runtime::remove_file(&merge_head_path)?;
        }
        let cherry_pick = join_path(&self.git_dir, "CHERRY_PICK_HEAD");
        if path_is_file(&cherry_pick) {
            mrml_runtime::remove_file(&cherry_pick)?;
        }
        let original = join_path(&self.git_dir, "ORIG_HEAD");
        if path_is_file(&original) {
            mrml_runtime::remove_file(&original)?;
        }
        Ok(id)
    }

    pub fn verify_commit_signature(
        &self,
        id: ObjectId,
        key: &RsaPublicKey,
    ) -> Result<(), RepositoryError> {
        self.verify_commit_signature_with(id, GitSignatureFormat::Ssh, |payload, armor| {
            verify_sshsig(key, "git", payload, armor).map_err(|_| RepositoryError::Signing)
        })
    }

    pub fn verify_commit_signature_with<F>(
        &self,
        id: ObjectId,
        signature_format: GitSignatureFormat,
        verifier: F,
    ) -> Result<(), RepositoryError>
    where
        F: FnOnce(&[u8], &str) -> Result<(), RepositoryError>,
    {
        let object = self.read_object(id)?;
        if object.kind != ObjectKind::Commit {
            return Err(RepositoryError::InvalidReference);
        }
        let (unsigned, armor) =
            split_commit_signature(&object.contents, self.object_format, signature_format)?;
        verifier(&unsigned, &armor)
    }

    pub fn verify_hybrid_commit_signature_with<P, M>(
        &self,
        id: ObjectId,
        openpgp_verifier: P,
        ml_dsa_verifier: M,
    ) -> Result<(), RepositoryError>
    where
        P: FnOnce(&[u8], &str) -> Result<(), RepositoryError>,
        M: FnOnce(&[u8], &str) -> Result<(), RepositoryError>,
    {
        let object = self.read_object(id)?;
        if object.kind != ObjectKind::Commit {
            return Err(RepositoryError::InvalidReference);
        }
        let (outer_payload, openpgp) = split_commit_signature(
            &object.contents,
            self.object_format,
            GitSignatureFormat::OpenPgp,
        )?;
        openpgp_verifier(&outer_payload, &openpgp)?;
        let (base_payload, ml_dsa) = split_ml_dsa_commit_signature(&outer_payload)?;
        ml_dsa_verifier(&base_payload, &ml_dsa)
    }

    fn create_commit_object(
        &self,
        tree: ObjectId,
        parents: &[ObjectId],
        message: &str,
        name: &str,
        email: &str,
        timestamp: u64,
    ) -> Result<ObjectId, RepositoryError> {
        validate_identity(name, email)?;
        let mut contents = mrml_runtime::mrml_format!("tree {tree}\n");
        for parent in parents {
            contents.push_str(&mrml_runtime::mrml_format!("parent {parent}\n"));
        }
        contents.push_str(&mrml_runtime::mrml_format!("author {name} <{email}> {timestamp} +0000\ncommitter {name} <{email}> {timestamp} +0000\n\n{}\n", message.trim()));
        self.write_object(ObjectKind::Commit, contents.as_bytes())
    }

    fn update_current_branch(&self, id: ObjectId) -> Result<(), RepositoryError> {
        let branch = self
            .current_branch()?
            .ok_or(RepositoryError::DetachedHead)?;
        let path = join_path(
            &self.git_dir,
            &mrml_runtime::mrml_format!("refs/heads/{branch}"),
        );
        let lock = mrml_runtime::mrml_format!("{path}.lock");
        if path_exists(&lock) {
            return Err(RepositoryError::AlreadyExists);
        }
        write_file(&lock, mrml_runtime::mrml_format!("{id}\n").as_bytes())?;
        mrml_runtime::rename_file(&lock, &path)?;
        Ok(())
    }

    pub fn read_tracked_worktree_file(&self, relative: &str, limit: usize) -> Result<Option<Vector<u8>>, RepositoryError> {
        self.with_tracked_worktree_file(relative, |file| {
            file.map(|file| read_open_file_bounded(file, limit)).transpose()
        })
    }

    fn with_tracked_worktree_file<T>(
        &self,
        relative: &str,
        inspect: impl FnOnce(Option<File>) -> Result<T, RepositoryError>,
    ) -> Result<T, RepositoryError> {
        validate_worktree_path(relative)?;
        if relative.split('/').any(|name| name.eq_ignore_ascii_case(".git")) {
            return Err(RepositoryError::InvalidWorktreePath);
        }
        #[cfg(windows)]
        let mut pins = Vector::new();
        #[cfg(windows)]
        let file = {
            if !relative.split('/').all(linked_write::ordinary_name) {
                return Err(RepositoryError::InvalidWorktreePath);
            }
            let path = join_path(&self.worktree, relative);
            linked_write::pin(parent_path(&path).ok_or(RepositoryError::InvalidWorktreePath)?, &mut pins)?;
            File::try_open_regular(&path)?
        };
        #[cfg(target_os="linux")]
        let file = DirectoryCapability::open_root(&self.worktree)?.try_open_regular(relative)?;
        inspect(file)
    }

    /// Create the two unsigned stash objects without updating the index, HEAD or refs.
    pub fn checkpoint_stash(
        &self,
        message: &str,
        name: &str,
        email: &str,
        time: u64,
    ) -> Result<Option<ObjectId>, RepositoryError> {
        self.capture_checkpoint(message, name, email, time, || ())
    }

    fn capture_checkpoint(&self, message: &str, name: &str, email: &str, time: u64,
                          between_passes: impl FnOnce()) -> Result<Option<ObjectId>, RepositoryError> {
        let admin = self.worktree_admin();
        let head_path = join_path(admin, "HEAD");
        let index_path = join_path(admin, "index");
        let read_head = || read_open_file_bounded(File::open_regular(&head_path)?, 4096);
        let read_index = || read_open_file_bounded(File::open_regular(&index_path)?, MAX_INDEX_BYTES);
        let head_bytes = read_head()?;
        let head = self.head()?.ok_or(RepositoryError::ReferenceMissing)?;
        let base_tree = self.read_commit(head)?.tree;
        let digest = |data: &[u8]| mrml_git_core::hash_object(ObjectFormat::Sha256, ObjectKind::Blob, data);
        let image = read_index()?;
        let index_id = digest(&image);
        let index = Index::parse_with_format(&image, self.object_format)?;
        drop(image);
        let mut observed = Vector::new();
        let mut work = index.clone();
        let clean = self.autocrlf_mode()?.0;
        for e in &index.entries {
            if e.stage != 0 || !matches!(e.mode, 0o100644 | 0o100755) {
                return Err(RepositoryError::UnsupportedFileType);
            }
            let data = self.read_tracked_worktree_file(&e.path, MAX_WORKTREE_FILE)?;
            observed.push(data.as_ref().map(|bytes| digest(bytes)));
            match data {
                Some(data) => {
                    let staged = self.read_blob(e.id)?;
                    if data == staged || (clean && clean_worktree_bytes(&data, true) == staged) {
                        continue;
                    }
                    let mut entry = e.clone();
                    entry.id = self.write_object(ObjectKind::Blob, &data)?;
                    work.upsert(entry);
                }
                None => {
                    work.remove(&e.path);
                }
            }
        }
        let staged_tree = self.write_tree_from_index(&index)?;
        let work_tree = self.write_tree_from_index(&work)?;
        between_passes();
        for (entry, expected) in index.entries.iter().zip(observed.iter()) {
            let data = self.read_tracked_worktree_file(&entry.path, MAX_WORKTREE_FILE)?;
            if data.as_ref().map(|bytes| digest(bytes)) != *expected {
                return Err(RepositoryError::CheckpointChanged);
            }
        }
        if digest(&read_index()?) != index_id || read_head()? != head_bytes || self.head()? != Some(head) {
            return Err(RepositoryError::CheckpointChanged);
        }
        if staged_tree == base_tree && work_tree == base_tree {
            return Ok(None);
        }
        let staged =
            self.create_commit_object(staged_tree, &[head], "checkpoint index", name, email, time)?;
        self.create_commit_object(work_tree, &[head, staged], message, name, email, time)
            .map(Some)
    }

    /// Return the base commit and the two saved root tree IDs.
    fn checkpoint_roots(&self, id: ObjectId) -> Result<(ObjectId, ObjectId, ObjectId), RepositoryError> {
        let commit = self.read_commit(id)?;
        let [base, index] = &commit.parents[..] else {
            return Err(RepositoryError::InvalidReference);
        };
        let staged = self.read_commit(*index)?;
        if &staged.parents[..] != &[*base] {
            return Err(RepositoryError::InvalidReference);
        }
        self.read_commit(*base)?;
        Ok((*base, staged.tree, commit.tree))
    }

    /// Inspect the retained source objects only. This grants no restore authority.
    pub fn inspect_checkpoint(&self, id: ObjectId) -> Result<(ObjectId, ObjectId, ObjectId), RepositoryError> {
        let name = mrml_runtime::mrml_format!("refs/mrml-checkpoint-{id}");
        #[cfg(windows)]
        let mut pins = Vector::new();
        #[cfg(windows)]
        let marker = {
            linked_write::pin(&join_path(&self.git_dir, "refs"), &mut pins)?;
            File::open_regular(&join_path(&self.git_dir, &name))?
        };
        #[cfg(target_os = "linux")]
        let marker = DirectoryCapability::open_root(&self.git_dir)?.open_regular(&name)?;
        if &read_open_file_bounded(marker, 128)?[..] != mrml_runtime::mrml_format!("{id}\n").as_bytes() {
            return Err(RepositoryError::InvalidReference);
        }
        let roots = self.checkpoint_roots(id)?;
        self.tree_index(roots.1)?;
        self.tree_index(roots.2)?;
        Ok(roots)
    }

    /// Retain previously published host checkpoints by exact ID.
    pub fn store_checkpoint_stash(&self, id: ObjectId) -> Result<(), RepositoryError> {
        let (_, staged_tree, work_tree) = self.checkpoint_roots(id)?;
        self.tree_index(work_tree)?;
        self.tree_index(staged_tree)?;
        let target = join_path(&self.git_dir, "refs/stash");
        let lock = mrml_runtime::mrml_format!("{target}.lock");
        #[cfg(windows)]
        let mut pins = Vector::new();
        #[cfg(windows)]
        linked_write::pin(
            parent_path(&target).ok_or(RepositoryError::InvalidReference)?,
            &mut pins,
        )?;
        let mut file = File::create_new(&lock)?;
        let result = (|| {
            if path_exists(&join_path(&self.git_dir, "packed-refs")) {
                let packed = read_file_text_bounded(
                    &join_path(&self.git_dir, "packed-refs"),
                    MAX_REMOTE_REFS_BYTES,
                )?;
                if packed.lines().any(|l| l.ends_with(" refs/stash")) {
                    return Err(RepositoryError::AlreadyExists);
                }
            }
            if path_exists(&target) {
                let bytes = read_open_file_bounded(File::open_regular(&target)?, 128)?;
                if &bytes[..] == mrml_runtime::mrml_format!("{id}\n").as_bytes() {
                    return Ok(false);
                }
                let previous = core::str::from_utf8(&bytes)
                    .ok()
                    .and_then(|s| ObjectId::parse_for(self.object_format, s.trim()))
                    .ok_or(RepositoryError::InvalidReference)?;
                let keep = join_path(
                    &self.git_dir,
                    &mrml_runtime::mrml_format!("refs/mrml-checkpoint-{previous}"),
                );
                if !path_exists(&keep)
                    || read_open_file_bounded(File::open_regular(&keep)?, 128)? != bytes
                {
                    return Err(RepositoryError::AlreadyExists);
                }
            }
            // Install the immutable GC root first. A failed tip replacement can
            // leave this valid snapshot reachable, but never loses an earlier one.
            let keep = join_path(
                &self.git_dir,
                &mrml_runtime::mrml_format!("refs/mrml-checkpoint-{id}"),
            );
            let value = mrml_runtime::mrml_format!("{id}\n");
            if path_exists(&keep) {
                if &read_open_file_bounded(File::open_regular(&keep)?, 128)?[..] != value.as_bytes()
                {
                    return Err(RepositoryError::InvalidReference);
                }
            } else {
                let pending = mrml_runtime::mrml_format!("{keep}.lock");
                let mut writer = File::create_new(&pending)?;
                let written = writer
                    .write_all(value.as_bytes())
                    .and_then(|_| writer.sync());
                drop(writer);
                if let Err(e) = written.and_then(|_| rename_file(&pending, &keep)) {
                    let _ = remove_file(&pending);
                    return Err(e.into());
                }
            }
            file.write_all(value.as_bytes())?;
            file.sync()?;
            Ok(true)
        })();
        drop(file);
        if matches!(result, Ok(true)) {
            match rename_file(&lock, &target) {
                Ok(()) => return Ok(()),
                Err(error) => {
                    let _ = remove_file(&lock);
                    return Err(error.into());
                }
            }
        }
        remove_file(&lock)?;
        result.map(|_| ())
    }

    pub fn stash_push(
        &self,
        message: &str,
        name: &str,
        email: &str,
        timestamp: u64,
    ) -> Result<ObjectId, RepositoryError> {
        validate_identity(name, email)?;
        let head = self.head()?.ok_or(RepositoryError::ReferenceMissing)?;
        let baseline = self.tree_index(self.read_commit(head)?.tree)?;
        let mut snapshot = self.index()?;
        let clean_crlf = self.autocrlf_mode()?.0;
        for entry in snapshot.clone().entries {
            let path = join_path(&self.worktree, &entry.path);
            if path_is_file(&path) {
                let contents =
                    clean_worktree_bytes(&read_file_bounded(&path, MAX_WORKTREE_FILE)?, clean_crlf);
                let id = self.write_object(ObjectKind::Blob, &contents)?;
                snapshot.upsert(IndexEntry {
                    path: entry.path.clone(),
                    id,
                    mode: entry.mode,
                    size: contents
                        .len()
                        .try_into()
                        .map_err(|_| RepositoryError::FileTooLarge)?,
                    stage: 0,
                });
            } else {
                snapshot.remove(&entry.path);
            }
        }
        if snapshot == baseline {
            return Err(RepositoryError::WorktreeDirty);
        }
        let tree = self.write_tree_from_index(&snapshot)?;
        let stash_path = join_path(&self.git_dir, "refs/stash");
        let previous = if path_is_file(&stash_path) {
            let value = read_file_text_bounded(&stash_path, 4096)?;
            Some(
                ObjectId::parse_for(self.object_format, value.trim())
                    .ok_or(RepositoryError::InvalidReference)?,
            )
        } else {
            None
        };
        let mut contents = mrml_runtime::mrml_format!("tree {tree}\n");
        if let Some(previous) = previous {
            contents.push_str(&mrml_runtime::mrml_format!("parent {previous}\n"));
        }
        contents.push_str(&mrml_runtime::mrml_format!("author {name} <{email}> {timestamp} +0000\ncommitter {name} <{email}> {timestamp} +0000\nmrml-stash-base {head}\n\n{}\n", if message.trim().is_empty() { "WIP" } else { message.trim() }));
        let id = self.write_object(ObjectKind::Commit, contents.as_bytes())?;
        if let Some(parent) = parent_path(&stash_path) {
            create_dir_all(parent)?;
        }
        write_file(&stash_path, mrml_runtime::mrml_format!("{id}\n").as_bytes())?;
        self.materialize_index(&baseline)?;
        Ok(id)
    }

    pub fn stash_list(&self, limit: usize) -> Result<Vector<(ObjectId, Commit)>, RepositoryError> {
        let path = join_path(&self.git_dir, "refs/stash");
        if !path_is_file(&path) {
            return Ok(Vector::new());
        }
        let value = read_file_text_bounded(&path, 4096)?;
        let id = ObjectId::parse_for(self.object_format, value.trim())
            .ok_or(RepositoryError::InvalidReference)?;
        // A standard two-parent stash points to HEAD and the saved index.
        // Those parents are not previous stashes.
        if limit > 0 {
            let commit = self.read_commit(id)?;
            if commit.parents.len() == 2 {
                let mut latest = Vector::new();
                latest.push((id, commit));
                return Ok(latest);
            }
        }
        self.history(id, limit)
    }

    pub fn stash_pop(&self) -> Result<ObjectId, RepositoryError> {
        if !self.changes()?.is_empty() {
            return Err(RepositoryError::WorktreeDirty);
        }
        let path = join_path(&self.git_dir, "refs/stash");
        if !path_is_file(&path) {
            return Err(RepositoryError::ReferenceMissing);
        }
        let value = read_file_text_bounded(&path, 4096)?;
        let id = ObjectId::parse_for(self.object_format, value.trim())
            .ok_or(RepositoryError::InvalidReference)?;
        let commit = self.read_commit(id)?;
        if commit.parents.len() == 2 { return Err(RepositoryError::UnsupportedLayout); }
        let snapshot = self.tree_index(commit.tree)?;
        self.materialize_index(&snapshot)?;
        if let Some(previous) = commit.parents.first() {
            write_file(&path, mrml_runtime::mrml_format!("{previous}\n").as_bytes())?;
        } else {
            mrml_runtime::remove_file(&path)?;
        }
        Ok(id)
    }

    pub fn changes(&self) -> Result<Vector<NativeChange>, RepositoryError> {
        let index = self.index()?;
        let clean_crlf = self.autocrlf_mode()?.0;
        let base = match self.head()? {
            Some(head) => self.tree_index(self.read_commit(head)?.tree)?,
            None => Index::empty_with_format(self.object_format),
        };
        let mut names: Vector<Text> = base
            .entries
            .iter()
            .map(|entry| entry.path.clone())
            .collect();
        for entry in index.entries.iter().filter(|entry| entry.stage == 0) {
            if !names.contains(&entry.path) {
                names.push(entry.path.clone());
            }
        }
        names.sort_unstable_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
        let mut changes = Vector::new();
        for name in names {
            let base_id = base.entry(&name).map(|entry| entry.id);
            let index_id = index.entry(&name).map(|entry| entry.id);
            let staged = base_id != index_id;
            let path = join_path(&self.worktree, &name);
            let disk_id = if !path_exists(&path) {
                None
            } else if !path_is_file(&path) {
                return Err(RepositoryError::UnsupportedFileType);
            } else {
                let bytes = read_file_bounded(&path, MAX_WORKTREE_FILE).map_err(|error| {
                    if error == FileError::ReadFailed {
                        RepositoryError::FileTooLarge
                    } else {
                        error.into()
                    }
                })?;
                Some(ObjectId::blob_with_format(
                    self.object_format,
                    &clean_worktree_bytes(&bytes, clean_crlf),
                ))
            };
            let unstaged = index_id != disk_id;
            if staged || unstaged {
                changes.push(NativeChange {
                    path: name,
                    kind: if disk_id.is_none() || index_id.is_none() {
                        NativeChangeKind::Deleted
                    } else {
                        NativeChangeKind::Modified
                    },
                    staged,
                    unstaged,
                });
            }
        }
        let ignores = self.root_ignore_patterns()?;
        self.collect_untracked(&index, &self.worktree, "", 0, &ignores, &mut changes)?;
        Ok(changes)
    }

    fn root_ignore_patterns(&self) -> Result<Vector<Text>, RepositoryError> {
        let path = join_path(&self.worktree, ".gitignore");
        if !path_is_file(&path) {
            return Ok(Vector::new());
        }
        let text = read_file_text_bounded(&path, 1024 * 1024)?;
        let mut patterns = Vector::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.len() > 4096 || patterns.len() >= 65_536 {
                return Err(RepositoryError::TooManyFiles);
            }
            patterns.push(line.into());
        }
        Ok(patterns)
    }

    fn collect_untracked(
        &self,
        index: &Index,
        directory: &str,
        prefix: &str,
        depth: usize,
        ignores: &[Text],
        changes: &mut Vector<NativeChange>,
    ) -> Result<(), RepositoryError> {
        if depth > MAX_DEPTH {
            return Err(RepositoryError::TooDeep);
        }
        for entry in read_directory(directory)? {
            if depth == 0 && entry.name == ".git" {
                continue;
            }
            if entry.is_symlink {
                return Err(RepositoryError::UnsupportedFileType);
            }
            let disk_path = join_path(directory, &entry.name);
            let relative = if prefix.is_empty() {
                entry.name.clone()
            } else {
                let mut value = Text::from(prefix);
                value.push('/');
                value.push_str(&entry.name);
                value
            };
            if is_ignored(&relative, entry.is_directory, ignores) {
                continue;
            }
            if entry.is_directory {
                self.collect_untracked(index, &disk_path, &relative, depth + 1, ignores, changes)?;
            } else if index.entry(&relative).is_none() {
                if changes.len() >= MAX_WORKTREE_ENTRIES {
                    return Err(RepositoryError::TooManyFiles);
                }
                changes.push(NativeChange {
                    path: relative,
                    kind: NativeChangeKind::Untracked,
                    staged: false,
                    unstaged: true,
                });
            }
        }
        Ok(())
    }
}

fn config_text_value(text: &str, section: &str, key: &str) -> Option<Text> {
    let mut active = false;
    let mut selected = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            active = config_section_matches(line, section);
        } else if active
            && let Some((found, value)) = line.split_once('=')
            && found.trim().eq_ignore_ascii_case(key)
        {
            selected = Some(value.trim().into());
        }
    }
    selected
}

fn config_section_matches(header: &str, section: &str) -> bool {
    let Some(inner) = header
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .map(str::trim)
    else {
        return false;
    };
    if inner.eq_ignore_ascii_case(section) {
        return true;
    }
    let Some((base, subsection)) = section.split_once('.') else {
        return false;
    };
    let Some(split) = inner.find(char::is_whitespace) else {
        return false;
    };
    let found_base = inner[..split].trim();
    let quoted = inner[split..].trim();
    found_base.eq_ignore_ascii_case(base)
        && quoted
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'))
            .is_some_and(|value| value.eq_ignore_ascii_case(subsection))
}

fn global_git_config_path() -> Option<Text> {
    mrml_runtime::environment_variable("GIT_CONFIG_GLOBAL").or_else(|| {
        mrml_runtime::environment_variable(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
            .map(|home| join_path(&home, ".gitconfig"))
    })
}

fn repository_object_format(git_dir: &str) -> Result<ObjectFormat, RepositoryError> {
    let config = read_file_text_bounded(&join_path(git_dir, "config"), 1024 * 1024)?;
    parse_repository_object_format(&config)
}

#[cfg(target_os = "linux")]
fn write_capability_file(
    directory: &DirectoryCapability,
    name: &str,
    contents: &[u8],
) -> Result<(), RepositoryError> {
    let mut file = directory.create_new_file(name, 0o600)?;
    file.write_all(contents)?;
    file.sync()?;
    Ok(())
}

fn read_open_file_bounded(mut file: File, maximum: usize) -> Result<Vector<u8>, RepositoryError> {
    let length = usize::try_from(file.len()?).map_err(|_| RepositoryError::FileTooLarge)?;
    if length > maximum {
        return Err(RepositoryError::FileTooLarge);
    }
    let mut bytes = Vector::new();
    bytes
        .try_resize(length, 0)
        .map_err(|_| RepositoryError::FileTooLarge)?;
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}

#[cfg(target_os = "linux")]
fn read_capability_file(
    directory: &DirectoryCapability,
    name: &str,
    maximum: usize,
) -> Result<Vector<u8>, RepositoryError> {
    read_open_file_bounded(directory.open_regular(name)?, maximum)
}

fn decode_retained_object(
    file: File,
    id: ObjectId,
    format: ObjectFormat,
) -> Result<Object, RepositoryError> {
    let encoded = read_open_file_bounded(file, MAX_WORKTREE_FILE)?;
    let object = decode_loose_object(&encoded)?;
    let (computed, _) = encode_loose_object_with_format(format, object.kind, &object.contents);
    if computed != id {
        return Err(RepositoryError::InvalidHead);
    }
    Ok(object)
}

// Linked mutations use this reciprocal layout check plus the ownership and lock
// checks in linked_write. General writable discovery remains restricted.
#[cfg(target_os = "linux")]
fn linked_status_directories(marker: &str) -> Result<(Text, Text), RepositoryError> {
    use crate::offline_release::trusted_parent_capability;
    let uid = mrml_runtime::effective_user_id().ok_or(RepositoryError::UnsupportedLayout)?;
    let directory = |path: &str| -> Result<DirectoryCapability, RepositoryError> {
        let dir = trusted_parent_capability(path, uid).map_err(|_| RepositoryError::UnsupportedLayout)?;
        let meta = dir.metadata()?;
        if meta.uid != uid || meta.mode & 0o022 != 0 { return Err(RepositoryError::UnsupportedLayout); }
        Ok(dir)
    };
    let regular = |dir: &DirectoryCapability, name: &str| -> Result<File, RepositoryError> {
        let file = dir.open_regular(name)?;
        let meta = file.metadata()?;
        if meta.uid != uid || meta.mode & 0o022 != 0 || meta.links != 1 { return Err(RepositoryError::UnsupportedLayout); }
        Ok(file)
    };
    let line = |dir: &DirectoryCapability, name: &str| -> Result<Text, RepositoryError> {
        let bytes = read_open_file_bounded(regular(dir, name)?, 4096)?;
        let raw = core::str::from_utf8(&bytes).map_err(|_| RepositoryError::UnsupportedLayout)?;
        let value = raw.strip_suffix('\n').unwrap_or(raw);
        if value.is_empty() || value.chars().any(char::is_control) { return Err(RepositoryError::UnsupportedLayout); }
        Ok(value.into())
    };
    let root = directory(parent_path(marker).ok_or(RepositoryError::UnsupportedLayout)?)?;
    let pointer = line(&root, ".git")?;
    let admin = pointer.strip_prefix("gitdir: ").ok_or(RepositoryError::UnsupportedLayout)?;
    let registry = parent_path(admin).ok_or(RepositoryError::UnsupportedLayout)?;
    let common = registry.strip_suffix("/worktrees").filter(|p| p.ends_with("/.git"))
        .ok_or(RepositoryError::UnsupportedLayout)?;
    directory(common)?;
    directory(registry)?;
    let private = directory(admin)?;
    if line(&private, "commondir")?.as_str() != "../.." || line(&private, "gitdir")?.as_str() != marker {
        return Err(RepositoryError::UnsupportedLayout);
    }
    regular(&private, "HEAD")?;
    regular(&private, "index")?;
    Ok((common.into(), admin.into()))
}

#[cfg(windows)]
fn require_local_worktree_path(path: &str) -> Result<(), RepositoryError> {
    let bytes = path.as_bytes();
    if bytes.len() < 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || !matches!(bytes[2], b'/' | b'\\')
        || !mrml_runtime::is_local_fixed_drive(bytes[0])
    {
        return Err(RepositoryError::UnsupportedLayout);
    }
    Ok(())
}

#[cfg(windows)]
fn linked_status_directories(marker: &str) -> Result<(Text, Text), RepositoryError> {
    fn line(path: &str) -> Result<Text, RepositoryError> {
        let data = read_open_file_bounded(File::open_regular(path)?, 32_768)?;
        let raw = core::str::from_utf8(&data).map_err(|_| RepositoryError::UnsupportedLayout)?;
        let raw = raw.strip_suffix('\n').unwrap_or(raw);
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        if raw.is_empty() || raw.chars().any(char::is_control) {
            return Err(RepositoryError::UnsupportedLayout);
        }
        Ok(raw.into())
    }

    // Accept only ordinary local drive paths recorded by Git. Walk from the
    // drive so junctions and directory symlinks are rejected at every level.
    fn directory(path: &str) -> Result<Text, RepositoryError> {
        require_local_worktree_path(path)?;
        let path = Text::from(path).replace("\\", "/");
        let parts = &path[3..];
        if parts.split('/').any(|part| {
            part.is_empty() || part.ends_with(['.', ' ']) || part.contains([':', '*', '?'])
        }) {
            return Err(RepositoryError::UnsupportedLayout);
        }
        let mut current = Text::from(&path[..3]);
        for part in parts.split('/') {
            let entries = read_directory(&current)?;
            if !entries.iter().any(|e| e.name == part && e.is_directory && !e.is_symlink) {
                return Err(RepositoryError::UnsupportedLayout);
            }
            current = join_path(&current, part);
        }
        canonical_path(&current).map_err(Into::into)
    }

    require_local_worktree_path(marker)?;
    let pointer = line(marker)?;
    let admin = directory(pointer.strip_prefix("gitdir: ").ok_or(RepositoryError::UnsupportedLayout)?)?;
    let registry = parent_path(&admin).ok_or(RepositoryError::UnsupportedLayout)?;
    let common = parent_path(registry).ok_or(RepositoryError::UnsupportedLayout)?;
    if !registry.ends_with("\\worktrees") || !common.ends_with("\\.git")
        || line(&join_path(&admin, "commondir"))? != "../.." {
        return Err(RepositoryError::UnsupportedLayout);
    }
    let back = line(&join_path(&admin, "gitdir"))?.replace("\\", "/");
    let worktree = back.strip_suffix("/.git").ok_or(RepositoryError::UnsupportedLayout)?;
    if join_path(&directory(worktree)?, ".git") != marker {
        return Err(RepositoryError::UnsupportedLayout);
    }
    Ok((common.into(), admin))
}

pub struct StatusSnapshot {
    pub worktree: Text,
    pub branch: Option<Text>,
    pub head: Option<ObjectId>,
    pub upstream: Option<(Text, usize, usize)>,
    pub changes: Vector<NativeChange>,
}

fn parse_repository_object_format(config: &str) -> Result<ObjectFormat, RepositoryError> {
    let mut section = Text::new();
    let mut repository_version = None;
    let mut object_format = None;
    for raw in config.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if line.starts_with('[') {
            let name = line
                .strip_prefix('[')
                .and_then(|value| value.strip_suffix(']'))
                .ok_or(RepositoryError::UnsupportedObjectFormat)?;
            section = name.trim().into();
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            if section.eq_ignore_ascii_case("extensions")
                || (section.eq_ignore_ascii_case("core")
                    && line.eq_ignore_ascii_case("repositoryformatversion"))
            {
                return Err(RepositoryError::UnsupportedObjectFormat);
            }
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        if section.eq_ignore_ascii_case("core")
            && key.eq_ignore_ascii_case("repositoryformatversion")
        {
            if repository_version.is_some() {
                return Err(RepositoryError::UnsupportedObjectFormat);
            }
            repository_version = Some(
                value
                    .parse::<u32>()
                    .map_err(|_| RepositoryError::UnsupportedObjectFormat)?,
            );
        } else if section.eq_ignore_ascii_case("extensions") {
            if !key.eq_ignore_ascii_case("objectformat") || object_format.is_some() {
                return Err(RepositoryError::UnsupportedObjectFormat);
            }
            object_format = Some(value);
        }
    }
    match (repository_version.unwrap_or(0), object_format) {
        (0, None) => Ok(ObjectFormat::Sha1),
        (1, None) => Ok(ObjectFormat::Sha1),
        (1, Some(value)) if value.eq_ignore_ascii_case("sha1") => Ok(ObjectFormat::Sha1),
        (1, Some(value)) if value.eq_ignore_ascii_case("sha256") => Ok(ObjectFormat::Sha256),
        _ => Err(RepositoryError::UnsupportedObjectFormat),
    }
}

fn clean_worktree_bytes(source: &[u8], enabled: bool) -> Vector<u8> {
    if !enabled || source.contains(&0) || !source.windows(2).any(|pair| pair == b"\r\n") {
        return source.iter().copied().collect();
    }
    let mut output = Vector::new();
    let mut cursor = 0usize;
    while cursor < source.len() {
        if source.get(cursor..cursor + 2) == Some(&b"\r\n"[..]) {
            output.push(b'\n');
            cursor += 2;
        } else {
            output.push(source[cursor]);
            cursor += 1;
        }
    }
    output
}

fn smudge_worktree_bytes(source: &[u8], enabled: bool) -> Vector<u8> {
    if !enabled || source.contains(&0) || !source.contains(&b'\n') {
        return source.iter().copied().collect();
    }
    let mut output = Vector::new();
    let mut previous = None;
    for byte in source {
        if *byte == b'\n' && previous != Some(b'\r') {
            output.push(b'\r');
        }
        output.push(*byte);
        previous = Some(*byte);
    }
    output
}

fn is_ignored(path: &str, is_directory: bool, patterns: &[Text]) -> bool {
    let mut ignored = false;
    for configured in patterns {
        let (negated, mut pattern) = configured
            .strip_prefix('!')
            .map_or((false, configured.as_str()), |pattern| (true, pattern));
        if pattern.is_empty() {
            continue;
        }
        let directory_only = pattern.ends_with('/');
        pattern = pattern.trim_end_matches('/').trim_start_matches('/');
        let matches = if directory_only {
            (is_directory && ignore_pattern_matches(pattern, path))
                || path
                    .strip_prefix(pattern)
                    .is_some_and(|suffix| suffix.starts_with('/'))
        } else {
            ignore_pattern_matches(pattern, path)
        };
        if matches {
            ignored = !negated;
        }
    }
    ignored
}

fn ignore_pattern_matches(pattern: &str, path: &str) -> bool {
    if pattern.contains('/') {
        wildcard_match(pattern.as_bytes(), path.as_bytes())
            || pattern
                .strip_prefix("**/")
                .is_some_and(|pattern| wildcard_match(pattern.as_bytes(), path.as_bytes()))
    } else {
        path.split('/')
            .any(|component| wildcard_match(pattern.as_bytes(), component.as_bytes()))
    }
}

fn wildcard_match(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    let mut star: Option<(usize, usize, bool)> = None;
    while t < text.len() {
        if p < pattern.len() && (pattern[p] == b'?' || pattern[p] == text[t]) {
            p += 1;
            t += 1;
        } else if p < pattern.len() && pattern[p] == b'*' {
            let double = pattern.get(p + 1) == Some(&b'*');
            p += if double { 2 } else { 1 };
            star = Some((p, t, double));
        } else if let Some((after, matched, crosses_slash)) = star {
            if matched >= text.len() || (!crosses_slash && text[matched] == b'/') {
                return false;
            }
            let next = matched + 1;
            star = Some((after, next, crosses_slash));
            p = after;
            t = next;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == b'*' {
        p += 1;
    }
    p == pattern.len()
}

fn try_open_inspection_ref(directory: &str, relative: &str) -> Result<Option<File>, RepositoryError> {
    #[cfg(windows)]
    let file = File::try_open_regular(&join_path(directory, relative))?;
    #[cfg(target_os = "linux")]
    let file = DirectoryCapability::open_root(directory)?.try_open_regular(relative)?;
    Ok(file)
}

fn validate_local_inspection_ref(reference: &str) -> Result<(), RepositoryError> {
    if reference == "HEAD" {
        return Ok(());
    }
    if reference.len() > 4096
        || !(reference.starts_with("refs/heads/") || reference.starts_with("refs/tags/"))
    {
        return Err(RepositoryError::InvalidReference);
    }
    validate_reference(reference)
}

fn initial_repository_config(object_format: ObjectFormat) -> &'static str {
    match object_format {
        ObjectFormat::Sha1 => "[core]\n\trepositoryformatversion = 0\n\tbare = false\n",
        ObjectFormat::Sha256 => {
            "[extensions]\n\tobjectformat = sha256\n[core]\n\trepositoryformatversion = 1\n\tbare = false\n"
        }
    }
}

fn same_query_ref(left: &str, right: &str) -> bool {
    left == right || (cfg!(windows) && left.eq_ignore_ascii_case(right))
}

fn validate_reference(reference: &str) -> Result<(), RepositoryError> {
    if !reference.starts_with("refs/")
        || reference.ends_with('/')
        || reference.contains("..")
        || reference.contains("@{")
        || reference.contains(['\\', ' ', '~', '^', ':', '?', '*', '['])
        || reference.split('/').any(|part| {
            part.is_empty()
                || part.starts_with('.')
                || part.ends_with('.')
                || part.ends_with(".lock")
        })
        || reference.chars().any(char::is_control)
    {
        Err(RepositoryError::InvalidReference)
    } else {
        Ok(())
    }
}

fn validate_worktree_path(path: &str) -> Result<(), RepositoryError> {
    if path.is_empty()
        || mrml_runtime::path_is_absolute(path)
        || path.contains('\\')
        || path
            .split('/')
            .any(|part| part.is_empty() || matches!(part, "." | ".."))
        || path.chars().any(char::is_control)
    {
        Err(RepositoryError::InvalidWorktreePath)
    } else {
        Ok(())
    }
}

struct TreeItem {
    name: Text,
    mode: u32,
    id: ObjectId,
    directory: bool,
}

fn tree_name_cmp(left: &str, left_dir: bool, right: &str, right_dir: bool) -> core::cmp::Ordering {
    left.bytes().chain(left_dir.then_some(b'/'))
        .cmp(right.bytes().chain(right_dir.then_some(b'/')))
}

fn validate_local_tree_order(entries: &mut [TreeEntry]) -> Result<(), RepositoryError> {
    if entries.windows(2).any(|pair| {
        let [left, right] = [&pair[0], &pair[1]];
        !tree_name_cmp(&left.name, left.mode == 0o40000, &right.name, right.mode == 0o40000)
            .is_lt()
    }) {
        return Err(RepositoryError::InvalidReference);
    }
    // A file and a directory with the same name need not be adjacent in Git order.
    entries.sort_unstable_by(|left, right| left.name.as_bytes().cmp(right.name.as_bytes()));
    if entries.windows(2).any(|pair| pair[0].name == pair[1].name) {
        return Err(RepositoryError::InvalidReference);
    }
    Ok(())
}

fn validate_identity(name: &str, email: &str) -> Result<(), RepositoryError> {
    if name.trim().is_empty()
        || email.trim().is_empty()
        || name.contains(['\n', '\r', '<', '>'])
        || email.contains(['\n', '\r', '<', '>'])
    {
        Err(RepositoryError::InvalidIdentity)
    } else {
        Ok(())
    }
}

fn same_entry(left: Option<&IndexEntry>, right: Option<&IndexEntry>) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(left), Some(right)) => left.id == right.id && left.mode == right.mode,
        _ => false,
    }
}

fn validate_config_name(value: &str) -> Result<(), RepositoryError> {
    if value.is_empty()
        || value.starts_with('-')
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        Err(RepositoryError::InvalidReference)
    } else {
        Ok(())
    }
}

fn split_commit_signature(
    contents: &[u8],
    object_format: ObjectFormat,
    signature_format: GitSignatureFormat,
) -> Result<(Vector<u8>, Text), RepositoryError> {
    let text = core::str::from_utf8(contents).map_err(|_| RepositoryError::Signing)?;
    let (headers, message) = text.split_once("\n\n").ok_or(RepositoryError::Signing)?;
    let expected = match object_format {
        ObjectFormat::Sha1 => "gpgsig ",
        ObjectFormat::Sha256 => "gpgsig-sha256 ",
    };
    let mut unsigned = Text::new();
    let mut armor = Text::new();
    let mut signing = false;
    let mut found = false;
    for line in headers.split('\n') {
        if let Some(first) = line.strip_prefix(expected) {
            if found {
                return Err(RepositoryError::Signing);
            }
            found = true;
            signing = true;
            armor.push_str(first);
            armor.push('\n');
        } else if signing && line.starts_with(' ') {
            armor.push_str(&line[1..]);
            armor.push('\n');
        } else if line.starts_with("gpgsig ") || line.starts_with("gpgsig-sha256 ") {
            return Err(RepositoryError::Signing);
        } else {
            signing = false;
            unsigned.push_str(line);
            unsigned.push('\n');
        }
    }
    if !found {
        return Err(RepositoryError::Signing);
    }
    validate_signature_armor(&armor, signature_format)?;
    unsigned.push('\n');
    unsigned.push_str(message);
    let mut bytes = Vector::new();
    bytes.extend(unsigned.bytes());
    Ok((bytes, armor))
}

fn append_multiline_header(contents: &mut Text, name: &str, value: &str) {
    for (index, line) in value.lines().enumerate() {
        if index == 0 {
            contents.push_str(name);
            contents.push(' ');
        } else {
            contents.push(' ');
        }
        contents.push_str(line);
        contents.push('\n');
    }
}

fn split_ml_dsa_commit_signature(contents: &[u8]) -> Result<(Vector<u8>, Text), RepositoryError> {
    let text = core::str::from_utf8(contents).map_err(|_| RepositoryError::Signing)?;
    let (headers, message) = text.split_once("\n\n").ok_or(RepositoryError::Signing)?;
    let mut unsigned = Text::new();
    let mut armor = Text::new();
    let mut signing = false;
    let mut found = false;
    for line in headers.split('\n') {
        if let Some(first) = line.strip_prefix("mrml-mldsa65 ") {
            if found {
                return Err(RepositoryError::Signing);
            }
            found = true;
            signing = true;
            armor.push_str(first);
            armor.push('\n');
        } else if signing && line.starts_with(' ') {
            armor.push_str(&line[1..]);
            armor.push('\n');
        } else {
            signing = false;
            unsigned.push_str(line);
            unsigned.push('\n');
        }
    }
    if !found {
        return Err(RepositoryError::Signing);
    }
    validate_ml_dsa_armor(&armor)?;
    unsigned.push('\n');
    unsigned.push_str(message);
    let mut bytes = Vector::new();
    bytes.extend(unsigned.bytes());
    Ok((bytes, armor))
}

fn validate_ml_dsa_armor(armor: &str) -> Result<(), RepositoryError> {
    const BEGIN: &str = "-----BEGIN MRML ML-DSA-65 SIGNATURE-----";
    const END: &str = "-----END MRML ML-DSA-65 SIGNATURE-----";
    const MAX_BYTES: usize = 8 * 1024;
    let mut lines = armor.lines();
    if armor.len() > MAX_BYTES
        || armor.contains(['\0', '\r'])
        || lines.next() != Some(BEGIN)
        || lines.next_back() != Some(END)
        || lines.clone().count() != 69
        || lines.enumerate().any(|(index, line)| {
            line.len() != if index == 68 { 60 } else { 64 }
                || !line
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
        })
    {
        return Err(RepositoryError::Signing);
    }
    Ok(())
}

fn split_tag_signature(
    contents: &[u8],
    signature_format: GitSignatureFormat,
) -> Result<(&[u8], &str), RepositoryError> {
    let text = core::str::from_utf8(contents).map_err(|_| RepositoryError::Signing)?;
    let marker = signature_format.begin_marker();
    let offset = text.find(marker).ok_or(RepositoryError::Signing)?;
    if offset == 0 || text.as_bytes()[offset - 1] != b'\n' {
        return Err(RepositoryError::Signing);
    }
    let armor = &text[offset..];
    validate_signature_armor(armor, signature_format)?;
    Ok((&contents[..offset], armor))
}

fn validate_signature_armor(
    armor: &str,
    signature_format: GitSignatureFormat,
) -> Result<(), RepositoryError> {
    const MAX_SIGNATURE_BYTES: usize = 256 * 1024;
    const MAX_SIGNATURE_LINES: usize = 4096;
    let line_count = armor.lines().count();
    if armor.is_empty()
        || armor.len() > MAX_SIGNATURE_BYTES
        || armor.contains(['\0', '\r'])
        || !(3..=MAX_SIGNATURE_LINES).contains(&line_count)
    {
        return Err(RepositoryError::Signing);
    }
    let trimmed = armor.strip_suffix('\n').unwrap_or(armor);
    let mut lines = trimmed.lines();
    if lines.next() != Some(signature_format.begin_marker())
        || lines.next_back() != Some(signature_format.end_marker())
        || lines.any(|line| {
            line == signature_format.begin_marker() || line == signature_format.end_marker()
        })
    {
        return Err(RepositoryError::Signing);
    }
    Ok(())
}

fn remote_section(line: &str) -> Option<&str> {
    line.strip_prefix("[remote \"")?
        .strip_suffix("\"]")
        .filter(|name| validate_config_name(name).is_ok())
}

fn split_lines(text: &str) -> Vector<&str> {
    if text.is_empty() {
        Vector::new()
    } else {
        text.split_inclusive('\n').collect()
    }
}

fn line_mapping(child: &[&str], parent: &[&str]) -> Vector<Option<usize>> {
    const MAX_CELLS: usize = 4_000_000;
    let mut mapping = Vector::new();
    mapping.resize(child.len(), None);
    if child
        .len()
        .checked_mul(parent.len())
        .is_none_or(|cells| cells > MAX_CELLS)
    {
        return mapping;
    }
    let width = parent.len() + 1;
    let mut table = Vector::new();
    table.resize((child.len() + 1) * width, 0u32);
    for i in (0..child.len()).rev() {
        for j in (0..parent.len()).rev() {
            table[i * width + j] = if child[i] == parent[j] {
                table[(i + 1) * width + j + 1] + 1
            } else {
                table[(i + 1) * width + j].max(table[i * width + j + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    while i < child.len() && j < parent.len() {
        if child[i] == parent[j] {
            mapping[i] = Some(j);
            i += 1;
            j += 1;
        } else if table[(i + 1) * width + j] >= table[i * width + j + 1] {
            i += 1;
        } else {
            j += 1;
        }
    }
    mapping
}

fn encode_remote_refs(
    format: ObjectFormat,
    refs: &[(Text, ObjectId)],
) -> Result<Vector<u8>, RepositoryError> {
    let mut text = mrml_runtime::mrml_format!(
        "MRML-REMOTE-REFS 1 {}\ncount {}\n",
        format.name(),
        refs.len()
    );
    for (name, id) in refs {
        text.push_str(&mrml_runtime::mrml_format!("{id} {name}\n"));
        if text.len() > MAX_REMOTE_REFS_BYTES - 128 {
            return Err(RepositoryError::FileTooLarge);
        }
    }
    let digest = ObjectId::blob_with_format(format, text.as_bytes());
    text.push_str(&mrml_runtime::mrml_format!("checksum {digest}\n"));
    if text.len() > MAX_REMOTE_REFS_BYTES {
        return Err(RepositoryError::FileTooLarge);
    }
    let mut bytes = Vector::new();
    bytes
        .try_extend_from_slice(text.as_bytes())
        .map_err(|_| RepositoryError::FileTooLarge)?;
    Ok(bytes)
}

fn parse_remote_refs(
    format: ObjectFormat,
    bytes: &[u8],
) -> Result<Vector<(Text, ObjectId)>, RepositoryError> {
    let text = core::str::from_utf8(bytes).map_err(|_| RepositoryError::InvalidReference)?;
    let checksum_marker = text
        .rfind("checksum ")
        .ok_or(RepositoryError::InvalidReference)?;
    if checksum_marker == 0 || !text.ends_with('\n') {
        return Err(RepositoryError::InvalidReference);
    }
    let authenticated = &text[..checksum_marker];
    let checksum = text[checksum_marker + "checksum ".len()..]
        .strip_suffix('\n')
        .and_then(|value| ObjectId::parse_for(format, value))
        .ok_or(RepositoryError::InvalidReference)?;
    if checksum != ObjectId::blob_with_format(format, authenticated.as_bytes()) {
        return Err(RepositoryError::InvalidReference);
    }
    let expected_header = mrml_runtime::mrml_format!("MRML-REMOTE-REFS 1 {}", format.name());
    let mut lines = authenticated.lines();
    if lines.next() != Some(expected_header.as_str()) {
        return Err(RepositoryError::InvalidReference);
    }
    let count = lines
        .next()
        .and_then(|line| line.strip_prefix("count "))
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|count| *count <= MAX_WORKTREE_ENTRIES)
        .ok_or(RepositoryError::InvalidReference)?;
    let mut refs: Vector<(Text, ObjectId)> = Vector::new();
    for line in lines {
        let (hex, name) = line
            .split_once(' ')
            .ok_or(RepositoryError::InvalidReference)?;
        validate_reference(&mrml_runtime::mrml_format!("refs/heads/{name}"))?;
        let id = ObjectId::parse_for(format, hex).ok_or(RepositoryError::InvalidReference)?;
        if refs
            .last()
            .is_some_and(|(previous, _)| previous.as_bytes() >= name.as_bytes())
        {
            return Err(RepositoryError::InvalidReference);
        }
        refs.push((name.into(), id));
    }
    if refs.len() != count {
        return Err(RepositoryError::InvalidReference);
    }
    Ok(refs)
}

impl From<FileError> for RepositoryError {
    fn from(value: FileError) -> Self {
        Self::File(value)
    }
}
impl From<IndexError> for RepositoryError {
    fn from(value: IndexError) -> Self {
        Self::Index(value)
    }
}
impl From<ObjectError> for RepositoryError {
    fn from(value: ObjectError) -> Self {
        Self::Object(value)
    }
}
impl From<PackError> for RepositoryError {
    fn from(value: PackError) -> Self {
        Self::Pack(value)
    }
}

impl fmt::Display for RepositoryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File(error) => write!(formatter, "{error}"),
            #[cfg(any(test, feature = "gitd_intake_fixture"))]
            Self::ScratchAllocation(error) => write!(formatter, "scratch filesystem allocation: {error:?}"),
            Self::Index(error) => write!(formatter, "{error}"),
            Self::Object(error) => write!(formatter, "{error}"),
            Self::Pack(error) => write!(formatter, "{error}"),
            Self::CheckpointChanged => formatter.write_str("checkpoint inputs changed during capture"),
            Self::WorktreeDirty => formatter.write_str("working tree is not clean"),
            Self::NoChanges => formatter.write_str("no staged changes to commit"),
            Self::MergeRequired => {
                formatter.write_str("non-fast-forward merge requires native three-way merge")
            }
            Self::MultipleMergeBases => formatter.write_str("multiple best common ancestors"),
            Self::BatchObjectLimit => formatter.write_str("object payload exceeds the 1 MiB batch limit"),
            Self::BatchOutputLimit => formatter.write_str("framed output exceeds the 4 MiB batch limit"),
            Self::GraphByteBudgetExceeded => formatter.write_str("commit graph exceeds the decoded byte budget"),
            Self::Signing => formatter.write_str("Git signature is missing or invalid"),
            Self::UnsupportedObjectFormat => {
                formatter.write_str("unsupported or inconsistent Git repository object format")
            }
            Self::NotRepository => formatter.write_str("not an MRML Git repository"),
            Self::AlreadyExists => formatter.write_str("repository metadata already exists"),
            Self::UnsupportedLayout => {
                formatter.write_str("repository layout is unsupported for this operation")
            }
            Self::InvalidStatusUntrackedMode => formatter.write_str("invalid status.showUntrackedFiles value"),
            Self::InvalidHead => formatter.write_str("invalid HEAD"),
            Self::InvalidReference => formatter.write_str("unsafe or invalid reference"),
            Self::TooManyFiles => formatter.write_str("working tree contains too many files"),
            Self::TooDeep => formatter.write_str("working tree is too deeply nested"),
            Self::UnsupportedFileType => {
                formatter.write_str("symbolic links and special files are not supported yet")
            }
            Self::FileTooLarge => {
                formatter.write_str("working-tree file exceeds the native status limit")
            }
            Self::InvalidWorktreePath => formatter.write_str("unsafe or invalid working-tree path"),
            Self::ConflictedIndex => {
                formatter.write_str("cannot write a tree from an unmerged index")
            }
            Self::DetachedHead => formatter.write_str("native commit requires a branch HEAD"),
            Self::InvalidIdentity => formatter.write_str("invalid commit identity or message"),
            Self::ReferenceExists => formatter.write_str("reference already exists"),
            Self::ReferenceMissing => {
                formatter.write_str("reference or starting commit does not exist")
            }
            Self::CurrentBranch => formatter.write_str("cannot delete the current branch"),
        }
    }
}
impl core::error::Error for RepositoryError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{sign_ml_dsa_65_git_payload, verify_ml_dsa_65_git_payload};
    use mrml_crypto::{ML_DSA_65_PUBLIC_KEY_BYTES, ML_DSA_65_SECRET_KEY_BYTES, ml_dsa_65_keygen};
    use mrml_runtime::{process_id, remove_dir_all, temporary_directory};

    fn decode_hex(text: &str) -> Vector<u8> {
        (0..text.len() / 2)
            .map(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }
    fn signing_key() -> RsaPrivateKey {
        RsaPrivateKey::from_parts(
            RsaPublicKey {
                modulus: decode_hex(
                    "9eff1e540991fee9de7c7ed50d5da16508d610090a52c9aa4c41bc868e93e7cc03a6cc766fb2dab78ba91e4315f6524e355fda2c8a71b372f012d43460c2c425c2ae763d96a20584bc030e3595cc9f2352f51288f8db5d398d55efc566381707b4df848444641093fc5c48ca894db8397b252d00d5d606fe377b09f3609850fb",
                ),
                exponent: Vector::from([1, 0, 1]),
            },
            decode_hex(
                "2187d1e08d2821e736497102035094a1d70c35d3823ed552b9c43f3aed4499e4b77c6cb0297c418de5c123a5a8330b467d111ad4bbd9a0ab839fa4eaeae108364d4ad3f439916be8a244f8071922b1918cce92b27fe5f6ed24a328b15030b3fb3e300166c651f5f457daef746c4051a7a0f035379dcacf3a164fb4aedd284a11",
            ),
        )
        .unwrap()
    }

    fn root(name: &str) -> Text {
        join_path(
            &temporary_directory(),
            &mrml_runtime::mrml_format!("mrml-git-{name}-{}", process_id()),
        )
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn batch_reader_keeps_one_loose_inventory_and_budget_for_nested_tree() {
        fn store_tree(repo: &Repository, entry: &[u8], id: ObjectId) -> (ObjectId, usize) {
            let mut bytes: Vector<_> = entry.iter().copied().collect();
            bytes.try_extend_from_slice(id.as_bytes()).unwrap();
            let expanded = mrml_runtime::mrml_format!("tree {}\0", bytes.len()).len() + bytes.len();
            (repo.write_object(ObjectKind::Tree, &bytes).unwrap(), expanded)
        }

        // Same object bytes and expected IDs as the tiny stock Git fixtures.
        for (name, format, expected_root, expected_leaf) in [
            ("sha1", ObjectFormat::Sha1, "fdaade1ef5ab1a15ecc9547750604f4963ef96a9",
                "80bc1ee9b3c3a7531c8da94911c69e9bc8ff669b"),
            ("sha256", ObjectFormat::Sha256, "2570f89ee2c4ea28408d7845d33515270c494431cee147e6fb62d22fbdd2defe",
                "559c61263efd505f3cac7b52c365463e9f3e9257b076d3ef5eb5d0c1adb2a970"),
        ] {
            let path = root(name);
            let repo = Repository::init_with_format(&path, format).unwrap();
            let payload = b"Ordinary nested payload\n";
            let leaf = repo.write_object(ObjectKind::Blob, payload).unwrap();
            let (child, child_expanded) = store_tree(&repo, "100644 a caf\u{e9}.txt\0".as_bytes(), leaf);
            let (tree, root_expanded) = store_tree(&repo, b"40000 nested dir\0", child);
            assert_eq!(ObjectId::parse_for(format, expected_root), Some(tree));
            assert_eq!(ObjectId::parse_for(format, expected_leaf), Some(leaf));

            let tree_budget = root_expanded + child_expanded;
            for short in [false, true] {
                let mut reader = BatchObjectReader::new(&repo).unwrap();
                assert!(reader.names.1.is_empty(), "this test exercises loose data only");
                if short {
                    reader.remaining = tree_budget;
                }
                let mut loaded = Vector::new();
                let mut attempted = Vector::new();
                let result = Repository::read_selected_blob(
                    format, tree, "nested dir/a caf\u{e9}.txt", |id| {
                        attempted.push(id);
                        let object = reader.read_loose(id)?.ok_or(RepositoryError::ReferenceMissing)?;
                        loaded.push(id);
                        Ok(object)
                    },
                );
                assert_eq!(&attempted[..], &[tree, child, leaf]);
                if short {
                    assert_eq!(&loaded[..], &[tree, child]);
                    assert_eq!(reader.remaining, 0);
                    assert_eq!(result.unwrap_err(), RepositoryError::Object(ObjectError::InvalidBlock));
                } else {
                    assert_eq!(&loaded[..], &[tree, child, leaf]);
                    assert_eq!(&result.unwrap()[..], payload);
                }
                reader.finish(|_| unreachable!("fixture has no packs")).unwrap();
            }
        }
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn batch_reader_retains_bounded_verified_bodies_for_offline_tree_walk() {
        // Stock pack-objects output and show-index rows for the nested
        // fixtures from the loose-reader test. The leaf precedes both trees.
        for (name, format, checksum, encoded, rows) in [
            (
                "packed-retention-sha1",
                ObjectFormat::Sha1,
                "55a6c0b2f20d16eec962708a53689a79070abe47",
                concat!(
                    "5041434b0000000200000003b801789cf32f4ac9cc4b2caa54c84b2d2e494d512848acccc94f4ce1020074330900",
                    "a702789c333430303331514854484e4c3bbc52afa4a284a1618fdccbcd879707cbf4aef4143c366ff689ff69b301",
                    "1d4b111ba502789c3331000285bcd4e292d4148594cc2206dfbd1fad16b904e777c6892f72676a16dc5e7f2c1200",
                    "eb0b0da655a6c0b2f20d16eec962708a53689a79070abe47",
                ),
                [
                    ("80bc1ee9b3c3a7531c8da94911c69e9bc8ff669b", 0x1f7a9fb2, 12),
                    ("4dbdf13aa244536f895e17a247028311b77fc659", 0xff56f1e1, 46),
                    ("fdaade1ef5ab1a15ecc9547750604f4963ef96a9", 0x2cb2aa28, 96),
                ],
            ),
            (
                "packed-retention-sha256",
                ObjectFormat::Sha256,
                "849d67135ed9ebdf21324c9c46c718cc0377a92e74d2ec3917558db0e7914d7a",
                concat!(
                    "5041434b0000000200000003b801789cf32f4ac9cc4b2caa54c84b2d2e494d512848acccc94f4ce1020074330900",
                    "a303789c013300ccff313030363434206120636166c3a92e74787400559c61263efd505f3cac7b52c365463e9f3e",
                    "9257b076d3ef5eb5d0c1adb2a970e7c41682a103789c3331000285bcd4e292d4148594cc22861d0eae9202624e3a",
                    "9f561ebbee9cee1f65b44e2f30a2c2f196b4cfe50ef60297db009705120e849d67135ed9ebdf21324c9c46c718cc",
                    "0377a92e74d2ec3917558db0e7914d7a",
                ),
                [
                    ("559c61263efd505f3cac7b52c365463e9f3e9257b076d3ef5eb5d0c1adb2a970", 0x1f7a9fb2, 12),
                    ("b84045191016422cf2a9c6d743674f5a32ae2e51587841da1b4cd388077044db", 0x855f62a1, 46),
                    ("2570f89ee2c4ea28408d7845d33515270c494431cee147e6fb62d22fbdd2defe", 0xa269748b, 110),
                ],
            ),
        ] {
            let path = root(name);
            create_dir_all(&path).unwrap();
            let loose = Repository::init_with_format(&join_path(&path, "loose"), format).unwrap();
            let packed = Repository::init_with_format(&join_path(&path, "packed"), format).unwrap();
            let checksum = ObjectId::parse_for(format, checksum).unwrap();
            let entries = rows.map(|(id, crc32, offset)| mrml_git_core::PackIndexEntry {
                id: ObjectId::parse_for(format, id).unwrap(), crc32, offset,
            });
            let [leaf, child, tree] = entries.each_ref().map(|entry| entry.id);
            let payload = b"Ordinary nested payload\n";
            assert_eq!(loose.write_object(ObjectKind::Blob, payload).unwrap(), leaf);
            let mut loose_reader = BatchObjectReader::new(&loose).unwrap();
            let loose_leaf = loose_reader.read_loose(leaf).unwrap().unwrap();
            loose_reader.finish(|_| unreachable!("loose fixture has no pack")).unwrap();

            let stem = join_path(&packed.git_dir, &mrml_runtime::mrml_format!("objects/pack/pack-{checksum}"));
            write_file(&mrml_runtime::mrml_format!("{stem}.pack"), &decode_hex(encoded)).unwrap();
            let index = crate::build_pack_index_v2(format, &entries, checksum).unwrap();
            write_file(&mrml_runtime::mrml_format!("{stem}.idx"), &index).unwrap();

            // Apply both limits before copying any verified bodies. A failed
            // retention attempt has no fallback reader and exposes no bodies.
            const MAX_RETAINED_BYTES: usize = 128;
            // Stock verify-pack lists 24 + 39 + 37 and 24 + 51 + 49
            // decoded bytes, respectively, across the three objects.
            let exact_bytes = match format {
                ObjectFormat::Sha1 => 100,
                ObjectFormat::Sha256 => 124,
            };
            for (object_limit, byte_limit, expected_error) in [
                (2, MAX_RETAINED_BYTES, Some(RepositoryError::TooManyFiles)),
                (3, exact_bytes - 1, Some(RepositoryError::FileTooLarge)),
                (3, exact_bytes, None),
            ] {
                let reader = BatchObjectReader::new(&packed).unwrap();
                assert!(reader.names.0.is_empty());
                assert_eq!(&reader.names.1[..], &[checksum]);
                let mut retained = Vector::new();
                let mut visits = 0;
                let finished = reader.finish(|objects| {
                    visits += 1;
                    if objects.len() > object_limit {
                        return Err(RepositoryError::TooManyFiles);
                    }
                    let bytes = objects.iter().try_fold(0usize, |sum, object| {
                        sum.checked_add(object.contents.len()).ok_or(RepositoryError::FileTooLarge)
                    })?;
                    assert_eq!(bytes, exact_bytes, "decoded size matches stock");
                    if bytes > byte_limit {
                        return Err(RepositoryError::FileTooLarge);
                    }
                    retained.try_extend_from_slice(objects).map_err(|_| RepositoryError::FileTooLarge)
                });
                assert_eq!(visits, 1, "one verified pack/index pair per attempt");
                if let Some(error) = expected_error {
                    assert_eq!(finished, Err(error));
                    assert!(retained.is_empty());
                    continue;
                }
                finished.unwrap(); // Includes the final name inventory check.

                let mut loaded = Vector::new();
                let selected = Repository::read_selected_blob(
                    format, tree, "nested dir/a caf\u{e9}.txt", |id| {
                        let object = retained.iter().find(|object| object.id == id)
                            .ok_or(RepositoryError::ReferenceMissing)?;
                        let expected_kind = if id == leaf { ObjectKind::Blob } else { ObjectKind::Tree };
                        assert_eq!(object.kind, expected_kind);
                        assert_eq!(mrml_git_core::hash_object(format, object.kind, &object.contents), id);
                        loaded.push(id);
                        Ok(Object { kind: object.kind, contents: object.contents.clone() })
                    },
                ).unwrap();
                assert_eq!(&loaded[..], &[tree, child, leaf]);
                assert_eq!(loose_leaf.kind, ObjectKind::Blob);
                assert_eq!(selected, loose_leaf.contents);
                assert_eq!(&selected[..], payload);
            }
        }
    }

    #[test]
    fn compares_staged_metadata_at_one_exact_path() {
        let path = "docs/guide.md";
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let tree = TreeEntry {
                mode: 0o100644,
                name: "guide.md".into(),
                id: ObjectId::blob_with_format(format, b"original"),
            };
            // Represent the already-selected tree entry at its full repository path.
            let base = IndexEntry {
                path: path.into(),
                id: tree.id,
                mode: tree.mode,
                size: 8,
                stage: 0,
            };
            let mut index = Index::empty_with_format(format);
            let mut staged = base.clone();
            index.upsert(staged.clone());
            assert!(same_entry(Some(&base), index.entry(path)));

            staged.id = ObjectId::blob_with_format(format, b"changed");
            index.upsert(staged.clone());
            assert!(!same_entry(Some(&base), index.entry(path)));

            staged.id = tree.id;
            staged.mode = 0o100755;
            index.upsert(staged);
            assert!(!same_entry(Some(&base), index.entry(path)));

            assert!(index.remove(path));
            let mut neighbor = base.clone();
            neighbor.path = "docs/guide.md.bak".into();
            index.upsert(neighbor);
            assert!(index.entry(path).is_none());
            assert!(!same_entry(Some(&base), index.entry(path)));
            assert!(!same_entry(index.entry(path), Some(&base)));
            assert!(same_entry(index.entry(path), None));
        }
    }


    #[test]
    fn selected_blob_loader_keeps_allowance_across_tree_hops() {
        fn tree_with_entry(prefix: &[u8], id: ObjectId) -> Object {
            let mut contents: Vector<u8> = prefix.iter().copied().collect();
            contents.try_extend_from_slice(id.as_bytes()).unwrap();
            Object { kind: ObjectKind::Tree, contents }
        }

        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let blob = Object { kind: ObjectKind::Blob, contents: Vector::from(*b"data\n") };
            let blob_id = mrml_git_core::hash_object(format, blob.kind, &blob.contents);
            let nested = tree_with_entry(b"100644 leaf.txt\0", blob_id);
            let nested_id = mrml_git_core::hash_object(format, nested.kind, &nested.contents);
            let root = tree_with_entry(b"40000 nested\0", nested_id);
            let root_id = mrml_git_core::hash_object(format, root.kind, &root.contents);
            let tree_bytes = root.contents.len() + nested.contents.len();
            let objects = [(root_id, root), (nested_id, nested), (blob_id, blob)];

            let walk = |mut remaining| {
                let mut requested = Vector::new();
                let result = Repository::read_selected_blob(format, root_id, "nested/leaf.txt", |id| {
                    requested.push(id);
                    let (_, object) = objects.iter().find(|(known, _)| *known == id).unwrap();
                    remaining = usize::checked_sub(remaining, object.contents.len())
                        .ok_or(RepositoryError::GraphByteBudgetExceeded)?;
                    Ok(object.clone())
                });
                assert_eq!(&requested[..], &[root_id, nested_id, blob_id]);
                assert_eq!(remaining, 0);
                result
            };
            assert_eq!(&walk(tree_bytes + b"data\n".len()).unwrap()[..], b"data\n");
            assert!(matches!(walk(tree_bytes), Err(RepositoryError::GraphByteBudgetExceeded)));

            let mut requested = Vector::new();
            let leaf = Repository::selected_regular_tree_entry(
                format,
                root_id,
                "nested/leaf.txt",
                |id| {
                    requested.push(id);
                    let (_, object) = objects.iter().find(|(known, _)| *known == id).unwrap();
                    Ok(object.clone())
                },
            ).unwrap();
            assert_eq!(leaf, (blob_id, 0o100644));
            assert_eq!(&requested[..], &[root_id, nested_id]);
        }
    }

    #[test]
    fn checkpoint_refuses_changes_between_capture_passes() {
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            for change in ["work", "index", "symbolic-head", "branch-tip"] {
                let path = root(change);
                let repo = Repository::init_with_format(&path, format).unwrap();
                let file = join_path(&path, "tracked");
                let names = Vector::from([Text::from("tracked")]);
                write_file(&file, b"base").unwrap();
                repo.stage(&names).unwrap();
                let first = repo.commit("first", "fixture", "f@example.invalid", 1).unwrap();
                write_file(&file, b"staged").unwrap();
                repo.stage(&names).unwrap();
                let second = repo.commit("second", "fixture", "f@example.invalid", 2).unwrap();
                let admin = repo.worktree_admin();
                let result = repo.capture_checkpoint("save", "fixture", "f@example.invalid", 3, || {
                    match change {
                        "work" => write_file(&file, b"new bytes").unwrap(),
                        "index" => {
                            write_file(&file, b"new stage").unwrap();
                            repo.stage(&names).unwrap();
                            write_file(&file, b"staged").unwrap();
                        }
                        "symbolic-head" => write_file(&join_path(admin, "HEAD"), second.to_hex().as_bytes()).unwrap(),
                        _ => write_file(&join_path(admin, "refs/heads/main"), first.to_hex().as_bytes()).unwrap(),
                    }
                });
                assert!(matches!(result, Err(RepositoryError::CheckpointChanged)), "{change}: {result:?}");
                assert!(!path_exists(&join_path(admin, "refs/stash")));
                remove_dir_all(&path).unwrap();
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn linked_status_reads_private_head_and_requires_a_reciprocal_registration() {
        let path = root("linked-status");
        let primary = join_path(&path, "primary");
        let linked = join_path(&path, "linked checkout");
        let repo = Repository::init(&primary).unwrap();
        let admin = join_path(&repo.git_dir, "worktrees/secondary");
        let marker = join_path(&linked, ".git");
        create_dir_all(&admin).unwrap();
        create_dir_all(&linked).unwrap();
        write_file(&marker, mrml_runtime::mrml_format!("gitdir: {admin}\n").as_bytes()).unwrap();
        write_file(&join_path(&admin, "commondir"), b"../..\n").unwrap();
        write_file(&join_path(&admin, "HEAD"), b"ref: refs/heads/secondary\n").unwrap();
        let backlink = join_path(&admin, "gitdir");
        write_file(&backlink, marker.as_bytes()).unwrap();
        assert_eq!(Repository::status_snapshot(&linked).unwrap().branch.as_deref(), Some("secondary"));
        assert_eq!(Repository::branch_name_at(&linked).unwrap().as_deref(), Some("secondary"));
        write_file(&join_path(&admin, "HEAD"), b"ref: refs/tags/secondary\n").unwrap();
        assert!(Repository::branch_name_at(&linked).is_err());
        write_file(&join_path(&admin, "HEAD"), b"ref: refs/heads/secondary\n").unwrap();
        assert!(Repository::discover(&linked).is_err());
        write_file(&backlink, join_path(&primary, ".git").as_bytes()).unwrap();
        assert!(Repository::status_snapshot(&linked).is_err());
        assert!(Repository::branch_name_at(&linked).is_err());
        remove_dir_all(&path).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linked_discovery_uses_effective_owner_and_checks_the_backlink() {
        let path = root("linked-effective-owner");
        let primary = join_path(&path, "primary");
        let linked = join_path(&path, "linked");
        let repo = Repository::init(&primary).unwrap();
        let names = Vector::from([Text::from("tracked")]);
        write_file(&join_path(&primary, "tracked"), b"fixture").unwrap();
        repo.stage(&names).unwrap();
        let id = repo.commit("fixture", "fixture", "f@example.invalid", 1).unwrap();
        let primary = canonical_path(&primary).unwrap();
        let linked = {
            create_dir_all(&linked).unwrap();
            canonical_path(&linked).unwrap()
        };
        let common = join_path(&primary, ".git");
        let admin = join_path(&common, "worktrees/linked");
        create_dir_all(&admin).unwrap();
        let marker = join_path(&linked, ".git");
        write_file(&marker, mrml_runtime::mrml_format!("gitdir: {admin}\n").as_bytes()).unwrap();
        write_file(&join_path(&admin, "commondir"), b"../..\n").unwrap();
        let backlink = join_path(&admin, "gitdir");
        write_file(&backlink, marker.as_bytes()).unwrap();
        write_file(&join_path(&admin, "HEAD"), id.to_hex().as_bytes()).unwrap();
        let index = read_file_bounded(&join_path(&common, "index"), 4096).unwrap();
        write_file(&join_path(&admin, "index"), &index).unwrap();
        assert_eq!(Repository::verified_revision_at(&linked, "HEAD"), Ok(id));

        write_file(&backlink, join_path(&primary, ".git").as_bytes()).unwrap();
        assert_eq!(
            Repository::verified_revision_at(&linked, "HEAD"),
            Err(RepositoryError::UnsupportedLayout),
        );
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn initializes_and_discovers_without_a_git_process() {
        let path = root("init");
        let repository = Repository::init(&path).unwrap();
        assert_eq!(
            repository.current_branch().unwrap().as_deref(),
            Some("main")
        );
        assert_eq!(repository.head().unwrap(), None);
        let nested = join_path(&path, "src/deep");
        create_dir_all(&nested).unwrap();
        assert_eq!(Repository::discover(&nested).unwrap(), repository);
        remove_dir_all(&path).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn retained_repository_objects_survive_ambient_replacement() {
        let path = root("retained-objects");
        let displaced = mrml_runtime::mrml_format!("{path}-displaced");
        let _ = remove_dir_all(&path);
        let _ = remove_dir_all(&displaced);
        create_dir_all(&path).unwrap();
        let capability = DirectoryCapability::open_root(&path).unwrap();
        let repository = Repository::initialize_sha256_capability(capability).unwrap();
        mrml_runtime::rename_file(&path, &displaced).unwrap();
        create_dir_all(&path).unwrap();

        let id = repository
            .write_object(ObjectKind::Blob, b"retained\n")
            .unwrap();
        assert_eq!(
            repository.read_object(id).unwrap().contents,
            &b"retained\n"[..]
        );
        let hex = id.to_hex();
        assert!(path_is_file(&join_path(
            &displaced,
            &mrml_runtime::mrml_format!(".git/objects/{}/{}", &hex[..2], &hex[2..])
        )));
        assert!(!path_exists(&join_path(&path, ".git")));

        let loose = join_path(
            &displaced,
            &mrml_runtime::mrml_format!(".git/objects/{}/{}", &hex[..2], &hex[2..]),
        );
        remove_file(&loose).unwrap();
        create_dir_all(&loose).unwrap();
        assert_eq!(
            repository.read_object(id),
            Err(RepositoryError::UnsupportedFileType)
        );

        drop(repository);
        remove_dir_all(&path).unwrap();
        remove_dir_all(&displaced).unwrap();
    }

    #[test]
    fn initializes_and_operates_sha256_repository_natively() {
        let path = root("init-sha256");
        let repository = Repository::init_with_format(&path, ObjectFormat::Sha256).unwrap();
        assert_eq!(repository.object_format(), ObjectFormat::Sha256);
        assert_eq!(
            Repository::discover(&path).unwrap().object_format(),
            ObjectFormat::Sha256
        );
        write_file(&join_path(&path, "tracked"), b"sha256").unwrap();
        repository
            .stage(&Vector::from([Text::from("tracked")]))
            .unwrap();
        assert_eq!(repository.index().unwrap().format, ObjectFormat::Sha256);
        let commit = repository
            .commit("sha256", "MRML", "mrml@example.invalid", 1)
            .unwrap();
        assert_eq!(commit.format(), ObjectFormat::Sha256);
        assert_eq!(commit.to_hex().len(), 64);
        assert_eq!(repository.head().unwrap(), Some(commit));
        assert_eq!(repository.read_commit(commit).unwrap().message, "sha256\n");
        let packed = parse_pack_with_format(
            &repository.pack_reachable(commit).unwrap(),
            ObjectFormat::Sha256,
        )
        .unwrap();
        assert!(packed.iter().any(|object| object.id == commit));
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn validates_advertised_commit_tips_before_reference_updates() {
        let path = root("validate-advertised-tips");
        let repository = Repository::init_with_format(&path, ObjectFormat::Sha256).unwrap();
        write_file(&join_path(&path, "tracked"), b"tip").unwrap();
        repository
            .stage(&Vector::from([Text::from("tracked")]))
            .unwrap();
        let commit = repository
            .commit("tip", "MRML", "mrml@example.invalid", 1)
            .unwrap();
        assert_eq!(repository.validate_commit_tips(&[commit]), Ok(()));

        let blob = repository
            .write_object(ObjectKind::Blob, b"not a commit")
            .unwrap();
        assert_eq!(
            repository.validate_commit_tips(&[blob]),
            Err(RepositoryError::InvalidReference)
        );
        let missing = ObjectId::parse_for(
            ObjectFormat::Sha256,
            "1111111111111111111111111111111111111111111111111111111111111111",
        )
        .unwrap();
        assert_eq!(
            repository.validate_commit_tips(&[missing]),
            Err(RepositoryError::ReferenceMissing)
        );
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn fetch_candidate_is_fully_traversed_before_objects_become_visible() {
        let source_path = root("validated-import-source");
        let source = Repository::init_with_format(&source_path, ObjectFormat::Sha256).unwrap();
        write_file(&join_path(&source_path, "tracked"), b"candidate").unwrap();
        source
            .stage(&Vector::from([Text::from("tracked")]))
            .unwrap();
        let commit = source
            .commit("candidate", "MRML", "mrml@example.invalid", 1)
            .unwrap();
        let pack = source.pack_reachable(commit).unwrap();

        let destination_path = root("validated-import-destination");
        let destination =
            Repository::init_with_format(&destination_path, ObjectFormat::Sha256).unwrap();
        destination
            .import_pack_validated_commit_tips(&pack, &[commit])
            .unwrap();
        assert_eq!(
            destination.read_commit(commit).unwrap().message,
            "candidate\n"
        );

        let blob = source
            .write_object(ObjectKind::Blob, b"not a commit")
            .unwrap();
        let blob_pack = source.pack_reachable(blob).unwrap();
        let rejected_path = root("rejected-import-destination");
        let rejected = Repository::init_with_format(&rejected_path, ObjectFormat::Sha256).unwrap();
        assert_eq!(
            rejected.import_pack_validated_commit_tips(&blob_pack, &[blob]),
            Err(RepositoryError::InvalidReference)
        );
        assert_eq!(
            rejected.read_object(blob),
            Err(RepositoryError::ReferenceMissing)
        );

        remove_dir_all(&source_path).unwrap();
        remove_dir_all(&destination_path).unwrap();
        remove_dir_all(&rejected_path).unwrap();
    }

    #[test]
    fn streamed_fetch_pack_is_file_validated_before_object_installation() {
        let source_path = root("streamed-import-source");
        let source = Repository::init_with_format(&source_path, ObjectFormat::Sha256).unwrap();
        write_file(&join_path(&source_path, "tracked"), b"streamed candidate").unwrap();
        source
            .stage(&Vector::from([Text::from("tracked")]))
            .unwrap();
        let commit = source
            .commit("streamed", "MRML", "mrml@example.invalid", 1)
            .unwrap();
        let pack = source.pack_reachable(commit).unwrap();

        let destination_path = root("streamed-import-destination");
        let destination =
            Repository::init_with_format(&destination_path, ObjectFormat::Sha256).unwrap();
        let candidate = join_path(&destination.git_dir, "fetch-candidate.pack");
        let scratch = join_path(&destination.git_dir, "fetch-candidate-objects");
        write_file(&candidate, &pack).unwrap();
        let installed = destination
            .import_pack_file_validated_commit_tips(
                &candidate,
                &scratch,
                &[commit],
                FetchPackLimits::production(pack.len() as u64).unwrap(),
            )
            .unwrap();
        assert!(installed.contains(&commit));
        assert!(!path_exists(&scratch));
        assert_eq!(
            destination.read_commit(commit).unwrap().message,
            "streamed\n"
        );

        let rejected_path = root("streamed-import-rejected");
        let rejected = Repository::init_with_format(&rejected_path, ObjectFormat::Sha256).unwrap();
        let blob = source
            .write_object(ObjectKind::Blob, b"not a commit")
            .unwrap();
        let blob_pack = source.pack_reachable(blob).unwrap();
        let rejected_pack = join_path(&rejected.git_dir, "fetch-candidate.pack");
        let rejected_scratch = join_path(&rejected.git_dir, "fetch-candidate-objects");
        write_file(&rejected_pack, &blob_pack).unwrap();
        assert_eq!(
            rejected.import_pack_file_validated_commit_tips(
                &rejected_pack,
                &rejected_scratch,
                &[blob],
                FetchPackLimits::production(blob_pack.len() as u64).unwrap(),
            ),
            Err(RepositoryError::InvalidReference)
        );
        assert_eq!(
            rejected.read_object(blob),
            Err(RepositoryError::ReferenceMissing)
        );

        remove_dir_all(&source_path).unwrap();
        remove_dir_all(&destination_path).unwrap();
        assert!(!path_exists(&rejected_scratch));
        remove_dir_all(&rejected_path).unwrap();
    }


    #[test]
    fn fixture_frontier_deduplicates_before_reservation_and_preserves_type_constraints() {
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let mut entries = [b"first".as_slice(), b"second".as_slice()].map(|bytes| {
                crate::PackIndexEntry { id: format.hash_bytes(bytes), crc32: 0, offset: 12 }
            });
            entries.sort_unstable_by(|a, b| a.id.as_bytes().cmp(b.id.as_bytes()));
            let [first, second] = entries.map(|entry| entry.id);

            let mut frontier = FixtureGraphFrontier::new(&entries, 2, 1).unwrap();
            frontier.queue(first, None).unwrap();
            for _ in 0..32 {
                frontier.queue(first, Some(ObjectKind::Commit)).unwrap();
            }
            assert_eq!(frontier.pending.len(), 1);
            assert_eq!(frontier.work.objects, 1);
            assert_eq!(frontier.queue(first, Some(ObjectKind::Tree)), Err(RepositoryError::InvalidReference));
            assert_eq!(frontier.queue(second, None), Err(RepositoryError::TooManyFiles));

            let (slot, id) = frontier.pop().unwrap();
            assert_eq!(id, first);
            assert_eq!(frontier.mark_loaded(slot, ObjectKind::Tree), Err(RepositoryError::InvalidReference));
            frontier.mark_loaded(slot, ObjectKind::Commit).unwrap();
            assert_eq!(frontier.queue(first, Some(ObjectKind::Tree)), Err(RepositoryError::InvalidReference));
            frontier.queue(first, Some(ObjectKind::Commit)).unwrap();
            assert!(frontier.pending.is_empty());

            frontier.queue(second, None).unwrap();
            assert_eq!(frontier.work.objects, 2);
            assert_eq!(frontier.work.peak_frontier, 1);
            assert_eq!(frontier.states.len(), entries.len());
        }
    }

    #[test]
    fn checked_file_import_returns_index_only_after_validation_and_cleanup() {
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let stage = root(&mrml_runtime::mrml_format!("checked-file-import-{}", format.name()));
            mrml_runtime::create_new_directory(&stage).unwrap();
            let source = Repository::init_with_format(&join_path(&stage, "source"), format).unwrap();
            let tree = source.write_object(ObjectKind::Tree, b"").unwrap();
            let commit_bytes = mrml_runtime::mrml_format!(
                "tree {}\nauthor MRML <mrml@example.invalid> 1 +0000\ncommitter MRML <mrml@example.invalid> 1 +0000\n\nretained\n",
                tree
            );
            let commit = source.write_object(ObjectKind::Commit, commit_bytes.as_bytes()).unwrap();
            let expected_pack = source.pack_reachable(commit).unwrap();
            let raw = expected_pack.len() as u64;
            let pack_path = join_path(&stage, "input.pack");
            let mut writer = File::create_new(&pack_path).unwrap();
            writer.write_all(&expected_pack).unwrap();
            writer.sync().unwrap();
            drop(writer);

            let destination =
                Repository::init_with_format(&join_path(&stage, "destination"), format).unwrap();
            let scratch = join_path(&stage, "scratch");
            let limits = FetchPackLimits::production(raw).unwrap();
            for rejected in [
                FetchPackLimits { max_pack_bytes: raw - 1, ..limits },
                FetchPackLimits { max_objects: 1, ..limits },
                FetchPackLimits { max_expanded_bytes: 1, ..limits },
                FetchPackLimits { max_individual_bytes: 1, ..limits },
                FetchPackLimits { max_work_units: raw, ..limits },
            ] {
                let result = destination.import_staged_pack_with_index(
                    File::open_regular(&pack_path).unwrap(),
                    &scratch,
                    &[commit],
                    rejected,
                    mrml_runtime::remove_dir_all,
                );
                assert!(result.is_err());
                assert!(!path_exists(&scratch));
                assert_eq!(destination.read_object(commit), Err(RepositoryError::ReferenceMissing));
            }

            let failed_cleanup = destination.import_staged_pack_with_index(
                File::open_regular(&pack_path).unwrap(),
                &scratch,
                &[commit],
                limits,
                |path| {
                    mrml_runtime::remove_dir_all(path)?;
                    Err(FileError::RemoveFailed)
                },
            );
            assert_eq!(failed_cleanup.err(), Some(RepositoryError::File(FileError::RemoveFailed)));
            assert!(!path_exists(&scratch));

            let mut checked = destination.import_staged_pack_with_index(
                File::open_regular(&pack_path).unwrap(),
                &scratch,
                &[commit],
                limits,
                mrml_runtime::remove_dir_all,
            ).unwrap();
            assert!(!path_exists(&scratch));
            assert_eq!(checked.format, format);
            let trailer_offset = expected_pack.len() - format.hash_len();
            assert_eq!(checked.checksum, format.hash_bytes(&expected_pack[..trailer_offset]));
            let index = crate::parse_pack_index_v2(format, &checked.index, 2).unwrap();
            assert_eq!(index.pack_checksum(), checked.checksum);
            assert_eq!(index.entries().len(), 2);
            assert!(index.find(commit).is_some());
            assert!(index.find(tree).is_some());
            assert_eq!(checked.objects.len(), 2);
            assert!(checked.objects.contains(&commit));
            assert!(checked.objects.contains(&tree));

            let mut retained_bytes = Vector::new();
            retained_bytes.resize(expected_pack.len(), 0);
            checked.pack.seek(0).unwrap();
            checked.pack.read_exact(&mut retained_bytes).unwrap();
            assert_eq!(retained_bytes, expected_pack);
            assert_eq!(destination.read_commit(commit).unwrap().message, "retained\n");
            drop(checked);
            remove_dir_all(&stage).unwrap();
        }
    }
    #[test]
    fn object_write_rereads_exact_bytes_before_returning_identity() {
        let path = root("object-write-reread");
        let repository = Repository::init_with_format(&path, ObjectFormat::Sha256).unwrap();
        let (id, _) = encode_loose_object_with_format(
            ObjectFormat::Sha256,
            ObjectKind::Blob,
            b"expected contents",
        );
        let hex = id.to_hex();
        let directory = join_path(&join_path(&repository.git_dir, "objects"), &hex[..2]);
        create_dir_all(&directory).unwrap();
        write_file(
            &join_path(&directory, &hex[2..]),
            b"corrupt preexisting object",
        )
        .unwrap();
        assert!(
            repository
                .write_object(ObjectKind::Blob, b"expected contents")
                .is_err()
        );
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn rejects_inconsistent_repository_object_format_configuration() {
        let path = root("invalid-object-format");
        let repository = Repository::init(&path).unwrap();
        write_file(
            &join_path(&repository.git_dir, "config"),
            b"[core]\n\trepositoryformatversion = 0\n[extensions]\n\tobjectformat = sha256\n",
        )
        .unwrap();
        assert_eq!(
            Repository::discover(&path),
            Err(RepositoryError::UnsupportedObjectFormat)
        );
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn rejects_malformed_or_unvalued_repository_format_configuration() {
        assert_eq!(
            parse_repository_object_format(
                "[core]\nrepositoryformatversion = 1\n[extensions]\nobjectformat\n"
            ),
            Err(RepositoryError::UnsupportedObjectFormat)
        );
        assert_eq!(
            parse_repository_object_format("[core]\nrepositoryformatversion\n"),
            Err(RepositoryError::UnsupportedObjectFormat)
        );
        assert_eq!(
            parse_repository_object_format("[core\nrepositoryformatversion = 1\n"),
            Err(RepositoryError::UnsupportedObjectFormat)
        );
        assert_eq!(
            parse_repository_object_format("[core]\nbare\nrepositoryformatversion = 0\n"),
            Ok(ObjectFormat::Sha1)
        );
    }

    #[test]
    fn repository_format_and_effective_config_parsing_match_git_basics() {
        assert_eq!(
            parse_repository_object_format(
                "[core]\nrepositoryFormatVersion = 1\n[extensions]\nobjectFormat = SHA1\n"
            ),
            Ok(ObjectFormat::Sha1)
        );
        assert_eq!(
            parse_repository_object_format("[core]\nrepositoryFormatVersion = 1\n"),
            Ok(ObjectFormat::Sha1)
        );
        assert_eq!(
            config_text_value("[tag]\ngpgSign = false\ngpgsign = true\n", "TAG", "GPGSIGN")
                .as_deref(),
            Some("true")
        );
        assert_eq!(
            config_text_value(
                "[gpg \"openpgp\"]\npublicKeyFile = current.asc\n",
                "gpg.openpgp",
                "publickeyfile"
            )
            .as_deref(),
            Some("current.asc")
        );
    }

    #[test]
    fn reports_untracked_files_natively() {
        let path = root("status");
        let repository = Repository::init(&path).unwrap();
        write_file(&join_path(&path, "hello.txt"), b"native").unwrap();
        assert_eq!(
            repository.changes().unwrap(),
            Vector::from([NativeChange {
                path: "hello.txt".into(),
                kind: NativeChangeKind::Untracked,
                staged: false,
                unstaged: true,
            }])
        );
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn excludes_root_gitignore_patterns_from_status_walk() {
        let path = root("ignored-status");
        let repository = Repository::init(&path).unwrap();
        write_file(
            &join_path(&path, ".gitignore"),
            b"target/\ntarget-*\n**/*.bak\n",
        )
        .unwrap();
        repository
            .stage(&Vector::from([Text::from(".gitignore")]))
            .unwrap();
        repository
            .commit("ignore", "MRML", "mrml@example.invalid", 1)
            .unwrap();
        create_dir_all(&join_path(&path, "target/deep")).unwrap();
        create_dir_all(&join_path(&path, "target-debug")).unwrap();
        create_dir_all(&join_path(&path, "src")).unwrap();
        write_file(&join_path(&path, "target/deep/generated"), b"x").unwrap();
        write_file(&join_path(&path, "target-debug/generated"), b"x").unwrap();
        write_file(&join_path(&path, "src/temporary.bak"), b"x").unwrap();
        write_file(&join_path(&path, "visible"), b"x").unwrap();
        assert_eq!(
            repository.changes().unwrap(),
            Vector::from([NativeChange {
                path: "visible".into(),
                kind: NativeChangeKind::Untracked,
                staged: false,
                unstaged: true,
            }])
        );
        assert!(wildcard_match(b"target-*", b"target-debug"));
        assert!(ignore_pattern_matches("**/*.bak", "temporary.bak"));
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn applies_native_autocrlf_clean_and_smudge_filters() {
        let path = root("autocrlf");
        let repository = Repository::init(&path).unwrap();
        repository
            .set_config_value("core", "autocrlf", "true")
            .unwrap();
        let file = join_path(&path, "text.txt");
        write_file(&file, b"one\r\ntwo\r\n").unwrap();
        repository
            .stage(&Vector::from([Text::from("text.txt")]))
            .unwrap();
        assert_eq!(
            repository.index().unwrap().entry("text.txt").unwrap().id,
            ObjectId::blob(b"one\ntwo\n")
        );
        repository
            .commit("text", "MRML", "mrml@example.invalid", 1)
            .unwrap();
        assert!(repository.changes().unwrap().is_empty());
        write_file(&file, b"different\r\n").unwrap();
        repository
            .restore(&Vector::from([Text::from("text.txt")]))
            .unwrap();
        assert_eq!(&*read_file_bounded(&file, 64).unwrap(), b"one\r\ntwo\r\n");
        assert_eq!(&*clean_worktree_bytes(b"a\r\nb\r\n", true), b"a\nb\n");
        assert_eq!(&*smudge_worktree_bytes(b"a\nb\n", true), b"a\r\nb\r\n");
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn stages_blob_and_updates_index_natively() {
        let path = root("stage");
        let repository = Repository::init(&path).unwrap();
        write_file(&join_path(&path, "hello.txt"), b"native").unwrap();
        repository
            .stage(&Vector::from([Text::from("hello.txt")]))
            .unwrap();
        assert_eq!(
            repository.index().unwrap().entry("hello.txt").unwrap().id,
            ObjectId::blob(b"native")
        );
        assert_eq!(
            repository.changes().unwrap(),
            Vector::from([NativeChange {
                path: "hello.txt".into(),
                kind: NativeChangeKind::Modified,
                staged: true,
                unstaged: false,
            }])
        );
        repository
            .commit("base", "MRML", "mrml@example.invalid", 1)
            .unwrap();
        write_file(&join_path(&path, "hello.txt"), b"staged").unwrap();
        repository
            .stage(&Vector::from([Text::from("hello.txt")]))
            .unwrap();
        write_file(&join_path(&path, "hello.txt"), b"worktree").unwrap();
        assert_eq!(
            repository.changes().unwrap(),
            Vector::from([NativeChange {
                path: "hello.txt".into(),
                kind: NativeChangeKind::Modified,
                staged: true,
                unstaged: true,
            }])
        );
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn creates_tree_commit_and_branch_reference_natively() {
        let path = root("commit");
        let repository = Repository::init(&path).unwrap();
        create_dir_all(&join_path(&path, "src")).unwrap();
        write_file(&join_path(&path, "src/lib.rs"), b"pub fn native() {}\n").unwrap();
        repository
            .stage(&Vector::from([Text::from("src/lib.rs")]))
            .unwrap();
        let commit = repository
            .commit("initial", "MRML", "mrml@example.invalid", 1_700_000_000)
            .unwrap();
        assert_eq!(
            repository.commit("empty", "MRML", "mrml@example.invalid", 1_700_000_001),
            Err(RepositoryError::NoChanges)
        );
        assert_eq!(repository.head().unwrap(), Some(commit));
        assert!(path_is_file(&join_path(
            &repository.git_dir,
            &mrml_runtime::mrml_format!(
                "objects/{}/{}",
                &commit.to_hex()[..2],
                &commit.to_hex()[2..]
            )
        )));
        let packed = crate::parse_pack(&repository.pack_reachable(commit).unwrap()).unwrap();
        assert!(
            packed
                .iter()
                .any(|object| object.id == commit && object.kind == ObjectKind::Commit)
        );
        assert!(packed.iter().any(|object| object.kind == ObjectKind::Tree));
        assert!(packed.iter().any(|object| object.kind == ObjectKind::Blob));
        write_file(&join_path(&path, "src/lib.rs"), b"pub fn second() {}\n").unwrap();
        repository
            .stage(&Vector::from([Text::from("src/lib.rs")]))
            .unwrap();
        let second = repository
            .commit("second", "MRML", "mrml@example.invalid", 1_700_000_002)
            .unwrap();
        assert_eq!(repository.resolve_revision("HEAD~"), Ok(commit));
        assert_eq!(repository.resolve_revision("HEAD^1"), Ok(commit));
        assert_eq!(repository.resolve_revision("HEAD^0"), Ok(second));
        assert!(repository.resolve_revision("HEAD^2").is_err());
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn creates_and_verifies_signed_commit() {
        let path = root("signed-commit");
        let repository = Repository::init(&path).unwrap();
        write_file(&join_path(&path, "tracked"), b"signed").unwrap();
        repository
            .stage(&Vector::from([Text::from("tracked")]))
            .unwrap();
        let key = signing_key();
        let id = repository
            .commit_signed("signed", "Signer", "signer@example.invalid", 7, &key)
            .unwrap();
        repository
            .verify_commit_signature(id, key.public_key())
            .unwrap();
        let object = repository.read_object(id).unwrap();
        assert!(object.contents.windows(7).any(|part| part == b"gpgsig "));
        let tag = repository
            .create_signed_tag("v1", "release", "Signer", "signer@example.invalid", 8, &key)
            .unwrap();
        repository
            .verify_tag_signature(tag, key.public_key())
            .unwrap();
        assert_eq!(repository.resolve_revision("v1"), Ok(tag));
        let mut wrong = key.public_key().clone();
        wrong.exponent = Vector::from([3]);
        assert_eq!(
            repository.verify_commit_signature(id, &wrong),
            Err(RepositoryError::Signing)
        );
        assert_eq!(
            repository.verify_tag_signature(tag, &wrong),
            Err(RepositoryError::Signing)
        );
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn signature_verification_failure_never_updates_commit_or_tag_refs() {
        let path = root("signed-ref-verification-failure");
        let repository = Repository::init(&path).unwrap();
        write_file(&join_path(&path, "tracked"), b"base").unwrap();
        repository
            .stage(&Vector::from([Text::from("tracked")]))
            .unwrap();
        let base = repository
            .commit("base", "Signer", "signer@example.invalid", 6)
            .unwrap();
        write_file(&join_path(&path, "tracked"), b"changed").unwrap();
        repository
            .stage(&Vector::from([Text::from("tracked")]))
            .unwrap();
        let armor = "-----BEGIN PGP SIGNATURE-----\nZmFrZQ==\n-----END PGP SIGNATURE-----\n";
        assert_eq!(
            repository.commit_signed_with(
                "rejected",
                "Signer",
                "signer@example.invalid",
                7,
                GitSignatureFormat::OpenPgp,
                |_| Ok(armor.into()),
                |_, _| Err(RepositoryError::Signing),
            ),
            Err(RepositoryError::Signing)
        );
        assert_eq!(repository.head(), Ok(Some(base)));
        assert_eq!(
            repository.create_signed_tag_with(
                "rejected",
                "rejected",
                "Signer",
                "signer@example.invalid",
                8,
                GitSignatureFormat::OpenPgp,
                |_| Ok(armor.into()),
                |_, _| Err(RepositoryError::Signing),
            ),
            Err(RepositoryError::Signing)
        );
        assert_eq!(repository.read_reference("refs/tags/rejected"), Ok(None));
        assert_eq!(repository.head(), Ok(Some(base)));
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn sha256_commit_uses_gpgsig_sha256_and_generic_openpgp_payload() {
        let path = root("signed-sha256-commit");
        let repository = Repository::init_with_format(&path, ObjectFormat::Sha256).unwrap();
        write_file(&join_path(&path, "tracked"), b"signed").unwrap();
        repository
            .stage(&Vector::from([Text::from("tracked")]))
            .unwrap();
        let armor = "-----BEGIN PGP SIGNATURE-----\nZmFrZQ==\n-----END PGP SIGNATURE-----\n";
        let id = repository
            .commit_signed_with(
                "signed",
                "Signer",
                "signer@example.invalid",
                7,
                GitSignatureFormat::OpenPgp,
                |payload| {
                    assert!(payload.ends_with(b"\n\nsigned\n"));
                    Ok(armor.into())
                },
                |payload, found| {
                    assert!(payload.ends_with(b"\n\nsigned\n"));
                    assert_eq!(found, armor);
                    Ok(())
                },
            )
            .unwrap();
        let object = repository.read_object(id).unwrap();
        assert!(
            object
                .contents
                .windows(b"gpgsig-sha256 ".len())
                .any(|part| part == b"gpgsig-sha256 ")
        );
        assert!(
            !object
                .contents
                .windows(b"\ngpgsig ".len())
                .any(|part| part == b"\ngpgsig ")
        );
        repository
            .verify_commit_signature_with(id, GitSignatureFormat::OpenPgp, |payload, found| {
                assert!(payload.ends_with(b"\n\nsigned\n"));
                assert_eq!(found, armor);
                Ok(())
            })
            .unwrap();
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn hybrid_commit_nests_ml_dsa_under_openpgp_for_both_object_formats() {
        let mut public = [0u8; ML_DSA_65_PUBLIC_KEY_BYTES];
        let mut secret = [0u8; ML_DSA_65_SECRET_KEY_BYTES];
        ml_dsa_65_keygen(&[31u8; 32], &mut public, &mut secret).unwrap();
        let pgp = "-----BEGIN PGP SIGNATURE-----\nZmFrZQ==\n-----END PGP SIGNATURE-----\n";
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let path = root(match format {
                ObjectFormat::Sha1 => "hybrid-sha1",
                ObjectFormat::Sha256 => "hybrid-sha256",
            });
            let repository = Repository::init_with_format(&path, format).unwrap();
            write_file(&join_path(&path, "tracked"), b"hybrid").unwrap();
            repository.stage(&Vector::from(["tracked".into()])).unwrap();
            let id = repository
                .commit_hybrid_signed_with(
                    "hybrid",
                    "Signer",
                    "signer@example.invalid",
                    9,
                    |payload| {
                        sign_ml_dsa_65_git_payload(&secret, payload, &[37u8; 32])
                            .map_err(|_| RepositoryError::Signing)
                    },
                    |payload| {
                        assert!(
                            payload
                                .windows(b"mrml-mldsa65 ".len())
                                .any(|part| part == b"mrml-mldsa65 ")
                        );
                        Ok(pgp.into())
                    },
                    |payload, found| {
                        assert!(
                            payload
                                .windows(b"mrml-mldsa65 ".len())
                                .any(|part| part == b"mrml-mldsa65 ")
                        );
                        assert_eq!(found, pgp);
                        Ok(())
                    },
                    |payload, armor| {
                        verify_ml_dsa_65_git_payload(&public, payload, armor)
                            .map_err(|_| RepositoryError::Signing)
                    },
                )
                .unwrap();
            repository
                .verify_hybrid_commit_signature_with(
                    id,
                    |payload, found| {
                        assert!(
                            payload
                                .windows(b"mrml-mldsa65 ".len())
                                .any(|part| part == b"mrml-mldsa65 ")
                        );
                        assert_eq!(found, pgp);
                        Ok(())
                    },
                    |payload, armor| {
                        verify_ml_dsa_65_git_payload(&public, payload, armor)
                            .map_err(|_| RepositoryError::Signing)
                    },
                )
                .unwrap();
            write_file(&join_path(&path, "tracked"), b"hybrid-failed").unwrap();
            repository.stage(&Vector::from(["tracked".into()])).unwrap();
            assert_eq!(
                repository.commit_hybrid_signed_with(
                    "must not activate",
                    "Signer",
                    "signer@example.invalid",
                    10,
                    |payload| {
                        sign_ml_dsa_65_git_payload(&secret, payload, &[38u8; 32])
                            .map_err(|_| RepositoryError::Signing)
                    },
                    |_| Ok(pgp.into()),
                    |_, _| Err(RepositoryError::Signing),
                    |payload, armor| {
                        verify_ml_dsa_65_git_payload(&public, payload, armor)
                            .map_err(|_| RepositoryError::Signing)
                    },
                ),
                Err(RepositoryError::Signing)
            );
            assert_eq!(repository.head().unwrap(), Some(id));
            remove_dir_all(&path).unwrap();
        }
    }

    #[test]
    fn creates_lists_and_deletes_native_refs() {
        let path = root("refs");
        let repository = Repository::init(&path).unwrap();
        write_file(&join_path(&path, "tracked"), b"value").unwrap();
        repository
            .stage(&Vector::from([Text::from("tracked")]))
            .unwrap();
        let head = repository
            .commit("base", "MRML", "mrml@example.invalid", 1)
            .unwrap();
        assert_eq!(
            repository.create_branch("topic/nested", false).unwrap(),
            head
        );
        assert!(
            repository
                .branches()
                .unwrap()
                .iter()
                .any(|(name, id)| name == "topic/nested" && *id == head)
        );
        repository.delete_branch("topic/nested").unwrap();
        assert!(
            !repository
                .branches()
                .unwrap()
                .iter()
                .any(|(name, _)| name == "topic/nested")
        );
        assert_eq!(repository.create_tag("v1").unwrap(), head);
        assert_eq!(repository.tags().unwrap()[0], (Text::from("v1"), head));
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn reads_packed_objects_and_references_after_gc_layout() {
        let source_path = root("pack-source");
        let source = Repository::init(&source_path).unwrap();
        write_file(&join_path(&source_path, "tracked"), b"packed").unwrap();
        source
            .stage(&Vector::from([Text::from("tracked")]))
            .unwrap();
        let head = source
            .commit("packed", "MRML", "mrml@example.invalid", 1)
            .unwrap();
        let pack = source.pack_reachable(head).unwrap();

        let path = root("packed-layout");
        let repository = Repository::init(&path).unwrap();
        let pack_dir = join_path(&repository.git_dir, "objects/pack");
        create_dir_all(&pack_dir).unwrap();
        write_file(&join_path(&pack_dir, "pack-native.pack"), &pack).unwrap();
        write_file(
            &join_path(&repository.git_dir, "packed-refs"),
            mrml_runtime::mrml_format!(
                "# pack-refs with: peeled fully-peeled\n{head} refs/heads/main\n{head} refs/heads/topic\n{head} refs/tags/v1\n"
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(repository.head().unwrap(), Some(head));
        assert_eq!(
            repository.read_commit(head).unwrap().message.trim(),
            "packed"
        );
        assert!(
            repository
                .branches()
                .unwrap()
                .iter()
                .any(|(name, _)| name == "topic")
        );
        assert_eq!(repository.resolve_revision("v1"), Ok(head));
        repository.delete_branch("topic").unwrap();
        assert!(
            !repository
                .branches()
                .unwrap()
                .iter()
                .any(|(name, _)| name == "topic")
        );
        remove_dir_all(&source_path).unwrap();
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn negotiated_pack_subtracts_complete_have_closure() {
        struct Sink {
            bytes: Vector<u8>,
            maximum_write: usize,
        }
        impl crate::PackStreamOutput for Sink {
            fn write(&mut self, bytes: &[u8]) -> Result<(), PackError> {
                self.maximum_write = self.maximum_write.max(bytes.len());
                self.bytes
                    .try_extend_from_slice(bytes)
                    .map_err(|_| PackError::TooLarge)
            }
        }
        let path = root("negotiated-pack");
        let repository = Repository::init_with_format(&path, ObjectFormat::Sha256).unwrap();
        let tracked = join_path(&path, "tracked");
        write_file(&tracked, b"first").unwrap();
        repository
            .stage(&Vector::from([Text::from("tracked")]))
            .unwrap();
        let first = repository
            .commit("first", "MRML", "mrml@example.invalid", 1)
            .unwrap();
        write_file(&tracked, b"second").unwrap();
        repository
            .stage(&Vector::from([Text::from("tracked")]))
            .unwrap();
        let second = repository
            .commit("second", "MRML", "mrml@example.invalid", 2)
            .unwrap();

        let incremental = parse_pack_with_format(
            &repository.pack_negotiated(&[second], &[first]).unwrap(),
            ObjectFormat::Sha256,
        )
        .unwrap();
        assert!(incremental.iter().any(|object| object.id == second));
        assert!(!incremental.iter().any(|object| object.id == first));
        let mut streamed = Sink {
            bytes: Vector::new(),
            maximum_write: 0,
        };
        let streamed_count = repository
            .write_negotiated_pack(&[second], &[first], &mut streamed)
            .unwrap();
        let streamed_objects =
            parse_pack_with_format(&streamed.bytes, ObjectFormat::Sha256).unwrap();
        assert_eq!(streamed_count, streamed_objects.len());
        assert!(streamed_objects.iter().any(|object| object.id == second));
        assert!(!streamed_objects.iter().any(|object| object.id == first));
        assert!(streamed.maximum_write <= u16::MAX as usize);
        let empty = parse_pack_with_format(
            &repository.pack_negotiated(&[second], &[second]).unwrap(),
            ObjectFormat::Sha256,
        )
        .unwrap();
        assert!(empty.is_empty());
        remove_dir_all(&path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn six_concurrent_fetch_pack_generations_are_deterministic() {
        let path = root("concurrent-fetch-pack");
        let repository = Repository::init_with_format(&path, ObjectFormat::Sha256).unwrap();
        let tracked = join_path(&path, "tracked");
        write_file(&tracked, &[b'x'; 64 * 1024]).unwrap();
        repository
            .stage(&Vector::from([Text::from("tracked")]))
            .unwrap();
        let tip = repository
            .commit("concurrent", "MRML", "mrml@example.invalid", 1)
            .unwrap();
        let expected = repository.pack_reachable(tip).unwrap();

        let mut workers = Vector::new();
        for _ in 0..6 {
            let worker_path = path.clone();
            let worker_expected = expected.clone();
            let worker = mrml_runtime::spawn_joinable(move || {
                let worker_repository = Repository::discover(&worker_path).unwrap();
                assert_eq!(
                    worker_repository.pack_reachable(tip).unwrap(),
                    worker_expected
                );
            })
            .unwrap_or_else(|_| panic!("failed to start fetch-pack generation worker"));
            workers.push(worker);
        }
        for worker in workers {
            assert!(worker.join());
        }
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn switches_branches_by_materializing_authenticated_tree() {
        let path = root("switch");
        let repository = Repository::init(&path).unwrap();
        let file = join_path(&path, "tracked");
        write_file(&file, b"main").unwrap();
        repository
            .stage(&Vector::from([Text::from("tracked")]))
            .unwrap();
        let main = repository
            .commit("main", "MRML", "mrml@example.invalid", 1)
            .unwrap();
        repository.create_branch("topic", true).unwrap();
        write_file(&file, b"topic").unwrap();
        repository
            .stage(&Vector::from([Text::from("tracked")]))
            .unwrap();
        repository
            .commit("topic", "MRML", "mrml@example.invalid", 2)
            .unwrap();
        assert_eq!(repository.switch_branch("main").unwrap(), main);
        assert_eq!(&*read_file_bounded(&file, 16).unwrap(), b"main");
        assert_eq!(
            repository.current_branch().unwrap().as_deref(),
            Some("main")
        );
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn restores_worktree_and_unstages_to_head() {
        let path = root("restore");
        let repository = Repository::init(&path).unwrap();
        let file = join_path(&path, "tracked");
        write_file(&file, b"base").unwrap();
        let paths = Vector::from([Text::from("tracked")]);
        repository.stage(&paths).unwrap();
        repository
            .commit("base", "MRML", "mrml@example.invalid", 1)
            .unwrap();
        write_file(&file, b"changed").unwrap();
        repository.stage(&paths).unwrap();
        repository.unstage(&paths).unwrap();
        assert_eq!(
            repository.index().unwrap().entry("tracked").unwrap().id,
            ObjectId::blob(b"base")
        );
        repository.restore(&paths).unwrap();
        assert_eq!(&*read_file_bounded(&file, 16).unwrap(), b"base");
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn adds_and_updates_remote_configuration_natively() {
        let path = root("remote");
        let repository = Repository::init(&path).unwrap();
        repository
            .set_remote("origin", "git@example.invalid:owner/repo.git", false)
            .unwrap();
        assert_eq!(
            repository.remotes().unwrap()[0],
            (
                Text::from("origin"),
                Text::from("git@example.invalid:owner/repo.git")
            )
        );
        repository
            .set_remote("origin", "ssh://git@example.invalid/other/repo.git", true)
            .unwrap();
        assert_eq!(
            repository.remotes().unwrap()[0].1,
            "ssh://git@example.invalid/other/repo.git"
        );
        assert!(
            repository
                .set_remote("missing", "git@example.invalid:x/y", true)
                .is_err()
        );
        let remote_id = ObjectId::blob(b"remote-tip");
        repository
            .update_remote_ref("origin", "refs/heads/main", remote_id)
            .unwrap();
        let remote_hex = remote_id.to_hex();
        assert_eq!(
            remote_hex,
            read_file_text_bounded(
                &join_path(&repository.git_dir, "refs/remotes/origin/main"),
                64
            )
            .unwrap()
            .trim()
        );
        repository
            .update_remote_ref("origin", "refs/heads/stale/topic", remote_id)
            .unwrap();
        assert_eq!(
            repository
                .prune_remote_refs("origin", &[Text::from("main")])
                .unwrap(),
            1
        );
        assert!(!path_exists(&join_path(
            &repository.git_dir,
            "refs/remotes/origin/stale/topic"
        )));
        assert_eq!(repository.prune_remote_refs("origin", &[]).unwrap(), 1);
        assert!(
            repository
                .update_remote_ref("../escape", "refs/heads/main", remote_id)
                .is_err()
        );
        assert!(
            repository
                .update_remote_ref("origin", "refs/tags/not-a-branch", remote_id)
                .is_err()
        );
        repository
            .set_config_value("ssh", "privateKey", "key.pem")
            .unwrap();
        repository
            .set_config_value("ssh", "hostKey", "host.pub")
            .unwrap();
        repository
            .set_config_value("ssh", "privateKey", "new.pem")
            .unwrap();
        assert_eq!(
            repository
                .config_value("ssh", "privateKey")
                .unwrap()
                .as_deref(),
            Some("new.pem")
        );
        assert_eq!(
            repository
                .config_value("ssh", "hostKey")
                .unwrap()
                .as_deref(),
            Some("host.pub")
        );
        assert!(repository.set_config_value("ssh", "bad key", "x").is_err());
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn remote_branch_set_activates_as_one_authenticated_manifest() {
        let path = root("atomic-remote-refs");
        let repository = Repository::init(&path).unwrap();
        let old = ObjectId::blob(b"old");
        let main = ObjectId::blob(b"main");
        let topic = ObjectId::blob(b"topic");
        repository
            .update_remote_ref("origin", "refs/heads/main", old)
            .unwrap();
        repository
            .update_remote_ref("origin", "refs/heads/stale", old)
            .unwrap();
        repository
            .activate_remote_refs_atomically(
                "origin",
                &[(Text::from("topic"), topic), (Text::from("main"), main)],
            )
            .unwrap();
        assert_eq!(
            repository
                .resolve_revision("refs/remotes/origin/main")
                .unwrap(),
            main
        );
        assert_eq!(
            repository
                .resolve_revision("refs/remotes/origin/topic")
                .unwrap(),
            topic
        );
        assert_eq!(
            repository.resolve_revision("refs/remotes/origin/stale"),
            Err(RepositoryError::ReferenceMissing)
        );
        let active = join_path(
            &join_path(&repository.git_dir, "mrml-remote-refs"),
            "origin.refs",
        );
        let mut tampered = read_file_bounded(&active, MAX_REMOTE_REFS_BYTES).unwrap();
        tampered[0] ^= 1;
        write_file(&active, &tampered).unwrap();
        assert!(repository.active_remote_refs("origin").is_err());
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn tracks_upstream_and_computes_native_divergence() {
        let path = root("upstream");
        let repository = Repository::init(&path).unwrap();
        let file = join_path(&path, "tracked");
        let paths = Vector::from([Text::from("tracked")]);
        write_file(&file, b"base").unwrap();
        repository.stage(&paths).unwrap();
        let base = repository
            .commit("base", "MRML", "mrml@example.invalid", 1)
            .unwrap();
        repository
            .update_remote_ref("origin", "refs/heads/main", base)
            .unwrap();
        repository.set_upstream("origin/main").unwrap();
        assert_eq!(
            repository.upstream_status().unwrap(),
            Some((Text::from("origin/main"), 0, 0))
        );
        write_file(&file, b"local").unwrap();
        repository.stage(&paths).unwrap();
        repository
            .commit("local", "MRML", "mrml@example.invalid", 2)
            .unwrap();
        assert_eq!(
            repository.upstream_status().unwrap(),
            Some((Text::from("origin/main"), 1, 0))
        );
        assert!(repository.set_upstream("../escape").is_err());
        assert!(repository.set_upstream("origin/missing").is_err());
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn computes_staged_and_worktree_diffs_natively() {
        let path = root("diff");
        let repository = Repository::init(&path).unwrap();
        let file = join_path(&path, "tracked");
        let paths = Vector::from([Text::from("tracked")]);
        write_file(&file, b"base\n").unwrap();
        repository.stage(&paths).unwrap();
        repository
            .commit("base", "MRML", "mrml@example.invalid", 1)
            .unwrap();
        write_file(&file, b"staged\n").unwrap();
        repository.stage(&paths).unwrap();
        assert_eq!(
            repository.diff(true, &[]).unwrap()[0].new.as_deref(),
            Some(&b"staged\n"[..])
        );
        write_file(&file, b"worktree\n").unwrap();
        assert_eq!(
            repository.diff(false, &[]).unwrap()[0].new.as_deref(),
            Some(&b"worktree\n"[..])
        );
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn filters_file_history_and_diffs_against_revision() {
        let path = root("file-history");
        let repository = Repository::init(&path).unwrap();
        let file = join_path(&path, "tracked");
        let paths = Vector::from([Text::from("tracked")]);
        write_file(&file, b"one\n").unwrap();
        repository.stage(&paths).unwrap();
        repository
            .commit("one", "MRML", "mrml@example.invalid", 1)
            .unwrap();
        write_file(&file, b"two\n").unwrap();
        repository.stage(&paths).unwrap();
        repository
            .commit("two", "MRML", "mrml@example.invalid", 2)
            .unwrap();
        write_file(&file, b"three\n").unwrap();
        assert_eq!(repository.file_history("tracked", 10).unwrap().len(), 2);
        assert_eq!(
            repository.diff_revision("HEAD", &paths).unwrap()[0]
                .new
                .as_deref(),
            Some(&b"three\n"[..])
        );
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn attributes_lines_to_their_introducing_commits() {
        let path = root("blame");
        let repository = Repository::init(&path).unwrap();
        let file = join_path(&path, "tracked");
        let paths = Vector::from([Text::from("tracked")]);
        write_file(&file, b"old\n").unwrap();
        repository.stage(&paths).unwrap();
        let old = repository
            .commit("old", "Old", "old@example.invalid", 1)
            .unwrap();
        write_file(&file, b"old\nnew\n").unwrap();
        repository.stage(&paths).unwrap();
        let new = repository
            .commit("new", "New", "new@example.invalid", 2)
            .unwrap();
        let blame = repository.blame("tracked").unwrap();
        assert_eq!(blame[0].commit, old);
        assert_eq!(blame[1].commit, new);
        assert!(blame[0].author.starts_with("Old "));
        assert!(blame[1].author.starts_with("New "));
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn fast_forwards_current_branch_natively() {
        let path = root("merge-ff");
        let repository = Repository::init(&path).unwrap();
        let file = join_path(&path, "tracked");
        let paths = Vector::from([Text::from("tracked")]);
        write_file(&file, b"base").unwrap();
        repository.stage(&paths).unwrap();
        repository
            .commit("base", "MRML", "mrml@example.invalid", 1)
            .unwrap();
        repository.create_branch("topic", true).unwrap();
        write_file(&file, b"topic").unwrap();
        repository.stage(&paths).unwrap();
        let topic = repository
            .commit("topic", "MRML", "mrml@example.invalid", 2)
            .unwrap();
        repository.switch_branch("main").unwrap();
        assert_eq!(
            repository.fast_forward("topic").unwrap(),
            MergeOutcome::FastForward(topic)
        );
        assert_eq!(&*read_file_bounded(&file, 16).unwrap(), b"topic");
        assert_eq!(repository.head().unwrap(), Some(topic));
        assert_eq!(
            repository.fast_forward("topic").unwrap(),
            MergeOutcome::UpToDate
        );
        assert_eq!(
            repository.checkout_branch_at("clone-tip", topic).unwrap(),
            topic
        );
        assert_eq!(
            repository.current_branch().unwrap().as_deref(),
            Some("clone-tip")
        );
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn checkout_branch_at_materializes_an_initial_clone_before_activating_its_ref() {
        let path = root("checkout-initial-clone");
        let repository = Repository::init(&path).unwrap();
        let file = join_path(&path, "tracked");
        write_file(&file, b"clone contents").unwrap();
        repository
            .stage(&Vector::from([Text::from("tracked")]))
            .unwrap();
        let tip = repository
            .commit("initial", "MRML", "mrml@example.invalid", 1)
            .unwrap();
        mrml_runtime::remove_file(&file).unwrap();
        mrml_runtime::remove_file(&join_path(&repository.git_dir, "index")).unwrap();
        mrml_runtime::remove_file(&join_path(&repository.git_dir, "refs/heads/main")).unwrap();

        assert_eq!(repository.checkout_branch_at("main", tip).unwrap(), tip);
        assert_eq!(&*read_file_bounded(&file, 32).unwrap(), b"clone contents");
        assert!(repository.changes().unwrap().is_empty());
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn pushes_lists_and_pops_stash_objects() {
        let path = root("stash");
        let repository = Repository::init(&path).unwrap();
        let file = join_path(&path, "tracked");
        let paths = Vector::from([Text::from("tracked")]);
        write_file(&file, b"base").unwrap();
        repository.stage(&paths).unwrap();
        repository
            .commit("base", "MRML", "mrml@example.invalid", 1)
            .unwrap();
        write_file(&file, b"saved").unwrap();
        let stash = repository
            .stash_push("checkpoint", "MRML", "mrml@example.invalid", 2)
            .unwrap();
        assert_eq!(&*read_file_bounded(&file, 16).unwrap(), b"base");
        assert_eq!(repository.stash_list(10).unwrap()[0].0, stash);
        assert_eq!(repository.stash_pop().unwrap(), stash);
        assert_eq!(&*read_file_bounded(&file, 16).unwrap(), b"saved");
        assert!(repository.stash_list(10).unwrap().is_empty());
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn creates_native_two_parent_three_way_merge() {
        let path = root("merge-three");
        let repository = Repository::init(&path).unwrap();
        let base_file = join_path(&path, "base");
        write_file(&base_file, b"base").unwrap();
        repository
            .stage(&Vector::from([Text::from("base")]))
            .unwrap();
        repository
            .commit("base", "MRML", "mrml@example.invalid", 1)
            .unwrap();
        repository.create_branch("topic", true).unwrap();
        let topic_file = join_path(&path, "topic");
        write_file(&topic_file, b"topic").unwrap();
        repository
            .stage(&Vector::from([Text::from("topic")]))
            .unwrap();
        let topic = repository
            .commit("topic", "MRML", "mrml@example.invalid", 2)
            .unwrap();
        repository.switch_branch("main").unwrap();
        let main_file = join_path(&path, "main");
        write_file(&main_file, b"main").unwrap();
        repository
            .stage(&Vector::from([Text::from("main")]))
            .unwrap();
        let ours = repository
            .commit("main", "MRML", "mrml@example.invalid", 3)
            .unwrap();
        let merged = match repository
            .merge("topic", "MRML", "mrml@example.invalid", 4)
            .unwrap()
        {
            MergeOutcome::Merged(id) => id,
            other => panic!("unexpected {other:?}"),
        };
        let commit = repository.read_commit(merged).unwrap();
        assert_eq!(&commit.parents[..], &[ours, topic]);
        assert!(path_is_file(&topic_file));
        assert!(path_is_file(&main_file));
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn records_conflict_stages_and_aborts_merge() {
        let path = root("merge-conflict");
        let repository = Repository::init(&path).unwrap();
        let file = join_path(&path, "tracked");
        let paths = Vector::from([Text::from("tracked")]);
        write_file(&file, b"base\n").unwrap();
        repository.stage(&paths).unwrap();
        repository
            .commit("base", "MRML", "mrml@example.invalid", 1)
            .unwrap();
        repository.create_branch("topic", true).unwrap();
        write_file(&file, b"theirs\n").unwrap();
        repository.stage(&paths).unwrap();
        repository
            .commit("theirs", "MRML", "mrml@example.invalid", 2)
            .unwrap();
        repository.switch_branch("main").unwrap();
        write_file(&file, b"ours\n").unwrap();
        repository.stage(&paths).unwrap();
        let ours = repository
            .commit("ours", "MRML", "mrml@example.invalid", 3)
            .unwrap();
        assert_eq!(
            repository
                .merge("topic", "MRML", "mrml@example.invalid", 4)
                .unwrap(),
            MergeOutcome::Conflicts(1)
        );
        assert_eq!(
            repository
                .index()
                .unwrap()
                .entries
                .iter()
                .filter(|entry| entry.path == "tracked")
                .count(),
            3
        );
        assert!(
            read_file_text_bounded(&file, 1024)
                .unwrap()
                .contains("<<<<<<< HEAD")
        );
        assert_eq!(repository.abort_merge().unwrap(), ours);
        assert_eq!(&*read_file_bounded(&file, 16).unwrap(), b"ours\n");
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn cherry_picks_commit_as_new_one_parent_commit() {
        let path = root("cherry");
        let repository = Repository::init(&path).unwrap();
        let base = join_path(&path, "base");
        write_file(&base, b"base").unwrap();
        repository
            .stage(&Vector::from([Text::from("base")]))
            .unwrap();
        repository
            .commit("base", "MRML", "mrml@example.invalid", 1)
            .unwrap();
        repository.create_branch("topic", true).unwrap();
        let added = join_path(&path, "added");
        write_file(&added, b"picked").unwrap();
        repository
            .stage(&Vector::from([Text::from("added")]))
            .unwrap();
        let picked = repository
            .commit("picked", "Original", "original@example.invalid", 2)
            .unwrap();
        repository.switch_branch("main").unwrap();
        let own = join_path(&path, "own");
        write_file(&own, b"own").unwrap();
        repository
            .stage(&Vector::from([Text::from("own")]))
            .unwrap();
        let parent = repository
            .commit("own", "MRML", "mrml@example.invalid", 3)
            .unwrap();
        let id = match repository
            .cherry_pick(
                &picked.to_hex(),
                "Committer",
                "committer@example.invalid",
                4,
            )
            .unwrap()
        {
            MergeOutcome::Merged(id) => id,
            other => panic!("unexpected {other:?}"),
        };
        let commit = repository.read_commit(id).unwrap();
        assert_eq!(&commit.parents[..], &[parent]);
        assert!(commit.author.starts_with("Original "));
        assert!(path_is_file(&added));
        assert!(path_is_file(&own));
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn rebases_linear_commits_onto_target() {
        let path = root("rebase");
        let repository = Repository::init(&path).unwrap();
        let base = join_path(&path, "base");
        write_file(&base, b"base").unwrap();
        repository
            .stage(&Vector::from([Text::from("base")]))
            .unwrap();
        repository
            .commit("base", "MRML", "mrml@example.invalid", 1)
            .unwrap();
        repository.create_branch("topic", true).unwrap();
        let topic_file = join_path(&path, "topic");
        write_file(&topic_file, b"topic").unwrap();
        repository
            .stage(&Vector::from([Text::from("topic")]))
            .unwrap();
        let topic = repository
            .commit("topic", "Topic", "topic@example.invalid", 2)
            .unwrap();
        repository.switch_branch("main").unwrap();
        let main_file = join_path(&path, "main");
        write_file(&main_file, b"main").unwrap();
        repository
            .stage(&Vector::from([Text::from("main")]))
            .unwrap();
        let original = repository
            .commit("main", "Main", "main@example.invalid", 3)
            .unwrap();
        let head = match repository
            .rebase("topic", "Committer", "committer@example.invalid", 4)
            .unwrap()
        {
            RebaseOutcome::Rebased { count: 1, head } => head,
            other => panic!("unexpected {other:?}"),
        };
        assert_ne!(head, original);
        assert_eq!(repository.read_commit(head).unwrap().parents[0], topic);
        assert!(path_is_file(&topic_file));
        assert!(path_is_file(&main_file));
        remove_dir_all(&path).unwrap();
    }
}

#[cfg(all(test, windows))]
#[path = "windows_primary_producer_tests.rs"]
mod windows_primary_producer_tests;
