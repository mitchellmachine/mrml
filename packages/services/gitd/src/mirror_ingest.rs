use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

use mrml_git::{
    FetchPackLimits, FullRefName, Repository,
};


use mrml_git_core::{ObjectFormat, ObjectId, build_pack_index_v2, parse_pack_with_index_bounded};
use mrml_gitd::mirror_status as active_generation;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const EMPTY_TREE: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
pub(crate) const MAX_REFS_BYTES: u64 = 1024 * 1024;
pub(crate) const MAX_HEAD_BYTES: u64 = 1024;
#[path = "mirror_intake_limits.rs"]
mod intake_limits;
use intake_limits::{MAX_PACK_BYTES, SHA1_STATIC_INDEX_EXPANDED_BYTES};

pub fn ingest(
    root: &Path,
    repository: &str,
    format: ObjectFormat,
    generation: u64,
    pack: &Path,
    refs: &Path,
    head: &Path,
    public_key: &[u8],
    signature: &Path,
    verify_commits: impl FnOnce(Option<u64>, u64, &Path, &str) -> Result<Option<[u8; 32]>>,
) -> Result<()> {
    let refs = String::from_utf8(read_bytes(refs, MAX_REFS_BYTES)?)?;
    let head = String::from_utf8(read_bytes(head, MAX_HEAD_BYTES)?)?;
    let pack = read_bytes(pack, MAX_PACK_BYTES)?;
    let signature = read_bytes(signature, mrml_openpgp::MAX_OPENPGP_SIGNATURE_BYTES as u64)?;
    let transcript = transcript(repository, format, generation, &pack, &refs, &head);
    mrml_gitd::verify_snapshot_statement(transcript.as_bytes(), public_key, &signature)?;
    publish(
        root, repository, format, generation, &pack, &refs, &head,
        SnapshotProof { transcript: &transcript, public_key, signature: &signature },
        verify_commits,
    )
}

fn transcript(repository: &str, format: ObjectFormat, generation: u64, pack: &[u8], refs: &str, head: &str) -> String {
    let digest = |bytes: &[u8]| -> String {
        mrml_crypto::Sha256::digest(bytes).iter().map(|byte| format!("{byte:02x}")).collect()
    };
    let header = match format {
        ObjectFormat::Sha1 => "MRML Gitd SHA-1 snapshot v1",
        ObjectFormat::Sha256 => "MRML Gitd SHA-256 snapshot v1",
    };
    format!(
        "{header}\nrepository={repository}\ngeneration={generation}\npack-sha256={}\nrefs-sha256={}\nhead-sha256={}\n",
        digest(pack), digest(refs.as_bytes()), digest(head.as_bytes()),
    )
}

pub(crate) fn read_bytes(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let source = OpenOptions::new().read(true).custom_flags(0o404000).open(path)?;
    if !source.metadata()?.is_file() {
        return Err("snapshot input must be a regular file".into());
    }
    let mut bytes = Vec::new();
    source.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err("snapshot input exceeds size limit".into());
    }
    Ok(bytes)
}


fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn sync_snapshot(directory: &Path) -> io::Result<()> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            sync_snapshot(&entry.path())?;
        } else if kind.is_file() {
            File::open(entry.path())?.sync_all()?;
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected snapshot entry",
            ));
        }
    }
    File::open(directory)?.sync_all()
}

struct SnapshotProof<'a> {
    transcript: &'a str,
    public_key: &'a [u8],
    signature: &'a [u8],
}

fn publish(
    root: &Path,
    repository: &str,
    format: ObjectFormat,
    generation: u64,
    pack_bytes: &[u8],
    refs: &str,
    head: &str,
    proof: SnapshotProof<'_>,
    verify_commits: impl FnOnce(Option<u64>, u64, &Path, &str) -> Result<Option<[u8; 32]>>,
) -> Result<()> {
    // The offline owner supplies a private root. An OS file lock releases on exit,
    // including after a terminated validator.
    let root = std::path::absolute(root)?;
    if fs::canonicalize(&root)? != root || !fs::metadata(&root)?.is_dir() {
        return Err("mirror export must be an existing canonical directory".into());
    }
    let publisher = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(root.join("publisher.lock"))?;
    #[cfg(test)]
    recovery_tests::observe_publisher_contention(&publisher);
    publisher.lock()?;
    // Retain partial candidates and use a fresh generation on retry.
    let active = active_generation(&root, repository, format)?;
    if generation == 0 || active.is_some_and(|active| generation <= active) {
        return Err("generation must advance".into());
    }
    let head = head.strip_suffix('\n').ok_or("missing HEAD line ending")?;
    let head = FullRefName::parse(head).map_err(|_| "invalid symbolic HEAD")?;
    if !head.as_str().starts_with("refs/heads/") {
        return Err("HEAD must name a branch".into());
    }

    if !refs.ends_with('\n') || refs.contains('\r') {
        return Err("mirror refs must have canonical LF line endings".into());
    }
    let mut tips = Vec::new();
    let mut packed_refs = String::new();
    let mut info_refs = String::new();
    let mut head_found = false;
    let mut previous = "";
    for line in refs.lines() {
        let (name, hex) = line.split_once(' ').ok_or("invalid ref row")?;
        let reference = FullRefName::parse(name).map_err(|_| "invalid ref name")?;
        if name <= previous || name.starts_with("refs/replace/") {
            return Err("refs must be sorted, distinct and exclude replacements".into());
        }
        previous = name;
        let id = ObjectId::parse_for(format, hex)
            .filter(|id| !id.is_zero())
            .ok_or("invalid mirror ref object ID")?;
        if id.to_hex().as_str() != hex {
            return Err("noncanonical mirror ref object ID".into());
        }
        if reference == head {
            head_found = true;
        }
        if name.starts_with("refs/heads/") && !tips.contains(&id) {
            if tips.len() == 4096 {
                return Err("too many mirror branch tips".into());
            }
            tips.push(id);
        }
        use std::fmt::Write as _;
        writeln!(packed_refs, "{hex} {name}")?;
        writeln!(info_refs, "{hex}\t{name}")?;
    }
    if !head_found {
        return Err("invalid snapshot branch inventory".into());
    }

    let candidate = root.join(format!("candidate-{generation}"));
    fs::DirBuilder::new().mode(0o700).create(&candidate)?;
    let candidate_name = candidate.to_str().ok_or("non-UTF-8 snapshot path")?;
    let repo = Repository::init_with_format(candidate_name, format)?;
    let scratch = candidate.join("scratch");
    let staged = candidate.join("input.pack");
    write_new(&staged, pack_bytes)?;
    let installed = repo.import_pack_file_validated_commit_tips(
        staged.to_str().ok_or("non-UTF-8 staged pack path")?,
        scratch.to_str().ok_or("non-UTF-8 scratch path")?,
        &tips,
        FetchPackLimits::production(MAX_PACK_BYTES)?,
    )?;
    let git = candidate.join(".git");
    fs::write(git.join("HEAD"), format!("ref: {}\n", head.as_str()))?;
    write_new(&git.join("packed-refs"), packed_refs.as_bytes())?;
    Repository::check_ref_graph_at(candidate_name, false)?;
    write_new(&git.join("info/refs"), info_refs.as_bytes())?;
    if format == ObjectFormat::Sha1
        && installed.contains(&ObjectId::parse_for(format, EMPTY_TREE).expect("canonical SHA-1 tree"))
    {
        // Stock Git can skip fetching the loose empty tree. Make the first
        // missing commit use the static pack fallback, which carries the tree.
        let mut expanded = SHA1_STATIC_INDEX_EXPANDED_BYTES;
        let (_, entries) = parse_pack_with_index_bounded(pack_bytes, format, &mut expanded)?;
        let checksum =
            ObjectId::from_bytes(format, &pack_bytes[pack_bytes.len() - format.hash_len()..])
                .ok_or("missing pack checksum")?;
        let name = format!("pack-{}", checksum.to_hex());
        let index = build_pack_index_v2(format, &entries, checksum)
            .map_err(|error| format!("pack index: {error:?}"))?;
        fs::rename(&staged, git.join(format!("objects/pack/{name}.pack")))?;
        write_new(&git.join(format!("objects/pack/{name}.idx")), &index)?;
        write_new(
            &git.join("objects/info/packs"),
            format!("P {name}.pack\n\n").as_bytes(),
        )?;
    } else {
        fs::remove_file(staged)?;
        write_new(&git.join("objects/info/packs"), b"")?;
    }

    let published = root.join(format!("snapshot-{generation}"));
    if published.exists() {
        return Err("snapshot generation already exists".into());
    }
    write_new(&candidate.join("verified.snapshot"), proof.transcript.as_bytes())?;
    write_new(&candidate.join("verified.snapshot.key"), proof.public_key)?;
    write_new(&candidate.join("verified.snapshot.sig"), proof.signature)?;
    if let Some(frontier) = verify_commits(active, generation, &candidate, proof.transcript)? {
        #[cfg(test)]
        recovery_tests::stop_at("before-receipt");
        write_new(&candidate.join(mrml_gitd::MIRROR_FRONTIER_FILE), &frontier)?;
        #[cfg(test)]
        recovery_tests::stop_at("receipt-synced");
    }
    sync_snapshot(&candidate)?;
    let store = File::open(&root)?;
    fs::rename(candidate, &published)?;
    fs::set_permissions(&published, fs::Permissions::from_mode(0o755))?;
    File::open(&published)?.sync_all()?;
    // Persist the generation name before making it reachable through active.
    store.sync_all()?;
    #[cfg(test)]
    recovery_tests::stop_at("snapshot-synced");
    let pending = root.join(format!("pending-{generation}"));
    write_new(&pending, format!("{generation}\n").as_bytes())?;
    #[cfg(test)]
    recovery_tests::stop_at("pending-synced");
    fs::rename(pending, root.join("active"))?;
    #[cfg(test)]
    recovery_tests::stop_at("active-renamed");
    store.sync_all().map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("active pointer replaced; final directory sync failed: {error}"),
        )
    })?;
    #[cfg(test)]
    recovery_tests::stop_at("active-synced");
    Ok(())
}

#[cfg(test)]
#[path = "mirror_recovery_tests.rs"]
mod recovery_tests;

#[cfg(test)]
mod tests {
    use super::*;
    const SHA1: ObjectFormat = ObjectFormat::Sha1;
    use mrml_git_core::{ObjectKind, PackObject, encode_pack_with_format, hash_object};
    use mrml_openpgp::{
        DigestAlgorithm, MAX_OPENPGP_PUBLIC_KEY_BYTES, MAX_OPENPGP_SIGNATURE_BYTES,
        SigningKeyV6, sign_detached_v6_ascii_with_salt,
    };

    #[test]
    fn rejects_mismatched_signature_without_replacing_active_snapshot() {
        let root = std::env::temp_dir().join(format!("mrml-gitd-ingest-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let export = root.join("export");
        fs::create_dir(&export).unwrap();
        let pack_file = root.join("pack");
        let refs_file = root.join("refs");
        let head_file = root.join("head");
        let sig_file = root.join("sig");
        let head = "refs/heads/main\n";
        let tree = hash_object(SHA1, ObjectKind::Tree, b"");
        let commit = format!(
            "tree {}\nauthor Test <fixture@example.invalid> 1 +0000\ncommitter Test <fixture@example.invalid> 1 +0000\n\nMirror fixture\n",
            tree.to_hex()
        );
        let tip = hash_object(SHA1, ObjectKind::Commit, commit.as_bytes());
        let pack = encode_pack_with_format(
            &[
                PackObject { id: tree, kind: ObjectKind::Tree, contents: [].into() },
                PackObject { id: tip, kind: ObjectKind::Commit, contents: commit.bytes().collect() },
            ],
            SHA1,
        ).unwrap();
        let refs = format!("refs/heads/main {}\n", tip.to_hex());
        fs::write(&pack_file, &pack[..]).unwrap();
        fs::write(&refs_file, &refs).unwrap();
        fs::write(&head_file, head).unwrap();

        let now = mrml_runtime::unix_time_seconds().unwrap() - 1;
        let signer = SigningKeyV6::from_seed([7; 32], now as u32).unwrap();
        let mut public = vec![0; MAX_OPENPGP_PUBLIC_KEY_BYTES];
        let public_len = signer.public_key().encode_ascii(&mut public).unwrap();
        let mut signature = vec![0; MAX_OPENPGP_SIGNATURE_BYTES];
        let size = sign_detached_v6_ascii_with_salt(
            &signer, transcript("owner/mirror", SHA1, 1, &pack, &refs, head).as_bytes(),
            DigestAlgorithm::Sha256, now, &[8; 16], &mut signature,
        ).unwrap();
        fs::write(&sig_file, &signature[..size]).unwrap();
        let run = |generation| {
            ingest(&export, "owner/mirror", SHA1, generation, &pack_file, &refs_file, &head_file,
                &public[..public_len], &sig_file, |_, _, _, _| Ok(None))
        };
        run(1).unwrap();
        let before = fs::read(export.join("active")).unwrap();
        assert!(run(2).is_err());
        assert_eq!(fs::read(export.join("active")).unwrap(), before);
        assert_eq!(active_generation(&export, "owner/mirror", SHA1).unwrap(), Some(1));
        assert!(!export.join("candidate-2").exists());
        fs::remove_dir_all(root).unwrap();
    }
}
