use super::*;
use mrml_gitd::check_snapshot_ref_inventory;
use std::fmt::Write as _;
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::Command;

const CHILD: &str = "MRML_GITD_OFFLINE_REOPEN_ROOT";
const PIN: &str = "MRML_GITD_OFFLINE_REOPEN_PIN";
pub(super) const PACK_BOUND: u64 = 64 * 1024;
const INDEX_BOUND: u64 = 64 * 1024;

pub(super) fn run_child_if_requested() -> bool {
    let Some(root) = std::env::var_os(CHILD) else {
        return false;
    };
    let root = PathBuf::from(root);
    let pin = std::env::var(PIN).unwrap();
    let pin = ObjectId::parse_for(ObjectFormat::Sha256, &pin).unwrap();
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let case = root.join(format.name());
        let valid = case.join("selected");
        let scratch_repo = case.join("private-reopen");
        let repository =
            Repository::init_with_format(scratch_repo.to_str().unwrap(), format).unwrap();
        let scratch = scratch_repo.join("scratch");
        let read = |name, generation, pack, index| {
            reopen_selected(
                &case.join(name),
                &repository,
                &scratch,
                pin.as_bytes(),
                generation,
                pack,
                index,
            )
        };

        let selected = read("selected", 2, PACK_BOUND, INDEX_BOUND).unwrap();
        assert_eq!(selected.head, "refs/heads/main");
        assert_eq!(selected.refs, 4);
        for (name, generation, pack, index, error) in [
            (
                "selected",
                2,
                1,
                INDEX_BOUND,
                "fixture file exceeds reopen budget",
            ),
            (
                "selected",
                2,
                PACK_BOUND,
                1,
                "fixture file exceeds reopen budget",
            ),
            (
                "wrong-index",
                2,
                PACK_BOUND,
                INDEX_BOUND,
                "retained pack index differs from validated pack",
            ),
            (
                "wrong-refs",
                2,
                PACK_BOUND,
                INDEX_BOUND,
                "snapshot ref or HEAD digest mismatch",
            ),
            (
                "wrong-pack",
                2,
                PACK_BOUND,
                INDEX_BOUND,
                "retained pack differs from the signed statement",
            ),
            (
                "kept-selected",
                2,
                PACK_BOUND,
                INDEX_BOUND,
                "requested snapshot is not the published selection",
            ),
            (
                "unpublished",
                2,
                PACK_BOUND,
                INDEX_BOUND,
                "no published fixture selection",
            ),
        ] {
            assert_eq!(
                read(name, generation, pack, index)
                    .err()
                    .unwrap()
                    .to_string(),
                error
            );
            assert!(!scratch.exists());
        }
        let wrong_pin = reopen_selected(
            &valid,
            &repository,
            &scratch,
            &[0; 32],
            2,
            PACK_BOUND,
            INDEX_BOUND,
        )
        .err()
        .unwrap();
        assert_eq!(
            wrong_pin.to_string(),
            "retained key does not match fixture pin"
        );
        let prior = read("kept-selected", 1, PACK_BOUND, INDEX_BOUND).unwrap();
        assert_eq!(prior.refs, 1);
        assert!(!scratch.exists());
        assert!(repository.read_object(selected.tip).is_err());
        assert!(repository.read_object(prior.tip).is_err());
        assert_eq!(fs::read(valid.join("active")).unwrap(), b"2\n");
        assert_eq!(fs::read(case.join("kept-selected/active")).unwrap(), b"1\n");
        assert!(!case.join("unpublished/active").exists());
        for reopened in [prior, selected] {
            println!(
                "offline-reopened {} {} {} {}",
                format.name(),
                reopened.generation,
                reopened.tip,
                reopened.checksum
            );
        }
    }
    true
}

pub(super) fn run_parent(root: &Path, public: &[u8], expected: &[String]) -> Result<()> {
    let pin = ObjectId::Sha256(Sha256::digest(public));
    let mut child = Command::new(std::env::current_exe()?);
    let output = child
        .args([
            "--exact",
            "signed_graph_refusal_keeps_the_previous_fixture_selection",
            "--nocapture",
        ])
        .env(CHILD, root)
        .env(PIN, pin.to_hex().as_str())
        .output()?;
    let text = String::from_utf8(output.stdout)?;
    if !output.status.success() {
        return Err(format!(
            "offline reopen process failed\n{text}\n{}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    let exact: Vec<_> = text
        .lines()
        .filter(|line| line.starts_with("offline-reopened "))
        .collect();
    assert!(exact.into_iter().eq(expected.iter().map(String::as_str)));
    Ok(())
}

pub(super) struct Material<'a> {
    pub statement: &'a str,
    pub key: &'a [u8],
    pub signature: &'a [u8],
    pub head: &'a FullRefName,
    pub refs: &'a [(FullRefName, ObjectId)],
    pub checksum: ObjectId,
    pub index: &'a [u8],
}

pub(super) fn prepare_case(root: &Path, selected: Option<u64>) -> Result<()> {
    fs::DirBuilder::new().mode(0o700).create(root)?;
    if let Some(generation) = selected {
        write_readonly(&root.join("active"), format!("{generation}\n").as_bytes())?;
    }
    Ok(())
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct FileWitness {
    bytes: Vec<u8>,
    identity: (u64, u64),
    timestamps: [i64; 4],
}

pub(super) fn selection_witness(root: &Path, generation: u64) -> Result<Vec<FileWitness>> {
    let git = root.join(format!("snapshot-{generation}/.git"));
    [
        root.join("active"),
        git.join("HEAD"),
        git.join("packed-refs"),
    ]
    .into_iter()
    .map(|path| {
        let metadata = fs::metadata(&path)?;
        Ok(FileWitness {
            bytes: fs::read(path)?,
            identity: (metadata.dev(), metadata.ino()),
            timestamps: [
                metadata.mtime(),
                metadata.mtime_nsec(),
                metadata.ctime(),
                metadata.ctime_nsec(),
            ],
        })
    })
    .collect()
}

pub(super) fn retain_candidate(
    root: &Path,
    generation: u64,
    material: &Material<'_>,
    pack: &mut File,
    max_pack: u64,
) -> Result<()> {
    let snapshot = root.join(format!("snapshot-{generation}"));
    fs::DirBuilder::new().mode(0o700).create(&snapshot)?;
    let result = write_candidate(&snapshot, material, pack, max_pack);
    if result.is_err() {
        fs::remove_dir_all(&snapshot)?;
    }
    result
}

fn write_candidate(
    snapshot: &Path,
    material: &Material<'_>,
    pack: &mut File,
    max_pack: u64,
) -> Result<()> {
    if material.index.len() as u64 > INDEX_BOUND {
        return Err("checked index exceeds retention budget".into());
    }
    let git = snapshot.join(".git");
    fs::create_dir_all(git.join("objects/pack"))?;
    fs::create_dir_all(git.join("objects/info"))?;
    fs::create_dir_all(git.join("info"))?;
    let stem = format!("pack-{}", material.checksum);
    let mut packed = String::new();
    let mut info = String::new();
    for (name, id) in material.refs {
        writeln!(packed, "{id} {}", name.as_str())?;
        writeln!(info, "{id}\t{}", name.as_str())?;
    }
    for (path, bytes) in [
        (
            snapshot.join("verified.snapshot"),
            material.statement.as_bytes(),
        ),
        (snapshot.join("verified.snapshot.key"), material.key),
        (snapshot.join("verified.snapshot.sig"), material.signature),
        (
            git.join("HEAD"),
            format!("ref: {}\n", material.head.as_str()).as_bytes(),
        ),
        (git.join("packed-refs"), packed.as_bytes()),
        (git.join("info/refs"), info.as_bytes()),
        (
            git.join("objects/info/packs"),
            format!("P {stem}.pack\n\n").as_bytes(),
        ),
        (git.join(format!("objects/pack/{stem}.idx")), material.index),
    ] {
        write_readonly(&path, bytes)?;
    }

    if pack.len()? > max_pack {
        return Err("checked pack exceeds retention budget".into());
    }
    pack.seek(0)?;
    let mut output = create_readonly(&git.join(format!("objects/pack/{stem}.pack")))?;
    let mut remaining = max_pack;
    let mut bytes = [0; 8192];
    loop {
        let size = pack.read(&mut bytes)?;
        if size == 0 {
            break;
        }
        remaining = remaining
            .checked_sub(size as u64)
            .ok_or("checked pack exceeds retention budget")?;
        output.write_all(&bytes[..size])?;
    }
    output.sync_all()?;
    Ok(())
}

fn create_readonly(path: &Path) -> Result<fs::File> {
    Ok(fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(path)?)
}

fn write_readonly(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = create_readonly(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn open_bounded(directory: &DirectoryCapability, name: &str, limit: u64) -> Result<File> {
    let file = directory
        .try_open_regular(name)?
        .ok_or("missing retained fixture file")?;
    let metadata = file.metadata()?;
    if metadata.links != 1 || metadata.mode & 0o222 != 0 {
        return Err("retained fixture file must be single-link and read-only".into());
    }
    if file.len()? > limit {
        return Err("fixture file exceeds reopen budget".into());
    }
    Ok(file)
}

fn read_bounded(directory: &DirectoryCapability, name: &str, limit: u64) -> Result<Vec<u8>> {
    let mut file = open_bounded(directory, name, limit)?;
    let length = file.len()?;
    if length > limit {
        return Err("fixture file exceeds reopen budget".into());
    }
    let mut bytes = vec![0; length as usize];
    file.read_exact(&mut bytes)?;
    if file.read(&mut [0])? != 0 {
        return Err("retained fixture file changed while reading".into());
    }
    Ok(bytes)
}

struct Reopened {
    generation: u64,
    head: String,
    tip: ObjectId,
    refs: usize,
    checksum: ObjectId,
}

fn reopen_selected(
    root: &Path,
    repository: &Repository,
    scratch: &Path,
    pinned_key_sha256: &[u8],
    expected_generation: u64,
    max_pack: u64,
    max_index: u64,
) -> Result<Reopened> {
    let format = repository.object_format();
    let root = DirectoryCapability::open_root(root.to_str().ok_or("invalid reopen fixture root")?)?;
    if root.try_open_regular("active")?.is_none() {
        return Err("no published fixture selection".into());
    }
    let active = read_bounded(&root, "active", 21)?;
    let generation: u64 = std::str::from_utf8(&active)?
        .strip_suffix('\n')
        .ok_or("invalid selected fixture generation")?
        .parse()?;
    if generation == 0 || active != format!("{generation}\n").as_bytes() {
        return Err("invalid selected fixture generation".into());
    }
    if generation != expected_generation {
        return Err("requested snapshot is not the published selection".into());
    }
    let name = format!("snapshot-{generation}");
    let snapshot = root.open_directory(&name)?;
    let statement = String::from_utf8(read_bounded(&snapshot, "verified.snapshot", 2048)?)?;
    let key = read_bounded(
        &snapshot,
        "verified.snapshot.key",
        MAX_OPENPGP_PUBLIC_KEY_BYTES as u64,
    )?;
    let signature = read_bounded(
        &snapshot,
        "verified.snapshot.sig",
        MAX_OPENPGP_SIGNATURE_BYTES as u64,
    )?;
    if Sha256::digest(&key).as_slice() != pinned_key_sha256 {
        return Err("retained key does not match fixture pin".into());
    }
    verify_snapshot_statement(statement.as_bytes(), &key, &signature)?;

    let (head, refs) =
        check_snapshot_ref_inventory(REPOSITORY, &snapshot, generation, format, &statement)?;
    let head = head.as_str();
    let git = snapshot.open_directory(".git")?;
    let mut source = String::new();
    let mut packed = String::new();
    let mut info = String::new();
    let mut roots = Vec::new();
    for (name, id) in &refs {
        writeln!(source, "{} {id}", name.as_str())?;
        writeln!(packed, "{id} {}", name.as_str())?;
        writeln!(info, "{id}\t{}", name.as_str())?;
        roots.push((FullRefName::parse(name.as_str())?, *id));
    }
    let canonical_head = format!("{head}\n");
    let (_, tip) = roots
        .iter()
        .find(|(name, _)| name.as_str() == head)
        .ok_or("selected fixture HEAD has no ref")?;
    let tip = *tip;
    if !head.starts_with("refs/heads/")
        || read_bounded(&git, "HEAD", 4096)? != format!("ref: {canonical_head}").as_bytes()
        || read_bounded(&git, "packed-refs", 1024 * 1024)? != packed.as_bytes()
        || read_bounded(&git, "info/refs", 1024 * 1024)? != info.as_bytes()
    {
        return Err("retained refs differ from canonical signed inventory".into());
    }

    let listing = String::from_utf8(read_bounded(&git, "objects/info/packs", 128)?)?;
    let hex = listing
        .strip_prefix("P pack-")
        .and_then(|s| s.strip_suffix(".pack\n\n"))
        .ok_or("invalid retained pack listing")?;
    let listed = ObjectId::parse_for(format, hex)
        .filter(|id| !id.is_zero() && id.to_hex().as_str() == hex)
        .ok_or("invalid retained pack name")?;
    let pack_dir = git.open_directory("objects/pack")?;
    let mut pack = open_bounded(&pack_dir, &format!("pack-{listed}.pack"), max_pack)?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 8192];
    let mut remaining = max_pack;
    loop {
        let count = pack.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        remaining = remaining
            .checked_sub(count as u64)
            .ok_or("fixture pack exceeded reopen budget")?;
        hash.update(&buffer[..count]);
    }
    if snapshot_statement_for_digest(
        REPOSITORY,
        format,
        generation,
        hash.finalize(),
        &source,
        &canonical_head,
    ) != statement
    {
        return Err("retained pack differs from the signed statement".into());
    }
    let index = read_bounded(&pack_dir, &format!("pack-{listed}.idx"), max_index)?;
    pack.seek(0)?;
    let (checked, _) = repository.validate_fixture_pack_graph(
        pack,
        scratch.to_str().ok_or("invalid reopen scratch path")?,
        &roots,
        FetchPackLimits {
            max_pack_bytes: max_pack,
            max_objects: 32,
            max_expanded_bytes: 128 * 1024,
            max_individual_bytes: 32 * 1024,
            max_work_units: 6 * PACK_BOUND,
        },
        FixtureGraphLimits {
            objects: 32,
            frontier: 16,
            bytes: 32 * 1024,
        },
    )?;
    let (_, checksum, _, canonical, _) = checked.into_parts();
    if checksum != listed || &canonical[..] != index.as_slice() {
        return Err("retained pack index differs from validated pack".into());
    }
    let before = snapshot.metadata()?;
    let after = root.open_directory(&name)?.metadata()?;
    if read_bounded(&root, "active", 21)? != active
        || (before.device, before.inode) != (after.device, after.inode)
    {
        return Err("selected fixture changed during reopen".into());
    }
    Ok(Reopened {
        generation,
        head: head.into(),
        tip,
        refs: roots.len(),
        checksum,
    })
}
