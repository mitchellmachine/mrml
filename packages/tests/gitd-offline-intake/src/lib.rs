#![cfg(test)]

mod reopen;

struct OwnedRoot(PathBuf);
impl Drop for OwnedRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

use mrml_crypto::Sha256;
use mrml_git::{
    FetchPackLimits, FixtureGraphLimits, FixtureGraphWork, FullRefName, Repository, RepositoryError,
};
use mrml_git_core::{
    ObjectFormat, ObjectId, ObjectKind, PackObject, encode_pack_with_format, hash_object,
    parse_pack_index_v2,
};
use mrml_gitd::{
    parse_snapshot_inventory, snapshot_statement_for_digest, verify_snapshot_statement,
};
use mrml_openpgp::{
    DigestAlgorithm, MAX_OPENPGP_PUBLIC_KEY_BYTES, MAX_OPENPGP_SIGNATURE_BYTES, SigningKeyV6,
    sign_detached_v6_ascii_with_salt,
};
use mrml_runtime::{DirectoryCapability, File};
use std::{fs, io::Read, os::unix::fs::DirBuilderExt, path::PathBuf};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const MAX_PACK: u64 = 16 * 1024 * 1024;
const REPOSITORY: &str = "owner/mirror";
const HEAD: &str = "refs/heads/main\n";
const BRANCH_PREFIX: &str = "refs/heads/main ";

struct StatementInput<'a> {
    repository: &'a str,
    generation: u64,
    format: ObjectFormat,
    refs: &'a str,
    head: &'a str,
}

enum GraphScratch<'a> {
    Directory(&'a str),
    Extents(&'a [(&'a std::path::Path, u64)], &'a [&'a File]),
}

struct AuthenticatedStage {
    statement: String,
    format: ObjectFormat,
    head: FullRefName,
    refs: Vec<(FullRefName, ObjectId)>,
    generation: u64,
    pack: File,
}

impl AuthenticatedStage {
    fn verify(
        directory: &DirectoryCapability,
        input: StatementInput<'_>,
        source: impl Read,
        pack_limit: u64,
        pinned_key: &[u8],
        signature: &[u8],
    ) -> Result<Self> {
        if pack_limit == 0
            || pack_limit > MAX_PACK
            || input.generation == 0
            || input.refs.len() > 1024 * 1024
            || input.head.len() > 1024
            || pinned_key.len() > MAX_OPENPGP_PUBLIC_KEY_BYTES
            || signature.len() > MAX_OPENPGP_SIGNATURE_BYTES
        {
            return Err("snapshot input exceeds fixture bounds".into());
        }
        let mut pack = stage_pack(directory, source, pack_limit)?;
        let mut hash = Sha256::new();
        let mut buffer = [0; 8192];
        loop {
            let count = pack.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            hash.update(&buffer[..count]);
        }
        let statement = snapshot_statement_for_digest(
            input.repository,
            input.format,
            input.generation,
            hash.finalize(),
            input.refs,
            input.head,
        );
        verify_snapshot_statement(statement.as_bytes(), pinned_key, signature)?;

        let (head, refs) = parse_snapshot_inventory(input.format, input.refs, input.head)?;
        // The restricted Git provider is a separate Rust crate instance.
        let head = FullRefName::parse(head.as_str())?;
        let refs = refs
            .into_iter()
            .map(|(name, id)| Ok((FullRefName::parse(name.as_str())?, id)))
            .collect::<Result<Vec<_>>>()?;
        pack.seek(0)?;
        Ok(Self {
            statement,
            format: input.format,
            head,
            refs,
            generation: input.generation,
            pack,
        })
    }

    fn validate(
        self,
        repository: &Repository,
        scratch: GraphScratch<'_>,
        limits: FetchPackLimits,
        graph: FixtureGraphLimits,
    ) -> Result<GraphEvidence> {
        if repository.object_format() != self.format {
            return Err("authenticated snapshot format mismatch".into());
        }
        let (checked, work) = match scratch {
            GraphScratch::Directory(path) => repository
                .validate_fixture_pack_graph(self.pack, path, &self.refs, limits, graph)?,
            GraphScratch::Extents(file, protected) => repository
                .validate_fixture_pack_graph_with_extents(self.pack, file, protected, &self.refs, limits, graph)?,
        };
        Ok(GraphEvidence {
            statement: self.statement,
            generation: self.generation,
            head: self.head,
            refs: self.refs,
            checked,
            work,
        })
    }
}

struct GraphEvidence {
    statement: String,
    generation: u64,
    head: FullRefName,
    refs: Vec<(FullRefName, ObjectId)>,
    checked: mrml_git::CheckedFilePackImport,
    work: FixtureGraphWork,
}
/// Create a sole link beneath the private stage and discard its name before
/// hashing. Keep only the read descriptor once the owning writer is closed.
fn stage_pack(directory: &DirectoryCapability, source: impl Read, limit: u64) -> Result<File> {
    let mut writer = directory.create_new_file("pack", 0o400)?;
    let outcome = (|| -> Result<File> {
        let mut source = source.take(limit + 1);
        let mut buffer = [0; 8192];
        let mut total = 0u64;
        loop {
            let count = source.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            total += count as u64;
            if total > limit {
                return Err("staged pack exceeds compressed bound".into());
            }
            writer.write_all(&buffer[..count])?;
        }
        writer.sync()?;
        let written = writer.metadata()?;
        drop(writer);
        let reader = directory
            .try_open_regular("pack")?
            .ok_or("missing staged pack")?;
        let opened = reader.metadata()?;
        if (opened.device, opened.inode) != (written.device, written.inode)
            || opened.uid != written.uid
            || opened.mode & 0o777 != 0o400
        {
            return Err("private staged file identity changed".into());
        }
        Ok(reader)
    })();
    let unlink = directory.remove_file("pack");
    let reader = outcome?;
    unlink?;
    if reader.metadata()?.links != 0 {
        return Err("staged pack still has a name".into());
    }
    Ok(reader)
}

#[test]
fn verifies_signed_exact_private_stage_before_checked_import() {
    let path = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("mrml-gitd-offline-intake-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let root = OwnedRoot(path);
    let directory = DirectoryCapability::open_root(root.0.to_str().unwrap()).unwrap();

    // Same deterministic nonproduction publisher and v6 signature protocol
    // as the Gitd mirror recovery fixtures.
    let now = mrml_runtime::unix_time_seconds().unwrap() - 1;
    let signer = SigningKeyV6::from_seed([7; 32], 1_700_000_000).unwrap();
    let mut public = vec![0; MAX_OPENPGP_PUBLIC_KEY_BYTES];
    let size = signer.public_key().encode_ascii(&mut public).unwrap();
    public.truncate(size);

    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let tree = hash_object(format, ObjectKind::Tree, b"");
        let commit = |message| {
            format!(
                "tree {}\nauthor Fixture <fixture@example.invalid> 1 +0000\ncommitter Fixture <fixture@example.invalid> 1 +0000\n\n{message}\n",
                tree.to_hex(),
            )
        };
        let encode = |message| {
            let commit = commit(message);
            let tip = hash_object(format, ObjectKind::Commit, commit.as_bytes());
            let pack = encode_pack_with_format(
                &[
                    PackObject {
                        id: tree,
                        kind: ObjectKind::Tree,
                        contents: [].into(),
                    },
                    PackObject {
                        id: tip,
                        kind: ObjectKind::Commit,
                        contents: commit.bytes().collect(),
                    },
                ],
                format,
            )
            .unwrap();
            (tip, pack)
        };
        let (tip, pack) = encode("signed fixture");
        let (_, different_pack) = encode("other fixture");
        let refs = format!("{BRANCH_PREFIX}{}\n", tip.to_hex());
        let changed_refs = refs.replace("main", "other");
        let statement = snapshot_statement_for_digest(
            REPOSITORY,
            format,
            1,
            Sha256::digest(&pack),
            &refs,
            HEAD,
        );
        let mut signature = vec![0; MAX_OPENPGP_SIGNATURE_BYTES];
        let size = sign_detached_v6_ascii_with_salt(
            &signer,
            statement.as_bytes(),
            DigestAlgorithm::Sha256,
            now,
            &[8; 16],
            &mut signature,
        )
        .unwrap();
        signature.truncate(size);
        let target = root.0.join(format.name());
        let repository = Repository::init_with_format(target.to_str().unwrap(), format).unwrap();
        let scratch = root.0.join("scratch");
        let limits = FetchPackLimits::production(pack.len() as u64 + 32).unwrap();
        let other_format = if format == ObjectFormat::Sha1 {
            ObjectFormat::Sha256
        } else {
            ObjectFormat::Sha1
        };
        let calls = std::cell::Cell::new(0);
        let run = |input, bytes: &[u8], limit| {
            let authenticated =
                AuthenticatedStage::verify(&directory, input, bytes, limit, &public, &signature)?;
            calls.set(calls.get() + 1);
            authenticated.validate(
                &repository,
                GraphScratch::Directory(scratch.to_str().unwrap()),
                limits,
                FixtureGraphLimits {
                    objects: 16,
                    frontier: 16,
                    bytes: 8192,
                },
            )
        };
        let input = |repository, generation, format, refs, head| StatementInput {
            repository,
            generation,
            format,
            refs,
            head,
        };

        for (changed, bytes) in [
            (input("owner/other", 1, format, &refs, HEAD), &pack[..]),
            (input(REPOSITORY, 2, format, &refs, HEAD), &pack[..]),
            (input(REPOSITORY, 1, other_format, &refs, HEAD), &pack[..]),
            (input(REPOSITORY, 1, format, &changed_refs, HEAD), &pack[..]),
            (
                input(REPOSITORY, 1, format, &refs, "refs/heads/other\n"),
                &pack[..],
            ),
            (
                input(REPOSITORY, 1, format, &refs, HEAD),
                &different_pack[..],
            ),
        ] {
            let error = run(changed, bytes, limits.max_pack_bytes).err().unwrap();
            assert_eq!(
                error.to_string(),
                "mirror snapshot signature verification failed"
            );
            assert_eq!(calls.get(), 0);
            assert!(!scratch.exists());
            assert!(directory.try_open_regular("pack").unwrap().is_none());
            assert!(repository.read_object(tip).is_err());
        }

        let correct = || input(REPOSITORY, 1, format, &refs, HEAD);
        let too_small = run(correct(), &pack, pack.len() as u64 - 1).err().unwrap();
        assert_eq!(
            too_small.to_string(),
            "staged pack exceeds compressed bound"
        );
        assert_eq!(calls.get(), 0);
        assert!(directory.try_open_regular("pack").unwrap().is_none());

        let evidence = run(correct(), &pack, limits.max_pack_bytes).unwrap();
        assert_eq!(calls.get(), 1);
        assert_eq!(evidence.statement, statement);
        let (checked_format, checksum, installed, index, mut retained) =
            evidence.checked.into_parts();
        assert_eq!(checked_format, format);
        assert_eq!(retained.metadata().unwrap().links, 0);
        let mut actual = vec![0; pack.len()];
        retained.seek(0).unwrap();
        retained.read_exact(&mut actual).unwrap();
        assert_eq!(&actual, &pack[..]);
        let index = parse_pack_index_v2(format, &index, 2).unwrap();
        assert_eq!(index.pack_checksum(), checksum);
        assert!(index.find(tip).is_some());
        assert!(index.find(tree).is_some());
        assert_eq!(installed.len(), 2);
        assert!(repository.read_object(tip).is_err());
        assert!(!scratch.exists());
        assert!(directory.try_open_regular("pack").unwrap().is_none());
    }
}

#[test]
fn signed_graph_refusal_keeps_the_previous_fixture_selection() {
    if reopen::run_child_if_requested() {
        return;
    }
    let path = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("mrml-gitd-offline-graph-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let root = OwnedRoot(path);
    let directory = DirectoryCapability::open_root(root.0.to_str().unwrap()).unwrap();
    let now = mrml_runtime::unix_time_seconds().unwrap() - 1;
    let signer = SigningKeyV6::from_seed([7; 32], 1_700_000_000).unwrap();
    let mut public = vec![0; MAX_OPENPGP_PUBLIC_KEY_BYTES];
    let size = signer.public_key().encode_ascii(&mut public).unwrap();
    public.truncate(size);

    let mut expected_reopen = Vec::new();
    let mut prior_witnesses = Vec::new();
    let sign = |statement: &str| {
        let mut signature = vec![0; MAX_OPENPGP_SIGNATURE_BYTES];
        let size = sign_detached_v6_ascii_with_salt(
            &signer,
            statement.as_bytes(),
            DigestAlgorithm::Sha256,
            now,
            &[8; 16],
            &mut signature,
        )
        .unwrap();
        signature.truncate(size);
        signature
    };

    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let path = root.0.join(format.name());
        let repository = Repository::init_with_format(path.to_str().unwrap(), format).unwrap();
        let scratch = root.0.join("scratch");
        let object = |kind, contents: &[u8]| PackObject {
            id: hash_object(format, kind, contents),
            kind,
            contents: contents.iter().copied().collect(),
        };
        let empty = object(ObjectKind::Tree, b"");
        let commit = |tree, parent: Option<ObjectId>| {
            let parent = parent
                .map(|id| format!("parent {}\n", id.to_hex()))
                .unwrap_or_default();
            object(ObjectKind::Commit, format!(
                "tree {tree}\n{parent}author Fixture <fixture@example.invalid> 1 +0000\ncommitter Fixture <fixture@example.invalid> 1 +0000\n\nfixture\n",
            ).as_bytes())
        };
        let first = commit(empty.id, None);
        let blob = object(ObjectKind::Blob, b"second generation\n");
        let mut tree_bytes = b"100644 README\0".to_vec();
        tree_bytes.extend_from_slice(blob.id.as_bytes());
        let tree = object(ObjectKind::Tree, &tree_bytes);
        let second = commit(tree.id, Some(first.id));
        let tag = object(
            ObjectKind::Tag,
            format!(
                "object {}\ntype commit\ntag checkpoint\ntagger Fixture <fixture@example.invalid> 1 +0000\n\nfixture\n",
                second.id,
            )
            .as_bytes(),
        );
        let old_pack = encode_pack_with_format(&[empty.clone(), first.clone()], format).unwrap();
        let old_refs = format!("{BRANCH_PREFIX}{}\n", first.id);
        let new_refs = format!(
            "refs/heads/alias {}\n{BRANCH_PREFIX}{}\nrefs/heads/side {}\nrefs/tags/checkpoint {}\n",
            first.id, second.id, first.id, tag.id
        );
        let new_objects = [
            empty,
            first.clone(),
            blob.clone(),
            tree,
            second.clone(),
            tag.clone(),
        ];
        let new_pack = encode_pack_with_format(&new_objects, format).unwrap();

        let check_with_scratch = |generation, refs: &str, head, pack: &[u8], graph, scratch: GraphScratch<'_>, work| {
            let statement = snapshot_statement_for_digest(
                REPOSITORY,
                format,
                generation,
                Sha256::digest(pack),
                refs,
                head,
            );
            let signature = sign(&statement);
            let mut limits = FetchPackLimits::production(pack.len() as u64 + 32)?;
            if let Some(work) = work {
                limits.max_work_units = work;
            }
            let evidence = AuthenticatedStage::verify(
                &directory,
                StatementInput {
                    repository: REPOSITORY,
                    generation,
                    format,
                    refs,
                    head,
                },
                pack,
                limits.max_pack_bytes,
                &public,
                &signature,
            )?
            .validate(&repository, scratch, limits, graph)?;
            Ok::<_, Box<dyn std::error::Error>>((evidence, signature))
        };

        let check = |generation, refs: &str, head, pack: &[u8], graph| {
            check_with_scratch(
                generation, refs, head, pack, graph, GraphScratch::Directory(scratch.to_str().unwrap()), None,
            )
        };

        let graph = |objects, frontier, bytes| FixtureGraphLimits {
            objects,
            frontier,
            bytes,
        };
        let (mut selected, old_signature) =
            check(1, &old_refs, HEAD, &old_pack, graph(2, 1, 8192)).unwrap();
        let saved_statement = selected.statement.clone();
        for (name, active) in [
            ("kept-selected", Some(1)),
            ("selected", Some(2)),
            ("wrong-index", Some(2)),
            ("wrong-refs", Some(2)),
            ("wrong-pack", Some(2)),
            ("unpublished", None),
        ] {
            reopen::prepare_case(&path.join(name), active).unwrap();
        }
        let kept = path.join("kept-selected");
        let (_, old_checksum, _, old_index, mut old_retained) = selected.checked.into_parts();
        let old_material = reopen::Material {
            statement: &selected.statement,
            key: &public,
            signature: &old_signature,
            head: &selected.head,
            refs: &selected.refs,
            checksum: old_checksum,
            index: &old_index,
        };
        reopen::retain_candidate(
            &kept,
            1,
            &old_material,
            &mut old_retained,
            reopen::PACK_BOUND,
        )
        .unwrap();
        let previous = reopen::selection_witness(&kept, 1).unwrap();
        expected_reopen.push(format!(
            "offline-reopened {} 1 {} {old_checksum}",
            format.name(),
            first.id
        ));
        // A pre-existing loose object must not complete the candidate graph.
        repository
            .write_object(first.kind, &first.contents)
            .unwrap();

        for missing in [first.id, blob.id, tag.id] {
            let incomplete: Vec<_> = new_objects
                .iter()
                .filter(|item| item.id != missing)
                .cloned()
                .collect();
            let pack = encode_pack_with_format(&incomplete, format).unwrap();
            let error = check(2, &new_refs, HEAD, &pack, graph(6, 3, 8192))
                .err()
                .unwrap();
            assert_eq!(
                error.downcast_ref::<RepositoryError>(),
                Some(&RepositoryError::ReferenceMissing)
            );
            assert!(!scratch.exists());
            assert!(directory.try_open_regular("pack").unwrap().is_none());
        }
        let error = check(2, &new_refs, HEAD, &new_pack, graph(5, 3, 8192))
            .err()
            .unwrap();
        assert_eq!(
            error.downcast_ref::<RepositoryError>(),
            Some(&RepositoryError::TooManyFiles)
        );
        assert!(check(2, &new_refs, HEAD, &new_pack, graph(6, 3, 1)).is_err());
        assert!(
            check(
                2,
                &new_refs,
                "refs/heads/missing\n",
                &new_pack,
                graph(6, 3, 8192)
            )
            .is_err()
        );
        assert!(
            check(
                2,
                &format!("{new_refs}{old_refs}"),
                HEAD,
                &new_pack,
                graph(6, 3, 8192)
            )
            .is_err()
        );

        let main_only = format!("{BRANCH_PREFIX}{}\n", second.id);
        let error = check(2, &main_only, HEAD, &new_pack, graph(6, 1, 8192))
            .err()
            .unwrap();
        assert_eq!(
            error.downcast_ref::<RepositoryError>(),
            Some(&RepositoryError::TooManyFiles)
        );
        assert_eq!(selected.generation, 1);
        assert_eq!(selected.statement, saved_statement);
        assert_eq!(selected.refs[0].1, first.id);
        assert!(!scratch.exists());
        assert!(directory.try_open_regular("pack").unwrap().is_none());
        assert!(repository.read_object(second.id).is_err());

        let git = kept.join("snapshot-1/.git");
        let old_pack_path = git.join(format!("objects/pack/pack-{old_checksum}.pack"));
        let old_index_path = git.join(format!("objects/pack/pack-{old_checksum}.idx"));
        let protected: Vec<File> = [kept.join("active"), git.join("HEAD"), old_pack_path, old_index_path]
            .iter().map(|file| File::open_regular(file.to_str().unwrap()).unwrap()).collect();
        let protected: Vec<_> = protected.iter().collect();
        let extent_paths = [path.join("scratch-extents-0"), path.join("scratch-extents-1")];
        let check_extents = |capacities: &[u64], work, graph_work| {
            let slots: Vec<_> = extent_paths.iter().map(PathBuf::as_path)
                .zip(capacities.iter().copied()).collect();
            let result = check_with_scratch(
                2, &new_refs, HEAD, &new_pack, graph(6, 3, graph_work), GraphScratch::Extents(&slots, &protected), work,
            );
            for &(member, capacity) in &slots {
                use std::os::unix::fs::MetadataExt;
                let metadata = fs::metadata(member).unwrap();
                assert_eq!(metadata.len(), capacity);
                // Supplemental evidence. Admission comes from fallocate on
                // the held descriptor, never from this aggregate counter.
                assert!(metadata.blocks().checked_mul(512).unwrap() >= capacity);
                fs::remove_file(member).unwrap();
                assert!(!member.exists());
            }
            result
        };
        let (directory_result, _) = check(2, &new_refs, HEAD, &new_pack, graph(6, 3, 8192)).unwrap();
        assert_eq!(directory_result.work.delta_objects, 1);
        let scratch_cost = |object: &PackObject| {
            let size = object.contents.len();
            let hash_header = format!("{} {size}\0", object.kind.name());
            (1 + 2 * size + hash_header.len()) as u64
        };
        // The later commit is the only delta and its base is the earlier commit.
        let decoder_work = directory_result.work.pack_work_units + scratch_cost(&first);
        let graph_work = new_objects.iter().map(scratch_cost).sum::<u64>();
        drop(directory_result);

        // The empty tree and first commit fill slot 0 exactly. The remaining
        // objects, including the reconstructed second commit, use slot 1.
        let split = first.contents.len() as u64 + 2;
        let scratch_bytes: u64 = new_objects.iter().map(|obj| obj.contents.len() as u64 + 1).sum();
        let pool = [split, scratch_bytes - split];
        for (capacities, decoder, graph) in [
            (&[8][..], Some(decoder_work), graph_work),
            (&pool[..], Some(decoder_work - 1), graph_work),
            (&pool[..], Some(decoder_work), graph_work - 1),
        ] {
            let error = check_extents(capacities, decoder, graph).err().unwrap();
            assert!(matches!(
                error.downcast_ref::<RepositoryError>(),
                Some(RepositoryError::Pack(mrml_git::PackError::TooLarge))
            ));
            assert_eq!(reopen::selection_witness(&kept, 1).unwrap(), previous);
        }

        let (candidate, signature) = check_extents(&pool, Some(decoder_work), graph_work).unwrap();
        assert_eq!(candidate.work.pack_work_units, decoder_work);
        assert_eq!(candidate.work.graph_read_work_units, graph_work);
        selected = candidate;
        assert_eq!(selected.generation, 2);
        assert_eq!(selected.head.as_str(), "refs/heads/main");
        assert_eq!(selected.refs[0].1, first.id);
        assert_eq!(selected.refs[1].1, second.id);
        assert_eq!(selected.refs[2].1, first.id);
        assert_eq!(selected.refs[3].1, tag.id);
        assert_eq!(selected.work.objects, 6);
        assert_eq!(selected.work.peak_frontier, 3);
        assert_eq!(selected.work.links_examined, 9);
        let payload: u64 = new_objects
            .iter()
            .map(|object| object.contents.len() as u64)
            .sum();
        // The shared encoder may select a delta between the two commits.
        // Independently require both encoded passes and all decoded bodies.
        let minimum_pack_work = 2 * new_pack.len() as u64 - format.hash_len() as u64 + payload;
        assert!(selected.work.pack_work_units >= minimum_pack_work);
        if selected.work.delta_objects == 0 {
            assert_eq!(selected.work.pack_work_units, minimum_pack_work);
            assert_eq!(selected.work.delta_instructions, 0);
            assert_eq!(selected.work.largest_delta_program, 0);
            assert_eq!(selected.work.deepest_delta, 0);
        } else {
            assert!(selected.work.pack_work_units > minimum_pack_work);
            assert!(selected.work.delta_instructions >= selected.work.delta_objects);
            assert!(selected.work.largest_delta_program > 0);
            assert!(selected.work.deepest_delta > 0);
        }
        assert_eq!(selected.work.decoded_scratch_bytes, payload + 6);
        assert_eq!(selected.work.graph_payload_bytes, payload);
        let (actual_format, checksum, objects, index_bytes, mut retained) =
            selected.checked.into_parts();
        assert_eq!(actual_format, format);
        assert_eq!(retained.metadata().unwrap().links, 0);
        let index = parse_pack_index_v2(format, &index_bytes, 6).unwrap();
        assert_eq!(index.pack_checksum(), checksum);
        assert_eq!(objects.len(), new_objects.len());
        for item in &new_objects {
            assert!(index.find(item.id).is_some());
        }
        assert!(repository.read_object(second.id).is_err());

        let material = reopen::Material {
            statement: &selected.statement,
            key: &public,
            signature: &signature,
            head: &selected.head,
            refs: &selected.refs,
            checksum,
            index: &index_bytes,
        };
        let mut changed_index = index_bytes.clone();
        let last = changed_index.len() - 1;
        changed_index[last] ^= 1;
        let mut changed_refs = selected.refs.clone();
        changed_refs[0].1 = second.id;
        for name in ["selected", "kept-selected", "unpublished"] {
            reopen::retain_candidate(
                &path.join(name),
                2,
                &material,
                &mut retained,
                reopen::PACK_BOUND,
            )
            .unwrap();
        }
        let over_budget =
            reopen::retain_candidate(&path.join("unpublished"), 3, &material, &mut retained, 1)
                .err()
                .unwrap();
        assert_eq!(
            over_budget.to_string(),
            "checked pack exceeds retention budget"
        );
        assert!(!path.join("unpublished/snapshot-3").exists());
        assert!(!path.join("unpublished/active").exists());

        reopen::retain_candidate(
            &path.join("wrong-index"),
            2,
            &reopen::Material {
                index: &changed_index,
                ..material
            },
            &mut retained,
            reopen::PACK_BOUND,
        )
        .unwrap();
        reopen::retain_candidate(
            &path.join("wrong-refs"),
            2,
            &reopen::Material {
                refs: &changed_refs,
                ..material
            },
            &mut retained,
            reopen::PACK_BOUND,
        )
        .unwrap();
        reopen::retain_candidate(
            &path.join("wrong-pack"),
            2,
            &material,
            &mut old_retained,
            reopen::PACK_BOUND,
        )
        .unwrap();
        assert_eq!(reopen::selection_witness(&kept, 1).unwrap(), previous);
        prior_witnesses.push((kept, previous));
        expected_reopen.push(format!(
            "offline-reopened {} 2 {} {checksum}",
            format.name(),
            second.id
        ));
    }
    reopen::run_parent(&root.0, &public, &expected_reopen).unwrap();
    for (kept, previous) in prior_witnesses {
        assert_eq!(reopen::selection_witness(&kept, 1).unwrap(), previous);
    }
    let scratch_root = root.0.clone();
    drop(root);
    assert!(!scratch_root.exists());
}
