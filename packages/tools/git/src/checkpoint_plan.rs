use super::*;

const MAX_PLAN_ENTRIES: usize = 1024;
const MAX_PLAN_PATH_DEPTH: usize = 16;
const MAX_PLAN_INDEX_BYTES: usize = 2 * 1024 * 1024;
const MAX_PLAN_BYTES: usize = 32 * 1024 * 1024;
const MAX_PLAN_OBJECTS: usize = 4096;

/// Prospective loose object. Contents are the canonical uncompressed payload.
#[derive(Debug)]
pub struct PlannedCheckpointObject {
    pub id: ObjectId,
    pub kind: ObjectKind,
    pub contents: Vector<u8>,
}

/// Data for an observed checkpoint. A plan carries no publication authority.
#[derive(Debug)]
pub struct CheckpointPlan {
    pub head: ObjectId,
    pub staged_tree: ObjectId,
    pub working_tree: ObjectId,
    pub objects: Vector<PlannedCheckpointObject>,
}

#[cfg(windows)]
fn read_linked_metadata(path: &str, limit: usize) -> Result<Vector<u8>, RepositoryError> {
    let file = File::try_open_regular(path)?.ok_or(FileError::OpenFailed)?;
    read_open_file_bounded(file, limit)
}

impl Repository {
    /// Discover a primary checkout or a supported registered Windows linked checkout.
    /// The result is a bounded, unpublished plan based on sequential observations.
    pub fn prepare_checkpoint_at(start: &str) -> Result<Option<CheckpointPlan>, RepositoryError> {
        Self::discover_layout(start, cfg!(windows))?.prepare_checkpoint()
    }

    #[cfg(windows)]
    fn pin_checkpoint_registration(&self, pins: &mut Vector<File>) -> Result<(), RepositoryError> {
        let admin = self.worktree_admin();
        let marker = join_path(&self.worktree, ".git");
        linked_write::pin(&self.worktree, pins)?;
        for path in [
            marker.clone(),
            join_path(admin, "gitdir"),
            join_path(admin, "commondir"),
            join_path(&self.git_dir, "config"),
        ] {
            pins.push(File::try_open_regular(&path)?.ok_or(FileError::OpenFailed)?);
        }
        let (common, registration) = linked_status_directories(&marker)?;
        if common != self.git_dir
            || registration != admin
            || repository_object_format(&common)? != self.object_format
        {
            return Err(RepositoryError::UnsupportedLayout);
        }
        Ok(())
    }

    #[cfg(windows)]
    fn linked_checkpoint_head(
        &self,
        private_head: &[u8],
    ) -> Result<(ObjectId, Option<Vector<u8>>), RepositoryError> {
        let value = core::str::from_utf8(private_head)
            .map_err(|_| RepositoryError::InvalidHead)?
            .trim_end_matches(['\r', '\n']);
        let Some(reference) = value.strip_prefix("ref: ") else {
            let head = ObjectId::parse_for(self.object_format, value)
                .ok_or(RepositoryError::InvalidHead)?;
            return Ok((head, None));
        };
        validate_reference(reference)?;
        if !reference.starts_with("refs/heads/")
            || reference.split('/').count() > MAX_PLAN_PATH_DEPTH
            || !reference.split('/').all(linked_write::ordinary_name)
        {
            return Err(RepositoryError::UnsupportedLayout);
        }
        let mut parent = self.git_dir.clone();
        let mut dirs = Vector::new();
        let mut parts = reference.split('/').peekable();
        while let Some(part) = parts.next() {
            let is_directory = parts.peek().is_some();
            if !read_directory(&parent)?.iter().any(|entry| {
                entry.name == part && entry.is_directory == is_directory && !entry.is_symlink
            }) {
                // Deliberately do not substitute a case alias or a packed reference.
                return Err(RepositoryError::UnsupportedLayout);
            }
            parent = join_path(&parent, part);
            if is_directory {
                dirs.push(File::pin_directory(&parent)?);
            }
        }
        let image = read_linked_metadata(&parent, 4096)?;
        let value = core::str::from_utf8(&image)
            .map_err(|_| RepositoryError::InvalidReference)?
            .trim_end_matches(['\r', '\n']);
        let head = ObjectId::parse_for(self.object_format, value)
            .ok_or(RepositoryError::InvalidReference)?;
        Ok((head, Some(image)))
    }

    /// Read two successive observations and return a bounded, unpublished plan.
    pub fn prepare_checkpoint(&self) -> Result<Option<CheckpointPlan>, RepositoryError> {
        self.prepare_checkpoint_with(|| ())
    }

    fn prepare_checkpoint_with(
        &self,
        between_passes: impl FnOnce(),
    ) -> Result<Option<CheckpointPlan>, RepositoryError> {
        let linked = self.linked_admin.is_some();
        if linked && !cfg!(windows) {
            return Err(RepositoryError::UnsupportedLayout);
        }
        let admin = self.worktree_admin();
        let read_admin = |leaf, limit| {
            let path = join_path(admin, leaf);
            #[cfg(windows)]
            if linked {
                return read_linked_metadata(&path, limit);
            }
            read_open_file_bounded(File::open_regular(&path)?, limit)
        };
        #[cfg(windows)]
        let mut pins = Vector::new();
        #[cfg(windows)]
        {
            linked_write::pin(admin, &mut pins)?;
            if linked {
                self.pin_checkpoint_registration(&mut pins)?;
            }
        }

        let resolve_head =
            |_private_head: &[u8]| -> Result<(ObjectId, Option<Vector<u8>>), RepositoryError> {
                #[cfg(windows)]
                if linked {
                    return self.linked_checkpoint_head(_private_head);
                }
                Ok((self.head()?.ok_or(RepositoryError::ReferenceMissing)?, None))
            };
        let head_bytes = read_admin("HEAD", 4096)?;
        let (head, branch_image) = resolve_head(&head_bytes)?;
        let base_tree = self.read_commit(head)?.tree;
        let index_image = read_admin("index", MAX_PLAN_INDEX_BYTES)?;
        let index = Index::parse_for_update(&index_image, self.object_format, linked)?;
        if index.entries.len() > MAX_PLAN_ENTRIES {
            return Err(RepositoryError::TooManyFiles);
        }
        for entry in &index.entries {
            validate_worktree_path(&entry.path)?;
            if entry.path.split('/').count() > MAX_PLAN_PATH_DEPTH {
                return Err(RepositoryError::TooDeep);
            }
            if entry.stage != 0 || !matches!(entry.mode, 0o100644 | 0o100755) {
                return Err(RepositoryError::UnsupportedFileType);
            }
        }

        let mut plan = CheckpointPlan {
            head,
            staged_tree: base_tree,
            working_tree: base_tree,
            objects: Vector::new(),
        };
        let mut plan_bytes = MAX_PLAN_BYTES;
        let mut record = |kind, contents: Vector<u8>| {
            let id = mrml_git_core::hash_object(self.object_format, kind, &contents);
            if let Some(existing) = plan.objects.iter().find(|object| object.id == id) {
                if existing.kind != kind || existing.contents != contents {
                    return Err(RepositoryError::InvalidHead);
                }
                return Ok(id);
            }
            if plan.objects.len() == MAX_PLAN_OBJECTS {
                return Err(RepositoryError::TooManyFiles);
            }
            plan_bytes = plan_bytes
                .checked_sub(contents.len())
                .ok_or(RepositoryError::FileTooLarge)?;
            plan.objects
                .push(PlannedCheckpointObject { id, kind, contents });
            Ok(id)
        };

        let clean = self.autocrlf_mode()?.0;
        let digest = |data: &[u8]| ObjectFormat::Sha256.hash_bytes(data);
        let mut working = index.clone();
        let mut observations = Vector::new();
        let mut read_budget = MAX_PLAN_BYTES;
        let mut staged_budget = MAX_PLAN_BYTES;
        for entry in &index.entries {
            let staged = self.read_blob(entry.id)?;
            staged_budget = staged_budget
                .checked_sub(staged.len())
                .ok_or(RepositoryError::FileTooLarge)?;
            let data = self.read_tracked_worktree_file(&entry.path, read_budget)?;
            match data {
                Some(data) => {
                    read_budget -= data.len();
                    observations.push(Some(digest(&data)));
                    if data == staged || (clean && clean_worktree_bytes(&data, true) == staged) {
                        continue;
                    }
                    let mut update = entry.clone();
                    update.id = record(ObjectKind::Blob, data)?;
                    working.upsert(update);
                }
                None => {
                    observations.push(None);
                    working.remove(&entry.path);
                }
            }
        }

        plan.staged_tree =
            Self::encode_tree_from_index(&index, &mut |bytes| record(ObjectKind::Tree, bytes))?;
        plan.working_tree =
            Self::encode_tree_from_index(&working, &mut |bytes| record(ObjectKind::Tree, bytes))?;

        between_passes();
        let mut read_budget = MAX_PLAN_BYTES;
        for (entry, expected) in index.entries.iter().zip(observations) {
            let data = self.read_tracked_worktree_file(&entry.path, read_budget)?;
            let observed = data.as_ref().map(|bytes| {
                read_budget -= bytes.len();
                digest(bytes)
            });
            if observed != expected {
                return Err(RepositoryError::CheckpointChanged);
            }
        }
        if read_admin("index", MAX_PLAN_INDEX_BYTES)? != index_image
            || read_admin("HEAD", 4096)? != head_bytes
            || resolve_head(&head_bytes)? != (head, branch_image)
            || self.autocrlf_mode()?.0 != clean
        {
            return Err(RepositoryError::CheckpointChanged);
        }
        Ok((plan.staged_tree != base_tree || plan.working_tree != base_tree).then_some(plan))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mrml_runtime::{create_new_directory, process_id, remove_dir_all, temporary_directory};

    fn fixture(format: ObjectFormat, tag: &str) -> (Text, Repository) {
        let root = join_path(
            &temporary_directory(),
            &mrml_runtime::mrml_format!(
                "mrml-git-checkpoint-plan-{format:?}-{tag}-{}",
                process_id()
            ),
        );
        create_new_directory(&root).unwrap();
        let repo = Repository::init_with_format(&root, format).unwrap();
        create_new_directory(&join_path(&root, "sub")).unwrap();
        write_file(&join_path(&root, "sub/tracked"), b"base").unwrap();
        repo.stage(&[Text::from("sub/tracked")]).unwrap();
        repo.commit("base", "Fixture", "fixture@example.invalid", 1)
            .unwrap();
        (root, repo)
    }

    fn expected_root(format: ObjectFormat, bytes: &[u8]) -> ObjectId {
        let blob = mrml_git_core::hash_object(format, ObjectKind::Blob, bytes);
        let mut subtree = Vector::from(*b"100644 tracked\0");
        subtree.extend(blob.as_bytes().iter().copied());
        let subtree = mrml_git_core::hash_object(format, ObjectKind::Tree, &subtree);
        let mut root = Vector::from(*b"40000 sub\0");
        root.extend(subtree.as_bytes().iter().copied());
        mrml_git_core::hash_object(format, ObjectKind::Tree, &root)
    }

    #[test]
    fn checkpoint_plan_keeps_prospective_objects_in_memory() {
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let (root, repo) = fixture(format, "positive");
            assert!(repo.prepare_checkpoint().unwrap().is_none());
            let file = join_path(&root, "sub/tracked");
            write_file(&file, b"staged").unwrap();
            repo.stage(&[Text::from("sub/tracked")]).unwrap();
            write_file(&file, b"working").unwrap();
            let admin = repo.worktree_admin();
            let index = join_path(admin, "index");
            let index_before = read_file_bounded(&index, MAX_PLAN_INDEX_BYTES).unwrap();
            let objects_before = repo.storage_names(true).unwrap();

            let plan = repo.prepare_checkpoint().unwrap().unwrap();
            assert_eq!(plan.head, repo.head().unwrap().unwrap());
            assert_eq!(plan.staged_tree, expected_root(format, b"staged"));
            assert_eq!(plan.working_tree, expected_root(format, b"working"));
            assert_eq!(plan.objects.len(), 5);
            for object in &plan.objects {
                assert_eq!(
                    object.id,
                    mrml_git_core::hash_object(format, object.kind, &object.contents)
                );
                assert!(!objects_before.0.contains(&object.id));
            }
            assert!(plan.objects.iter().any(|object| {
                object.kind == ObjectKind::Blob && &object.contents[..] == b"working"
            }));
            assert_eq!(repo.storage_names(true).unwrap(), objects_before);
            assert_eq!(
                read_file_bounded(&index, MAX_PLAN_INDEX_BYTES).unwrap(),
                index_before
            );
            assert_eq!(&read_file_bounded(&file, 64).unwrap()[..], b"working");
            assert!(!path_exists(&join_path(admin, "index.lock")));
            assert!(!path_exists(&join_path(admin, "refs/stash")));
            remove_dir_all(&root).unwrap();
        }
    }

    #[test]
    fn checkpoint_plan_refuses_changed_observations_without_writing() {
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            for changed in ["tracked", "index", "HEAD", "branch"] {
                let (root, repo) = fixture(format, changed);
                let file = join_path(&root, "sub/tracked");
                let admin = repo.worktree_admin();
                let index = join_path(admin, "index");
                let head_path = join_path(admin, "HEAD");
                let branch_path = join_path(admin, "refs/heads/main");
                let first = repo.head().unwrap().unwrap();
                write_file(&file, b"next staged").unwrap();
                repo.stage(&[Text::from("sub/tracked")]).unwrap();
                let second = repo
                    .commit("next", "Fixture", "fixture@example.invalid", 2)
                    .unwrap();
                write_file(&file, b"pending").unwrap();
                let objects_before = repo.storage_names(true).unwrap();
                let mut expected_index = read_file_bounded(&index, MAX_PLAN_INDEX_BYTES).unwrap();
                let mut expected_head = read_file_bounded(&head_path, 4096).unwrap();
                let mut expected_branch = read_file_bounded(&branch_path, 4096).unwrap();

                let outcome = repo.prepare_checkpoint_with(|| match changed {
                    "tracked" => write_file(&file, b"interleaved edit").unwrap(),
                    "index" => {
                        let mut edited = repo.index().unwrap();
                        edited.entries[0].mode = 0o100755;
                        expected_index = edited.encode().unwrap();
                        write_file(&index, &expected_index).unwrap();
                    }
                    "HEAD" => {
                        expected_head = second.to_hex().as_bytes().iter().copied().collect();
                        write_file(&head_path, &expected_head).unwrap();
                    }
                    "branch" => {
                        expected_branch = first.to_hex().as_bytes().iter().copied().collect();
                        write_file(&branch_path, &expected_branch).unwrap();
                    }
                    _ => unreachable!(),
                });

                assert!(
                    matches!(outcome, Err(RepositoryError::CheckpointChanged)),
                    "{format:?} {changed}: {outcome:?}"
                );
                assert_eq!(repo.storage_names(true).unwrap(), objects_before);
                assert_eq!(
                    read_file_bounded(&index, MAX_PLAN_INDEX_BYTES).unwrap(),
                    expected_index
                );
                assert_eq!(read_file_bounded(&head_path, 4096).unwrap(), expected_head);
                assert_eq!(
                    read_file_bounded(&branch_path, 4096).unwrap(),
                    expected_branch
                );
                assert!(!path_exists(&join_path(admin, "index.lock")));
                assert!(!path_exists(&join_path(admin, "refs/stash")));
                remove_dir_all(&root).unwrap();
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn linked_checkpoint_plan_uses_private_checkout_and_refuses_changes() {
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            for change in ["none", "tracked", "index", "HEAD", "branch"] {
                let (root, primary) = fixture(format, change);
                let linked_head = primary.head().unwrap().unwrap();
                let linked_index = primary.index().unwrap().encode().unwrap();
                let primary_file = join_path(&root, "sub/tracked");
                write_file(&primary_file, b"primary commit").unwrap();
                primary.stage(&[Text::from("sub/tracked")]).unwrap();
                let primary_head = primary
                    .commit("primary", "Fixture", "fixture@example.invalid", 2)
                    .unwrap();
                write_file(&primary_file, b"primary working").unwrap();
                let primary_index = join_path(primary.worktree_admin(), "index");
                let primary_index_before =
                    read_file_bounded(&primary_index, MAX_PLAN_INDEX_BYTES).unwrap();

                let checkout = join_path(&root, "linked checkout");
                let admin = join_path(&primary.git_dir, "worktrees/secondary");
                create_dir_all(&join_path(&checkout, "sub")).unwrap();
                create_dir_all(&admin).unwrap();
                let marker = join_path(&checkout, ".git");
                write_file(
                    &marker,
                    mrml_runtime::mrml_format!("gitdir: {admin}\n").as_bytes(),
                )
                .unwrap();
                write_file(&join_path(&admin, "gitdir"), marker.as_bytes()).unwrap();
                write_file(&join_path(&admin, "commondir"), b"../..\n").unwrap();

                let index = join_path(&admin, "index");
                let head = join_path(&admin, "HEAD");
                let branch = join_path(&primary.git_dir, "refs/heads/secondary");
                let tracked = join_path(&checkout, "sub/tracked");
                let mut expected_index = linked_index;
                let mut expected_head = Vector::from(*b"ref: refs/heads/secondary\n");
                let mut expected_branch: Vector<u8> =
                    linked_head.to_hex().as_bytes().iter().copied().collect();
                let mut expected_tracked = &b"linked working"[..];
                write_file(&index, &expected_index).unwrap();
                write_file(&head, &expected_head).unwrap();
                write_file(&branch, &expected_branch).unwrap();
                write_file(&tracked, expected_tracked).unwrap();
                let objects = primary.storage_names(true).unwrap();

                if change == "none" {
                    let plan = Repository::prepare_checkpoint_at(&checkout)
                        .unwrap()
                        .unwrap();
                    assert_eq!(plan.head, linked_head);
                    assert_eq!(plan.staged_tree, expected_root(format, b"base"));
                    assert_eq!(plan.working_tree, expected_root(format, expected_tracked));
                    assert!(plan.objects.iter().any(|object| {
                        object.kind == ObjectKind::Blob && &object.contents[..] == expected_tracked
                    }));
                } else {
                    let linked = Repository::discover_layout(&checkout, true).unwrap();
                    let result = linked.prepare_checkpoint_with(|| match change {
                        "tracked" => {
                            expected_tracked = b"interleaved edit";
                            write_file(&tracked, expected_tracked).unwrap();
                        }
                        "index" => {
                            let mut edited = linked.index().unwrap();
                            edited.entries[0].mode = 0o100755;
                            expected_index = edited.encode().unwrap();
                            write_file(&index, &expected_index).unwrap();
                        }
                        "HEAD" => {
                            expected_head =
                                primary_head.to_hex().as_bytes().iter().copied().collect();
                            write_file(&head, &expected_head).unwrap();
                        }
                        "branch" => {
                            expected_branch =
                                primary_head.to_hex().as_bytes().iter().copied().collect();
                            write_file(&branch, &expected_branch).unwrap();
                        }
                        _ => unreachable!(),
                    });
                    assert!(
                        matches!(result, Err(RepositoryError::CheckpointChanged)),
                        "{format:?} {change}: {result:?}"
                    );
                }

                assert_eq!(primary.storage_names(true).unwrap(), objects);
                assert_eq!(primary.head().unwrap(), Some(primary_head));
                assert_eq!(
                    read_file_bounded(&primary_index, MAX_PLAN_INDEX_BYTES).unwrap(),
                    primary_index_before
                );
                assert_eq!(
                    &read_file_bounded(&primary_file, 64).unwrap()[..],
                    b"primary working"
                );
                assert_eq!(
                    read_file_bounded(&index, MAX_PLAN_INDEX_BYTES).unwrap(),
                    expected_index
                );
                assert_eq!(read_file_bounded(&head, 4096).unwrap(), expected_head);
                assert_eq!(read_file_bounded(&branch, 4096).unwrap(), expected_branch);
                assert_eq!(
                    &read_file_bounded(&tracked, 64).unwrap()[..],
                    expected_tracked
                );
                assert!(!path_exists(&join_path(&admin, "index.lock")));
                assert!(!path_exists(&join_path(&primary.git_dir, "refs/stash")));
                remove_dir_all(&root).unwrap();
            }
        }
    }
}
