//! Immutable source data for a bounded local clone. Destination publication is separate.
use super::*;

const MAX_LOCAL_OBJECTS: usize = 4096;
const MAX_LOCAL_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Eq, PartialEq)]
pub struct LocalClonePlan {
    pub object_format: ObjectFormat,
    pub branch: Text,
    pub head: ObjectId,
    pub refs: Vector<(Text, ObjectId)>,
    pub objects: Vector<PackObject>,
}

impl Repository {
    /// Capture an ordinary primary repository with loose objects and a born branch.
    /// Only committed data is selected. Ref observation is sequential.
    pub fn prepare_local_clone(&self) -> Result<LocalClonePlan, RepositoryError> {
        if self.linked_admin.is_some()
            || read_directory(&self.git_dir)?.iter().any(|entry| {
                [
                    "worktrees",
                    "commondir",
                    "shallow",
                    "reftable",
                    "config.worktree",
                ]
                .iter()
                .any(|name| entry.name.eq_ignore_ascii_case(name))
            })
        {
            return Err(RepositoryError::UnsupportedLayout);
        }
        let storage = self.storage_names(false)?;
        if storage.0.len() > MAX_LOCAL_OBJECTS {
            return Err(RepositoryError::TooManyFiles);
        }
        let branch = self
            .current_branch()?
            .ok_or(RepositoryError::DetachedHead)?;
        let roots = self.ref_graph_roots()?;
        let branch_ref = mrml_runtime::mrml_format!("refs/heads/{branch}");
        let head = roots
            .iter()
            .find(|(name, _)| name == &branch_ref)
            .map(|(_, id)| *id)
            .ok_or(RepositoryError::ReferenceMissing)?;
        if !roots.iter().any(|(name, id)| name == "HEAD" && *id == head) {
            return Err(RepositoryError::CheckpointChanged);
        }
        let mut refs = Vector::new();
        let mut pending = Vector::new();
        for (name, id) in &roots {
            let kind = if name.starts_with("refs/heads/") || name == NOTES {
                Some(ObjectKind::Commit)
            } else if name.starts_with("refs/tags/") {
                None
            } else if name == "HEAD" {
                continue;
            } else {
                return Err(RepositoryError::UnsupportedLayout);
            };
            pending.push((*id, kind));
            refs.push((name.clone(), *id));
        }

        let mut objects = Vector::<PackObject>::new();
        let mut bytes = 0usize;
        self.validate_object_links(
            pending,
            &mut |id| {
                if let Some(object) = objects.iter().find(|object| object.id == id) {
                    return Ok(Some(Object {
                        kind: object.kind,
                        contents: object.contents.clone(),
                    }));
                }
                if !storage.0.contains(&id) {
                    return Err(RepositoryError::ReferenceMissing);
                }
                let hex = id.to_hex();
                let path = join_path(&join_path(&self.git_dir, "objects"), &hex[..2]);
                let object = decode_retained_object(
                    File::open_regular(&join_path(&path, &hex[2..]))?,
                    id,
                    self.object_format,
                )?;
                bytes = bytes
                    .checked_add(object.contents.len())
                    .filter(|bytes| *bytes <= MAX_LOCAL_BYTES)
                    .ok_or(RepositoryError::FileTooLarge)?;
                objects.push(PackObject {
                    id,
                    kind: object.kind,
                    contents: object.contents.clone(),
                });
                Ok(Some(object))
            },
            true,
        )?;
        if self.current_branch()?.as_deref() != Some(branch.as_str())
            || self.ref_graph_roots()? != roots
            || self.storage_names(false)? != storage
        {
            return Err(RepositoryError::CheckpointChanged);
        }
        Ok(LocalClonePlan {
            object_format: self.object_format,
            branch,
            head,
            refs,
            objects,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_clone_plan_selects_exact_reachable_objects_without_writes() {
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let path = join_path(
                &mrml_runtime::temporary_directory(),
                &mrml_runtime::mrml_format!(
                    "mrml-git-clone-plan-{format:?}-{}",
                    mrml_runtime::process_id()
                ),
            );
            let repo = Repository::init_with_format(&path, format).unwrap();
            let tracked = join_path(&path, "tracked file");
            write_file(&tracked, b"committed").unwrap();
            repo.stage(&Vector::from([Text::from("tracked file")]))
                .unwrap();
            let head = repo
                .commit("fixture", "fixture", "f@example.invalid", 1)
                .unwrap();
            write_file(&tracked, b"dirty").unwrap();
            let unrelated = repo.write_object(ObjectKind::Blob, b"unreachable").unwrap();
            let index = join_path(&repo.git_dir, "index");
            let before = read_file_bounded(&index, 4096).unwrap();
            let plan = repo.prepare_local_clone().unwrap();
            assert_eq!(plan, repo.prepare_local_clone().unwrap());
            assert_eq!(plan.head, head);
            assert_eq!(plan.object_format, format);
            assert_eq!(plan.refs.len(), 1);
            assert_eq!(plan.objects.len(), 3);
            assert!(!plan.objects.iter().any(|o| o.id == unrelated));
            let blob = plan
                .objects
                .iter()
                .find(|o| o.kind == ObjectKind::Blob)
                .unwrap();
            assert_eq!(&blob.contents[..], b"committed");

            let hex = blob.id.to_hex();
            let object_path = join_path(
                &repo.git_dir,
                &mrml_runtime::mrml_format!("objects/{}/{}", &hex[..2], &hex[2..]),
            );
            remove_file(&object_path).unwrap();
            assert_eq!(
                repo.prepare_local_clone(),
                Err(RepositoryError::ReferenceMissing)
            );
            assert_eq!(repo.head().unwrap(), Some(head));
            assert_eq!(&read_file_bounded(&tracked, 4096).unwrap()[..], b"dirty");
            assert_eq!(read_file_bounded(&index, 4096).unwrap(), before);
            mrml_runtime::remove_dir_all(&path).unwrap();
        }
    }
}
