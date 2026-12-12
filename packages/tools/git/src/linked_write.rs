//! Narrow write paths for a registered Windows linked worktree.
use super::*;

struct Lock {
    path: Text,
    file: Option<File>,
    owned: bool,
}
impl Lock {
    fn take(target: &str) -> Result<Self, RepositoryError> {
        let path = mrml_runtime::mrml_format!("{target}.lock");
        let file = File::create_new(&path).map_err(|error| {
            if path_exists(&path) {
                RepositoryError::AlreadyExists
            } else {
                error.into()
            }
        })?;
        Ok(Self {
            path,
            file: Some(file),
            owned: true,
        })
    }
    fn replace(mut self, target: &str, bytes: &[u8]) -> Result<(), RepositoryError> {
        let mut file = self.file.take().ok_or(RepositoryError::UnsupportedLayout)?;
        file.write_all(bytes)?;
        file.sync()?;
        drop(file);
        rename_file(&self.path, target)?;
        self.owned = false;
        Ok(())
    }
}
impl Drop for Lock {
    fn drop(&mut self) {
        drop(self.file.take());
        if self.owned {
            let _ = remove_file(&self.path);
        }
    }
}

pub(super) fn ordinary_name(name: &str) -> bool {
    name.is_ascii() && git_path_component(name)
}

// The index-only diff renderer can admit UTF-8 components without opening them.
pub(super) fn git_path_component(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("");
    !name.is_empty()
        && !name.chars().any(char::is_control)
        && !name.ends_with([' ', '.'])
        && !name.contains(['<', '>', '"', ':', '|', '?', '*', '~'])
        && !["CON", "NUL", "AUX", "PRN", "CONIN$", "CONOUT$"]
            .iter()
            .any(|n| stem.eq_ignore_ascii_case(n))
        && !stem.split_at_checked(3).is_some_and(|(prefix, number)| {
            (prefix.eq_ignore_ascii_case("COM") || prefix.eq_ignore_ascii_case("LPT"))
                && (matches!(number, "¹" | "²" | "³")
                    || matches!(number.as_bytes(), [digit] if digit.is_ascii_digit()))
        })
}

pub(super) fn pin(path: &str, handles: &mut Vector<File>) -> Result<(), RepositoryError> {
    require_local_worktree_path(path)?;
    let absolute = Text::from(path).replace("\\", "/");
    if absolute.len() < 3
        || !absolute.as_bytes()[0].is_ascii_alphabetic()
        || &absolute.as_bytes()[1..3] != b":/"
    {
        return Err(RepositoryError::UnsupportedLayout);
    }
    let mut dir = Text::from(&absolute[..3]);
    handles.push(File::pin_directory(&dir)?);
    for name in absolute[3..].split('/') {
        if name.is_empty() || name.ends_with(['.', ' ']) || name.contains([':', '~']) {
            return Err(RepositoryError::UnsupportedLayout);
        }
        dir = join_path(&dir, name);
        handles.push(File::pin_directory(&dir)?);
    }
    Ok(())
}

fn require_linked_write_ownership() -> Result<(), RepositoryError> {
    // Directory pins prevent replacement, but do not establish ownership.
    // Keep linked writes unavailable until every retained directory can be
    // checked against the effective Windows security token.
    Err(RepositoryError::UnsupportedLayout)
}

#[cfg(test)]
#[test]
fn directory_pins_do_not_authorize_linked_mutation() {
    assert_eq!(require_linked_write_ownership(), Err(RepositoryError::UnsupportedLayout));
}

pub(super) fn store_object(
    directory: &str,
    path: &str,
    encoded: &[u8],
) -> Result<(), RepositoryError> {
    require_linked_write_ownership()?;
    let mut pins = Vector::new();
    pin(
        parent_path(directory).ok_or(RepositoryError::UnsupportedLayout)?,
        &mut pins,
    )?;
    create_dir_all(directory)?;
    pins.push(File::pin_directory(directory)?);
    if path_exists(path) {
        let _existing = File::open_regular(path)?;
        return Ok(());
    }
    Lock::take(path)?.replace(path, encoded)
}

struct Linked {
    repo: Repository,
    _pins: Vector<File>,
    branch: Text,
}
impl Linked {
    fn open(repo: Repository) -> Result<Self, RepositoryError> {
        require_linked_write_ownership()?;
        let admin = repo
            .linked_admin
            .as_deref()
            .ok_or(RepositoryError::UnsupportedLayout)?;
        let mut pins = Vector::new();
        pin(&repo.worktree, &mut pins)?;
        pin(admin, &mut pins)?;
        for path in [
            join_path(&repo.worktree, ".git"),
            join_path(admin, "gitdir"),
            join_path(admin, "commondir"),
            join_path(admin, "HEAD"),
            join_path(&repo.git_dir, "config"),
        ] {
            pins.push(File::open_regular(&path)?);
        }
        let (common, registration) = linked_status_directories(&join_path(&repo.worktree, ".git"))?;
        if common != repo.git_dir || registration != admin {
            return Err(RepositoryError::UnsupportedLayout);
        }
        for name in [
            "MERGE_HEAD",
            "CHERRY_PICK_HEAD",
            "REVERT_HEAD",
            "rebase-apply",
            "rebase-merge",
            "sequencer",
            "config.worktree",
        ] {
            if path_exists(&join_path(admin, name)) {
                return Err(RepositoryError::UnsupportedLayout);
            }
        }
        let branch = repo
            .current_branch()?
            .ok_or(RepositoryError::DetachedHead)?;
        if !branch.split('/').all(ordinary_name) {
            return Err(RepositoryError::UnsupportedLayout);
        }
        let reference = mrml_runtime::mrml_format!("refs/heads/{branch}");
        let target = join_path(&common, &reference);
        pin(
            parent_path(&target).ok_or(RepositoryError::InvalidReference)?,
            &mut pins,
        )?;
        // A newly created loose ref could alias a differently spelled packed branch.
        // This write path currently requires an existing, exactly spelled loose branch.
        let leaf = branch
            .rsplit('/')
            .next()
            .ok_or(RepositoryError::InvalidReference)?;
        if !read_directory(parent_path(&target).ok_or(RepositoryError::InvalidReference)?)?
            .iter()
            .any(|entry| entry.name == leaf && !entry.is_directory && !entry.is_symlink)
        {
            return Err(RepositoryError::UnsupportedLayout);
        }
        let registry = parent_path(admin).ok_or(RepositoryError::UnsupportedLayout)?;
        let mut others = Vector::new();
        others.push(common.clone());
        for entry in read_directory(registry)? {
            if !entry.is_directory || entry.is_symlink {
                return Err(RepositoryError::UnsupportedLayout);
            }
            let other = join_path(registry, &entry.name);
            if other.as_str() != admin {
                pins.push(File::pin_directory(&other)?);
                others.push(other);
            }
        }
        for other in others {
            let head = join_path(&other, "HEAD");
            pins.push(File::open_regular(&head)?);
            let value = read_file_text_bounded(&head, 4096)?;
            let value = value.trim();
            if let Some(symbolic) = value.strip_prefix("ref: ") {
                if !symbolic
                    .strip_prefix("refs/heads/")
                    .is_some_and(|name| name.split('/').all(ordinary_name))
                    || symbolic.eq_ignore_ascii_case(&reference)
                {
                    return Err(RepositoryError::UnsupportedLayout);
                }
            } else if ObjectId::parse_for(repo.object_format, value).is_none() {
                return Err(RepositoryError::InvalidHead);
            }
        }
        Ok(Self {
            repo,
            _pins: pins,
            branch,
        })
    }
    fn index(&self) -> Result<Index, RepositoryError> {
        let path = join_path(self.repo.worktree_admin(), "index");
        let bytes = read_open_file_bounded(File::open_regular(&path)?, MAX_INDEX_BYTES)?;
        let index = Index::parse_for_update(&bytes, self.repo.object_format, true)?;
        if index
            .entries
            .iter()
            .any(|e| e.stage != 0 || !matches!(e.mode, 0o100644 | 0o100755))
        {
            return Err(RepositoryError::UnsupportedLayout);
        }
        Ok(index)
    }
    fn stage(self, paths: &[Text]) -> Result<(), RepositoryError> {
        let target = join_path(self.repo.worktree_admin(), "index");
        let lock = Lock::take(&target)?;
        let mut index = self.index()?;
        let clean = self.repo.autocrlf_mode()?.0;
        for relative in paths {
            validate_worktree_path(relative)?;
            if index
                .entries
                .iter()
                .any(|e| e.path.eq_ignore_ascii_case(relative) && e.path != *relative)
            {
                return Err(RepositoryError::InvalidWorktreePath);
            }
            let mut ancestor = self.repo.worktree.clone();
            let mut directories = Vector::new();
            let mut parts = relative.split('/').peekable();
            while let Some(part) = parts.next() {
                if !ordinary_name(part) || part.eq_ignore_ascii_case(".git") {
                    return Err(RepositoryError::InvalidWorktreePath);
                }
                let entries = read_directory(&ancestor)?;
                let entry = entries.iter().find(|e| e.name.eq_ignore_ascii_case(part));
                if entry.is_some_and(|e| e.name != part || e.is_symlink) {
                    return Err(RepositoryError::InvalidWorktreePath);
                }
                ancestor = join_path(&ancestor, part);
                if parts.peek().is_some() {
                    if !entry.is_some_and(|e| e.is_directory) {
                        return Err(RepositoryError::InvalidWorktreePath);
                    }
                    directories.push(File::pin_directory(&ancestor)?);
                    continue;
                }
                let mode = index.entry(relative).map_or(0o100644, |e| e.mode);
                index.remove(relative);
                if let Some(entry) = entry {
                    if entry.is_directory {
                        return Err(RepositoryError::UnsupportedFileType);
                    }
                    let data =
                        read_open_file_bounded(File::open_regular(&ancestor)?, MAX_WORKTREE_FILE)?;
                    let contents = clean_worktree_bytes(&data, clean);
                    self.repo
                        .stage_blob(&mut index, relative, &contents, mode)?;
                }
            }
        }
        lock.replace(&target, &index.encode()?)
    }
}
impl Repository {
    pub fn stage_at(start: &str, paths: &[Text]) -> Result<(), RepositoryError> {
        let repo = Self::discover_layout(start, true)?;
        if repo.linked_admin.is_some() {
            Linked::open(repo)?.stage(paths)
        } else {
            repo.stage(paths)
        }
    }
    pub fn linked_signing_snapshot(
        start: &str,
        common: &str,
        branch: &str,
    ) -> Result<(ObjectId, ObjectId), RepositoryError> {
        let scope = Linked::open(Self::discover_layout(start, true)?)?;
        if scope.repo.git_dir != common || scope.branch != branch {
            return Err(RepositoryError::UnsupportedLayout);
        }
        let _lock = Lock::take(&join_path(scope.repo.worktree_admin(), "index"))?;
        let parent = scope.repo.head()?.ok_or(RepositoryError::InvalidHead)?;
        Ok((scope.repo.write_tree_from_index(&scope.index()?)?, parent))
    }
    pub fn commit_linked_dual(
        start: &str,
        branch: &str,
        hex: &str,
        ssh: &mrml_ssh::AllowedSigningKey,
        pq: &[u8; mrml_crypto::ML_DSA_65_PUBLIC_KEY_BYTES],
    ) -> Result<ObjectId, RepositoryError> {
        let scope = Linked::open(Self::discover_layout(start, true)?)?;
        if scope.branch != branch {
            return Err(RepositoryError::InvalidHead);
        }
        let repo = &scope.repo;
        let id = ObjectId::parse_for(repo.object_format, hex)
            .ok_or(RepositoryError::InvalidReference)?;
        let _head = Lock::take(&join_path(repo.worktree_admin(), "HEAD"))?;
        let _index = Lock::take(&join_path(repo.worktree_admin(), "index"))?;
        let reference = mrml_runtime::mrml_format!("refs/heads/{branch}");
        let target = join_path(&repo.git_dir, &reference);
        let update = Lock::take(&target)?;
        let parent = repo.head()?.ok_or(RepositoryError::InvalidHead)?;
        let candidate = repo.read_commit(id)?;
        if candidate.parents[..] != [parent]
            || candidate.tree != repo.write_tree_from_index(&scope.index()?)?
        {
            return Err(RepositoryError::InvalidHead);
        }
        repo.verify_dual_commit(id, ssh, pq)?;
        update.replace(&target, mrml_runtime::mrml_format!("{id}\n").as_bytes())?;
        Ok(id)
    }
}
