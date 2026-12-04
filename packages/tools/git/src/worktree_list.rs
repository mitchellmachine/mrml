use super::*;

const MAX_REGISTRATIONS: usize = 128;
const MAX_HANDLES: usize = 4096;
const MAX_RECORD_BYTES: usize = 4096;

#[derive(Default)]
struct WorktreeInspection {
    handles: Vector<File>,
    absent: Vector<(Text, bool)>,
}

impl WorktreeInspection {
    fn retain(&mut self, file: File) -> Result<(), RepositoryError> {
        if self.handles.len() >= MAX_HANDLES {
            return Err(RepositoryError::TooManyFiles);
        }
        self.handles.push(file);
        Ok(())
    }

    fn directory(&mut self, path: &str) -> Result<bool, RepositoryError> {
        if let Some(file) = File::try_pin_directory(path)? {
            self.retain(file)?;
            Self::check_spelling(path, true, true)?;
            Ok(true)
        } else {
            Self::check_spelling(path, true, false)?;
            self.absent.push((path.into(), true));
            Ok(false)
        }
    }

    fn regular(&mut self, path: &str, limit: usize) -> Result<Option<Vector<u8>>, RepositoryError> {
        if let Some(file) = File::try_open_regular(path)? {
            Self::check_spelling(path, false, true)?;
            let length = usize::try_from(file.len()?).map_err(|_| RepositoryError::FileTooLarge)?;
            if length > limit {
                return Err(RepositoryError::FileTooLarge);
            }
            let mut file = file;
            let mut bytes = Vector::new();
            bytes.resize(length, 0);
            file.read_exact(&mut bytes)?;
            self.retain(file)?;
            Ok(Some(bytes))
        } else {
            Self::check_spelling(path, false, false)?;
            self.absent.push((path.into(), false));
            Ok(None)
        }
    }

    // The parent is retained before a child is opened. An alias or ambiguous
    // case match is never interpreted as an absent registration.
    fn check_spelling(path: &str, directory: bool, present: bool) -> Result<(), RepositoryError> {
        let parent = parent_path(path).ok_or(RepositoryError::UnsupportedLayout)?;
        let name = path
            .rsplit(['/', '\\'])
            .next()
            .ok_or(RepositoryError::UnsupportedLayout)?;
        let parent = if parent.ends_with(':') {
            mrml_runtime::mrml_format!("{parent}\\")
        } else {
            Text::from(parent)
        };
        let entries = read_directory(&parent)?;
        let mut matching = entries
            .iter()
            .filter(|entry| entry.name.eq_ignore_ascii_case(name));
        match matching.next() {
            None if !present => Ok(()),
            Some(entry)
                if present
                    && entry.name == name
                    && !entry.is_symlink
                    && entry.is_directory == directory
                    && matching.next().is_none() =>
            {
                Ok(())
            }
            _ => Err(RepositoryError::UnsupportedLayout),
        }
    }

    fn required_text(&mut self, path: &str) -> Result<Text, RepositoryError> {
        let bytes = self
            .regular(path, MAX_RECORD_BYTES)?
            .ok_or(RepositoryError::UnsupportedLayout)?;
        plain_line(&bytes)
    }

    fn checkout_present(&mut self, path: &str) -> Result<bool, RepositoryError> {
        let mut parent = Text::from(&path[..3]);
        self.retain(File::pin_directory(&parent)?)?;
        for name in path[3..].split('/') {
            parent = join_path(&parent, name);
            if !self.directory(&parent)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn confirm_absence(&self) -> Result<(), RepositoryError> {
        for (path, directory) in &self.absent {
            let appeared = if *directory {
                File::try_pin_directory(path)?.is_some()
            } else {
                File::try_open_regular(path)?.is_some()
            };
            if appeared {
                return Err(RepositoryError::CheckpointChanged);
            }
        }
        Ok(())
    }
}

fn plain_line(bytes: &[u8]) -> Result<Text, RepositoryError> {
    let text = core::str::from_utf8(bytes)
        .map_err(|_| RepositoryError::UnsupportedLayout)?
        .trim_end_matches(['\r', '\n']);
    if text.bytes().any(|byte| !(b' '..=b'~').contains(&byte)) {
        return Err(RepositoryError::UnsupportedLayout);
    }
    Ok(Text::from(text))
}

fn checkout_path(recorded: &str, drive: &str) -> Result<Text, RepositoryError> {
    let path = Text::from(recorded).replace("\\", "/");
    if !path
        .get(..3)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(drive))
        || path[3..].split('/').count() > MAX_DEPTH
        || !path[3..].split('/').all(linked_write::ordinary_name)
    {
        return Err(RepositoryError::UnsupportedLayout);
    }
    Ok(path)
}

fn registration_names(directory: &str) -> Result<Vector<Text>, RepositoryError> {
    let entries = read_directory(directory)?;
    if entries.len() > MAX_REGISTRATIONS {
        return Err(RepositoryError::TooManyFiles);
    }
    let mut names = Vector::new();
    for entry in entries {
        if !entry.is_directory || entry.is_symlink || !linked_write::ordinary_name(&entry.name) {
            return Err(RepositoryError::UnsupportedLayout);
        }
        names.push(entry.name);
    }
    names.sort_unstable_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
    Ok(names)
}

impl Repository {
    /// Lists the ordinary local Windows registry without pruning it.
    pub fn worktree_porcelain_at(start: &str) -> Result<Text, RepositoryError> {
        let repo = Self::discover_layout(start, true)?;
        let mut inspection = WorktreeInspection::default();
        linked_write::pin(&repo.git_dir, &mut inspection.handles)?;
        let config = inspection
            .regular(&join_path(&repo.git_dir, "config"), 1024 * 1024)?
            .ok_or(RepositoryError::UnsupportedLayout)?;
        let config =
            core::str::from_utf8(&config).map_err(|_| RepositoryError::UnsupportedLayout)?;
        if parse_repository_object_format(config)? != repo.object_format
            || config.lines().map(str::trim).any(|line| {
                line.strip_prefix('[')
                    .and_then(|header| header.split([']', ' ', '\t', '.']).next())
                    .is_some_and(|name| {
                        ["include", "includeif"]
                            .iter()
                            .any(|section| name.eq_ignore_ascii_case(section))
                    })
            })
            || config_text_value(config, "core", "worktree").is_some()
            || config_text_value(config, "core", "bare")
                .is_some_and(|value| !value.eq_ignore_ascii_case("false"))
        {
            return Err(RepositoryError::UnsupportedLayout);
        }
        let common = repo.git_dir.replace("\\", "/");
        let primary = common
            .strip_suffix("/.git")
            .ok_or(RepositoryError::UnsupportedLayout)?;
        let drive = primary.get(..3).ok_or(RepositoryError::UnsupportedLayout)?;
        let primary = checkout_path(primary, drive)?;
        let packed = inspection.regular(
            &join_path(&repo.git_dir, "packed-refs"),
            MAX_PACKED_REFS_BYTES,
        )?;
        let packed = packed
            .as_deref()
            .map(|bytes| {
                let text =
                    core::str::from_utf8(bytes).map_err(|_| RepositoryError::InvalidReference)?;
                repo.parse_packed_reference_records(text)
            })
            .transpose()?
            .unwrap_or_default();

        let mut rows =
            repo.worktree_list_record(&mut inspection, &primary, &repo.git_dir, &packed)?;
        let registry = join_path(&repo.git_dir, "worktrees");
        if inspection.directory(&registry)? {
            let names = registration_names(&registry)?;
            let mut records = Vector::new();
            let mut selected = repo.linked_admin.is_none();
            for name in &names {
                let admin = join_path(&registry, name);
                if !inspection.directory(&admin)? {
                    return Err(RepositoryError::CheckpointChanged);
                }
                if inspection.required_text(&join_path(&admin, "commondir"))? != "../.." {
                    return Err(RepositoryError::UnsupportedLayout);
                }
                let backlink = inspection
                    .required_text(&join_path(&admin, "gitdir"))?
                    .replace("\\", "/");
                let path = backlink
                    .strip_suffix("/.git")
                    .ok_or(RepositoryError::UnsupportedLayout)?;
                let path = checkout_path(path, drive)?;
                if path.eq_ignore_ascii_case(&primary) {
                    return Err(RepositoryError::UnsupportedLayout);
                }
                let mut present = false;
                if inspection.checkout_present(&path)?
                    && let Some(marker) =
                        inspection.regular(&join_path(&path, ".git"), MAX_RECORD_BYTES)?
                {
                    let marker = plain_line(&marker)?.replace("\\", "/");
                    if marker.strip_prefix("gitdir: ") != Some(admin.replace("\\", "/").as_str()) {
                        return Err(RepositoryError::UnsupportedLayout);
                    }
                    present = true;
                }
                if repo.linked_admin.as_deref() == Some(admin.as_str()) {
                    if !present || repo.worktree.replace("\\", "/") != path {
                        return Err(RepositoryError::UnsupportedLayout);
                    }
                    selected = true;
                }
                let mut record =
                    repo.worktree_list_record(&mut inspection, &path, &admin, &packed)?;
                if let Some(reason) =
                    inspection.regular(&join_path(&admin, "locked"), MAX_RECORD_BYTES)?
                {
                    let reason = plain_line(&reason)?;
                    let reason = reason.trim_ascii();
                    if reason.contains(['"', '\\']) {
                        return Err(RepositoryError::UnsupportedLayout);
                    }
                    record.push_str("locked");
                    if !reason.is_empty() {
                        record.push(' ');
                        record.push_str(reason);
                    }
                    record.push('\n');
                } else if !present {
                    record.push_str("prunable gitdir file points to non-existent location\n");
                }
                records.push((path.to_ascii_lowercase(), record));
            }
            records.sort_unstable_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
            if !selected
                || records.windows(2).any(|pair| pair[0].0 == pair[1].0)
                || registration_names(&registry)? != names
            {
                return Err(RepositoryError::UnsupportedLayout);
            }
            for (_, record) in records {
                rows.push('\n');
                rows.push_str(&record);
            }
        } else if repo.linked_admin.is_some() {
            return Err(RepositoryError::UnsupportedLayout);
        }
        inspection.confirm_absence()?;
        rows.push('\n');
        Ok(rows)
    }

    fn worktree_list_record(
        &self,
        inspection: &mut WorktreeInspection,
        checkout: &str,
        admin: &str,
        packed: &[(Text, ObjectId, Option<ObjectId>)],
    ) -> Result<Text, RepositoryError> {
        let head = inspection.required_text(&join_path(admin, "HEAD"))?;
        let (id, label) = if let Some(reference) = head.strip_prefix("ref: refs/heads/") {
            let reference = mrml_runtime::mrml_format!("refs/heads/{reference}");
            validate_reference(&reference)?;
            let mut parent = self.git_dir.clone();
            let mut loose = None;
            let mut parts = reference.split('/').peekable();
            while let Some(name) = parts.next() {
                if !linked_write::ordinary_name(name) {
                    return Err(RepositoryError::UnsupportedLayout);
                }
                parent = join_path(&parent, name);
                if parts.peek().is_none() {
                    if let Some(value) = inspection.regular(&parent, MAX_RECORD_BYTES)? {
                        loose = Some(
                            ObjectId::parse_for(self.object_format, &plain_line(&value)?)
                                .ok_or(RepositoryError::InvalidReference)?,
                        );
                    }
                } else if !inspection.directory(&parent)? {
                    break;
                }
            }
            let id = loose.or_else(|| {
                packed
                    .iter()
                    .find(|(name, _, _)| name == &reference)
                    .map(|(_, id, _)| *id)
            });
            (id, mrml_runtime::mrml_format!("branch {reference}"))
        } else {
            let id = ObjectId::parse_for(self.object_format, &head)
                .ok_or(RepositoryError::InvalidHead)?;
            (Some(id), Text::from("detached"))
        };
        let mut output = mrml_runtime::mrml_format!("worktree {checkout}\nHEAD ");
        if let Some(id) = id {
            output.push_str(&id.to_hex());
        } else {
            for _ in 0..self.object_format.hash_len() * 2 {
                output.push('0');
            }
        }
        output.push('\n');
        output.push_str(&label);
        output.push('\n');
        Ok(output)
    }
}
