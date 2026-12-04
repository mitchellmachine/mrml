use super::*;

const LOG_LIMIT: usize = 20;
const MAX_LOG_OBJECT_NAMES: usize = 1_000_000;

fn decorated_subject(message: &str, output: &mut Text) -> Result<(), RepositoryError> {
    let mut lines = message
        .lines()
        .map(str::trim_ascii_end)
        .skip_while(|line| line.is_empty());
    if let Some(first) = lines.next() {
        for line in core::iter::once(first).chain(lines.take_while(|line| !line.is_empty())) {
            if line
                .chars()
                .any(|value| value.is_control() && value != '\t')
            {
                return Err(RepositoryError::UnsupportedLayout);
            }
            output.push(' ');
            output.push_str(line);
        }
    }
    Ok(())
}

impl Repository {
    /// Read the local recovery guide's bounded decorated log.
    pub fn recovery_log_at(start: &str) -> Result<Text, RepositoryError> {
        let repo = Self::discover_layout(start, true)?;
        let config = repo.recovery_log_config()?;
        let refs = repo.physical_ref_roots(true)?;
        let head = refs
            .first()
            .filter(|(name, _)| name == "HEAD")
            .map(|(_, id)| *id)
            .ok_or(RepositoryError::InvalidHead)?;
        let branch = repo.symbolic_head()?;
        if let Some(reference) = branch.as_deref()
            && !refs
                .iter()
                .any(|(name, id)| name == reference && *id == head)
        {
            return Err(RepositoryError::InvalidHead);
        }

        let (ids, minimum) = repo.log_object_names()?;
        let mut decorations = Vector::new();
        for (name, id) in refs.iter().rev() {
            if name.starts_with("refs/replace/") {
                return Err(RepositoryError::UnsupportedLayout);
            }
            if branch.as_deref() == Some(name.as_str()) || name == "HEAD" {
                continue;
            }
            if let Some(label) = name.strip_prefix("refs/tags/") {
                decorations.push((
                    repo.peel_commit(*id)?,
                    mrml_runtime::mrml_format!("tag: {label}"),
                ));
            } else if let Some(label) = name
                .strip_prefix("refs/heads/")
                .or_else(|| name.strip_prefix("refs/remotes/"))
                .or_else(|| (name == "refs/stash").then_some("refs/stash"))
            {
                decorations.push((*id, Text::from(label)));
            }
        }
        let mut output = Text::new();
        for id in repo.log_commit_order_limited(head, LOG_LIMIT)? {
            let commit = repo.read_commit(id)?;
            let hex = id.to_hex();
            let index = ids
                .binary_search_by(|object| object.as_bytes().cmp(id.as_bytes()))
                .map_err(|_| RepositoryError::InvalidReference)?;
            let mut length = minimum;
            for adjacent in [index.checked_sub(1), Some(index + 1)]
                .into_iter()
                .flatten()
            {
                if let Some(other) = ids.get(adjacent) {
                    let other = other.to_hex();
                    let shared = hex
                        .bytes()
                        .zip(other.bytes())
                        .take_while(|(a, b)| a == b)
                        .count();
                    length = length.max(shared + 1);
                }
            }
            output.push_str(&hex[..length]);
            let mut separator = " (";
            if id == head {
                output.push_str(separator);
                output.push_str("HEAD");
                if let Some(name) = branch
                    .as_deref()
                    .and_then(|value| value.strip_prefix("refs/heads/"))
                {
                    output.push_str(" -> ");
                    output.push_str(name);
                }
                separator = ", ";
            }
            for (_, label) in decorations.iter().filter(|(target, _)| *target == id) {
                output.push_str(separator);
                output.push_str(label);
                separator = ", ";
            }
            if separator == ", " {
                output.push(')');
            }
            decorated_subject(&commit.message, &mut output)?;
            output.push('\n');
            if output.len() > 1024 * 1024 {
                return Err(RepositoryError::FileTooLarge);
            }
        }
        if repo.symbolic_head()? != branch
            || repo.physical_ref_roots(true)? != refs
            || repo.recovery_log_config()? != config
        {
            return Err(RepositoryError::CheckpointChanged);
        }
        Ok(output)
    }

    fn recovery_log_config(&self) -> Result<Text, RepositoryError> {
        if path_exists(&join_path(&self.worktree_admin(), "config.worktree"))
            || path_exists(&join_path(&self.git_dir, "info/grafts"))
        {
            return Err(RepositoryError::UnsupportedLayout);
        }
        let path = join_path(&self.git_dir, "config");
        let bytes = read_open_file_bounded(File::open_regular(&path)?, 1024 * 1024)?;
        let config =
            core::str::from_utf8(&bytes).map_err(|_| RepositoryError::UnsupportedLayout)?;
        let mut core_section = false;
        for line in config.lines().map(str::trim) {
            if line.is_empty() || line.starts_with(['#', ';']) {
                continue;
            }
            if line.ends_with('\\') {
                return Err(RepositoryError::UnsupportedLayout);
            }
            if let Some(header) = line.strip_prefix('[') {
                let end = header
                    .find([']', ' ', '\t', '.'])
                    .ok_or(RepositoryError::UnsupportedLayout)?;
                let section = &header[..end];
                if [
                    "include",
                    "includeif",
                    "log",
                    "pretty",
                    "format",
                    "i18n",
                    "color",
                ]
                .iter()
                .any(|name| section.eq_ignore_ascii_case(name))
                {
                    return Err(RepositoryError::UnsupportedLayout);
                }
                core_section = section.eq_ignore_ascii_case("core");
            } else if core_section {
                let key = line.split(['=', ' ', '\t']).next().unwrap_or("");
                if key.eq_ignore_ascii_case("abbrev") {
                    return Err(RepositoryError::UnsupportedLayout);
                }
            }
        }
        Ok(Text::from(config))
    }

    fn log_object_names(&self) -> Result<(Vector<ObjectId>, usize), RepositoryError> {
        let (mut ids, packs) = self.storage_names_with_pack_metadata(true, true)?;
        let mut packed_count = 0usize;
        for checksum in packs {
            let file = mrml_runtime::mrml_format!("objects/pack/pack-{checksum}.idx");
            let path = join_path(&self.git_dir, &file);
            let bytes = read_open_file_bounded(File::open_regular(&path)?, 64 * 1024 * 1024)?;
            let index =
                crate::parse_pack_index_v2(self.object_format, &bytes, MAX_LOG_OBJECT_NAMES as u32)
                    .map_err(|_| RepositoryError::UnsupportedLayout)?;
            if index.pack_checksum() != checksum
                || ids.len() + index.entries().len() > MAX_LOG_OBJECT_NAMES
            {
                return Err(RepositoryError::UnsupportedLayout);
            }
            packed_count += index.entries().len();
            ids.extend(index.entries().iter().map(|entry| entry.id));
        }
        ids.sort_unstable_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
        let mut unique = Vector::new();
        for id in ids {
            if unique.last() != Some(&id) {
                unique.push(id);
            }
        }
        let bits = usize::BITS - packed_count.leading_zeros();
        Ok((unique, (bits as usize).div_ceil(2).max(7)))
    }
}
