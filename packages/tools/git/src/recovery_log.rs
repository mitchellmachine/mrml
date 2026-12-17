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
        Self::recovery_log_with_limit_at(start, LOG_LIMIT)
    }

    /// Read at most the requested number of decorated recovery log records.
    pub fn recovery_log_with_limit_at(start: &str, limit: usize) -> Result<Text, RepositoryError> {
        if !(1..=LOG_LIMIT).contains(&limit) {
            return Err(RepositoryError::UnsupportedLayout);
        }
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

        let (ids, minimum) = repo.object_names_for_abbreviation(false)?;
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
        for id in repo.log_commit_order_limited(head, limit)? {
            let commit = repo.read_commit(id)?;
            let hex = id.to_hex();
            let length = Self::unique_object_prefix_len(&ids, id, &hex, minimum)?;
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

    /// Read the bounded short subject log for HEAD or an exact local branch.
    pub fn short_subject_log_at(
        start: &str,
        reference: &str,
        limit: usize,
        include_id: bool,
        nul: bool,
    ) -> Result<Text, RepositoryError> {
        Self::short_subject_log_with_skip_at(start, reference, 0, limit, include_id, nul)
    }

    /// Read a bounded window of the short subject log.
    pub fn short_subject_log_with_skip_at(
        start: &str,
        reference: &str,
        skip: usize,
        limit: usize,
        include_id: bool,
        nul: bool,
    ) -> Result<Text, RepositoryError> {
        Self::short_subject_log_with_parent_selection_at(start, reference, skip, limit, include_id, nul, false)
    }

    /// Read the bounded short log, optionally following only the first parent.
    pub fn short_subject_log_with_parent_selection_at(
        start: &str,
        reference: &str,
        skip: usize,
        limit: usize,
        include_id: bool,
        nul: bool,
        first_parent: bool,
    ) -> Result<Text, RepositoryError> {
        let walk_limit = skip.checked_add(limit).ok_or(RepositoryError::UnsupportedLayout)?;
        if walk_limit > LOG_LIMIT || (reference != "HEAD" && !reference.starts_with("refs/heads/")) {
            return Err(RepositoryError::UnsupportedLayout);
        }
        let (repo, _) = Self::inspect_worktree_at(start, true)?;
        let config = repo.recovery_log_config()?;
        if repo.is_shallow()? {
            return Err(RepositoryError::UnsupportedLayout);
        }
        let refs = repo.physical_ref_roots(true)?;
        if refs.iter().any(|(name, _)| name.starts_with("refs/replace/")) {
            return Err(RepositoryError::UnsupportedLayout);
        }
        let tip = refs.iter().find(|(name, _)| name == reference)
            .map(|(_, id)| *id).ok_or(RepositoryError::InvalidReference)?;
        let mut output = Text::new();
        if limit != 0 {
            let ids = repo.log_commit_order_with_parent_selection(tip, walk_limit, first_parent)?;
            for id in ids.into_iter().skip(skip) {
                let commit = repo.read_commit(id)?;
                let mut subject = Text::new();
                decorated_subject(&commit.message, &mut subject)?;
                if include_id {
                    output.push_str(&id.to_hex());
                    output.push('\t');
                }
                output.push_str(subject.strip_prefix(' ').unwrap_or(""));
                output.push(if nul { '\0' } else { '\n' });
                if output.len() > 1024 * 1024 {
                    return Err(RepositoryError::FileTooLarge);
                }
            }
        }
        if repo.physical_ref_roots(true)? != refs || repo.recovery_log_config()? != config {
            return Err(RepositoryError::CheckpointChanged);
        }
        Ok(output)
    }

    pub(super) fn recovery_log_config(&self) -> Result<Text, RepositoryError> {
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

    pub(super) fn unique_object_prefix_len(
        ids: &[ObjectId], id: ObjectId, hex: &str, minimum: usize,
    ) -> Result<usize, RepositoryError> {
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
        Ok(length)
    }

    pub(super) fn object_names_for_abbreviation(
        &self, verify_packs: bool,
    ) -> Result<(Vector<ObjectId>, usize), RepositoryError> {
        let (mut ids, packs) = self.storage_names_with_pack_metadata(true, true)?;
        let mut packed_count = 0usize;
        let mut remaining = MAX_FSCK_EXPANSION;
        for checksum in packs {
            let entries = if verify_packs {
                self.verified_pack_index_entries(checksum, &mut remaining)?
            } else {
                let file = mrml_runtime::mrml_format!("objects/pack/pack-{checksum}.idx");
                let path = join_path(&self.git_dir, &file);
                let bytes = read_open_file_bounded(File::open_regular(&path)?, 64 * 1024 * 1024)?;
                let index =
                    crate::parse_pack_index_v2(self.object_format, &bytes, MAX_LOG_OBJECT_NAMES as u32)
                        .map_err(|_| RepositoryError::UnsupportedLayout)?;
                if index.pack_checksum() != checksum {
                    return Err(RepositoryError::UnsupportedLayout);
                }
                index.entries().iter().copied().collect()
            };
            if ids.len() + entries.len() > MAX_LOG_OBJECT_NAMES {
                return Err(RepositoryError::UnsupportedLayout);
            }
            packed_count += entries.len();
            ids.extend(entries.iter().map(|entry| entry.id));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abbreviation_extends_through_adjacent_shared_hex_prefixes() {
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let id_for = |prefix: &str| {
                let mut hex = Text::from(prefix);
                while hex.len() < format.hash_len() * 2 {
                    hex.push('0');
                }
                ObjectId::parse_for(format, &hex).unwrap()
            };
            let left = id_for("12ab121");
            let selected = id_for("12ab122");
            let right = id_for("12ab13");
            let ids = [left, selected, right];
            let hex = selected.to_hex();
            assert_eq!(Repository::unique_object_prefix_len(&ids, selected, &hex, 4), Ok(7));
            assert_eq!(Repository::unique_object_prefix_len(&ids, selected, &hex, 9), Ok(9));
        }
    }
}
