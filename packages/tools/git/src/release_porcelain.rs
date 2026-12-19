use super::*;

pub(super) fn ordinary(path: &str) -> bool {
    !path.is_empty() && path.bytes().all(|b| b.is_ascii_alphanumeric() || b" ._-/".contains(&b))
        && path.split('/').all(|s| !matches!(s, "" | "." | "..") && !s.eq_ignore_ascii_case(".git"))
}

pub(super) fn text_lf_rule(pattern: &str, path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    match pattern {
        "mrml.toml" | "**/mrml.toml" => name == "mrml.toml",
        "mrml.lock" => name == "mrml.lock",
        "*.sh" => name.ends_with(".sh"),
        _ => path == pattern,
    }
}

pub(super) fn release_attributes(bytes: &[u8]) -> Result<Vector<&str>, RepositoryError> {
    let text = core::str::from_utf8(bytes).map_err(|_| RepositoryError::UnsupportedLayout)?;
    let mut rules = Vector::new();
    for line in text.lines().filter(|line| !line.is_empty() && !line.starts_with('#')) {
        let mut fields = line.split_ascii_whitespace();
        let pattern = fields.next().ok_or(RepositoryError::UnsupportedLayout)?;
        if !matches!(pattern, "mrml.toml" | "**/mrml.toml" | "mrml.lock" | "*.sh" |
            "packages/interfaces/org.mrml.interface.graphics.render/1.mri")
            || fields.next() != Some("text") || fields.next() != Some("eol=lf") || fields.next().is_some() {
            return Err(RepositoryError::UnsupportedLayout);
        }
        rules.push(pattern);
    }
    Ok(rules)
}
#[cfg(windows)]
fn short_status_windows_prefix(
    worktree: &str,
    suffix: &str,
    pins: &mut Vector<File>,
) -> Result<Text, RepositoryError> {
    linked_write::pin(worktree, pins)?;
    let mut parent = Text::from(worktree);
    let mut prefix = Text::new();
    for supplied in suffix.split('/') {
        if !linked_write::ordinary_name(supplied) {
            return Err(RepositoryError::UnsupportedLayout);
        }
        let requested = File::pin_directory(&join_path(&parent, supplied))?;
        let entries = read_directory(&parent)?;
        let mut matches = entries.iter().filter(|entry| entry.name.eq_ignore_ascii_case(supplied));
        let entry = matches.next().ok_or(RepositoryError::UnsupportedLayout)?;
        if matches.next().is_some() || !entry.is_directory || entry.is_symlink
            || !linked_write::ordinary_name(&entry.name)
        {
            return Err(RepositoryError::UnsupportedLayout);
        }
        parent = join_path(&parent, &entry.name);
        let spelled = File::pin_directory(&parent)?;
        if !requested.same_open_directory(&spelled) {
            return Err(RepositoryError::UnsupportedLayout);
        }
        pins.push(spelled);
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(&entry.name);
    }
    Ok(prefix)
}

fn short_status_path(prefix: &str, mut path: &str) -> Result<Text, RepositoryError> {
    let mut relative = Text::new();
    let mut common = true;
    for component in prefix.split('/') {
        if common && let Some((name, rest)) = path.split_once('/') {
            if name == component {
                path = rest;
                continue;
            }
            if cfg!(windows) && name.eq_ignore_ascii_case(component) {
                return Err(RepositoryError::UnsupportedLayout);
            }
        }
        common = false;
        relative.push_str("../");
    }
    if relative.is_empty() && path.is_empty() {
        relative.push_str("./");
    }
    relative.push_str(path);
    Ok(relative)
}

fn record(out: &mut Text, x: char, y: char, path: &str, prefix: &str, nul: bool) -> Result<(), RepositoryError> {
    let relative;
    let path = if prefix.is_empty() {
        path
    } else {
        relative = short_status_path(prefix, path)?;
        relative.as_str()
    };
    if out.len() + path.len() + 8 > MAX_INDEX_BYTES { return Err(RepositoryError::FileTooLarge); }
    out.push(x); out.push(y); out.push(' ');
    if !nul && path.contains(' ') { out.push('"'); }
    out.push_str(path);
    if !nul && path.contains(' ') { out.push('"'); }
    out.push(if nul { '\0' } else { '\n' });
    Ok(())
}

enum StatusOutput<'a> {
    ShortBranch,
    V1Literal { path: &'a Text, nul: bool },
    V1 { branch: bool, nul: bool },
    V2 { branch: bool, nul: bool, renames: StatusRenames, no_ahead_behind: bool, show_stash: bool },
}

enum StatusRenames {
    Conservative,
    Exact,
    Disabled,
}

fn append_v2(out: &mut Text, row: Text, nul: bool) -> Result<(), RepositoryError> {
    if out.len() + row.len() + 1 > MAX_INDEX_BYTES {
        return Err(RepositoryError::FileTooLarge);
    }
    out.push_str(&row);
    out.push(if nul { '\0' } else { '\n' });
    Ok(())
}

fn tracked_v2(
    format: ObjectFormat,
    status: (char, char),
    entries: (Option<&IndexEntry>, Option<&IndexEntry>),
    worktree_mode: u32,
    path: &str,
) -> Text {
    let letter = |value| if value == ' ' { '.' } else { value };
    let (x, y) = (letter(status.0), letter(status.1));
    let details = |entry: Option<&IndexEntry>| match entry {
        Some(entry) => (entry.mode, entry.id.to_hex()),
        None => (0, ObjectId::zero(format).to_hex()),
    };
    let (kind, score) = if status.0 == 'R' { ("2", "R100 ") } else { ("1", "") };
    let (head_mode, head_id) = details(entries.0);
    let (index_mode, index_id) = details(entries.1);
    mrml_runtime::mrml_format!(
        "{kind} {x}{y} N... {head_mode:06o} {index_mode:06o} {worktree_mode:06o} {head_id} {index_id} {score}{path}"
    )
}

#[cfg(target_os = "linux")]
fn unmerged_v2(
    format: ObjectFormat,
    entries: &[IndexEntry],
    worktree_mode: u32,
) -> Result<Text, RepositoryError> {
    let mut modes = [0; 3];
    let mut ids = [ObjectId::zero(format); 3];
    let mut mask = 0;
    for entry in entries {
        let slot = usize::from(entry.stage - 1);
        modes[slot] = entry.mode;
        ids[slot] = entry.id;
        mask |= 1 << slot;
    }
    let xy = match mask {
        1 => "DD",
        2 => "AU",
        3 => "UD",
        4 => "UA",
        5 => "DU",
        6 => "AA",
        7 => "UU",
        _ => return Err(RepositoryError::UnsupportedLayout),
    };
    let [mode1, mode2, mode3] = modes;
    let [id1, id2, id3] = ids.map(ObjectId::to_hex);
    let path = &entries[0].path;
    Ok(mrml_runtime::mrml_format!(
        "u {xy} N... {mode1:06o} {mode2:06o} {mode3:06o} {worktree_mode:06o} {id1} {id2} {id3} {path}"
    ))
}

fn unmerged_status_groups<'a>(
    base: &Index,
    index: &'a Index,
    admitted: bool,
) -> Result<Vector<&'a [IndexEntry]>, RepositoryError> {
    const MAX_CONFLICTS: usize = 128;
    let mut groups = Vector::new();
    for entries in index.entries.chunk_by(|left, right| left.path == right.path) {
        let first = &entries[0];
        if first.stage == 0 {
            if entries.len() != 1 { return Err(RepositoryError::UnsupportedLayout); }
            continue;
        }
        // This profile covers root-level regular non-executable file conflicts.
        // Attribute and ignore control files must stay outside conflict reporting.
        let path = first.path.as_str();
        if !admitted || path.contains('/') || path.eq_ignore_ascii_case(".gitattributes")
            || path.eq_ignore_ascii_case(".gitignore")
            || entries.iter().any(|entry| entry.mode != 0o100644 || entry.id == ObjectId::zero(index.format))
        {
            return Err(RepositoryError::UnsupportedLayout);
        }
        if groups.len() == MAX_CONFLICTS { return Err(RepositoryError::TooManyFiles); }
        groups.push(entries);
    }
    if !groups.is_empty() {
        let mut folded = groups.iter().map(|entries| (entries[0].path.to_ascii_lowercase(), entries[0].path.as_str()))
            .collect::<Vector<_>>();
        folded.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        for entry in base.entries.iter().chain(index.entries.iter()) {
            let path = entry.path.as_str();
            let root = path.split('/').next().unwrap_or(path);
            if let Ok(position) = folded.binary_search_by(|item| {
                item.0.bytes().cmp(root.bytes().map(|byte| byte.to_ascii_lowercase()))
            })
                && path != folded[position].1
            {
                // Includes a case alias or a directory occupying a conflict path.
                return Err(RepositoryError::UnsupportedLayout);
            }
        }
    }
    Ok(groups)
}

fn short_status_file(root: &str, relative: &str, limit: usize) -> Result<Option<Vector<u8>>, RepositoryError> {
    validate_worktree_path(relative)?;
    #[cfg(windows)]
    {
        let mut pins = Vector::new();
        linked_write::pin(root, &mut pins)?;
        let mut parent = Text::from(root);
        let mut parts = relative.split('/').peekable();
        while let Some(name) = parts.next() {
            if !linked_write::ordinary_name(name) {
                return Err(RepositoryError::InvalidWorktreePath);
            }
            let entries = read_directory(&parent)?;
            let Some(entry) = entries.iter().find(|entry| entry.name.eq_ignore_ascii_case(name)) else {
                return Ok(None);
            };
            if entry.name.as_str() != name || entry.is_symlink {
                return Err(RepositoryError::UnsupportedLayout);
            }
            parent = join_path(&parent, name);
            if parts.peek().is_none() {
                let file = File::try_open_regular(&parent)?.ok_or(RepositoryError::UnsupportedLayout)?;
                return Ok(Some(read_open_file_bounded(file, limit)?));
            }
            pins.push(File::pin_directory(&parent)?);
        }
        Err(RepositoryError::InvalidWorktreePath)
    }
    #[cfg(target_os = "linux")]
    {
        DirectoryCapability::open_root(root)?.try_open_regular(relative)?
            .map(|file| read_open_file_bounded(file, limit))
            .transpose()
    }
}

fn ordinary_stash_actor(actor: &str) -> bool {
    let mut suffix = actor.rsplitn(3, ' ');
    let (Some(zone), Some(timestamp), Some(identity)) = (suffix.next(), suffix.next(), suffix.next()) else {
        return false;
    };
    let [b'+' | b'-', hours @ .., minute_tens, minute_ones] = zone.as_bytes() else { return false };
    let Some((name, email)) = identity.strip_suffix('>').and_then(|id| id.rsplit_once(" <")) else {
        return false;
    };
    hours.len() == 2 && hours.iter().all(u8::is_ascii_digit) && hours <= b"23".as_slice()
        && (b'0'..=b'5').contains(minute_tens) && minute_ones.is_ascii_digit()
        && !timestamp.is_empty() && timestamp.bytes().all(|byte| byte.is_ascii_digit())
        && timestamp.parse::<u64>().is_ok()
        && !name.is_empty() && !email.is_empty()
        && [name, email].into_iter().all(|field| !field.contains(['<', '>']) && !field.chars().any(char::is_control))
}

fn tracking_value<'a>(
    config: &'a str,
    section: &str,
    key: &str,
) -> Result<Option<&'a str>, RepositoryError> {
    let mut active = false;
    let mut value = None;
    for line in config.lines().map(str::trim) {
        if line.starts_with('[') {
            if line != section && line.eq_ignore_ascii_case(section) {
                return Err(RepositoryError::UnsupportedLayout);
            }
            active = line == section;
        } else if active
            && let Some((name, field)) = line.split_once('=')
            && name.trim().eq_ignore_ascii_case(key)
            && value.replace(field.trim()).is_some()
        {
            return Err(RepositoryError::UnsupportedLayout);
        }
    }
    Ok(value)
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum StatusUntracked {
    No,
    Normal,
    All,
}

impl StatusUntracked {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "normal" => Some(Self::Normal),
            "all" => Some(Self::All),
            _ if ["", "no", "false", "off"].iter().any(|word| value.eq_ignore_ascii_case(word)) => Some(Self::No),
            _ if ["yes", "true", "on"].iter().any(|word| value.eq_ignore_ascii_case(word)) => Some(Self::Normal),
            _ => {
                let value = status_boolean_number(value)?;
                Some(if value == 0 { Self::No } else { Self::Normal })
            }
        }
    }
}

fn status_boolean_number(value: &str) -> Option<i32> {
    let value = value.trim_start_matches(|c: char| c.is_ascii_whitespace());
    let (negative, value) = match value.as_bytes().first() {
        Some(b'-') => (true, &value[1..]),
        Some(b'+') => (false, &value[1..]),
        _ => (false, value),
    };
    if !value.as_bytes().first()?.is_ascii_digit() {
        return None;
    }
    let (value, multiplier) = match value.as_bytes().last() {
        Some(b'k' | b'K') => (&value[..value.len() - 1], 1 << 10),
        Some(b'm' | b'M') => (&value[..value.len() - 1], 1 << 20),
        Some(b'g' | b'G') => (&value[..value.len() - 1], 1 << 30),
        _ => (value, 1),
    };
    let (digits, radix) = if let Some(hex) = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")) {
        (hex, 16)
    } else if value.starts_with('0') {
        (value, 8)
    } else {
        (value, 10)
    };
    if digits.starts_with(['+', '-']) { return None; }
    let magnitude = i64::from(u32::from_str_radix(digits, radix).ok()?).checked_mul(multiplier)?;
    i32::try_from(if negative { -magnitude } else { magnitude }).ok()
}

fn status_config_mode(line: &str) -> Result<StatusUntracked, RepositoryError> {
    if line.eq_ignore_ascii_case("showuntrackedfiles") {
        return Ok(StatusUntracked::Normal);
    }
    let (key, value) = line.split_once('=').ok_or(RepositoryError::UnsupportedLayout)?;
    if !key.trim().eq_ignore_ascii_case("showuntrackedfiles") {
        return Err(RepositoryError::UnsupportedLayout);
    }
    let value = value.trim_start();
    let value = if let Some(quoted) = value.strip_prefix('"') {
        let (value, rest) = quoted.split_once('"').ok_or(RepositoryError::UnsupportedLayout)?;
        let rest = rest.trim_start();
        if !rest.is_empty() && !rest.starts_with(['#', ';']) {
            return Err(RepositoryError::UnsupportedLayout);
        }
        value
    } else {
        value.split(['#', ';']).next().unwrap_or("").trim_end()
    };
    if value.contains(['"', '\\']) || value.chars().any(char::is_control) {
        return Err(RepositoryError::UnsupportedLayout);
    }
    StatusUntracked::parse(value).ok_or(RepositoryError::InvalidStatusUntrackedMode)
}

fn status_config(root: &str) -> Result<Text, RepositoryError> {
    let bytes = short_status_file(root, "config", 1024 * 1024)?
        .ok_or(RepositoryError::UnsupportedLayout)?;
    Text::try_from_utf8(bytes).map_err(|_| RepositoryError::UnsupportedLayout)
}

impl Repository {
    pub fn release_porcelain_at(start: &str, all: bool) -> Result<Text, RepositoryError> {
        Self::release_porcelain_with_options(start, all.then_some(StatusUntracked::All), false)
    }

    pub fn release_porcelain_z_at(start: &str, all: bool) -> Result<Text, RepositoryError> {
        Self::release_porcelain_with_options(start, all.then_some(StatusUntracked::All), true)
    }

    pub fn release_porcelain_with_options(
        start: &str,
        untracked: Option<StatusUntracked>,
        nul: bool,
    ) -> Result<Text, RepositoryError> {
        Self::status_rows_at(start, untracked, StatusOutput::V1 { branch: false, nul })
    }

    pub fn release_status_literal_at(start: &str, path: &Text, nul: bool) -> Result<Text, RepositoryError> {
        if path.len() > diff_stat::MAX_LISTING_SELECTOR_BYTES {
            return Err(RepositoryError::FileTooLarge);
        }
        Self::status_rows_at(start, Some(StatusUntracked::No), StatusOutput::V1Literal { path, nul })
    }

    pub fn release_porcelain_v1_branch_at(
        start: &str,
        untracked: Option<StatusUntracked>,
        nul: bool,
    ) -> Result<Text, RepositoryError> {
        Self::status_rows_at(start, untracked, StatusOutput::V1 { branch: true, nul })
    }

    pub fn release_porcelain_v2_at(
        start: &str,
        untracked: Option<StatusUntracked>,
        branch: bool,
        nul: bool,
        show_stash: bool,
    ) -> Result<Text, RepositoryError> {
        Self::status_rows_at(start, untracked, StatusOutput::V2 { branch, nul, renames: StatusRenames::Conservative, no_ahead_behind: false, show_stash })
    }

    pub fn release_porcelain_v2_exact_renames_at(
        start: &str,
        untracked: Option<StatusUntracked>,
        branch: bool,
    ) -> Result<Text, RepositoryError> {
        Self::status_rows_at(start, untracked, StatusOutput::V2 { branch, nul: true, renames: StatusRenames::Exact, no_ahead_behind: false, show_stash: false })
    }

    pub fn release_porcelain_v2_no_renames_at(
        start: &str,
        untracked: Option<StatusUntracked>,
        branch: bool,
    ) -> Result<Text, RepositoryError> {
        Self::status_rows_at(start, untracked, StatusOutput::V2 { branch, nul: true, renames: StatusRenames::Disabled, no_ahead_behind: false, show_stash: false })
    }

    pub fn release_porcelain_v2_without_ahead_behind_at(
        start: &str,
        untracked: Option<StatusUntracked>,
        nul: bool,
        exact_renames: bool,
        show_stash: bool,
    ) -> Result<Text, RepositoryError> {
        let renames = if exact_renames { StatusRenames::Exact } else { StatusRenames::Conservative };
        Self::status_rows_at(start, untracked, StatusOutput::V2 {
            branch: true, nul, renames, no_ahead_behind: true, show_stash,
        })
    }

    pub fn short_branch_status_at(start: &str) -> Result<Text, RepositoryError> {
        Self::status_rows_at(start, None, StatusOutput::ShortBranch)
    }

    fn short_status_head(&self, allow_merge: bool) -> Result<(Option<Text>, Option<ObjectId>), RepositoryError> {
        let admin = self.worktree_admin();
        for entry in read_directory(admin)? {
            if allow_merge && entry.name == "MERGE_HEAD" {
                continue;
            }
            if ["rebase-merge", "rebase-apply", "MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "BISECT_START", "sequencer"]
                .iter().any(|name| entry.name.eq_ignore_ascii_case(name)) {
                return Err(RepositoryError::UnsupportedLayout);
            }
        }
        let bytes = short_status_file(admin, "HEAD", 4096)?.ok_or(RepositoryError::InvalidHead)?;
        let head = core::str::from_utf8(&bytes).map_err(|_| RepositoryError::InvalidHead)?
            .trim_end_matches(['\r', '\n']);
        let Some(reference) = head.strip_prefix("ref: ") else {
            let id = ObjectId::parse_for(self.object_format, head).ok_or(RepositoryError::InvalidHead)?;
            return Ok((None, Some(id)));
        };
        let branch = reference.strip_prefix("refs/heads/").ok_or(RepositoryError::InvalidHead)?;
        validate_reference(reference)?;
        Ok((Some(Text::from(branch)), self.short_status_ref(reference)?))
    }

    fn short_status_ref(&self, reference: &str) -> Result<Option<ObjectId>, RepositoryError> {
        validate_reference(reference)?;
        let id = match short_status_file(&self.git_dir, reference, 4096)? {
            Some(bytes) => {
                let value = core::str::from_utf8(&bytes).map_err(|_| RepositoryError::InvalidReference)?
                    .trim_end_matches(['\r', '\n']);
                Some(ObjectId::parse_for(self.object_format, value).ok_or(RepositoryError::InvalidReference)?)
            }
            None => match short_status_file(&self.git_dir, "packed-refs", MAX_PACKED_REFS_BYTES)? {
                Some(bytes) => {
                    let packed = core::str::from_utf8(&bytes).map_err(|_| RepositoryError::InvalidReference)?;
                    self.parse_packed_reference_records(packed)?.into_iter()
                        .find(|(name, _, _)| {
                            name == reference || (cfg!(windows) && name.eq_ignore_ascii_case(reference))
                        })
                        .map(|(name, id, _)| {
                            if name == reference { Ok(id) } else { Err(RepositoryError::UnsupportedLayout) }
                        })
                        .transpose()?
                }
                None => None,
            },
        };
        Ok(id)
    }

    fn status_stash_snapshot(&self) -> Result<(Option<ObjectId>, Option<Vector<u8>>), RepositoryError> {
        let log = short_status_file(&self.git_dir, "logs/refs/stash", 64 * 1024)?;
        let tip = if log.as_ref().is_some_and(|bytes| !bytes.is_empty()) {
            Some(self.short_status_ref("refs/stash")?.ok_or(RepositoryError::InvalidReference)?)
        } else {
            None
        };
        Ok((tip, log))
    }

    fn status_stash_count(&self, tip: ObjectId, log: &[u8]) -> Result<usize, RepositoryError> {
        let format = self.object_format;
        let records = core::str::from_utf8(log).ok().and_then(|text| text.strip_suffix('\n'))
            .ok_or(RepositoryError::InvalidReference)?;
        let mut expected_old = ObjectId::zero(format);
        let mut count = 0;
        for record in records.split('\n') {
            if count == 256 { return Err(RepositoryError::TooManyFiles); }
            let (ids_and_actor, message) = record.split_once('\t').ok_or(RepositoryError::InvalidReference)?;
            let mut fields = ids_and_actor.splitn(3, ' ');
            let old = fields.next().and_then(|hex| ObjectId::parse_for(format, hex))
                .ok_or(RepositoryError::InvalidReference)?;
            let new = fields.next().and_then(|hex| ObjectId::parse_for(format, hex))
                .ok_or(RepositoryError::InvalidReference)?;
            let actor = fields.next().ok_or(RepositoryError::InvalidReference)?;
            if old != expected_old || new.is_zero() || !ordinary_stash_actor(actor)
                || message.is_empty() || message.chars().any(char::is_control)
            {
                return Err(RepositoryError::InvalidReference);
            }
            expected_old = new;
            count += 1;
        }
        if expected_old != tip { return Err(RepositoryError::InvalidReference); }
        // Older IDs describe reflog transitions. Only the live ref is resolved.
        self.read_commit(tip)?;
        Ok(count)
    }

    fn check_local_tracking_label(&self, branch: &str) -> Result<(), RepositoryError> {
        if !ordinary(branch) || branch.split('/').count() > MAX_DEPTH {
            return Err(RepositoryError::UnsupportedLayout);
        }
        let first = branch.split('/').next().ok_or(RepositoryError::UnsupportedLayout)?;
        if read_directory(self.worktree_admin())?.iter().any(|entry| same_query_ref(&entry.name, first))
            || (self.linked_admin.is_some()
                && read_directory(&self.git_dir)?.iter().any(|entry| same_query_ref(&entry.name, first)))
        {
            return Err(RepositoryError::UnsupportedLayout);
        }
        // Stock Git may lengthen a label when another namespace resolves it.
        // This profile only emits an unambiguous short label.
        for candidate in [
            mrml_runtime::mrml_format!("refs/{branch}"),
            mrml_runtime::mrml_format!("refs/tags/{branch}"),
            mrml_runtime::mrml_format!("refs/remotes/{branch}"),
            mrml_runtime::mrml_format!("refs/remotes/{branch}/HEAD"),
        ] {
            if self.short_status_ref(&candidate)?.is_some() {
                return Err(RepositoryError::UnsupportedLayout);
            }
        }
        Ok(())
    }

    fn short_tracking_ref(&self, config: &str, branch: &str) -> Result<Option<(Text, Text)>, RepositoryError> {
        let section = mrml_runtime::mrml_format!("[branch \"{branch}\"]");
        let remote = tracking_value(config, &section, "remote")?;
        let merge = tracking_value(config, &section, "merge")?;
        let (remote, merge) = match (remote, merge) {
            (None, None) => return Ok(None),
            (Some(remote), Some(merge)) => (remote, merge),
            _ => return Err(RepositoryError::UnsupportedLayout),
        };
        let remote_branch = merge.strip_prefix("refs/heads/").ok_or(RepositoryError::UnsupportedLayout)?;
        validate_reference(merge)?;
        if remote == "." {
            self.check_local_tracking_label(remote_branch)?;
            return Ok(Some((remote_branch.into(), merge.into())));
        }
        if !ordinary(remote) || remote.contains(['/', ' ']) {
            return Err(RepositoryError::UnsupportedLayout);
        }
        let remote_section = mrml_runtime::mrml_format!("[remote \"{remote}\"]");
        let fetch = tracking_value(config, &remote_section, "fetch")?.ok_or(RepositoryError::UnsupportedLayout)?;
        let expected = mrml_runtime::mrml_format!("refs/heads/*:refs/remotes/{remote}/*");
        if fetch.strip_prefix('+').unwrap_or(fetch) != expected.as_str() {
            return Err(RepositoryError::UnsupportedLayout);
        }
        let label = mrml_runtime::mrml_format!("{remote}/{remote_branch}");
        let reference = mrml_runtime::mrml_format!("refs/remotes/{label}");
        validate_reference(&reference)?;
        Ok(Some((label, reference)))
    }

    fn check_short_tracking_scope(&self) -> Result<(), RepositoryError> {
        for marker in ["shallow", "info/grafts", "objects/info/alternates", "objects/info/http-alternates", "refs/replace"] {
            if short_status_file(&self.git_dir, marker, MAX_INDEX_BYTES)?.is_some() {
                return Err(RepositoryError::UnsupportedLayout);
            }
        }
        if let Some(bytes) = short_status_file(&self.git_dir, "packed-refs", MAX_PACKED_REFS_BYTES)? {
            let packed = core::str::from_utf8(&bytes).map_err(|_| RepositoryError::InvalidReference)?;
            if self.parse_packed_reference_records(packed)?.iter().any(|(name, _, _)| name.starts_with("refs/replace/")) {
                return Err(RepositoryError::UnsupportedLayout);
            }
        }
        Ok(())
    }

    fn short_tracking_counts(
        &self,
        local: ObjectId,
        upstream: Option<ObjectId>,
    ) -> Result<Option<(usize, usize)>, RepositoryError> {
        self.check_short_tracking_scope()?;
        const MAX_TRACKING_COMMITS: usize = 16_384;
        let mut left = self.reachable_commits_bounded(local, MAX_TRACKING_COMMITS)?;
        let Some(upstream) = upstream else { return Ok(None) };
        if local == upstream {
            return Ok(Some((0, 0)));
        }
        let mut right = self.reachable_commits_bounded(upstream, MAX_TRACKING_COMMITS)?;
        left.sort_unstable();
        right.sort_unstable();
        Ok(Some((
            left.iter().filter(|id| right.binary_search(id).is_err()).count(),
            right.iter().filter(|id| left.binary_search(id).is_err()).count(),
        )))
    }

    fn status_rows_at(
        start: &str,
        untracked_override: Option<StatusUntracked>,
        output: StatusOutput<'_>,
    ) -> Result<Text, RepositoryError> {
        let short_branch = matches!(output, StatusOutput::ShortBranch);
        let v2 = matches!(output, StatusOutput::V2 { .. });
        let exact_renames = matches!(output, StatusOutput::V2 { renames: StatusRenames::Exact, .. });
        let no_renames = matches!(output, StatusOutput::V2 { renames: StatusRenames::Disabled, .. });
        let short_header = short_branch || matches!(output, StatusOutput::V1 { branch: true, .. });
        let read_branch = short_header || v2;
        let print_branch = short_header || matches!(output, StatusOutput::V2 { branch: true, .. });
        let nul = matches!(output, StatusOutput::V1 { nul: true, .. }
            | StatusOutput::V1Literal { nul: true, .. } | StatusOutput::V2 { nul: true, .. });
        #[cfg(windows)]
        let mut status_directory_pins = Vector::new();
        let text_v2 = matches!(output, StatusOutput::V2 {
            nul: false, renames: StatusRenames::Conservative | StatusRenames::Exact, ..
        });
        let (repo, prefix) = if short_branch || text_v2 {
            let resolved = canonical_path(start)?;
            #[cfg(windows)]
            require_local_worktree_path(&resolved)?;
            let directory = if path_is_directory(&resolved) {
                resolved
            } else if short_branch {
                return Err(RepositoryError::UnsupportedLayout);
            } else {
                parent_path(&resolved).ok_or(RepositoryError::NotRepository)?.into()
            };
            let repo = Self::discover_from_directory(directory.clone(), true)?;
            let prefix = if directory == repo.worktree {
                Text::new()
            } else {
                let separator = if cfg!(windows) { '\\' } else { '/' };
                let suffix = directory.strip_prefix(repo.worktree.as_str())
                    .and_then(|tail| tail.strip_prefix(separator))
                    .ok_or(RepositoryError::UnsupportedLayout)?;
                let prefix = Text::from(suffix);
                #[cfg(windows)]
                let prefix = prefix.replace("\\", "/");
                if !ordinary(&prefix) || prefix.split('/').count() > MAX_DEPTH {
                    return Err(RepositoryError::UnsupportedLayout);
                }
                #[cfg(windows)]
                let prefix = short_status_windows_prefix(
                    &repo.worktree,
                    &prefix,
                    &mut status_directory_pins,
                )?;
                prefix
            };
            (repo, prefix)
        } else {
            (Self::discover_layout(start, true)?, Text::new())
        };
        let literal = if let StatusOutput::V1Literal { path, .. } = output {
            Some((repo.stat_selection(start, core::slice::from_ref(path))?, path.ends_with('/')))
        } else {
            None
        };
        let config = status_config(&repo.git_dir)?;
        let mut configured_untracked = None;
        let mut section = "";
        for raw in config.lines() {
            let line = raw.trim();
            if line.ends_with('\\') {
                return Err(RepositoryError::UnsupportedLayout);
            }
            if line.starts_with('[') {
                section = line.split_at_checked("[status]".len())
                    .filter(|(header, tail)| header.eq_ignore_ascii_case("[status]")
                        && (tail.trim().is_empty() || tail.trim_start().starts_with(['#', ';'])))
                    .map_or(line, |_| "[status]");
                if print_branch {
                    let inner = section.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
                        .ok_or(RepositoryError::UnsupportedLayout)?;
                    if !matches!(inner, "status" | "core" | "extensions" | "user" | "gpg" | "gpg \"ssh\"") {
                        let (kind, name) = inner.split_once(" \"").ok_or(RepositoryError::UnsupportedLayout)?;
                        let name = name.strip_suffix('"').ok_or(RepositoryError::UnsupportedLayout)?;
                        if !matches!(kind, "branch" | "remote") || !ordinary(name) || name.contains(' ') {
                            return Err(RepositoryError::UnsupportedLayout);
                        }
                    }
                }
                continue;
            }
            if line.is_empty() || line.starts_with(['#',';']) { continue; }
            if section == "[status]" {
                configured_untracked = Some(status_config_mode(line)?);
                continue;
            }
            let (key, value) = line.split_once('=').ok_or(RepositoryError::UnsupportedLayout)?;
            let key = key.trim(); let value = value.trim();
            let safe = match section {
                "[core]" => match key {
                    "filemode" | "ignorecase" | "symlinks" | "logallrefupdates" => matches!(value,"true"|"false"),
                    "bare" | "autocrlf" => value == "false",
                    "repositoryformatversion" => matches!(value, "0"|"1"),
                    _ => false,
                },
                "[extensions]" => key == "objectformat" && value == "sha256",
                "[user]" => matches!(key,"name"|"email"),
                // Status never signs or verifies. Accept the exact SSH settings
                // used by the verification workflow without resolving the file.
                "[gpg]" => key.eq_ignore_ascii_case("format") && value == "ssh",
                "[gpg \"ssh\"]" => key.eq_ignore_ascii_case("allowedSignersFile")
                    && !value.is_empty()
                    && !value.contains(['"', '\\', '#', ';'])
                    && !value.chars().any(char::is_control),
                _ if print_branch && section.starts_with("[branch \"") =>
                    matches!(key, "remote" | "merge") && !value.contains(['"', '\\', '#', ';']),
                _ if print_branch && section.starts_with("[remote \"") =>
                    matches!(key, "url" | "fetch") && !value.ends_with('\\'),
                _ => section.starts_with("[remote \"") || section.starts_with("[branch \""),
            };
            if !safe { return Err(RepositoryError::UnsupportedLayout); }
        }
        let untracked = untracked_override
            .or(configured_untracked)
            .unwrap_or(StatusUntracked::Normal);
        for entry in read_directory(&repo.git_dir)? {
            if entry.name.eq_ignore_ascii_case("info") {
                if !entry.is_directory || entry.is_symlink { return Err(RepositoryError::UnsupportedLayout); }
                let info = join_path(&repo.git_dir, &entry.name);
                for item in read_directory(&info)? {
                    if item.name.eq_ignore_ascii_case("attributes") { return Err(RepositoryError::UnsupportedLayout); }
                    if untracked != StatusUntracked::No && item.name.eq_ignore_ascii_case("exclude") {
                        if item.is_directory || item.is_symlink { return Err(RepositoryError::UnsupportedLayout); }
                        let excluded = read_file_text_bounded(&join_path(&info,&item.name),65536)?;
                        if excluded.lines().any(|line| !line.is_empty() && !line.starts_with('#')) {
                            return Err(RepositoryError::UnsupportedLayout);
                        }
                    }
                }
            }
        }
        let monitors_mode = repo.config_value("core","filemode")?.as_deref() != Some("false");
        #[cfg(windows)]
        if monitors_mode { return Err(RepositoryError::UnsupportedLayout); }
        let show_stash = matches!(output, StatusOutput::V2 { show_stash: true, .. });
        let conflict_profile = cfg!(target_os = "linux") && v2 && nul && !exact_renames && !show_stash;
        let read_merge = || short_status_file(repo.worktree_admin(), "MERGE_HEAD", 128);
        let merge_image = if conflict_profile { read_merge()? } else { None };
        let branch = read_branch.then(|| repo.short_status_head(merge_image.is_some())).transpose()?;
        let head = if let Some((_, id)) = &branch {
            *id
        } else {
            Some(repo.head()?.ok_or(RepositoryError::ReferenceMissing)?)
        };
        let base = match head {
            Some(id) => repo.tree_index(repo.read_commit(id)?.tree)?,
            None => Index::empty_with_format(repo.object_format),
        };
        let index_path = join_path(repo.worktree_admin(), "index");
        let read_index = || {
            if read_branch {
                short_status_file(repo.worktree_admin(), "index", MAX_INDEX_BYTES)
            } else {
                Ok(Some(read_open_file_bounded(File::open_regular(&index_path)?, MAX_INDEX_BYTES)?))
            }
        };
        let image = read_index()?;
        let allow_intent = v2 && nul && !print_branch && !exact_renames && !show_stash
            && untracked == StatusUntracked::No && repo.linked_admin.is_none() && merge_image.is_none();
        let (index, intents) = match &image {
            Some(bytes) if allow_intent => Index::parse_for_v2_status(bytes, repo.object_format)?,
            Some(bytes) => (Index::parse_for_update(bytes, repo.object_format, true)?, Vector::new()),
            None if head.is_none() => (Index::empty_with_format(repo.object_format), Vector::new()),
            None => return Err(RepositoryError::UnsupportedLayout),
        };
        if index.entries.windows(2).any(|pair| {
            (&pair[0].path, pair[0].stage) >= (&pair[1].path, pair[1].stage)
        }) {
            return Err(RepositoryError::UnsupportedLayout);
        }
        for entry in base.entries.iter().chain(index.entries.iter()) {
            if !ordinary(&entry.path) || !matches!(entry.mode,0o100644|0o100755)
                || entry.path.split('/' ).any(|s| (entry.path.as_str() != ".gitattributes" && s.eq_ignore_ascii_case(".gitattributes")) || s.eq_ignore_ascii_case(".gitmodules")) {
                return Err(RepositoryError::UnsupportedLayout);
            }
        }
        for intent in &intents {
            let path = intent.path.as_str();
            if !ordinary(path) || path.contains('/') || path.starts_with('.')
                || base.entry(path).is_some()
                || index.entries.binary_search_by(|entry| entry.path.as_str().cmp(path)).is_ok()
            {
                return Err(RepositoryError::UnsupportedLayout);
            }
        }
        let conflicts = unmerged_status_groups(&base, &index, merge_image.is_some())?;
        #[cfg(target_os = "linux")]
        let conflict_root = if conflicts.is_empty() { None } else {
            Some(DirectoryCapability::open_root(&repo.worktree)?)
        };
        if let Some(image) = &merge_image {
            if conflicts.is_empty() || head.is_none() { return Err(RepositoryError::UnsupportedLayout); }
            let id = core::str::from_utf8(image).ok()
                .and_then(|text| text.strip_suffix('\n'))
                .and_then(|text| ObjectId::parse_for(repo.object_format, text))
                .ok_or(RepositoryError::UnsupportedLayout)?;
            repo.read_commit(id)?;
        }
        let attrs = repo.read_tracked_worktree_file(".gitattributes", 65536)?;
        if attrs.is_none() && index.entry(".gitattributes").is_some() { return Err(RepositoryError::UnsupportedLayout); }
        let rules = release_attributes(attrs.as_deref().unwrap_or_default())?;
        if untracked == StatusUntracked::No {
            repo.check_tracked_attribute_scope(&index)?;
        }
        let ignore_case = repo.config_value("core","ignorecase")?.as_deref() == Some("true");
        let mut paths: Vector<&str> = base.entries.iter().chain(index.entries.iter())
            .map(|entry| entry.path.as_str()).collect();
        paths.sort_unstable();
        let mut previous = "";
        let mut rows = Vector::new();
        for path in paths {
            if path == previous { continue; }
            previous = path;
            if conflicts.binary_search_by(|entries| entries[0].path.as_str().cmp(path)).is_ok() {
                continue;
            }
            rows.push((base.entry(path), index.entry(path)));
        }
        if exact_renames {
            super::diff_stat::pair_exact_renames(&mut rows)?;
        }
        let mut tracking = None;
        let mut out = if let (StatusOutput::V2 { branch: true, no_ahead_behind, .. }, Some((name, id))) = (&output, &branch) {
            let mut out = Text::new();
            let oid = id.map_or_else(|| Text::from("(initial)"), ObjectId::to_hex);
            let label = name.as_deref().unwrap_or("(detached)");
            append_v2(&mut out, mrml_runtime::mrml_format!("# branch.oid {oid}"), nul)?;
            append_v2(&mut out, mrml_runtime::mrml_format!("# branch.head {label}"), nul)?;
            if let Some(name) = name
                && let Some((upstream, reference)) = repo.short_tracking_ref(&config, name)?
            {
                let target = repo.short_status_ref(&reference)?;
                append_v2(&mut out, mrml_runtime::mrml_format!("# branch.upstream {upstream}"), nul)?;
                if *no_ahead_behind {
                    repo.check_short_tracking_scope()?;
                    if let Some(target) = target {
                        // The local tip was already verified when its tree was read.
                        repo.read_commit(target)?;
                        if let Some(local) = id {
                            let summary = if *local == target { "# branch.ab +0 -0" } else { "# branch.ab +? -?" };
                            append_v2(&mut out, Text::from(summary), nul)?;
                        }
                    }
                } else {
                    let local = id.ok_or(RepositoryError::UnsupportedLayout)?;
                    if let Some((ahead, behind)) = repo.short_tracking_counts(local, target)? {
                        append_v2(&mut out, mrml_runtime::mrml_format!("# branch.ab +{ahead} -{behind}"), nul)?;
                    }
                }
                tracking = Some((reference, target));
            }
            out
        } else if short_header {
            let mut header = match &branch {
                Some((Some(name), id)) => match repo.short_tracking_ref(&config, name)? {
                    Some((upstream, reference)) => {
                        let local = id.ok_or(RepositoryError::UnsupportedLayout)?;
                        let target = repo.short_status_ref(&reference)?;
                        let suffix = match repo.short_tracking_counts(local, target)? {
                            None => Text::from(" [gone]"),
                            Some((0, 0)) => Text::new(),
                            Some((ahead, 0)) => mrml_runtime::mrml_format!(" [ahead {ahead}]"),
                            Some((0, behind)) => mrml_runtime::mrml_format!(" [behind {behind}]"),
                            Some((ahead, behind)) => mrml_runtime::mrml_format!(" [ahead {ahead}, behind {behind}]"),
                        };
                        tracking = Some((reference, target));
                        mrml_runtime::mrml_format!("## {name}...{upstream}{suffix}")
                    }
                    None if id.is_none() => mrml_runtime::mrml_format!("## No commits yet on {name}"),
                    None => mrml_runtime::mrml_format!("## {name}"),
                },
                Some((None, _)) => Text::from("## HEAD (no branch)"),
                None => return Err(RepositoryError::UnsupportedLayout),
            };
            header.push(if nul { '\0' } else { '\n' });
            header
        } else {
            Text::new()
        };
        let stash = show_stash.then(|| repo.status_stash_snapshot()).transpose()?;
        if let Some((Some(tip), Some(log))) = &stash {
            let count = repo.status_stash_count(*tip, log)?;
            append_v2(&mut out, mrml_runtime::mrml_format!("# stash {count}"), nul)?;
        }
        let mut added = false;
        let mut deleted = false;
        let mut rows = rows.into_iter().peekable();
        let mut intents = intents.iter().peekable();
        loop {
            if let Some(intent) = intents.peek().copied()
                && rows.peek().and_then(|(h, i)| (*i).or(*h))
                    .is_none_or(|entry| intent.path < entry.path)
            {
                intents.next();
                let mode = repo.with_tracked_worktree_file(&intent.path, |_file| {
                    let _file = _file.ok_or(RepositoryError::UnsupportedLayout)?;
                    #[cfg(target_os = "linux")]
                    if monitors_mode {
                        return Ok(if _file.metadata()?.mode & 0o100 != 0 { 0o100755 } else { 0o100644 });
                    }
                    Ok(intent.mode)
                })?;
                let row = tracked_v2(repo.object_format, (' ', 'A'), (None, None), mode, &intent.path);
                append_v2(&mut out, row, nul)?;
                continue;
            }
            let Some((h, i)) = rows.next() else { break };
            let Some(entry) = i.or(h) else { continue };
            let path = &entry.path;
            let x = match (h,i) {
                (Some(a),Some(b)) if a.path != b.path => 'R',
                (None,Some(_)) => { added = true; 'A' }
                (Some(_),None) => { deleted = true; 'D' }
                (Some(a),Some(b)) if a.id != b.id || a.mode != b.mode => 'M',
                _ => ' ',
            };
            if let Some((selected, directory_only)) = &literal
                && (!diff_stat::stat_path_selected(path, selected, ignore_case)?
                    || (*directory_only && selected.first().is_some_and(|name| name.as_str() == path.as_str())))
            {
                continue;
            }
            let mut y = ' ';
            let mut worktree_mode = 0;
            if let Some(entry) = i {
                let working = repo.with_tracked_worktree_file(path, |file| {
                    let Some(file) = file else { return Ok(None) };
                    let mode = entry.mode;
                    #[cfg(target_os = "linux")]
                    let mode = if monitors_mode {
                        if file.metadata()?.mode & 0o100 != 0 { 0o100755 } else { 0o100644 }
                    } else {
                        mode
                    };
                    Ok(Some((read_open_file_bounded(file, MAX_WORKTREE_FILE)?, mode)))
                })?;
                match working {
                    None => y = 'D',
                    Some((mut bytes, observed_mode)) => {
                        worktree_mode = observed_mode;
                        // Git treats a differing nonzero cached worktree size as modified
                        // before comparing the cleaned blob.
                        if entry.size != 0 && bytes.len() != entry.size as usize { y = 'M'; }
                        let folded = path.to_ascii_lowercase();
                        if ignore_case && rules.iter().any(|r| text_lf_rule(r,path) != text_lf_rule(r,&folded)) {
                            return Err(RepositoryError::UnsupportedLayout);
                        }
                        if rules.iter().any(|r| text_lf_rule(r,path)) {
                            let mut write = 0;
                            for read in 0..bytes.len() {
                                if bytes[read] == b'\r' && bytes.get(read+1) == Some(&b'\n') { continue; }
                                bytes[write] = bytes[read];
                                write += 1;
                            }
                            bytes.truncate(write);
                        }
                        if observed_mode != entry.mode
                            || ObjectId::blob_with_format(repo.object_format, &bytes) != entry.id
                        {
                            y = 'M';
                        }
                    }
                }
            }
            if x != ' ' || y != ' ' {
                if v2 {
                    let relative;
                    let display_path = if prefix.is_empty() {
                        path.as_str()
                    } else {
                        relative = short_status_path(&prefix, path)?;
                        relative.as_str()
                    };
                    let mut row = tracked_v2(repo.object_format, (x, y), (h, i), worktree_mode, display_path);
                    if x == 'R' && !nul {
                        let source = h.ok_or(RepositoryError::UnsupportedLayout)?;
                        row.push('\t');
                        if prefix.is_empty() {
                            row.push_str(&source.path);
                        } else {
                            row.push_str(&short_status_path(&prefix, &source.path)?);
                        }
                    }
                    append_v2(&mut out, row, nul)?;
                    if x == 'R' && nul {
                        let source = h.ok_or(RepositoryError::UnsupportedLayout)?;
                        append_v2(&mut out, source.path.clone(), true)?;
                    }
                } else {
                    record(&mut out, x, y, path, &prefix, nul)?;
                }
            }
        }
        if added && deleted && !no_renames && !exact_renames { return Err(RepositoryError::UnsupportedLayout); }
        #[cfg(target_os = "linux")]
        if let Some(root) = &conflict_root {
            for entries in conflicts {
                let worktree_mode = match root.try_open_exact_regular_child(&entries[0].path, 4096)? {
                    None => 0,
                    Some(file) if monitors_mode && file.metadata()?.mode & 0o100 != 0 => 0o100755,
                    Some(_) => 0o100644,
                };
                append_v2(&mut out, unmerged_v2(repo.object_format, entries, worktree_mode)?, true)?;
            }
        }
        if untracked != StatusUntracked::No {
            let ignore = repo.read_tracked_worktree_file(".gitignore", 65536)?.unwrap_or_default();
            let rules = core::str::from_utf8(&ignore).map_err(|_| RepositoryError::UnsupportedLayout)?;
            for rule in rules.lines().filter(|r| !r.is_empty() && !r.starts_with('#')) {
                let name = rule.strip_suffix('/').unwrap_or(rule);
                let name = name.strip_prefix("**/").unwrap_or(name);
                let name = name.strip_prefix("*.").or_else(|| name.strip_suffix('*')).unwrap_or(name);
                if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) {
                    return Err(RepositoryError::UnsupportedLayout);
                }
            }
            let mut unknown = Vector::new();
            let mut budget = MAX_WORKTREE_ENTRIES;
            let read_children = |prefix: &str, _remaining: usize| {
                #[cfg(target_os = "linux")]
                if let Some(root) = &conflict_root {
                    let limit = _remaining.min(4096);
                    return if prefix.is_empty() {
                        root.read_directory_complete(limit)
                    } else {
                        root.open_directory(prefix.trim_end_matches('/'))?.read_directory_complete(limit)
                    };
                }
                read_directory(&join_path(&repo.worktree, prefix))
            };
            repo.release_untracked("",0,&index,rules,untracked == StatusUntracked::All,&mut unknown,&mut budget,&read_children)?;
            unknown.sort_unstable_by(|a,b| a.as_bytes().cmp(b.as_bytes()));
            for path in unknown {
                if v2 {
                    let path = if prefix.is_empty() { path } else { short_status_path(&prefix, &path)? };
                    append_v2(&mut out, mrml_runtime::mrml_format!("? {path}"), nul)?;
                } else {
                    record(&mut out, '?', '?', &path, &prefix, nul)?;
                }
            }
        }
        let head_changed = if read_branch {
            Some(repo.short_status_head(merge_image.is_some())?) != branch
        } else {
            repo.head()? != head
        };
        let upstream_changed = match tracking {
            Some((reference, target)) => {
                if let Some(branch) = reference.strip_prefix("refs/heads/") {
                    repo.check_local_tracking_label(branch)?;
                }
                repo.short_status_ref(&reference)? != target
            }
            None => false,
        };
        if repo.read_tracked_worktree_file(".gitattributes",65536)? != attrs
            || head_changed || upstream_changed || read_index()? != image
            || (conflict_profile && read_merge()? != merge_image)
            || (show_stash && Some(repo.status_stash_snapshot()?) != stash)
            || status_config(&repo.git_dir)? != config
        {
            return Err(RepositoryError::UnsupportedLayout);
        }
        if untracked == StatusUntracked::No {
            repo.check_tracked_attribute_scope(&index)?;
        }
        #[cfg(target_os = "linux")]
        if let Some(root) = &conflict_root {
            let retained = root.metadata()?;
            let current = DirectoryCapability::open_root(&repo.worktree)?.metadata()?;
            if retained.links == 0 || (retained.device, retained.inode) != (current.device, current.inode) {
                return Err(RepositoryError::UnsupportedLayout);
            }
        }
        Ok(out)
    }

    // Only attribute files along indexed paths can affect tracked comparison.
    fn check_tracked_attribute_scope(&self, index: &Index) -> Result<(), RepositoryError> {
        let mut previous = "";
        let mut budget = MAX_WORKTREE_ENTRIES;
        for entry in &index.entries {
            let Some((parent, _)) = entry.path.rsplit_once('/') else { continue };
            for (offset, _) in parent.match_indices('/').chain(core::iter::once((parent.len(), ""))) {
                let ancestor = &parent[..offset];
                if previous == ancestor || previous.strip_prefix(ancestor).is_some_and(|tail| tail.starts_with('/')) {
                    continue;
                }
                budget = budget.checked_sub(1).ok_or(RepositoryError::TooManyFiles)?;
                let path = mrml_runtime::mrml_format!("{ancestor}/.gitattributes");
                if self.with_tracked_worktree_file(&path, |file| Ok(file.is_some()))? {
                    return Err(RepositoryError::UnsupportedLayout);
                }
            }
            previous = parent;
        }
        Ok(())
    }

    fn release_untracked(&self, prefix: &str, depth: usize, index: &Index, rules: &str, all: bool,
        out: &mut Vector<Text>, budget: &mut usize,
        read_children: &impl Fn(&str, usize) -> Result<Vector<mrml_runtime::DirectoryEntry>, FileError>,
    ) -> Result<(), RepositoryError> {
        if depth > MAX_DEPTH { return Err(RepositoryError::TooDeep); }
        for entry in read_children(prefix, *budget)? {
            let name = entry.name.as_str();
            if depth == 0 && name == ".git" { continue; }
            *budget = budget.checked_sub(1).ok_or(RepositoryError::TooManyFiles)?;
            if !ordinary(name) || entry.is_symlink || (name.eq_ignore_ascii_case(".gitattributes") && (depth != 0 || name != ".gitattributes"))
                || name.eq_ignore_ascii_case(".gitmodules") || (depth != 0 && name.eq_ignore_ascii_case(".gitignore")) {
                return Err(RepositoryError::UnsupportedLayout);
            }
            let path = mrml_runtime::mrml_format!("{prefix}{name}");
            if index.entries.binary_search_by(|entry| entry.path.cmp(&path)).is_ok() { continue; }
            let ignored = rules.lines().filter(|r| !r.is_empty() && !r.starts_with('#')).any(|r| {
                let pattern = r.trim_end_matches('/');
                let pattern = pattern.strip_prefix("**/").unwrap_or(pattern);
                (!r.ends_with('/') || entry.is_directory) && match pattern.strip_prefix('*') {
                    Some(ext) => name.ends_with(ext), None => match pattern.strip_suffix('*') { Some(prefix) => name.starts_with(prefix), None => name == pattern },
                }
            });
            if ignored { continue; }
            if entry.is_directory {
                let dir = mrml_runtime::mrml_format!("{path}/");
                let before = out.len();
                self.release_untracked(&dir,depth+1,index,rules,all,out,budget,read_children)?;
                if !all && out.len() > before && !index.entries.iter().any(|e| e.path.starts_with(dir.as_str())) {
                    out.truncate(before); out.push(dir);
                }
            } else { out.push(path); }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_v2_distinguishes_intent_to_add_from_staged_empty() {
        let intent_path = "intent.txt";
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let root = join_path(
                &mrml_runtime::temporary_directory(),
                &mrml_runtime::mrml_format!(
                    "mrml-status-intent-{format:?}-{}",
                    mrml_runtime::process_id(),
                ),
            );
            let repo = Repository::init_with_format(&root, format).unwrap();
            repo.set_config_value("core", "filemode", "false").unwrap();
            write_file(&join_path(&root, intent_path), b"pending\n").unwrap();
            write_file(&join_path(&root, "staged.txt"), b"").unwrap();
            repo.stage(&[Text::from("staged.txt")]).unwrap();

            let status = || {
                Repository::release_porcelain_v2_at(
                    &root, Some(StatusUntracked::No), false, true, false,
                ).unwrap()
            };
            let index_path = join_path(&repo.git_dir, "index");
            let original = read_file_bounded(&index_path, 4096).unwrap();
            let zero = ObjectId::zero(format);
            let empty = ObjectId::blob_with_format(format, b"");
            let staged = mrml_runtime::mrml_format!(
                "1 A. N... 000000 100644 100644 {zero} {empty} staged.txt\0",
            );
            assert_eq!(status(), staged);
            assert_eq!(read_file_bounded(&index_path, 4096).unwrap(), original);

            let mut index = repo.index().unwrap();
            index.upsert(IndexEntry {
                path: intent_path.into(),
                id: empty,
                mode: 0o100644,
                size: 0,
                stage: 0,
            });
            let mut image = index.encode().unwrap();
            // The first entry has room for the extended word in its existing padding.
            let flags = 12 + 40 + format.hash_len();
            let name = flags + 2;
            let name_end = name + intent_path.len() + 1;
            assert_eq!(&image[name..name_end], b"intent.txt\0");
            assert_eq!(&image[name_end..name_end + 2], &[0, 0]);
            image.copy_within(name..name_end, name + 2);
            image[4..8].copy_from_slice(&3u32.to_be_bytes());
            image[flags] |= 0x40;
            image[name..name + 2].copy_from_slice(&0x2000u16.to_be_bytes());
            let checksum_start = image.len() - format.hash_len();
            let checksum = format.hash_bytes(&image[..checksum_start]);
            image[checksum_start..].copy_from_slice(checksum.as_bytes());
            write_file(&index_path, &image).unwrap();

            let expected = mrml_runtime::mrml_format!(
                "1 .A N... 000000 000000 100644 {zero} {zero} intent.txt\0{staged}",
            );
            assert_eq!(status(), expected);
            assert_eq!(read_file_bounded(&index_path, 4096).unwrap(), image);
            mrml_runtime::remove_dir_all(&root).unwrap();
        }
    }


    #[test]
    fn status_ignores_only_the_supported_ssh_signing_settings() {
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let root = join_path(
                &mrml_runtime::temporary_directory(),
                &mrml_runtime::mrml_format!(
                    "mrml-status-ssh-{format:?}-{}",
                    mrml_runtime::process_id(),
                ),
            );
            let repo = Repository::init_with_format(&root, format).unwrap();
            repo.set_config_value("core", "filemode", "false").unwrap();
            write_file(&join_path(&root, "tracked"), b"initial\n").unwrap();
            repo.stage(&Vector::from([Text::from("tracked")])).unwrap();
            repo.commit("fixture", "fixture", "fixture@example.invalid", 1)
                .unwrap();
            write_file(&join_path(&root, "tracked"), b"edited\n").unwrap();
            let config_path = join_path(&repo.git_dir, "config");
            let config = read_file_text_bounded(&config_path, 4096).unwrap();
            let before_short = Repository::short_branch_status_at(&root).unwrap();
            let before_porcelain = Repository::release_porcelain_at(&root, false).unwrap();

            let supported = mrml_runtime::mrml_format!(
                "{config}\n[gpg]\nformat = ssh\n[gpg \"ssh\"]\nallowedSignersFile = absent file\n",
            );
            write_file(&config_path, supported.as_bytes()).unwrap();
            assert_eq!(Repository::short_branch_status_at(&root).unwrap(), before_short);
            assert_eq!(Repository::release_porcelain_at(&root, false).unwrap(), before_porcelain);
            assert_eq!(read_file_text_bounded(&config_path, 4096).unwrap(), supported);

            for unsupported in [
                "[gpg]\nprogram = inert\n",
                "[gpg \"ssh\"]\nprogram = inert\n",
                "[gpg \"ssh\"]\ndefaultKeyCommand = inert\n",
                "[include]\npath = absent.conf\n",
                "[gpg \"ssh\"]\nallowedSignersFile = continued\\\n",
            ] {
                let rejected = mrml_runtime::mrml_format!("{supported}{unsupported}");
                write_file(&config_path, rejected.as_bytes()).unwrap();
                assert_eq!(
                    Repository::release_porcelain_at(&root, false),
                    Err(RepositoryError::UnsupportedLayout),
                );
                assert_eq!(
                    Repository::short_branch_status_at(&root),
                    Err(RepositoryError::UnsupportedLayout),
                );
            }
        }
    }
}
