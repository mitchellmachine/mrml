use super::*;
use mrml_runtime::mrml_format as f;

const LIMIT: usize = 128 * 1024 * 1024;

// Only literal LF rules over already-normalized blobs can be emitted verbatim.
fn lf_rules(bytes: &[u8]) -> Result<Vector<Text>, RepositoryError> {
    if bytes.len() > 16384 {
        return Err(RepositoryError::FileTooLarge);
    }
    let mut rules = Vector::new();
    for line in core::str::from_utf8(bytes)
        .map_err(|_| RepositoryError::UnsupportedLayout)?
        .lines()
    {
        if line.is_empty() {
            continue;
        }
        let pattern = line
            .strip_suffix(" text eol=lf")
            .ok_or(RepositoryError::UnsupportedLayout)?;
        let literal = pattern
            .strip_prefix("**/")
            .or_else(|| pattern.strip_prefix("*."))
            .unwrap_or(pattern);
        if rules.len() >= 128
            || literal.is_empty()
            || !literal
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b))
            || literal
                .split('/')
                .any(|part| matches!(part, "" | "." | ".."))
            || (literal != pattern && literal.contains('/'))
        {
            return Err(RepositoryError::UnsupportedLayout);
        }
        rules.push(Text::from(pattern));
    }
    Ok(rules)
}

fn matches_lf_rule(pattern: &str, path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    if let Some(suffix) = pattern.strip_prefix('*').filter(|s| s.starts_with('.')) {
        return name
            .get(name.len().saturating_sub(suffix.len())..)
            .is_some_and(|s| s.eq_ignore_ascii_case(suffix));
    }
    if let Some(base) = pattern.strip_prefix("**/") {
        return base.eq_ignore_ascii_case(name);
    }
    pattern.eq_ignore_ascii_case(if pattern.contains('/') { path } else { name })
}

struct Tar<'a> {
    members: &'a [Text],
    matched: Vector<bool>,
    rules: Vector<Text>,
    bytes: Vector<u8>,
    time: u64,
}

impl Tar<'_> {
    fn entry(
        &mut self,
        path: &str,
        mode: u32,
        kind: u8,
        data: &[u8],
    ) -> Result<(), RepositoryError> {
        let header = crate::ustar::header(path, data.len() as u64, mode, self.time, kind)
            .ok_or(RepositoryError::InvalidWorktreePath)?;
        let offset = self.bytes.len();
        let end = offset + 512 + data.len().next_multiple_of(512);
        if end > LIMIT - 1024 {
            return Err(RepositoryError::FileTooLarge);
        }
        self.bytes
            .try_resize(end, 0)
            .map_err(|_| RepositoryError::FileTooLarge)?;
        self.bytes[offset..offset + 512].copy_from_slice(&header);
        self.bytes[offset + 512..offset + 512 + data.len()].copy_from_slice(data);
        Ok(())
    }

    fn tree(
        &mut self,
        repo: &Repository,
        id: ObjectId,
        prefix: &str,
        depth: usize,
    ) -> Result<(), RepositoryError> {
        if depth > MAX_DEPTH {
            return Err(RepositoryError::TooDeep);
        }
        let obj = repo.read_object(id)?;
        if obj.kind != ObjectKind::Tree {
            return Err(RepositoryError::InvalidReference);
        }
        let entries = parse_tree_with_format(&obj.contents, repo.object_format)?;
        let mut names: Vector<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        names.sort_unstable_by(|a, b| {
            a.bytes()
                .map(|x| x.to_ascii_lowercase())
                .cmp(b.bytes().map(|x| x.to_ascii_lowercase()))
        });
        if names
            .windows(2)
            .any(|pair| pair[0].eq_ignore_ascii_case(pair[1]))
        {
            return Err(RepositoryError::InvalidWorktreePath);
        }
        if depth == 0 {
            if let Some(attrs) = entries.iter().find(|e| e.name == ".gitattributes") {
                if attrs.mode != 0o100644 {
                    return Err(RepositoryError::UnsupportedLayout);
                }
                let blob = repo.read_object(attrs.id)?;
                if blob.kind != ObjectKind::Blob {
                    return Err(RepositoryError::InvalidReference);
                }
                self.rules = lf_rules(&blob.contents)?;
            }
        }
        for e in &entries {
            let name = e.name.as_str();
            let stem = name.split('.').next().unwrap_or("");
            if !name.is_ascii()
                || name.ends_with([' ', '.'])
                || name.contains([':', '<', '>', '"', '|', '?', '*', '~'])
                || name.eq_ignore_ascii_case(".git")
                || (name.eq_ignore_ascii_case(".gitattributes")
                    && (depth != 0 || name != ".gitattributes"))
                || ["CON", "NUL", "PRN", "AUX", "CONIN$", "CONOUT$"]
                    .iter()
                    .any(|n| stem.eq_ignore_ascii_case(n))
                || (stem.len() == 4
                    && stem.as_bytes()[3].is_ascii_digit()
                    && (stem[..3].eq_ignore_ascii_case("COM")
                        || stem[..3].eq_ignore_ascii_case("LPT")))
            {
                return Err(RepositoryError::InvalidWorktreePath);
            }
            let path = f!("{prefix}{name}");
            let relative = path.split_once('/').ok_or(RepositoryError::InvalidWorktreePath)?.1;
            let mut selected = self.members.is_empty();
            for (i, member) in self.members.iter().enumerate() {
                let member = member.as_str();
                if member == relative {
                    self.matched[i] = true;
                    selected = true;
                } else if relative.strip_prefix(member).is_some_and(|rest| rest.starts_with('/'))
                    || (e.mode == 0o40000 && member.strip_prefix(relative).is_some_and(|rest| rest.starts_with('/'))) {
                    selected = true;
                }
            }
            if !selected { continue; }
            match e.mode {
                0o40000 => {
                    let directory = f!("{path}/");
                    self.entry(&directory, 0o775, b'5', &[])?;
                    self.tree(repo, e.id, &directory, depth + 1)?;
                }
                0o100644 | 0o100755 => {
                    let blob = repo.read_object(e.id)?;
                    if blob.kind != ObjectKind::Blob {
                        return Err(RepositoryError::InvalidReference);
                    }
                    if self
                        .rules
                        .iter()
                        .any(|rule| matches_lf_rule(rule, relative))
                        && blob.contents.windows(2).any(|w| w == b"\r\n")
                    {
                        return Err(RepositoryError::UnsupportedLayout);
                    }
                    self.entry(
                        &path,
                        if e.mode == 0o100755 { 0o775 } else { 0o664 },
                        b'0',
                        &blob.contents,
                    )?;
                }
                _ => return Err(RepositoryError::UnsupportedFileType),
            }
        }
        Ok(())
    }
}

impl Repository {
    pub fn review_tar_at(
        start: &str,
        prefix: &str,
        exact: &str,
        members: &[Text],
    ) -> Result<Vector<u8>, RepositoryError> {
        let repo = Self::discover_layout(start, true)?;
        let id = ObjectId::parse_for(repo.object_format, exact)
            .ok_or(RepositoryError::InvalidReference)?;
        let expected = if members.is_empty() { f!("mrml-{id}/") } else { f!("mrml-acme-{id}/") };
        if prefix != expected.as_str() || canonical_path(start)? != repo.worktree || members.len() > 512
            || members.iter().any(|member| member.len() > 4096 || member.starts_with('-')
                || member.split('/').any(|part| matches!(part, "" | "." | ".."))
                || !member.bytes().all(|b| b.is_ascii_alphanumeric() || b" /._-".contains(&b))) {
            return Err(RepositoryError::InvalidWorktreePath);
        }
        for entry in read_directory(&repo.git_dir)? {
            if entry.name.eq_ignore_ascii_case("info")
                && (entry.is_symlink
                    || !entry.is_directory
                    || read_directory(&join_path(&repo.git_dir, &entry.name))?
                        .iter()
                        .any(|e| e.name.eq_ignore_ascii_case("attributes")))
            {
                return Err(RepositoryError::UnsupportedLayout);
            }
        }
        for (section, key) in [("core", "attributesfile"), ("tar", "umask")] {
            if repo.config_value(section, key)?.is_some() {
                return Err(RepositoryError::UnsupportedLayout);
            }
        }
        if repo.autocrlf_mode()?.1 {
            return Err(RepositoryError::UnsupportedLayout);
        }
        let obj = repo.read_object(id)?;
        if obj.kind != ObjectKind::Commit {
            return Err(RepositoryError::InvalidReference);
        }
        let c = Commit::parse_with_format(&obj.contents, repo.object_format)?;
        let time = core::str::from_utf8(&obj.contents)
            .ok()
            .and_then(|s| s.split_once("\n\n"))
            .and_then(|(headers, _)| {
                headers
                    .lines()
                    .find_map(|line| line.strip_prefix("committer "))
            })
            .and_then(|s| s.split_ascii_whitespace().rev().nth(1))
            .and_then(|s| s.parse().ok())
            .ok_or(RepositoryError::InvalidReference)?;
        let mut tar = Tar {
            members,
            matched: members.iter().map(|_| false).collect(),
            rules: Vector::new(),
            bytes: Vector::new(),
            time,
        };
        let record = f!("{} comment={id}\n", exact.len() + 12);
        tar.entry("pax_global_header", 0o666, b'g', record.as_bytes())?;
        tar.entry(prefix, 0o775, b'5', &[])?;
        tar.tree(&repo, c.tree, prefix, 0)?;
        if tar.matched.iter().any(|found| !found) { return Err(RepositoryError::InvalidWorktreePath); }
        let end = tar.bytes.len() + 1024;
        tar.bytes
            .try_resize(end, 0)
            .map_err(|_| RepositoryError::FileTooLarge)?;
        Ok(tar.bytes)
    }
}
