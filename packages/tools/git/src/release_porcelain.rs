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
fn record(out: &mut Text, x: char, y: char, path: &str) -> Result<(), RepositoryError> {
    if out.len() + path.len() + 8 > MAX_INDEX_BYTES { return Err(RepositoryError::FileTooLarge); }
    out.push(x); out.push(y); out.push(' ');
    if path.contains(' ') { out.push('"'); }
    out.push_str(path);
    if path.contains(' ') { out.push('"'); }
    out.push('\n');
    Ok(())
}

impl Repository {
    pub fn release_porcelain_at(start: &str, all: bool) -> Result<Text, RepositoryError> {
        let repo = Self::discover_layout(start, true)?;
        for entry in read_directory(&repo.git_dir)? {
            if entry.name.eq_ignore_ascii_case("info") {
                if !entry.is_directory || entry.is_symlink { return Err(RepositoryError::UnsupportedLayout); }
                let info = join_path(&repo.git_dir, &entry.name);
                for item in read_directory(&info)? {
                    if item.name.eq_ignore_ascii_case("attributes") { return Err(RepositoryError::UnsupportedLayout); }
                    if item.name.eq_ignore_ascii_case("exclude") {
                        if item.is_directory || item.is_symlink { return Err(RepositoryError::UnsupportedLayout); }
                        let excluded = read_file_text_bounded(&join_path(&info,&item.name),65536)?;
                        if excluded.lines().any(|line| !line.is_empty() && !line.starts_with('#')) {
                            return Err(RepositoryError::UnsupportedLayout);
                        }
                    }
                }
            }
        }
        let config = read_file_text_bounded(&join_path(&repo.git_dir, "config"), 1024 * 1024)?;
        let mut section = "";
        for raw in config.lines() {
            let line = raw.trim();
            if line.starts_with('[') { section = line; continue; }
            if line.is_empty() || line.starts_with(['#',';']) { continue; }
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
                _ => section.starts_with("[remote \"") || section.starts_with("[branch \""),
            };
            if !safe { return Err(RepositoryError::UnsupportedLayout); }
        }
        let monitors_mode = repo.config_value("core","filemode")?.as_deref() != Some("false");
        #[cfg(windows)]
        if monitors_mode { return Err(RepositoryError::UnsupportedLayout); }
        let head = repo.head()?.ok_or(RepositoryError::ReferenceMissing)?;
        let base = repo.tree_index(repo.read_commit(head)?.tree)?;
        let index_path = join_path(repo.worktree_admin(), "index");
        let image = read_open_file_bounded(File::open_regular(&index_path)?, MAX_INDEX_BYTES)?;
        let index = Index::parse_for_update(&image, repo.object_format, true)?;
        if index.entries.windows(2).any(|pair| pair[0].path.as_bytes() >= pair[1].path.as_bytes()) {
            return Err(RepositoryError::UnsupportedLayout);
        }
        for entry in base.entries.iter().chain(index.entries.iter()) {
            if entry.stage != 0 || !ordinary(&entry.path) || !matches!(entry.mode,0o100644|0o100755)
                || entry.path.split('/' ).any(|s| (entry.path.as_str() != ".gitattributes" && s.eq_ignore_ascii_case(".gitattributes")) || s.eq_ignore_ascii_case(".gitmodules")) {
                return Err(RepositoryError::UnsupportedLayout);
            }
        }
        let attrs = repo.read_tracked_worktree_file(".gitattributes", 65536)?;
        if attrs.is_none() && index.entry(".gitattributes").is_some() { return Err(RepositoryError::UnsupportedLayout); }
        let rules = release_attributes(attrs.as_deref().unwrap_or_default())?;
        let ignore_case = repo.config_value("core","ignorecase")?.as_deref() == Some("true");
        let mut paths: Vector<Text> = base.entries.iter().chain(index.entries.iter()).map(|e| e.path.clone()).collect();
        paths.sort_unstable_by(|a,b| a.as_bytes().cmp(b.as_bytes()));
        let mut previous = "";
        let mut out = Text::new();
        let mut added = false;
        let mut deleted = false;
        for path in &paths {
            if path.as_str() == previous { continue; }
            previous = path;
            let h = base.entry(path);
            let i = index.entry(path);
            let x = match (h,i) {
                (None,Some(_)) => { added = true; 'A' }
                (Some(_),None) => { deleted = true; 'D' }
                (Some(a),Some(b)) if a.id != b.id || a.mode != b.mode => 'M',
                _ => ' ',
            };
            let mut y = ' ';
            if let Some(entry) = i {
                match repo.read_tracked_worktree_file(path, MAX_WORKTREE_FILE)? {
                    None => y = 'D',
                    Some(bytes) => {
                        let mut bytes = bytes;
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
                        if ObjectId::blob_with_format(repo.object_format,&bytes) != entry.id { y = 'M'; }
                        #[cfg(target_os="linux")]
                        if monitors_mode {
                            let file = DirectoryCapability::open_root(&repo.worktree)?.open_regular(path)?;
                            if (file.metadata()?.mode & 0o100 != 0) != (entry.mode == 0o100755) { y = 'M'; }
                        }
                    }
                }
            }
            if x != ' ' || y != ' ' { record(&mut out,x,y,path)?; }
        }
        if added && deleted { return Err(RepositoryError::UnsupportedLayout); }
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
        repo.release_untracked("",0,&index,rules,all,&mut unknown,&mut budget)?;
        unknown.sort_unstable_by(|a,b| a.as_bytes().cmp(b.as_bytes()));
        for path in unknown { record(&mut out,'?','?',&path)?; }
        if repo.read_tracked_worktree_file(".gitattributes",65536)? != attrs || repo.head()? != Some(head) || read_open_file_bounded(File::open_regular(&index_path)?,MAX_INDEX_BYTES)? != image {
            return Err(RepositoryError::UnsupportedLayout);
        }
        Ok(out)
    }

    fn release_untracked(&self, prefix: &str, depth: usize, index: &Index, rules: &str, all: bool,
        out: &mut Vector<Text>, budget: &mut usize) -> Result<(), RepositoryError> {
        if depth > MAX_DEPTH { return Err(RepositoryError::TooDeep); }
        for entry in read_directory(&join_path(&self.worktree,prefix))? {
            let name = entry.name.as_str();
            if depth == 0 && name == ".git" { continue; }
            *budget = budget.checked_sub(1).ok_or(RepositoryError::TooManyFiles)?;
            if !ordinary(name) || entry.is_symlink || (name.eq_ignore_ascii_case(".gitattributes") && (depth != 0 || name != ".gitattributes"))
                || name.eq_ignore_ascii_case(".gitmodules") || (depth != 0 && name.eq_ignore_ascii_case(".gitignore")) {
                return Err(RepositoryError::UnsupportedLayout);
            }
            let path = mrml_runtime::mrml_format!("{prefix}{name}");
            if index.entry(&path).is_some() { continue; }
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
                self.release_untracked(&dir,depth+1,index,rules,all,out,budget)?;
                if !all && out.len() > before && !index.entries.iter().any(|e| e.path.starts_with(dir.as_str())) {
                    out.truncate(before); out.push(dir);
                }
            } else { out.push(path); }
        }
        Ok(())
    }
}
